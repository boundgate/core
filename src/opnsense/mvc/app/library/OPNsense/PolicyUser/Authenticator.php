<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\PolicyUser;

require_once 'base32/Base32.php';

use OPNsense\Core\Config;

/**
 * Login of firewall users (web filter Authenticate / override portal; later captive login, VPN, policy prompt).
 * Independent of the administrator login: it never consults the stock user store or the GUI server list
 * (System: Settings: Administration), only
 *   - local users of User Definition (password hash, optional TOTP code in front of the password, like the stock
 *     Local + TOTP server; enabled, expiry, guest account lifetime),
 *   - remote users of User Definition (their LDAP / RADIUS server, remote name),
 *   - the LDAP / RADIUS servers listed as remote members of a user group (any user of the server, or members of a
 *     directory group: LDAP memberOf DN or its CN, RADIUS Class), tried in group order.
 * Result groups: user groups (firewall / guest) listing the user, plus groups whose remote entries match.
 */
class Authenticator
{
    private const OTP_LENGTH = 6;

    /** a failed login takes at least this long (s), however many servers were asked (plus jitter) */
    private const FAIL_TIME = 2.0;

    /** @var PolicyUser|null */
    private $mdl = null;

    private function model(): PolicyUser
    {
        if ($this->mdl === null) {
            $this->mdl = new PolicyUser();
        }
        return $this->mdl;
    }

    /**
     * @param string $username login name
     * @param string $password password (TOTP users: code followed by the password)
     * @return array ['ok' => bool, 'user' => name, 'groups' => [names], 'method' => local|ldap|radius,
     *                'server' => server name, 'reason' => text for logs]
     */
    public function authenticate(string $username, string $password): array
    {
        $start = microtime(true);
        $result = ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '', 'reason' => 'unknown user'];
        if ($username === '' || $password === '' || strlen($username) > 128 || strlen($password) > 1024) {
            $result['reason'] = 'empty or too long';
            return $result;
        }
        $mdl = $this->model();
        $user = $mdl->getUserByName($username);
        if ($user !== null) {
            $uuid = $user->getAttributes()['uuid'];
            $result['method'] = (string)$user->type;
            if ((string)$user->enabled !== '1') {
                $result['reason'] = 'disabled';
            } elseif (self::expired($user)) {
                $result['reason'] = 'expired';
            } elseif ((string)$user->type === 'local') {
                if (self::checkLocal($user, $password, $plain)) {
                    $result = array_merge($result, ['ok' => true, 'reason' => '', 'groups' => $this->groupsOf($uuid, '', [], (string)$user->guest_group)]);
                    $this->storeEapHash($user, $uuid, $plain);
                } else {
                    $result['reason'] = 'wrong password';
                }
            } else {
                $server = (string)$user->server;
                $remote = (string)$user->remote_name !== '' ? (string)$user->remote_name : $username;
                [$ok, $memberships, $reason] = $this->checkRemote($server, $remote, $password);
                $result['server'] = $server;
                if ($ok) {
                    $result = array_merge($result, ['ok' => true, 'reason' => '', 'groups' => $this->groupsOf($uuid, $server, $memberships)]);
                } else {
                    $result['reason'] = $server . ': ' . $reason;
                }
            }
            if (!$result['ok']) {
                self::padFailure($start);
            }
            return $result;
        }
        /* no user record: the servers of the groups' remote entries, the first one that accepts the credentials wins */
        $reasons = [];
        foreach ($this->remoteServers() as $server) {
            $t = microtime(true);
            [$ok, $memberships, $reason] = $this->checkRemote($server, $username, $password);
            if ($ok) {
                $kind = Servers::kind((Servers::all()[$server]['type'] ?? ''));
                return array_merge($result, ['ok' => true, 'reason' => '', 'method' => $kind, 'server' => $server,
                    'groups' => $this->groupsOf(null, $server, $memberships)]);
            }
            $reasons[] = sprintf('%s: %s (%.1f s)', $server, $reason, microtime(true) - $t);
        }
        if (!empty($reasons)) {
            $result['reason'] = 'no server accepted the credentials: ' . implode('; ', $reasons);
        }
        self::padFailure($start);
        return $result;
    }

    /**
     * Failed logins take FAIL_TIME (+ jitter) from the start, so the answer time tells little about where the
     * check stopped; a slow server (timeouts) is not padded further.
     */
    private static function padFailure(float $start): void
    {
        $left = self::FAIL_TIME - (microtime(true) - $start);
        usleep(max(0, (int)($left * 1000000)) + random_int(0, 300000));
    }

    /**
     * Remote administrators (System > Administrators): password checked by the LDAP / RADIUS servers of one user
     * group, the user must match one of its remote entries.
     * @param string $username login name
     * @param string $password password
     * @param string $groupUuid user group
     * @return array ['ok', 'server', 'groups']
     */
    public function authenticateInGroup(string $username, string $password, string $groupUuid): array
    {
        $group = $this->model()->getNodeByReference('groups.group.' . $groupUuid);
        if ($group === null || $username === '' || $password === '') {
            return ['ok' => false, 'server' => '', 'groups' => []];
        }
        $servers = [];
        foreach (PolicyUser::parseRemote((string)$group->remote) as [$server]) {
            $servers[$server] = true;
        }
        foreach (array_keys($servers) as $server) {
            [$ok, $memberships] = $this->checkRemote($server, $username, $password);
            if ($ok) {
                $groups = $this->groupsOf(null, $server, $memberships);
                return ['ok' => in_array((string)$group->name, $groups, true), 'server' => $server, 'groups' => $groups];
            }
        }
        return ['ok' => false, 'server' => '', 'groups' => []];
    }

    /**
     * @return bool account past its last valid day (or guest lifetime)
     */
    public static function expired($user): bool
    {
        $at = (int)(string)$user->expires_at;
        if ($at > 0 && $at <= time()) {
            return true;
        }
        $day = (string)$user->expires;
        return $day !== '' && strtotime($day . ' 23:59:59') < time();
    }

    /**
     * @param object $user user node
     * @param string $password as entered (TOTP users: code followed by the password)
     * @param string|null $plain set to the password without the TOTP code when it is correct
     */
    private static function checkLocal($user, string $password, ?string &$plain = null): bool
    {
        $plain = null;
        $hash = (string)$user->password;
        if ($hash === '') {
            return false;
        }
        $seed = (string)$user->otp_seed;
        if ($seed !== '') {
            if (strlen($password) <= self::OTP_LENGTH) {
                return false;
            }
            $code = substr($password, 0, self::OTP_LENGTH);
            $password = substr($password, self::OTP_LENGTH);
            if (!self::totpValid($seed, $code)) {
                return false;
            }
        }
        if (!password_verify($password, $hash)) {
            return false;
        }
        $plain = $password;
        return true;
    }

    /**
     * IPsec IKEv2 EAP-MSCHAPv2 needs the NT hash of the password (PolicyVpn\Dialup). Members of a user group allowing
     * EAP whose password was set before (group switched on later, user added later) have none: it is stored at their
     * next successful sign-in with the password (captive portal, web filter, OpenVPN, ...), so they need not set it
     * again. Only processes that may write the configuration do this; a failure never fails the sign-in.
     * @param object $user user node (as read for the sign-in)
     * @param string $uuid user
     * @param string|null $plain verified password
     */
    private function storeEapHash($user, string $uuid, ?string $plain): void
    {
        if (
            $plain === null || (string)$user->nt_hash !== '' || !class_exists('OPNsense\\PolicyVpn\\Dialup') ||
            !is_writable('/conf/config.xml') ||
            !\OPNsense\PolicyVpn\Dialup::eapAllowed($this->model(), $uuid)
        ) {
            return;
        }
        $config = Config::getInstance();
        try {
            $config->lock();
            $mdl = new PolicyUser();
            $node = $mdl->getNodeByReference('users.user.' . $uuid);
            /* still the same password and still without hash (changed meanwhile: leave it) */
            if (
                $node === null || (string)$node->password !== (string)$user->password || (string)$node->nt_hash !== '' ||
                !\OPNsense\PolicyVpn\Dialup::eapAllowed($mdl, $uuid)
            ) {
                $config->unlock();
                return;
            }
            $node->nt_hash = \OPNsense\PolicyVpn\Dialup::ntHash($plain);
            $mdl->serializeToConfig(false, true);
            $config->save();
            $this->mdl = null;
            syslog(LOG_NOTICE, sprintf('firewall user "%s": IPsec IKEv2 EAP password hash stored at sign-in', (string)$node->name));
            \OPNsense\PolicyVpn\Dialup::reloadCredentials();
        } catch (\Throwable $e) {
            $config->unlock();
            syslog(LOG_WARNING, sprintf('firewall user "%s": IPsec IKEv2 EAP password hash not stored: %s', (string)$user->name, $e->getMessage()));
        }
    }

    /**
     * RFC 6238 (SHA1, 30 s, 6 digits, one step of clock skew either side), the stock authenticator app setup
     */
    public static function totpValid(string $base32seed, string $code): bool
    {
        if (!preg_match('/^\d{6}$/', $code)) {
            return false;
        }
        $secret = \Base32\Base32::decode($base32seed);
        foreach ([-30, 0, 30] as $offset) {
            $counter = pack('N*', 0) . pack('N*', intdiv(time() + $offset, 30));
            $hash = hash_hmac('sha1', $counter, $secret, true);
            $pos = ord($hash[19]) & 0xf;
            $value = ((ord($hash[$pos]) & 0x7f) << 24) | ((ord($hash[$pos + 1]) & 0xff) << 16) |
                ((ord($hash[$pos + 2]) & 0xff) << 8) | (ord($hash[$pos + 3]) & 0xff);
            if (hash_equals(str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT), $code)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array [ok, memberships, reason]
     */
    private function checkRemote(string $server, string $username, string $password): array
    {
        $props = Servers::all()[$server] ?? null;
        $conn = $props !== null ? Servers::connector($props) : null;
        if ($conn === null) {
            return [false, [], 'server missing: ' . $server];
        }
        try {
            if ($conn->check($username, $password)) {
                return [true, $conn->memberships, ''];
            }
            return [false, [], $conn->failReason()];
        } catch (\Throwable $e) {
            syslog(LOG_ERR, sprintf('policyuser: server %s: %s', $server, $e->getMessage()));
            return [false, [], 'error: ' . $e->getMessage()];
        }
    }

    /**
     * @return string[] servers named in the remote entries of the firewall groups, in group order
     */
    private function remoteServers(): array
    {
        $result = [];
        foreach ($this->model()->groups->group->iterateItems() as $group) {
            if ((string)$group->type !== 'firewall') {
                continue;
            }
            foreach (PolicyUser::parseRemote((string)$group->remote) as [$server]) {
                $result[$server] = true;
            }
        }
        return array_keys($result);
    }

    /**
     * @param string|null $uuid user record (member of groups)
     * @param string $server server that authenticated the user ('' local)
     * @param string[] $memberships memberOf DNs / Class values from the server
     * @param string $guestGroup guest accounts: uuid of their guest group
     * @return string[] group names
     */
    public function groupsOf(?string $uuid, string $server, array $memberships, string $guestGroup = ''): array
    {
        $names = [];
        $lower = [];
        foreach ($memberships as $m) {
            $lower[strtolower($m)] = true;
            /* the CN of a DN ("cn=staff,ou=groups,dc=example,dc=org" -> staff) */
            if (preg_match('/^cn=((?:\\\\,|[^,])+)/i', $m, $match)) {
                $lower[strtolower(str_replace('\\,', ',', $match[1]))] = true;
            }
        }
        foreach ($this->model()->groups->group->iterateItems() as $group) {
            $member = ($uuid !== null && in_array($uuid, explode(',', (string)$group->members), true)) ||
                ($guestGroup !== '' && $guestGroup === $group->getAttributes()['uuid']);
            if (!$member && $server !== '' && (string)$group->type === 'firewall') {
                foreach (PolicyUser::parseRemote((string)$group->remote) as [$srv, $remoteGroup]) {
                    if ($srv === $server && ($remoteGroup === '' || isset($lower[strtolower($remoteGroup)]))) {
                        $member = true;
                        break;
                    }
                }
            }
            if ($member) {
                $names[] = (string)$group->name;
            }
        }
        return $names;
    }
}
