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

namespace OPNsense\PolicyOvpn;

/**
 * Sign-in of OpenVPN users (VPN > OpenVPN, remote access instances), called by the "Firewall Users" authentication
 * server (Auth\PolicyUsers) while the stock user_pass_verify.php checks a user of a managed instance:
 *   - login lockout per client address (login attempt limit / block duration of the instance)
 *   - user source (local / LDAP / RADIUS server) and allowed user groups of the instance; a blocking client override
 *   - client specific settings: full tunnel or the instance's networks plus those of the user's / groups' client
 *     overrides (union), DNS of the instance or of an override, fixed tunnel address of a user override; handed to the
 *     stock code as auth property "ovpn_cso" (merged into the client config file by user_pass_verify.php)
 *   - groups, method and server of the sign-in for the identity store (scripts/policy_ovpn/session.py reads them when
 *     OpenVPN reports the tunnel address of the user)
 */
class Session
{
    const DIR = '/var/db/ospolicy_ovpn';
    const SESSIONS = self::DIR . '/sessions';
    const LOCKOUT = self::DIR . '/lockout.json';

    /**
     * @return array|null [uuid, instance node] when the environment is a user-pass-verify of a managed remote access
     *                    instance (auth_server = its stock uuid)
     */
    public static function active(): ?array
    {
        if (getenv('script_type') !== 'user-pass-verify' || (string)getenv('auth_server') === '') {
            return null;
        }
        $found = (new PolicyOvpn())->byStock((string)getenv('auth_server'));
        return $found !== null && (string)$found[1]->type === 'remote_access' ? $found : null;
    }

    /** client (outer) address of the sign-in */
    public static function clientAddress(): string
    {
        foreach (['untrusted_ip', 'untrusted_ip6', 'trusted_ip', 'trusted_ip6'] as $name) {
            $value = (string)getenv($name);
            if ($value !== '') {
                return preg_replace('/^::ffff:/i', '', $value);
            }
        }
        return '';
    }

    private static function lockState(callable $change): array
    {
        @mkdir(self::DIR, 0750, true);
        $fh = fopen(self::LOCKOUT, 'c+');
        if ($fh === false) {
            return [];
        }
        chmod(self::LOCKOUT, 0600);
        flock($fh, LOCK_EX);
        $data = json_decode((string)stream_get_contents($fh), true) ?: [];
        $now = time();
        foreach ($data as $ip => $row) {
            if (($row['until'] ?? 0) < $now && ($row['last'] ?? 0) < $now - 3600) {
                unset($data[$ip]);
            }
        }
        $result = $change($data, $now);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data));
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        return is_array($result) ? $result : [];
    }

    /**
     * @return int seconds the client address is still blocked (0: not blocked)
     */
    public static function blockedFor(string $ip): int
    {
        if ($ip === '') {
            return 0;
        }
        $res = self::lockState(function (&$data, $now) use ($ip) {
            return [max(0, (int)($data[$ip]['until'] ?? 0) - $now)];
        });
        return (int)($res[0] ?? 0);
    }

    /** a failed sign-in of this address: blocks it after "Login attempt limit" failures in a row */
    public static function failed(string $ip, string $user, $inst = null): void
    {
        $limit = $inst !== null ? (int)(string)$inst->login_attempt_limit : 2;
        $block = $inst !== null ? (int)(string)$inst->login_block_time : 60;
        if ($ip === '' || $limit <= 0 || $block <= 0) {
            return;
        }
        self::lockState(function (&$data, $now) use ($ip, $user, $limit, $block) {
            $row = $data[$ip] ?? ['count' => 0, 'until' => 0];
            $row['count'] = ($row['last'] ?? 0) < $now - $block ? 1 : $row['count'] + 1;
            $row['last'] = $now;
            if ($row['count'] >= $limit) {
                $row['until'] = $now + $block;
                $row['count'] = 0;
                syslog(LOG_WARNING, sprintf('OpenVPN: %s blocked for %d s after %d failed sign-ins (last user %s)', $ip, $block, $limit, $user));
            }
            $data[$ip] = $row;
            return null;
        });
    }

    /** successful sign-in: the failure counter of the address starts again */
    public static function succeeded(string $ip): void
    {
        if ($ip === '') {
            return;
        }
        self::lockState(function (&$data, $now) use ($ip) {
            unset($data[$ip]);
            return null;
        });
    }

    /** first address of a network (the firewall's address in an OpenVPN tunnel network) */
    private static function firstHost(string $cidr): string
    {
        [$addr, $bits] = explode('/', $cidr);
        $bin = inet_pton($addr);
        $len = strlen($bin);
        for ($i = $len - 1; $i >= 0; $i--) {
            $c = ord($bin[$i]) + 1;
            $bin[$i] = chr($c & 0xff);
            if ($c <= 0xff) {
                break;
            }
        }
        return inet_ntop($bin);
    }

    /**
     * Password check of a remote access user against the instance's user group (the firewall user authentication,
     * PolicyUser\Authenticator): a user record (local member, or a remote user of User Definition) is checked as
     * usual and must end up in the group; otherwise only the LDAP / RADIUS servers of the group's remote entries are
     * asked, in order, and the entry's group filter decides (Authenticator::authenticateInGroup).
     * @return array like Authenticator::authenticate (ok, user, groups, method, server, reason)
     */
    public static function authenticate(string $username, string $password, array $found): array
    {
        $n = $found[1];
        $auth = new \OPNsense\PolicyUser\Authenticator();
        $name = (string)$n->user_group;
        $mdl = new \OPNsense\PolicyUser\PolicyUser();
        $group = $name !== '' ? $mdl->getGroupByName($name) : null;
        if ($group === null) {
            return ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '',
                'reason' => sprintf('instance %s has no valid user group', (string)$n->name)];
        }
        if ($mdl->getUserByName($username) !== null) {
            $result = $auth->authenticate($username, $password);
        } else {
            $res = $auth->authenticateInGroup($username, $password, $group->getAttributes()['uuid']);
            $type = \OPNsense\PolicyUser\Servers::all()[$res['server']]['type'] ?? '';
            $result = ['ok' => $res['ok'], 'user' => $username, 'groups' => $res['groups'], 'server' => $res['server'],
                'method' => $res['server'] !== '' ? \OPNsense\PolicyUser\Servers::kind($type) : '',
                'reason' => $res['ok'] ? '' : ($res['server'] !== '' ? 'not in user group ' . $name : 'no server of user group ' . $name . ' accepted the credentials')];
        }
        if ($result['ok'] && !in_array(strtolower($name), array_map('strtolower', $result['groups']), true)) {
            $result['ok'] = false;
            $result['reason'] = sprintf('user %s is not in user group %s (groups: %s)', $username, $name, implode(', ', $result['groups']) ?: 'none');
        }
        return $result;
    }

    /**
     * Enabled accept policies with the instance's interface as incoming interface
     * @return array [[source_users entries]] one per policy (empty list: address-only source = every user)
     */
    public static function policiesFrom(string $ifkey): array
    {
        $result = [];
        if ($ifkey === '') {
            return $result;
        }
        foreach (\OPNsense\Core\Config::getInstance()->object()->xpath('//OPNsense/Policy//policies/policy') ?: [] as $pol) {
            if ((string)$pol->enabled !== '1' || (string)$pol->action !== 'accept') {
                continue;
            }
            $src = array_filter(explode(',', (string)$pol->srcintf));
            if (in_array($ifkey, $src, true) || in_array('any', $src, true)) {
                $result[] = array_values(array_filter(array_map('trim', explode(',', (string)$pol->source_users))));
            }
        }
        return $result;
    }

    /**
     * a remote access user may connect only when an enabled accept policy from the instance's interface admits it:
     * source users / groups containing the user or one of its groups, or a policy without users (address-only source:
     * every user)
     */
    public static function policyAllows($n, string $user, array $groups): bool
    {
        $have = array_map('strtolower', $groups);
        foreach (self::policiesFrom((string)$n->ifkey) as $entries) {
            if (empty($entries)) {
                return true;
            }
            foreach ($entries as $entry) {
                [$kind, $name] = array_pad(explode(':', $entry, 2), 2, '');
                if (($kind === 'user' && strtolower($name) === strtolower($user)) ||
                    ($kind === 'group' && in_array(strtolower($name), $have, true))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Client specific settings of an authenticated user
     * @param string $user name the user signed in with (= common name of the tunnel)
     * @param array $auth result of PolicyUser\Authenticator::authenticate (groups, method, server, user)
     * @param array $found [uuid, instance node] (active())
     * @return array ['ok' => bool, 'reason' => text, 'cso' => client specific settings (legacy keys), 'instance' => name]
     */
    public static function authorize(string $user, array $auth, array $found): array
    {
        [$uuid, $n] = $found;
        $mdl = new PolicyOvpn();
        $groups = array_values($auth['groups'] ?? []);
        $method = (string)($auth['method'] ?? '');
        if (!self::policyAllows($n, (string)($auth['user'] ?? $user), $groups)) {
            return ['ok' => false, 'reason' => sprintf('no enabled firewall policy from interface %s (%s) admits user %s (groups: %s)',
                (string)$n->name, (string)$n->ifkey, $user, implode(', ', $groups) ?: 'none')];
        }
        $overrides = $mdl->overridesFor($uuid, (string)($auth['user'] ?? $user), $groups);
        $nets = PolicyOvpn::resolveNetworks((string)$n->networks);
        $dns = null;
        $cso = [];
        foreach ($overrides as $o) {
            if (!empty((string)$o->block)) {
                return ['ok' => false, 'reason' => sprintf('user %s blocked by a client override (%s %s)', $user,
                    (string)$o->target_type, (string)$o->target)];
            }
            $extra = PolicyOvpn::resolveNetworks((string)$o->networks);
            $nets['inet'] = array_values(array_unique(array_merge($nets['inet'], $extra['inet'])));
            $nets['inet6'] = array_values(array_unique(array_merge($nets['inet6'], $extra['inet6'])));
            if ($dns === null && (string)$o->dns_mode === 'specify') {
                $dns = array_filter(explode(',', (string)$o->dns_servers));
            }
            if ((string)$o->target_type === 'user' && (string)$o->address4 !== '' && (string)$n->pool4 !== '') {
                $cso['tunnel_network'] = (string)$o->address4 . '/' . explode('/', (string)$n->pool4)[1];
            }
            if ((string)$o->target_type === 'user' && (string)$o->address6 !== '' && (string)$n->pool6 !== '') {
                $cso['tunnel_networkv6'] = (string)$o->address6 . '/' . explode('/', (string)$n->pool6)[1];
            }
        }
        $tap = (string)$n->device === 'tap';
        if ((string)$n->tunnel_mode === 'full') {
            $cso['redirect_gateway'] = 'def1' . ((string)$n->pool6 !== '' && !$tap ? ' ipv6' : '');
        }
        /* full tunnel: the networks are covered; split: one route per network */
        if ((string)$n->tunnel_mode !== 'full' || $tap) {
            if (!empty($nets['inet'])) {
                $cso['local_network'] = implode(',', $nets['inet']);
            }
            if (!empty($nets['inet6'])) {
                $cso['local_networkv6'] = implode(',', $nets['inet6']);
            }
        }
        if ($dns === null) {
            $dns = [];
            if ((string)$n->dns_mode === 'specify') {
                $dns = array_filter(explode(',', (string)$n->dns_servers));
            } elseif ((string)$n->dns_mode === 'firewall') {
                if ($tap && (string)$n->tap_address !== '') {
                    $dns[] = explode('/', (string)$n->tap_address)[0];
                } else {
                    foreach (['pool4', 'pool6'] as $f) {
                        if ((string)$n->$f !== '') {
                            $dns[] = self::firstHost((string)$n->$f);
                        }
                    }
                }
            }
        }
        foreach (array_slice(array_values($dns), 0, 4) as $i => $server) {
            $cso['dns_server' . ($i + 1)] = $server;
        }
        if ((string)$n->dns_suffix !== '' && (string)$n->dns_mode !== 'none') {
            $cso['dns_domain'] = (string)$n->dns_suffix;
        }
        self::remember($user, [
            'user' => (string)($auth['user'] ?? $user),
            'groups' => $groups,
            'method' => $method,
            'server' => (string)($auth['server'] ?? ''),
            'instance' => (string)$n->name,
            'overrides' => array_values(array_map(fn($o) => (string)$o->target_type . ':' . (string)$o->target, $overrides)),
            'client' => self::clientAddress(),
            'time' => time(),
        ]);
        return ['ok' => true, 'reason' => '', 'cso' => $cso, 'instance' => (string)$n->name];
    }

    /** file of the last sign-in of a user (read by scripts/policy_ovpn/session.py) */
    public static function sessionFile(string $user): string
    {
        return self::SESSIONS . '/' . sha1(strtolower($user)) . '.json';
    }

    private static function remember(string $user, array $data): void
    {
        @mkdir(self::SESSIONS, 0700, true);
        $file = self::sessionFile($user);
        file_put_contents($file . '.tmp', json_encode($data));
        chmod($file . '.tmp', 0600);
        rename($file . '.tmp', $file);
    }
}
