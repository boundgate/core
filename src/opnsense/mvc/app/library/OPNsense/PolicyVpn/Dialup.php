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

namespace OPNsense\PolicyVpn;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Dial-up (remote access) IPsec tunnels, like the reference firewall's "Dialup user" remote gateway:
 *
 *   - policy-based strongSwan children (remote_ts = dynamic, the client's virtual address from the tunnel's client
 *     address ranges); all clients' traffic passes enc0. The firewall policies see the tunnel as ONE interface
 *     "vpn:<tunnel>" (reference net-device disable): enc0 restricted to the tunnel's client address ranges
 *     (PolicyCompiler, interfaces()).
 *   - one firewall user group per tunnel (User & Authentication > User Groups: local members, LDAP / RADIUS rows):
 *       IKEv2 EAP: local members sign in with EAP-MSCHAPv2 against their stored NT hash (opt-in per user group,
 *         set when the password is set); when the group has RADIUS rows, EAP is relayed to the RADIUS server
 *         (eap-radius, e.g. NPS in front of Active Directory), its Class answers are the group rows' filter
 *       IKEv1 XAuth: strongSwan xauth-pam -> PAM service "ipsec" -> Auth\Services\IPsec -> "Firewall Users"
 *         (Auth\PolicyUsers -> xauthAuthenticate() here): local, LDAP and RADIUS users of the group
 *   - like the OpenVPN remote access: a user who appears in no enabled ACCEPT policy with this tunnel's interface
 *     as incoming interface is refused (sources with users / groups decide, address-only sources admit everyone).
 *     Checked at sign-in (XAuth) and when the client's SA comes up (updown -> scripts/policy_vpn/dialup.py ->
 *     scripts/policy_vpn/dialup_auth.php -> authorize()); refused clients are disconnected at once.
 *   - connected users become identity rows (source "ipsec", method XAuth / EAP / certificate, server), so policies
 *     with users / groups as source match them and Log & Report names them.
 * No own protocol code: everything is strongSwan configuration (SwanctlConfig) and the existing user store.
 */
class Dialup
{
    const PREFIX = 'vpn:';
    /* sign-ins through PAM (XAuth): user => groups / method / server, read by authorize() when the SA comes up */
    const SESSIONS = '/var/db/ospolicy/vpn-dialup';
    /* set by Auth\Services\IPsec while PAM asks for an IPsec (XAuth) user */
    public static $pam = false;

    /**
     * @return array name => [uuid, tunnel node] of the dial-up tunnels (enabled only unless $all)
     */
    public static function tunnels(?PolicyVpn $mdl = null, bool $all = false): array
    {
        $result = [];
        try {
            $mdl = $mdl ?? new PolicyVpn();
        } catch (\Throwable $e) {
            return $result;
        }
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            if ((string)$tunnel->type === 'dialup' && ($all || !empty((string)$tunnel->enabled))) {
                $result[(string)$tunnel->name] = [$uuid, $tunnel];
            }
        }
        return $result;
    }

    /**
     * Interface keys "vpn:<tunnel>" of the dial-up tunnels (firewall policies, compiler, pickers).
     * Read from config.xml by path, so callers need no model instance.
     * @return array key => [name, uuid, parent (outgoing interface key), enabled, pools: [inet => [CIDR...], inet6 => [...]]]
     */
    public static function interfaces(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyVpn/tunnels/tunnel') ?: [] as $node) {
            if ((string)$node->type !== 'dialup' || (string)$node->name === '') {
                continue;
            }
            $result[self::PREFIX . (string)$node->name] = [
                'name' => (string)$node->name,
                'uuid' => (string)$node['uuid'],
                'parent' => (string)$node->interface,
                'enabled' => (string)$node->enabled === '1',
                'pools' => [
                    'inet' => self::poolCidrs((string)$node->pool4),
                    'inet6' => self::poolCidrs((string)$node->pool6),
                ],
            ];
        }
        return $result;
    }

    /**
     * @param string $pool CIDR or start-end
     * @return array|null [first, last] addresses (CIDR: the network without its network address, like strongSwan)
     */
    public static function poolBounds(string $pool): ?array
    {
        $pool = str_replace(' ', '', trim($pool));
        if ($pool === '') {
            return null;
        }
        if (strpos($pool, '-') !== false) {
            [$a, $b] = explode('-', $pool, 2);
            if (Util::isIpAddress($a) && Util::isIpAddress($b) && Util::isIpv6Address($a) === Util::isIpv6Address($b) &&
                strcmp(inet_pton($a), inet_pton($b)) <= 0) {
                return [$a, $b];
            }
            return null;
        }
        if (!Util::isSubnet($pool)) {
            return null;
        }
        [$addr, $bits] = explode('/', $pool);
        $bin = inet_pton($addr);
        $len = strlen($bin);
        $net = '';
        $last = '';
        for ($i = 0; $i < $len; $i++) {
            $n = max(0, min(8, (int)$bits - $i * 8));
            $m = $n === 0 ? 0 : (0xff << (8 - $n)) & 0xff;
            $net .= chr(ord($bin[$i]) & $m);
            $last .= chr((ord($bin[$i]) & $m) | (~$m & 0xff));
        }
        return [inet_ntop($net), inet_ntop($last)];
    }

    /**
     * @return array CIDRs covering the client address range (for pf and client routes)
     */
    public static function poolCidrs(string $pool): array
    {
        $pool = str_replace(' ', '', trim($pool));
        if ($pool === '') {
            return [];
        }
        if (Util::isSubnet($pool)) {
            [$a] = self::poolBounds($pool);
            return [$a . '/' . explode('/', $pool)[1]];
        }
        $b = self::poolBounds($pool);
        return $b === null ? [] : self::rangeToCidrs($b[0], $b[1]);
    }

    /** CIDRs covering an IP range (same family), at most 64 */
    public static function rangeToCidrs(string $a, string $b): array
    {
        $start = inet_pton($a);
        $end = inet_pton($b);
        if ($start === false || $end === false || strlen($start) !== strlen($end) || strcmp($start, $end) > 0) {
            return [];
        }
        $len = strlen($start);
        $bits = $len * 8;
        $hostmask = function (int $prefix) use ($len) {
            $m = '';
            for ($i = 0; $i < $len; $i++) {
                $n = max(0, min(8, $prefix - $i * 8));
                $m .= chr(~(($n === 0 ? 0 : (0xff << (8 - $n)) & 0xff)) & 0xff);
            }
            return $m;
        };
        $increment = function (string $v) use ($len) {
            for ($i = $len - 1; $i >= 0; $i--) {
                $c = ord($v[$i]) + 1;
                $v[$i] = chr($c & 0xff);
                if ($c <= 0xff) {
                    return $v;
                }
            }
            return null;
        };
        $result = [];
        while ($start !== null && strcmp($start, $end) <= 0 && count($result) < 64) {
            $prefix = $bits;
            for ($p = 0; $p <= $bits; $p++) {
                $hm = $hostmask($p);
                if (($start & $hm) === str_repeat("\0", $len) && strcmp($start | $hm, $end) <= 0) {
                    $prefix = $p;
                    break;
                }
            }
            $result[] = inet_ntop($start) . '/' . $prefix;
            $last = $start | $hostmask($prefix);
            $start = $last === str_repeat("\xff", $len) ? null : $increment($last);
        }
        return $result;
    }

    /**
     * Split tunnel networks of a tunnel (address objects of type host / network: subnets, ranges, hosts; or
     * typed subnets / addresses), as strongSwan traffic selectors (ranges stay ranges) and as CIDRs (client routes)
     * @return array ['ts' => [inet => [...], inet6 => [...]], 'cidrs' => [inet => [...], inet6 => [...]]]
     */
    public static function splitNetworks($tunnel): array
    {
        $result = ['ts' => ['inet' => [], 'inet6' => []], 'cidrs' => ['inet' => [], 'inet6' => []]];
        $add = function (string $entry) use (&$result) {
            $entry = str_replace(' ', '', trim($entry));
            if ($entry === '') {
                return;
            }
            if (strpos($entry, '-') !== false) {
                $b = self::poolBounds($entry);
                if ($b === null) {
                    return;
                }
                $fam = Util::isIpv6Address($b[0]) ? 'inet6' : 'inet';
                $result['ts'][$fam][] = $b[0] . '-' . $b[1];
                $cidrs = self::rangeToCidrs($b[0], $b[1]);
            } elseif (Util::isSubnet($entry)) {
                $cidrs = self::poolCidrs($entry);
                $fam = Util::isIpv6Address(explode('/', $entry)[0]) ? 'inet6' : 'inet';
                $result['ts'][$fam][] = $cidrs[0];
            } elseif (Util::isIpAddress($entry)) {
                $fam = Util::isIpv6Address($entry) ? 'inet6' : 'inet';
                $cidrs = [$entry . ($fam === 'inet6' ? '/128' : '/32')];
                $result['ts'][$fam][] = $cidrs[0];
            } else {
                return;
            }
            foreach ($cidrs as $c) {
                $result['cidrs'][$fam][] = $c;
            }
        };
        $aliases = null;
        foreach (array_filter(array_map('trim', explode(',', (string)$tunnel->split_networks))) as $item) {
            if (strpos($item, '/') !== false || strpos($item, '-') !== false && Util::isIpAddress(explode('-', $item)[0]) ||
                Util::isIpAddress($item)) {
                $add($item);
                continue;
            }
            if ($aliases === null) {
                $aliases = [];
                foreach (Config::getInstance()->object()->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
                    $aliases[(string)$alias->name] = $alias;
                }
            }
            $alias = $aliases[$item] ?? null;
            if ($alias === null || !in_array((string)$alias->type, ['host', 'network'], true)) {
                continue;
            }
            foreach (preg_split('/[\s,]+/', (string)$alias->content, -1, PREG_SPLIT_NO_EMPTY) as $entry) {
                $add($entry);
            }
        }
        foreach (['ts', 'cidrs'] as $k) {
            foreach (['inet', 'inet6'] as $fam) {
                $result[$k][$fam] = array_values(array_unique($result[$k][$fam]));
            }
        }
        return $result;
    }

    /**
     * Address of this firewall the clients use as DNS server ("This Firewall"): the static address of an internal
     * interface (no gateway), preferring one inside the split tunnel networks
     * @return string|null
     */
    public static function firewallAddress($tunnel, string $family): ?string
    {
        $cfg = Config::getInstance()->object();
        $split = !empty((string)$tunnel->split_tunnel) ? self::splitNetworks($tunnel)['cidrs'][$family] : [];
        $candidates = [];
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            $dev = (string)$node->if;
            if (empty((string)$node->enable) || $dev === '' || $dev === 'lo0' || str_starts_with($dev, PolicyVpn::DEVICE_PREFIX) ||
                (string)$node->gateway !== '' || (string)$node->gatewayv6 !== '' || $dev === 'enc0') {
                continue;
            }
            $addr = Vti::interfaceAddress($ifkey, $family);
            if ($addr === null) {
                continue;
            }
            foreach ($split as $net) {
                if (Util::isIPInCIDR($addr, $net)) {
                    return $addr;
                }
            }
            $candidates[] = $addr;
        }
        return $candidates[0] ?? null;
    }

    /**
     * @return array DNS servers handed to the clients, per family
     */
    public static function dnsServers($tunnel): array
    {
        $result = ['inet' => [], 'inet6' => []];
        $mode = (string)$tunnel->dns_mode;
        if ($mode === 'firewall') {
            foreach (['inet' => 'pool4', 'inet6' => 'pool6'] as $fam => $pool) {
                if (trim((string)$tunnel->$pool) !== '' && ($a = self::firewallAddress($tunnel, $fam)) !== null) {
                    $result[$fam][] = $a;
                }
            }
            if (empty($result['inet']) && empty($result['inet6']) && ($a = self::firewallAddress($tunnel, 'inet')) !== null) {
                $result['inet'][] = $a;
            }
        } elseif ($mode === 'specify') {
            foreach (array_filter(array_map('trim', preg_split('/[\s,]+/', (string)$tunnel->dns_servers))) as $a) {
                if (Util::isIpAddress($a)) {
                    $result[Util::isIpv6Address($a) ? 'inet6' : 'inet'][] = $a;
                }
            }
        }
        return $result;
    }

    /**
     * @return array local traffic selectors of the tunnel's child: split networks (+ the firewall's DNS address) or
     *               everything, for the families that have a client address range
     */
    public static function localTs($tunnel): array
    {
        $fams = [];
        $on = SwanctlConfig::families();
        foreach (['inet' => 'pool4', 'inet6' => 'pool6'] as $fam => $pool) {
            /* IP versions (System > Settings): a turned off version is not negotiated */
            if ($on[$fam] && (trim((string)$tunnel->$pool) !== '' || empty((string)$tunnel->mode_cfg))) {
                $fams[] = $fam;
            }
        }
        if (empty($fams)) {
            $fams = [$on['inet'] ? 'inet' : 'inet6'];
        }
        $result = [];
        /*
         * Like the reference's dial-up phase 2 (0.0.0.0/0): clients propose everything (the reference vendor's client,
         * Windows, Apple) and some reject narrowed selectors (IKEv1 can not narrow at all; the reference vendor's IKEv2
         * client stops after a narrowed IKE_AUTH response, lab 2026-11-30), so the child takes everything and the split
         * networks go to the clients as mode config attributes (INTERNAL_IP4/6_SUBNET, Unity split include); the
         * firewall policies of the tunnel interface decide what passes. Clients that ask for less still get less.
         */
        if (true) {
            foreach ($fams as $fam) {
                $result[] = $fam === 'inet' ? '0.0.0.0/0' : '::/0';
            }
            return $result;
        }
        $split = self::splitNetworks($tunnel)['ts'];
        $dns = (string)$tunnel->dns_mode === 'firewall' ? self::dnsServers($tunnel) : ['inet' => [], 'inet6' => []];
        $outer = Vti::localAddress($tunnel);
        $outer = $outer !== null && Util::isIpAddress($outer) ? $outer : null;
        foreach ($fams as $fam) {
            foreach ($split[$fam] as $ts) {
                $result[] = $ts;
            }
            foreach ($dns[$fam] as $a) {
                /* never the gateway's own outer address: clients would send IKE / ESP into the tunnel */
                if ($outer !== null && inet_pton($outer) === inet_pton($a)) {
                    continue;
                }
                $result[] = $a . ($fam === 'inet6' ? '/128' : '/32');
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @return object|null the tunnel's user group node (PolicyUser)
     */
    public static function group($tunnel)
    {
        $name = trim((string)$tunnel->user_group);
        if ($name === '' || !class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            return null;
        }
        return (new \OPNsense\PolicyUser\PolicyUser())->getGroupByName($name);
    }

    /**
     * @return bool users sign in (EAP for IKEv2, XAuth for IKEv1)
     */
    public static function hasUsers($tunnel): bool
    {
        return (string)$tunnel->ike_version === '2' ? !empty((string)$tunnel->eap) : (string)$tunnel->xauth !== 'disable';
    }

    /**
     * RADIUS rows of the tunnel's user group: [server name => [Class values]] ([] = every user of the server)
     */
    public static function radiusRows($tunnel): array
    {
        $group = self::group($tunnel);
        if ($group === null) {
            return [];
        }
        $servers = \OPNsense\PolicyUser\Servers::all();
        $result = [];
        $any = [];
        foreach (\OPNsense\PolicyUser\PolicyUser::parseRemote((string)$group->remote) as [$server, $filter]) {
            if (($servers[$server]['type'] ?? '') !== 'radius') {
                continue;
            }
            $result[$server] = $result[$server] ?? [];
            if ($filter === '') {
                $any[$server] = true;
            } else {
                $result[$server][] = $filter;
            }
        }
        foreach (array_keys($any) as $server) {
            $result[$server] = [];
        }
        return $result;
    }

    /**
     * IKEv2 EAP backend: "radius" (eap-radius relays to the RADIUS servers of the group's rows), else "local"
     * (EAP-MSCHAPv2 against the NT hashes of local users)
     */
    public static function eapBackend($tunnel): string
    {
        return !empty(self::radiusRows($tunnel)) ? 'radius' : 'local';
    }

    /**
     * Class values a RADIUS user must have (strongSwan remote.groups with eap-radius class_group), empty: any user
     */
    public static function radiusClasses($tunnel): array
    {
        $classes = [];
        foreach (self::radiusRows($tunnel) as $filters) {
            if (empty($filters)) {
                return [];
            }
            $classes = array_merge($classes, $filters);
        }
        return array_values(array_unique($classes));
    }

    /**
     * eap-radius servers of all enabled IKEv2 EAP dial-up tunnels relaying to RADIUS (stock authentication servers)
     * @return array name => [address, secret, auth_port, timeout]
     */
    public static function radiusServers(PolicyVpn $mdl): array
    {
        $result = [];
        $all = class_exists('OPNsense\\PolicyUser\\Servers') ? \OPNsense\PolicyUser\Servers::all() : [];
        foreach (self::tunnels($mdl) as [$uuid, $tunnel]) {
            if ((string)$tunnel->ike_version !== '2' || empty((string)$tunnel->eap)) {
                continue;
            }
            foreach (array_keys(self::radiusRows($tunnel)) as $server) {
                $p = $all[$server] ?? null;
                if ($p === null || ($p['host'] ?? '') === '' || ($p['radius_secret'] ?? '') === '') {
                    continue;
                }
                $result[$server] = [
                    'address' => $p['host'],
                    'secret' => $p['radius_secret'],
                    'auth_port' => ctype_digit((string)($p['radius_auth_port'] ?? '')) ? $p['radius_auth_port'] : '1812',
                    'timeout' => ctype_digit((string)($p['radius_timeout'] ?? '')) ? $p['radius_timeout'] : '5',
                ];
            }
        }
        return $result;
    }

    /**
     * EAP-MSCHAPv2 secrets of local users (NT hash stored when the password was set while the user was in a user
     * group allowing IKEv2 EAP), only users of the groups of IKEv2 EAP tunnels with local sign-in, enabled and
     * not expired. Group membership and the policy check are repeated when the SA comes up (authorize()).
     * @return array user name => NT hash (hex)
     */
    public static function ntSecrets(PolicyVpn $mdl): array
    {
        if (!class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            return [];
        }
        $groups = [];
        foreach (self::tunnels($mdl) as [$uuid, $tunnel]) {
            if ((string)$tunnel->ike_version === '2' && !empty((string)$tunnel->eap) && self::eapBackend($tunnel) === 'local') {
                $groups[strtolower(trim((string)$tunnel->user_group))] = true;
            }
        }
        if (empty($groups)) {
            return [];
        }
        $users = new \OPNsense\PolicyUser\PolicyUser();
        $members = [];
        foreach ($users->groups->group->iterateItems() as $group) {
            if (isset($groups[strtolower((string)$group->name)])) {
                foreach (array_filter(explode(',', (string)$group->members)) as $m) {
                    $members[$m] = true;
                }
            }
        }
        $result = [];
        foreach ($users->users->user->iterateItems() as $uuid => $user) {
            $hash = isset($user->nt_hash) ? (string)$user->nt_hash : '';
            if (!isset($members[$uuid]) || (string)$user->type !== 'local' || (string)$user->enabled !== '1' ||
                !preg_match('/^[0-9a-f]{32}$/i', $hash) || \OPNsense\PolicyUser\Authenticator::expired($user)) {
                continue;
            }
            $result[(string)$user->name] = strtolower($hash);
        }
        return $result;
    }

    /**
     * NT hash (MD4 of the UTF-16LE password) for EAP-MSCHAPv2
     */
    public static function ntHash(string $password): string
    {
        return bin2hex(hash('md4', mb_convert_encoding($password, 'UTF-16LE', 'UTF-8'), true));
    }

    /**
     * @param object $mdl PolicyUser model
     * @param string|null $uuid user
     * @return bool the user is in a user group allowing IKEv2 EAP (vpn_eap)
     */
    public static function eapAllowed($mdl, ?string $uuid): bool
    {
        if ($uuid === null || $uuid === '') {
            return false;
        }
        foreach ($mdl->groups->group->iterateItems() as $group) {
            if (!empty((string)$group->vpn_eap) && in_array($uuid, explode(',', (string)$group->members), true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Local users that are in a user group allowing IKEv2 EAP but have no NT hash yet (password set before the group
     * allowed it, or before they became a member): they can not sign in with EAP-MSCHAPv2 until the password is set
     * again or they sign in once with it elsewhere (Authenticator stores the hash then).
     * @param object $mdl PolicyUser model
     * @param string|null $groupUuid only members of this group (null: all groups allowing EAP)
     * @return array user uuid => name
     */
    public static function eapMissing($mdl, ?string $groupUuid = null): array
    {
        $members = [];
        foreach ($mdl->groups->group->iterateItems() as $uuid => $group) {
            if (empty((string)$group->vpn_eap) || ($groupUuid !== null && $uuid !== $groupUuid)) {
                continue;
            }
            foreach (array_filter(explode(',', (string)$group->members)) as $m) {
                $members[$m] = true;
            }
        }
        $result = [];
        foreach ($mdl->users->user->iterateItems() as $uuid => $user) {
            if (
                isset($members[$uuid]) && (string)$user->type === 'local' && (string)$user->guest_group === '' &&
                (string)$user->nt_hash === ''
            ) {
                $result[$uuid] = (string)$user->name;
            }
        }
        uasort($result, 'strnatcasecmp');
        return $result;
    }

    /**
     * NT hashes are kept only for users in a group allowing IKEv2 EAP (a group that stops allowing it, or a removed
     * member, loses them; they come back when the password is set again or the user next signs in with it)
     */
    public static function pruneNtHashes($mdl): void
    {
        foreach ($mdl->users->user->iterateItems() as $uuid => $user) {
            if ((string)$user->nt_hash !== '' && !self::eapAllowed($mdl, $uuid)) {
                $user->nt_hash = '';
            }
        }
    }

    /**
     * EAP secrets follow user / group changes without touching connections (configd policy_vpn creds), only while
     * dial-up tunnels exist
     */
    public static function reloadCredentials(): void
    {
        if (!empty(self::tunnels())) {
            (new \OPNsense\Core\Backend())->configdRun('policy_vpn creds', true);
        }
    }

    /**
     * Name of the "Firewall Users" authentication server when an enabled IKEv1 dial-up tunnel uses XAuth (PAM
     * sign-ins of the stock service "ipsec" then go there, see Auth\Services\IPsec), else null
     */
    public static function xauthServer(): ?string
    {
        $active = false;
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyVpn/tunnels/tunnel') ?: [] as $node) {
            $active = $active || ((string)$node->type === 'dialup' && (string)$node->enabled === '1' &&
                (string)$node->ike_version === '1' && (string)$node->xauth !== 'disable');
        }
        if (!$active) {
            return null;
        }
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $srv) {
            if ((string)$srv->type === 'policyuser') {
                return (string)$srv->name;
            }
        }
        return null;
    }

    /**
     * Password check of an XAuth user (PAM, the tunnel is not known there): the user must be in the user group of
     * one of the IKEv1 XAuth dial-up tunnels and admitted by a policy of that tunnel's interface; the result is kept
     * for authorize() when the SA comes up (which repeats the check for the actual tunnel).
     * @return array ['ok', 'user', 'groups', 'method', 'server', 'reason']
     */
    public static function xauthAuthenticate(string $username, string $password): array
    {
        $result = ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '', 'reason' => 'no XAuth tunnel'];
        $mdl = new PolicyVpn();
        $reasons = [];
        foreach (self::tunnels($mdl) as $name => [$uuid, $tunnel]) {
            if ((string)$tunnel->ike_version !== '1' || (string)$tunnel->xauth === 'disable') {
                continue;
            }
            $res = self::checkPassword($tunnel, $username, $password);
            if (!$res['ok']) {
                $reasons[] = $name . ': ' . $res['reason'];
                continue;
            }
            if (!self::policyAllows(self::PREFIX . $name, $res['user'], $res['groups'])) {
                $reasons[] = sprintf('%s: no enabled firewall policy from interface %s admits user %s (groups: %s)', $name, $name,
                    $username, implode(', ', $res['groups']) ?: 'none');
                continue;
            }
            self::remember($username, ['user' => $res['user'], 'groups' => $res['groups'], 'method' => $res['method'],
                'server' => $res['server'], 'tunnel' => $name, 'time' => time()]);
            return $res;
        }
        $result['reason'] = implode('; ', $reasons) ?: $result['reason'];
        return $result;
    }

    /**
     * Password check against the tunnel's user group (as the OpenVPN remote access, PolicyOvpn\Session): a user record
     * is checked as usual and must end up in the group; other names only against the group's LDAP / RADIUS rows.
     */
    private static function checkPassword($tunnel, string $username, string $password): array
    {
        $name = trim((string)$tunnel->user_group);
        $mdl = new \OPNsense\PolicyUser\PolicyUser();
        $group = $name !== '' ? $mdl->getGroupByName($name) : null;
        if ($group === null) {
            return ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '',
                'reason' => sprintf('tunnel %s has no valid user group', (string)$tunnel->name)];
        }
        $auth = new \OPNsense\PolicyUser\Authenticator();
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
     * Enabled ACCEPT policies with the interface as incoming interface admit the user: a source with the user or one
     * of its groups, or a source without users (address-only: every user)
     */
    public static function policyAllows(string $ifkey, string $user, array $groups): bool
    {
        $have = array_map('strtolower', $groups);
        foreach (Config::getInstance()->object()->xpath('//OPNsense/Policy/Policy/policies/policy') ?: [] as $pol) {
            if ((string)$pol->enabled !== '1' || (string)$pol->action !== 'accept') {
                continue;
            }
            $src = array_filter(explode(',', (string)$pol->srcintf));
            if (!in_array($ifkey, $src, true) && !in_array('any', $src, true)) {
                continue;
            }
            $entries = array_values(array_filter(array_map('trim', explode(',', (string)$pol->source_users))));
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
     * Authorization of a client whose SA came up (scripts/policy_vpn/dialup.py, updown):
     * @param string $name tunnel name
     * @param string $user EAP / XAuth identity ('' for certificate / PSK-only clients)
     * @return array ['ok', 'user', 'groups', 'method' (XAuth | EAP | Certificate | PSK), 'server', 'reason']
     */
    public static function authorize(string $name, string $user): array
    {
        $mdl = new PolicyVpn();
        $found = self::tunnels($mdl)[$name] ?? null;
        if ($found === null) {
            return ['ok' => false, 'reason' => 'unknown or disabled dial-up tunnel ' . $name];
        }
        $tunnel = $found[1];
        $v2 = (string)$tunnel->ike_version === '2';
        if (!self::hasUsers($tunnel)) {
            /* certificate / pre-shared key clients without user sign-in: the tunnel itself admits them */
            return ['ok' => true, 'user' => '', 'groups' => [], 'server' => '',
                'method' => (string)$tunnel->auth_method === 'psk' ? 'PSK' : 'Certificate', 'reason' => ''];
        }
        /* "DOMAIN\user" and "user@realm" as sent by clients: the name the user store and policies know */
        $plain = preg_replace('/^[^\\\\]+\\\\/', '', $user);
        $groupName = trim((string)$tunnel->user_group);
        $res = ['ok' => false, 'user' => $plain, 'groups' => [], 'server' => '', 'method' => $v2 ? 'EAP' : 'XAuth', 'reason' => ''];
        if (!$v2) {
            $s = self::remembered($user);
            if (empty($s) || ($s['time'] ?? 0) < time() - 600) {
                $res['reason'] = 'no recent XAuth sign-in of ' . $user;
                return $res;
            }
            $res['user'] = $s['user'] ?? $user;
            $res['groups'] = $s['groups'] ?? [];
            $res['server'] = ($s['server'] ?? '') !== '' ? $s['server'] : 'Local';
        } elseif (self::eapBackend($tunnel) === 'radius') {
            /* the RADIUS server checked the password; eap-radius admitted only the Class values of the group rows */
            $rows = self::radiusRows($tunnel);
            $server = array_key_first($rows);
            $classes = array_values(array_unique(array_merge(...array_values($rows ?: [[]]))));
            $auth = new \OPNsense\PolicyUser\Authenticator();
            $groups = [];
            foreach (array_keys($rows) as $srv) {
                $groups = array_merge($groups, $auth->groupsOf(null, $srv, $classes));
            }
            $res['groups'] = array_values(array_unique($groups));
            $res['server'] = count($rows) === 1 ? $server : implode(' / ', array_keys($rows));
        } else {
            $users = new \OPNsense\PolicyUser\PolicyUser();
            $node = $users->getUserByName($plain);
            if ($node === null || (string)$node->enabled !== '1' || \OPNsense\PolicyUser\Authenticator::expired($node)) {
                $res['reason'] = 'unknown, disabled or expired user ' . $plain;
                return $res;
            }
            $res['user'] = (string)$node->name;
            $res['groups'] = (new \OPNsense\PolicyUser\Authenticator())->groupsOf($node->getAttributes()['uuid'], '', []);
            $res['server'] = 'Local';
        }
        if (!in_array(strtolower($groupName), array_map('strtolower', $res['groups']), true)) {
            $res['reason'] = sprintf('user %s is not in user group %s (groups: %s)', $res['user'], $groupName, implode(', ', $res['groups']) ?: 'none');
            return $res;
        }
        if (!self::policyAllows(self::PREFIX . $name, $res['user'], $res['groups'])) {
            $res['reason'] = sprintf('no enabled firewall policy from interface %s admits user %s (groups: %s)', $name, $res['user'],
                implode(', ', $res['groups']) ?: 'none');
            return $res;
        }
        $res['ok'] = true;
        return $res;
    }

    private static function sessionFile(string $user): string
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

    private static function remembered(string $user): array
    {
        $file = self::sessionFile($user);
        return is_file($file) ? (json_decode((string)file_get_contents($file), true) ?: []) : [];
    }
}
