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

/**
 * strongSwan configuration of the IPsec tunnels: /usr/local/etc/swanctl/conf.d/ospolicy.conf (included by the stock
 * swanctl.conf). Connection name = tunnel name, child name = selector name.
 *
 * Mapping of the reference settings:
 *   - route-based: every child carries the tunnel interface's reqid and installs no policies of its own
 *     ("policies = no"); if_ipsec holds the 0.0.0.0/0 policies of the reqid, routes decide what enters the tunnel
 *   - DPD on idle / on demand: strongSwan only has periodic liveness checks, dpd_delay = retry interval (on demand
 *     checks the same way); retry count x interval is the IKEv1 dpd_timeout; IKEv2 uses the global retransmission
 *     timers, derived from the tunnels in globalSettings()
 *   - IKEv1 mode: aggressive = yes for Aggressive, else Main (ID protection)
 *   - auto-negotiate on: start_action trap|start (also re-negotiated on traffic after a failed attempt), otherwise
 *     trap (negotiated on the first packet)
 *   - auto-negotiate / autokey keep alive: close_action start (re-established when the peer closes it), else trap
 *   - key lifetime in kilobytes: life_bytes, rekey at 90 %
 */
class SwanctlConfig
{
    const FILE = '/usr/local/etc/swanctl/conf.d/ospolicy.conf';
    /* global charon settings (stock include directory of strongswan.conf), see globalSettings() */
    const SETTINGS = '/usr/local/etc/strongswan.opnsense.d/ospolicy.conf';
    const UPDOWN = '/usr/local/opnsense/scripts/policy_vpn/updown.sh';
    const CERT_PREFIX = 'ospolicy-';

    /**
     * @param PolicyVpn $mdl
     * @return array ['text' => file content, 'conns' => [name => sha1 of the connection], 'certs' => [refid, ...]]
     */
    public static function render(PolicyVpn $mdl): array
    {
        $conns = [];
        $secrets = [];
        $hashes = [];
        $certs = [];
        $pools = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $dialup = (string)$tunnel->type === 'dialup';
            if (empty((string)$tunnel->enabled) || ((string)$tunnel->reqid === '' && !$dialup)) {
                continue;
            }
            $name = (string)$tunnel->name;
            if ($dialup) {
                foreach (self::dialupPools($tunnel) as $pname => $pool) {
                    $pools[$pname] = $pool;
                }
            }
            $conn = $dialup ? self::dialupConnection($mdl, $uuid, $tunnel) : self::connection($mdl, $uuid, $tunnel);
            if ($conn === null) {
                continue;
            }
            $conns[$name] = $conn;
            if ((string)$tunnel->auth_method === 'psk') {
                $secret = ['secret' => self::quote($tunnel->psk->getValue())];
                $ids = self::secretIds($tunnel);
                foreach ($ids as $i => $id) {
                    $secret['id-' . ($i + 1)] = self::quote($id);
                }
                $secrets['ike-' . $name] = $secret;
            } else {
                $certs[] = (string)$tunnel->certificate;
            }
            $hashes[$name] = sha1(json_encode([$conn, $secrets['ike-' . $name] ?? null, $dialup ? self::dialupPools($tunnel) : null]));
        }
        /* EAP-MSCHAPv2 users of the dial-up tunnels (NT hashes; not part of the tunnel hashes: a password change
           reloads the credentials only, connected users stay) */
        foreach (Dialup::ntSecrets($mdl) as $user => $hash) {
            $secrets['ntlm-' . substr(sha1($user), 0, 16)] = ['id' => self::quote($user), 'secret' => '0x' . $hash];
        }
        $tree = [];
        if (!empty($conns)) {
            $tree['connections'] = $conns;
        }
        if (!empty($pools)) {
            $tree['pools'] = $pools;
        }
        if (!empty($secrets)) {
            $tree['secrets'] = $secrets;
        }
        $text = "# Generated by the IPsec tunnels page (VPN > IPsec Tunnels). Do not edit.\n" . self::format($tree);
        return ['text' => $text, 'conns' => $hashes, 'certs' => array_values(array_unique($certs))];
    }

    /**
     * @return array|null connection section
     */
    private static function connection(PolicyVpn $mdl, string $uuid, $tunnel): ?array
    {
        $v2 = (string)$tunnel->ike_version === '2';
        $local = Vti::localAddress($tunnel);
        $remote = (string)$tunnel->type === 'static' ? trim((string)$tunnel->remote_gateway) : trim((string)$tunnel->remote_fqdn);
        $keylife = (int)(string)$tunnel->keylife;
        $conn = [
            'version' => $v2 ? '2' : '1',
            'local_addrs' => $local ?? '%any',
            'remote_addrs' => $remote,
            'proposals' => Algorithms::ikeProposals((string)$tunnel->proposals, (string)$tunnel->dh_groups, $v2 ? (string)$tunnel->pq_ke : 'off'),
            'rekey_time' => !empty((string)$tunnel->rekey) && empty((string)$tunnel->reauth) ? $keylife . 's' : '0s',
            'reauth_time' => !empty((string)$tunnel->reauth) ? $keylife . 's' : '0s',
            'over_time' => max(60, (int)($keylife / 10)) . 's',
            'fragmentation' => !empty((string)$tunnel->fragmentation) ? 'yes' : 'no',
            'keyingtries' => '0',
            'unique' => 'replace',
        ];
        if ($conn['proposals'] === '') {
            return null;
        }
        if ($v2) {
            $conn['mobike'] = !empty((string)$tunnel->mobike) ? 'yes' : 'no';
        } elseif ((string)$tunnel->ike_mode === 'aggressive') {
            $conn['aggressive'] = 'yes';
        }
        if ((string)$tunnel->nat_traversal === 'forced') {
            $conn['encap'] = 'yes';
        }
        $dpd = (string)$tunnel->dpd;
        if ($dpd !== 'disable') {
            $interval = (int)(string)$tunnel->dpd_retryinterval;
            $conn['dpd_delay'] = $interval . 's';
            if (!$v2) {
                $conn['dpd_timeout'] = ($interval * (int)(string)$tunnel->dpd_retrycount) . 's';
            }
        }
        $localAuth = ['auth' => (string)$tunnel->auth_method === 'psk' ? 'psk' : 'pubkey'];
        $remoteAuth = ['auth' => $localAuth['auth']];
        if (trim((string)$tunnel->local_id) !== '') {
            $localAuth['id'] = self::quote(trim((string)$tunnel->local_id));
        }
        $remoteAuth['id'] = trim((string)$tunnel->peer_id) !== '' ? self::quote(self::peerId($tunnel)) : '%any';
        if ($localAuth['auth'] === 'pubkey') {
            $localAuth['certs'] = self::CERT_PREFIX . (string)$tunnel->certificate . '.crt';
            $remoteAuth['cacerts'] = (string)$tunnel->peer_ca . '.crt';
        }
        $conn['local'] = $localAuth;
        $conn['remote'] = $remoteAuth;

        /*
         * All selectors of a tunnel become ONE child (traffic selector lists), named after the first selector: the
         * tunnel interface (if_ipsec) sends everything through the newest SA of its reqid, so a second child SA of
         * the same reqid (e.g. an IPv6 selector next to the IPv4 one) would receive the other selector's traffic and
         * the peer drops it. The advanced phase 2 settings of the first selector apply (the model keeps them equal).
         */
        $children = [];
        $lts = [];
        $rts = [];
        foreach ($mdl->selectorsOf($uuid) as $sel) {
            /* IP versions (System > Settings): selectors of a turned off version are not negotiated */
            if (!self::familyOn((string)$sel->local) || !self::familyOn((string)$sel->remote)) {
                continue;
            }
            $lts[] = self::ts((string)$sel->local, (int)(string)$sel->protocol, (int)(string)$sel->local_port);
            $rts[] = self::ts((string)$sel->remote, (int)(string)$sel->protocol, (int)(string)$sel->remote_port);
            if (!empty($children)) {
                continue;
            }
            $child = [
                'local_ts' => self::ts((string)$sel->local, (int)(string)$sel->protocol, (int)(string)$sel->local_port),
                'remote_ts' => self::ts((string)$sel->remote, (int)(string)$sel->protocol, (int)(string)$sel->remote_port),
                'esp_proposals' => Algorithms::espProposals((string)$sel->proposals, !empty((string)$sel->pfs), (string)$sel->dh_groups, $v2 ? (string)$sel->pq_ke : 'off'),
                'mode' => 'tunnel',
                'reqid' => (string)$tunnel->reqid,
                'policies' => 'no',
                /* auto-negotiate: start now and keep the trap, so traffic brings it up again when an initiation failed
                   for good (e.g. no proposal chosen while the peer was being reconfigured) */
                'start_action' => !empty((string)$sel->auto_negotiate) ? 'trap|start' : 'trap',
                /* auto-negotiate / autokey keep alive: re-established when the peer closes it */
                'close_action' => !empty((string)$sel->keepalive) || !empty((string)$sel->auto_negotiate) ? 'start' : 'trap',
                'dpd_action' => $dpd !== 'disable' ? 'restart' : 'clear',
                /* "Add route" as on the reference: only dial-up tunnels get routes to their clients automatically;
                   site to site tunnels (static / dynamic DNS) are routed with static routes the admin adds */
                'updown' => self::UPDOWN . ' ' . ((string)$tunnel->type === 'dialup' && !empty((string)$tunnel->add_route) ? '1' : '0'),
            ];
            if (empty((string)$sel->replay)) {
                $child['replay_window'] = '0';
            }
            $type = (string)$sel->keylife_type;
            if ($type === 'seconds' || $type === 'both') {
                $life = (int)(string)$sel->keylife_seconds;
                $child['life_time'] = $life . 's';
                $child['rekey_time'] = (int)($life * 0.9) . 's';
            } else {
                $child['rekey_time'] = '0s';
            }
            if ($type === 'kbytes' || $type === 'both') {
                $bytes = (int)(string)$sel->keylife_kbytes * 1024;
                $child['life_bytes'] = (string)$bytes;
                $child['rekey_bytes'] = (string)(int)($bytes * 0.9);
            }
            if ($child['esp_proposals'] === '') {
                continue;
            }
            $children[(string)$sel->name] = $child;
        }
        if (empty($children)) {
            return null;
        }
        $first = array_key_first($children);
        $children[$first]['local_ts'] = implode(',', array_values(array_unique($lts)));
        $children[$first]['remote_ts'] = implode(',', array_values(array_unique($rts)));
        $conn['children'] = $children;
        return $conn;
    }

    /**
     * strongSwan pools of a dial-up tunnel (mode config): "<tunnel>-v4" / "<tunnel>-v6" with the client address
     * range, DNS servers and the split networks (IKEv2 INTERNAL_IP4/6_SUBNET; IKEv1 Cisco Unity split include)
     * @return array pool name => settings
     */
    public static function dialupPools($tunnel): array
    {
        if (empty((string)$tunnel->mode_cfg)) {
            return [];
        }
        $result = [];
        $dns = Dialup::dnsServers($tunnel);
        $split = !empty((string)$tunnel->split_tunnel) ? Dialup::splitNetworks($tunnel)['cidrs'] : ['inet' => [], 'inet6' => []];
        $v1 = (string)$tunnel->ike_version === '1';
        $have = ['inet' => trim((string)$tunnel->pool4) !== '', 'inet6' => trim((string)$tunnel->pool6) !== ''];
        foreach (['inet' => ['pool4', 'v4'], 'inet6' => ['pool6', 'v6']] as $fam => [$field, $suffix]) {
            /* IP versions (System > Settings): no client addresses of a turned off version */
            if (!$have[$fam] || !self::families()[$fam]) {
                continue;
            }
            $b = Dialup::poolBounds((string)$tunnel->$field);
            if ($b === null) {
                continue;
            }
            $addrs = str_replace(' ', '', trim((string)$tunnel->$field));
            $pool = ['addrs' => strpos($addrs, '/') !== false ? $addrs : $b[0] . '-' . $b[1]];
            /* attributes of the pool's own family only: a client without an address of the other family can not use
               its DNS servers or networks (and some clients stop at attributes of a family they did not ask for) */
            $servers = $dns[$fam];
            if (!empty($servers)) {
                $pool['dns'] = implode(',', $servers);
            }
            $nets = $split[$fam];
            if (!empty($nets)) {
                /* INTERNAL_IP4/6_SUBNET (IKEv2, and IKEv1 mode config clients that read it); IKEv1 also as Cisco Unity
                   split include */
                $pool['subnet'] = implode(',', $nets);
                if ($v1) {
                    $pool['split_include'] = implode(',', $nets);
                }
            }
            $result[(string)$tunnel->name . '-' . $suffix] = $pool;
        }
        return $result;
    }

    /**
     * Dial-up (remote access) connection, see Dialup: any peer, client addresses from the tunnel's pools, policy-based
     * child (remote_ts = dynamic) with the split networks (or everything) as local traffic selectors.
     * Authentication: the firewall with its pre-shared key or certificate; the users with
     *   IKEv2 EAP: eap-mschapv2 (local users, NT hash secrets) or eap-radius (the user group's RADIUS rows; their
     *              Class values as required groups), EAP identity requested or the IKEv2 IDi used
     *   IKEv2 without EAP: the client's pre-shared key or certificate (issued by the peer CA)
     *   IKEv1: pre-shared key / certificate, then XAuth through PAM (Firewall Users, the tunnel's user group)
     * @return array|null connection section
     */
    private static function dialupConnection(PolicyVpn $mdl, string $uuid, $tunnel): ?array
    {
        $v2 = (string)$tunnel->ike_version === '2';
        $keylife = (int)(string)$tunnel->keylife;
        $local = Vti::localAddress($tunnel);
        $conn = [
            'version' => $v2 ? '2' : '1',
            'local_addrs' => $local ?? '%any',
            'remote_addrs' => '%any',
            'proposals' => Algorithms::ikeProposals((string)$tunnel->proposals, (string)$tunnel->dh_groups, $v2 ? (string)$tunnel->pq_ke : 'off'),
            'rekey_time' => !empty((string)$tunnel->rekey) && empty((string)$tunnel->reauth) ? $keylife . 's' : '0s',
            'reauth_time' => !empty((string)$tunnel->reauth) ? $keylife . 's' : '0s',
            'over_time' => max(60, (int)($keylife / 10)) . 's',
            'fragmentation' => !empty((string)$tunnel->fragmentation) ? 'yes' : 'no',
            /* one connection per user (the EAP / XAuth identity): a new sign-in replaces the old one */
            'unique' => Dialup::hasUsers($tunnel) ? 'replace' : 'never',
        ];
        if ($conn['proposals'] === '') {
            return null;
        }
        $pools = array_keys(self::dialupPools($tunnel));
        if (!empty($pools)) {
            $conn['pools'] = implode(',', $pools);
        }
        if ($v2) {
            $conn['mobike'] = !empty((string)$tunnel->mobike) ? 'yes' : 'no';
        } elseif ((string)$tunnel->ike_mode === 'aggressive') {
            $conn['aggressive'] = 'yes';
        }
        if ((string)$tunnel->nat_traversal === 'forced') {
            $conn['encap'] = 'yes';
        }
        if ((string)$tunnel->dpd !== 'disable') {
            $interval = (int)(string)$tunnel->dpd_retryinterval;
            $conn['dpd_delay'] = $interval . 's';
            if (!$v2) {
                $conn['dpd_timeout'] = ($interval * (int)(string)$tunnel->dpd_retrycount) . 's';
            }
        }
        $psk = (string)$tunnel->auth_method === 'psk';
        $localAuth = ['auth' => $psk ? 'psk' : 'pubkey'];
        if (trim((string)$tunnel->local_id) !== '') {
            $localAuth['id'] = self::quote(trim((string)$tunnel->local_id));
        }
        if (!$psk) {
            $localAuth['certs'] = self::CERT_PREFIX . (string)$tunnel->certificate . '.crt';
        }
        $peerId = trim((string)$tunnel->peer_id) !== '' ? self::quote(self::peerId($tunnel)) : '%any';
        $conn['local'] = $localAuth;
        /* no certificate on either side (pre-shared key gateway, users with EAP / XAuth or the key): no certificate
           requests (some clients stop at a CERTREQ they can not answer) */
        if ($psk) {
            $conn['send_certreq'] = 'no';
        }
        if ($v2 && !empty((string)$tunnel->eap)) {
            $radius = Dialup::eapBackend($tunnel) === 'radius';
            $remote = ['auth' => $radius ? 'eap-radius' : 'eap-mschapv2', 'id' => $peerId];
            if ((string)$tunnel->eap_identity === 'send-request') {
                $remote['eap_id'] = '%any';
            }
            if ($radius && !empty($classes = Dialup::radiusClasses($tunnel))) {
                /* Class values as group names (list without quotes; values with other characters can not be listed) */
                $safe = array_filter($classes, fn($c) => preg_match('/^[A-Za-z0-9_.@-]{1,64}$/', $c));
                if (!empty($safe)) {
                    $remote['groups'] = implode(',', $safe);
                }
            }
            $conn['remote'] = $remote;
        } else {
            $remote = ['auth' => $psk ? 'psk' : 'pubkey', 'id' => $peerId];
            if (!$psk && (string)$tunnel->peer_ca !== '') {
                $remote['cacerts'] = (string)$tunnel->peer_ca . '.crt';
            }
            if (!$v2 && (string)$tunnel->xauth !== 'disable') {
                $conn['remote-1'] = $remote;
                /* strongSwan XAuth is password based (XAuth generic); PAP / CHAP / Auto all ask for user name and password */
                $conn['remote-2'] = ['auth' => 'xauth-pam'];
            } else {
                $conn['remote'] = $remote;
            }
        }

        $sels = $mdl->selectorsOf($uuid);
        $sel = reset($sels);
        if ($sel === false) {
            return null;
        }
        $child = [
            'local_ts' => implode(',', Dialup::localTs($tunnel)),
            'remote_ts' => 'dynamic',
            'esp_proposals' => Algorithms::espProposals((string)$sel->proposals, !empty((string)$sel->pfs), (string)$sel->dh_groups, $v2 ? (string)$sel->pq_ke : 'off'),
            'mode' => 'tunnel',
            'start_action' => 'none',
            'close_action' => 'none',
            'dpd_action' => 'clear',
            /* "Add route" (dial-up only, like the reference): a route to the client's address while it is connected */
            'updown' => self::UPDOWN . ' ' . (!empty((string)$tunnel->add_route) ? '1' : '0') . ' dialup',
        ];
        if ($child['esp_proposals'] === '') {
            return null;
        }
        if (empty((string)$sel->replay)) {
            $child['replay_window'] = '0';
        }
        $type = (string)$sel->keylife_type;
        if ($type === 'seconds' || $type === 'both') {
            $life = (int)(string)$sel->keylife_seconds;
            $child['life_time'] = $life . 's';
            $child['rekey_time'] = (int)($life * 0.9) . 's';
        } else {
            $child['rekey_time'] = '0s';
        }
        if ($type === 'kbytes' || $type === 'both') {
            $bytes = (int)(string)$sel->keylife_kbytes * 1024;
            $child['life_bytes'] = (string)$bytes;
            $child['rekey_bytes'] = (string)(int)($bytes * 0.9);
        }
        $conn['children'] = [(string)$sel->name => $child];
        return $conn;
    }

    /**
     * Global charon settings the enabled tunnels need (written by Apply::writeSettings()).
     * @return array setting (below "charon") => value or nested settings (arrays)
     */
    public static function globalSettings(PolicyVpn $mdl): array
    {
        $result = [];
        $fastest = null;
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if (empty((string)$tunnel->enabled)) {
                continue;
            }
            $v2 = (string)$tunnel->ike_version === '2';
            if (!$v2 && (string)$tunnel->ike_mode === 'aggressive' && (string)$tunnel->auth_method === 'psk') {
                $result['i_dont_care_about_security_and_use_aggressive_mode_psk'] = 'yes';
            }
            if ($v2 && (string)$tunnel->dpd !== 'disable') {
                $count = max(1, (int)(string)$tunnel->dpd_retrycount);
                $interval = min(60, max(2, (int)(string)$tunnel->dpd_retryinterval));
                if ($fastest === null || $count * $interval < $fastest[0] * $fastest[1]) {
                    $fastest = [$count, $interval];
                }
            }
        }
        /* IKEv2 dial-up users relayed to RADIUS (eap-radius): the RADIUS servers of the tunnels' user groups, their
           Class answers as group memberships (remote.groups of the connection) */
        $radius = Dialup::radiusServers($mdl);
        if (!empty($radius)) {
            $servers = [];
            foreach ($radius as $name => $srv) {
                $servers[preg_replace('/[^A-Za-z0-9_-]/', '_', $name)] = [
                    'address' => $srv['address'],
                    'secret' => self::quote($srv['secret']),
                    'auth_port' => $srv['auth_port'],
                ];
            }
            $result['plugins'] = ['eap-radius' => ['class_group' => 'yes', 'eap_start' => 'no', 'servers' => $servers]];
        }
        if ($fastest !== null) {
            /* dead after (tries + 1) x timeout without an answer = retry count x retry interval */
            $result['retransmit_timeout'] = (string)$fastest[1];
            $result['retransmit_base'] = '1';
            $result['retransmit_tries'] = (string)($fastest[0] - 1);
        }
        return $result;
    }

    /**
     * @return array ids of the PSK secret: local id (or address), peer id (or the static remote address)
     */
    private static function secretIds($tunnel): array
    {
        $ids = [];
        $local = trim((string)$tunnel->local_id);
        if ($local === '') {
            $local = (string)(Vti::localAddress($tunnel) ?? '');
        }
        if ($local !== '') {
            $ids[] = $local;
        }
        $peer = trim((string)$tunnel->peer_id) !== '' ? self::peerId($tunnel) : '';
        if ($peer === '' && (string)$tunnel->type === 'static') {
            $peer = trim((string)$tunnel->remote_gateway);
        }
        if ($peer !== '') {
            $ids[] = $peer;
        }
        return $ids;
    }

    /**
     * Accepted peer ID with its IKE ID type in strongSwan's notation (connection remote id and PSK secret ids must
     * agree): "fqdn:", "email:", "keyid:", "asn1dn:" prefixes; IP addresses as they are. Automatic: IP addresses and
     * distinguished names as such; dial-up tunnels take anything else as FQDN (clients like the reference vendor's send
     * "user@name" peer IDs as FQDN, strongSwan would read it as e-mail); site to site tunnels keep strongSwan's parsing.
     * A value with an explicit strongSwan prefix is used as entered.
     */
    public static function peerId($tunnel): string
    {
        $id = trim((string)$tunnel->peer_id);
        if ($id === '' || preg_match('/^(ipv4|ipv6|fqdn|rfc822|email|userfqdn|keyid|asn1dn|asn1gn|%any)[:]/i', $id)) {
            return $id;
        }
        switch ((string)$tunnel->peer_id_type) {
            case 'fqdn':
                return 'fqdn:' . $id;
            case 'email':
                return 'email:' . $id;
            case 'keyid':
                return 'keyid:' . $id;
            case 'dn':
                return 'asn1dn:' . $id;
            case 'ip':
                return $id;
        }
        if (\OPNsense\Firewall\Util::isIpAddress($id) || strpos($id, '=') !== false || (string)$tunnel->type !== 'dialup') {
            return $id;
        }
        return 'fqdn:' . $id;
    }

    /**
     * traffic selector: "10.0.0.0/24", "10.0.0.1-10.0.0.9", with protocol / port "10.0.0.0/24[6/443]"
     */
    /**
     * @return array ['inet' => bool, 'inet6' => bool] IP versions turned on (System > Settings)
     */
    public static function families(): array
    {
        if (!class_exists('OPNsense\\Policy\\IpVersions')) {
            return ['inet' => true, 'inet6' => true];
        }
        $s = \OPNsense\Policy\IpVersions::settings();
        return ['inet' => $s['inet'], 'inet6' => $s['inet6']];
    }

    /**
     * @param string $value traffic selector network(s)
     * @return bool false when it is of a turned off IP version
     */
    private static function familyOn(string $value): bool
    {
        $first = trim(explode(',', $value)[0]);
        $family = class_exists('OPNsense\\Policy\\IpVersions') ? \OPNsense\Policy\IpVersions::familyOf($first) : null;
        return $family === null || self::families()[$family];
    }

    private static function ts(string $value, int $proto, int $port): string
    {
        $value = str_replace(' ', '', trim($value));
        if ($proto > 0) {
            $value .= '[' . $proto . ($port > 0 ? '/' . $port : '') . ']';
        }
        return $value;
    }

    private static function quote(string $value): string
    {
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $value) . '"';
    }

    public static function format(array $tree, int $level = 0): string
    {
        $out = '';
        foreach ($tree as $key => $value) {
            $out .= str_repeat('    ', $level) . $key;
            if (is_array($value)) {
                $out .= " {\n" . self::format($value, $level + 1) . str_repeat('    ', $level) . "}\n";
            } else {
                $out .= ' = ' . $value . "\n";
            }
        }
        return $out;
    }
}
