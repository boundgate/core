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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\PolicyOvpn\Sso;

/**
 * VPN > OpenVPN: instances (role server / client, type remote access / site to site, device TUN / TAP) and client
 * overrides of server instances. Every instance is one managed stock OpenVPN instance with its own assigned interface
 * (library PolicyOvpn\Apply).
 */
class PolicyOvpn extends BaseModel
{
    /* identity store source of OpenVPN users */
    const IDENTITY_SOURCE = 'openvpn';

    /**
     * @return array interface key => [descr, device] usable as listen / outgoing interface
     */
    public static function listenInterfaces(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            $dev = (string)$node->if;
            if (empty((string)$node->enable) || $dev === '' || $dev === 'lo0' || !empty((string)$node->virtual) ||
                str_starts_with($dev, 'ovpn') || $dev === 'enc0') {
                continue;
            }
            $result[$key] = ['descr' => (string)$node->descr ?: strtoupper($key), 'device' => $dev];
        }
        return $result;
    }

    /**
     * Address clients connect to, per listen interface: the host name of an enabled dynamic DNS account of the
     * interface, else its static IPv4 address, else its current IPv4 address (DHCP, PPPoE), else its static or current
     * global IPv6 address.
     * @param array|null $only interface keys to resolve (null: every listen interface)
     * @return array interface key => host name or address ('' when the interface has none)
     */
    public static function interfaceAddresses(?array $only = null): array
    {
        $cfg = Config::getInstance()->object();
        $ddns = [];
        foreach ($cfg->xpath('//OPNsense/DynDNS/accounts/account') ?: [] as $acc) {
            $host = trim(explode(',', (string)$acc->hostnames)[0]);
            $if = (string)$acc->interface;
            if (!empty((string)$acc->enabled) && $host !== '' && $if !== '' && !isset($ddns[$if]) &&
                    strpos($host, '*') === false) {
                $ddns[$if] = $host;
            }
        }
        $ifconfig = null;
        $result = [];
        foreach (self::listenInterfaces() as $key => $info) {
            if ($only !== null && !in_array($key, $only, true)) {
                continue;
            }
            $node = $cfg->interfaces->$key;
            $addr = $ddns[$key] ?? '';
            if ($addr === '' && filter_var((string)$node->ipaddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $addr = (string)$node->ipaddr;
            }
            if ($addr === '') {
                if ($ifconfig === null) {
                    $ifconfig = json_decode((new \OPNsense\Core\Backend())->configdRun('interface list ifconfig'), true) ?? [];
                }
                $live = $ifconfig[$info['device']] ?? [];
                foreach ($live['ipv4'] ?? [] as $a) {
                    if (!empty($a['ipaddr']) && empty($a['vhid'])) {
                        $addr = $a['ipaddr'];
                        break;
                    }
                }
                if ($addr === '' && filter_var((string)$node->ipaddrv6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                    $addr = (string)$node->ipaddrv6;
                }
                foreach ($addr === '' ? ($live['ipv6'] ?? []) : [] as $a) {
                    $ip = $a['ipaddr'] ?? '';
                    if ($ip !== '' && empty($a['link-local']) && empty($a['tentative']) && empty($a['deprecated']) &&
                            stripos($ip, 'fe80:') !== 0 && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                        $addr = $ip;
                        break;
                    }
                }
            }
            $result[$key] = $addr;
        }
        return $result;
    }

    /**
     * Address the clients of a server instance connect to: the configured server address, else the dynamic DNS name
     * or address of the first listen interface that has one (see interfaceAddresses()), else that of the WAN.
     * @return string host name or address, '' when none is known
     */
    public static function serverAddress($n): string
    {
        $host = trim((string)$n->server_address);
        if ($host !== '') {
            return $host;
        }
        $listen = array_values(array_filter(explode(',', (string)$n->interfaces)));
        $addrs = self::interfaceAddresses(array_merge($listen, ['wan']));
        foreach (array_merge($listen, ['wan']) as $ifkey) {
            if (($addrs[$ifkey] ?? '') !== '') {
                return $addrs[$ifkey];
            }
        }
        return '';
    }

    /** @return array user group names of User & Authentication */
    public static function userGroups(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyUser/groups/group/name') ?: [] as $name) {
            $result[] = (string)$name;
        }
        sort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return $result;
    }

    /** @return array firewall user names (local and remote) of User & Authentication */
    public static function userNames(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyUser/users/user') ?: [] as $user) {
            if ((string)$user->guest_group === '') {
                $result[] = (string)$user->name;
            }
        }
        sort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return $result;
    }

    /** @return array user sources: value => label ("local" + LDAP / RADIUS servers) */
    public static function authSources(): array
    {
        $result = ['local' => gettext('Local users (User Definition)')];
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $srv) {
            if (in_array((string)$srv->type, ['ldap', 'radius'], true)) {
                $result[(string)$srv->name] = sprintf('%s (%s)', (string)$srv->name, strtoupper((string)$srv->type));
            }
        }
        return $result;
    }

    /** @return string name of the "Firewall Users" authentication server (type policyuser), '' when missing */
    public static function authServerName(): string
    {
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $srv) {
            if ((string)$srv->type === 'policyuser') {
                return (string)$srv->name;
            }
        }
        return '';
    }

    /** @return array certificates with key: refid => description */
    public static function certificates(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
            if (!empty((string)$cert->prv) && !empty((string)$cert->crt)) {
                $result[(string)$cert->refid] = (string)$cert->descr;
            }
        }
        return $result;
    }

    /** @return array certificate authorities: refid => description */
    public static function authorities(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            $result[(string)$ca->refid] = (string)$ca->descr;
        }
        return $result;
    }

    /** @return array address objects usable as networks: name => [type, description] (host / network aliases) */
    public static function networkObjects(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
            if (in_array((string)$alias->type, ['host', 'network'], true) && (string)$alias->enabled !== '0') {
                $result[(string)$alias->name] = [(string)$alias->type, (string)$alias->description];
            }
        }
        ksort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return $result;
    }

    /** CIDRs covering an IP range (same family), at most 64 */
    private static function rangeToCidrs(string $a, string $b): array
    {
        $start = inet_pton($a);
        $end = inet_pton($b);
        if ($start === false || $end === false || strlen($start) !== strlen($end) || strcmp($start, $end) > 0) {
            return [];
        }
        $len = strlen($start);
        $bits = $len * 8;
        /* host part of a prefix length as binary mask */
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
     * Networks of a field (address object names or CIDRs / hosts, comma separated) as CIDRs per family; FQDN entries
     * and unknown names are dropped (OpenVPN routes need networks)
     * @return array ['inet' => [...], 'inet6' => [...]]
     */
    public static function resolveNetworks(string $value, int $depth = 0): array
    {
        $result = ['inet' => [], 'inet6' => []];
        $objects = null;
        foreach (array_filter(array_map('trim', explode(',', $value))) as $item) {
            $cidrs = [];
            if (strpos($item, '-') !== false && Util::isIpAddress(explode('-', $item, 2)[0])) {
                [$a, $b] = array_map('trim', explode('-', $item, 2));
                $cidrs = self::rangeToCidrs($a, $b);
            } elseif (Util::isSubnet($item)) {
                $cidrs = [$item];
            } elseif (Util::isIpAddress($item)) {
                $cidrs = [$item . (Util::isIpv6Address($item) ? '/128' : '/32')];
            } elseif ($depth < 3) {
                foreach (Config::getInstance()->object()->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
                    if ((string)$alias->name === $item && in_array((string)$alias->type, ['host', 'network'], true)) {
                        $sub = self::resolveNetworks(str_replace("\n", ',', (string)$alias->content), $depth + 1);
                        $cidrs = array_merge($sub['inet'], $sub['inet6']);
                    }
                }
            }
            foreach ($cidrs as $cidr) {
                [$addr, $bits] = explode('/', $cidr);
                $fam = Util::isIpv6Address($addr) ? 'inet6' : 'inet';
                /* canonical network address */
                $bin = inet_pton($addr);
                $mask = '';
                for ($i = 0; $i < strlen($bin); $i++) {
                    $n = max(0, min(8, (int)$bits - $i * 8));
                    $mask .= chr($n === 0 ? 0 : (0xff << (8 - $n)) & 0xff);
                }
                $net = inet_ntop($bin & $mask) . '/' . $bits;
                if (!in_array($net, $result[$fam], true)) {
                    $result[$fam][] = $net;
                }
            }
        }
        return $result;
    }

    /**
     * Interfaces of the instances for Network > Interfaces (InterfaceInventory): nested under the first listen /
     * outgoing interface
     * @return array [[device, parent (interface key), name]]
     */
    public static function tunnelInterfaces(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->xpath('//OPNsense/PolicyOvpn/instances/instance') ?: [] as $inst) {
            $ifkey = (string)$inst->ifkey;
            if ($ifkey === '' || !isset($cfg->interfaces->$ifkey)) {
                continue;
            }
            $result[] = ['device' => (string)$cfg->interfaces->$ifkey->if,
                'parent' => explode(',', (string)$inst->interfaces)[0] ?? '', 'name' => (string)$inst->name];
        }
        return $result;
    }

    /**
     * Port suggested for a new instance: UDP 443 for the first remote access server (passes most networks, free of the
     * web GUI / DNS over HTTPS which use TCP), else the OpenVPN port 1194 or the next free one
     * @return array ['remote_access' => port, 'other' => port]
     */
    public function suggestedPorts(): array
    {
        $used = [];
        foreach ($this->instances->instance->iterateItems() as $n) {
            if ((string)$n->role === 'server') {
                $used[(string)$n->protocol . ':' . (string)$n->port] = true;
            }
        }
        foreach ((new \OPNsense\OpenVPN\OpenVPN())->Instances->Instance->iterateItems() as $inst) {
            if ((string)$inst->role === 'server' && (string)$inst->port !== '') {
                $used[substr((string)$inst->proto, 0, 3) . ':' . (string)$inst->port] = true;
            }
        }
        $next = 1194;
        while (isset($used['udp:' . $next]) || isset($used['tcp:' . $next])) {
            $next++;
        }
        return ['remote_access' => isset($used['udp:443']) ? $next : 443, 'other' => $next];
    }

    /** @return array instance uuid => node */
    public function instancesByUuid(): array
    {
        $result = [];
        foreach ($this->instances->instance->iterateItems() as $uuid => $node) {
            $result[$uuid] = $node;
        }
        return $result;
    }

    /** @return array|null [uuid, node] of the instance managing this stock instance (uuid or vpnid) */
    public function byStock(string $stock): ?array
    {
        foreach ($this->instances->instance->iterateItems() as $uuid => $node) {
            if ((string)$node->stock !== '' && (string)$node->stock === $stock) {
                return [$uuid, $node];
            }
        }
        return null;
    }

    /**
     * enabled overrides of a server instance for a user (its groups) or a certificate common name, in configuration order
     */
    public function overridesFor(string $instanceUuid, string $user, array $groups, string $cn = ''): array
    {
        $result = [];
        $have = array_flip(array_map('strtolower', $groups));
        foreach ($this->overrides->override->iterateItems() as $uuid => $ovr) {
            if (empty((string)$ovr->enabled)) {
                continue;
            }
            $servers = array_filter(explode(',', (string)$ovr->servers));
            if (!empty($servers) && !in_array($instanceUuid, $servers, true)) {
                continue;
            }
            $target = strtolower((string)$ovr->target);
            $type = (string)$ovr->target_type;
            if (($type === 'user' && $target === strtolower($user)) || ($type === 'group' && isset($have[$target])) ||
                ($type === 'cn' && $cn !== '' && $target === strtolower($cn))) {
                $result[$uuid] = $ovr;
            }
        }
        return $result;
    }

    private function validNetworks(string $value): bool
    {
        $objects = self::networkObjects();
        foreach (array_filter(array_map('trim', explode(',', $value))) as $item) {
            if (!isset($objects[$item]) && !Util::isSubnet($item) && !Util::isIpAddress($item)) {
                return false;
            }
        }
        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $ifs = self::listenInterfaces();
        $certs = self::certificates();
        $groups = array_flip(array_map('strtolower', self::userGroups()));
        $sources = self::authSources();
        $names = [];
        $ports = [];
        foreach ($this->instances->instance->iterateItems() as $uuid => $n) {
            $names[strtolower((string)$n->name)][] = $uuid;
            if ((string)$n->role === 'server' && !empty((string)$n->enabled)) {
                $ports[(string)$n->protocol . ':' . (string)$n->port][] = $uuid;
            }
        }
        $gui = Config::getInstance()->object()->system->webgui ?? null;
        $guiPort = (string)($gui->port ?? '') !== '' ? (int)(string)$gui->port : ((string)($gui->protocol ?? 'https') === 'https' ? 443 : 80);
        foreach ($this->instances->instance->iterateItems() as $uuid => $n) {
            if (!$validateFullModel && !$n->isFieldChanged()) {
                continue;
            }
            $ref = $n->__reference;
            $msg = function ($field, $text) use ($messages, $ref) {
                $messages->appendMessage(new Message($text, $ref . '.' . $field));
            };
            $server = (string)$n->role === 'server';
            $ra = (string)$n->type === 'remote_access';
            if (count($names[strtolower((string)$n->name)] ?? []) > 1) {
                $msg('name', gettext('An instance with this name already exists.'));
            }
            if ($server && !$ra && false) {
                /* site to site servers: several peers by common name overrides */
            }
            if (!$server && $ra) {
                $msg('type', gettext('Remote access is a server role: users connect to the firewall.'));
            }
            if ($server && (string)$n->type === 'provider') {
                $msg('type', gettext('A VPN provider is a client: this firewall connects to the provider.'));
            }
            $listen = array_filter(explode(',', (string)$n->interfaces));
            if (empty($listen)) {
                $msg('interfaces', $server ? gettext('Select the interfaces to listen on.') : gettext('Select the outgoing interface.'));
            }
            foreach ($listen as $ifkey) {
                if (!isset($ifs[$ifkey])) {
                    $msg('interfaces', sprintf(gettext('Interface %s can not be used.'), $ifkey));
                }
            }
            if ($server) {
                $addr = trim((string)$n->server_address);
                if (strpos($addr, ':') !== false && !filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                    $msg('server_address', gettext('Enter a host name or an IP address.'));
                }
                if ((string)$n->server_cert === '' || !isset($certs[(string)$n->server_cert])) {
                    $msg('server_cert', gettext('Select a certificate with a private key.'));
                }
                if (!empty((string)$n->enabled) && count($ports[(string)$n->protocol . ':' . (string)$n->port] ?? []) > 1) {
                    $msg('port', gettext('Another OpenVPN server uses this protocol and port.'));
                }
                if ((string)$n->protocol === 'tcp' && (int)(string)$n->port === $guiPort) {
                    $msg('port', sprintf(gettext('TCP port %d is the port of the web GUI (System > Settings).'), $guiPort));
                }
                if ((string)$n->device === 'tun' && (string)$n->pool4 === '') {
                    $msg('pool4', gettext('Enter the IPv4 tunnel network.'));
                }
                if ((string)$n->device === 'tap' && (string)$n->tap_address !== '' && (string)$n->tap_pool === '') {
                    $msg('tap_pool', gettext('Enter the client address range.'));
                }
            } else {
                if (trim((string)$n->remote) === '') {
                    $msg('remote', gettext('Enter the server to connect to.'));
                }
                $provider = (string)$n->type === 'provider';
                if ((string)$n->client_cert !== '' && !isset($certs[(string)$n->client_cert])) {
                    $msg('client_cert', gettext('Select a certificate with a private key.'));
                } elseif ((string)$n->client_cert === '' && !$provider) {
                    $msg('client_cert', gettext('Select the client certificate.'));
                } elseif ($provider && (string)$n->client_cert === '' && (string)$n->ca === '') {
                    $msg('ca', gettext('Select the certificate authority of the provider.'));
                }
                if ($provider && (string)$n->client_cert === '' && (string)$n->username === '') {
                    $msg('username', gettext('Enter the user name of the provider account (or select a client certificate).'));
                }
            }
            if ($server && $ra) {
                if ((string)$n->user_group === '' && !empty((string)$n->enabled)) {
                    $msg('user_group', gettext('Select the user group whose users may connect.'));
                } elseif ((string)$n->user_group !== '' && !isset($groups[strtolower((string)$n->user_group)])) {
                    $msg('user_group', sprintf(gettext('User group %s does not exist.'), (string)$n->user_group));
                }
                if (self::authServerName() === '') {
                    $msg('user_group', gettext('The authentication server "Firewall Users" is missing.'));
                }
                if ((string)$n->dns_mode === 'specify' && (string)$n->dns_servers === '') {
                    $msg('dns_servers', gettext('Enter at least one DNS server.'));
                }
                if ((string)$n->auth_method === 'sso') {
                    if ((string)$n->sso_issuer === '') {
                        $msg('sso_issuer', gettext('Enter the issuer URL of the identity provider.'));
                    }
                    if ((string)$n->sso_client_id === '') {
                        $msg('sso_client_id', gettext('Enter the client ID registered at the identity provider.'));
                    }
                    if ((string)$n->sso_client_secret === '') {
                        $msg('sso_client_secret', gettext('Enter the client secret.'));
                    }
                    if ((string)$n->device !== 'tun') {
                        $msg('auth_method', gettext('Single sign-on needs a TUN instance.'));
                    }
                    if ((int)(string)$n->sso_port === (int)(string)$n->port && (string)$n->protocol === 'tcp') {
                        $msg('sso_port', gettext('The sign-in port must differ from the OpenVPN TCP port.'));
                    }
                    if ((int)(string)$n->sso_port === $guiPort) {
                        $msg('sso_port', sprintf(gettext('TCP port %d is the port of the web GUI (System > Settings).'), $guiPort));
                    }
                    if (!Sso::installed()) {
                        $msg('auth_method', gettext('The package openvpn-auth-oauth2 is not installed.'));
                    }
                }
            }
            foreach (['networks', 'remote_networks'] as $f) {
                if (!$this->validNetworks((string)$n->$f)) {
                    $msg($f, gettext('Enter address objects (host / network) or networks in CIDR notation.'));
                }
            }
            if ((string)$n->pool6 !== '') {
                $bits = (int)explode('/', (string)$n->pool6)[1];
                if ($bits < 64 || $bits > 124) {
                    $msg('pool6', gettext('The IPv6 tunnel network needs a prefix length between /64 and /124.'));
                }
            }
            if ((string)$n->pool4 !== '') {
                if ((int)explode('/', (string)$n->pool4)[1] > 29) {
                    $msg('pool4', gettext('The IPv4 tunnel network needs at least a /29.'));
                }
                foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
                    if ($key === (string)$n->ifkey || !Util::isIpAddress((string)$node->ipaddr) || !ctype_digit((string)$node->subnet)) {
                        continue;
                    }
                    $net = (string)$node->ipaddr . '/' . (string)$node->subnet;
                    if (Util::isIPInCIDR(explode('/', (string)$n->pool4)[0], $net) || Util::isIPInCIDR((string)$node->ipaddr, (string)$n->pool4)) {
                        $msg('pool4', sprintf(gettext('The network overlaps interface %s (%s).'), (string)$node->descr ?: strtoupper($key), $net));
                    }
                }
            }
        }
        $instances = $this->instancesByUuid();
        foreach ($this->overrides->override->iterateItems() as $uuid => $o) {
            if (!$validateFullModel && !$o->isFieldChanged()) {
                continue;
            }
            $ref = $o->__reference;
            if ((string)$o->target_type === 'group' && !isset($groups[strtolower((string)$o->target)])) {
                $messages->appendMessage(new Message(gettext('Select an existing user group.'), $ref . '.target'));
            }
            foreach (array_filter(explode(',', (string)$o->servers)) as $srv) {
                if (!isset($instances[$srv]) || (string)$instances[$srv]->role !== 'server') {
                    $messages->appendMessage(new Message(gettext('Select server instances.'), $ref . '.servers'));
                }
            }
            foreach (['networks', 'remote_networks'] as $f) {
                if (!$this->validNetworks((string)$o->$f)) {
                    $messages->appendMessage(new Message(gettext('Enter address objects (host / network) or networks in CIDR notation.'), $ref . '.' . $f));
                }
            }
            if ((string)$o->dns_mode === 'specify' && (string)$o->dns_servers === '') {
                $messages->appendMessage(new Message(gettext('Enter at least one DNS server.'), $ref . '.dns_servers'));
            }
            if ((string)$o->target_type === 'group' && ((string)$o->address4 !== '' || (string)$o->address6 !== '')) {
                $messages->appendMessage(new Message(gettext('A fixed tunnel address needs a single user or common name.'), $ref . '.address4'));
            }
        }
        return $messages;
    }
}
