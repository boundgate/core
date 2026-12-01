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

namespace OPNsense\PolicyWireguard;

use OPNsense\Core\Config;
use OPNsense\PolicyUser\Authenticator;
use OPNsense\PolicyUser\LogonDetection;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\PolicyUser\Servers;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;

/**
 * Apply of VPN > WireGuard (configd "policy_wireguard apply", scripts/policy_wireguard/apply.php):
 *   1. side records of vanished stock records are dropped
 *   2. user-linked peers: suspended (stock enabled = 0 + marker) while their user is missing, disabled, expired or
 *      not in an allowed group of the instance; re-enabled when that is over (only peers suspended here)
 *   3. the stock service switch follows the instances; every enabled instance is assigned as interface (optN,
 *      description = instance name), assignments made here for removed instances go again
 *   4. peers.json for the user mapping collector (wgidentity.py), collector started / stopped
 *   5. stock engine: template reload + "wireguard configure" (in place reload, restart only when needed);
 *      filter reload when interfaces came or went
 */
class Apply
{
    const DIR = '/var/db/ospolicy_wireguard';
    const PEERS = self::DIR . '/peers.json';
    const STATE = self::DIR . '/applied.json';
    const COLLECTOR = '/usr/local/opnsense/scripts/policy_wireguard/wgidentity.sh';
    /* WireGuard REJECT_AFTER_TIME: session keys older than this can not carry traffic */
    const STALE_AFTER = 180;

    /**
     * AllowedIPs of a stock peer split in host entries (tunnel addresses) and networks
     * @return array [[hosts], [networks]]
     */
    public static function splitAllowed(string $list): array
    {
        $hosts = $nets = [];
        foreach (array_filter(array_map('trim', explode(',', $list))) as $item) {
            $bits = explode('/', $item)[1] ?? null;
            $six = strpos($item, ':') !== false;
            if ($bits === null || ($six && $bits === '128') || (!$six && $bits === '32')) {
                $hosts[] = $bits === null ? $item . ($six ? '/128' : '/32') : $item;
            } else {
                $nets[] = $item;
            }
        }
        return [$hosts, $nets];
    }

    /**
     * user state of a peer's user record
     * @param array $allowedGroups group names (empty: any user)
     * @return array [reason ('' = fine), user node or null, groups]
     */
    public static function userState(string $userUuid, array $allowedGroups): array
    {
        $users = new PolicyUser();
        $user = $users->getNodeByReference('users.user.' . $userUuid);
        if ($user === null) {
            return [gettext('user deleted'), null, []];
        }
        if (empty((string)$user->enabled)) {
            return [gettext('user disabled'), $user, []];
        }
        if (Authenticator::expired($user)) {
            return [gettext('user expired'), $user, []];
        }
        $type = (string)$user->type;
        $groups = (new Authenticator())->groupsOf($userUuid, $type === 'local' ? '' : (string)$user->server, []);
        if (!empty($allowedGroups) && empty(array_intersect($allowedGroups, $groups))) {
            /* LDAP users may be members through directory groups: checked by the collector (memberOf) */
            if ($type !== 'ldap') {
                return [gettext('not in an allowed user group'), $user, $groups];
            }
        }
        return ['', $user, $groups];
    }

    /**
     * @return array ['applied' => bool, 'error' => string, 'changed' => bool]
     */
    public static function run(bool $engine = true): array
    {
        $cfgChanged = self::syncConfig($ifsChanged);
        $collector = self::exportPeers();
        $old = is_file(self::STATE) ? (json_decode((string)file_get_contents(self::STATE), true) ?: []) : [];
        if ($engine || $cfgChanged) {
            self::exec('/usr/local/sbin/configctl template reload OPNsense/Wireguard');
            if (Interfaces::serviceEnabled()) {
                self::exec('/usr/local/sbin/configctl wireguard configure');
            } else {
                /* no instance left: stop and clean up the devices */
                self::exec('/usr/local/opnsense/scripts/wireguard/wg-service-control.php -a stop');
            }
        }
        self::upstreamRoutes();
        if (self::writeRouters()) {
            /* gateway objects of the upstream interfaces appeared, changed or went */
            self::exec('/usr/local/sbin/configctl interface routes configure');
        }
        if ($ifsChanged) {
            self::exec('/usr/local/sbin/configctl interface invoke registration');
            self::exec('/usr/local/sbin/configctl filter reload skip_alias');
        } elseif ($cfgChanged) {
            /* Local-In rows follow the instances (listen port, interface) */
            self::exec('/usr/local/sbin/configctl filter reload skip_alias');
        }
        /* a full apply also re-reads the owners' directory state (SIGHUP), the minute sync only starts it */
        self::exec(self::COLLECTOR . ($collector ? ($engine ? ' reload' : ' start') : ' stop'));
        if (!$collector || empty(json_decode((string)@file_get_contents(self::PEERS), true)['peers'])) {
            self::exec('/usr/local/opnsense/scripts/policy_wireguard/wgidentity.py cleanup');
        }
        @mkdir(self::DIR, 0750, true);
        file_put_contents(self::STATE, json_encode(['time' => time()] + $old));
        return ['applied' => true, 'changed' => $cfgChanged];
    }

    /**
     * side record pruning, suspension, service switch and interface assignments in one configuration write
     * @return bool configuration changed
     */
    public static function syncConfig(&$ifsChanged = false): bool
    {
        $ifsChanged = false;
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        /* models stamp persisted_at on every serialisation: not a change */
        $strip = fn($xml) => preg_replace('/ persisted_at="[^"]*"/', '', $xml);
        $before = $strip($cfg->asXML());
        $servers = new Server();
        $clients = new Client();
        $general = new General();
        $side = new PolicyWireguard();

        $serverIds = $clientIds = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            $serverIds[] = $uuid;
        }
        foreach ($clients->clients->client->iterateItems() as $uuid => $client) {
            $clientIds[] = $uuid;
        }
        $side->prune($serverIds, $clientIds);

        /* suspension of user-linked peers */
        $localUsers = Owners::localUsers();
        $allowedOf = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            $inst = $side->instanceOf($uuid);
            $groups = $inst !== null ? array_values(array_filter(array_map('trim', explode(',', (string)$inst->allowed_groups)))) : [];
            foreach (array_filter(explode(',', (string)$server->peers)) as $peerUuid) {
                $allowedOf[$peerUuid] = array_merge($allowedOf[$peerUuid] ?? [], $groups);
            }
        }
        foreach ($side->peers->peer->iterateItems() as $peer) {
            $client = $clients->getNodeByReference('clients.client.' . (string)$peer->client);
            if ($client === null) {
                continue;
            }
            $reason = '';
            $was = (string)$peer->suspended;
            $owner = Owners::of($peer, $localUsers);
            if ($owner['name'] !== '' || $owner['uuid'] !== '') {
                [$reason] = Owners::state($owner, array_unique($allowedOf[(string)$peer->client] ?? []), $was);
            }
            if ($reason !== '' && ($was !== '' || !empty((string)$client->enabled))) {
                if ($was === '') {
                    syslog(LOG_NOTICE, sprintf('wireguard: peer %s suspended (%s)', (string)$client->name, $reason));
                }
                $client->enabled = '0';
                $peer->suspended = $reason;
            } elseif ($reason === '' && $was !== '') {
                syslog(LOG_NOTICE, sprintf('wireguard: peer %s resumed', (string)$client->name));
                $client->enabled = '1';
                $peer->suspended = '';
            }
        }

        /* migration of the per-peer device networks (before: interface default / full / split per peer) to the
           three levels (global, interface, this device): a peer's own split list minus the interface's list becomes
           its additional networks; a peer with full tunnel under a split interface keeps 0.0.0.0/0 + ::/0 as extras */
        foreach ($side->peers->peer->iterateItems() as $peer) {
            $mode = (string)$peer->client_mode;
            if (!in_array($mode, ['full', 'split'], true)) {
                continue;
            }
            $inst = null;
            foreach ($servers->servers->server->iterateItems() as $sid => $server) {
                if (in_array((string)$peer->client, explode(',', (string)$server->peers), true)) {
                    $inst = $side->instanceOf($sid);
                }
            }
            $instList = $inst !== null ? array_filter(array_map('trim', explode(',', (string)$inst->client_allowed))) : [];
            $instFull = $inst === null || (string)$inst->client_mode === 'full';
            if ($mode === 'full') {
                $extras = $instFull ? [] : DeviceConfig::FULL;
                if (!$instFull) {
                    syslog(LOG_WARNING, sprintf('wireguard: peer %s had full tunnel under a split interface: kept as additional networks 0.0.0.0/0, ::/0', (string)$peer->client));
                }
            } else {
                $extras = array_values(array_diff(array_filter(array_map('trim', explode(',', (string)$peer->client_allowed))), $instList));
            }
            $peer->client_allowed = implode(',', $extras);
            $peer->client_mode = 'inherit';
            if ((string)$peer->client_dns !== '' && (string)$peer->dns_mode === 'interface') {
                $peer->dns_mode = 'specify';
            }
        }
        foreach ($side->instances->instance->iterateItems() as $inst) {
            if ((string)$inst->client_dns !== '' && (string)$inst->dns_mode === 'global') {
                $inst->dns_mode = 'specify';
            }
        }

        /* site peers: networks behind the peer as entered (address objects re-resolved) -> stock AllowedIPs */
        foreach ($side->peers->peer->iterateItems() as $peer) {
            if ((string)$peer->kind !== 'site' || trim((string)$peer->networks) === '') {
                continue;
            }
            $client = $clients->getNodeByReference('clients.client.' . (string)$peer->client);
            if ($client === null) {
                continue;
            }
            [$hosts] = self::splitAllowed((string)$client->tunneladdress);
            $nets = AddressObjects::resolve(array_filter(array_map('trim', explode(',', (string)$peer->networks))));
            $want = implode(',', array_merge($hosts, $nets));
            if ($want !== '' && $want !== (string)$client->tunneladdress) {
                $client->tunneladdress = $want;
            }
        }

        /* VPN provider (upstream) interfaces: no routes from the provider's AllowedIPs (0.0.0.0/0 would take over the
           firewall's routing), the stock gateway field carries the IPv4 next hop (host route to the interface) */
        foreach ($servers->servers->server->iterateItems() as $sid => $server) {
            $inst = $side->instanceOf($sid);
            if ($inst === null || (string)$inst->role !== 'upstream') {
                continue;
            }
            $server->disableroutes = '1';
            $server->gateway = (string)(self::upstreamGateways($server, $inst)['inet'] ?? '');
        }

        /* stock service switch */
        $anyEnabled = false;
        foreach ($servers->servers->server->iterateItems() as $server) {
            $anyEnabled = $anyEnabled || !empty((string)$server->enabled);
        }
        $general->enabled = $anyEnabled ? '1' : '0';

        /* interface assignments */
        $managed = array_values(array_filter(explode(',', (string)$side->general->managed_ifs)));
        $keep = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            if (empty((string)$server->enabled)) {
                continue;
            }
            $device = (string)$server->interface;
            $ifkey = '';
            foreach ($cfg->interfaces->children() as $key => $node) {
                if ((string)$node->if === $device) {
                    $ifkey = $key;
                    break;
                }
            }
            if ($ifkey === '') {
                for ($i = 1; isset($cfg->interfaces->{'opt' . $i}); $i++) {
                }
                $ifkey = 'opt' . $i;
                $node = $cfg->interfaces->addChild($ifkey);
                $node->addChild('if', $device);
                $node->addChild('descr', self::ifDescr((string)$server->name));
                $node->addChild('enable', '1');
                $ifsChanged = true;
                $managed[] = $ifkey;
            }
            if (in_array($ifkey, $managed, true)) {
                $node = $cfg->interfaces->$ifkey;
                $node->descr = self::ifDescr((string)$server->name);
                $node->enable = '1';
                $keep[$ifkey] = true;
            }
        }
        foreach ($managed as $ifkey) {
            if (!isset($keep[$ifkey]) && isset($cfg->interfaces->$ifkey) &&
                str_starts_with((string)$cfg->interfaces->$ifkey->if, 'wg')) {
                unset($cfg->interfaces->$ifkey);
                $ifsChanged = true;
            }
        }
        $side->general->managed_ifs = implode(',', array_keys($keep));

        /* upstream interfaces are WANs (role), unless the administrator chose another role */
        $meta = new \OPNsense\PolicyNet\InterfaceMeta();
        $metaChanged = false;
        foreach ($servers->servers->server->iterateItems() as $sid => $server) {
            $inst = $side->instanceOf($sid);
            if ($inst === null || (string)$inst->role !== 'upstream' || empty((string)$server->enabled)) {
                continue;
            }
            $ifkey = '';
            foreach ($cfg->interfaces->children() as $key => $node) {
                if ((string)$node->if === (string)$server->interface) {
                    $ifkey = $key;
                }
            }
            if ($ifkey === '') {
                continue;
            }
            $rec = null;
            foreach ($meta->interface->iterateItems() as $item) {
                if ((string)$item->ifkey === $ifkey) {
                    $rec = $item;
                }
            }
            if ($rec === null) {
                $rec = $meta->interface->Add();
                $rec->ifkey = $ifkey;
            }
            if ((string)$rec->role === '' || (string)$rec->role === 'undefined') {
                $rec->role = 'wan';
                $metaChanged = true;
            }
        }
        if ($metaChanged) {
            $meta->serializeToConfig(false, true);
        }

        $clients->serializeToConfig(false, true);
        $servers->serializeToConfig(false, true);
        $general->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        $changed = $strip(Config::getInstance()->object()->asXML()) !== $before;
        if ($changed) {
            Config::getInstance()->save();
        } else {
            Config::getInstance()->unlock();
        }
        return $changed;
    }

    /**
     * collector input: user-linked, enabled peers by public key (no secrets)
     * @return bool the collector is needed (a peer is linked to a user)
     */
    public static function exportPeers(): bool
    {
        $servers = new Server();
        $clients = new Client();
        $side = new PolicyWireguard();
        $ifOf = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            if (empty((string)$server->enabled)) {
                continue;
            }
            foreach (array_filter(explode(',', (string)$server->peers)) as $peerUuid) {
                $ifOf[$peerUuid][] = ['name' => (string)$server->name, 'device' => (string)$server->interface];
            }
        }
        $peers = [];
        $ldapServers = [];
        $accounts = [];
        $localUsers = Owners::localUsers();
        $recordUsers = new PolicyUser();
        /* the collector also runs for suspended peers: its periodic sync resumes them */
        $linked = false;
        foreach ($side->peers->peer->iterateItems() as $peer) {
            $owner = Owners::of($peer, $localUsers);
            if ($owner['name'] === '' && $owner['uuid'] === '') {
                continue;
            }
            $linked = true;
            /* account to read from the directory (state and groups): LDAP owners and local records of LDAP users */
            $type = $owner['source'];
            $server = $owner['server'];
            $account = $owner['name'];
            if ($owner['source'] === 'local' && $owner['uuid'] !== '') {
                $rec = $recordUsers->getNodeByReference('users.user.' . $owner['uuid']);
                if ($rec !== null && (string)$rec->type !== 'local') {
                    $type = (string)$rec->type;
                    $server = (string)$rec->server;
                    $account = (string)$rec->remote_name !== '' ? (string)$rec->remote_name : (string)$rec->name;
                }
            }
            if ($type === 'ldap' && $server !== '' && $account !== '') {
                $ldapServers[$server] = true;
                $accounts[Owners::key($server, $account)] = ['server' => $server, 'name' => $account];
            }
            $client = $clients->getNodeByReference('clients.client.' . (string)$peer->client);
            if ($client === null || empty((string)$client->enabled) || empty($ifOf[(string)$peer->client])) {
                continue;
            }
            [$reason, $groups] = Owners::state($owner, [], '');
            if ($reason !== '') {
                continue;
            }
            $peers[(string)$client->pubkey] = [
                'peer' => (string)$client->name,
                'uuid' => (string)$peer->client,
                'interfaces' => $ifOf[(string)$peer->client],
                'user' => $owner['name'],
                'source' => $owner['source'],
                'type' => $type,
                'server' => $server,
                'remote_name' => $account,
                'groups' => array_values($groups),
                'ips' => array_map(fn($a) => explode('/', $a)[0], self::splitAllowed((string)$client->tunneladdress)[0]),
            ];
        }
        $data = ['stale_after' => self::STALE_AFTER, 'linked' => $linked, 'peers' => (object)$peers,
            'accounts' => array_values($accounts), 'ldap' => new \stdClass(), 'groups' => [], 'remote_users' => []];
        if (!empty($ldapServers)) {
            $users = LogonDetection::config();
            $data['groups'] = $users['groups'];
            $data['remote_users'] = $users['remote_users'];
            foreach (Servers::all() as $props) {
                if (($props['type'] ?? '') === 'ldap' && isset($ldapServers[$props['name'] ?? ''])) {
                    $data['ldap']->{$props['name']} = LogonDetection::ldap($props) + ['ad' => ($props['ldap_preset'] ?? '') === 'ad'];
                }
            }
        }
        @mkdir(self::DIR, 0750, true);
        $old = umask(0077);
        file_put_contents(self::PEERS . '.tmp', json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        umask($old);
        chmod(self::PEERS . '.tmp', 0600);
        rename(self::PEERS . '.tmp', self::PEERS);
        return $linked;
    }

    /**
     * next hops of an upstream interface: configured, else the first address of the tunnel subnet (a /32 or /128
     * tunnel address: the first address of its /24 or /64) that is not the own address
     * @return array ['inet' => addr|null, 'inet6' => addr|null]
     */
    public static function upstreamGateways($server, $inst): array
    {
        $result = ['inet' => null, 'inet6' => null];
        foreach (array_filter(array_map('trim', explode(',', (string)$server->tunneladdress))) as $cidr) {
            [$addr, $bits] = array_pad(explode('/', $cidr), 2, null);
            $six = strpos($addr, ':') !== false;
            $fam = $six ? 'inet6' : 'inet';
            $set = trim((string)($six ? $inst->gateway6 : $inst->gateway4));
            if ($set !== '') {
                $result[$fam] = $set;
                continue;
            }
            if ($result[$fam] !== null) {
                continue;
            }
            $bits = $bits === null ? ($six ? 128 : 32) : (int)$bits;
            if ($bits >= ($six ? 127 : 31)) {
                $bits = $six ? 64 : 24;
            }
            $net = explode('/', self::networkOf($addr . '/' . $bits))[0];
            $bin = inet_pton($net);
            $bin[strlen($bin) - 1] = chr(ord($bin[strlen($bin) - 1]) | 1);
            $gw = inet_ntop($bin);
            if (inet_pton($gw) === inet_pton($addr)) {
                $bin[strlen($bin) - 1] = chr((ord($bin[strlen($bin) - 1]) & 0xfc) | 2);
                $gw = inet_ntop($bin);
            }
            $result[$fam] = $gw;
        }
        foreach (['inet', 'inet6'] as $fam) {
            $set = trim((string)($fam === 'inet6' ? $inst->gateway6 : $inst->gateway4));
            if ($set !== '') {
                $result[$fam] = $set;
            }
        }
        return $result;
    }

    /**
     * router files of the upstream interfaces (/tmp/wgN_router[v6], read by the stock dynamic gateways: <NAME>_TUNNELV4 /
     * _TUNNELV6) plus the IPv6 host route to the next hop (IPv4: the stock "gateway" field)
     * @return bool something changed
     */
    public static function writeRouters(): bool
    {
        $changed = false;
        $want = [];
        $side = new PolicyWireguard();
        foreach ((new Server())->servers->server->iterateItems() as $sid => $server) {
            $inst = $side->instanceOf($sid);
            if ($inst === null || (string)$inst->role !== 'upstream' || empty((string)$server->enabled)) {
                continue;
            }
            $dev = (string)$server->interface;
            foreach (self::upstreamGateways($server, $inst) as $fam => $gw) {
                if ($gw === null) {
                    continue;
                }
                $file = '/tmp/' . $dev . '_router' . ($fam === 'inet6' ? 'v6' : '');
                $want[$file] = true;
                if (!is_file($file) || trim((string)file_get_contents($file)) !== $gw) {
                    file_put_contents($file, $gw . "\n");
                    $changed = true;
                }

            }
        }
        foreach (glob('/tmp/wg[0-9]*_router*') ?: [] as $file) {
            if (!isset($want[$file])) {
                @unlink($file);
                $changed = true;
            }
        }
        return $changed;
    }

    /**
     * IPv6 host route to the next hop of an upstream interface (IPv4: the stock "gateway" field); called by the apply
     * and by the stock wg-service-control.php after it (re)started the device, so it survives stock restarts
     */
    public static function upstreamRoutes(?string $device = null): void
    {
        $side = new PolicyWireguard();
        foreach ((new Server())->servers->server->iterateItems() as $sid => $server) {
            $inst = $side->instanceOf($sid);
            $dev = (string)$server->interface;
            if ($inst === null || (string)$inst->role !== 'upstream' || empty((string)$server->enabled) ||
                ($device !== null && $device !== $dev)) {
                continue;
            }
            $gw = self::upstreamGateways($server, $inst)['inet6'] ?? null;
            if ($gw !== null) {
                exec('/sbin/route -q -n add -inet6 ' . escapeshellarg($gw) . ' -interface ' . escapeshellarg($dev) . ' 2>&1');
            }
        }
    }

    /**
     * interface description of an instance name: stock-safe (letters, digits, "_", like the stock assignment model);
     * the pages show the instance name itself (PolicyNet InterfaceInventory::vpnName())
     */
    public static function ifDescr(string $name): string
    {
        return substr(preg_replace('/[^A-Za-z0-9_]/', '_', $name), 0, 32);
    }

    /** "10.255.10.1/24" -> "10.255.10.0/24" (AllowedIPs without host bits) */
    public static function networkOf(string $cidr): string
    {
        $parts = explode('/', trim($cidr));
        $bin = @inet_pton($parts[0]);
        if ($bin === false || !isset($parts[1]) || !ctype_digit($parts[1])) {
            return trim($cidr);
        }
        $bits = (int)$parts[1];
        $out = '';
        for ($i = 0; $i < strlen($bin); $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $out .= chr(ord($bin[$i]) & ((0xff << (8 - $keep)) & 0xff));
        }
        return inet_ntop($out) . '/' . $bits;
    }

    private static function exec(string $cmd): void
    {
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            syslog(LOG_NOTICE, 'policy_wireguard: ' . $cmd . ' exited with ' . $rc . ': ' . implode(' ', array_slice($out, -3)));
        }
    }
}
