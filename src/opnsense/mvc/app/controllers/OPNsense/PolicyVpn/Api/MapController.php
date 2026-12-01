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

namespace OPNsense\PolicyVpn\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\PolicyVpn\DeviceLocation;
use OPNsense\PolicyVpn\PolicyVpn;
use OPNsense\PolicyVpn\Vti;

/**
 * VPN > VPN Location Map (read only data, plus the firewall's own location).
 *
 *   list            {self: {...}, peers: [...], database: {...}}: tunnels with state, traffic and the location data of
 *                   their remote gateway from the local IP database (configd policy_report ipinfo lookup: country,
 *                   AS, address scope; no request leaves the firewall). The page places peers on the country
 *                   position of the bundled map (js/policy_vpn/worldmap_data.js); private / reserved peer addresses
 *                   have no location and are shown as "local network" next to this firewall.
 *   (list / state also carry WireGuard peers and connected OpenVPN users when those modules exist: key
 *                   "<type>:<id>", type ipsec / wireguard / openvpn; IPsec dial-up: one peer per connected client,
 *                   "ipsec:<tunnel uuid>:<IKE SA id>", at the client's public address)
 *   state           light version of list for the live refresh (every 5 s): tunnels with state and counters only,
 *                   no location lookups (the page reloads list when tunnels or peer addresses change)
 *   get_location    {location: {mode, latitude, longitude}}
 *   set_location    POST location[mode|latitude|longitude] (mode auto: the country of the firewall's public address)
 *   get_settings    {settings: {tiles, tile_url, tile_attribution}}  map background (tiles load in the browser)
 *   set_settings    POST settings[tiles|tile_url|tile_attribution]
 */
class MapController extends ApiControllerBase
{
    /* read only actions clients may POST */
    public static $ospReadActions = ['list', 'state', 'getLocation', 'getSettings'];

    /* the map is a Dashboard page; changing the firewall's location or the map background needs VPN Read-Write */
    public static $ospWriteAlso = ['setLocation' => 'vpn', 'setSettings' => 'vpn'];

    /* addresses per configd ipinfo lookup (ipinfo.py MAX_LOOKUP) */
    const LOOKUP_CHUNK = 20;

    private function runtime(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_vpn status')), true);
        return is_array($data) ? $data : ['running' => false, 'tunnels' => []];
    }

    /**
     * @param array $addresses ip addresses
     * @return array [results by address, database meta]
     */
    private function lookup(array $addresses): array
    {
        $results = [];
        $database = null;
        foreach (array_chunk(array_values(array_unique($addresses)), self::LOOKUP_CHUNK) as $chunk) {
            $raw = (new Backend())->configdpRun('policy_report ipinfo lookup', [implode(',', $chunk)], false, 30);
            $data = json_decode(trim((string)$raw), true);
            if (is_array($data) && is_array($data['results'] ?? null)) {
                $results += $data['results'];
                $database = $data['database'] ?? $database;
            }
        }
        return [$results, $database];
    }

    private static function resolve(string $host, string $family): ?string
    {
        if (Util::isIpAddress($host)) {
            return $host;
        }
        if ($host === '' || !preg_match('/^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252})$/', $host)) {
            return null;
        }
        $type = $family === 'inet6' ? DNS_AAAA : DNS_A;
        $key = $family === 'inet6' ? 'ipv6' : 'ip';
        foreach (@dns_get_record($host, $type) ?: [] as $rec) {
            if (!empty($rec[$key]) && Util::isIpAddress($rec[$key])) {
                return $rec[$key];
            }
        }
        return null;
    }

    /** location fields of one lookup result */
    private static function place(?array $info): array
    {
        $geo = is_array($info['geo'] ?? null) ? $info['geo'] : [];
        return [
            'scope' => (string)($info['scope'] ?? ''),
            'country_code' => strtoupper((string)($geo['country_code'] ?? '')),
            'country' => (string)($geo['country'] ?? ''),
            'asn' => (string)($geo['asn'] ?? ''),
            'as_name' => (string)($geo['as_name'] ?? ''),
        ];
    }

    /**
     * city level locations (MaxMind GeoLite2 City, configd policy_geocity lookup) of public addresses, when the
     * extra source is switched on in the update settings
     * @return array [address => {latitude, longitude, accuracy_radius, city, subdivision, country_code, country}, used]
     */
    private function cityLookup(array $addresses): array
    {
        if (!class_exists('OPNsense\\PolicyUpdates\\GeoCity') || (string)(new \OPNsense\PolicyUpdates\GeoCity())->enabled !== '1') {
            return [[], false];
        }
        $results = [];
        foreach (array_chunk(array_values(array_unique($addresses)), 50) as $chunk) {
            $data = json_decode(trim((string)(new Backend())->configdpRun('policy_geocity lookup', [implode(',', $chunk)], false, 30)), true);
            if (is_array($data) && is_array($data['results'] ?? null)) {
                $results += $data['results'];
            }
        }
        return [$results, true];
    }

    /**
     * best position of an address: MaxMind city (coordinates, accuracy radius), else the IPinfo country, else the
     * MaxMind country, else none; AS and owner always from IPinfo
     */
    private static function position(array $place, ?array $city): ?array
    {
        if ($place['scope'] !== 'public') {
            return null;
        }
        if ($city !== null && ($city['city'] ?? '') !== '') {
            return ['kind' => 'city', 'source' => 'maxmind', 'latitude' => (float)$city['latitude'],
                'longitude' => (float)$city['longitude'], 'radius' => $city['accuracy_radius'] ?? null,
                'city' => (string)$city['city'], 'subdivision' => (string)($city['subdivision'] ?? ''),
                'country_code' => strtoupper((string)($city['country_code'] ?? '')), 'country' => (string)($city['country'] ?? '')];
        }
        if ($place['country_code'] !== '') {
            return ['kind' => 'country', 'source' => 'ipinfo', 'country_code' => $place['country_code'], 'country' => $place['country']];
        }
        if ($city !== null && ($city['country_code'] ?? '') !== '') {
            return ['kind' => 'country', 'source' => 'maxmind', 'country_code' => strtoupper((string)$city['country_code']),
                'country' => (string)($city['country'] ?? '')];
        }
        return null;
    }

    private static function locationValues(DeviceLocation $mdl): array
    {
        return [
            'mode' => (string)$mdl->mode,
            'latitude' => (string)$mdl->latitude,
            'longitude' => (string)$mdl->longitude,
        ];
    }

    /**
     * @return array [peers (runtime fields), local addresses of the tunnels]
     */
    private function tunnels(bool $resolve): array
    {
        $mdl = new PolicyVpn();
        $rt = $this->runtime();
        $ifs = PolicyVpn::outgoingInterfaces();
        $peers = [];
        $ownCandidates = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $name = (string)$tunnel->name;
            $state = $rt['tunnels'][$name] ?? null;
            $total = 0;
            $up = 0;
            $bytesIn = 0;
            $bytesOut = 0;
            foreach ($mdl->selectorsOf($uuid) as $sel) {
                $cs = $state['children'][(string)$sel->name] ?? [];
                $total++;
                $up += ($cs['state'] ?? 'down') === 'up' ? 1 : 0;
                $bytesIn += (int)($cs['bytes_in'] ?? 0);
                $bytesOut += (int)($cs['bytes_out'] ?? 0);
            }
            if (empty((string)$tunnel->enabled)) {
                $status = 'disabled';
            } elseif ($up > 0) {
                $status = $up === $total ? 'up' : 'partial';
            } else {
                $ike = $state['state'] ?? 'down';
                $status = $ike === 'up' ? 'ike' : ($ike === 'connecting' ? 'connecting' : 'down');
            }
            $family = (string)$tunnel->family === 'inet6' ? 'inet6' : 'inet';
            if ((string)$tunnel->type === 'dialup') {
                /* dial-up: one peer per connected client at its public (outer) address; nothing while nobody is connected */
                $outgoing = (string)$tunnel->interface;
                foreach ($state['clients'] ?? [] as $c) {
                    if (($c['state'] ?? '') !== 'up') {
                        continue;
                    }
                    $user = (string)($c['user'] ?? '');
                    $remote = (string)($c['remote'] ?? '');
                    $peers[] = [
                        'key' => 'ipsec:' . $uuid . ':' . (string)($c['id'] ?? ''),
                        'type' => 'ipsec',
                        'uuid' => $uuid,
                        'name' => $name . ' · ' . ($user !== '' ? $user : $remote),
                        'tunnel' => $name,
                        'comments' => (string)$tunnel->comments,
                        'status' => empty((string)$tunnel->enabled) ? 'disabled' : 'up',
                        'remote_gateway' => $remote,
                        'address' => Util::isIpAddress($remote) ? $remote : '',
                        'local' => '',
                        'interface' => $outgoing,
                        'interface_descr' => $ifs[$outgoing]['descr'] ?? $outgoing,
                        'established' => (int)($c['established'] ?? 0),
                        'user' => $user,
                        'selectors_up' => (int)($c['children'] ?? 0),
                        'selectors' => 1,
                        'bytes_in' => (int)($c['bytes_in'] ?? 0),
                        'bytes_out' => (int)($c['bytes_out'] ?? 0),
                    ];
                }
                continue;
            }
            $configured = (string)$tunnel->type === 'static' ? (string)$tunnel->remote_gateway : (string)$tunnel->remote_fqdn;
            $actual = (string)($state['remote'] ?? '');
            $address = Util::isIpAddress($actual) ? $actual : ($resolve ? self::resolve($configured, $family) : '');
            $outgoing = (string)$tunnel->interface;
            $local = (string)($state['local'] ?? '');
            if (!Util::isIpAddress($local)) {
                $local = (string)(Vti::interfaceAddress($outgoing, $family) ?? '');
            }
            if ($local !== '') {
                $ownCandidates[] = $local;
            }
            $peers[] = [
                'key' => 'ipsec:' . $uuid,
                'type' => 'ipsec',
                'uuid' => $uuid,
                'name' => $name,
                'comments' => (string)$tunnel->comments,
                'status' => $status,
                'remote_gateway' => $configured,
                'address' => (string)$address,
                'local' => $local,
                'interface' => $outgoing,
                'interface_descr' => $ifs[$outgoing]['descr'] ?? $outgoing,
                'established' => isset($state['established']) ? (int)$state['established'] : null,
                'selectors_up' => $up,
                'selectors' => $total,
                'bytes_in' => $bytesIn,
                'bytes_out' => $bytesOut,
            ];
        }
        $types = ['ipsec'];
        foreach ([[$this, 'wireguardPeers'], [$this, 'openvpnPeers']] as $fn) {
            $more = $fn();
            if ($more !== null) {
                $types[] = $more[0];
                $peers = array_merge($peers, $more[1]);
            }
        }
        return [$peers, $ownCandidates, !empty($rt['running']), $types];
    }

    /** address part of "host:port" / "[v6]:port" */
    private static function hostOf(string $endpoint): string
    {
        if (preg_match('/^\[([0-9a-fA-F:.]+)\]:\d+$/', $endpoint, $m) || preg_match('/^([0-9.]+):\d+$/', $endpoint, $m)) {
            return $m[1];
        }
        return Util::isIpAddress($endpoint) ? $endpoint : '';
    }

    /**
     * WireGuard peers (os-policy WireGuard, PolicyWireguard\Status): endpoint of the last handshake, else the
     * configured endpoint address; status up / idle / never / disabled / suspended
     * @return array|null [type, peers] or null without the module
     */
    private function wireguardPeers(): ?array
    {
        if (!class_exists('OPNsense\\PolicyWireguard\\Status')) {
            return null;
        }
        try {
            $rows = \OPNsense\PolicyWireguard\Status::peers()['rows'] ?? [];
        } catch (\Throwable $e) {
            return null;
        }
        $map = ['up' => 'up', 'idle' => 'idle', 'never' => 'down', 'disabled' => 'disabled', 'suspended' => 'disabled'];
        $peers = [];
        foreach ($rows as $row) {
            $address = self::hostOf((string)$row['current_endpoint']);
            $configured = (string)$row['endpoint'];
            $peers[] = [
                'key' => 'wireguard:' . $row['uuid'],
                'type' => 'wireguard',
                'uuid' => (string)$row['uuid'],
                'name' => (string)$row['name'],
                'comments' => (string)$row['comments'],
                'status' => $map[(string)$row['status']] ?? 'down',
                'remote_gateway' => $configured,
                'address' => $address !== '' ? $address : self::hostOf($configured),
                'local' => '',
                'interface' => (string)$row['device'],
                'interface_descr' => (string)$row['instance_name'],
                'established' => null,
                'handshake_age' => $row['handshake_age'],
                'user' => (string)$row['user'],
                'selectors_up' => 0,
                'selectors' => 0,
                'bytes_in' => (int)$row['rx'],
                'bytes_out' => (int)$row['tx'],
            ];
        }
        return ['wireguard', $peers];
    }

    /**
     * connected OpenVPN users (os-policy OpenVPN, configd policy_ovpn status): their real address
     * @return array|null [type, peers] or null when no managed OpenVPN server is configured
     */
    private function openvpnPeers(): ?array
    {
        if (!is_dir('/usr/local/opnsense/mvc/app/controllers/OPNsense/PolicyOvpn')) {
            return null;
        }
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_ovpn status')), true);
        if (!is_array($data) || empty($data['configured'])) {
            return null;
        }
        $peers = [];
        foreach ($data['clients'] ?? [] as $client) {
            $address = self::hostOf((string)($client['real_address'] ?? ''));
            $peers[] = [
                'key' => 'openvpn:' . (string)($client['id'] ?? ''),
                'type' => 'openvpn',
                'uuid' => (string)($client['id'] ?? ''),
                'name' => (string)($client['user'] ?? ''),
                'comments' => '',
                'status' => 'up',
                'remote_gateway' => (string)($client['real_address'] ?? ''),
                'address' => $address,
                'local' => '',
                'interface' => '',
                'interface_descr' => (string)($client['portal'] ?? ''),
                'established' => isset($client['since']) ? max(0, (int)($data['now'] ?? time()) - (int)$client['since']) : null,
                'user' => (string)($client['user'] ?? ''),
                'selectors_up' => 0,
                'selectors' => 0,
                'bytes_in' => (int)($client['bytes_received'] ?? 0),
                'bytes_out' => (int)($client['bytes_sent'] ?? 0),
            ];
        }
        return ['openvpn', $peers];
    }

    public function stateAction()
    {
        [$peers, , $running, $types] = $this->tunnels(false);
        $keep = array_flip(['key', 'type', 'uuid', 'name', 'status', 'address', 'established', 'handshake_age',
            'selectors_up', 'selectors', 'bytes_in', 'bytes_out']);
        return ['running' => $running, 'types' => $types, 'peers' => array_map(fn($p) => array_intersect_key($p, $keep), $peers)];
    }

    public function listAction()
    {
        [$peers, $ownCandidates, $running, $types] = $this->tunnels(true);

        /* this firewall: configured location, else the country of its public address (tunnel local addresses
           first, then the addresses of the interfaces with a gateway) */
        $loc = new DeviceLocation();
        $location = self::locationValues($loc);
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            if (!empty((string)$node->enable) && (!empty((string)$node->gateway) || !empty((string)$node->gatewayv6))) {
                foreach (['inet', 'inet6'] as $family) {
                    $addr = Vti::interfaceAddress($key, $family);
                    if ($addr !== null) {
                        $ownCandidates[] = $addr;
                    }
                }
            }
        }
        foreach ($cfg->OPNsense->Gateways->gateway_item ?? [] as $gw) {
            $key = (string)$gw->interface;
            if (empty((string)$gw->disabled) && $key !== '' && isset($cfg->interfaces->$key)) {
                $addr = Vti::interfaceAddress($key, (string)$gw->ipprotocol === 'inet6' ? 'inet6' : 'inet');
                if ($addr !== null) {
                    $ownCandidates[] = $addr;
                }
            }
        }
        $ownCandidates = array_values(array_unique(array_filter($ownCandidates, fn($a) => Util::isIpAddress($a))));

        $addresses = array_filter(array_column($peers, 'address'));
        [$info, $database] = $this->lookup(array_merge($addresses, $location['mode'] === 'manual' ? [] : $ownCandidates));
        foreach ($peers as &$peer) {
            $peer += self::place($peer['address'] !== '' ? ($info[$peer['address']] ?? null) : null);
        }
        unset($peer);
        $public = [];
        foreach (array_merge($addresses, $location['mode'] === 'manual' ? [] : $ownCandidates) as $addr) {
            if (($info[$addr]['scope'] ?? '') === 'public') {
                $public[] = $addr;
            }
        }
        [$cities, $cityOn] = $this->cityLookup($public);
        foreach ($peers as &$peer) {
            $peer['geo'] = $peer['address'] !== '' ? self::position($peer, $cities[$peer['address']] ?? null) : null;
            if ($peer['geo'] !== null && $peer['country_code'] === '') {
                /* country known from MaxMind only */
                $peer['country_code'] = $peer['geo']['country_code'];
                $peer['country'] = $peer['geo']['country'];
            }
        }
        unset($peer);

        $self = [
            'hostname' => (string)$cfg->system->hostname,
            'source' => 'none', 'address' => '', 'country_code' => '', 'country' => '',
            'latitude' => null, 'longitude' => null,
        ];
        if ($location['mode'] === 'manual' && is_numeric($location['latitude']) && is_numeric($location['longitude'])) {
            $self['source'] = 'manual';
            $self['latitude'] = (float)$location['latitude'];
            $self['longitude'] = (float)$location['longitude'];
        } else {
            foreach ($ownCandidates as $addr) {
                $geo = self::position(self::place($info[$addr] ?? null), $cities[$addr] ?? null);
                if ($geo !== null) {
                    $self = array_merge($self, ['source' => 'geoip', 'address' => $addr, 'geo' => $geo,
                        'country_code' => $geo['country_code'], 'country' => $geo['country']]);
                    break;
                }
            }
        }
        return [
            'self' => $self,
            'location' => $location,
            'peers' => $peers,
            'running' => $running,
            'types' => $types,
            'city' => $cityOn,
            'map' => array_intersect_key($loc->tiles(), array_flip(['mode', 'url', 'attribution'])),
            'database' => is_array($database) ? array_intersect_key($database, array_flip(['kind', 'built', 'attribution', 'rebuilding'])) : null,
        ];
    }

    public function getSettingsAction()
    {
        $mdl = new DeviceLocation();
        return ['settings' => [
            'tiles' => (string)$mdl->tiles,
            'tile_url' => (string)$mdl->tile_url,
            'tile_attribution' => (string)$mdl->tile_attribution,
        ]];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('settings'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('settings');
        $values = [];
        foreach (['tiles', 'tile_url', 'tile_attribution'] as $field) {
            $values[$field] = trim((string)($post[$field] ?? ''));
        }
        if (!in_array($values['tiles'], ['osm', 'custom', 'offline'], true)) {
            $values['tiles'] = 'osm';
        }
        return $this->saveValues($values, 'settings');
    }

    /** validate and save some fields of the model, validation keys "<prefix>.<field>" */
    private function saveValues(array $values, string $prefix): array
    {
        Config::getInstance()->lock();
        $mdl = new DeviceLocation();
        $mdl->setNodes($values);
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            if (array_key_exists($msg->getField(), $values)) {
                $validations[$prefix . '.' . $msg->getField()] = $msg->getMessage();
            }
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    public function getLocationAction()
    {
        return ['location' => self::locationValues(new DeviceLocation())];
    }

    public function setLocationAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('location'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('location');
        $values = [];
        foreach (['mode', 'latitude', 'longitude'] as $field) {
            $values[$field] = trim((string)($post[$field] ?? ''));
        }
        if ($values['mode'] !== 'manual') {
            $values['mode'] = 'auto';
        }
        return $this->saveValues($values, 'location');
    }
}
