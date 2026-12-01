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

namespace OPNsense\PolicyReport\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Data of the hover cards (www/js/ospolicy/ospolicy_hovercard.js), read only:
 *   GET lookup?ip=a,b,..   country / ASN (local database, see scripts/policy_report/ipinfo.py), address scope,
 *                          own address, connected network or route, known device, threat feed tables
 *   GET rdns?ip=a          reverse DNS through the firewall's own resolver (1 s timeout, cached by the script)
 *   GET services?ip=a      Internet Service Database matches (module PolicyIsdb, when installed)
 *   GET interfaces         all interfaces for the interface card (module PolicyNet, when installed)
 * No request leaves the firewall per address. Browser facing paths must not contain "log" (content blockers).
 * @package OPNsense\PolicyReport
 */
class IpinfoController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['rdns', 'services', 'interfaces'];

    private const MAX_ADDRESSES = 20;

    /**
     * @param string $param request parameter holding one or more addresses (comma separated)
     * @param int $max addresses to keep
     * @return array normalized, unique addresses
     */
    private function addresses(string $param, int $max): array
    {
        $result = [];
        foreach (explode(',', (string)$this->request->get($param, null, '')) as $value) {
            $value = trim(explode('%', $value)[0]);
            $packed = filter_var($value, FILTER_VALIDATE_IP) !== false ? @inet_pton($value) : false;
            if ($packed !== false) {
                $result[inet_ntop($packed)] = true;
            }
        }
        return array_slice(array_keys($result), 0, $max);
    }

    /**
     * @return array interface identifier => "port1 (LAN)" (PolicyNet port names when installed)
     */
    private function interfaceLabels(): array
    {
        $labels = [];
        if (class_exists('OPNsense\PolicyNet\InterfaceInventory')) {
            try {
                foreach ((new \OPNsense\PolicyNet\InterfaceInventory())->names() as $key => $item) {
                    $name = $item['name'] ?? '';
                    $alias = $item['alias'] ?? '';
                    $labels[$key] = $alias !== '' && $alias !== $name ? "$name ($alias)" : ($name ?: $alias);
                }
            } catch (\Throwable $e) {
                $labels = [];
            }
        }
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            if (empty($labels[$key])) {
                $labels[$key] = (string)$node->descr ?: strtoupper($key);
            }
        }
        return $labels;
    }

    /**
     * @param array $tables pf table names
     * @return array table => ['name' => title, 'kind' => feed|lockout, 'feed' => feed name]
     */
    private function threatLabels(array $tables): array
    {
        $feeds = [];
        if (class_exists('OPNsense\PolicyThreat\PolicyThreat')) {
            try {
                foreach ((new \OPNsense\PolicyThreat\PolicyThreat())->feeds->feed->iterateItems() as $feed) {
                    $title = (string)$feed->description;
                    $builtin = (string)$feed->builtin;
                    if (
                        $builtin !== '' && class_exists('OPNsense\PolicyThreat\FeedCatalog') &&
                        ($entry = \OPNsense\PolicyThreat\FeedCatalog::get($builtin)) !== null
                    ) {
                        $title = $entry['name'] ?? $title;
                    }
                    $feeds['pol_rep_' . $feed->name] = ['name' => $title ?: (string)$feed->name, 'feed' => (string)$feed->name];
                }
            } catch (\Throwable $e) {
                $feeds = [];
            }
        }
        $stock = [
            'sshlockout' => gettext('Login lockout (SSH / web GUI)'),
            'virusprot' => gettext('Overload protection'),
        ];
        $result = [];
        foreach ($tables as $table) {
            if (isset($feeds[$table])) {
                $result[$table] = ['name' => $feeds[$table]['name'], 'kind' => 'feed', 'feed' => $feeds[$table]['feed']];
            } else {
                $result[$table] = ['name' => $stock[$table] ?? $table, 'kind' => isset($stock[$table]) ? 'lockout' : 'feed', 'feed' => ''];
            }
        }
        return $result;
    }

    /**
     * IP information for up to 20 addresses
     */
    public function lookupAction()
    {
        $ips = $this->addresses('ip', self::MAX_ADDRESSES);
        if (empty($ips)) {
            return ['status' => 'error', 'message' => gettext('No valid address.')];
        }
        $response = json_decode((string)(new Backend())->configdpRun('policy_report ipinfo lookup', [implode(',', $ips)]), true);
        if (!is_array($response) || ($response['status'] ?? '') !== 'ok') {
            return ['status' => 'error', 'message' => gettext('The address lookup failed.')];
        }
        $labels = $this->interfaceLabels();
        $threats = $this->threatLabels($response['threat_tables'] ?? []);
        $response['database']['threat_count'] = count(array_filter(array_keys($threats), function ($table) {
            return str_starts_with($table, 'pol_rep_');
        }));
        foreach ($response['results'] as &$entry) {
            foreach (['self', 'network', 'route'] as $part) {
                if (!empty($entry[$part]['interface'])) {
                    $entry[$part]['label'] = $labels[$entry[$part]['interface']] ?? $entry[$part]['interface'];
                }
            }
            if (!empty($entry['host']['interface'])) {
                $entry['host']['interface_label'] = $labels[$entry['host']['interface']] ?? '';
            }
            $entry['threats'] = array_map(function ($table) use ($threats) {
                return array_merge(['table' => $table], $threats[$table] ?? ['name' => $table, 'kind' => 'feed', 'feed' => '']);
            }, $entry['threats'] ?? []);
        }
        unset($entry);
        unset($response['threat_tables']);
        $response['isdb'] = $this->isdbAvailable();
        return $response;
    }

    /**
     * reverse DNS of one address
     */
    public function rdnsAction()
    {
        $ips = $this->addresses('ip', 1);
        if (empty($ips)) {
            return ['status' => 'error'];
        }
        $response = json_decode((string)(new Backend())->configdpRun('policy_report ipinfo rdns', [$ips[0]]), true);
        return is_array($response) ? $response : ['status' => 'error'];
    }

    /**
     * ISDB integration hook: the Internet Service Database module (OPNsense\PolicyIsdb, owned by another part of
     * the plugin) offers an address lookup as configd action "policy_isdb lookup". Used only when the module
     * is installed, a failure only hides the section of the card.
     * @return bool
     */
    private function isdbAvailable(): bool
    {
        return is_file('/usr/local/opnsense/service/conf/actions.d/actions_policy_isdb.conf');
    }

    /**
     * Internet Service Database matches of one address (slower than lookup, loaded on its own)
     */
    public function servicesAction()
    {
        $ips = $this->addresses('ip', 1);
        if (empty($ips) || !$this->isdbAvailable()) {
            return ['status' => 'unavailable', 'services' => []];
        }
        try {
            $response = json_decode((string)(new Backend())->configdpRun('policy_isdb lookup', [$ips[0]]), true);
        } catch (\Throwable $e) {
            $response = null;
        }
        if (!is_array($response) || ($response['status'] ?? '') !== 'ok') {
            return ['status' => 'error', 'services' => []];
        }
        $services = [];
        foreach ($response['services'] ?? [] as $service) {
            $ports = [];
            $match = '';
            foreach ($service['tuples'] ?? [] as $tuple) {
                $ports[] = trim(($tuple['proto'] ?? '') . '/' . ($tuple['ports'] ?? ''), '/');
                $match = $match ?: ($tuple['match'] ?? '');
            }
            $services[] = [
                'name' => (string)($service['name'] ?? ''),
                'vendor' => (string)($service['vendor'] ?? ''),
                'direction' => (string)($service['direction'] ?? ''),
                'custom' => !empty($service['custom']),
                'ports' => array_values(array_unique(array_filter($ports))),
                'match' => $match,
            ];
        }
        return ['status' => 'ok', 'services' => $services];
    }

    /**
     * interfaces for the interface card, keyed by identifier, with the device => identifier map
     */
    public function interfacesAction()
    {
        $result = ['status' => 'ok', 'interfaces' => [], 'devices' => []];
        if (!class_exists('OPNsense\PolicyNet\InterfaceInventory')) {
            return ['status' => 'unavailable'] + $result;
        }
        $keep = [
            'id', 'identifier', 'device', 'name', 'descr', 'kind', 'type', 'enabled', 'mac', 'parent', 'tag',
            'members', 'ipv4', 'ipv6', 'link', 'speed', 'role', 'admin_access', 'admin_access6', 'management',
            'dhcp', 'policies', 'snat', 'mtu',
        ];
        try {
            $inventory = new \OPNsense\PolicyNet\InterfaceInventory();
            $pending = $inventory->rows();
            while (!empty($pending)) {
                $item = array_shift($pending);
                $pending = array_merge($pending, $item['_children'] ?? []);
                $row = array_intersect_key($item, array_flip($keep));
                $row['parent_name'] = !empty($item['parent']) ? $inventory->nameOf($item['parent']) : '';
                $key = !empty($item['identifier']) ? $item['identifier'] : $item['device'];
                $result['interfaces'][$key] = $row;
                if (!empty($item['device'])) {
                    $result['devices'][$item['device']] = $key;
                }
            }
        } catch (\Throwable $e) {
            return ['status' => 'error', 'interfaces' => [], 'devices' => []];
        }
        return $result;
    }
}
