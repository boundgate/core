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

namespace OPNsense\PolicyRoute;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Routes\Route;
use OPNsense\Routing\Gateways;

/**
 * Static routes -> system routing.
 *
 * Default routes (0.0.0.0/0, ::/0) select the default gateway of their family: the gateway of every enabled default
 * route becomes an upstream ("default gateway") entry with priority = distance, every other upstream gateway of that
 * family loses the flag. The kernel default route is then the stock choice: the upstream gateway with the lowest
 * priority (the lowest distance); with gateway switching the next one takes over when it is down. A default route
 * to an SD-WAN zone selects the best member (member priority, cost, member order) as kernel default; the forwarded
 * traffic of policies to the zone is steered per session by the SD-WAN rules (route-to), not by this route.
 *
 * Every other route becomes a system static route (//staticroutes) owned by the route (uuids in stock_routes). Of
 * several routes to one destination only the lowest distance is installed (the others are standby). Gateway
 * addresses without a gateway entry get a managed entry (not upstream, monitoring off).
 */
class Sync
{
    const MANAGED_DESCR = 'Static route gateway (managed)';

    /**
     * Resolve every route against the current interfaces, gateways and SD-WAN zones.
     * @param PolicyRoute $mdl
     * @param Gateways $gws
     * @param bool $create create missing gateway entries (apply), otherwise unresolved
     * @return array uuid => [uuid, enabled, family, default, networks, distance, priority, interface, zone, blackhole,
     *               gateway (name|null), address, dynamic, member (zone member interface), error]
     */
    public static function resolve(PolicyRoute $mdl, Gateways $gws, bool $create = false): array
    {
        $all = $gws->getGateways();
        $members = self::zoneMembers();
        $result = [];
        foreach ($mdl->routes->route->iterateItems() as $uuid => $route) {
            $family = (string)$route->family;
            $intf = (string)$route->interface;
            $entry = [
                'uuid' => $uuid,
                'enabled' => !empty((string)$route->enabled),
                'family' => $family,
                'default' => PolicyRoute::isDefault($route),
                'networks' => $mdl->destinations($route),
                'distance' => (int)(string)$route->distance,
                'priority' => (int)(string)$route->priority,
                'interface' => $intf,
                'zone' => null,
                'blackhole' => $intf === PolicyRoute::BLACKHOLE,
                'gateway' => null,
                'address' => '',
                'dynamic' => false,
                'member' => null,
                'error' => '',
            ];
            if ($entry['blackhole']) {
                $entry['gateway'] = $family === 'inet' ? 'Null4' : 'Null6';
            } elseif (str_starts_with($intf, PolicyRoute::ZONE_PREFIX)) {
                $zone = substr($intf, strlen(PolicyRoute::ZONE_PREFIX));
                $entry['zone'] = $zone;
                foreach (self::memberOrder($members[$zone] ?? [], $family) as $member) {
                    $gw = $member['gateways'][$family] ?? null;
                    if (!empty($member['enabled']) && $gw !== null && !empty($gw['address'])) {
                        $entry['gateway'] = $gw['name'];
                        $entry['address'] = $gw['address'];
                        $entry['dynamic'] = !empty($gw['dynamic']);
                        $entry['member'] = $member['interface'];
                        break;
                    }
                }
                if ($entry['gateway'] === null) {
                    $entry['error'] = gettext('No SD-WAN member of this zone has a gateway for this IP version.');
                }
            } elseif ((string)$route->gateway_mode === 'dynamic') {
                $entry['dynamic'] = true;
                $name = $gws->getInterfaceGateway($intf, $family, false, 'name');
                if ($name !== null) {
                    $entry['gateway'] = $name;
                    $entry['address'] = (string)$gws->getInterfaceGateway($intf, $family, false, 'gateway');
                } else {
                    /* dynamic gateway without address yet (no DHCP / RA answer): keep the name for the default selection */
                    foreach ($all as $gw) {
                        if (($gw['interface'] ?? '') === $intf && ($gw['ipprotocol'] ?? '') === $family && empty($gw['is_loopback'])) {
                            $entry['gateway'] = $gw['name'];
                            break;
                        }
                    }
                    /* a tunnel interface without remote tunnel IP: route to the interface itself (point-to-point) */
                    $entry['error'] = $entry['gateway'] !== null && PolicyRoute::tunnelWithoutRemote($intf, $family) ? ''
                        : gettext('The interface has no gateway (yet).');
                }
            } else {
                $address = trim((string)$route->gateway);
                $entry['address'] = $address;
                foreach ($all as $gw) {
                    if (
                        ($gw['ipprotocol'] ?? '') === $family && !empty($gw['gateway']) && Util::isIpAddress($gw['gateway']) &&
                        Util::isIpAddress($address) && inet_pton($gw['gateway']) === inet_pton($address) && empty($gw['disabled'])
                    ) {
                        $entry['gateway'] = $gw['name'];
                        break;
                    }
                }
                if ($entry['gateway'] === null && $create && Util::isIpAddress($address)) {
                    $entry['gateway'] = self::createGateway($gws, $intf, $family, $address);
                } elseif ($entry['gateway'] === null) {
                    $entry['error'] = gettext('No gateway entry for this address yet (created by the apply).');
                }
            }
            $result[$uuid] = $entry;
        }
        return $result;
    }

    /**
     * @return array zone name => members in selection order (member priority, cost, configuration order)
     */
    public static function zoneMembers(): array
    {
        if (!class_exists('OPNsense\\PolicySdwan\\Members')) {
            return [];
        }
        try {
            $resolved = \OPNsense\PolicySdwan\Members::resolve();
        } catch (\Throwable $e) {
            return [];
        }
        $result = [];
        $seq = 0;
        foreach ($resolved as $member) {
            $member['_seq'] = $seq++;
            $result[$member['zone_name']][] = $member;
        }
        foreach ($result as &$list) {
            usort($list, fn($a, $b) => [$a['priority'], $a['cost'], $a['_seq']] <=> [$b['priority'], $b['cost'], $b['_seq']]);
        }
        return $result;
    }

    /**
     * Members of a zone in kernel default selection order for one family: fallback priority (priority6 for IPv6), cost,
     * then member order (port order, port2 before port3), as the SD-WAN prober.
     * @param array $members zoneMembers() list of one zone
     * @param string $family inet / inet6
     * @return array
     */
    public static function memberOrder(array $members, string $family): array
    {
        /* same order as the prober (PolicySdwan\DefaultRoute::order()): fallback priority (priority6 for IPv6), cost,
           member order = port order of Members::resolve(); the current default holder does not win ties */
        $prio = fn($m) => $family === 'inet6' && isset($m['priority6']) ? $m['priority6'] : $m['priority'];
        usort($members, fn($a, $b) => [$prio($a), $a['cost'], $a['_seq']] <=> [$prio($b), $b['cost'], $b['_seq']]);
        return $members;
    }

    /**
     * Gateways of the members of an SD-WAN zone for one family (a zone route takes the members' gateways), in
     * kernel selection order, with the health of the SD-WAN prober.
     * @param array $members zoneMembers() list of one zone
     * @param string $family inet / inet6
     * @param string|null $firewall gateway address the kernel route of the zone uses now (traffic of the firewall
     *                    itself and traffic without SD-WAN policy), null: none
     * @param array|null $state prober state (State::read()), null: read it
     * @return array list of [uuid, interface, descr, device, enabled, gateway (name), address,
     *               health (alive|degraded|dead|unknown), firewall (bool)]
     */
    public static function zoneGateways(array $members, string $family, ?string $firewall, ?array $state = null): array
    {
        $hasState = class_exists('OPNsense\\PolicySdwan\\State');
        if ($state === null && $hasState) {
            $state = \OPNsense\PolicySdwan\State::read();
        }
        $result = [];
        foreach (self::memberOrder($members, $family) as $member) {
            $gw = $member['gateways'][$family] ?? null;
            if ($gw === null || empty($gw['address'])) {
                continue;
            }
            $health = $hasState ? \OPNsense\PolicySdwan\State::memberState($state, $member['uuid'], $family) : 'unknown';
            if ($health === 'alive') {
                /* alive, but an SLA target of a health check of this family missed: degraded */
                foreach ($state['checks'] ?? [] as $check) {
                    if (($check['family'] ?? $family) !== $family) {
                        continue;
                    }
                    $sla = $check['members'][$member['uuid']]['sla'] ?? [];
                    if (is_array($sla) && in_array(false, $sla, true)) {
                        $health = 'degraded';
                        break;
                    }
                }
            }
            $result[] = [
                'uuid' => $member['uuid'],
                'interface' => $member['interface'],
                'descr' => $member['descr'],
                'device' => $member['device'],
                'enabled' => !empty($member['enabled']),
                'gateway' => $gw['name'],
                'address' => $gw['address'],
                'health' => empty($member['enabled']) ? 'unknown' : $health,
                'firewall' => $firewall !== null && Util::isIpAddress($firewall) && Util::isIpAddress($gw['address']) &&
                    inet_pton($firewall) === inet_pton($gw['address']),
            ];
        }
        return $result;
    }

    /**
     * Gateway address of the kernel route to a network (route -n get), null when there is none or it has no gateway.
     * @param string $network "0.0.0.0/0", "10.0.0.0/8", ...
     * @param string $family
     * @return string|null
     */
    public static function kernelGateway(string $network, string $family): ?string
    {
        $default = $network === PolicyRoute::DEFAULTS[$family];
        [$addr, $bits] = array_pad(explode('/', $network, 2), 2, null);
        $cmd = $default ? sprintf('/sbin/route -n get %s default 2>/dev/null', $family === 'inet6' ? '-inet6' : '-inet') :
            sprintf('/sbin/route -n get %s -net %s 2>/dev/null', $family === 'inet6' ? '-inet6' : '-inet',
                escapeshellarg($addr . ($bits !== null ? '/' . (int)$bits : '')));
        $out = [];
        exec($cmd, $out);
        $result = [];
        foreach ($out as $line) {
            if (preg_match('/^\s*([a-z ]+):\s*(\S+)/', $line, $m)) {
                $result[trim($m[1])] = $m[2];
            }
        }
        $gw = explode('%', $result['gateway'] ?? '')[0];
        /* the kernel answers with the covering route when there is none for the network itself */
        if (!$default && isset($result['destination']) && Util::isIpAddress($result['destination']) &&
            inet_pton($result['destination']) !== @inet_pton($addr)) {
            return null;
        }
        return Util::isIpAddress($gw) ? $gw : null;
    }

    /**
     * The zone route behind a kernel route: the enabled zone route of the network (default route: the winning
     * default) whose zone has a member with this gateway.
     * @param array $resolved resolve() output
     * @param array $plan plan() output
     * @param string $family
     * @param string $network normalized network of the kernel route
     * @param string $gateway gateway address of the kernel route
     * @param array|null $members zoneMembers()
     * @return array|null ['route' => resolve() entry, 'member' => zoneMembers() entry]
     */
    public static function zoneRouteOf(array $resolved, array $plan, string $family, string $network, string $gateway, ?array $members = null): ?array
    {
        if (!Util::isIpAddress($gateway)) {
            return null;
        }
        $members = $members ?? self::zoneMembers();
        if ($network === PolicyRoute::DEFAULTS[$family]) {
            $candidates = array_slice($plan['defaults'][$family] ?? [], 0, 1);
        } else {
            $candidates = $plan['routes'][$family . '|' . $network] ?? [];
        }
        foreach ($candidates as $entry) {
            if (empty($entry['zone'])) {
                continue;
            }
            foreach ($members[$entry['zone']] ?? [] as $member) {
                $address = $member['gateways'][$family]['address'] ?? '';
                if (Util::isIpAddress($address) && inet_pton($address) === inet_pton($gateway)) {
                    return ['route' => $entry, 'member' => $member];
                }
            }
        }
        return null;
    }

    /**
     * Add a gateway entry for an address (not upstream, monitoring off).
     * @return string gateway name
     */
    private static function createGateway(Gateways $gws, string $intf, string $family, string $address): string
    {
        $taken = [];
        foreach ($gws->gateway_item->iterateItems() as $item) {
            $taken[strtolower((string)$item->name)] = true;
        }
        foreach ($gws->getGateways() as $gw) {
            $taken[strtolower((string)$gw['name'])] = true;
        }
        $cfg = Config::getInstance()->object();
        $descr = isset($cfg->interfaces->$intf) && !empty((string)$cfg->interfaces->$intf->descr)
            ? (string)$cfg->interfaces->$intf->descr : $intf;
        $base = substr(trim(strtoupper(preg_replace('/[^A-Za-z0-9_]+/', '_', $descr)), '_') ?: strtoupper($intf), 0, 20);
        $suffix = $family === 'inet6' ? '_RT6' : '_RT';
        $name = $base . $suffix;
        for ($i = 2; isset($taken[strtolower($name)]); $i++) {
            $name = $base . '_' . $i . $suffix;
        }
        $gws->gateway_item->Add()->setNodes([
            'disabled' => '0',
            'name' => $name,
            'descr' => self::MANAGED_DESCR,
            'interface' => $intf,
            'ipprotocol' => $family,
            'gateway' => $address,
            'defaultgw' => '0',
            'fargw' => '0',
            'monitor_disable' => '1',
            'priority' => '255',
            'weight' => '1',
        ]);
        return $name;
    }

    /**
     * Plan of the kernel state: default candidates per family and the installed static routes.
     * @param array $resolved resolve() output
     * @return array ['defaults' => [family => [entry, ...] by distance], 'owned' => [family => bool],
     *                'routes' => ["family|network" => [winner entry, standby entries]]]
     */
    public static function plan(array $resolved): array
    {
        $defaults = ['inet' => [], 'inet6' => []];
        $owned = ['inet' => false, 'inet6' => false];
        $routes = [];
        foreach ($resolved as $entry) {
            if ($entry['default']) {
                $owned[$entry['family']] = true;
                if ($entry['enabled'] && $entry['gateway'] !== null) {
                    $defaults[$entry['family']][] = $entry;
                }
                continue;
            }
            if (!$entry['enabled'] || $entry['gateway'] === null) {
                continue;
            }
            foreach ($entry['networks'] as $network) {
                $routes[$entry['family'] . '|' . $network][] = $entry;
            }
        }
        $order = fn($a, $b) => [$a['distance'], $a['priority']] <=> [$b['distance'], $b['priority']];
        foreach ($defaults as &$list) {
            usort($list, $order);
        }
        foreach ($routes as &$list) {
            usort($list, $order);
        }
        return ['defaults' => $defaults, 'owned' => $owned, 'routes' => $routes];
    }

    /**
     * Write the plan into the gateway entries and the system static routes (one configuration save).
     * @return array ['deletes' => [network, ...] removed kernel routes to drop, 'changed' => bool]
     */
    public static function apply(): array
    {
        $mdl = new PolicyRoute();
        $gws = new Gateways();
        $resolved = self::resolve($mdl, $gws, true);
        $plan = self::plan($resolved);

        /* default gateway selection: gateway name => priority */
        foreach (['inet', 'inet6'] as $family) {
            if (!$plan['owned'][$family]) {
                continue;
            }
            $want = [];
            foreach ($plan['defaults'][$family] as $entry) {
                if (!isset($want[$entry['gateway']])) {
                    $want[$entry['gateway']] = min(255, max(1, $entry['distance']));
                }
            }
            $seen = [];
            foreach ($gws->gateway_item->iterateItems() as $item) {
                if ((string)$item->ipprotocol !== $family) {
                    continue;
                }
                $name = (string)$item->name;
                if (isset($want[$name])) {
                    $seen[$name] = true;
                    $item->defaultgw = '1';
                    $item->priority = (string)$want[$name];
                } elseif (!empty((string)$item->defaultgw)) {
                    $item->defaultgw = '0';
                }
            }
            /* dynamic gateways without configuration entry (e.g. WAN_DHCP): add one carrying the flag */
            foreach ($gws->getGateways() as $gw) {
                $name = (string)$gw['name'];
                if (!isset($want[$name]) || isset($seen[$name]) || ($gw['ipprotocol'] ?? '') !== $family || empty($gw['virtual'])) {
                    continue;
                }
                $gws->gateway_item->Add()->setNodes([
                    'disabled' => '0',
                    'name' => $name,
                    'descr' => (string)($gw['descr'] ?? ''),
                    'interface' => (string)$gw['interface'],
                    'ipprotocol' => $family,
                    'gateway' => 'dynamic',
                    'defaultgw' => '1',
                    'fargw' => '0',
                    'monitor_disable' => '1',
                    'priority' => (string)$want[$name],
                    'weight' => '1',
                ]);
                $seen[$name] = true;
            }
        }

        /* system static routes */
        $stock = new Route();
        $existing = [];
        foreach ($stock->route->iterateItems() as $uuid => $node) {
            $existing[$uuid] = $node;
        }
        $owners = [];
        foreach ($mdl->routes->route->iterateItems() as $uuid => $route) {
            $owners[$uuid] = array_values(array_filter(explode(',', (string)$route->stock_routes)));
        }
        $keep = [];
        $newOwned = array_fill_keys(array_keys($owners), []);
        $desired = [];
        foreach ($plan['routes'] as $key => $list) {
            [$family, $network] = explode('|', $key, 2);
            $winner = $list[0];
            $desired[$network] = true;
            $found = null;
            foreach ($owners[$winner['uuid']] ?? [] as $stockUuid) {
                if (isset($existing[$stockUuid]) && !isset($keep[$stockUuid]) &&
                    PolicyRoute::normalize((string)$existing[$stockUuid]->network) === $network) {
                    $found = $stockUuid;
                    break;
                }
            }
            $node = $found !== null ? $existing[$found] : $stock->route->Add();
            $route = $mdl->getNodeByReference('routes.route.' . $winner['uuid']);
            $descr = $route !== null && (string)$route->comments !== '' ? (string)$route->comments : gettext('Static route');
            $node->network = $network;
            $node->gateway = $winner['gateway'];
            $node->descr = substr($descr, 0, 255);
            $node->enabled = '1';
            $stockUuid = $found ?? $node->getAttribute('uuid');
            $keep[$stockUuid] = true;
            $newOwned[$winner['uuid']][] = $stockUuid;
        }
        $deletes = [];
        /* routes deleted since the last apply are only known by the managed list */
        $owners['_managed'] = array_values(array_filter(explode(',', (string)$mdl->general->managed)));
        foreach ($owners as $owner => $list) {
            foreach ($list as $stockUuid) {
                if (isset($keep[$stockUuid]) || !isset($existing[$stockUuid])) {
                    continue;
                }
                $network = PolicyRoute::normalize((string)$existing[$stockUuid]->network);
                if ($network !== '' && !isset($desired[$network])) {
                    $deletes[] = $network;
                }
                $stock->route->del($stockUuid);
                unset($existing[$stockUuid]);
            }
        }
        foreach ($mdl->routes->route->iterateItems() as $uuid => $route) {
            $route->stock_routes = implode(',', $newOwned[$uuid] ?? []);
        }
        $mdl->general->managed = implode(',', array_keys($keep));

        $before = Config::getInstance()->object()->asXML();
        $gws->serializeToConfig(false, true);
        $stock->serializeToConfig(false, true);
        $mdl->serializeToConfig(false, true);
        $changed = Config::getInstance()->object()->asXML() !== $before;
        if ($changed) {
            Config::getInstance()->save();
        }
        return ['deletes' => array_values(array_unique($deletes)), 'changed' => $changed];
    }
}
