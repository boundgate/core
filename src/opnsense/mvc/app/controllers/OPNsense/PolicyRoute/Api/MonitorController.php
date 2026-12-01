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

namespace OPNsense\PolicyRoute\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyRoute\PolicyRoute;
use OPNsense\PolicyRoute\Sync;
use OPNsense\Routing\Gateways;

/**
 * Routing Monitor: the kernel routing table (IPv4 and IPv6) with the type of each route (connected, static,
 * SD-WAN, kernel, local) and the distance of the static route behind it, plus configured routes that are not
 * installed (standby, unresolved).
 *
 *   routes                          {rows: [...], defaults: {inet, inet6}}
 *   policy_routes                   {rows: [...]} policy routes in evaluation order with their match counters
 */
class MonitorController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['routes', 'policyRoutes'];

    public function routesAction()
    {
        $table = json_decode((string)(new Backend())->configdRun('interface routes list -n json'), true);
        $table = is_array($table) ? $table : [];

        /* device -> interface key */
        $devices = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            if ((string)$node->if !== '') {
                $devices[(string)$node->if] = $key;
            }
        }

        $mdl = new PolicyRoute();
        $resolved = Sync::resolve($mdl, new Gateways());
        $plan = Sync::plan($resolved);
        /* "family|network|gateway address" => configured route entry */
        $configured = [];
        foreach ($plan['routes'] as $key => $list) {
            [$family, $network] = explode('|', $key, 2);
            $configured[$family . '|' . $network] = $list;
        }
        $zoneMembers = Sync::zoneMembers();
        $rows = [];
        $seen = [];
        foreach ($table as $route) {
            $family = ($route['proto'] ?? '') === 'ipv6' ? 'inet6' : 'inet';
            $dst = (string)($route['destination'] ?? '');
            $gateway = (string)($route['gateway'] ?? '');
            $flags = (string)($route['flags'] ?? '');
            $netif = (string)($route['netif'] ?? '');
            if ($dst === 'default') {
                $network = PolicyRoute::DEFAULTS[$family];
            } elseif (strpos($dst, '/') === false) {
                $network = PolicyRoute::normalize(explode('%', $dst)[0]);
            } else {
                $network = PolicyRoute::normalize(preg_replace('/%[^\/]+/', '', $dst));
            }
            $gwAddress = str_starts_with($gateway, 'link#') ? '' : explode('%', $gateway)[0];
            $isLocal = $netif === 'lo0' || str_starts_with($netif, 'ospx') || strpos($flags, 'H') !== false && $gwAddress === '' ||
                str_starts_with($dst, 'fe80:') || $dst === '::1' || str_starts_with($dst, '127.');
            $type = 'kernel';
            $distance = null;
            $route_uuid = null;
            $zone = null;
            $zoneMember = null;
            if ($dst === 'default') {
                $type = 'static';
                /* default route of an SD-WAN zone: the kernel uses one member's gateway (moved by the prober) */
                $of = Sync::zoneRouteOf($resolved, $plan, $family, $network, $gwAddress, $zoneMembers);
                if ($of !== null) {
                    $distance = $of['route']['distance'];
                    $route_uuid = $of['route']['uuid'];
                    $zone = $of['route']['zone'];
                    $zoneMember = $of['member']['descr'];
                }
                foreach ($zone === null ? $plan['defaults'][$family] : [] as $entry) {
                    if ($entry['address'] !== '' && $gwAddress !== '' && @inet_pton($entry['address']) === @inet_pton($gwAddress)) {
                        $distance = $entry['distance'];
                        $route_uuid = $entry['uuid'];
                        $zone = $entry['zone'];
                        break;
                    }
                }
            } elseif (strpos($flags, 'B') !== false || strpos($flags, 'R') !== false && strpos($flags, 'S') !== false) {
                $type = 'blackhole';
                $list = $configured[$family . '|' . $network] ?? [];
                $distance = $list[0]['distance'] ?? null;
                $route_uuid = $list[0]['uuid'] ?? null;
            } elseif (strpos($flags, 'G') !== false) {
                $type = strpos($flags, 'S') !== false ? 'static' : 'kernel';
                $list = $configured[$family . '|' . $network] ?? [];
                if (!empty($list)) {
                    $distance = $list[0]['distance'];
                    $route_uuid = $list[0]['uuid'];
                    $zone = $list[0]['zone'];
                    $of = $zone !== null ? Sync::zoneRouteOf($resolved, $plan, $family, $network, $gwAddress, $zoneMembers) : null;
                    $zoneMember = $of !== null ? $of['member']['descr'] : null;
                }
            } elseif ($isLocal) {
                $type = 'local';
            } elseif ($gwAddress === '') {
                $type = 'connected';
                $distance = 0;
            }
            if ($zone !== null && $type === 'static') {
                $type = 'sdwan';
            }
            if ($route_uuid !== null) {
                $seen[$route_uuid] = true;
            }
            $rows[] = [
                'family' => $family,
                'network' => $network !== '' ? $network : $dst,
                'gateway' => $gwAddress,
                'device' => $netif,
                'interface' => $devices[$netif] ?? '',
                'zone' => $zone,
                'zone_member' => $zoneMember,
                'flags' => $flags,
                'distance' => $distance,
                'type' => $type,
                'state' => 'installed',
                'route' => $route_uuid,
            ];
        }
        /* configured, not installed */
        foreach ($resolved as $uuid => $entry) {
            if (!$entry['enabled'] || isset($seen[$uuid])) {
                continue;
            }
            foreach ($entry['networks'] as $network) {
                $rows[] = [
                    'family' => $entry['family'],
                    'network' => $network,
                    'gateway' => $entry['address'],
                    'device' => '',
                    'interface' => $entry['member'] ?? ($entry['zone'] === null && !$entry['blackhole'] ? $entry['interface'] : ''),
                    'zone' => $entry['zone'],
                    'flags' => '',
                    'distance' => $entry['distance'],
                    'type' => $entry['blackhole'] ? 'blackhole' : ($entry['zone'] !== null ? 'sdwan' : 'static'),
                    'state' => $entry['gateway'] === null || $entry['error'] !== '' ? 'unresolved' : 'standby',
                    'route' => $uuid,
                    'error' => $entry['error'],
                ];
            }
        }
        return ['rows' => $rows];
    }
    /**
     * Policy routes (read only) with the counters of their pf rules (ridentifier per route, see PolicyRoutes):
     * packets / bytes / sessions matched by the route since the last filter reload.
     */
    public function policyRoutesAction()
    {
        $mdl = new PolicyRoute();
        $counters = \OPNsense\PolicyRoute\PolicyRoutes::counters();
        $loaded = [];
        foreach (\OPNsense\PolicyRoute\PolicyRoutes::loadedAnchors() as $ctx) {
            foreach ($ctx['routes'] ?? [] as $uuid) {
                $loaded[$uuid] = true;
            }
        }
        $ifs = PolicyRoute::interfaces();
        $gws = new Gateways();
        $rows = [];
        $pos = ['inet' => 0, 'inet6' => 0];
        foreach ($mdl->policy_routes->policy_route->sortedBy(['sequence']) as $node) {
            $uuid = $node->getAttribute('uuid');
            $family = (string)$node->family === 'inet6' ? 'inet6' : 'inet';
            $c = $counters[\OPNsense\PolicyRoute\PolicyRoutes::ridentifier($uuid)] ?? [];
            $srcintf = array_values(array_filter(explode(',', (string)$node->srcintf)));
            $gateway = (string)$node->gateway;
            if ((string)$node->gateway_mode === 'dynamic' && (string)$node->interface !== '') {
                $gateway = (string)$gws->getInterfaceGateway((string)$node->interface, $family, false, 'gateway');
            }
            $rows[] = [
                'uuid' => $uuid,
                '_pos' => ++$pos[$family],
                'family' => $family,
                'enabled' => (string)$node->enabled,
                'srcintf' => implode(',', $srcintf),
                '%srcintf' => implode(',', array_map(fn($k) => $k === 'any' ? 'any' : ($ifs[$k]['descr'] ?? $k), $srcintf)),
                'source' => (string)$node->source,
                'source_not' => (string)$node->source_not,
                'destination' => (string)$node->destination,
                'destination_not' => (string)$node->destination_not,
                'internet_service' => (string)$node->internet_service,
                'protocol' => (string)$node->protocol,
                'src_port_start' => (string)$node->src_port_start,
                'src_port_end' => (string)$node->src_port_end,
                'dst_port_start' => (string)$node->dst_port_start,
                'dst_port_end' => (string)$node->dst_port_end,
                'tos' => (string)$node->tos,
                'tos_mask' => (string)$node->tos_mask,
                'action' => (string)$node->action,
                'interface' => (string)$node->interface,
                'gateway_address' => $gateway,
                'comments' => (string)$node->comments,
                'hits' => $c['packets'] ?? 0,
                'bytes' => $c['bytes'] ?? 0,
                'states' => $c['states'] ?? 0,
                'active' => isset($loaded[$uuid]),
            ];
        }
        return ['rows' => $rows];
    }
}
