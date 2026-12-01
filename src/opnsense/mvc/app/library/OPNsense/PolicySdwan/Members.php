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

namespace OPNsense\PolicySdwan;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Routing\Gateways;

/**
 * SD-WAN members: resolution to devices and gateways, and the stock gateway entries the members need.
 *
 * A member gateway is either "dynamic" (empty field: the gateway of the interface, static or learnt by
 * DHCP / PPPoE) or an address. For an address the existing gateway entry of the interface with that address is
 * used (e.g. the WAN gateway, never modified), otherwise a managed entry is created ("SD-WAN member" in its
 * description): not upstream (no default route), monitoring disabled (the SD-WAN prober measures the members,
 * dpinger must not act on them).
 */
class Members
{
    const MANAGED_DESCR = 'SD-WAN member (managed)';
    const FAMILY_FIELDS = ['inet' => 'gateway', 'inet6' => 'gateway6'];

    /**
     * @param object $item gateway_item node
     * @return bool created by sync()
     */
    public static function isManaged($item): bool
    {
        return strpos((string)$item->descr, self::MANAGED_DESCR) === 0;
    }

    /**
     * Create, update or remove the managed gateway entries for the member gateway addresses (not saved: the
     * caller saves the configuration together with the SD-WAN model).
     * @param PolicySdwan $mdl
     * @return array validation errors of the gateway entries (empty when fine)
     */
    public static function syncGateways(PolicySdwan $mdl): array
    {
        $gws = new Gateways();
        $items = [];
        $names = [];
        foreach ($gws->gateway_item->iterateItems() as $uuid => $item) {
            $items[$uuid] = $item;
            $names[strtolower((string)$item->name)] = true;
        }
        $keep = [];
        $changed = false;
        foreach ($mdl->members->member->iterateItems() as $member) {
            $intf = (string)$member->interface;
            foreach (self::FAMILY_FIELDS as $family => $field) {
                $address = (string)$member->$field;
                if ($address === '' || !Util::isIpAddress($address)) {
                    continue;
                }
                $found = null;
                foreach ($items as $uuid => $item) {
                    if (
                        (string)$item->interface === $intf && (string)$item->ipprotocol === $family &&
                        Util::isIpAddress((string)$item->gateway) &&
                        inet_pton((string)$item->gateway) === inet_pton($address)
                    ) {
                        $found = $uuid;
                        break;
                    }
                }
                if ($found === null) {
                    /* reuse the managed entry of this interface and family, the address changed */
                    foreach ($items as $uuid => $item) {
                        if (
                            self::isManaged($item) && !isset($keep[$uuid]) &&
                            (string)$item->interface === $intf && (string)$item->ipprotocol === $family
                        ) {
                            $item->gateway = $address;
                            $found = $uuid;
                            $changed = true;
                            break;
                        }
                    }
                }
                if ($found === null) {
                    $name = self::gatewayName($intf, $family, $names);
                    $names[strtolower($name)] = true;
                    $node = $gws->gateway_item->Add();
                    $node->setNodes([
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
                    $found = $node->getAttribute('uuid');
                    $items[$found] = $node;
                    $changed = true;
                }
                $keep[$found] = true;
            }
        }
        /* managed entries no member needs anymore, unless something else uses them by now */
        $raw = null;
        foreach ($items as $uuid => $item) {
            if (!self::isManaged($item) || isset($keep[$uuid])) {
                continue;
            }
            $raw = $raw ?? self::configWithoutGateways();
            if (!preg_match('/>' . preg_quote((string)$item->name, '/') . '</', $raw)) {
                $gws->gateway_item->del($uuid);
                $changed = true;
            }
        }
        if (!$changed) {
            return [];
        }
        $errors = [];
        foreach ($gws->performValidation() as $message) {
            $errors[] = $message->getMessage();
        }
        if (empty($errors)) {
            $gws->serializeToConfig(false, true);
        }
        return $errors;
    }

    /**
     * @return string config.xml without the gateway entries (to find other references by name)
     */
    private static function configWithoutGateways(): string
    {
        $xml = Config::getInstance()->object()->asXML();
        return (string)preg_replace('/<Gateways\b.*?<\/Gateways>/s', '', $xml);
    }

    /**
     * @param string $intf interface key
     * @param string $family inet / inet6
     * @param array $taken lowercase names in use
     * @return string unique gateway name, e.g. OVHWAN_GW / OVHWAN_GW6
     */
    public static function gatewayName(string $intf, string $family, array $taken): string
    {
        $cfg = Config::getInstance()->object();
        $descr = isset($cfg->interfaces->$intf) && !empty((string)$cfg->interfaces->$intf->descr)
            ? (string)$cfg->interfaces->$intf->descr : $intf;
        $base = strtoupper(preg_replace('/[^A-Za-z0-9_]+/', '_', $descr));
        $base = substr(trim($base, '_') ?: strtoupper($intf), 0, 24);
        $suffix = $family == 'inet6' ? '_GW6' : '_GW';
        $name = $base . $suffix;
        for ($i = 2; isset($taken[strtolower($name)]); $i++) {
            $name = $base . '_' . $i . $suffix;
        }
        return $name;
    }

    /** v4 / v6 addressing modes whose gateway is learnt (DHCP, PPPoE, SLAAC, DHCPv6, prefix delegation, tunnels) */
    const DYNAMIC_MODES = [
        'inet' => ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'],
        'inet6' => ['dhcp6', 'slaac', 'pppoe', '6rd', '6to4', 'track6'],
    ];

    /**
     * @param string $intf interface key
     * @return array family => 'dynamic' (gateway learnt), 'static' (address configured) or 'none'
     */
    public static function addressing(string $intf): array
    {
        $cfg = Config::getInstance()->object();
        $node = isset($cfg->interfaces->$intf) ? $cfg->interfaces->$intf : null;
        $result = [];
        foreach (['inet' => 'ipaddr', 'inet6' => 'ipaddrv6'] as $family => $field) {
            $mode = $node !== null ? strtolower((string)$node->$field) : '';
            if (in_array($mode, self::DYNAMIC_MODES[$family], true)) {
                $result[$family] = 'dynamic';
            } elseif ($mode !== '' && Util::isIpAddress($mode)) {
                $result[$family] = 'static';
            } else {
                $result[$family] = 'none';
            }
        }
        return $result;
    }

    /**
     * Members with device and gateways resolved.
     * @param PolicySdwan|null $mdl
     * @param Gateways|null $gws
     * @return array uuid => [uuid, enabled, interface, device, descr, zone, zone_name, cost, priority, weight (0 =
     *               automatic), volume_ratio (0 = automatic), est_up / est_down (estimated bandwidth of the interface,
     *               kbit/s, 0 = none), spillover_up / spillover_down (effective kbit/s thresholds, a percentage of the
     *               estimate converted), gateways => [inet|inet6 => [name, address, dynamic, from_interface, upstream] | null]]
     */
    public static function resolve(?PolicySdwan $mdl = null, ?Gateways $gws = null): array
    {
        $mdl = $mdl ?? new PolicySdwan();
        $gws = $gws ?? new Gateways();
        $cfg = Config::getInstance()->object();
        $zones = $mdl->zoneNames();
        $all = $gws->getGateways();
        $estimates = \OPNsense\PolicyNet\Bandwidth::estimates();
        $result = [];
        foreach ($mdl->members->member->iterateItems() as $uuid => $member) {
            $intf = (string)$member->interface;
            $ifcfg = isset($cfg->interfaces->$intf) ? $cfg->interfaces->$intf : null;
            $entry = [
                'uuid' => $uuid,
                'enabled' => !empty((string)$member->enabled),
                'interface' => $intf,
                'device' => $ifcfg !== null ? (string)$ifcfg->if : '',
                'descr' => $ifcfg !== null && !empty((string)$ifcfg->descr) ? (string)$ifcfg->descr : strtoupper($intf),
                'zone' => (string)$member->zone,
                'zone_name' => $zones[(string)$member->zone] ?? '',
                'cost' => (int)(string)$member->cost,
                'priority' => (int)(string)$member->priority,
                'priority6' => (int)(string)$member->priority6,
                'weight' => (int)(string)$member->weight,
                'spillover_up' => (int)(string)$member->spillover_up,
                'spillover_down' => (int)(string)$member->spillover_down,
                'spillover_up_pct' => (int)(string)$member->spillover_up_pct,
                'spillover_down_pct' => (int)(string)$member->spillover_down_pct,
                'volume_ratio' => (int)(string)$member->volume_ratio,
                'est_up' => $estimates[$intf]['up'] ?? 0,
                'est_down' => $estimates[$intf]['down'] ?? 0,
                'gateways' => [],
            ];
            /* spillover as a share of the estimate: only where no kbit/s threshold is set */
            foreach (['up', 'down'] as $dir) {
                if ($entry["spillover_{$dir}"] <= 0 && $entry["spillover_{$dir}_pct"] > 0 && $entry["est_{$dir}"] > 0) {
                    $entry["spillover_{$dir}"] = max(1, intdiv($entry["est_{$dir}"] * $entry["spillover_{$dir}_pct"], 100));
                }
            }
            $addressing = self::addressing($intf);
            foreach (self::FAMILY_FIELDS as $family => $field) {
                $address = (string)$member->$field;
                $found = null;
                foreach ($all as $gw) {
                    if (
                        ($gw['interface'] ?? '') !== $intf || ($gw['ipprotocol'] ?? '') !== $family ||
                        !empty($gw['disabled']) || !empty($gw['defunct']) || empty($gw['gateway'])
                    ) {
                        continue;
                    }
                    if ($address === '' || (Util::isIpAddress($gw['gateway']) && inet_pton($gw['gateway']) === inet_pton($address))) {
                        $found = $gw;
                        break;
                    }
                }
                $entry['gateways'][$family] = $found === null ? null : [
                    'name' => (string)$found['name'],
                    'address' => (string)$found['gateway'],
                    /* learnt by DHCP / PPPoE / SLAAC / DHCPv6 (like the reference), not just "taken from the interface" */
                    'dynamic' => $address === '' && $addressing[$family] === 'dynamic',
                    'from_interface' => $address === '',
                    'upstream' => !empty($found['defaultgw']),
                ];
            }
            $result[$uuid] = $entry;
        }
        /*
         * member order = port order (port2 before port3, then natural device order), not configuration order: the
         * tie-break of the implicit rule, the zone default route and zone preference when everything else is equal;
         * a rule's interface preference keeps its own (user) order
         */
        $ports = self::portNumbers();
        uasort($result, function ($a, $b) use ($ports) {
            $pa = $ports[$a['device']] ?? PHP_INT_MAX;
            $pb = $ports[$b['device']] ?? PHP_INT_MAX;
            return $pa <=> $pb ?: strnatcmp($a['device'], $b['device']);
        });
        return $result;
    }

    /**
     * @return array device => port number of the named ports ("port2" => 2, Network > Interfaces)
     */
    public static function portNumbers(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyNet/InterfaceNames/port') ?: [] as $node) {
            if (preg_match('/^port(\d+)$/i', (string)$node->name, $m) && (string)$node->device !== '') {
                $result[(string)$node->device] = (int)$m[1];
            }
        }
        return $result;
    }

    /**
     * Member gateways the filter has to force for traffic sourced from the member address (health probes and
     * other locally originated traffic bound to the member): every enabled member gateway, the upstream (default
     * route) one included: the prober may move the kernel default to another member (DefaultRoute), the probes and
     * the firewall's own connections from the member address must still leave by their member. For the default
     * member this is the route the kernel takes anyway.
     * @param array $members resolve() output
     * @return array list of ['interface', 'device', 'family', 'gateway' => name, 'address']
     */
    public static function forceRoutes(array $members): array
    {
        $result = [];
        foreach ($members as $member) {
            if (empty($member['enabled']) || empty($member['device'])) {
                continue;
            }
            foreach ($member['gateways'] as $family => $gw) {
                if ($gw === null || !Util::isIpAddress($gw['address'])) {
                    continue;
                }
                $result[] = [
                    'interface' => $member['interface'],
                    'device' => $member['device'],
                    'family' => $family,
                    'gateway' => $gw['name'],
                    'address' => $gw['address'],
                ];
            }
        }
        return $result;
    }
}
