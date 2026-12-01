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

namespace OPNsense\PolicyNet;

use OPNsense\Core\Config;

/**
 * Interface zones (model InterfaceZones, //OPNsense/PolicyNet/Zones), as on the reference firewall:
 *  - a zone is used as one interface by firewall policies, central SNAT rules and traffic shaping policies, as
 *    "zone:<name>" (PolicyInterfaceField <InterfaceZones>Y</InterfaceZones>); the policy engine expands it to the
 *    member interfaces (expand(), PolicyCompiler::expandInterfaces()),
 *  - a member belongs to one zone only and is not an SD-WAN member, and it can not be selected on its own where
 *    zones are offered (<ZoneExclusive>Y</ZoneExclusive>); an interface used on its own there can not join,
 *  - "Block intra-zone traffic" (default on): traffic between members needs a policy; off: it passes without one
 *    (implicit accept after the policies, see intrazoneAllowed()).
 * Static routes, policy routes and virtual IPs keep using the member interfaces (zones are no route targets).
 * Members are interface identifiers of any kind (ports, VLANs, aggregates, bridges, assigned tunnel interfaces),
 * nothing here depends on the kind. Read from the configuration, so a missing model never breaks the callers.
 * @package OPNsense\PolicyNet
 */
class Zones
{
    /** interface key prefix of a zone in the policy interface fields */
    const PREFIX = 'zone:';

    /** @var array|null uuid => ['name', 'members' => [ifkey], 'block' => bool, 'description'] */
    private static $zones = null;

    /**
     * Forget the cached zones (after a change in the same request, at the start of a compile).
     */
    public static function reset(): void
    {
        self::$zones = null;
    }

    /**
     * @return array uuid => ['name', 'members' => [ifkey], 'block' => bool, 'description']
     */
    public static function all(): array
    {
        if (self::$zones === null) {
            self::$zones = [];
            foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyNet/Zones/zones/zone') ?: [] as $node) {
                self::$zones[(string)$node['uuid']] = [
                    'name' => (string)$node->name,
                    'members' => self::listOf((string)$node->members),
                    'block' => (string)$node->block_intrazone !== '0',
                    'description' => (string)$node->description,
                ];
            }
        }
        return self::$zones;
    }

    /**
     * @param string $raw comma separated list
     * @return array
     */
    public static function listOf(string $raw): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $raw)), 'strlen'));
    }

    /**
     * @return array zone name => uuid
     */
    public static function byName(): array
    {
        $result = [];
        foreach (self::all() as $uuid => $zone) {
            $result[$zone['name']] = $uuid;
        }
        return $result;
    }

    /**
     * @return bool value is a zone key ("zone:<name>")
     */
    public static function isKey(string $value): bool
    {
        return str_starts_with($value, self::PREFIX);
    }

    /**
     * @param string $key "zone:<name>"
     * @return array|null the zone (all() entry + uuid), null when the key names no zone
     */
    public static function fromKey(string $key): ?array
    {
        if (!self::isKey($key)) {
            return null;
        }
        $uuid = self::byName()[substr($key, strlen(self::PREFIX))] ?? null;
        return $uuid !== null ? self::all()[$uuid] + ['uuid' => $uuid] : null;
    }

    /**
     * Replace zone keys by their member interfaces; other values (interfaces, "any", SD-WAN zones) stay.
     * An unknown zone matches no interface.
     * @param array $values interface field values
     * @return array
     */
    public static function expand(array $values): array
    {
        $result = [];
        foreach ($values as $value) {
            if (!self::isKey((string)$value)) {
                $result[] = $value;
                continue;
            }
            foreach (self::fromKey((string)$value)['members'] ?? [] as $member) {
                $result[] = $member;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @return array member interface key => zone name
     */
    public static function memberZones(): array
    {
        $result = [];
        foreach (self::all() as $zone) {
            foreach ($zone['members'] as $ifkey) {
                $result[$ifkey] = $zone['name'];
            }
        }
        return $result;
    }

    /**
     * @return string|null zone name when the interface is a zone member
     */
    public static function memberZone(string $ifkey): ?string
    {
        return self::memberZones()[$ifkey] ?? null;
    }

    /**
     * @return string "LAN2 (opt2)" like label of an interface key
     */
    public static function label(string $ifkey): string
    {
        $node = Config::getInstance()->object()->interfaces->$ifkey ?? null;
        return $node !== null && (string)$node->descr !== '' ? sprintf('%s (%s)', (string)$node->descr, $ifkey) : $ifkey;
    }

    /**
     * @return string message for a direct reference to a zone member
     */
    public static function message(string $ifkey): string
    {
        return sprintf(gettext('%s is a member of zone %s, use the zone.'), self::label($ifkey), (string)self::memberZone($ifkey));
    }

    /**
     * Objects that select an interface on its own where zones are offered (incoming / outgoing interfaces of
     * firewall policies, central SNAT rules and traffic shaping policies): such an interface can not join a zone.
     * @param array $ifkeys interfaces to look for
     * @return array list of ['interface', 'type', 'name']
     */
    public static function directReferences(array $ifkeys): array
    {
        if (empty($ifkeys)) {
            return [];
        }
        $sources = [
            ['//OPNsense/Policy/Policy/policies/policy', gettext('Firewall policy')],
            ['//OPNsense/Policy/CentralSnat/rules/rule', gettext('Central SNAT rule')],
            ['//OPNsense/PolicyShaper/policies/policy', gettext('Traffic shaping policy')],
        ];
        $result = [];
        $cfg = Config::getInstance()->object();
        foreach ($sources as [$xpath, $type]) {
            foreach ($cfg->xpath($xpath) ?: [] as $node) {
                $used = array_merge(self::listOf((string)$node->srcintf), self::listOf((string)$node->dstintf));
                foreach (array_intersect($ifkeys, $used) as $ifkey) {
                    $name = trim((string)$node->name);
                    $result[] = [
                        'interface' => $ifkey,
                        'type' => $type,
                        'name' => isset($node->sequence) ? trim('#' . (string)$node->sequence . ' ' . $name) : $name,
                    ];
                }
            }
        }
        return $result;
    }

    /**
     * @return array interface key => SD-WAN zone name of the SD-WAN members (module PolicySdwan, absent: none)
     */
    public static function sdwanMembers(): array
    {
        $cfg = Config::getInstance()->object();
        $names = [];
        foreach ($cfg->xpath('//OPNsense/PolicySdwan/zones/zone') ?: [] as $zone) {
            $names[(string)$zone['uuid']] = (string)$zone->name;
        }
        $result = [];
        foreach ($cfg->xpath('//OPNsense/PolicySdwan/members/member') ?: [] as $member) {
            $result[(string)$member->interface] = $names[(string)$member->zone] ?? '';
        }
        return $result;
    }

    /**
     * Zones whose intra-zone traffic passes without a policy ("Block intra-zone traffic" off).
     * @return array name => member interface keys (at least two)
     */
    public static function intrazoneAllowed(): array
    {
        $result = [];
        foreach (self::all() as $zone) {
            if (!$zone['block'] && count($zone['members']) > 1) {
                $result[$zone['name']] = $zone['members'];
            }
        }
        return $result;
    }

    /**
     * Rows of the interface list (Network > Interfaces): interface zones and SD-WAN zones with their members.
     * @param InterfaceInventory $inventory names of the members
     * @param array $links device => ['link', 'speed'] (InterfaceInventory::linkStatus())
     * @return array rows in the format of InterfaceInventory::rows()
     */
    public static function listRows(InterfaceInventory $inventory, array $links): array
    {
        $cfg = Config::getInstance()->object();
        $memberInfo = function (array $ifkeys) use ($cfg, $inventory, $links) {
            $names = [];
            $devices = [];
            foreach ($ifkeys as $ifkey) {
                $device = (string)($cfg->interfaces->$ifkey->if ?? '');
                $names[] = $device !== '' ? $inventory->nameOf($device) : $ifkey;
                if ($device !== '') {
                    $devices[] = $device;
                }
            }
            natcasesort($names);
            $names = array_values($names);
            $up = false;
            foreach ($devices as $device) {
                $up = $up || (($links[$device]['link'] ?? '') === 'up');
            }
            return [$names, $devices, $up ? 'up' : 'down'];
        };
        $row = function (string $kind, string $uuid, string $name, string $descr, array $members, string $type, string $deletable, string $refKind) use ($memberInfo) {
            [$names, $devices, $link] = $memberInfo($members);
            $refs = class_exists('OPNsense\\Policy\\References') ? \OPNsense\Policy\References::find($refKind, $uuid) : [];
            return [
                'id' => $kind . ':' . $uuid,
                'zone_uuid' => $uuid,
                'sortkey' => array_search($kind, InterfaceInventory::KIND_ORDER) . ':' . $name,
                'device' => '',
                'name' => $name,
                'mac' => '',
                'members' => $names,
                'member_keys' => $members,
                'member_devices' => $devices,
                'parent' => '',
                'tag' => '',
                /* zone key as used by the policies, so the row counts as assigned */
                'identifier' => ($kind === 'sdwan' ? 'sdwan:' : self::PREFIX) . $name,
                'descr' => '',
                'comment' => $descr,
                'kind' => $kind,
                'type' => $type,
                'enabled' => '1',
                'ipv4' => ['address' => '', 'mode' => '', 'more' => 0],
                'ipv6' => ['address' => '', 'mode' => '', 'more' => 0],
                'link' => $link,
                'speed' => '',
                'role' => '',
                'bw_up' => 0,
                'bw_down' => 0,
                'admin_access' => [],
                'admin_access6' => [],
                'management' => '',
                'dhcp' => null,
                'policies' => 0,
                'snat' => 0,
                'refs' => count(array_filter($refs, fn($e) => empty($e['implicit']))),
                'ref_kind' => $refKind,
                'editable' => 'full',
                'deletable' => $deletable,
            ];
        };

        $rows = [];
        foreach (self::all() as $uuid => $zone) {
            $rows[] = $row('zone', $uuid, $zone['name'], $zone['description'], $zone['members'], gettext('Zone'), '1', 'ifzone');
        }
        /* SD-WAN zones, while SD-WAN is enabled (like the reference), edited on the SD-WAN page */
        $enabled = $cfg->xpath('//OPNsense/PolicySdwan/general/enabled');
        if (!empty($enabled) && (string)$enabled[0] === '1') {
            $byZone = [];
            foreach ($cfg->xpath('//OPNsense/PolicySdwan/members/member') ?: [] as $member) {
                $byZone[(string)$member->zone][] = (string)$member->interface;
            }
            foreach ($cfg->xpath('//OPNsense/PolicySdwan/zones/zone') ?: [] as $zone) {
                $uuid = (string)$zone['uuid'];
                $rows[] = $row('sdwan', $uuid, (string)$zone->name, (string)$zone->comments, $byZone[$uuid] ?? [], gettext('SD-WAN Zone'), '0', 'zone');
            }
        }
        return $rows;
    }
}
