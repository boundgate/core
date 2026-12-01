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

/**
 * SD-WAN member interfaces in firewall policies and central SNAT rules, as verified on the reference firewall
 * (vm/shots/sdwan-ref-excl): a member can be neither the incoming nor the outgoing interface of a policy or central
 * SNAT rule (the zone is used instead); virtual IPs, static routes and policy routes may use a member directly.
 *  - adding a member is refused while a policy or central SNAT rule uses the interface (MembersController),
 *  - the policy / central SNAT interface fields (PolicyInterfaceField with <SdwanExclusive>Y</SdwanExclusive>) refuse
 *    newly added member interfaces and do not offer them,
 *  - references that already exist (configurations from before) are listed as conflicts with a "use the zone"
 *    conversion; they keep compiling as before until resolved.
 * Local-In (all interfaces) and the interface settings themselves are not references.
 */
class Exclusivity
{
    /** @var array|null interface key => zone name, cached per request */
    private static $members = null;

    /**
     * @return array member interface key => zone name (enabled and disabled members)
     */
    public static function memberZones(bool $reload = false): array
    {
        if (self::$members === null || $reload) {
            self::$members = [];
            try {
                $mdl = new PolicySdwan();
                $zones = $mdl->zoneNames();
                foreach ($mdl->members->member->iterateItems() as $member) {
                    self::$members[(string)$member->interface] = $zones[(string)$member->zone] ?? '';
                }
            } catch (\Throwable $e) {
                self::$members = [];
            }
        }
        return self::$members;
    }

    /**
     * @return string|null zone name when the interface is an SD-WAN member
     */
    public static function memberZone(string $ifkey): ?string
    {
        return self::memberZones()[$ifkey] ?? null;
    }

    /**
     * @return string message for a direct reference to a member interface
     */
    public static function message(string $ifkey): string
    {
        return sprintf(
            gettext('%s is a member of SD-WAN zone %s, use the zone.'),
            self::label($ifkey),
            (string)self::memberZone($ifkey)
        );
    }

    /**
     * @return string "port2 (WAN)" like label of an interface key
     */
    public static function label(string $ifkey): string
    {
        $cfg = Config::getInstance()->object();
        $node = isset($cfg->interfaces->$ifkey) ? $cfg->interfaces->$ifkey : null;
        return $node !== null && !empty((string)$node->descr) ? sprintf('%s (%s)', (string)$node->descr, $ifkey) : $ifkey;
    }

    /**
     * References of interfaces in firewall policies and central SNAT rules (incoming and outgoing).
     * @param array|null $ifkeys interfaces to look for, null: all member interfaces
     * @return array list of ['kind', 'model', 'uuid', 'field', 'interface', 'name', 'url', 'convertible']
     */
    public static function references(?array $ifkeys = null): array
    {
        $ifkeys = $ifkeys ?? array_keys(self::memberZones());
        if (empty($ifkeys)) {
            return [];
        }
        $result = [];
        $scan = function (string $kind, string $model, $items, array $fields, callable $name, callable $url, bool $convertible) use (&$result, $ifkeys) {
            foreach ($items as $uuid => $item) {
                foreach ($fields as $field) {
                    $values = PolicySdwan::listOf((string)$item->$field);
                    foreach (array_intersect($ifkeys, $values) as $ifkey) {
                        $result[] = [
                            'kind' => $kind,
                            'model' => $model,
                            'uuid' => $uuid,
                            'field' => $field,
                            'interface' => $ifkey,
                            'interface_label' => self::label($ifkey),
                            'zone' => self::memberZone($ifkey),
                            'name' => $name($item),
                            'url' => $url($uuid),
                            'convertible' => $convertible,
                        ];
                    }
                }
            }
        };
        try {
            if (class_exists('OPNsense\\Policy\\Policy')) {
                $mdl = new \OPNsense\Policy\Policy();
                $scan(gettext('Firewall Policy'), 'policy', $mdl->policies->policy->iterateItems(), ['srcintf', 'dstintf'],
                    fn($p) => sprintf('#%s %s', (string)$p->sequence, (string)$p->name), fn($u) => '/ui/policy/policy_edit/' . $u, true);
            }
            if (class_exists('OPNsense\\Policy\\CentralSnat')) {
                $mdl = new \OPNsense\Policy\CentralSnat();
                $scan(gettext('Central SNAT'), 'snat', $mdl->rules->rule->iterateItems(), ['srcintf', 'dstintf'],
                    fn($r) => sprintf('#%s %s', (string)$r->sequence, (string)$r->name), fn($u) => '/ui/policy/central_snat#edit=' . $u, true);
            }
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'SD-WAN: interface references not determined: ' . $e->getMessage());
        }
        return $result;
    }

    /**
     * Replace the member interface by its zone in one reference (policy / central SNAT interface field) and save.
     * @return string|null error
     */
    public static function convert(string $model, string $uuid, string $field, string $ifkey): ?string
    {
        $zone = self::memberZone($ifkey);
        if ($zone === null || !in_array($field, ['srcintf', 'dstintf'], true)) {
            return gettext('Not an SD-WAN member reference.');
        }
        if ($model === 'policy') {
            $mdl = new \OPNsense\Policy\Policy();
            $node = $mdl->getNodeByReference('policies.policy.' . $uuid);
        } elseif ($model === 'snat') {
            $mdl = new \OPNsense\Policy\CentralSnat();
            $node = $mdl->getNodeByReference('rules.rule.' . $uuid);
        } else {
            return gettext('This reference can not be converted, edit it instead.');
        }
        if ($node === null) {
            return gettext('The item does not exist (anymore).');
        }
        $values = PolicySdwan::listOf((string)$node->$field);
        if (!in_array($ifkey, $values, true)) {
            return null;
        }
        $zoneKey = PolicySdwan::ZONE_PREFIX . $zone;
        $values = array_values(array_unique(array_map(fn($v) => $v === $ifkey ? $zoneKey : $v, $values)));
        $node->$field = implode(',', $values);
        $messages = $mdl->performValidation();
        foreach ($messages as $message) {
            if (strpos($message->getField(), $uuid) !== false) {
                return $message->getMessage();
            }
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return null;
    }
}
