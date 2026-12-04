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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Util;

/**
 * SD-WAN: zones (virtual interfaces for policies), members (interface + gateways), performance SLAs (health
 * checks run by policy_sdwand) and steering rules. See boundgate/docs-internal/sdwan-design.md.
 * Kept apart from the policy model, the policy engine keeps loading when this module is absent.
 * @package OPNsense\PolicySdwan
 */
class PolicySdwan extends BaseModel
{
    /** factory zone, always present (configurations made before 1.0.4 called it differently, see M1_0_4) */
    const DEFAULT_ZONE = 'SD-WAN';
    /** interface key prefix of a zone in the policy interface pickers (phase 1b) */
    const ZONE_PREFIX = 'sdwan:';

    /**
     * @param string $raw sla_targets value
     * @return array 1 based id => ['latency' => ?int, 'jitter' => ?int, 'loss' => ?float]
     */
    public static function parseTargets(string $raw): array
    {
        $result = [];
        $id = 0;
        foreach (explode(',', $raw) as $item) {
            if (trim($item) === '') {
                continue;
            }
            $parts = array_pad(explode(':', $item), 3, '');
            $result[++$id] = [
                'latency' => $parts[0] !== '' ? (int)$parts[0] : null,
                'jitter' => $parts[1] !== '' ? (int)$parts[1] : null,
                'loss' => $parts[2] !== '' ? (float)$parts[2] : null,
            ];
        }
        return $result;
    }

    /**
     * @param string $raw comma separated list
     * @return array values in their stored order, empty entries dropped
     */
    public static function listOf(string $raw): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $raw)), fn($v) => $v !== ''));
    }

    /**
     * @param \OPNsense\Base\FieldTypes\BaseField $check checks.check node
     * @return bool the check probes the system DNS servers instead of its own server list (ping and DNS checks only)
     */
    public static function usesSystemDns($check): bool
    {
        return (string)$check->server_source === 'system_dns' && in_array((string)$check->protocol, ['ping', 'dns'], true);
    }

    /**
     * @return array zone uuid => name
     */
    public function zoneNames(): array
    {
        $result = [];
        foreach ($this->zones->zone->iterateItems() as $uuid => $zone) {
            $result[$uuid] = (string)$zone->name;
        }
        return $result;
    }

    /**
     * Where a zone, member or performance SLA is used.
     * @param string $uuid item
     * @return array list of human readable references
     */
    public function references(string $uuid): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (uuids are unique over zones, members and SLAs) */
            $result = [];
            foreach (['zone', 'member', 'sla'] as $kind) {
                $result = array_merge($result, \OPNsense\Policy\References::labels(\OPNsense\Policy\References::find($kind, $uuid)));
            }
            return $result;
        }
        $result = [];
        foreach ($this->members->member->iterateItems() as $member) {
            if ((string)$member->zone === $uuid) {
                $result[] = sprintf(gettext('SD-WAN member %s'), (string)$member->interface);
            }
        }
        foreach ($this->checks->check->iterateItems() as $check) {
            if (in_array($uuid, self::listOf((string)$check->members), true)) {
                $result[] = sprintf(gettext('Performance SLA %s'), (string)$check->name);
            }
        }
        foreach ($this->rules->rule->iterateItems() as $rule) {
            $sla = array_map(fn($v) => explode(':', $v)[0], self::listOf((string)$rule->sla));
            if (
                in_array($uuid, self::listOf((string)$rule->members), true) ||
                in_array($uuid, self::listOf((string)$rule->zones), true) ||
                (string)$rule->healthcheck === $uuid || in_array($uuid, $sla, true)
            ) {
                $result[] = sprintf(gettext('SD-WAN rule %s'), (string)$rule->name);
            }
        }
        /* a zone used as interface by policies, central SNAT rules or static routes */
        $zone = $this->getNodeByReference('zones.zone.' . $uuid);
        if ($zone !== null) {
            $key = self::ZONE_PREFIX . (string)$zone->name;
            $models = [
                ['OPNsense\\Policy\\Policy', 'policies.policy', ['srcintf', 'dstintf'], gettext('Firewall policy %s')],
                ['OPNsense\\Policy\\CentralSnat', 'rules.rule', ['srcintf', 'dstintf'], gettext('Central SNAT rule %s')],
                ['OPNsense\\PolicyRoute\\PolicyRoute', 'routes.route', ['interface'], gettext('Static route %s')],
            ];
            foreach ($models as [$class, $path, $fields, $text]) {
                if (!class_exists($class)) {
                    continue;
                }
                $node = (new $class())->getNodeByReference($path);
                foreach ($node !== null ? $node->iterateItems() : [] as $item) {
                    foreach ($fields as $field) {
                        if (in_array($key, self::listOf((string)$item->$field), true)) {
                            $name = isset($item->name) ? (string)$item->name : trim((string)$item->destination . ' ' . (string)$item->dst_address);
                            $result[] = sprintf($text, $name);
                            break;
                        }
                    }
                }
            }
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->members->member->iterateItems() as $member) {
            if (!$validateFullModel && !$member->isFieldChanged()) {
                continue;
            }
            if (!$member->gateway->isEmpty() && !Util::isIpv4Address((string)$member->gateway)) {
                $messages->appendMessage(new Message(gettext('Enter a valid IPv4 address.'), $member->gateway->__reference));
            }
            if (!$member->gateway6->isEmpty() && !Util::isIpv6Address((string)$member->gateway6)) {
                $messages->appendMessage(new Message(gettext('Enter a valid IPv6 address.'), $member->gateway6->__reference));
            }
        }

        $checks = [];
        foreach ($this->checks->check->iterateItems() as $uuid => $check) {
            $checks[$uuid] = $check;
            if (!$validateFullModel && !$check->isFieldChanged()) {
                continue;
            }
            $family = (string)$check->family;
            if (!self::usesSystemDns($check) && $check->servers->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter one or two servers.'), $check->servers->__reference));
            }
            foreach (self::usesSystemDns($check) ? [] : self::listOf((string)$check->servers) as $server) {
                if (Util::isIpAddress($server)) {
                    $is_v6 = strpos($server, ':') !== false;
                    if ($is_v6 !== ($family == 'inet6')) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('%s is not an address of the selected IP version.'), $server),
                            $check->servers->__reference
                        ));
                    }
                } elseif (strpos($server, ':') !== false || !preg_match('/^[A-Za-z0-9]([A-Za-z0-9-]*\.)*[A-Za-z0-9-]+\.?$/', $server)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is neither an address nor a hostname.'), $server),
                        $check->servers->__reference
                    ));
                }
            }
            if ((string)$check->protocol == 'tcp_connect' && $check->port->isEmpty()) {
                $messages->appendMessage(new Message(gettext('TCP connect checks need a port.'), $check->port->__reference));
            }
            if ((string)$check->protocol == 'dns' && $check->dns_domain->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter the domain to query.'), $check->dns_domain->__reference));
            }
            if (!$check->dns_match_ip->isEmpty() && (strpos((string)$check->dns_match_ip, ':') !== false) !== ($family == 'inet6')) {
                $messages->appendMessage(new Message(
                    gettext('The expected address must be of the selected IP version.'),
                    $check->dns_match_ip->__reference
                ));
            }
            foreach (self::parseTargets((string)$check->sla_targets) as $id => $target) {
                if ($target['latency'] === null && $target['jitter'] === null && $target['loss'] === null) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('SLA target %d needs a latency, jitter or packet loss threshold.'), $id),
                        $check->sla_targets->__reference
                    ));
                } elseif ($target['loss'] !== null && $target['loss'] > 100) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The packet loss of SLA target %d is a percentage (0 to 100).'), $id),
                        $check->sla_targets->__reference
                    ));
                }
            }
        }

        $isdb = null;
        foreach ($this->rules->rule->iterateItems() as $rule) {
            if (!$validateFullModel && !$rule->isFieldChanged()) {
                continue;
            }
            $strategy = (string)$rule->strategy;
            if ($rule->members->isEmpty() && $rule->zones->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select the members (interface preference) or zones of this rule.'),
                    $rule->members->__reference
                ));
            }
            if ($strategy == 'best_quality') {
                $check = $checks[(string)$rule->healthcheck] ?? null;
                if ($check === null) {
                    $messages->appendMessage(new Message(
                        gettext('Best quality needs the performance SLA measuring the members.'),
                        $rule->healthcheck->__reference
                    ));
                } elseif ((string)$check->family != (string)$rule->family) {
                    $messages->appendMessage(new Message(
                        gettext('The performance SLA must measure the IP version of this rule.'),
                        $rule->healthcheck->__reference
                    ));
                }
            }
            if ($strategy == 'lowest_cost') {
                if ($rule->sla->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Lowest cost needs at least one required SLA target.'),
                        $rule->sla->__reference
                    ));
                }
                foreach (self::listOf((string)$rule->sla) as $item) {
                    [$check_uuid, $target] = array_pad(explode(':', $item), 2, '');
                    $check = $checks[$check_uuid] ?? null;
                    if ($check === null || !isset(self::parseTargets((string)$check->sla_targets)[(int)$target])) {
                        $messages->appendMessage(new Message(
                            gettext('A required SLA target does not exist (anymore).'),
                            $rule->sla->__reference
                        ));
                    } elseif ((string)$check->family != (string)$rule->family) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('Performance SLA %s measures another IP version.'), (string)$check->name),
                            $rule->sla->__reference
                        ));
                    }
                }
            } elseif (!empty((string)$rule->load_balance)) {
                $messages->appendMessage(new Message(
                    gettext('Load balancing is only available with the lowest cost strategy.'),
                    $rule->load_balance->__reference
                ));
            }
            $names = self::listOf((string)$rule->internet_service);
            if (!empty($names)) {
                if (!class_exists('OPNsense\\PolicyIsdb\\Resolver')) {
                    $messages->appendMessage(new Message(
                        gettext('Internet services are not available on this firewall.'),
                        $rule->internet_service->__reference
                    ));
                } else {
                    $isdb = $isdb ?? new \OPNsense\PolicyIsdb\Resolver();
                    foreach ($names as $name) {
                        if (!$isdb->exists($name)) {
                            $messages->appendMessage(new Message(
                                sprintf(gettext('Internet service %s does not exist.'), $name),
                                $rule->internet_service->__reference
                            ));
                        }
                    }
                }
            }
        }

        return $messages;
    }
}
