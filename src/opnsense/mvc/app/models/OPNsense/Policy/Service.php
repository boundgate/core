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

namespace OPNsense\Policy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Service objects (protocol + ports) and service groups, referenced by uuid
 * from firewall policies and central SNAT rules.
 * @package OPNsense\Policy
 */
class Service extends BaseModel
{
    private const PORT_PROTOCOLS = ['TCP', 'UDP', 'TCP/UDP'];
    private const ICMP_PROTOCOLS = ['ICMP', 'ICMPv6'];
    private const ICMP4_ONLY_TYPES = ['timereq', 'timerep'];
    private const ICMP6_ONLY_TYPES = ['toobig', 'neighbrsol', 'neighbradv'];

    /**
     * Parse a port list like "80,443,8000-8080" into [[80, 80], [443, 443], [8000, 8080]].
     * @param string $value port list, empty means any port
     * @return array|null list of [low, high] pairs, empty array for any, null when invalid
     */
    public static function parsePorts(string $value): ?array
    {
        $ranges = [];
        if (trim($value) === '') {
            return $ranges;
        }
        foreach (explode(',', $value) as $token) {
            $bounds = explode('-', trim($token));
            if (count($bounds) > 2) {
                return null;
            }
            foreach ($bounds as $bound) {
                if (!ctype_digit($bound) || (int)$bound < 1 || (int)$bound > 65535) {
                    return null;
                }
            }
            $low = (int)$bounds[0];
            $high = (int)($bounds[1] ?? $bounds[0]);
            if ($low > $high) {
                return null;
            }
            $ranges[] = [$low, $high];
        }
        return $ranges;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        $group_names = [];
        foreach ($this->groups->group->iterateItems() as $group) {
            $group_names[] = (string)$group->name;
        }

        $service_names = [];
        foreach ($this->services->service->iterateItems() as $service) {
            $service_names[] = (string)$service->name;
            if (!$validateFullModel && !$service->isFieldChanged()) {
                continue;
            }
            $protocol = (string)$service->protocol;

            if ((string)$service->dynamic !== '') {
                /* built-in dynamic service: TCP (ADMIN-SNMP: UDP), the port comes from the management service */
                $expect = \OPNsense\Policy\AdminPorts::KINDS[(string)$service->dynamic][3] ?? 'TCP';
                if ($protocol != $expect || (string)$service->dst_ports !== '' || (string)$service->src_ports !== '') {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('A built-in dynamic service is %s without ports, its port follows the management service.'), $expect),
                        $service->dst_ports->__reference
                    ));
                }
            }

            foreach ([$service->dst_ports, $service->src_ports] as $ports) {
                if ((string)$ports === '') {
                    continue;
                }
                if (!in_array($protocol, self::PORT_PROTOCOLS, true)) {
                    $messages->appendMessage(new Message(
                        gettext('Ports are only valid for TCP, UDP or TCP/UDP services.'),
                        $ports->__reference
                    ));
                } elseif (self::parsePorts((string)$ports) === null) {
                    $messages->appendMessage(new Message(
                        gettext('Ports must be between 1 and 65535, ranges as low-high with low not above high.'),
                        $ports->__reference
                    ));
                }
            }

            $icmptype = (string)$service->icmptype;
            if ($icmptype !== '') {
                if (!in_array($protocol, self::ICMP_PROTOCOLS, true)) {
                    $messages->appendMessage(new Message(
                        gettext('An ICMP type is only valid for ICMP or ICMPv6 services.'),
                        $service->icmptype->__reference
                    ));
                } elseif (
                    ($protocol == 'ICMP' && in_array($icmptype, self::ICMP6_ONLY_TYPES, true)) ||
                    ($protocol == 'ICMPv6' && in_array($icmptype, self::ICMP4_ONLY_TYPES, true))
                ) {
                    $messages->appendMessage(new Message(
                        gettext('This ICMP type does not exist for the selected protocol.'),
                        $service->icmptype->__reference
                    ));
                }
            }

            if ((string)$service->ipproto !== '' && $protocol != 'IP') {
                $messages->appendMessage(new Message(
                    gettext('An IP protocol number is only valid for IP services.'),
                    $service->ipproto->__reference
                ));
            }

            if (in_array((string)$service->name, $group_names, true)) {
                $messages->appendMessage(new Message(
                    gettext('A service group with this name already exists.'),
                    $service->name->__reference
                ));
            }
        }

        foreach ($this->groups->group->iterateItems() as $group) {
            if (
                ($validateFullModel || $group->isFieldChanged()) &&
                in_array((string)$group->name, $service_names, true)
            ) {
                $messages->appendMessage(new Message(
                    gettext('A service with this name already exists.'),
                    $group->name->__reference
                ));
            }
        }

        return $messages;
    }
    /**
     * Where a service or service group is used: firewall policies, Local-In policies, central SNAT rules,
     * SD-WAN rules and (services only) service groups (OPNsense\Policy\References). Read from the configuration, so the API refuses a delete whatever the GUI
     * showed.
     * @param string $uuid service or group uuid
     * @return array list of texts ("Firewall Policy 10 (web)", "Local-In #130 (WAN admin: deny others)", ...)
     */
    public static function references(string $uuid): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (SD-WAN rules too); implicit uses ("no service selected" = ALL) do not count */
            return References::labels(array_filter(References::find('service', $uuid), fn($e) => empty($e['implicit'])));
        }
        $result = [];
        $root = \OPNsense\Core\Config::getInstance()->object()->OPNsense->Policy ?? null;
        if ($root === null || $uuid === '') {
            return $result;
        }
        $sets = [
            ['Firewall Policy %s (%s)', $root->Policy->policies->policy ?? null, 'services'],
            ['Local-In #%s (%s)', $root->LocalIn->policies->policy ?? null, 'services'],
            ['Central SNAT %s (%s)', $root->CentralSnat->rules->rule ?? null, 'services'],
            ['Service group %2$s', $root->Service->groups->group ?? null, 'members'],
        ];
        foreach ($sets as [$format, $items, $field]) {
            foreach ($items ?? [] as $item) {
                if (in_array($uuid, explode(',', (string)$item->$field), true)) {
                    $result[] = sprintf($format, (string)($item->sequence ?? ''), (string)$item->name);
                }
            }
        }
        return $result;
    }
}
