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

namespace OPNsense\PolicyLb;

use OPNsense\Firewall\Util;
use OPNsense\Policy\LocalInCompiler;
use OPNsense\Policy\PolicyCompiler;

/**
 * Client admission of the virtual servers, like the reference firewall: a firewall policy (ACCEPT, enabled, schedule
 * active) whose destination names a virtual server admits its sources, arriving on its incoming interfaces, to the
 * virtual server addresses and ports (the policy's services have to cover the port). The NAT mode decides how a policy
 * names the virtual server, as on the reference firewall:
 *  - policy-based NAT: the destination is the virtual server object (its name),
 *  - central NAT: a virtual server can not be a policy destination, it applies on its own; the policy matches it
 *    after the translation: destination covering a real server address, outgoing interface towards the real servers
 *    (or any), service covering the virtual server port or the real server port.
 *
 * The rules go into the Local-In anchor (traffic to the firewall's own addresses), after the stock protections and
 * before the Local-In policies, which do not apply to virtual server traffic (as on the reference firewall).
 * Labels "admit:<policy uuid>" attribute the sessions to the policy in Log & Report. On interfaces with a gateway the
 * answers leave by that gateway (reply-to), like the implicit Local-In services.
 * @package OPNsense\PolicyLb
 */
class Admission
{
    /** @var array interface key => device of the current compile */
    private static $devices = [];

    /**
     * @param array $ifmap interface mapping
     * @param array $env LocalInCompiler::environment() (reply-to gateways)
     * @param callable $schedule fn(name): bool
     * @return array pf rules
     */
    public static function rules(array $ifmap, array $env, callable $schedule): array
    {
        $servers = array_filter(VirtualServers::all(), fn($vs) => $vs['enabled'] && !empty($vs['addresses']));
        if (empty($servers) || !class_exists('OPNsense\\Policy\\Policy')) {
            return [];
        }
        $devices = self::$devices = PolicyCompiler::setDevices($ifmap);
        $replyto = $env['replyto'] ?? [];
        $tagged = 'tagged ' . LocalInCompiler::TAG;
        $result = [];
        $mdl = new \OPNsense\Policy\Policy();
        $central = \OPNsense\Policy\NatObjects::mode() !== \OPNsense\Policy\NatObjects::MODE_POLICY;
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled) || (string)$policy->action !== 'accept') {
                continue;
            }
            if (!$policy->schedule->isEmpty() && !$schedule((string)$policy->schedule)) {
                continue;
            }
            $targets = $central ? self::centralTargets($policy, $servers) : [];
            foreach ($central ? [] : array_filter(explode(',', (string)$policy->destination), 'strlen') as $entry) {
                if (isset($servers[$entry])) {
                    $targets[] = $servers[$entry];
                }
            }
            if (empty($targets) || !$policy->destination_not->isEmpty()) {
                continue;
            }
            $uuid = $policy->getAttribute('uuid');
            $label = PolicyCompiler::ADMIT_LABEL_PREFIX . $uuid;
            $src = PolicyCompiler::resolveAddresses(
                $policy->source->getValues(),
                !$policy->source_not->isEmpty(),
                false,
                sprintf('source of policy %s (virtual server)', (string)$policy->sequence)
            );
            if ($src === null) {
                continue;
            }
            $family = PolicyCompiler::nodeFamily($policy);
            $log = !empty((string)$policy->log);
            $srcintfs = PolicyCompiler::expandInterfaces($policy->srcintf->getValues());
            $result[] = sprintf('# policy %s: %s (virtual server destination)', (string)$policy->sequence,
                preg_replace('/[\r\n]+/', ' ', (string)$policy->name));
            foreach ($targets as $vs) {
                $ports = PolicyCompiler::servicePorts($policy, ['tcp'], VirtualServers::ports($vs));
                if ($central && empty($ports) && !empty($vs['real_ports']) &&
                    !empty(PolicyCompiler::servicePorts($policy, ['tcp'], $vs['real_ports']))) {
                    /* central NAT: the service of the translated connection (real server port) */
                    $ports = VirtualServers::ports($vs);
                }
                if (empty($ports)) {
                    continue;
                }
                foreach ($vs['addresses'] as $addr) {
                    $fam = VirtualServers::family($addr);
                    if ($family !== null && $family !== $fam) {
                        continue;
                    }
                    $portText = count($ports) > 1 ? '{ ' . implode(' ', $ports) . ' }' : (string)$ports[0];
                    foreach ($src[0] as $from) {
                        $fromFam = PolicyCompiler::addressFamily($from);
                        if ($fromFam !== null && $fromFam !== $fam) {
                            continue;
                        }
                        $from = ($src[1] && $from !== 'any' ? '! ' : '') . $from;
                        foreach ($srcintfs as $ifkey) {
                            /* like the reference's external interface: only clients arriving on it (any: all) */
                            if (!isset($devices[$ifkey]) || ($vs['interface'] !== 'any' && $vs['interface'] !== $ifkey)) {
                                continue;
                            }
                            $device = $devices[$ifkey];
                            $hosts = sprintf('proto tcp from %s to %s port %s', $from, $addr, $portText);
                            if (!empty($replyto[$ifkey][$fam])) {
                                /* off-link clients: answers by the gateway of the interface they came in on */
                                $result[] = PolicyCompiler::rule([
                                    'action' => 'pass in quick',
                                    'log' => $log,
                                    'on' => $device,
                                    'route' => sprintf('reply-to ( %s %s )', $device, $replyto[$ifkey][$fam]),
                                    'family' => $fam,
                                    'hosts' => $from === 'any' ? str_replace('from any ', sprintf('from ! (%s:network) ', $device), $hosts) : $hosts,
                                    'opts' => $tagged . ' flags S/SA keep state',
                                    'label' => $label,
                                ]);
                                if ($from !== 'any') {
                                    continue;
                                }
                            }
                            $result[] = PolicyCompiler::rule([
                                'action' => 'pass in quick',
                                'log' => $log,
                                'on' => $device,
                                'family' => $fam,
                                'hosts' => $hosts,
                                'opts' => $tagged . ' flags S/SA keep state',
                                'label' => $label,
                            ]);
                        }
                    }
                }
            }
        }
        return $result;
    }

    /**
     * Central NAT: the ACCEPT policies that admit clients to each virtual server (same matching as rules(): real
     * server address in the destination, outgoing interface, service covering the virtual or real server port).
     * Policies that are disabled or outside their schedule count too, they still refer to the virtual server.
     * @return array virtual server name => [['uuid', 'name', 'sequence']], empty in policy-based NAT mode
     */
    public static function centralReferences(): array
    {
        if (!class_exists('OPNsense\\Policy\\Policy') ||
            \OPNsense\Policy\NatObjects::mode() === \OPNsense\Policy\NatObjects::MODE_POLICY) {
            return [];
        }
        $servers = array_filter(VirtualServers::all(), fn($vs) => !empty($vs['addresses']));
        if (empty($servers)) {
            return [];
        }
        $ifmap = [];
        foreach (\OPNsense\Core\Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            if ($ifkey != 'lo0' && !empty((string)$node->if)) {
                $ifmap[$ifkey] = ['if' => (string)$node->if];
            }
        }
        self::$devices = PolicyCompiler::setDevices($ifmap);
        $result = [];
        $mdl = new \OPNsense\Policy\Policy();
        foreach ($mdl->policies->policy->iterateItems() as $uuid => $policy) {
            if ((string)$policy->action !== 'accept' || !$policy->destination_not->isEmpty()) {
                continue;
            }
            foreach (self::centralTargets($policy, $servers) as $vs) {
                $ports = PolicyCompiler::servicePorts($policy, ['tcp'], VirtualServers::ports($vs));
                if (empty($ports) && !empty($vs['real_ports'])) {
                    $ports = PolicyCompiler::servicePorts($policy, ['tcp'], $vs['real_ports']);
                }
                if (!empty($ports)) {
                    $result[$vs['name']][] = ['uuid' => $uuid, 'name' => (string)$policy->name,
                        'sequence' => (string)$policy->sequence];
                }
            }
        }
        return $result;
    }

    /**
     * Central NAT: virtual servers whose real servers the policy matches (destination and outgoing interface).
     * @param object $policy policy node
     * @param array $servers VirtualServers::all() records (enabled)
     * @return array records, with 'real_ports'
     */
    private static function centralTargets($policy, array $servers): array
    {
        $dst = PolicyCompiler::resolveAddresses(
            array_values(array_filter(explode(',', (string)$policy->destination), 'strlen')),
            !$policy->destination_not->isEmpty(),
            false,
            'destination of policy ' . (string)$policy->sequence . ' (virtual server)'
        );
        if ($dst === null || $dst[1]) {
            return [];
        }
        $dstintfs = $policy->dstintf->getValues();
        $anyIf = empty($dstintfs) || in_array('any', $dstintfs, true);
        $dstintfs = PolicyCompiler::expandInterfaces($dstintfs);
        $result = [];
        foreach ($servers as $vs) {
            $real = [];
            foreach (VirtualServers::realServersOf($vs['uuid']) as $rs) {
                if ($rs['status'] === 'disable') {
                    continue;
                }
                $ifkey = Addresses::connectedInterface($rs['ip']);
                if (!$anyIf && $ifkey !== null && !in_array($ifkey, $dstintfs, true)) {
                    continue;
                }
                foreach ($dst[0] as $address) {
                    if (self::covers($address, $rs['ip'])) {
                        $real[] = $rs['port'] ?: $vs['port'];
                        break;
                    }
                }
            }
            if (!empty($real)) {
                $result[] = $vs + ['real_ports' => array_values(array_unique($real))];
            }
        }
        return $result;
    }

    /**
     * @param string $address pf address of a policy destination (any, address, network, (dev:network), <alias>)
     * @param string $ip real server address
     * @return bool the destination contains the address
     */
    private static function covers(string $address, string $ip): bool
    {
        if ($address === 'any') {
            return true;
        }
        if (Util::isIpAddress($address)) {
            return strtolower($address) === strtolower($ip);
        }
        if (Util::isSubnet($address)) {
            return Util::isIPInCIDR($ip, $address);
        }
        if (preg_match('/^\(([^:)]+):network\)$/', $address, $m)) {
            foreach (Addresses::local() as $info) {
                if ($info['network'] !== null && $info['owner'] === 'interface' && Util::isIPInCIDR($ip, $info['network']) &&
                    (self::$devices[$info['ifkey']] ?? null) === $m[1]) {
                    return true;
                }
            }
            return false;
        }
        if (preg_match('/^<([^>]+)>$/', $address, $m)) {
            $cfg = \OPNsense\Core\Config::getInstance()->object();
            foreach ($cfg->xpath('/opnsense/OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
                if ((string)$alias->name !== $m[1]) {
                    continue;
                }
                foreach (preg_split('/[\s,]+/', (string)$alias->content) as $item) {
                    if ($item !== '' && (Util::isIpAddress($item) || Util::isSubnet($item)) && self::covers($item, $ip)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
