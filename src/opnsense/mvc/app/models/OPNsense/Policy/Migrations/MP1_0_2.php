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

namespace OPNsense\Policy\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Firewall\Util;
use OPNsense\Routing\Gateways;

/**
 * The hidden per policy gateway (policy based routing on the admission rule) is replaced by policy routes
 * (Network > Policy Routes, model PolicyRoute): every enabled ACCEPT policy with a gateway becomes policy routes with
 * the same incoming interfaces, addresses and services (one route per protocol / port fragment) sending to that
 * gateway, appended after the existing policy routes in policy sequence order, and the field is cleared.
 * Gateway groups and unknown gateways can not be expressed as a policy route: the field is kept (no longer applied),
 * a warning is logged.
 */
class MP1_0_2 extends BaseModelMigration
{
    const PROTOCOLS = ['tcp' => 6, 'udp' => 17, 'sctp' => 132, 'icmp' => 1, 'ipv6-icmp' => 58, 'any' => 0, '' => 0];
    const MAX_FRAGMENTS = 32;

    public function run($model)
    {
        $pending = [];
        foreach ($model->policies->policy->sortedBy(['sequence']) as $policy) {
            if (!$policy->gateway->isEmpty()) {
                $pending[] = $policy;
            }
        }
        if (empty($pending) || !class_exists('OPNsense\\PolicyRoute\\PolicyRoute')) {
            return;
        }
        $gateways = [];
        foreach ((new Gateways())->getGateways() as $gw) {
            $gateways[$gw['name']] = $gw;
        }
        $routes = new \OPNsense\PolicyRoute\PolicyRoute();
        $sequence = 0;
        foreach ($routes->policy_routes->policy_route->iterateItems() as $route) {
            $sequence = max($sequence, (int)(string)$route->sequence);
        }
        $changed = false;
        foreach ($pending as $policy) {
            $name = (string)$policy->gateway;
            $gw = $gateways[$name] ?? null;
            $family = $gw !== null ? (string)($gw['ipprotocol'] ?? '') : '';
            $dynamic = $gw !== null && (!empty($gw['dynamic']) || !Util::isIpAddress((string)($gw['gateway'] ?? '')));
            if ($gw === null || !in_array($family, ['inet', 'inet6'], true) || empty($gw['interface'])) {
                syslog(LOG_WARNING, sprintf(
                    'firewall policy %s: gateway %s is no single gateway, not converted into a policy route (no longer applied)',
                    (string)$policy->sequence,
                    $name
                ));
                continue;
            }
            $fragments = [[0, [0, 65535], [0, 65535]]];
            $services = array_filter(explode(',', (string)$policy->services));
            if (!empty($services) && class_exists('OPNsense\\Policy\\ServiceResolver')) {
                $fragments = [];
                foreach (\OPNsense\Policy\ServiceResolver::expand($services, false) as $svc) {
                    $proto = strtolower((string)($svc['protocol'] ?? 'any'));
                    $protos = $proto === 'tcp/udp' ? [6, 17] : [self::PROTOCOLS[$proto] ?? (is_numeric($proto) ? (int)$proto : 0)];
                    foreach ($protos as $number) {
                        $fragments[] = [$number, self::range($svc['from_port'] ?? ''), self::range($svc['to_port'] ?? '')];
                    }
                }
                $fragments = array_values(array_unique($fragments, SORT_REGULAR));
                if (empty($fragments) || count($fragments) > self::MAX_FRAGMENTS || in_array(0, array_column($fragments, 0), true)) {
                    $fragments = [[0, [0, 65535], [0, 65535]]];
                }
            }
            foreach ($fragments as [$proto, $sport, $dport]) {
                $node = $routes->policy_routes->policy_route->Add();
                $node->setNodes([
                    'enabled' => (string)$policy->enabled,
                    'sequence' => (string)(++$sequence),
                    'family' => $family,
                    'srcintf' => (string)$policy->srcintf,
                    'source' => (string)$policy->source ?: 'any',
                    'source_not' => (string)$policy->source_not,
                    'destination' => (string)$policy->internet_service_dst !== '' ? 'any' : ((string)$policy->destination ?: 'any'),
                    'destination_not' => (string)$policy->internet_service_dst !== '' ? '0' : (string)$policy->destination_not,
                    'internet_service' => (string)$policy->internet_service_dst,
                    'protocol' => (string)$proto,
                    'src_port_start' => (string)$sport[0],
                    'src_port_end' => (string)$sport[1],
                    'dst_port_start' => (string)$dport[0],
                    'dst_port_end' => (string)$dport[1],
                    'action' => 'forward',
                    'interface' => (string)$gw['interface'],
                    'gateway_mode' => $dynamic ? 'dynamic' : 'specify',
                    'gateway' => $dynamic ? '' : (string)$gw['gateway'],
                    'comments' => substr(sprintf('Gateway %s of policy %s (%s), converted', $name, (string)$policy->sequence, (string)$policy->name), 0, 255),
                ]);
            }
            $policy->gateway = '';
            $changed = true;
        }
        if ($changed) {
            /* the policy routes live in their own model, written here (this model is serialized by the caller) */
            $routes->serializeToConfig(false, true);
        }
    }

    /**
     * @param string $ports pf port ("443", "1000:2000") or empty
     * @return array [start, end]
     */
    private static function range(string $ports): array
    {
        if (preg_match('/^(\d+)(?:[:-](\d+))?$/', trim($ports), $m)) {
            return [(int)$m[1], (int)($m[2] ?? $m[1])];
        }
        return [0, 65535];
    }
}
