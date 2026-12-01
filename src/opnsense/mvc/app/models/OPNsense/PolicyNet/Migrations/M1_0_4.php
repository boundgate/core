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
namespace OPNsense\PolicyNet\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Dnsmasq\Dnsmasq;
use OPNsense\PolicyNet\DhcpSync;
use OPNsense\PolicyNet\NetServices;

/**
 * DHCP moves into the interface editor:
 *  - scopes with DNS servers get the explicit "specify" DNS mode (new field, default: the interface address)
 *  - plain DHCP ranges configured directly in dnsmasq (stock pages) become the scope of their interface, so
 *    the interface editor shows and edits them. The dnsmasq entries are taken over in place (marked as ours,
 *    nothing is rewritten), DhcpSync keeps them in sync from then on. Interfaces with tagged, multiple or
 *    otherwise special ranges are left alone.
 */
class M1_0_4 extends BaseModelMigration
{
    /* dnsmasq ra_mode => [v6_mode, v6_slaac] */
    private const RA_MODES = [
        'ra-only' => ['slaac', '1'],
        'ra-stateless' => ['slaac_dns', '1'],
        'slaac' => ['managed', '1'],
        '' => ['managed', '0'],
    ];

    public function run($model)
    {
        if (!($model instanceof NetServices)) {
            return;
        }
        $scoped = [];
        foreach ($model->dhcp->scope->iterateItems() as $scope) {
            $scoped[(string)$scope->interface] = true;
            if (!$scope->v4_dns->isEmpty()) {
                $scope->v4_dns_mode = 'specify';
            }
        }

        $dnsmasq = new Dnsmasq();
        if ((string)$dnsmasq->enable !== '1') {
            return;
        }

        /* unmarked ranges and options per interface */
        $ranges = [];
        foreach ($dnsmasq->dhcp_ranges->iterateItems() as $range) {
            $if = (string)$range->interface;
            if ($if === '' || str_starts_with((string)$range->description, DhcpSync::MARKER)) {
                continue;
            }
            $family = (string)$range->constructor !== '' || str_contains((string)$range->start_addr, ':') ? 'v6' : 'v4';
            $ranges[$if][$family][] = $range;
        }
        $options = [];
        foreach ($dnsmasq->dhcp_options->iterateItems() as $option) {
            if ((string)$option->interface !== '' && !str_starts_with((string)$option->description, DhcpSync::MARKER)) {
                $options[(string)$option->interface][] = $option;
            }
        }

        $changed = false;
        foreach ($ranges as $if => $families) {
            $v4 = $families['v4'] ?? [];
            $v6 = $families['v6'] ?? [];
            if (isset($scoped[$if]) || count($v4) > 1 || count($v6) > 1) {
                continue;
            }
            $network = NetServices::staticNetwork4($if);
            $values = [];
            $take = [];
            if (count($v4) == 1) {
                $range = $v4[0];
                if (
                    (string)$range->set_tag !== '' || (string)$range->mode !== '' || $network === null ||
                    (string)$range->subnet_mask !== '' || (string)$range->end_addr === ''
                ) {
                    continue;
                }
                $values += [
                    'v4_enabled' => '1',
                    'v4_start' => (string)$range->start_addr,
                    'v4_end' => (string)$range->end_addr,
                    'lease_time' => (string)$range->lease_time ?: '86400',
                    'domain' => (string)$range->domain,
                ];
                $take[] = [$range, "$if DHCPv4"];
            }
            if (count($v6) == 1) {
                $range = $v6[0];
                $mode = self::RA_MODES[(string)$range->ra_mode] ?? null;
                if ($mode === null || (string)$range->set_tag !== '' || (string)$range->constructor !== $if) {
                    continue;
                }
                $values += [
                    'v6_mode' => $mode[0],
                    'v6_slaac' => $mode[1],
                    'v6_start' => $mode[0] == 'managed' ? (string)$range->start_addr : '',
                    'v6_end' => $mode[0] == 'managed' ? (string)$range->end_addr : '',
                    'v6_ra_priority' => (string)$range->ra_priority,
                    'v6_ra_mtu' => (string)$range->ra_mtu,
                    'v6_ra_interval' => (string)$range->ra_interval,
                    'v6_ra_lifetime' => (string)$range->ra_router_lifetime,
                    'lease_time' => (string)$range->lease_time ?: '86400',
                    'domain' => (string)$range->domain,
                ];
                $take[] = [$range, "$if IPv6"];
            }
            /* plain router / DNS options of this interface */
            foreach ($options[$if] ?? [] as $option) {
                if ((string)$option->type !== 'set' || (string)$option->tag !== '' || (string)$option->force === '1') {
                    continue;
                }
                if ((string)$option->option === '3' && !isset($values['v4_gateway'])) {
                    $values['v4_gateway'] = (string)$option->value;
                    $take[] = [$option, "$if router"];
                } elseif ((string)$option->option === '6' && !isset($values['v4_dns'])) {
                    $values['v4_dns'] = (string)$option->value;
                    $values['v4_dns_mode'] = 'specify';
                    $take[] = [$option, "$if DNS servers"];
                }
            }
            if (empty($take)) {
                continue;
            }
            $model->dhcp->scope->Add()->setNodes(array_merge(['interface' => $if], $values));
            foreach ($take as [$node, $key]) {
                $node->description = DhcpSync::MARKER . $key;
            }
            $changed = true;
        }
        if ($changed) {
            $dnsmasq->serializeToConfig(false, true);
        }
    }
}
