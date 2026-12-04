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

namespace OPNsense\PolicySdwan\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicySdwan\ApiSupport;
use OPNsense\PolicySdwan\Compiler;
use OPNsense\PolicySdwan\Members;
use OPNsense\PolicySdwan\PolicySdwan;
use OPNsense\PolicySdwan\State;

/**
 * Read only monitor data: live member / check state, history for the charts, current decisions.
 * @package OPNsense\PolicySdwan
 */
class MonitorController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['routes'];

    /**
     * @return array prober state (State::read()) plus member and check names
     */
    public function statusAction()
    {
        $mdl = new PolicySdwan();
        $state = State::read();
        $members = [];
        foreach (Members::resolve($mdl) as $uuid => $member) {
            $members[$uuid] = [
                'interface' => $member['interface'],
                'device' => $member['device'],
                'descr' => $member['descr'],
                'zone' => $member['zone_name'],
                'enabled' => $member['enabled'],
                'state' => ['inet' => State::memberState($state, $uuid, 'inet'), 'inet6' => State::memberState($state, $uuid, 'inet6')],
                'live' => $state['members'][$uuid] ?? null,
                /* estimated bandwidth of the interface, kbit/s (0 = none) */
                'est_up' => $member['est_up'],
                'est_down' => $member['est_down'],
            ];
        }
        $checks = [];
        foreach ($mdl->checks->check->iterateItems() as $uuid => $check) {
            $checks[$uuid] = [
                'name' => (string)$check->name,
                'family' => (string)$check->family,
                'protocol' => (string)$check->protocol,
                'servers' => PolicySdwan::usesSystemDns($check) ? gettext('System DNS') : (string)$check->servers,
                'targets' => array_values(PolicySdwan::parseTargets((string)$check->sla_targets)),
                'members' => empty($state['stale']) ? ($state['checks'][$uuid]['members'] ?? (object)[]) : (object)[],
            ];
        }
        return [
            'running' => empty($state['stale']),
            'updated' => (int)($state['updated'] ?? 0),
            'members' => (object)$members,
            'checks' => (object)$checks,
        ];
    }

    /**
     * @param string $kind checks | bandwidth
     * @param int $seconds time range
     * @param string $check check uuid (checks only)
     */
    public function historyAction($kind = 'checks', $seconds = 3600, $check = '')
    {
        $kind = $kind === 'bandwidth' ? 'bandwidth' : 'checks';
        $seconds = max(60, min(7 * 86400, (int)$seconds));
        $check = preg_match('/^[0-9a-f-]{36}$/', (string)$check) ? (string)$check : '';
        $reply = (new Backend())->configdpRun('policy_sdwan history', [$kind, (string)$seconds, $check]);
        $data = json_decode(trim((string)$reply), true);
        return is_array($data) ? $data : ['series' => (object)[], 'error' => trim((string)$reply)];
    }

    /**
     * "SD-WAN routes": selected member(s) per rule and family, implicit pool per zone
     */
    public function routesAction()
    {
        $mdl = new PolicySdwan();
        $members = Members::resolve($mdl);
        $state = State::read();
        $decisions = Compiler::decideAll($mdl, $members, $state, State::decisions());
        $routes = [];
        foreach (Compiler::rules($mdl) as $rule) {
            $decision = $decisions['rules'][$rule['uuid']][$rule['family']];
            $routes[] = [
                'rule' => $rule['name'],
                'uuid' => $rule['uuid'],
                'family' => $rule['family'],
                'members' => $decision['members'],
                'pool' => $decision['pool'],
                'reason' => $decision['reason'],
                'route' => Compiler::routeTo($decision, $members, $rule['family']),
            ];
        }
        foreach ($mdl->zoneNames() as $zone => $name) {
            foreach (['inet', 'inet6'] as $family) {
                $decision = $decisions['implicit'][$zone][$family];
                if (empty($decision['members'])) {
                    continue;
                }
                $routes[] = [
                    'rule' => sprintf(gettext('Implicit (%s)'), $name),
                    'uuid' => '',
                    'family' => $family,
                    'members' => $decision['members'],
                    'pool' => $decision['pool'],
                    'reason' => $decision['reason'],
                    'route' => Compiler::routeTo($decision, $members, $family),
                ];
            }
        }
        $names = [];
        foreach ($members as $uuid => $member) {
            $names[$uuid] = $member['device'] . ' (' . $member['descr'] . ')';
        }
        return ['routes' => $routes, 'members' => $names, 'running' => empty($state['stale'])];
    }
}
