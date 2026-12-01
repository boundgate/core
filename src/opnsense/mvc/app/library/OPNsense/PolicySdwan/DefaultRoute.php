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

use OPNsense\Firewall\Util;

/**
 * Kernel default route of a zone ("0.0.0.0/0" / "::/0" -> SD-WAN zone, module PolicyRoute, see sdwan-design.md 8):
 * the routes apply installs the best member's gateway; the prober (decide.php) moves it to the next alive member
 * when that member dies and back when it recovers. Kernel only ("route change"), no configuration change: a routing
 * reconfigure installs the configured member again, the next decision corrects it.
 *  - never without a default route: all members dead keeps the current (or configured) gateway,
 *  - flap damping: returning to a better member waits until it is alive for HOLD_DOWN seconds, leaving a dead
 *    member is immediate.
 * Only when the winning default route of the family is a zone route; interface default routes are never touched.
 */
class DefaultRoute
{
    const HOLD_DOWN = 60;

    /**
     * Members of a zone in default selection order for one family (fallback priority per family, cost, member
     * order = port order, see Members::resolve()).
     * @param array $members Members::resolve()
     * @param string $zoneName
     * @param string $family
     * @return array member uuids
     */
    public static function order(array $members, string $zoneName, string $family): array
    {
        $list = [];
        $pos = 0;
        foreach ($members as $uuid => $member) {
            if ($member['zone_name'] === $zoneName && Compiler::usable($member, $family)) {
                $prio = $family === 'inet6' ? (int)($member['priority6'] ?? $member['priority']) : (int)$member['priority'];
                /* ties: member order (port order, Members::resolve()), never the current holder */
                $list[] = [$prio, (int)$member['cost'], 0, $pos++, $uuid];
            }
        }
        sort($list);
        return array_map(fn($i) => $i[4], $list);
    }

    /**
     * @param array $order order() output
     * @param array $state State::read()
     * @param string $family
     * @param string|null $current member uuid holding the kernel default now (null: none / not a member)
     * @param int $now unix time
     * @return array ['member' => uuid|null (null: leave as is), 'reason']
     */
    public static function choose(array $order, array $state, string $family, ?string $current, int $now): array
    {
        if (empty($order)) {
            return ['member' => null, 'reason' => 'no_members'];
        }
        $alive = array_values(array_filter($order, fn($u) => State::memberState($state, $u, $family) !== 'dead'));
        if (empty($alive)) {
            /*
             * never without a default route: keep it while its member's interface is usable, else the first member
             * whose interface is usable (probes failing); none usable: leave the kernel as it is
             */
            $usable = array_values(array_filter($order, fn($u) => ($state['members'][$u]['link'][$family] ?? true) !== false));
            if ($current !== null && in_array($current, $usable, true)) {
                return ['member' => $current, 'reason' => 'all_dead'];
            }
            return ['member' => $usable[0] ?? null, 'reason' => 'all_dead'];
        }
        $best = $alive[0];
        if ($current === null || !in_array($current, $alive, true)) {
            /* current member dead or the default is elsewhere: the best alive member right away */
            return ['member' => $best, 'reason' => $current === null ? 'configured' : 'failover'];
        }
        if ($current === $best) {
            return ['member' => $current, 'reason' => 'best'];
        }
        if (array_search($best, $order, true) > array_search($current, $order, true)) {
            /* the current one is preferred over the "best alive" (should not happen), keep it */
            return ['member' => $current, 'reason' => 'best'];
        }
        $since = (int)($state['members'][$best]['since'][$family] ?? 0);
        if ($since > 0 && $now - $since < self::HOLD_DOWN) {
            return ['member' => $current, 'reason' => 'hold_down'];
        }
        return ['member' => $best, 'reason' => 'recovered'];
    }

    /**
     * @return string|null gateway address of the kernel default route of the family
     */
    public static function kernelGateway(string $family): ?string
    {
        $out = [];
        exec(sprintf('/sbin/route -n get %s default 2>/dev/null', $family === 'inet6' ? '-inet6' : '-inet'), $out);
        foreach ($out as $line) {
            if (preg_match('/^\s*gateway:\s*(\S+)/', $line, $m)) {
                $gw = explode('%', $m[1])[0];
                return Util::isIpAddress($gw) ? $gw : null;
            }
        }
        return null;
    }

    /**
     * Switch the kernel default of the family to a gateway (change, add when there is none).
     * @return bool success
     */
    public static function setKernelGateway(string $family, string $address, string $device): bool
    {
        $flag = $family === 'inet6' ? '-inet6' : '-inet';
        $gw = stripos($address, 'fe80:') === 0 ? $address . '%' . $device : $address;
        exec(sprintf('/sbin/route -q change %s default %s 2>&1', $flag, escapeshellarg($gw)), $out, $rc);
        if ($rc !== 0) {
            exec(sprintf('/sbin/route -q add %s default %s 2>&1', $flag, escapeshellarg($gw)), $out, $rc);
        }
        return $rc === 0;
    }

    /**
     * Zones carrying the winning default route per family (PolicyRoute plan), empty without the module.
     * @return array family => zone name
     */
    public static function zoneDefaults(): array
    {
        if (!class_exists('OPNsense\\PolicyRoute\\Sync') || !class_exists('OPNsense\\PolicyRoute\\PolicyRoute')) {
            return [];
        }
        $result = [];
        try {
            $plan = \OPNsense\PolicyRoute\Sync::plan(
                \OPNsense\PolicyRoute\Sync::resolve(new \OPNsense\PolicyRoute\PolicyRoute(), new \OPNsense\Routing\Gateways())
            );
            foreach ($plan['defaults'] as $family => $list) {
                if (!empty($list) && !empty($list[0]['zone'])) {
                    $result[$family] = $list[0]['zone'];
                }
            }
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'SD-WAN: default routes not determined: ' . $e->getMessage());
        }
        return $result;
    }

    /**
     * Run one decision for every family with a zone default route.
     * @return array family => ['from', 'to', 'reason'] of the changes made
     */
    public static function update(array $members, array $state): array
    {
        $changes = [];
        foreach (self::zoneDefaults() as $family => $zone) {
            $order = self::order($members, $zone, $family);
            $kernel = self::kernelGateway($family);
            $current = null;
            foreach ($order as $uuid) {
                if ($kernel !== null && inet_pton($members[$uuid]['gateways'][$family]['address']) === inet_pton($kernel)) {
                    $current = $uuid;
                }
            }
            $choice = self::choose($order, $state, $family, $current, time());
            $uuid = $choice['member'];
            if ($uuid === null || $uuid === $current) {
                continue;
            }
            $gw = $members[$uuid]['gateways'][$family];
            if (self::setKernelGateway($family, $gw['address'], $members[$uuid]['device'])) {
                $changes[$family] = ['from' => $current, 'to' => $uuid, 'reason' => $choice['reason'], 'kernel' => $kernel];
            } else {
                syslog(LOG_ERR, sprintf('SD-WAN: default route %s via %s not set', $family, $gw['address']));
            }
        }
        return $changes;
    }
}
