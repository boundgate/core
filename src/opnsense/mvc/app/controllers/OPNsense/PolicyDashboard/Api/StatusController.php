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

namespace OPNsense\PolicyDashboard\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;

/**
 * Data of the Dashboard > Status widgets (scripts/policy_dashboard/status.py and the stock health RRDs).
 * Every action is read only and cheap: the widgets poll at most every 10 s.
 * @package OPNsense\PolicyDashboard\Api
 */
class StatusController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['resources', 'sysinfo', 'wanip', 'admins', 'security'];

    /* the firmware check of the Updates widget runs System > Firmware's check: needs System Read-Write, a
       writable Dashboard is not enough */
    public static $ospWriteAlso = ['firmwareCheck' => 'system'];

    /* range => [RRD set (1 min, 5 min, 1 h), seconds] */
    private const RANGES = ['1h' => [0, 3600], '24h' => [1, 86400], '7d' => [2, 604800]];

    private function script(string $command): array
    {
        $result = json_decode((string)(new Backend())->configdpRun('policy_dashboard status', [$command]), true);
        return is_array($result) ? $result : ['status' => 'error'];
    }

    /**
     * CPU, memory, swap, disks, firewall states (current / limit)
     */
    public function resourcesAction()
    {
        return $this->script('resources');
    }

    /**
     * host name, model / virtual machine, serial, versions, time zone, boot time
     */
    public function sysinfoAction()
    {
        return $this->script('sysinfo');
    }

    /**
     * public address of every WAN link (DNS whoami per link, cached 10 minutes on the firewall)
     */
    public function wanipAction()
    {
        return $this->script('wanip');
    }

    /**
     * open GUI and SSH sessions
     */
    public function adminsAction()
    {
        return $this->script('admins');
    }

    /**
     * security events of the last 24 hours per engine
     */
    public function securityAction()
    {
        return $this->script('security');
    }

    /**
     * Start the stock background firmware check (System > Firmware "Check for updates") when none has run since
     * boot, so the Updates widget has a result after a reboot. Only for users who may run that check themselves,
     * at most once an hour for all users (the stock launcher serialises checks).
     * @return array status: started | done (a result exists) | throttled | forbidden
     */
    public function firmwareCheckAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        if (!(new ACL())->isPageAccessible($this->getUserName(), '/api/core/firmware/check')) {
            return ['status' => 'forbidden'];
        }
        $backend = new Backend();
        $product = json_decode(trim((string)$backend->configdRun('firmware product')), true);
        if (!empty($product['product_check'])) {
            return ['status' => 'done'];
        }
        $marker = '/tmp/policy_dashboard_fwcheck';
        if (file_exists($marker) && time() - filemtime($marker) < 3600) {
            return ['status' => 'throttled'];
        }
        touch($marker);
        $backend->configdRun('firmware check', true);
        return ['status' => 'started'];
    }

    /**
     * history of a metric from the stock health RRDs
     * @param string $metric cpu | memory | sessions | traffic-<interface identifier>
     * @param string $range 1h | 24h | 7d
     * @return array {step, series: {name: [[ms, value], ...]}}
     */
    public function historyAction($metric = 'cpu', $range = '1h')
    {
        $range = isset(self::RANGES[$range]) ? $range : '1h';
        [$set, $seconds] = self::RANGES[$range];
        if ($metric === 'cpu') {
            $file = 'system-processor.rrd';
            $series = ['usage' => [['user', 'nice', 'system', 'interrupt'], 1]];
        } elseif ($metric === 'memory') {
            $file = 'system-memory.rrd';
            $series = ['usage' => [['active', 'wire'], 1]];
        } elseif ($metric === 'sessions') {
            $file = 'system-states.rrd';
            $series = ['states' => [['pfstates'], 1]];
        } elseif (preg_match('/^traffic-([a-z0-9_]+)$/i', $metric, $m)) {
            $file = $m[1] . '-traffic.rrd';
            /* bytes per second -> bits per second */
            $series = ['in' => [['inpass', 'inpass6'], 8], 'out' => [['outpass', 'outpass6'], 8]];
        } else {
            return ['status' => 'error', 'message' => 'unknown metric'];
        }
        if (!file_exists('/var/db/rrd/' . $file)) {
            return ['status' => 'ok', 'range' => $range, 'step' => 0, 'series' => array_fill_keys(array_keys($series), [])];
        }
        $data = json_decode((string)(new Backend())->configdpRun('health fetch', [$file]), true);
        $sets = $data['sets'] ?? [];
        if (empty($sets[$set])) {
            return ['status' => 'ok', 'range' => $range, 'step' => 0, 'series' => array_fill_keys(array_keys($series), [])];
        }
        $byKey = [];
        foreach ($sets[$set]['ds'] as $ds) {
            $byKey[$ds['key']] = $ds['values'];
        }
        $from = (time() - $seconds) * 1000;
        $result = [];
        foreach ($series as $name => [$keys, $scale]) {
            $points = [];
            foreach ($byKey[$keys[0]] ?? [] as $i => [$ts, $value]) {
                if ($ts < $from) {
                    continue;
                }
                $sum = null;
                foreach ($keys as $key) {
                    $v = $byKey[$key][$i][1] ?? null;
                    if ($v !== null && is_numeric($v) && !is_nan((float)$v)) {
                        $sum = ($sum ?? 0) + (float)$v;
                    }
                }
                $points[] = [$ts, $sum === null ? null : round($sum * $scale, 2)];
            }
            $result[$name] = $points;
        }
        return ['status' => 'ok', 'range' => $range, 'step' => (int)$sets[$set]['step_size'], 'series' => $result];
    }
}
