#!/usr/local/bin/php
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

/*
 * Apply the virtual servers (Policy & Objects > Virtual Servers): addresses (IP alias virtual IPs), HAProxy objects,
 * the health agent plan; then the HAProxy configuration is generated, tested and (re)loaded. The filter (client
 * admission, see \OPNsense\PolicyLb\Admission) is reloaded by the caller.
 * Prints JSON: {"applied": bool, "error": text, "haproxy": running|stopped, "vips_changed": bool}
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyLb\Addresses;
use OPNsense\PolicyLb\HaproxySync;

$result = ['applied' => false, 'error' => '', 'haproxy' => 'stopped', 'vips_changed' => false];
$lock = fopen('/tmp/policy_lb_apply.lock', 'a+');
if ($lock === false || !flock($lock, LOCK_EX)) {
    echo json_encode(['applied' => false, 'error' => 'apply lock not available']);
    exit(1);
}
$backend = new Backend();
try {
    if (!HaproxySync::available()) {
        throw new \RuntimeException('The load balancing engine (os-haproxy) is not installed.');
    }
    Config::getInstance()->lock();
    $result['vips_changed'] = Addresses::store();
    $messages = HaproxySync::write($plan = HaproxySync::plan());
    if (!empty($messages)) {
        Config::getInstance()->unlock();
        throw new \RuntimeException('HAProxy objects not valid: ' . implode('; ', $messages));
    }
    Config::getInstance()->save(null, false);
    Config::getInstance()->unlock();

    @mkdir(dirname(HaproxySync::AGENT_PLAN), 0750, true);
    file_put_contents(HaproxySync::AGENT_PLAN . '.tmp', json_encode($plan['agent'], JSON_PRETTY_PRINT));
    rename(HaproxySync::AGENT_PLAN . '.tmp', HaproxySync::AGENT_PLAN);
    file_put_contents(HaproxySync::MAPPING_FILE . '.tmp', json_encode($plan['map'], JSON_PRETTY_PRINT));
    rename(HaproxySync::MAPPING_FILE . '.tmp', HaproxySync::MAPPING_FILE);

    if ($result['vips_changed']) {
        $backend->configdRun('interface vip configure');
    }
    $backend->configdRun('policy_lb agent ' . (!empty($plan['agent']) ? 'reload' : 'stop'));

    $backend->configdRun('template reload OPNsense/HAProxy');
    $enabled = (string)(Config::getInstance()->object()->OPNsense->HAProxy->general->enabled ?? '') === '1';
    if (!$enabled) {
        $backend->configdRun('haproxy stop');
        $result['applied'] = true;
    } else {
        $test = trim((string)$backend->configdRun('haproxy configtest'));
        if (preg_match('/\[ALERT\]|Fatal errors|config : .*error/i', $test)) {
            $lines = array_values(array_filter(explode("\n", $test), fn($l) => preg_match('/ALERT|error/i', $l)));
            throw new \RuntimeException('HAProxy configuration test failed: ' . (implode(' ', array_slice($lines, 0, 4)) ?: $test));
        }
        /* the log socket of the chroot (syslog source of os-haproxy) only appears when syslog starts after it exists */
        if (!file_exists('/var/haproxy/var/run/log')) {
            $backend->configdRun('syslog restart');
        }
        /* Log & Report follows latest.log (made by the daily log rotation, missing on the first day) */
        $logdir = '/var/log/haproxy';
        if (is_dir($logdir) && !file_exists("{$logdir}/latest.log")) {
            @symlink("{$logdir}/haproxy_" . date('Ymd') . '.log', "{$logdir}/latest.log");
        }
        $status = (string)$backend->configdRun('haproxy status');
        $backend->configdRun(strpos($status, 'is running') !== false ? 'haproxy reload' : 'haproxy start');
        usleep(500000);
        $status = (string)$backend->configdRun('haproxy status');
        $result['haproxy'] = strpos($status, 'is running') !== false ? 'running' : 'stopped';
        $result['applied'] = $result['haproxy'] === 'running';
        if (!$result['applied']) {
            $result['error'] = 'HAProxy did not start, see the HAProxy log.';
        }
    }
} catch (\Throwable $e) {
    $result['error'] = $e->getMessage();
    syslog(LOG_ERR, 'virtual servers: ' . $e->getMessage());
}
flock($lock, LOCK_UN);
echo json_encode($result) . PHP_EOL;
