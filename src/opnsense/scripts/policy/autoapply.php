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
 * Apply on save (reference firewall style, no separate "Apply" step) for the forwarding policy objects:
 * firewall policies, central SNAT, services. Called by OPNsense\Policy\AutoApply after a saved change.
 *
 *   autoapply.php filter        reload the filter including the alias tables
 *   autoapply.php skip_alias    reload the filter, alias tables untouched
 *   autoapply.php status        JSON: the last result
 *
 * Rapid changes are coalesced: requests serialize on a lock, a request whose change was already
 * picked up by a reload that started after it arrived returns that reload's result, and reloads are at
 * least THROTTLE seconds apart (requests arriving meanwhile wait and share the next one).
 *
 * Guard: before reloading, the policy anchor is compiled from the saved configuration and checked with
 * pfctl -n. When it fails nothing is reloaded, the running ruleset stays as it is and the error is
 * reported (a reload would replace the policies with the fail closed ruleset, see policy.inc).
 * After the reload, a refused main ruleset (/tmp/rules.error, the stock code restored the previous one)
 * or a fail closed policy anchor is reported as well.
 *
 * Test hook: while /var/run/ospolicy_autoapply.simulate exists every request reports its content (or a
 * default message) as the apply error without reloading anything.
 */

require_once('script/load_phalcon.php');

const STATE_FILE = '/var/run/ospolicy_autoapply.json';
const LOCK_FILE = '/var/run/ospolicy_autoapply.lock';
const SIMULATE_FILE = '/var/run/ospolicy_autoapply.simulate';
const THROTTLE = 2.0;
const FAIL_CLOSED_MARK = '# policy engine failed to compile or load';

function state_read()
{
    $state = is_file(STATE_FILE) ? json_decode((string)file_get_contents(STATE_FILE), true) : null;
    return is_array($state) ? $state : [];
}

function state_write(array $state)
{
    $tmp = STATE_FILE . '.tmp';
    if (@file_put_contents($tmp, json_encode($state)) !== false) {
        @chmod($tmp, 0644);
        @rename($tmp, STATE_FILE);
    }
}

function out(array $data)
{
    echo json_encode($data) . "\n";
    exit(0);
}

/**
 * Compile the forwarding policies (and central SNAT) from the saved configuration and test them with
 * pfctl -n, like policy_firewall_forward() does before loading.
 * @return string|null error, null when the ruleset would load (or the engine is off)
 */
function preflight()
{
    require_once('config.inc');
    require_once('util.inc');
    require_once('interfaces.inc');
    require_once('filter.inc');
    require_once('plugins.inc.d/policy.inc');
    if (is_file('/usr/local/etc/inc/plugins.inc.d/policylog.inc')) {
        require_once('plugins.inc.d/policylog.inc');
    }
    global $config;

    $mdl = new \OPNsense\Policy\Policy();
    if (empty((string)$mdl->general->enabled)) {
        return null;
    }
    try {
        $fw = filter_core_get_initialized_plugin_system();
        $ifmap = iterator_to_array($fw->getInterfaceMapping());
        $schedules = [];
        foreach ($config['schedules']['schedule'] ?? [] as $sched) {
            if (is_array($sched) && !empty($sched['name'])) {
                $schedules[$sched['name']] = $sched;
            }
        }
        /* the options of policy_firewall_forward() (policy.inc), keep in step; Inspection::sync() is not run */
        $options = [
            'gateway' => function ($name) use ($fw) {
                try {
                    return $fw->getGateway($name);
                } catch (\Throwable $e) {
                    return null;
                }
            },
            'schedule' => fn($name) => isset($schedules[$name]) && filter_get_time_based_rule_status($schedules[$name]),
            'replyto' => empty($config['system']['disablereplyto']),
            'protect' => policy_protection_settings(),
            'pflow' => function_exists('policylog_enabled') && policylog_enabled(),
        ];
        if (method_exists('\\OPNsense\\Policy\\Inspection', 'resolver')) {
            $options['inspection'] = \OPNsense\Policy\Inspection::resolver();
        }
        $compiled = \OPNsense\Policy\PolicyCompiler::compile($mdl, new \OPNsense\Policy\CentralSnat(), $ifmap, $options);
    } catch (\Throwable $e) {
        return 'compile: ' . $e->getMessage();
    }
    $file = '/tmp/ospolicy_autoapply_test.pf';
    if (@file_put_contents($file, $compiled['filter']) === false) {
        return "unable to write {$file}";
    }
    @chmod($file, 0600);
    $output = [];
    exec(sprintf('/sbin/pfctl -a ospolicy_test -nf %s 2>&1', escapeshellarg($file)), $output, $rc);
    @unlink($file);
    if ($rc != 0) {
        $lines = array_map(fn($l) => preg_replace('#^/tmp/ospolicy_autoapply_test\.pf:#', 'line ', $l), $output);
        return implode(' ', array_slice($lines, 0, 3));
    }
    return null;
}

/**
 * @param float $started microtime the reload started
 * @return string|null error reported by the reload
 */
function postcheck(float $started)
{
    clearstatcache();
    $since = (int)floor($started);
    if (is_file('/tmp/rules.error') && filemtime('/tmp/rules.error') >= $since) {
        return trim((string)file_get_contents('/tmp/rules.error'));
    }
    $anchor = '/tmp/ospolicy.pf';
    if (is_file($anchor) && filemtime($anchor) >= $since) {
        $head = (string)file_get_contents($anchor, false, null, 0, 128);
        if (strpos($head, FAIL_CLOSED_MARK) === 0) {
            return 'The firewall policies failed to load, forwarded traffic is blocked (see the system log).';
        }
    }
    return null;
}

$mode = $argv[1] ?? '';
if ($mode == 'status') {
    out(state_read() + ['status' => 'ok']);
} elseif (!in_array($mode, ['filter', 'skip_alias'], true)) {
    out(['status' => 'error', 'applied' => false, 'error' => 'unknown mode']);
}

$requested = microtime(true);
$lock = fopen(LOCK_FILE, 'c');
if ($lock === false || !flock($lock, LOCK_EX)) {
    out(['status' => 'error', 'applied' => false, 'error' => 'unable to lock ' . LOCK_FILE]);
}

$state = state_read();
$last = $state['last'] ?? null;
if (
    is_array($last) && ($last['started'] ?? 0) >= $requested &&
    (($last['mode'] ?? '') == 'filter' || $mode == 'skip_alias')
) {
    /* a reload that started after this change was saved already covers it */
    $state['coalesced'] = ($state['coalesced'] ?? 0) + 1;
    state_write($state);
    out($last + ['coalesced' => true]);
}

$wait = THROTTLE - (microtime(true) - (float)($last['finished'] ?? 0));
if ($wait > 0) {
    usleep((int)($wait * 1000000));
}

$started = microtime(true);
$result = ['mode' => $mode, 'requested' => $requested, 'started' => $started];
if (is_file(SIMULATE_FILE)) {
    $msg = trim((string)file_get_contents(SIMULATE_FILE));
    $result += [
        'applied' => false,
        'stage' => 'simulated',
        'error' => $msg !== '' ? $msg : 'Simulated apply failure (test hook), the running ruleset was not changed.',
    ];
} else {
    $error = preflight();
    if ($error !== null) {
        syslog(LOG_ERR, "firewall policy: auto apply refused, the running ruleset is kept: {$error}");
        $result += ['applied' => false, 'stage' => 'check', 'error' => $error];
    } else {
        $output = [];
        exec('/usr/local/sbin/configctl filter reload' . ($mode == 'skip_alias' ? ' skip_alias' : '') . ' 2>&1', $output, $rc);
        $reply = trim(implode(' ', $output));
        $error = postcheck($started);
        if ($error === null && ($rc != 0 || stripos($reply, 'error') !== false)) {
            $error = $reply !== '' ? $reply : 'filter reload failed';
        }
        $result += $error === null ? ['applied' => true] : ['applied' => false, 'stage' => 'reload', 'error' => $error];
    }
}
$result['finished'] = microtime(true);
$result['status'] = 'ok';

$state['last'] = $result;
$state['reloads'] = ($state['reloads'] ?? 0) + (($result['stage'] ?? 'reload') == 'reload' ? 1 : 0);
if (empty($result['applied'])) {
    $state['failed'] = $result;
} else {
    unset($state['failed']);
}
state_write($state);
flock($lock, LOCK_UN);
out($result);
