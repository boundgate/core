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
 * Local-In apply with automatic rollback (reference firewall style "revert unless confirmed").
 *
 *   localin_rollback.php arm <seconds> <token> [ipversions]
 *                                                remember the token, start the timer (detached); while a timer is
 *                                                armed: take over with the new token and restart the deadline, the
 *                                                restore point stays the one from before the first unconfirmed change.
 *                                                "ipversions": armed by System > Settings (IP versions), see below
 *   localin_rollback.php confirm <token>|current keep the applied Local-In configuration ("current": the armed
 *                                                timer, from any Local-In page of an authorised administrator)
 *   localin_rollback.php revert                  roll back now (the armed timer)
 *   localin_rollback.php dismiss                 hide the notice of the last rollback
 *   localin_rollback.php snapshot                record the current Local-In configuration as confirmed
 *   localin_rollback.php status                  JSON: armed, remaining seconds, since, notice of the last rollback
 *   localin_rollback.php wait <token> <seconds>  (internal) the timer itself
 *
 * The rollback target is the last confirmed Local-In section (//OPNsense/Policy/LocalIn) in
 * /var/db/ospolicy/localin.confirmed.xml, written on every confirm and by the takeover after its
 * verification. Without one, Local-In is disabled (the stock rules decide, as before os-policy).
 * Only the Local-In section is restored, other configuration changes in between are kept, plus the
 * management listen settings (web GUI / SSH listen interfaces, HTTP redirect) recorded when the timer was
 * armed (the apply changes them, see OPNsense\Policy\ManagementListen); the web GUI and sshd are restarted
 * when they differ.
 * Scope (state "scope"): "localin" (Local-In apply, the default) and / or "ipversions" (IP versions of System >
 * Settings, OPNsense\Policy\IpVersions: the settings before the first unconfirmed change are recorded when the
 * timer is armed and written back and applied again on a rollback). A timer armed only for the IP versions leaves
 * the Local-In section alone, and its confirmation records no Local-In snapshot (unapplied Local-In changes stay
 * unapplied).
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\Policy\IpVersions;
use OPNsense\Policy\ManagementListen;

const STATE_DIR = '/var/db/ospolicy';
const STATE_FILE = STATE_DIR . '/localin-rollback.json';
const CONFIRMED_FILE = STATE_DIR . '/localin.confirmed.xml';
const LOCK_FILE = '/tmp/ospolicy_localin_rollback.lock';
/* last rollback: {time, since, restored: [lines], dismissed}, shown on the Local-In page and as a notification */
const NOTICE_FILE = STATE_DIR . '/localin-rolledback.json';

function state_read()
{
    $state = is_file(STATE_FILE) ? json_decode(file_get_contents(STATE_FILE), true) : null;
    return is_array($state) ? $state : null;
}

function state_write($state)
{
    @mkdir(STATE_DIR, 0750, true);
    if ($state === null) {
        @unlink(STATE_FILE);
    } else {
        file_put_contents(STATE_FILE . '.tmp', json_encode($state));
        rename(STATE_FILE . '.tmp', STATE_FILE);
    }
}

/**
 * @param int $pid process id
 * @param string $signal signal name ("0" only tests)
 * @return bool delivered (the process exists)
 */
function proc_signal($pid, $signal)
{
    if ($pid <= 1) {
        return false;
    }
    exec(sprintf('/bin/kill -%s %d 2>/dev/null', $signal, $pid), $output, $rc);
    return $rc == 0;
}

function with_lock(callable $fn)
{
    $fp = fopen(LOCK_FILE, 'c');
    flock($fp, LOCK_EX);
    try {
        return $fn();
    } finally {
        flock($fp, LOCK_UN);
        fclose($fp);
    }
}

/**
 * @return SimpleXMLElement|null the Local-In section of the running configuration
 */
function localin_node()
{
    $found = Config::getInstance()->object()->xpath('/opnsense/OPNsense/Policy/LocalIn');
    return !empty($found) ? $found[0] : null;
}

function snapshot()
{
    $node = localin_node();
    @mkdir(STATE_DIR, 0750, true);
    if ($node === null) {
        @unlink(CONFIRMED_FILE);
        return;
    }
    file_put_contents(CONFIRMED_FILE . '.tmp', $node->asXML());
    chmod(CONFIRMED_FILE . '.tmp', 0600);
    rename(CONFIRMED_FILE . '.tmp', CONFIRMED_FILE);
}

/**
 * @param SimpleXMLElement|null $node Local-In section
 * @return array [policies uuid => [name, sequence, enabled, xml], general xml]
 */
function localin_parts($node)
{
    $policies = [];
    if ($node === null) {
        return [$policies, ''];
    }
    foreach ($node->xpath('policies/policy') ?: [] as $policy) {
        $policies[(string)$policy['uuid']] = [
            'name' => (string)$policy->name, 'sequence' => (string)$policy->sequence,
            'enabled' => (string)$policy->enabled === '1', 'xml' => $policy->asXML(),
        ];
    }
    return [$policies, isset($node->general) ? $node->general->asXML() : ''];
}

/**
 * What a rollback from $current to $restored changes, in words for the notice
 * @return array lines
 */
function rollback_summary($current, $restored)
{
    [$now, $nowGeneral] = localin_parts($current);
    [$then, $thenGeneral] = localin_parts($restored);
    $label = fn($p) => sprintf('"%s" (%s)', $p['name'], $p['sequence']);
    $lines = [];
    foreach ($then as $uuid => $policy) {
        if (!isset($now[$uuid])) {
            $lines[] = 'policy ' . $label($policy) . ' restored (its deletion was undone)';
        } elseif ($now[$uuid]['xml'] !== $policy['xml']) {
            $only = preg_replace('#<enabled>[01]</enabled>#', '', $now[$uuid]['xml']) === preg_replace('#<enabled>[01]</enabled>#', '', $policy['xml']);
            $lines[] = 'policy ' . $label($policy) . ($only ? ($policy['enabled'] ? ' enabled again' : ' disabled again') : ' changed back');
        }
    }
    foreach ($now as $uuid => $policy) {
        if (!isset($then[$uuid])) {
            $lines[] = 'policy ' . $label($policy) . ' removed (it was added)';
        }
    }
    if ($nowGeneral !== $thenGeneral) {
        $lines[] = 'Local-In settings changed back';
    }
    return $lines;
}

/**
 * @param array|null $state timer state
 * @return array scopes of the timer (states written before scopes existed: Local-In)
 */
function state_scope($state)
{
    $scope = is_array($state) ? ($state['scope'] ?? ['localin']) : ['localin'];
    return is_array($scope) && !empty($scope) ? array_values($scope) : ['localin'];
}

/**
 * IP versions: write back the settings recorded when the timer was armed and apply them again
 * @return array lines for the notice
 */
function rollback_ipversions($state)
{
    $old = $state['ipversions'] ?? null;
    if (!is_array($old) || !isset($old['inet'], $old['inet6'])) {
        return [];
    }
    $old = ['inet' => (bool)$old['inet'], 'inet6' => (bool)$old['inet6'], 'keep' => array_values((array)($old['keep'] ?? []))];
    $now = IpVersions::settings();
    if ($now == $old) {
        return [];
    }
    Config::getInstance()->lock();
    IpVersions::write($old);
    Config::getInstance()->save();
    Config::getInstance()->unlock();
    $names = ['dual' => 'IPv4 + IPv6', 'ipv6' => 'IPv6 only', 'ipv4' => 'IPv4 only'];
    $line = sprintf('IP versions changed back to %s', $names[IpVersions::mode($old)]);
    if (!empty($old['keep'])) {
        $line .= ' (kept for the firewall itself: ' . implode(', ', $old['keep']) . ')';
    }
    try {
        $ran = IpVersions::apply($now, $old);
        syslog(LOG_WARNING, 'local-in rollback: IP versions restored, applied: ' . implode('; ', $ran));
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'local-in rollback: applying the restored IP versions failed: ' . $e->getMessage());
    }
    return [$line];
}

function rollback($state)
{
    $scope = state_scope($state);
    if (!in_array('localin', $scope, true)) {
        /* armed by the IP versions only: the Local-In section is not touched */
        $lines = rollback_ipversions($state);
        @file_put_contents(NOTICE_FILE, json_encode([
            'time' => time(), 'since' => (int)($state['since'] ?? 0), 'reason' => $state['reason'] ?? 'timeout',
            'restored' => $lines, 'dismissed' => false,
        ]));
        syslog(LOG_WARNING, sprintf(
            'local-in rollback: %s, previous IP versions restored: %s',
            ($state['reason'] ?? 'timeout') === 'revert' ? 'reverted by an administrator' : 'change not confirmed in time',
            implode('; ', $lines) ?: 'no difference'
        ));
        return;
    }
    $ipLines = in_array('ipversions', $scope, true) ? rollback_ipversions($state) : [];
    Config::getInstance()->lock();
    $cfg = Config::getInstance()->object();
    $node = localin_node();
    $before = $node !== null ? simplexml_load_string($node->asXML()) : null;
    if (is_file(CONFIRMED_FILE)) {
        $doc = new DOMDocument();
        if (!$doc->loadXML(file_get_contents(CONFIRMED_FILE))) {
            syslog(LOG_ERR, 'local-in rollback: confirmed snapshot unreadable, disabling the Local-In policies instead');
            $doc = null;
        }
    } else {
        $doc = null;
    }
    if ($doc !== null) {
        if ($node === null) {
            $policy = $cfg->xpath('/opnsense/OPNsense/Policy');
            $parent = dom_import_simplexml(!empty($policy) ? $policy[0] : $cfg->OPNsense->addChild('Policy'));
            $parent->appendChild($parent->ownerDocument->importNode($doc->documentElement, true));
        } else {
            $old = dom_import_simplexml($node);
            $old->parentNode->replaceChild($old->ownerDocument->importNode($doc->documentElement, true), $old);
        }
    } elseif ($node !== null) {
        /* the Local-In policy is always on: without a confirmed configuration its policies are switched off,
           the administrative access of the interfaces keeps deciding the management access */
        foreach ($node->policies->policy ?? [] as $policy) {
            $policy->enabled = '0';
        }
    }
    /* always on, also when the confirmed snapshot predates that */
    $node = localin_node();
    if ($node !== null) {
        $node->general->enabled = '1';
    }
    Config::getInstance()->save();
    Config::getInstance()->unlock();
    $lines = array_merge($ipLines, rollback_summary($before, $doc !== null ? simplexml_import_dom($doc) : null));
    if ($doc === null) {
        $lines[] = 'Local-In policies disabled (no confirmed configuration to restore)';
    }
    @file_put_contents(NOTICE_FILE, json_encode([
        'time' => time(), 'since' => (int)($state['since'] ?? 0), 'reason' => $state['reason'] ?? 'timeout',
        'restored' => $lines, 'dismissed' => false,
    ]));
    syslog(LOG_WARNING, sprintf(
        'local-in rollback: %s, previous Local-In configuration restored: %s',
        ($state['reason'] ?? 'timeout') === 'revert' ? 'reverted by an administrator' : 'change not confirmed in time',
        implode('; ', $lines) ?: 'no difference'
    ));
    exec('/usr/local/sbin/configctl filter reload 2>&1');
    if (is_array($state['listen'] ?? null)) {
        try {
            $restarted = ManagementListen::write($state['listen'], 'Local-In rollback');
            syslog(LOG_WARNING, 'local-in rollback: listen settings restored, restarted: ' . (implode(' ', $restarted) ?: 'none'));
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'local-in rollback: restoring the listen settings failed: ' . $e->getMessage());
        }
    }
}

$cmd = $argv[1] ?? '';
openlog('ospolicy', LOG_ODELAY, LOG_USER);
switch ($cmd) {
    case 'arm':
        $secs = (int)($argv[2] ?? 0);
        $token = $argv[3] ?? '';
        $what = ($argv[4] ?? '') === 'ipversions' ? 'ipversions' : 'localin';
        if ($secs < 10 || $secs > 600 || !preg_match('/^[a-f0-9]{16,64}$/', $token)) {
            echo json_encode(['status' => 'error', 'message' => 'usage: arm <10..600> <hex token> [ipversions]']) . "\n";
            exit(1);
        }
        $result = with_lock(function () use ($secs, $token, $what) {
            $state = state_read();
            if ($state !== null && ($state['deadline'] ?? 0) > time()) {
                /*
                 * Another apply while unconfirmed: the same restore point (the confirmed snapshot is only written by
                 * a confirm) and the listen settings recorded by the first apply; new token, deadline restarted. The
                 * old timer process ends (it would find the token replaced anyway).
                 */
                if (!empty($state['pid'])) {
                    proc_signal((int)$state['pid'], 'TERM');
                }
                $state['token'] = $token;
                $state['deadline'] = time() + $secs;
                $state['pid'] = 0;
                $state['applies'] = (int)($state['applies'] ?? 1) + 1;
                /* a further scope keeps the restore point of the one armed first, its own is recorded now */
                $scope = state_scope($state);
                if (!in_array($what, $scope, true)) {
                    $scope[] = $what;
                    if ($what === 'localin' && !isset($state['listen'])) {
                        $listen = ManagementListen::settings();
                        $state['listen'] = ['webgui' => $listen['webgui'], 'ssh' => $listen['ssh'], 'redirect' => $listen['redirect']];
                    }
                }
                if ($what === 'ipversions' && !isset($state['ipversions'])) {
                    $state['ipversions'] = IpVersions::settings();
                }
                $state['scope'] = $scope;
                state_write($state);
                $rearmed = true;
            } else {
                $state = ['token' => $token, 'deadline' => time() + $secs, 'pid' => 0, 'since' => time(), 'applies' => 1,
                    'scope' => [$what]];
                if ($what === 'ipversions') {
                    $state['ipversions'] = IpVersions::settings();
                } else {
                    $listen = ManagementListen::settings();
                    $state['listen'] = ['webgui' => $listen['webgui'], 'ssh' => $listen['ssh'], 'redirect' => $listen['redirect']];
                }
                state_write($state);
                $rearmed = false;
            }
            exec(sprintf(
                '/usr/sbin/daemon -f /usr/local/bin/php %s wait %s %d',
                escapeshellarg(__FILE__),
                escapeshellarg($token),
                $secs
            ));
            return ['status' => 'ok', 'deadline' => time() + $secs, 'rearmed' => $rearmed];
        });
        echo json_encode($result) . "\n";
        break;
    case 'wait':
        $token = $argv[2] ?? '';
        $secs = (int)($argv[3] ?? 60);
        with_lock(function () use ($token) {
            $state = state_read();
            if ($state !== null && $state['token'] === $token) {
                $state['pid'] = getmypid();
                state_write($state);
            }
        });
        syslog(LOG_NOTICE, "local-in rollback: armed for {$secs}s");
        sleep($secs);
        with_lock(function () use ($token) {
            $state = state_read();
            if ($state === null || $state['token'] !== $token) {
                return; /* confirmed or replaced */
            }
            state_write(null);
            rollback($state);
        });
        break;
    case 'confirm':
        $token = $argv[2] ?? '';
        $result = with_lock(function () use ($token) {
            $state = state_read();
            if ($state === null || ($token !== 'current' && !hash_equals((string)$state['token'], $token))) {
                return ['status' => 'error', 'message' => 'nothing to confirm (expired or rolled back)'];
            }
            /* the Local-In snapshot only for a Local-In apply (an IP versions change leaves Local-In as it is) */
            if (in_array('localin', state_scope($state), true)) {
                snapshot();
            }
            state_write(null);
            if (!empty($state['pid'])) {
                proc_signal((int)$state['pid'], 'TERM');
            }
            syslog(LOG_NOTICE, 'local-in rollback: change confirmed');
            return ['status' => 'ok'];
        });
        echo json_encode($result) . "\n";
        break;
    case 'revert':
        $result = with_lock(function () {
            $state = state_read();
            if ($state === null || ($state['deadline'] ?? 0) <= time()) {
                return ['status' => 'error', 'message' => 'nothing to revert'];
            }
            /* the timer process does the rollback, detached (a filter reload from within this configd action) */
            if (!empty($state['pid'])) {
                proc_signal((int)$state['pid'], 'TERM');
            }
            $state['reason'] = 'revert';
            $state['pid'] = 0;
            state_write($state);
            exec(sprintf('/usr/sbin/daemon -f /usr/local/bin/php %s wait %s 0', escapeshellarg(__FILE__), escapeshellarg($state['token'])));
            return ['status' => 'ok'];
        });
        echo json_encode($result) . "\n";
        break;
    case 'dismiss':
        $notice = is_file(NOTICE_FILE) ? json_decode((string)file_get_contents(NOTICE_FILE), true) : null;
        if (is_array($notice)) {
            $notice['dismissed'] = true;
            file_put_contents(NOTICE_FILE, json_encode($notice));
        }
        echo json_encode(['status' => 'ok']) . "\n";
        break;
    case 'snapshot':
        with_lock('snapshot');
        echo json_encode(['status' => 'ok']) . "\n";
        break;
    case 'status':
        $state = state_read();
        $armed = $state !== null && ($state['deadline'] ?? 0) > time();
        $notice = is_file(NOTICE_FILE) ? json_decode((string)file_get_contents(NOTICE_FILE), true) : null;
        echo json_encode([
            'armed' => $armed,
            'remaining' => $armed ? $state['deadline'] - time() : 0,
            'since' => $armed ? (int)($state['since'] ?? 0) : 0,
            'applies' => $armed ? (int)($state['applies'] ?? 1) : 0,
            'scope' => $armed ? state_scope($state) : [],
            'confirmed_snapshot' => is_file(CONFIRMED_FILE),
            'notice' => is_array($notice) && empty($notice['dismissed']) ? $notice : null,
        ]) . "\n";
        break;
    default:
        echo "usage: localin_rollback.php arm <seconds> <token> [ipversions] | confirm <token>|current | revert | dismiss | snapshot | status\n";
        exit(1);
}
