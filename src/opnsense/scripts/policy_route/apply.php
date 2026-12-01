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
 * Static routes apply with "revert unless confirmed" for default route changes.
 *
 *   apply.php apply                 write the routes into the gateways / system static routes and reconfigure the
 *                                   routing; when the kernel default route of a family changes, a rollback timer is
 *                                   armed: JSON {applied, confirm: {token, deadline}}
 *   apply.php confirm <token>       keep the applied routing (stops the timer, records it as confirmed)
 *   apply.php status                JSON {armed, remaining, token, defaults}
 *   apply.php snapshot              record the current routing configuration as confirmed
 *   apply.php wait <token> <secs>   (internal) the timer: restores the confirmed configuration when not confirmed
 *
 * The confirmed snapshot (/var/db/ospolicy/routes.confirmed.xml) holds the sections //OPNsense/Gateways,
 * //staticroutes and //OPNsense/PolicyRoute; a rollback restores those three and reconfigures the routing.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\PolicyRoute\Sync;
use OPNsense\Routing\Gateways;

const STATE_DIR = '/var/db/ospolicy';
const STATE_FILE = STATE_DIR . '/routes-rollback.json';
const CONFIRMED_FILE = STATE_DIR . '/routes.confirmed.xml';
const LOCK_FILE = '/tmp/ospolicy_routes.lock';
const ROLLBACK_SECONDS = 120;
const SECTIONS = ['Gateways' => '/opnsense/OPNsense/Gateways', 'staticroutes' => '/opnsense/staticroutes',
    'PolicyRoute' => '/opnsense/OPNsense/PolicyRoute'];

function state_read()
{
    $state = is_file(STATE_FILE) ? json_decode((string)file_get_contents(STATE_FILE), true) : null;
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

function armed($state): bool
{
    return $state !== null && ($state['deadline'] ?? 0) > time();
}

/**
 * @return array family => kernel default gateway address ('' when none)
 */
function kernel_defaults(): array
{
    $result = [];
    foreach (['inet', 'inet6'] as $family) {
        $out = [];
        exec(sprintf('/sbin/route -n get -%s default 2>/dev/null', $family), $out);
        $result[$family] = '';
        foreach ($out as $line) {
            if (preg_match('/^\s*gateway:\s*(\S+)/', $line, $m)) {
                $result[$family] = explode('%', $m[1])[0];
            }
        }
    }
    return $result;
}

/**
 * @return array family => default gateway address the stock selection will install
 */
function selected_defaults(): array
{
    Config::getInstance()->forceReload();
    $gws = new Gateways();
    $result = [];
    foreach (['inet', 'inet6'] as $family) {
        $gw = $gws->getDefaultGW(null, $family);
        $result[$family] = !empty($gw['gateway']) ? explode('%', (string)$gw['gateway'])[0] : '';
    }
    return $result;
}

function snapshot()
{
    Config::getInstance()->forceReload();
    $cfg = Config::getInstance()->object();
    $doc = new DOMDocument('1.0');
    $root = $doc->appendChild($doc->createElement('snapshot'));
    foreach (SECTIONS as $name => $xpath) {
        $found = $cfg->xpath($xpath);
        if (!empty($found)) {
            $root->appendChild($doc->importNode(dom_import_simplexml($found[0]), true));
        }
    }
    @mkdir(STATE_DIR, 0750, true);
    file_put_contents(CONFIRMED_FILE . '.tmp', $doc->saveXML());
    chmod(CONFIRMED_FILE . '.tmp', 0600);
    rename(CONFIRMED_FILE . '.tmp', CONFIRMED_FILE);
}

function reconfigure_routing()
{
    exec('/usr/local/etc/rc.routing_configure 2>&1', $out, $rc);
    return $rc;
}

function rollback()
{
    $doc = new DOMDocument();
    if (!is_file(CONFIRMED_FILE) || !$doc->loadXML((string)file_get_contents(CONFIRMED_FILE))) {
        syslog(LOG_ERR, 'static routes rollback: no confirmed snapshot, nothing restored');
        return;
    }
    Config::getInstance()->lock();
    $cfg = Config::getInstance()->object();
    /* kernel routes of system static routes the restored configuration does not have */
    $keep = [];
    foreach ($doc->getElementsByTagName('staticroutes') as $section) {
        foreach ($section->getElementsByTagName('network') as $net) {
            $keep[trim($net->textContent)] = true;
        }
    }
    $i = 0;
    foreach ($cfg->xpath('/opnsense/staticroutes/route') ?: [] as $route) {
        $network = trim((string)$route->network);
        if ($network !== '' && !isset($keep[$network])) {
            file_put_contents(sprintf('/tmp/delete_route_ospolicy_rb%d.todo', $i++), $network);
        }
    }
    $target = dom_import_simplexml($cfg);
    /* policy routes share the section but are not part of the routing rollback: keep the current ones */
    $current = $cfg->xpath('/opnsense/OPNsense/PolicyRoute/policy_routes');
    $policyRoutes = !empty($current) ? dom_import_simplexml($current[0])->cloneNode(true) : null;
    foreach (SECTIONS as $name => $xpath) {
        $saved = null;
        foreach ($doc->documentElement->childNodes as $child) {
            if ($child->nodeType === XML_ELEMENT_NODE && $child->nodeName === $name) {
                $saved = $child;
            }
        }
        $found = $cfg->xpath($xpath);
        if ($saved === null) {
            if (!empty($found) && $name === 'PolicyRoute') {
                $old = dom_import_simplexml($found[0]);
                if ($policyRoutes === null) {
                    $old->parentNode->removeChild($old);
                } else {
                    foreach (iterator_to_array($old->childNodes) as $child) {
                        if ($child->nodeType === XML_ELEMENT_NODE && $child->nodeName !== 'policy_routes') {
                            $old->removeChild($child);
                        }
                    }
                }
            }
            continue;
        }
        $import = $target->ownerDocument->importNode($saved, true);
        if (!empty($found)) {
            $old = dom_import_simplexml($found[0]);
            $old->parentNode->replaceChild($import, $old);
        } else {
            $parentPath = substr($xpath, 0, strrpos($xpath, '/'));
            $parent = $cfg->xpath($parentPath);
            if (!empty($parent)) {
                dom_import_simplexml($parent[0])->appendChild($import);
            }
        }
        if ($name === 'PolicyRoute' && $policyRoutes !== null) {
            foreach (iterator_to_array($import->childNodes) as $child) {
                if ($child->nodeType === XML_ELEMENT_NODE && $child->nodeName === 'policy_routes') {
                    $import->removeChild($child);
                }
            }
            $import->appendChild($import->ownerDocument->importNode($policyRoutes, true));
        }
    }
    Config::getInstance()->save();
    Config::getInstance()->unlock();
    syslog(LOG_WARNING, 'static routes rollback: default route change not confirmed in time, previous routing restored');
    reconfigure_routing();
}

$cmd = $argv[1] ?? '';
openlog('ospolicy', LOG_ODELAY, LOG_USER);
switch ($cmd) {
    case 'apply':
        $result = with_lock(function () {
            $state = state_read();
            if (!is_file(CONFIRMED_FILE) && !armed($state)) {
                snapshot();
            }
            $before = kernel_defaults();
            try {
                $sync = Sync::apply();
            } catch (\Throwable $e) {
                return ['applied' => false, 'error' => $e->getMessage()];
            }
            foreach ($sync['deletes'] as $i => $network) {
                file_put_contents(sprintf('/tmp/delete_route_ospolicy%d.todo', $i), $network);
            }
            $after = selected_defaults();
            $changed = [];
            foreach ($after as $family => $address) {
                if ($address !== '' && $address !== $before[$family]) {
                    $changed[$family] = ['from' => $before[$family], 'to' => $address];
                }
            }
            if (!empty($changed) && !armed($state)) {
                $token = bin2hex(random_bytes(16));
                $state = ['token' => $token, 'deadline' => time() + ROLLBACK_SECONDS, 'changed' => $changed];
                state_write($state);
                exec(sprintf('/usr/sbin/daemon -f /usr/local/bin/php %s wait %s %d', escapeshellarg(__FILE__),
                    escapeshellarg($token), ROLLBACK_SECONDS));
                syslog(LOG_NOTICE, 'static routes: default route change applied, reverts in ' . ROLLBACK_SECONDS . ' s unless confirmed');
            }
            $rc = reconfigure_routing();
            $out = ['applied' => $rc === 0, 'changed' => $sync['changed']];
            if ($rc !== 0) {
                $out['error'] = 'routing reconfigure failed (' . $rc . ')';
            }
            if (armed($state = state_read())) {
                $out['confirm'] = ['token' => $state['token'], 'deadline' => $state['deadline'], 'changed' => $state['changed'] ?? []];
            } elseif ($rc === 0) {
                snapshot();
            }
            return $out;
        });
        echo json_encode($result) . "\n";
        break;
    case 'confirm':
        $token = $argv[2] ?? '';
        $result = with_lock(function () use ($token) {
            $state = state_read();
            if (!armed($state)) {
                return ['status' => 'none'];
            }
            if (!hash_equals((string)$state['token'], $token)) {
                return ['status' => 'error', 'message' => 'token mismatch'];
            }
            state_write(null);
            snapshot();
            syslog(LOG_NOTICE, 'static routes: default route change confirmed');
            return ['status' => 'confirmed'];
        });
        echo json_encode($result) . "\n";
        break;
    case 'status':
        $state = state_read();
        $out = ['armed' => armed($state), 'defaults' => kernel_defaults()];
        if ($out['armed']) {
            $out['remaining'] = max(0, (int)$state['deadline'] - time());
            $out['token'] = $state['token'];
            $out['changed'] = $state['changed'] ?? [];
        }
        echo json_encode($out) . "\n";
        break;
    case 'snapshot':
        with_lock(function () {
            snapshot();
        });
        echo json_encode(['status' => 'ok']) . "\n";
        break;
    case 'wait':
        $token = $argv[2] ?? '';
        $secs = max(10, min(600, (int)($argv[3] ?? ROLLBACK_SECONDS)));
        sleep($secs);
        with_lock(function () use ($token) {
            $state = state_read();
            if ($state === null || ($state['token'] ?? '') !== $token) {
                return;
            }
            rollback();
            state_write(null);
        });
        break;
    default:
        echo "usage: apply.php apply|confirm <token>|status|snapshot\n";
        exit(1);
}
