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
 * SD-WAN decisions: the selected member(s) per rule and family and the implicit pool per zone, from the prober
 * state (OPNsense\PolicySdwan\Compiler). Run by policy_sdwand on state changes and periodically.
 * Writes /var/run/policy_sdwan.decisions.json and logs rule member changes.
 * Steering: re-renders the routes of the loaded admission sub-anchors (ospolicy/sdw_*, contexts written by the
 * policy compile) and reloads the ones that changed, no full filter reload; ends the states routed to a member
 * that just died (general.kill_states), clients reconnect on another member.
 *   decide.php            decide, JSON summary
 *   decide.php --dry-run  print the decisions, nothing written or logged
 */

require_once('script/load_phalcon.php');

use OPNsense\PolicySdwan\Compiler;
use OPNsense\PolicySdwan\Members;
use OPNsense\PolicySdwan\PolicySdwan;
use OPNsense\PolicySdwan\State;

$dry = in_array('--dry-run', $argv, true);
$mdl = new PolicySdwan();
$members = Members::resolve($mdl);
$state = State::read();
$previous = State::decisions();
$result = Compiler::decideAll($mdl, $members, $state, $previous);
$result['updated'] = time();

if ($dry) {
    echo json_encode($result, JSON_PRETTY_PRINT) . "\n";
    exit(0);
}

$label = function (array $uuids) use ($members) {
    $names = array_map(fn($u) => isset($members[$u]) ? $members[$u]['device'] . ' (' . $members[$u]['descr'] . ')' : $u, $uuids);
    return empty($names) ? 'none' : implode(', ', $names);
};
$changes = 0;
openlog('policy_sdwan', LOG_PID, LOG_DAEMON);
foreach (Compiler::rules($mdl) as $rule) {
    $now = $result['rules'][$rule['uuid']][$rule['family']] ?? null;
    $before = $previous['rules'][$rule['uuid']][$rule['family']] ?? null;
    if ($now !== null && $before !== null && $before['members'] !== $now['members']) {
        $changes++;
        syslog(LOG_NOTICE, sprintf(
            'SD-WAN rule %s: member changed from %s to %s (%s)',
            $rule['name'],
            $label($before['members']),
            $label($now['members']),
            $now['reason']
        ));
    }
}

foreach ($result['implicit'] as $zone => $families) {
    foreach ($families as $family => $now) {
        $before = $previous['implicit'][$zone][$family] ?? null;
        if (($now['algo'] ?? '') === 'spillover' && $before !== null && $before['members'] !== $now['members'] && !empty($now['members'])) {
            $changes++;
            syslog(LOG_NOTICE, sprintf(
                'SD-WAN rule implicit (%s %s): member changed from %s to %s (%s)',
                $mdl->zoneNames()[$zone] ?? $zone,
                $family == 'inet' ? 'IPv4' : 'IPv6',
                $label($before['members']),
                $label($now['members']),
                $now['reason']
            ));
        }
    }
}

/* zone default routes (static routes to the zone): the kernel default follows the best alive member */
$label1 = fn($uuid) => $uuid !== null && isset($members[$uuid]) ? $members[$uuid]['device'] . ' (' . $members[$uuid]['descr'] . ')' : 'other';
$defaultChanges = \OPNsense\PolicySdwan\DefaultRoute::update($members, $state);
foreach ($defaultChanges as $family => $change) {
    $changes++;
    syslog(LOG_WARNING, sprintf(
        'SD-WAN default route %s: member changed from %s to %s (%s)',
        $family == 'inet' ? 'IPv4' : 'IPv6',
        $change['from'] !== null ? $label1($change['from']) : ($change['kernel'] ?? 'none'),
        $label1($change['to']),
        $change['reason']
    ));
}

if (!empty($defaultChanges)) {
    /*
     * the DNS over HTTPS proxy of the DNS settings keeps connections of the old default path and answers REFUSED
     * until restarted: restart it through its own action, Unbound forgets the failed upstream
     */
    exec('/bin/pgrep -x dnscrypt-proxy', $out, $rc);
    if ($rc === 0) {
        exec('/bin/pkill -x dnscrypt-proxy');
        exec('/usr/local/sbin/configctl policy_net dns_upstream render 2>&1');
    }
    exec('/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf flush_infra all 2>&1');
    exec('/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf flush_requestlist 2>&1');
}

/*
 * NAT64 policies through SD-WAN members translate to the address of one member and route-to it (the holder of the
 * kernel IPv4 default route, the next alive member when it is dead, Compiler::afMember(), PolicyCompiler::afRules()):
 * when that is another member now, reload the policies (at most once a minute; the reload rewrites the file)
 */
$af = is_file(Compiler::AF_FILE) ? json_decode((string)file_get_contents(Compiler::AF_FILE), true) : null;
if (is_array($af) && !empty($af['policies']) && is_array($af['policies'])) {
    $kernel = \OPNsense\PolicySdwan\DefaultRoute::kernelGateway('inet');
    $moved = [];
    foreach ($af['policies'] as $uuid => $entry) {
        $want = Compiler::afMember((array)($entry['candidates'] ?? []), $members, $state, $kernel);
        if ($want !== null && $want !== ($entry['member'] ?? null)) {
            $moved[$want] = true;
        }
    }
    if (!empty($moved) && time() - (int)($af['reload_requested'] ?? 0) >= 60) {
        $changes++;
        syslog(LOG_NOTICE, sprintf(
            'SD-WAN: NAT64 policies now translate on %s, reloading the policies',
            implode(', ', array_keys($moved))
        ));
        $af['reload_requested'] = time();
        file_put_contents(Compiler::AF_FILE . '.tmp', json_encode($af));
        rename(Compiler::AF_FILE . '.tmp', Compiler::AF_FILE);
        exec('/usr/local/sbin/configctl -d filter reload skip_alias 2>&1');
    }
}

/* member states, to see which member just died */
$result['member_states'] = [];
foreach ($members as $uuid => $member) {
    foreach (['inet', 'inet6'] as $family) {
        $result['member_states'][$uuid][$family] = State::memberState($state, $uuid, $family);
    }
}

/* sub-anchors: new routes for the new decisions */
$reloaded = 0;
$anchors = is_file(Compiler::ANCHORS_FILE) ? json_decode((string)file_get_contents(Compiler::ANCHORS_FILE), true) : [];
$anchors = is_array($anchors) ? $anchors : [];
$dirty = false;
foreach ($anchors as $name => $ctx) {
    if (!preg_match('/^sdwp?_[0-9]+$/', $name) || !is_array($ctx) || empty($ctx['plan'])) {
        continue;
    }
    $entries = Compiler::routed($ctx['plan'], $result, $members, $ctx['zones'] ?? [], $ctx['family']);
    if (empty($entries)) {
        /* no usable member at all: keep the last routes (the next full reload falls back to plain admission) */
        continue;
    }
    $text = Compiler::anchorText($ctx, $entries);
    if ($text === ($ctx['text'] ?? '')) {
        continue;
    }
    $file = tempnam('/tmp', 'sdwan_');
    file_put_contents($file, $text);
    /* reloading resets the rule counters: keep them for the policy counters */
    \OPNsense\Policy\PolicyCompiler::carrySubAnchorCounters('ospolicy/' . $name);
    exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg('ospolicy/' . $name), escapeshellarg($file)), $output, $rc);
    unlink($file);
    if ($rc == 0) {
        $anchors[$name]['text'] = $text;
        $dirty = true;
        $reloaded++;
    } else {
        syslog(LOG_ERR, sprintf('SD-WAN: routes of %s not updated: %s', $name, implode(' ', array_slice($output, 0, 2))));
    }
}
if ($dirty) {
    file_put_contents(Compiler::ANCHORS_FILE . '.tmp', json_encode($anchors));
    rename(Compiler::ANCHORS_FILE . '.tmp', Compiler::ANCHORS_FILE);
}

/* sessions of members that just died: routed to a dead gateway, end them so the clients reconnect elsewhere */
$killed = 0;
if (!$mdl->general->kill_states->isEmpty()) {
    foreach ($result['member_states'] as $uuid => $families) {
        foreach ($families as $family => $now) {
            $before = $previous['member_states'][$uuid][$family] ?? 'unknown';
            $gw = $members[$uuid]['gateways'][$family] ?? null;
            if ($now === 'dead' && $before === 'alive' && $gw !== null) {
                /* only states routed by route-to to this gateway (steered sessions), never local or management states */
                exec(sprintf('/sbin/pfctl -k gateway -k %s 2>&1', escapeshellarg($gw['address'])), $output);
                $killed++;
                syslog(LOG_NOTICE, sprintf('SD-WAN: member %s (%s) %s dead, its sessions were ended',
                    $members[$uuid]['device'], $members[$uuid]['descr'], $family == 'inet' ? 'IPv4' : 'IPv6'));
            }
        }
    }
}

$tmp = State::DECISIONS_FILE . '.tmp';
file_put_contents($tmp, json_encode($result));
chmod($tmp, 0644);
rename($tmp, State::DECISIONS_FILE);

echo json_encode(['decided' => true, 'rules' => count($result['rules']), 'changes' => $changes, 'reloaded' => $reloaded,
    'killed' => $killed]) . "\n";
