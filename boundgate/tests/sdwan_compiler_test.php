<?php

/*
 * Unit tests of the SD-WAN selection and pf fragments (OPNsense\PolicySdwan\Compiler), run on the firewall:
 *   php sdwan_compiler_test.php        exit code = number of failed assertions
 * Pure array inputs, nothing on the firewall is read or changed.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\PolicySdwan\Compiler as C;
use OPNsense\PolicySdwan\DefaultRoute as D;

$failed = 0;
$passed = 0;
function check($name, $cond)
{
    global $failed, $passed;
    if ($cond) {
        $passed++;
    } else {
        $failed++;
        echo "FAIL: {$name}\n";
    }
}

function member($uuid, $intf, $dev, $gw, $gw6, $zone = 'z1', $cost = 0, $prio = 1, $weight = 1, $enabled = true)
{
    return [
        'uuid' => $uuid, 'enabled' => $enabled, 'interface' => $intf, 'device' => $dev, 'descr' => strtoupper($intf),
        'zone' => $zone, 'zone_name' => 'SD-WAN', 'cost' => $cost, 'priority' => $prio, 'weight' => $weight,
        'gateways' => [
            'inet' => $gw ? ['name' => strtoupper($intf) . '_GW', 'address' => $gw, 'dynamic' => false, 'upstream' => false] : null,
            'inet6' => $gw6 ? ['name' => strtoupper($intf) . '_GW6', 'address' => $gw6, 'dynamic' => false, 'upstream' => false] : null,
        ],
    ];
}

function state(array $members, array $checks = [])
{
    $s = ['updated' => time(), 'stale' => false, 'members' => [], 'checks' => []];
    foreach ($members as $uuid => $st) {
        $s['members'][$uuid] = ['state' => ['inet' => $st[0], 'inet6' => $st[1] ?? 'unknown']];
    }
    foreach ($checks as $chk => $per) {
        $s['checks'][$chk] = ['members' => $per];
    }
    return $s;
}

function rule(array $over)
{
    return $over + [
        'uuid' => 'r1', 'name' => 'r1', 'sequence' => 1, 'family' => 'inet', 'srcintf' => [], 'source' => ['any'],
        'source_not' => false, 'destination' => ['any'], 'destination_not' => false, 'internet_service' => [], 'services' => [],
        'strategy' => 'manual', 'load_balance' => false, 'members' => [], 'zones' => [], 'healthcheck' => '',
        'quality' => 'latency', 'threshold' => 10, 'sla' => [],
    ];
}

$m = [
    'a' => member('a', 'wan', 'vtnet1', '203.0.113.254', 'fe80::1', 'z1', 10, 1, 3),
    'b' => member('b', 'opt1', 'vtnet2', '198.51.100.86', '2001:db8:e00:6a00::1', 'z1', 5, 2, 1),
    'c' => member('c', 'opt2', 'vtnet3', '100.64.3.1', null, 'z2', 0, 1, 1),
];

/* candidates: listed members first, then zone members by priority / cost */
check('candidates listed order', C::candidates(rule(['members' => ['b', 'a']]), $m) === ['b', 'a']);
check('candidates zone order', C::candidates(rule(['zones' => ['z1']]), $m) === ['a', 'b']);
check('candidates listed + zone', C::candidates(rule(['members' => ['b'], 'zones' => ['z1']]), $m) === ['b', 'a']);
check('candidates allowed', C::candidates(rule(['members' => ['c', 'a']]), $m, ['a', 'b']) === ['a']);
check('candidates family', C::candidates(rule(['members' => ['c', 'a'], 'family' => 'inet6']), $m) === ['a']);
$disabled = $m;
$disabled['a']['enabled'] = false;
check('candidates skip disabled', C::candidates(rule(['members' => ['a', 'b']]), $disabled) === ['b']);

/* manual */
$up = state(['a' => ['alive'], 'b' => ['alive'], 'c' => ['alive']]);
$aDead = state(['a' => ['dead'], 'b' => ['alive'], 'c' => ['alive']]);
$allDead = state(['a' => ['dead'], 'b' => ['dead'], 'c' => ['alive']]);
$r = rule(['members' => ['a', 'b']]);
check('manual preferred', C::select($r, $m, $up)['members'] === ['a'] && C::select($r, $m, $up)['reason'] === 'preferred');
check('manual failover', C::select($r, $m, $aDead)['members'] === ['b'] && C::select($r, $m, $aDead)['reason'] === 'failover');
$fb = C::select($r, $m, $allDead);
check('manual all dead falls back to implicit pool of the zone', $fb['reason'] === 'all_dead' && $fb['members'] === ['a', 'b'] && $fb['pool']);
check('unknown state counts as alive', C::select($r, $m, ['stale' => true, 'members' => [], 'checks' => []])['members'] === ['a']);

/* best quality with hysteresis */
$q = state(['a' => ['alive'], 'b' => ['alive']], ['chk' => [
    'a' => ['state' => 'alive', 'latency' => 30.0, 'jitter' => 1, 'loss' => 0],
    'b' => ['state' => 'alive', 'latency' => 28.0, 'jitter' => 5, 'loss' => 0],
]]);
$bq = rule(['members' => ['a', 'b'], 'strategy' => 'best_quality', 'healthcheck' => 'chk']);
check('best quality picks lowest latency', C::select($bq, $m, $q)['members'] === ['b']);
check('best quality holds within threshold', C::select($bq, $m, $q, ['members' => ['a']])['members'] === ['a']);
$q2 = $q;
$q2['checks']['chk']['members']['b']['latency'] = 10.0;
check('best quality switches beyond threshold', C::select($bq, $m, $q2, ['members' => ['a']])['members'] === ['b']);
check('best quality jitter', C::select(rule(['members' => ['a', 'b'], 'strategy' => 'best_quality', 'healthcheck' => 'chk', 'quality' => 'jitter']), $m, $q)['members'] === ['a']);
check('best quality unmeasured', C::select(rule(['members' => ['a', 'b'], 'strategy' => 'best_quality', 'healthcheck' => 'none']), $m, $q)['reason'] === 'unmeasured');

/* lowest cost */
$sla = state(['a' => ['alive'], 'b' => ['alive']], ['chk' => [
    'a' => ['state' => 'alive', 'sla' => ['1' => true]],
    'b' => ['state' => 'alive', 'sla' => ['1' => true]],
]]);
$lc = rule(['members' => ['a', 'b'], 'strategy' => 'lowest_cost', 'sla' => [['chk', '1']]]);
check('lowest cost picks cheaper member', C::select($lc, $m, $sla)['members'] === ['b']);
$sla2 = $sla;
$sla2['checks']['chk']['members']['b']['sla']['1'] = false;
check('lowest cost skips member missing the SLA', C::select($lc, $m, $sla2)['members'] === ['a']);
$sla3 = $sla2;
$sla3['checks']['chk']['members']['a']['sla']['1'] = false;
check('lowest cost none meets: first alive', C::select($lc, $m, $sla3)['members'] === ['a'] && C::select($lc, $m, $sla3)['reason'] === 'sla_none');
$lb = C::select(rule(['members' => ['a', 'b'], 'strategy' => 'lowest_cost', 'sla' => [['chk', '1']], 'load_balance' => true]), $m, $sla);
check('lowest cost load balancing pool', $lb['pool'] === true && $lb['members'] === ['b', 'a']);

/* implicit */
$imp = C::implicit(['z1'], 'inet', $m, $aDead, 'source_ip');
check('implicit drops dead members', $imp['members'] === ['b'] && $imp['pool'] === false);
$imp = C::implicit(['z1'], 'inet', $m, $up, 'session');
check('implicit session weights', $imp['weights'] === ['a' => 3, 'b' => 1]);

/* route-to */
check('route-to single', C::routeTo(['members' => ['b'], 'pool' => false], $m, 'inet') === 'route-to ( vtnet2 198.51.100.86 )');
check('route-to pool sticky', C::routeTo(['members' => ['a', 'b'], 'pool' => true, 'algo' => 'source_ip'], $m, 'inet')
    === 'route-to { ( vtnet1 203.0.113.254 ), ( vtnet2 198.51.100.86 ) } round-robin sticky-address');
check('route-to weights repeat', C::routeTo(['members' => ['a', 'b'], 'pool' => true, 'algo' => 'session', 'weights' => ['a' => 2, 'b' => 1]], $m, 'inet')
    === 'route-to { ( vtnet1 203.0.113.254 ), ( vtnet1 203.0.113.254 ), ( vtnet2 198.51.100.86 ) } round-robin');
check('route-to inet6', C::routeTo(['members' => ['b'], 'pool' => false], $m, 'inet6') === 'route-to ( vtnet2 2001:db8:e00:6a00::1 )');
check('route-to no gateway', C::routeTo(['members' => ['c'], 'pool' => false], $m, 'inet6') === null);

/* sub-anchor, anchor call */
$ctx = ['device' => 'vtnet0', 'family' => 'inet', 'tag' => 'pin_lan', 'label' => 'admit:11111111-2222-4333-8444-555555555555',
    'scope' => ['(vtnet0:network)', '10.0.0.0/8']];
$decisions = ['rules' => ['r1' => ['inet' => ['members' => ['b'], 'pool' => false]]],
    'implicit' => ['z1' => ['inet' => ['members' => ['a', 'b'], 'pool' => true, 'algo' => 'source_ip']]]];
$specs = fn($rule) => [['family' => 'inet', 'hosts' => 'proto tcp from any to any port 443']];
$entries = C::entries([rule(['members' => ['b']])], $decisions, $m, ['z1'], 'inet', $specs);
check('entries rule + implicit', count($entries) === 2 && $entries[1]['rule'] === 'implicit');
$plan = C::plan([rule(['members' => ['b'], 'srcintf' => ['opt9']])], 'inet', 'lan', $specs);
check('plan skips rules of other incoming interfaces', count($plan) === 1 && $plan[0]['rule'] === 'implicit');
check('plan skips rules of the other family', count(C::plan([rule(['family' => 'inet6'])], 'inet', 'lan', $specs)) === 1);
$rules = C::subAnchorRules($ctx, $entries);
check('sub-anchor scope first', $rules[0] === 'pass in quick on vtnet0 inet from any to { (vtnet0:network) 10.0.0.0/8 } tagged pin_lan tag pin_lan keep state '
    . 'label "admit:11111111-2222-4333-8444-555555555555"');
check('sub-anchor rule text', $rules[1] === 'pass in quick on vtnet0 route-to ( vtnet2 198.51.100.86 ) inet proto tcp from any to any port 443 '
    . 'tagged pin_lan tag pin_lan keep state label "admit:11111111-2222-4333-8444-555555555555"');
check('sub-anchor implicit last', strpos(end($rules), 'round-robin sticky-address inet from any to any') !== false);
$withDivert = C::subAnchorRules(['scope' => []] + $ctx + ['divert' => ' divert-to 8000', 'state' => ' (pflow)'], $entries);
check('sub-anchor divert and pflow', count($withDivert) === 2 && strpos($withDivert[0], 'tag pin_lan divert-to 8000 keep state (pflow)') !== false);
$entries2 = C::entries([rule(['members' => ['c']])], ['rules' => ['r1' => ['inet' => ['members' => ['c'], 'pool' => false]]], 'implicit' => []],
    $m, ['z1'], 'inet', fn($rule) => [['family' => 'inet', 'hosts' => 'from any to any']]);
check('entries drop members outside the policy zones', $entries2 === []);
$dead = $decisions;
$dead['rules']['r1']['inet']['members'] = [];
check('rule without member falls through to implicit', count(C::entries([rule(['members' => ['b']])], $dead, $m, ['z1'], 'inet', $specs)) === 1);
check('anchor call', C::anchorCall('sdw_1', $ctx, 'from 192.0.2.0/24 to any')
    === 'anchor "sdw_1" in on vtnet0 inet from 192.0.2.0/24 to any tagged pin_lan');
$text = C::anchorText($ctx + ['tables' => ['table <__isdb_0123456789ab> persist']], $entries);
check('anchor text tables first', strpos($text, "table <__isdb_0123456789ab> persist\npass in quick") !== false);
check('table declarations', C::tableDeclarations('to <__isdb_0123456789ab> port 443') === ['table <__isdb_0123456789ab> persist']);
$scope = C::scope(['lan' => 'vtnet0', 'wan' => 'vtnet1', 'opt1' => 'vtnet2', 'lo0' => 'lo0'], $m, 'inet');
check('scope: non member interfaces and private ranges', $scope[0] === '(vtnet0:network)' && !in_array('(vtnet1:network)', $scope, true)
    && in_array('192.168.0.0/16', $scope, true) && !in_array('(lo0:network)', $scope, true));

/* load balancing methods (lowest cost + load balancing, implicit algorithms) */
function traffic(array $s, array $bw)
{
    foreach ($bw as $uuid => [$rx, $tx, $rxb, $txb]) {
        $s['members'][$uuid] = array_merge($s['members'][$uuid] ?? ['state' => ['inet' => 'alive']],
            ['rx_bps' => $rx, 'tx_bps' => $tx, 'rx_bytes' => $rxb, 'tx_bytes' => $txb]);
    }
    return $s;
}
$lbRule = fn($mode) => rule(['members' => ['a', 'b'], 'strategy' => 'lowest_cost', 'sla' => [['chk', '1']], 'load_balance' => true, 'hash_mode' => $mode]);
$rr = C::select($lbRule('round_robin'), $m, $sla);
check('hash round robin: pool without sticky', $rr['pool'] && C::routeTo($rr, $m, 'inet') === 'route-to { ( vtnet2 198.51.100.86 ), ( vtnet1 203.0.113.254 ) } round-robin');
$si = C::select($lbRule('source_ip'), $m, $sla);
check('hash source ip: sticky', substr(C::routeTo($si, $m, 'inet'), -14) === 'sticky-address');
$bw = traffic($sla, ['a' => [5e6, 1e6, 0, 0], 'b' => [1e6, 4e6, 0, 0]]);
check('inbandwidth picks lowest rx', C::select($lbRule('inbandwidth'), $m, $bw)['members'] === ['b']);
check('outbandwidth picks lowest tx', C::select($lbRule('outbandwidth'), $m, $bw)['members'] === ['a']);
check('bibandwidth picks lowest sum', C::select($lbRule('bibandwidth'), $m, $bw)['members'] === ['b']);
check('bandwidth hysteresis keeps current', C::select($lbRule('bibandwidth'), $m, traffic($sla, ['a' => [1e6, 0, 0, 0], 'b' => [1.1e6, 0, 0, 0]]),
    ['members' => ['b'], 'pool' => false])['members'] === ['b']);
check('bandwidth unmeasured: round robin pool', C::select($lbRule('inbandwidth'), $m, $sla)['reason'] === 'bw_unmeasured');
$mm = $m;
$mm['a']['spillover_up'] = 1000;   /* 1 Mbit/s */
$up2 = traffic($up, ['a' => [0, 2e6, 0, 0], 'b' => [0, 0, 0, 0]]);
check('spillover: next member above threshold', C::implicit(['z1'], 'inet', $mm, $up2, 'spillover')['members'] === ['b']);
check('spillover: first member below threshold', C::implicit(['z1'], 'inet', $mm, traffic($up, ['a' => [0, 5e5, 0, 0], 'b' => [0, 0, 0, 0]]), 'spillover')['members'] === ['a']);
$mm['b']['spillover_down'] = 1000;
check('spillover: all over -> pool', C::implicit(['z1'], 'inet', $mm, traffic($up, ['a' => [0, 2e6, 0, 0], 'b' => [2e6, 0, 0, 0]]), 'spillover')['pool'] === true);
$mv = $m;
$mv['a']['volume_ratio'] = 3;
check('volume: member below its share', C::implicit(['z1'], 'inet', $mv, traffic($up, ['a' => [0, 0, 600, 0], 'b' => [0, 0, 400, 0]]), 'volume')['members'] === ['a']);
check('volume: other member below its share', C::implicit(['z1'], 'inet', $mv, traffic($up, ['a' => [0, 0, 900, 0], 'b' => [0, 0, 100, 0]]), 'volume')['members'] === ['b']);
$sl = C::slices(['a', 'b'], 'inet');
check('slices v4: 8 slices alternating', count($sl) === 8 && $sl[0] === ['0.0.0.0/3', 'a'] && $sl[1] === ['32.0.0.0/3', 'b'] && $sl[7] === ['224.0.0.0/3', 'b']);
$sl6 = C::slices(['a', 'b'], 'inet6');
check('slices v6: inside 2000::/3 plus rest', $sl6[0] === ['2000::/6', 'a'] && $sl6[1] === ['2400::/6', 'b'] && end($sl6) === ['any', 'a']);
check('slices weighted', array_count_values(array_column(C::slices(['a', 'b'], 'inet', ['a' => 3]), 1)) === ['a' => 12, 'b' => 4]);
$sdDecisions = ['rules' => [], 'implicit' => ['z1' => ['inet' => C::implicit(['z1'], 'inet', $m, $up, 'source_dest_ip')]]];
$sdEntries = C::entries([], $sdDecisions, $m, ['z1'], 'inet', $specs);
check('source-dest: implicit entry with slices', count($sdEntries) === 1 && count($sdEntries[0]['slices']) === 8);
$sdRules = C::subAnchorRules(['scope' => []] + $ctx, $sdEntries);
check('source-dest: nested anchor', strpos($sdRules[0], 'anchor "e1" in on vtnet0 inet from any to any tagged pin_lan {') === 0
    && strpos($sdRules[0], 'route-to ( vtnet2 198.51.100.86 ) inet from any to 32.0.0.0/3 tagged pin_lan') !== false);

/* estimated bandwidth: automatic shares, utilisation (boundgate/docs-internal/sdwan-design.md 7.13) */
check('ratio 9:1', C::ratio(['a' => 900000, 'b' => 100000]) === ['a' => 9, 'b' => 1]);
check('ratio equal', C::ratio(['a' => 50000, 'b' => 50000]) === ['a' => 1, 'b' => 1]);
check('ratio 10:3', C::ratio(['a' => 1000, 'b' => 300]) === ['a' => 10, 'b' => 3]);
check('ratio capped at 100', C::ratio(['a' => 10000000, 'b' => 1000]) === ['a' => 100, 'b' => 1]);
check('ratio reduced', C::ratio(['a' => 200000, 'b' => 100000, 'c' => 100000]) === ['a' => 2, 'b' => 1, 'c' => 1]);
$me = $m;
foreach (['a' => [90000, 900000], 'b' => [10000, 100000], 'c' => [0, 0]] as $u => [$eu, $ed]) {
    $me[$u]['weight'] = 0;
    $me[$u]['volume_ratio'] = 0;
    $me[$u]['est_up'] = $eu;
    $me[$u]['est_down'] = $ed;
}
check('weights auto from upstream', C::weights(['a', 'b'], $me) === ['shares' => ['a' => 9, 'b' => 1], 'basis' => 'up']);
check('weights: estimate missing -> equal', C::weights(['a', 'c'], $me)['basis'] === 'equal');
$mManual = $me;
$mManual['b']['weight'] = 2;
check('weights: a manual weight wins', C::weights(['a', 'b'], $mManual) === ['shares' => ['a' => 1, 'b' => 2], 'basis' => 'manual']);
$mDown = $me;
$mDown['a']['est_up'] = 0;
check('weights: downstream when an upstream is missing', C::weights(['a', 'b'], $mDown)['basis'] === 'down');
check('volume ratio auto from both directions', C::weights(['a', 'b'], $me, 'volume_ratio')['basis'] === 'total');
$imp = C::implicit(['z1'], 'inet', $me, $up, 'session');
check('implicit session: auto weights', $imp['weights'] === ['a' => 9, 'b' => 1] && $imp['weights_basis'] === 'up');
check('implicit session: pool repeated by auto weight', substr_count(C::routeTo($imp, $me, 'inet'), 'vtnet1') === 9);
$imp = C::implicit(['z1'], 'inet', $me, $up, 'source_ip');
check('implicit source ip: auto weights, sticky', $imp['weights'] === ['a' => 9, 'b' => 1] && substr(C::routeTo($imp, $me, 'inet'), -14) === 'sticky-address');
check('implicit source ip: manual weights not applied (as before)', !isset(C::implicit(['z1'], 'inet', $m, $up, 'source_ip')['weights']));
check('implicit source ip: a manual weight turns the auto weights off', !isset(C::implicit(['z1'], 'inet', $mManual, $up, 'source_ip')['weights']));
check('implicit session: no estimates, manual weights (as before)', C::implicit(['z1'], 'inet', $m, $up, 'session')['weights'] === ['a' => 3, 'b' => 1]);
$rr = C::select($lbRule('round_robin'), $me, $sla);
check('rule round robin: auto weights', ($rr['weights'] ?? null) === ['b' => 1, 'a' => 9] && substr_count(C::routeTo($rr, $me, 'inet'), 'vtnet1') === 9);
check('rule round robin: manual weights not applied (as before)', !isset(C::select($lbRule('round_robin'), $m, $sla)['weights']));
check('slices follow auto weights', array_count_values(array_column(C::slices(['a', 'b'], 'inet', $rr['weights']), 1)) === ['a' => 58, 'b' => 6]);
/* a: 30 Mbit/s of 900 Mbit/s (3 %), b: 5 Mbit/s of 100 Mbit/s (5 %): by utilisation a, by rate b */
$bwe = traffic($sla, ['a' => [30e6, 1e6, 0, 0], 'b' => [5e6, 1e6, 0, 0]]);
$in = C::select($lbRule('inbandwidth'), $me, $bwe);
check('inbandwidth by utilisation', $in['members'] === ['a'] && $in['reason'] === 'bw_util_lowest' && $in['utilisation'] === ['b' => 5.0, 'a' => 3.3]);
check('inbandwidth by rate without estimates', C::select($lbRule('inbandwidth'), $m, $bwe)['members'] === ['b']);
$mHalf = $me;
$mHalf['b']['est_down'] = 0;
check('inbandwidth by rate when one estimate is missing', C::select($lbRule('inbandwidth'), $mHalf, $bwe)['reason'] === 'bw_lowest');
check('outbandwidth by utilisation (upstream estimate)', C::select($lbRule('outbandwidth'), $me, $bwe)['members'] === ['a']);
check('utilisation hysteresis keeps current', C::select($lbRule('inbandwidth'), $me, traffic($sla, ['a' => [20e6, 0, 0, 0], 'b' => [2.5e6, 0, 0, 0]]),
    ['members' => ['b'], 'pool' => false])['reason'] === 'bw_util_hold');
check('volume: auto ratio', C::implicit(['z1'], 'inet', $me, traffic($up, ['a' => [0, 0, 800, 0], 'b' => [0, 0, 200, 0]]), 'volume')['members'] === ['a']);
check('volume: auto ratio reported', C::implicit(['z1'], 'inet', $me, traffic($up, ['a' => [0, 0, 800, 0], 'b' => [0, 0, 200, 0]]), 'volume')['ratios_basis'] === 'total');
$sum = C::sharesSummary(['a', 'b', 'c'], $me);
check('shares summary: usable members only', $sum['members'] === ['a', 'b', 'c'] && $sum['weight']['basis'] === 'equal');
check('shares summary inet6 drops members without gateway6', C::sharesSummary(['a', 'b', 'c'], $me, 'inet6')['weight']['shares'] === ['a' => 9, 'b' => 1]);
check('utilisation percent', \OPNsense\PolicyNet\Bandwidth::utilisation(45e6, 50000) === 90.0 && \OPNsense\PolicyNet\Bandwidth::utilisation(1e6, 0) === null);

/* proxied sessions: the proxy's own connections, steered by listener mark */
check('proxy hosts any', C::proxyHosts('from any to any') === 'proto tcp from (self) to ! (self)');
check('proxy hosts tcp port', C::proxyHosts('proto tcp from any to <__isdb_0123456789ab> port 443') === 'proto tcp from (self) to <__isdb_0123456789ab> port 443');
check('proxy hosts udp skipped', C::proxyHosts('proto udp from any to any port 53') === null);
check('proxy hosts source condition skipped', C::proxyHosts('from 192.0.2.0/24 to any') === null);
check('proxy applicable rules', count(C::proxyApplicable([rule([]), rule(['source' => ['192.0.2.178']]), rule(['srcintf' => ['lan']])])) === 1);
$pctx = ['kind' => 'proxy', 'family' => 'inet', 'user' => 'squid', 'marks' => [0x0c => ' divert-to 8101', 0x1c => ''], 'label' => 'admit:p',
    'scope' => ['(vtnet0:network)']];
$pEntries = C::routed([['rule' => 'implicit', 'hosts' => 'from any to any']],
    ['rules' => [], 'implicit' => ['z1' => ['inet' => ['members' => ['a', 'b'], 'pool' => true, 'algo' => 'round_robin']]]], $m, ['z1'], 'inet');
$pRules = C::proxyRules($pctx, $pEntries);
check('proxy rules: scope + 2 hops per mark', count($pRules) === 6);
/* a mark with an IPS divert: no translation (pf translates before it diverts), route-to by the bound source */
check('proxy rules: divert mark routed by source, no nat-to', $pRules[1] === 'pass out quick route-to ( vtnet1 203.0.113.254 ) inet proto tcp from (vtnet1) to ! (self) '
    . 'user squid tos 0x0c flags S/SA divert-to 8101 keep state label "admit:p" scrub (set-tos 0x00)'
    && strpos($pRules[2], 'from (vtnet2)') !== false && strpos($pRules[2], 'nat-to') === false && strpos($pRules[2], 'probability') === false);
/* a mark without divert: probability chain with translation to the member address */
check('proxy rules: probability chain with nat-to', $pRules[4] === 'pass out quick route-to ( vtnet1 203.0.113.254 ) inet proto tcp from (self) to ! (self) '
    . 'user squid tos 0x1c probability 50% flags S/SA keep state label "admit:p" nat-to (vtnet1:0) scrub (set-tos 0x00)');
check('proxy rules: last hop without probability', strpos($pRules[5], 'probability') === false && strpos($pRules[5], 'nat-to (vtnet2:0)') !== false);
check('proxy rules: second mark without divert', strpos($pRules[4], 'tos 0x1c') !== false && strpos($pRules[4], 'divert-to') === false);
check('proxy anchor call', C::proxyAnchorCall('sdwp_1', $pctx) === 'anchor "sdwp_1" out inet proto tcp from (self) to ! (self) user squid');
$single = C::routed([['rule' => 'implicit', 'hosts' => 'from any to any']],
    ['rules' => [], 'implicit' => ['z1' => ['inet' => ['members' => ['b'], 'pool' => false, 'algo' => 'spillover']]]], $m, ['z1'], 'inet');
check('proxy rules: single member', count(C::proxyRules(['scope' => []] + $pctx, $single)) === 2);

/* zone default route: best alive member, never none, flap damping */
$dm = $m;
foreach ($dm as $u => $x) {
    $dm[$u]['zone_name'] = $x['zone'] === 'z1' ? 'SD-WAN' : 'other';
}
$dm['b']['priority'] = 1;
$dm['a']['priority6'] = 1;
$dm['b']['priority6'] = 2;
$dm['b']['cost'] = 0;
$dm['a']['cost'] = 5;
check('default order v4 by cost', D::order($dm, 'SD-WAN', 'inet') === ['b', 'a']);
check('default order v6 by priority6', D::order($dm, 'SD-WAN', 'inet6') === ['a', 'b']);
$now = 1000000;
$st = fn($a, $b, $since = 0) => ['stale' => false, 'members' => ['a' => ['state' => ['inet' => $a], 'since' => ['inet' => $since]],
    'b' => ['state' => ['inet' => $b], 'since' => ['inet' => $since]]], 'checks' => []];
check('default: failover from dead member', D::choose(['b', 'a'], $st('alive', 'dead'), 'inet', 'b', $now) === ['member' => 'a', 'reason' => 'failover']);
check('default: all dead keeps current', D::choose(['b', 'a'], $st('dead', 'dead'), 'inet', 'b', $now)['member'] === 'b');
check('default: all dead, none held -> first usable', D::choose(['b', 'a'], $st('dead', 'dead'), 'inet', null, $now)['member'] === 'b');
check('default: recovery held down', D::choose(['b', 'a'], $st('alive', 'alive', $now - 10), 'inet', 'a', $now)['reason'] === 'hold_down');
check('default: recovery after hold down', D::choose(['b', 'a'], $st('alive', 'alive', $now - 120), 'inet', 'a', $now) === ['member' => 'b', 'reason' => 'recovered']);
check('default: unchanged when best', D::choose(['b', 'a'], $st('alive', 'alive'), 'inet', 'b', $now)['reason'] === 'best');
$tie = $dm;
$tie['a']['cost'] = 0;
$tie['a']['gateways']['inet']['upstream'] = true;
check('default order tie: member order (port order), not the upstream holder', D::order($tie, 'SD-WAN', 'inet') === ['a', 'b']);
$tie2 = $tie;
$tie2['b']['gateways']['inet']['upstream'] = true;
$tie2['a']['gateways']['inet']['upstream'] = false;
check('default order tie ignores the current holder', D::order($tie2, 'SD-WAN', 'inet') === ['a', 'b']);
check('default: elsewhere -> best alive', D::choose(['b', 'a'], $st('alive', 'alive'), 'inet', null, $now)['member'] === 'b');

$stl = $st('dead', 'dead');
$stl['members']['b']['link'] = ['inet' => false];
check('default: all dead, current link down -> member with link', D::choose(['b', 'a'], $stl, 'inet', 'b', $now)['member'] === 'a');
$stl['members']['a']['link'] = ['inet' => false];
check('default: no usable member -> leave kernel', D::choose(['b', 'a'], $stl, 'inet', null, $now)['member'] === null);
$stk = $st('alive', 'alive');
$stk['members']['b']['link'] = ['inet' => false];
check('default: link down member counts dead', D::choose(['b', 'a'], $stk, 'inet', 'b', $now) === ['member' => 'a', 'reason' => 'failover']);

/* NAT64 through members: the af-to source follows the member holding the kernel IPv4 default route */
$am = [
    'a' => member('a', 'wan', 'vtnet1', '203.0.113.1', null, 'z1', 0, 1),
    'b' => member('b', 'opt1', 'vtnet2', '198.51.100.1', null, 'z1', 10, 2),
    'c' => member('c', 'opt2', 'vtnet3', null, '2001:db8::1', 'z1', 0, 1),
];
/* both gateways are default route candidates ("upstream"), the regression: the last one (WAN2) was taken */
$am['a']['gateways']['inet']['upstream'] = true;
$am['b']['gateways']['inet']['upstream'] = true;
$alive = state(['a' => ['alive'], 'b' => ['alive']]);
check('nat64 member: kernel default on WAN', C::afMember(['wan', 'opt1'], $am, $alive, '203.0.113.1') === 'wan');
check('nat64 member: candidate order does not matter', C::afMember(['opt1', 'wan'], $am, $alive, '203.0.113.1') === 'wan');
check('nat64 member: failover, kernel default on WAN2', C::afMember(['wan', 'opt1'], $am, state(['a' => ['dead'], 'b' => ['alive']]), '198.51.100.1') === 'opt1');
check('nat64 member: kernel default holder preferred over the fallback order', C::afMember(['wan', 'opt1'], $am, $alive, '198.51.100.1') === 'opt1');
check('nat64 member: dead kernel default holder (no zone default route) -> next alive', C::afMember(['wan', 'opt1'], $am, state(['a' => ['dead'], 'b' => ['alive']]), '203.0.113.1') === 'opt1');
check('nat64 member: default elsewhere -> preferred alive', C::afMember(['wan', 'opt1'], $am, $alive, '192.0.2.254') === 'wan');
check('nat64 member: default elsewhere, preferred dead -> next alive', C::afMember(['wan', 'opt1'], $am, state(['a' => ['dead'], 'b' => ['alive']]), null) === 'opt1');
check('nat64 member: all dead -> preferred', C::afMember(['wan', 'opt1'], $am, state(['a' => ['dead'], 'b' => ['dead']]), null) === 'wan');
check('nat64 member: only candidates count', C::afMember(['opt1'], $am, $alive, '203.0.113.1') === 'opt1');
check('nat64 member: member without IPv4 gateway skipped', C::afMember(['opt2'], $am, $alive, null) === null);
check('nat64 member: no member among the candidates', C::afMember(['lan'], $am, $alive, '203.0.113.1') === null);
$amd = $am;
$amd['a']['enabled'] = false;
check('nat64 member: disabled member skipped', C::afMember(['wan', 'opt1'], $amd, $alive, '203.0.113.1') === 'opt1');

echo "{$passed} passed, {$failed} failed\n";
exit($failed);
