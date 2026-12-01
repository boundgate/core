<?php

/*
 * Unit tests of the policy route compilation (OPNsense\PolicyRoute\PolicyRoutes), run on the firewall:
 *   php policy_route_compiler_test.php        exit code = number of failed assertions
 * Pure array inputs (literal addresses only), nothing on the firewall is read or changed.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\PolicyRoute\PolicyRoutes as R;

$failed = 0;
$passed = 0;
function check($name, $cond, $detail = '')
{
    global $failed, $passed;
    if ($cond) {
        $passed++;
    } else {
        $failed++;
        echo "FAIL: {$name}" . ($detail !== '' ? "\n  " . str_replace("\n", "\n  ", $detail) : '') . "\n";
    }
}

function route(array $over)
{
    $uuid = $over['uuid'] ?? 'u1';
    return $over + [
        'uuid' => $uuid, 'id' => R::ridentifier($uuid), 'sequence' => 1, 'family' => 'inet', 'srcintf' => ['lan'],
        'source' => ['any'], 'source_not' => false, 'destination' => ['any'], 'destination_not' => false,
        'internet_service' => [], 'protocol' => 0, 'sport' => [0, 65535], 'dport' => [0, 65535],
        'tos' => 0, 'tos_mask' => 0, 'action' => 'forward', 'interface' => 'opt1', 'gateway_mode' => 'specify',
        'gateway' => '198.51.100.86',
    ];
}

$devices = ['lan' => 'vtnet0', 'wan' => 'vtnet1', 'opt1' => 'vtnet2'];
$gwOf = fn($if, $fam) => ['wan' => ['inet' => '203.0.113.254'], 'opt1' => ['inet' => '198.51.100.86', 'inet6' => '2001:db8:e00:6a00::1']][$if][$fam] ?? null;
$nets = fn($if, $fam) => ['lan' => ['inet' => ['192.0.2.0/24']], 'opt1' => ['inet' => ['198.51.100.80/29'], 'inet6' => ['2001:db8:e00:6a00::/64']]][$if][$fam] ?? [];
$hop = fn($r) => R::hop($r, $devices, $gwOf, $nets);
$expand = fn($v) => in_array('any', $v, true) ? array_keys($devices) : $v;

/* ToS */
check('tos: mask 0 = no condition', R::tosValues(0x10, 0x00) === null);
check('tos: full DSCP mask = one value', R::tosValues(0xb8, 0xfc) === [0xb8]);
check('tos: ECN bits ignored', R::tosValues(0xb9, 0xff) === [0xb8]);
check('tos: precedence mask = 8 values', count(R::tosValues(0xa0, 0xe0)) === 8 && R::tosValues(0xa0, 0xe0)[0] === 0xa0);
check('tos: too wide mask refused', R::tosValues(0x80, 0x80) === []);

/* ports */
check('ports: whole range', R::portText([0, 65535]) === '' && R::portText([1, 65535]) === '');
check('ports: single', R::portText([443, 443]) === ' port 443');
check('ports: range', R::portText([1000, 2000]) === ' port 1000:2000');

/* specs */
$s = R::specs(route(['source' => ['192.0.2.178'], 'destination' => ['1.1.1.1/32'], 'protocol' => 6, 'dport' => [443, 443]]));
check('specs: tcp 443', $s['hosts'] === ['proto tcp from 192.0.2.178 to 1.1.1.1/32 port 443'], json_encode($s));
$s = R::specs(route(['source' => ['192.0.2.0/24'], 'source_not' => true, 'protocol' => 17, 'sport' => [53, 53]]));
check('specs: negated source, source port', $s['hosts'] === ['proto udp from ! 192.0.2.0/24 port 53 to any'], json_encode($s));
$s = R::specs(route(['source' => ['192.0.2.178', '2001:db8::1'], 'protocol' => 1]));
check('specs: other family dropped, no ports for icmp', $s['hosts'] === ['proto icmp from 192.0.2.178 to any'], json_encode($s));
$s = R::specs(route(['family' => 'inet6', 'destination' => ['2606:4700:4700::1111'], 'protocol' => 6, 'dport' => [443, 443]]));
check('specs: IPv6', $s['hosts'] === ['proto tcp from any to 2606:4700:4700::1111 port 443'], json_encode($s));
$s = R::specs(route(['tos' => 0x80, 'tos_mask' => 0x80]));
check('specs: too wide ToS matches nothing', $s['hosts'] === []);
$s = R::specs(route(['internet_service' => ['X']]), fn($names, $fam) => [['table' => '__isdb_0123456789ab', 'file' => '',
    'services' => [['protocol' => 'tcp', 'to_port' => '443'], ['protocol' => 'udp', 'to_port' => '443']]]]);
check('specs: internet service tuples', $s['hosts'] === ['proto tcp from any to <__isdb_0123456789ab> port 443', 'proto udp from any to <__isdb_0123456789ab> port 443'], json_encode($s));
$s = R::specs(route(['internet_service' => ['X']]), null);
check('specs: internet service without module skipped', $s['hosts'] === []);

/* hops */
check('hop: specified', $hop(route([])) === ['vtnet2', '198.51.100.86']);
check('hop: dynamic', $hop(route(['interface' => 'wan', 'gateway_mode' => 'dynamic', 'gateway' => ''])) === ['vtnet1', '203.0.113.254']);
check('hop: interface from the gateway', $hop(route(['interface' => '', 'gateway' => '192.0.2.254'])) === ['vtnet0', '192.0.2.254']);
check('hop: unknown interface', $hop(route(['interface' => 'opt9'])) === null);
check('hop: family mismatch', $hop(route(['family' => 'inet6'])) === null);
check('hop: IPv6', $hop(route(['family' => 'inet6', 'gateway' => '2001:db8:e00:6a00::1'])) === ['vtnet2', '2001:db8:e00:6a00::1']);

/* applicable */
$routes = [route(['uuid' => 'a']), route(['uuid' => 'b', 'srcintf' => ['wan']]), route(['uuid' => 'c', 'srcintf' => ['any']]),
    route(['uuid' => 'd', 'family' => 'inet6'])];
check('applicable: interface and family', array_column(R::applicable($routes, 'lan', 'inet', $expand), 'uuid') === ['a', 'c']);

/* plan + anchor rules */
$routes = [
    route(['uuid' => 'stop', 'action' => 'stop', 'destination' => ['1.1.1.2/32'], 'gateway' => '']),
    route(['uuid' => 'fwd', 'destination' => ['1.1.1.0/24'], 'protocol' => 6, 'dport' => [443, 443]]),
    route(['uuid' => 'dead', 'interface' => 'opt9']),
    route(['uuid' => 'tail', 'action' => 'stop']),
];
$plan = R::plan($routes, fn($r) => R::specs($r), $hop);
check('plan: unresolvable hop and trailing stop dropped', array_column($plan, 'route') === ['stop', 'fwd'], json_encode($plan));
$ctx = ['srcintf' => 'lan', 'device' => 'vtnet0', 'family' => 'inet', 'tag' => 'pin_lan', 'label' => 'admit:p1', 'divert' => ' divert-to 8000', 'state' => ' (pflow)'];
$rules = R::anchorRules($ctx, $plan);
$expect = [
    'match in on vtnet0 inet from any to 1.1.1.2/32 tagged pin_lan tag pbrs_lan ridentifier ' . R::ridentifier('stop'),
    'pass in quick on vtnet0 route-to ( vtnet2 198.51.100.86 ) inet proto tcp from any to 1.1.1.0/24 port 443 tagged pin_lan tag pin_lan divert-to 8000 keep state (pflow) ridentifier ' . R::ridentifier('fwd') . ' label "admit:p1"',
    'match in on vtnet0 inet tagged pbrs_lan tag pin_lan',
];
check('anchor rules: stop, forward, restore', $rules === $expect, implode("\n", $rules));
$rules = R::anchorRules($ctx, R::plan([route(['tos' => 0xa0, 'tos_mask' => 0xe0])], fn($r) => R::specs($r), $hop));
check('anchor rules: ToS expanded, no restore without stop', count($rules) === 8 && strpos($rules[0], ' tos 0xa0 tagged') !== false &&
    strpos(implode("\n", $rules), 'pbrs_') === false, implode("\n", $rules));
check('anchor call', R::anchorCall('pbr_1', $ctx, 'proto tcp from 192.0.2.178 to ! (self) port 1:79') ===
    'anchor "pbr_1" in on vtnet0 inet proto tcp from 192.0.2.178 to ! (self) port 1:79 tagged pin_lan');

/* narrowing to the admission rule's protocol */
$plan = R::plan([route(['uuid' => 's', 'action' => 'stop', 'protocol' => 17]), route(['uuid' => 'f', 'protocol' => 6])], fn($r) => R::specs($r), $hop);
check('narrow: same protocol kept', array_column(R::narrow($plan, 'proto tcp from any to ! (self) port 1:79'), 'route') === ['f']);
check('narrow: other protocol, nothing left', R::narrow($plan, 'proto udp from any to ! (self)') === []);
check('narrow: protocol list', array_column(R::narrow($plan, 'proto { tcp udp } from any to any'), 'route') === ['s', 'f']);
check('narrow: no protocol keeps all', count(R::narrow($plan, 'from any to any')) === 2);

/* proxy */
$routes = [
    route(['uuid' => 'p1', 'destination' => ['1.1.1.1/32'], 'protocol' => 6, 'dport' => [443, 443]]),
    route(['uuid' => 'p2', 'source' => ['192.0.2.178']]),
    route(['uuid' => 'p3', 'srcintf' => ['wan']]),
    route(['uuid' => 'p4', 'protocol' => 17]),
    route(['uuid' => 'p5', 'tos' => 0x10, 'tos_mask' => 0xfc]),
    route(['uuid' => 'p6', 'srcintf' => ['any'], 'action' => 'stop', 'destination' => ['9.9.9.9']]),
];
check('proxy applicable: no source / ToS / non TCP, interfaces covered',
    array_column(R::proxyApplicable($routes, ['lan'], $expand), 'uuid') === ['p1', 'p6']);
check('proxy applicable: group interfaces not covered', array_column(R::proxyApplicable($routes, ['lan', 'wan'], $expand), 'uuid') === ['p6']);
check('proxy hosts', R::proxyHosts('proto tcp from any to 1.1.1.1/32 port 443') === 'proto tcp from (self) to 1.1.1.1/32 port 443' &&
    R::proxyHosts('from any to any') === 'proto tcp from (self) to ! (self)' && R::proxyHosts('proto udp from any to any') === null);
$plan = R::plan([$routes[5], $routes[0]], fn($r) => R::specs($r), $hop);
$rules = R::proxyRules(['family' => 'inet', 'user' => 'squid', 'groups' => [
    ['tos' => 0x20, 'divert' => ' divert-to 8001', 'label' => 'admit:p', 'plan' => $plan],
    ['tos' => 0, 'divert' => '', 'label' => 'admit:q', 'plan' => $plan],
]]);
$expect = [
    'match out inet proto tcp from (self) to 9.9.9.9 user squid tos 0x20 tag pbrs__proxy ridentifier ' . R::ridentifier('p6'),
    /* IPS divert: no translation (pf translates before it diverts), the route applies by the bound source */
    'pass out quick route-to ( vtnet2 198.51.100.86 ) inet proto tcp from (vtnet2) to 1.1.1.1/32 port 443 user squid tos 0x20 ! tagged pbrs__proxy flags S/SA divert-to 8001 keep state ridentifier ' . R::ridentifier('p1') . ' label "admit:p" scrub (set-tos 0x00)',
    'match out inet proto tcp from (self) to 9.9.9.9 user squid tos 0x00 tag pbrs__proxy ridentifier ' . R::ridentifier('p6'),
    'pass out quick route-to ( vtnet2 198.51.100.86 ) inet proto tcp from (self) to 1.1.1.1/32 port 443 user squid tos 0x00 ! tagged pbrs__proxy flags S/SA keep state ridentifier ' . R::ridentifier('p1') . ' label "admit:q" nat-to (vtnet2:0)',
];
check('proxy rules', $rules === $expect, implode("\n", $rules));

/* counters */
$out = [
    'pass in quick on vtnet0 route-to (vtnet2 198.51.100.86) inet proto tcp from any to 1.1.1.1 port = https flags S/SA keep state label "admit:x" ridentifier 77 tag pin_lan tagged pin_lan',
    '  [ Evaluations: 10        Packets: 20        Bytes: 3000        States: 1     ]',
    'match in on vtnet0 inet from any to 1.1.1.2 ridentifier 78 tag pbrs_lan tagged pin_lan',
    '  [ Evaluations: 10        Packets: 5         Bytes: 400         States: 0     ]',
    'match in on vtnet0 inet all tag pin_lan tagged pbrs_lan',
    '  [ Evaluations: 10        Packets: 5         Bytes: 400         States: 0     ]',
];
$c = R::parseCounters($out);
check('counters by ridentifier', ($c[77]['packets'] ?? 0) === 20 && ($c[77]['bytes'] ?? 0) === 3000 && ($c[78]['packets'] ?? 0) === 5 && count($c) === 2, json_encode($c));

echo "passed {$passed}, failed {$failed}\n";
exit($failed);
