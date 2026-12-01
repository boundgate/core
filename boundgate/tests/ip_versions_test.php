<?php

/*
 * Unit tests of the IP versions setting (System > Settings: IPv4 + IPv6 / IPv6 only / IPv4 only), run on the firewall:
 *   php ip_versions_test.php [-v] [--pfctl]      exit code = number of failed assertions
 * -v prints the compiled anchors, --pfctl also parses them with "pfctl -n" (nothing is loaded).
 * Settings are injected into the in-memory configuration only (never saved), see boundgate/docs-internal/ip-versions-design.md.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;
use OPNsense\Policy\IpVersions as IV;

$verbose = in_array('-v', $argv, true);
$pfctl = in_array('--pfctl', $argv, true);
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

function parses(array $lines): string
{
    $file = tempnam('/tmp', 'ipv_test');
    file_put_contents($file, implode("\n", $lines) . "\n");
    exec(sprintf('/sbin/pfctl -a ipv_test -nf %s 2>&1', escapeshellarg($file)), $out, $rc);
    @unlink($file);
    return $rc === 0 ? '' : implode("\n", $out);
}

/* in-memory settings (the running configuration object, never saved) */
function set_versions(bool $v4, bool $v6, array $keep = []): void
{
    $cfg = Config::getInstance()->object();
    if (!isset($cfg->OPNsense->Interfaces)) {
        $cfg->OPNsense->addChild('Interfaces');
    }
    if (!isset($cfg->OPNsense->Interfaces->settings)) {
        $cfg->OPNsense->Interfaces->addChild('settings');
    }
    $node = $cfg->OPNsense->Interfaces->settings;
    $node->disableipv4 = $v4 ? '0' : '1';
    $node->disableipv6 = $v6 ? '0' : '1';
    $node->ipversions_keep = implode(',', $keep);
}

$cfg = Config::getInstance()->object();
$orig = IV::settings();

/* ------------------------------------------------------------------------------------------------------------ */
/* mode derivation and helpers                                                                                    */
/* ------------------------------------------------------------------------------------------------------------ */

$xml = fn($inner) => simplexml_load_string("<opnsense><OPNsense><Interfaces><settings>{$inner}</settings></Interfaces></OPNsense></opnsense>");
check('no settings node: dual', IV::mode(IV::settings(simplexml_load_string('<opnsense><OPNsense/></opnsense>'))) === 'dual');
check('stock IPv6 allowed: dual', IV::mode(IV::settings($xml('<disableipv6>0</disableipv6>'))) === 'dual');
check('stock IPv6 disabled: IPv4 only', IV::mode(IV::settings($xml('<disableipv6>1</disableipv6>'))) === 'ipv4');
check('IPv4 disabled: IPv6 only', IV::mode(IV::settings($xml('<disableipv4>1</disableipv4><disableipv6>0</disableipv6>'))) === 'ipv6');
$s = IV::settings($xml('<disableipv4>1</disableipv4><ipversions_keep>wan,lan</ipversions_keep>'));
check('kept interfaces read', $s['keep'] === ['wan', 'lan'], json_encode($s));
check('fromMode dual drops keep', IV::fromMode('dual', ['wan']) === ['inet' => true, 'inet6' => true, 'keep' => []]);
check('fromMode ipv6', IV::fromMode('ipv6', ['wan', 'wan']) === ['inet' => false, 'inet6' => true, 'keep' => ['wan']]);
check('enabled: kept interface', IV::enabled('inet', 'wan', $s) && !IV::enabled('inet', 'opt1', $s) && !IV::enabled('inet', null, $s));
check('offFamily', IV::offFamily(IV::fromMode('ipv4')) === 'inet6' && IV::offFamily(IV::fromMode('dual')) === null);

check('familyOf host', IV::familyOf('192.0.2.1') === 'inet' && IV::familyOf('2001:db8::1') === 'inet6');
check('familyOf network / range / negation', IV::familyOf('192.0.2.0/24') === 'inet' && IV::familyOf('2001:db8::1-2001:db8::9') === 'inet6' &&
    IV::familyOf('!10.0.0.0/8') === 'inet');
check('familyOf other', IV::familyOf('www.example.com') === null && IV::familyOf('LAN_net') === null && IV::familyOf('') === null);

$v6only = IV::fromMode('ipv6');
$v4only = IV::fromMode('ipv4');
check('new object: IPv4 refused in IPv6 only', IV::newObjectError(['192.0.2.0/24'], $v6only) !== null);
check('new object: mixed list refused', IV::newObjectError(["2001:db8::/64\n192.0.2.1"], $v6only) !== null);
check('new object: IPv6 fine in IPv6 only', IV::newObjectError(['2001:db8::/64', 'host.example.com'], $v6only) === null);
check('new object: IPv6 refused in IPv4 only', IV::newObjectError(['2001:db8::1'], $v4only) !== null);
check('new object: dual accepts all', IV::newObjectError(['2001:db8::1', '192.0.2.1'], IV::fromMode('dual')) === null);

/* ------------------------------------------------------------------------------------------------------------ */
/* anchor rules                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------ */

$ifmap = [
    'lan' => ['if' => 'vtnet0'], 'wan' => ['if' => 'vtnet1'], 'opt1' => ['if' => 'vtnet2'], 'lo0' => ['if' => 'lo0'],
    'opt9' => ['if' => 'bad device;'],
];
check('dual: no rules (anchor not referenced)', IV::anchorRules(IV::fromMode('dual'), $ifmap) === []);

$r = IV::anchorRules($v6only, $ifmap);
if ($verbose) {
    echo "--- IPv6 only, nothing kept\n" . implode("\n", $r) . "\n";
}
check('IPv6 only: drop IPv4 everywhere', array_slice($r, 1) === [
    'block drop in log quick inet all label "ospolicy:family:inet"',
    'block drop out log quick inet all label "ospolicy:family:inet"',
], implode("\n", $r));
$r = IV::anchorRules($v4only, $ifmap, false);
check('IPv4 only, no logging: drop IPv6 everywhere', array_slice($r, 1) === [
    'block drop in quick inet6 all label "ospolicy:family:inet6"',
    'block drop out quick inet6 all label "ospolicy:family:inet6"',
], implode("\n", $r));

$r = IV::anchorRules(IV::fromMode('ipv6', ['wan']), $ifmap);
if ($verbose) {
    echo "--- IPv6 only, WAN kept\n" . implode("\n", $r) . "\n";
}
$text = implode("\n", $r);
check('kept: no rule on the kept device', strpos($text, 'on vtnet1 ') === false, $text);
check('kept: other devices dropped in and out', strpos($text, 'block drop in log quick on vtnet0 inet all') !== false &&
    strpos($text, 'block drop out log quick on vtnet0 inet all') !== false && strpos($text, 'block drop in log quick on vtnet2 inet all') !== false, $text);
check('kept: tunnel groups dropped', strpos($text, 'on enc0 inet') !== false && strpos($text, 'on openvpn inet') !== false &&
    strpos($text, 'on wireguard inet') !== false, $text);
check('kept: forwarding dropped wherever it leaves', end($r) === 'block drop out log quick inet all received-on any label "ospolicy:family:inet:fwd"', $text);
check('kept: lo0 and invalid devices never named', strpos($text, 'lo0') === false && strpos($text, 'bad device') === false, $text);
check('kept: no catch-all inbound rule', strpos($text, 'block drop in log quick inet all') === false, $text);
$r2 = IV::anchorRules(IV::fromMode('ipv6', ['wan', 'lan', 'opt1']), $ifmap);
check('all kept: only tunnel groups and forwarding', count(array_filter($r2, fn($l) => strpos($l, 'block drop') === 0)) === 7, implode("\n", $r2));
$r3 = IV::anchorRules(IV::fromMode('ipv6', ['nonexistent']), $ifmap);
check('unknown kept interface: catch-all', in_array('block drop in log quick inet all label "ospolicy:family:inet"', $r3, true), implode("\n", $r3));

if ($pfctl) {
    foreach ([
        'IPv6 only' => IV::anchorRules($v6only, $ifmap),
        'IPv4 only' => IV::anchorRules($v4only, $ifmap),
        'IPv6 only, WAN kept' => IV::anchorRules(IV::fromMode('ipv6', ['wan']), $ifmap),
        'IPv4 only, LAN kept' => IV::anchorRules(IV::fromMode('ipv4', ['lan']), $ifmap),
    ] as $what => $lines) {
        $err = parses($lines);
        check("pfctl parses: {$what}", $err === '', $err);
    }
}

/* ------------------------------------------------------------------------------------------------------------ */
/* lockout guard                                                                                                  */
/* ------------------------------------------------------------------------------------------------------------ */

$dual = IV::fromMode('dual');
$access = ['lan' => ['admin_access' => ['https', 'ssh'], 'admin_access6' => []], 'wan' => ['admin_access' => [], 'admin_access6' => []]];
$configured = ['lan' => ['inet' => true, 'inet6' => true], 'wan' => ['inet' => true, 'inet6' => true]];
$v4session = ['client' => '192.0.2.10', 'server' => '192.0.2.1', 'interface' => 'lan', 'owner' => 'lan'];
$v6session = ['client' => '2001:db8::10', 'server' => '2001:db8::1', 'interface' => 'lan', 'owner' => 'lan'];
check('guard: both off refused', !empty(IV::guard($dual, ['inet' => false, 'inet6' => false, 'keep' => []], null, [], [])));
check('guard: IPv4 session, IPv6 only refused', !empty(IV::guard($dual, $v6only, $v4session, [], $configured)));
check('guard: IPv4 session, IPv6 only with the session interface kept',
    IV::guard($dual, IV::fromMode('ipv6', ['lan']), $v4session, [], $configured) === []);
check('guard: IPv4 session, another interface kept refused', !empty(IV::guard($dual, IV::fromMode('ipv6', ['wan']), $v4session, [], $configured)));
check('guard: IPv6 session, IPv6 only fine', IV::guard($dual, IV::fromMode('ipv6', ['lan']), $v6session, [], $configured) === []);
check('guard: IPv6 session, IPv4 only refused', !empty(IV::guard($dual, $v4only, $v6session, [], $configured)));
check('guard: no session (console / API on loopback): only consistency', IV::guard($dual, $v4only, null, [], $configured) === []);
/* LAN managed over IPv4 only (administrative access ticked for IPv4): IPv6 only would leave it without access */
$msgs = IV::guard($dual, $v6only, $v6session, $access, $configured);
check('guard: interface left without administrative access', count($msgs) === 1 && strpos($msgs[0], 'LAN') !== false, json_encode($msgs));
check('guard: keeping it is fine', IV::guard($dual, IV::fromMode('ipv6', ['lan']), $v6session, $access, $configured) === []);
check('guard: no address of the remaining version configured', !empty(IV::guard($dual, $v4only, null,
    ['lan' => ['admin_access' => [], 'admin_access6' => ['https']]], $configured)));
check('guard: unknown kept interface', !empty(IV::guard($dual, IV::fromMode('ipv6', ['nope']), null, [], $configured)));
check('guard: turning back on is never refused', IV::guard($v6only, $dual, $v6session, $access, $configured) === []);

/* ------------------------------------------------------------------------------------------------------------ */
/* DHCP: option 108, families                                                                                     */
/* ------------------------------------------------------------------------------------------------------------ */

check('option 108 default', \OPNsense\PolicyNet\DhcpSync::v6onlyValue('') === '00:00:07:08');
check('option 108 minimum 300', \OPNsense\PolicyNet\DhcpSync::v6onlyValue('100') === '00:00:01:2c');
check('option 108 one day', \OPNsense\PolicyNet\DhcpSync::v6onlyValue('86400') === '00:01:51:80');

/* DhcpSync with an injected scope: dnsmasq entries per mode (models in memory, never saved) */
function dhcp_entries(bool $v4, bool $v6): array
{
    set_versions($v4, $v6);
    $net = new \OPNsense\PolicyNet\NetServices();
    foreach (iterator_to_array($net->dhcp->scope->iterateItems()) as $uuid => $node) {
        $net->dhcp->scope->del($uuid);
    }
    $scope = $net->dhcp->scope->Add();
    $scope->setNodes(['interface' => 'lan', 'v4_enabled' => '1', 'v4_start' => '192.0.2.100', 'v4_end' => '192.0.2.120',
        'v6_mode' => 'slaac_dns', 'v4_v6only' => '1', 'v4_v6only_wait' => '900']);
    $dnsmasq = new \OPNsense\Dnsmasq\Dnsmasq();
    \OPNsense\PolicyNet\DhcpSync::sync($net, new \OPNsense\PolicyNet\Devices(), $dnsmasq, 'example.com');
    $out = ['ranges' => [], 'options' => []];
    foreach ($dnsmasq->dhcp_ranges->iterateItems() as $r) {
        if (str_starts_with((string)$r->description, '[policynet] lan')) {
            $out['ranges'][] = (string)$r->description;
        }
    }
    foreach ($dnsmasq->dhcp_options->iterateItems() as $o) {
        if (str_starts_with((string)$o->description, '[policynet] lan')) {
            $out['options'][(string)$o->description] = (string)$o->option . '=' . (string)$o->value;
        }
    }
    sort($out['ranges']);
    return $out;
}
$e = dhcp_entries(true, true);
check('dhcp dual: v4 range and RA', $e['ranges'] === ['[policynet] lan DHCPv4', '[policynet] lan IPv6'], json_encode($e));
check('dhcp dual: option 108 sent (900 s)', ($e['options']['[policynet] lan IPv6-only preferred'] ?? '') === '108=00:00:03:84', json_encode($e));
$e = dhcp_entries(false, true);
check('dhcp IPv6 only: no DHCPv4, no option 108', $e['ranges'] === ['[policynet] lan IPv6'] &&
    !isset($e['options']['[policynet] lan IPv6-only preferred']), json_encode($e));
$e = dhcp_entries(true, false);
check('dhcp IPv4 only: no RA / DHCPv6', $e['ranges'] === ['[policynet] lan DHCPv4'], json_encode($e));

/* IPsec: families of the generator */
set_versions(false, true);
check('ipsec families follow the setting', \OPNsense\PolicyVpn\SwanctlConfig::families() === ['inet' => false, 'inet6' => true]);

/* restore the in-memory settings (nothing was saved) */
set_versions($orig['inet'], $orig['inet6'], $orig['keep']);
check('restored', IV::settings() == $orig);

echo "ip_versions_test: {$passed} passed, {$failed} failed\n";
exit($failed);
