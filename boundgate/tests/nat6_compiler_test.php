<?php

/*
 * Unit tests of IPv6 NAT (NAT66, NPTv6, NAT64 / NAT46) in the policy compiler, run on the firewall:
 *   php nat6_compiler_test.php [-v] [--pfctl]      exit code = number of failed assertions
 * -v prints the compiled anchors, --pfctl also parses every compiled anchor with "pfctl -n" (nothing is loaded).
 * The test objects are injected into the in-memory configuration only (never saved), SD-WAN and policy routes
 * are switched off in memory, so the result does not depend on the box's own policies.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;
use OPNsense\Policy\CentralSnat;
use OPNsense\Policy\IpPool;
use OPNsense\Policy\NatObjects as N;
use OPNsense\Policy\Policy;
use OPNsense\Policy\PolicyCompiler as PC;
use OPNsense\Policy\Vip;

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

/* ------------------------------------------------------------------------------------------------------------ */
/* pure helpers                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------ */

check('prefix: parse', N::parsePrefix('2001:db8:0:5000::1/64') === ['2001:db8:0:5000::', 64, 'inet6']);
check('prefix: v4', N::parsePrefix('192.0.2.7/24') === ['192.0.2.0', 24, 'inet']);
check('prefix: too long', N::parsePrefix('10.0.0.0/33') === null && N::parsePrefix('2001:db8::/129') === null);
check('prefix: no length', N::parsePrefix('2001:db8::') === null);
check('mask: last', N::maskAddress('2001:db8::', 64, true) === '2001:db8::ffff:ffff:ffff:ffff');
check('range: prefix', N::parseRange('2001:db8:100:6a01::/64') === ['2001:db8:100:6a01::', '2001:db8:100:6a01:ffff:ffff:ffff:ffff']);
check('range: plain still works', N::parseRange('10.0.0.1-10.0.0.4') === ['10.0.0.1', '10.0.0.4']);

/* RFC 6052 section 2.4 examples (192.0.2.33) */
check('embed /32', N::embedIpv4('192.0.2.33', '2001:db8::', 32) === '2001:db8:c000:221::');
check('embed /40', N::embedIpv4('192.0.2.33', '2001:db8:100::', 40) === '2001:db8:1c0:2:21::');
check('embed /48', N::embedIpv4('192.0.2.33', '2001:db8:122::', 48) === '2001:db8:122:c000:2:2100::');
check('embed /56', N::embedIpv4('192.0.2.33', '2001:db8:122:300::', 56) === '2001:db8:122:3c0:0:221::');
check('embed /64', N::embedIpv4('192.0.2.33', '2001:db8:122:344::', 64) === '2001:db8:122:344:c0:2:2100:0');
check('embed /96', N::embedIpv4('192.0.2.33', '64:ff9b::', 96) === '64:ff9b::c000:221');
check('embed bad length', N::embedIpv4('192.0.2.33', '64:ff9b::', 80) === null);

$npt = ['type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::/64', 'external_prefix' => '2001:db8:100:6a01::/64', 'family' => 'inet6'];
check('pool family: nptv6', N::poolFamily($npt) === 'inet6');
check('pool family: range', N::poolFamily(['startip' => '2001:db8::10']) === 'inet6' && N::poolFamily(['startip' => '1.2.3.4']) === 'inet');
$e = N::poolNat($npt);
check('nptv6: translation', $e === ['family' => 'inet6', 'nat' => null, 'hosts' => [[
    '2001:db8:0:5000::/64', 'nat-to 2001:db8:100:6a01::/64 bitmask static-port']]], json_encode($e));
check('nptv6: length mismatch', N::poolNat(['external_prefix' => '2001:db8:100:6a01::/56'] + $npt) === null);
/* IPv6 one-to-one (stored "nptv6"): address, range, network, mapped by offset in aligned blocks */
$e = N::poolNat(['type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::178', 'external_prefix' => '2001:db8:100:6a01::178']);
check('1:1 single address', ($e['hosts'] ?? null) === [['2001:db8:0:5000::178', 'nat-to 2001:db8:100:6a01::178 static-port']], json_encode($e));
$b = N::offsetBlocks('2001:db8:0:5000::10', '2001:db8:0:5000::20', '2001:db8:100:6a01::110', '2001:db8:100:6a01::120');
check('1:1 range aligned blocks', $b === [['2001:db8:0:5000::10/124', '2001:db8:100:6a01::110/124'], ['2001:db8:0:5000::20', '2001:db8:100:6a01::120']], json_encode($b));
$b = N::offsetBlocks('2001:db8::1', '2001:db8::4', '2001:db8:1::2', '2001:db8:1::5');
check('1:1 misaligned range per address', $b === [['2001:db8::1', '2001:db8:1::2'], ['2001:db8::2', '2001:db8:1::3'], ['2001:db8::3', '2001:db8:1::4'], ['2001:db8::4', '2001:db8:1::5']], json_encode($b));
$b = N::offsetBlocks('2001:db8::8', '2001:db8::f', '2001:db8:1::10', '2001:db8:1::17');
check('1:1 shifted but aligned range: one block', $b === [['2001:db8::8/125', '2001:db8:1::10/125']], json_encode($b));
check('1:1 size mismatch', N::offsetBlocks('2001:db8::1', '2001:db8::4', '2001:db8:1::1', '2001:db8:1::5') === null);
check('1:1 too many blocks', N::offsetBlocks('2001:db8::', '2001:db8::fff', '2001:db8:1::1', '2001:db8:1::1000') === null);
$e = N::poolNat(['type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::10-2001:db8:0:5000::20', 'external_prefix' => '2001:db8:100:6a01::110-2001:db8:100:6a01::120']);
check('1:1 range translation', ($e['hosts'] ?? null) === [['2001:db8:0:5000::10/124', 'nat-to 2001:db8:100:6a01::110/124 bitmask static-port'],
    ['2001:db8:0:5000::20', 'nat-to 2001:db8:100:6a01::120 static-port']], json_encode($e));
check('1:1 pool family from a range', N::poolFamily(['type' => 'nptv6', 'external_prefix' => '2001:db8::1-2001:db8::2']) === 'inet6');
$e = N::poolNat(['type' => 'overload', 'startip' => '2001:db8:e00:6a00::200', 'endip' => '2001:db8:e00:6a00::200', 'family' => 'inet6']);
check('nat66 overload single address', $e === ['family' => 'inet6', 'nat' => 'nat-to 2001:db8:e00:6a00::200 port 1024:65535'], json_encode($e));
$e = N::poolNat(['type' => 'overload', 'startip' => '2001:db8::10', 'endip' => '2001:db8::17', 'family' => 'inet6']);
check('nat66 overload range', ($e['nat'] ?? '') === 'nat-to 2001:db8::10/125 port 1024:65535 source-hash', json_encode($e));
check('af pool: v4 range', N::afPoolSource(['startip' => '198.51.100.82', 'endip' => '198.51.100.83']) === '198.51.100.82/31');
check('af pool: v6 /96', N::afPoolSource(['startip' => '2001:db8:46::', 'endip' => '2001:db8:46::ffff:ffff']) === '2001:db8:46::/96');
check('af pool: list', N::afPoolSource(['startip' => '10.0.0.1', 'endip' => '10.0.0.2']) === '{ 10.0.0.1 10.0.0.2 } round-robin');
check('af pool: fixed port refused', N::afPoolSource(['type' => 'fixed-port-range', 'startip' => '10.0.0.1', 'endip' => '10.0.0.2']) === null);
check('vip alt pairs', N::vipAltPairs(['extip' => '2001:db8::64', 'mappedip_alt' => '192.0.2.10']) === [['2001:db8::64', '192.0.2.10']]);
check('vip alt pairs: same family ignored', N::vipAltPairs(['extip' => '2001:db8::64', 'mappedip_alt' => '2001:db8::1']) === []);
$r = N::vipRdr(['extip' => '2001:db8:100:6a01::/64', 'mappedip' => '2001:db8:0:5000::/64'], 'vtnet2');
check('vip prefix rdr', $r === ['rdr on vtnet2 inet6 from any to 2001:db8:100:6a01::/64 -> 2001:db8:0:5000::/64 bitmask'], json_encode($r));
$r = N::vipRdr(['extip' => '2001:db8:100:6a01::/64', 'mappedip' => '2001:db8:0:5000::/64', 'portforward' => '1',
    'protocol' => 'tcp', 'extport' => '8443', 'mappedport' => '443'], 'vtnet2');
check('vip prefix rdr port: pool type after the port', $r === ['rdr on vtnet2 inet6 proto tcp from any to 2001:db8:100:6a01::/64 port 8443 -> 2001:db8:0:5000::/64 port 443 bitmask'], json_encode($r));
$r = N::vipRdr(['extip' => '2001:db8::5', 'mappedip' => '2001:db8:0:5000::10'], null);
check('vip6 single rdr', $r === ['rdr inet6 from any to 2001:db8::5 -> 2001:db8:0:5000::10'], json_encode($r));

/* ------------------------------------------------------------------------------------------------------------ */
/* compiles with injected objects                                                                                 */
/* ------------------------------------------------------------------------------------------------------------ */

const U_POL = '11111111-0000-4000-8000-0000000000';
const U_POOL = '22222222-0000-4000-8000-0000000000';
const U_SNAT = '33333333-0000-4000-8000-0000000000';
const U_VIP = '44444444-0000-4000-8000-0000000000';

function xmlItems(string $tag, array $items): string
{
    $out = '';
    foreach ($items as $uuid => $fields) {
        $out .= "<{$tag} uuid=\"{$uuid}\">";
        foreach ($fields as $k => $v) {
            $out .= "<{$k}>" . htmlspecialchars((string)$v, ENT_XML1) . "</{$k}>";
        }
        $out .= "</{$tag}>";
    }
    return $out;
}

/**
 * Replace //OPNsense/<path> in the in-memory configuration (never saved).
 */
function inject(string $section, string $xml): void
{
    $cnf = Config::getInstance()->object();
    $dom = dom_import_simplexml($cnf->OPNsense);
    $parts = explode('/', $section);
    $node = $dom;
    foreach ($parts as $i => $part) {
        $child = null;
        foreach ($node->childNodes as $c) {
            if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === $part) {
                $child = $c;
                break;
            }
        }
        if ($i === count($parts) - 1) {
            if ($child !== null) {
                $node->removeChild($child);
            }
            $frag = $node->ownerDocument->createDocumentFragment();
            $frag->appendXML("<{$part}>{$xml}</{$part}>");
            $node->appendChild($frag);
            return;
        }
        if ($child === null) {
            $child = $node->ownerDocument->createElement($part);
            $node->appendChild($child);
        }
        $node = $child;
    }
}

function policy(array $over): array
{
    return $over + [
        'enabled' => '1', 'sequence' => '100', 'name' => 'test', 'srcintf' => 'lan', 'dstintf' => 'opt1', 'ipprotocol' => 'inet46',
        'source' => 'any', 'source_not' => '0', 'destination' => 'any', 'destination_not' => '0', 'services' => '', 'action' => 'accept',
        'inspection_mode' => 'flow', 'nat' => '0', 'nat_pool' => 'interface', 'ippools' => '', 'nat_af' => '', 'port_translation' => 'conflict',
        'log' => '0',
    ];
}

function snat(array $over): array
{
    return $over + [
        'enabled' => '1', 'sequence' => '1', 'name' => 'snat', 'srcintf' => 'lan', 'dstintf' => 'opt1', 'ipprotocol' => 'inet6',
        'af_translate' => '0', 'source' => 'any', 'destination' => 'any', 'services' => '', 'mode' => 'interface_address', 'target' => '',
        'ippool' => '', 'poolopts' => 'round-robin', 'static_port' => '0', 'log' => '0',
    ];
}

$ifmap = [
    'lan' => ['if' => 'vtnet0', 'gateway' => null, 'gatewayv6' => null],
    'wan' => ['if' => 'vtnet1', 'gateway' => '203.0.113.254', 'gatewayv6' => '2001:db8:0:ff01::1'],
    'opt1' => ['if' => 'vtnet2', 'gateway' => '198.51.100.86', 'gatewayv6' => '2001:db8:e00:6a00::1'],
];

/**
 * @param string $mode central | policy
 * @return string compiled anchor
 */
function compile(string $mode, array $policies, array $pools = [], array $snats = [], array $vips = [], string $dns64prefix = ''): string
{
    global $ifmap, $verbose, $pfctl;
    inject('Policy/IpPool', '<pools>' . xmlItems('pool', $pools) . '</pools>');
    inject('Policy/Vip', '<vips>' . xmlItems('vip', $vips) . '</vips>');
    inject('Policy/CentralSnat', '<rules>' . xmlItems('rule', $snats) . '</rules>');
    inject('Policy/Policy', "<general><enabled>1</enabled><nat_mode>{$mode}</nat_mode><implicit_deny_log>0</implicit_deny_log></general>"
        . '<policies>' . xmlItems('policy', $policies) . '</policies>');
    inject('PolicySdwan', '<general><enabled>0</enabled></general>');
    inject('PolicyRoute', '');
    inject('PolicyNet/NetServices/dns', "<dns64prefix>{$dns64prefix}</dns64prefix>");
    inject('unboundplus/general', '');
    N::reset();
    $result = PC::compile(new Policy(), new CentralSnat(), $ifmap, ['protect' => ['antispoof_skip' => ['lan', 'wan', 'opt1']]]);
    if ($verbose) {
        echo "---- {$mode}\n" . $result['filter'];
    }
    if ($pfctl) {
        $file = tempnam('/tmp', 'nat6');
        file_put_contents($file, $result['filter']);
        exec(sprintf('/sbin/pfctl -a ospolicy/nat6test -nf %s 2>&1', escapeshellarg($file)), $out, $rc);
        @unlink($file);
        check("pfctl -n parses ({$mode})", $rc === 0, implode("\n", $out) . "\n" . $result['filter']);
    }
    return $result['filter'];
}

function has(string $text, string $fragment): bool
{
    return strpos($text, $fragment) !== false;
}

function lines(string $text, string $pattern): array
{
    return array_values(preg_grep($pattern, explode("\n", $text)));
}

/* NAT66 many to one, policy-based NAT: outgoing interface address */
$p1 = U_POL . '01';
$f = compile('policy', [$p1 => policy(['ipprotocol' => 'inet6', 'nat' => '1'])]);
check('nat66 interface address', has($f, 'pass out quick on vtnet2 inet6 from any to any received-on vtnet0 nat-to (vtnet2:0) port 1024:65535 keep state label "' . $p1 . '"'), $f);

/* NAT66 IPv6 pool overload, port translation never */
$pool6 = U_POOL . '01';
$f = compile('policy', [$p1 => policy(['ipprotocol' => 'inet6', 'nat' => '1', 'nat_pool' => 'pool', 'ippools' => $pool6, 'port_translation' => 'never'])], [
    $pool6 => ['name' => 'v6pool', 'type' => 'overload', 'startip' => '2001:db8:e00:6a00::200', 'endip' => '2001:db8:e00:6a00::200'],
]);
check('nat66 pool static port', has($f, 'received-on vtnet0 nat-to 2001:db8:e00:6a00::200 static-port keep state'), $f);

/* NPTv6 pool bound to WAN2, policy to WAN1 + WAN2 (SD-WAN member style): WAN2 prefix translation, WAN1 native */
$npt6 = U_POOL . '02';
$pool4 = U_POOL . '03';
$f = compile('policy', [$p1 => policy(['dstintf' => 'wan,opt1', 'nat' => '1', 'nat_pool' => 'pool', 'ippools' => "{$npt6},{$pool4}"])], [
    $npt6 => ['name' => 'npt-wan2', 'type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::/64', 'external_prefix' => '2001:db8:100:6a01::/64', 'interface' => 'opt1'],
    $pool4 => ['name' => 'v4', 'type' => 'overload', 'startip' => '198.51.100.82', 'endip' => '198.51.100.82'],
]);
$tagLine = lines($f, '/^match out on vtnet2 inet6 from any to any received-on vtnet0 tag pnat_\d+$/');
check('nptv6: classification on WAN2', count($tagLine) === 1, $f);
$tag = $tagLine ? substr($tagLine[0], strrpos($tagLine[0], ' ') + 1) : 'x';
check('nptv6: prefix translation', has($f, "pass out quick on vtnet2 inet6 from 2001:db8:0:5000::/64 to any received-on vtnet0 tagged {$tag} nat-to 2001:db8:100:6a01::/64 bitmask static-port keep state"), $f);
check('nptv6: no fallback on WAN2', lines($f, '/^pass out quick on vtnet2 inet6 from any to any received-on vtnet0 (nat-to|keep)/') === [], $f);
check('nptv6: WAN1 untranslated (pool bound to WAN2)', has($f, 'pass out quick on vtnet1 inet6 from any to any received-on vtnet0 keep state label "' . $p1 . '"'), $f);
check('nptv6: IPv4 pool on both', has($f, 'pass out quick on vtnet1 inet from any to any received-on vtnet0 nat-to 198.51.100.82 port 1024:65535 keep state')
    && has($f, 'pass out quick on vtnet2 inet from any to any received-on vtnet0 nat-to 198.51.100.82 port 1024:65535 keep state'), $f);

/* one-to-one range pool, policy-based NAT: one rule per aligned block behind the classification tag */
$f = compile('policy', [$p1 => policy(['ipprotocol' => 'inet6', 'nat' => '1', 'nat_pool' => 'pool', 'ippools' => $npt6])], [
    $npt6 => ['name' => 'r11', 'type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::10-2001:db8:0:5000::20',
        'external_prefix' => '2001:db8:100:6a01::110-2001:db8:100:6a01::120'],
]);
check('1:1 range: block rule', has($f, 'from 2001:db8:0:5000::10/124 to any received-on vtnet0 tagged pnat_1 nat-to 2001:db8:100:6a01::110/124 bitmask static-port keep state'), $f);
check('1:1 range: single rule', has($f, 'from 2001:db8:0:5000::20 to any received-on vtnet0 tagged pnat_1 nat-to 2001:db8:100:6a01::120 static-port keep state'), $f);

/* central SNAT: NPTv6 pool object bound to WAN2, then an IPv6 entry "No NAT" (WAN1 native) */
$s1 = U_SNAT . '01';
$s2 = U_SNAT . '02';
$f = compile('central', [$p1 => policy(['dstintf' => 'wan,opt1'])], [
    $npt6 => ['name' => 'npt-wan2', 'type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::/64', 'external_prefix' => '2001:db8:100:6a01::/64', 'interface' => 'opt1'],
], [
    $s1 => snat(['dstintf' => 'wan,opt1', 'mode' => 'ippool', 'ippool' => $npt6]),
    $s2 => snat(['sequence' => '2', 'dstintf' => 'wan,opt1', 'mode' => 'none']),
]);
check('central nptv6: classification only on WAN2', has($f, 'match out on vtnet2 inet6 from any to any received-on vtnet0 tag snat_1 label')
    && !has($f, 'match out on vtnet1 inet6 from any to any received-on vtnet0 tag snat_1 '), $f);
check('central nptv6: refinement', has($f, 'match out inet6 from 2001:db8:0:5000::/64 tagged snat_1 tag snat_1_1 label'), $f);
$refine = strpos($f, 'tag snat_1_1');
$own = strpos($f, 'received-on vtnet0 tag snat_1 label');
$other = strpos($f, 'tag snat_2 label');
check('central nptv6: order (rule 2 first, then rule 1, then its refinement)', $other !== false && $other < $own && $own < $refine, $f);
check('central nptv6: egress variant', has($f, 'pass out quick on vtnet2 inet6 from any to any received-on vtnet0 tagged snat_1_1 nat-to 2001:db8:100:6a01::/64 bitmask static-port keep state'), $f);
check('central nptv6: untranslated variant kept', has($f, 'pass out quick on vtnet1 from any to any received-on vtnet0 keep state label "' . $p1 . '"'), $f);

/* central SNAT: IPv6 outgoing interface address per member (zone expansion is the same interface list) */
$f = compile('central', [$p1 => policy(['dstintf' => 'wan,opt1'])], [], [$s1 => snat(['dstintf' => 'wan,opt1'])]);
check('central nat66: per interface address', has($f, 'tagged snat_1 nat-to (vtnet1:0) port 1024:65535 keep state') && has($f, 'tagged snat_1 nat-to (vtnet2:0) port 1024:65535 keep state'), $f);

/* central SNAT: legacy network target as prefix (bitmask) */
$f = compile('central', [$p1 => policy([])], [], [$s1 => snat(['mode' => 'pool', 'target' => '2001:db8:100:6a01::/64', 'poolopts' => 'bitmask'])]);
check('central bitmask network', has($f, 'tagged snat_1 nat-to 2001:db8:100:6a01::/64 bitmask static-port keep state'), $f);

/* NAT64, policy-based NAT, outgoing interface address, WAN1 */
$p2 = U_POL . '02';
$f = compile('policy', [$p2 => policy(['dstintf' => 'wan', 'nat' => '1', 'nat_af' => 'nat64'])]);
$want = 'pass in quick on vtnet0 inet6 from any to 64:ff9b::/96 tagged pin_lan tag pin_lan keep state af-to inet from (vtnet1:0) label "admit:' . $p2 . '"';
check('nat64: admission af-to', has($f, $want), $f);
check('nat64: no egress rules', lines($f, '/label "' . $p2 . '"$/') === [], $f);
check('nat64: lan admitted', has($f, 'match in on vtnet0 from any to !(self) tag pin_lan'), $f);

/* NAT64 without the NAT switch (policy-based mode): inactive, plain policy */
$f = compile('policy', [$p2 => policy(['dstintf' => 'wan', 'nat' => '0', 'nat_af' => 'nat64'])]);
check('nat64: needs the NAT switch in policy mode', !has($f, 'af-to'), $f);

/* NAT64: own prefix, IPv4 destinations (host: explicit server, network: table), WAN2, IPv4 pool with NAT64 */
$p64pool = U_POOL . '04';
$f = compile('policy', [$p2 => policy(['dstintf' => 'opt1', 'nat' => '1', 'nat_af' => 'nat64', 'nat_pool' => 'pool', 'ippools' => $p64pool,
    'destination' => '1.1.1.1,8.8.8.0/24'])], [
    $p64pool => ['name' => 'p64', 'type' => 'overload', 'startip' => '198.51.100.82', 'endip' => '198.51.100.82', 'nat64' => '1'],
], [], [], '2001:db8:64::/96');
check('nat64: host destination (no route-to: pf does not steer af-to with it)', has($f, 'pass in quick on vtnet0 inet6 from any to 2001:db8:64::101:101 tagged pin_lan tag pin_lan keep state af-to inet from 198.51.100.82 to 1.1.1.1 label'), $f);
check('nat64: network table', has($f, 'table <__nat64_1> { 2001:db8:64::808:800/120 }') && has($f, 'to <__nat64_1> tagged pin_lan tag pin_lan keep state af-to inet from 198.51.100.82 label'), $f);

/* NAT64 central: the central SNAT NAT64 rule gives the source, an earlier DENY policy is repeated inbound */
$p3 = U_POL . '03';
$f = compile('central', [
    $p3 => policy(['sequence' => '50', 'action' => 'deny', 'dstintf' => 'wan', 'source' => '2001:db8:0:5000::66']),
    $p2 => policy(['dstintf' => 'wan', 'nat_af' => 'nat64']),
], [], [$s1 => snat(['dstintf' => 'wan', 'af_translate' => '1', 'mode' => 'ip', 'target' => '203.0.113.2'])]);
check('nat64 central: SNAT rule source', has($f, 'af-to inet from 203.0.113.2 label "admit:' . $p2 . '"'), $f);
check('nat64 central: no interface fallback after a catch all rule', !has($f, 'af-to inet from (vtnet1:0)'), $f);
$guard = strpos($f, 'block in quick on vtnet0 inet6 from 2001:db8:0:5000::66 to 64:ff9b::/96 tagged pin_lan label "' . $p3 . '"');
check('nat64 central: DENY guard before the af-to rule', $guard !== false && $guard < strpos($f, 'af-to inet from 203.0.113.2'), $f);
check('nat64 central: SNAT rule not classified', !has($f, 'tag snat_1 '), $f);

/* NAT64 central without a NAT64 SNAT rule: outgoing interface address */
$f = compile('central', [$p2 => policy(['dstintf' => 'wan', 'nat_af' => 'nat64'])]);
check('nat64 central: interface address fallback', has($f, 'af-to inet from (vtnet1:0) label'), $f);

/* NAT64 with a VIP64 */
$v1 = U_VIP . '01';
$f = compile('policy', [$p2 => policy(['dstintf' => 'wan', 'nat' => '1', 'nat_af' => 'nat64', 'destination' => 'vip64'])], [], [], [
    $v1 => ['name' => 'vip64', 'status' => '1', 'interface' => 'any', 'extip' => '2001:db8:64::10', 'mappedip' => '', 'mappedip_alt' => '192.168.50.10',
        'arp_reply' => '0', 'portforward' => '0', 'protocol' => 'tcp'],
]);
check('nat64 vip64', has($f, 'inet6 from any to 2001:db8:64::10 tagged pin_lan tag pin_lan keep state af-to inet from (vtnet1:0) to 192.168.50.10 label'), $f);
check('nat64 vip64: no rdr', !has($f, 'rdr '), $f);

/* NAT46 with a VIP46 from WAN2 to LAN, IPv6 /96 pool with NAT46 */
$p4 = U_POL . '04';
$v2 = U_VIP . '02';
$p46pool = U_POOL . '05';
$f = compile('policy', [$p4 => policy(['srcintf' => 'opt1', 'dstintf' => 'lan', 'nat' => '1', 'nat_af' => 'nat46', 'nat_pool' => 'pool',
    'ippools' => $p46pool, 'destination' => 'vip46'])], [
    $p46pool => ['name' => 'p46', 'type' => 'overload', 'startip' => '2001:db8:0:5000:46::', 'endip' => '2001:db8:0:5000:46:0:ffff:ffff', 'nat46' => '1'],
], [], [
    $v2 => ['name' => 'vip46', 'status' => '1', 'interface' => 'any', 'extip' => '198.51.100.83', 'mappedip' => '', 'mappedip_alt' => '2001:db8:0:5000::80',
        'arp_reply' => '0', 'portforward' => '0', 'protocol' => 'tcp'],
]);
check('nat46 vip46', has($f, 'pass in quick on vtnet2 inet from any to 198.51.100.83 tagged pin_opt1 tag pin_opt1 keep state af-to inet6 from 2001:db8:0:5000:46::/96 to 2001:db8:0:5000::80 label "admit:' . $p4 . '"'), $f);
check('nat46: no route-to (pf ignores it for af-to inet6)', !has($f, 'route-to ( vtnet0'), $f);

/* inbound side of NPTv6: prefix VIP as policy destination (policy-based NAT) */
$p5 = U_POL . '05';
$v3 = U_VIP . '03';
$f = compile('policy', [$p5 => policy(['srcintf' => 'opt1', 'dstintf' => 'lan', 'ipprotocol' => 'inet6', 'destination' => 'nptin'])], [], [], [
    $v3 => ['name' => 'nptin', 'status' => '1', 'interface' => 'opt1', 'extip' => '2001:db8:100:6a01::/64', 'mappedip' => '2001:db8:0:5000::/64',
        'arp_reply' => '0', 'portforward' => '0', 'protocol' => 'tcp'],
]);
check('npt inbound: rdr bitmask', has($f, 'rdr on vtnet2 inet6 from any to 2001:db8:100:6a01::/64 -> 2001:db8:0:5000::/64 bitmask'), $f);
check('npt inbound: policy matches the mapped prefix', has($f, 'pass out quick on vtnet0 inet6 from any to 2001:db8:0:5000::/64 received-on vtnet2 keep state'), $f);

/* ------------------------------------------------------------------------------------------------------------ */
/* model validation (in memory)                                                                                    */
/* ------------------------------------------------------------------------------------------------------------ */

function messages($mdl): array
{
    $result = [];
    foreach ($mdl->performValidation(true) as $msg) {
        $result[] = $msg->getField() . ': ' . $msg->getMessage();
    }
    return $result;
}

inject('Policy/IpPool', '<pools>' . xmlItems('pool', [
    U_POOL . '10' => ['name' => 'badnpt', 'type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::/64', 'external_prefix' => '2001:db8:e00:6a00::/56'],
    U_POOL . '11' => ['name' => 'goodnpt', 'type' => 'nptv6', 'internal_prefix' => '2001:db8:0:5000::/64', 'external_prefix' => '2001:db8:100:6a01::/64'],
    U_POOL . '12' => ['name' => 'v6fixed', 'type' => 'fixed-port-range', 'startip' => '2001:db8::1', 'endip' => '2001:db8::2'],
    U_POOL . '13' => ['name' => 'nat64v6', 'type' => 'overload', 'startip' => '2001:db8::1', 'endip' => '2001:db8::2', 'nat64' => '1'],
    U_POOL . '14' => ['name' => 'r11bad', 'type' => 'nptv6', 'internal_prefix' => '2001:db8::1-2001:db8::4', 'external_prefix' => '2001:db8:1::1-2001:db8:1::5'],
    U_POOL . '15' => ['name' => 'r11ok', 'type' => 'nptv6', 'internal_prefix' => '2001:db8::178', 'external_prefix' => '2001:db8:1::178'],
]) . '</pools>');
N::reset();
$msgs = implode("\n", messages(new IpPool()));
check('pool validation: prefix lengths', has($msgs, U_POOL . '10.external_prefix'), $msgs);
check('pool validation: valid nptv6 accepted', !has($msgs, U_POOL . '11'), $msgs);
check('pool validation: no fixed port range for IPv6', has($msgs, U_POOL . '12.type'), $msgs);
check('pool validation: NAT64 only on IPv4 pools', has($msgs, U_POOL . '13.nat64'), $msgs);
check('pool validation: 1:1 sizes differ', has($msgs, U_POOL . '14.external_prefix'), $msgs);
check('pool validation: 1:1 single address accepted', !has($msgs, U_POOL . '15'), $msgs);

inject('Policy/Vip', '<vips>' . xmlItems('vip', [
    U_VIP . '10' => ['name' => 'alt_same', 'extip' => '2001:db8::1', 'mappedip_alt' => '2001:db8::2'],
    U_VIP . '11' => ['name' => 'prefix_len', 'extip' => '2001:db8:1::/64', 'mappedip' => '2001:db8:2::/56'],
    U_VIP . '12' => ['name' => 'vip64ok', 'extip' => '2001:db8::64', 'mappedip_alt' => '192.0.2.10'],
    U_VIP . '13' => ['name' => 'nomap', 'extip' => '2001:db8::65'],
]) . '</vips>');
N::reset();
$msgs = implode("\n", messages(new Vip()));
check('vip validation: alt must be the other family', has($msgs, U_VIP . '10.mappedip_alt'), $msgs);
check('vip validation: prefix lengths', has($msgs, U_VIP . '11.mappedip'), $msgs);
check('vip validation: vip64 accepted', !has($msgs, U_VIP . '12'), $msgs);
check('vip validation: a mapping is required', has($msgs, U_VIP . '13.mappedip'), $msgs);

echo sprintf("%d passed, %d failed\n", $passed, $failed);
exit($failed);
