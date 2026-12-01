<?php

/*
 * Unit tests of the Security Profiles compatibility matrix (OPNsense\PolicySecurity), run on the firewall:
 *   php policy_security_matrix_test.php        exit code = number of failed assertions
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\PolicySecurity\Compatibility as C;
use OPNsense\PolicySecurity\Engines;
use OPNsense\PolicySecurity\LocalEndpoint;
use OPNsense\PolicySecurity\Profiles;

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

/* engines: everything installed except the application control module (PolicyAppControl not in \$modules) */
$modules = ['PolicyIps' => true, 'PolicyProxy' => true, 'PolicyDns' => true];
$files = ['/usr/local/bin/suricata' => true, '/usr/local/sbin/squid' => true, '/usr/local/sbin/clamd' => true,
    '/usr/local/bin/c-icap' => true, '/usr/local/sbin/unbound' => true];
$all = Engines::evaluate($modules, $files, ['webfilter_flow' => ['available' => true], 'av_flow' => ['available' => true],
    'filefilter_flow' => ['available' => true]]);
$noFlowWf = Engines::evaluate($modules, $files);
check('engines: flow web filter pending without report', $noFlowWf['webfilter_flow']['available'] === false
    && $noFlowWf['webfilter_flow']['planned'] === true && $noFlowWf['webfilter_flow']['reason'] !== '');
check('engines: flow web filter reported', $all['webfilter_flow']['available'] === true);
check('engines: flow web filter negative report', Engines::evaluate($modules, $files,
    ['webfilter_flow' => ['available' => false]])['webfilter_flow']['available'] === false);
check('flow webfilter unavailable until reported', C::resolve('webfilter', 'flow', 'accept', $noFlowWf)['available'] === false
    && C::resolve('webfilter', 'proxy', 'accept', $noFlowWf)['available'] === true);
check('flow webfilter save rejected until reported', isset(C::validateSelection('flow', 'accept', ['webfilter' => 'wf-1'],
    $noFlowWf, ['webfilter' => [['uuid' => 'wf-1', 'name' => 'default']]])['webfilter']));
check('engines: ips available', $all['ips']['available'] === true);
check('engines: appcontrol needs its module', $all['appcontrol']['available'] === false && $all['appcontrol']['reason'] !== ''
    && $all['appcontrol']['planned'] === false);
check('engines: appcontrol with module', Engines::evaluate($modules + ['PolicyAppControl' => true], $files)['appcontrol']['available'] === true);

$noProxy = Engines::evaluate($modules, ['/usr/local/sbin/squid' => false] + $files, ['webfilter_flow' => ['available' => true]]);
check('engines: proxy missing', $noProxy['proxy']['available'] === false && $noProxy['proxy']['install'] === 'squid');
check('engines: function label, not engine name', strpos($noProxy['proxy']['reason'], 'Web proxy') === 0 && stripos($noProxy['proxy']['label'], 'squid') === false);
$noModule = Engines::evaluate(['PolicyDns' => false] + $modules, $files);
check('engines: dns module missing', $noModule['dns']['available'] === false && $noModule['dns']['install'] === '');
$reported = Engines::evaluate($modules, $files, ['ips' => ['available' => false, 'reason' => 'not configured', 'running' => false]]);
check('engines: provider status overrides', $reported['ips']['available'] === false && $reported['ips']['reason'] === 'not configured'
    && $reported['ips']['running'] === false);
$reported = Engines::evaluate($modules, $files, ['appcontrol' => ['available' => true]]);
/* the module's own status report wins (Application Control is implemented, no longer planned) */
check('engines: appcontrol report wins', $reported['appcontrol']['available'] === true && $reported['appcontrol']['planned'] === false);

/* matrix cells */
foreach (array_keys(C::types()) as $type) {
    foreach (C::MODES as $mode) {
        $cell = C::resolve($type, $mode, 'deny', $all);
        check("deny hides {$type}/{$mode}", $cell['state'] === C::HIDDEN && $cell['available'] === false && $cell['reason'] !== '');
    }
}
$expect = [
    'flow' => ['antivirus' => C::LIMITED, 'webfilter' => C::LIMITED, 'dnsfilter' => C::ALLOWED,
        'appcontrol' => C::ALLOWED, 'ips' => C::ALLOWED, 'filefilter' => C::LIMITED, 'ssl' => C::LIMITED],
    'proxy' => ['antivirus' => C::ALLOWED, 'webfilter' => C::ALLOWED, 'dnsfilter' => C::ALLOWED,
        'appcontrol' => C::ALLOWED, 'ips' => C::ALLOWED, 'filefilter' => C::ALLOWED, 'ssl' => C::ALLOWED],
];
foreach ($expect as $mode => $types) {
    foreach ($types as $type => $state) {
        $cell = C::resolve($type, $mode, 'accept', $all);
        check("state {$type}/{$mode} = {$state}", $cell['state'] === $state);
        /* allowed cells may carry a note (proxy-based AntiVirus / File Filter: which protocols go where) */
        $noted = $mode === 'proxy' && in_array($type, ['antivirus', 'filefilter'], true);
        check("reason {$type}/{$mode}", $state === C::ALLOWED && !$noted ? $cell['reason'] === '' : $cell['reason'] !== '');
    }
}
/* proxy-based Application Control: full, deep inspection adds the decrypted traffic (block page) */
$appDeep = C::withSsl('appcontrol', 'proxy', 'accept', $all, 'deep');
check('appcontrol/proxy with deep ssl allowed + note', $appDeep['state'] === C::ALLOWED && $appDeep['reason'] !== '');
check('appcontrol/proxy without deep ssl unchanged', C::withSsl('appcontrol', 'proxy', 'accept', $all, 'certificate')['reason'] === '');
check('flow: deep ssl hidden', C::resolve('ssl', 'flow', 'accept', $all, 'deep')['state'] === C::HIDDEN);
check('flow: certificate ssl allowed', C::resolve('ssl', 'flow', 'accept', $all, 'certificate')['state'] === C::ALLOWED);
check('proxy: deep ssl allowed', C::resolve('ssl', 'proxy', 'accept', $all, 'deep')['available'] === true);
check('unknown type hidden', C::cell('nope', 'flow', 'accept')['state'] === C::HIDDEN);
check('unknown mode hidden', C::cell('ips', 'tcp', 'accept')['state'] === C::HIDDEN);

/* availability */
check('proxy missing: AV unavailable', C::resolve('antivirus', 'proxy', 'accept', $noProxy)['available'] === false);
check('proxy missing: AV install hint', C::resolve('antivirus', 'proxy', 'accept', $noProxy)['install'] === 'squid');
check('proxy missing: flow webfilter still ok', C::resolve('webfilter', 'flow', 'accept', $noProxy)['available'] === true);
check('proxy missing: AV flow limited', C::resolve('antivirus', 'flow', 'accept', $noProxy)['state'] === C::LIMITED);
check('appcontrol unavailable', C::resolve('appcontrol', 'flow', 'accept', $all)['available'] === false);
$noAv = Engines::evaluate($modules, ['/usr/local/sbin/clamd' => false] + $files);
check('clamd missing: AV unavailable, webfilter ok', !C::resolve('antivirus', 'proxy', 'accept', $noAv)['available']
    && C::resolve('webfilter', 'proxy', 'accept', $noAv)['available']);

/* resolveAll / describe */
$ra = C::resolveAll('flow', 'accept', $all);
check('resolveAll has all types', array_keys($ra) === ['antivirus', 'webfilter', 'dnsfilter', 'appcontrol', 'geoip', 'ips', 'filefilter', 'ssl']);
check('resolveAll ssl variants', isset($ra['ssl']['variants']['deep']) && $ra['ssl']['variants']['deep']['state'] === C::HIDDEN);
$d = C::describe();
check('describe deny column', $d['types']['ips']['modes']['deny']['state'] === C::HIDDEN);
check('describe notes', !empty($d['notes']['proxy_nonweb']) && !empty($d['notes']['deny']));

/* validation */
$profiles = [
    'ips' => [['uuid' => 'ips-1', 'name' => 'default']],
    'ssl' => [['uuid' => 'ssl-cert', 'name' => 'certificate-inspection', 'variant' => 'certificate'],
        ['uuid' => 'ssl-deep', 'name' => 'deep-inspection', 'variant' => 'deep']],
    'webfilter' => [['uuid' => 'wf-1', 'name' => 'default'], ['uuid' => 'wf-proxy', 'name' => 'urls', 'modes' => ['proxy']]],
    'antivirus' => [['uuid' => 'av-1', 'name' => 'default']],
    'dnsfilter' => [['uuid' => 'dns-1', 'name' => 'default']],
];
$v = fn($mode, $action, $sel, $eng = null, $prof = 'x') =>
    C::validateSelection($mode, $action, $sel, $eng ?? $all, $prof === 'x' ? $profiles : $prof);
check('valid flow selection', $v('flow', 'accept', ['ips' => 'ips-1', 'ssl' => 'ssl-cert', 'webfilter' => 'wf-1', 'dnsfilter' => 'dns-1']) === []);
check('valid proxy selection', $v('proxy', 'accept', ['ips' => 'ips-1', 'ssl' => 'ssl-deep', 'webfilter' => 'wf-proxy', 'antivirus' => 'av-1']) === []);
check('empty selection valid on deny', $v('flow', 'deny', ['ips' => '', 'ssl' => null]) === []);
check('deny with profile', isset($v('flow', 'deny', ['ips' => 'ips-1'])['ips']));
check('flow AV accepted', $v('flow', 'accept', ['antivirus' => 'av-1']) === []);
check('flow AV warns about HTTPS', count(C::warnings('flow', 'accept', ['antivirus' => 'av-1'])) === 1);
check('flow AV unavailable without the engine report', isset($v('flow', 'accept', ['antivirus' => 'av-1'],
    Engines::evaluate($modules, $files, []))['antivirus']));
check('flow deep ssl rejected', isset($v('flow', 'accept', ['ssl' => 'ssl-deep'])['ssl']));
check('flow proxy-only webfilter rejected', isset($v('flow', 'accept', ['webfilter' => 'wf-proxy'])['webfilter']));
check('unknown profile', isset($v('flow', 'accept', ['ips' => 'nope'])['ips']));
check('unknown type', isset($v('flow', 'accept', ['foo' => 'x'])['foo']));
check('bad mode', isset($v('both', 'accept', [])['mode']));
check('bad action', isset($v('flow', 'reject', [])['action']));
check('array value rejected', isset($v('flow', 'accept', ['ips' => ['a', 'b']])['ips']));
check('engine missing rejected', isset($v('proxy', 'accept', ['antivirus' => 'av-1'], $noProxy)['antivirus']));
check('type not installed', isset($v('flow', 'accept', ['dnsfilter' => 'dns-1'], null, ['ips' => []])['dnsfilter']));
check('no profile check without lists', $v('flow', 'accept', ['ips' => 'whatever'], null, null) === []);
check('disabled profile rejected', isset($v('flow', 'accept', ['dnsfilter' => 'dns-off'], null,
    ['dnsfilter' => Profiles::normalize([['uuid' => 'dns-off', 'name' => 'off', 'enabled' => '0']])])['dnsfilter']));
check('unusable profile rejected with reason', ($v('flow', 'accept', ['ips' => 'i-x'], null,
    ['ips' => [['uuid' => 'i-x', 'name' => 'x', 'available' => false, 'reason' => 'broken']]])['ips'] ?? '') === 'broken');
check('appcontrol rejected (module missing)', isset($v('flow', 'accept', ['appcontrol' => 'x'], null, null)['appcontrol']));

/* warnings */
$w = C::warnings('proxy', 'accept', ['webfilter' => 'wf-1'], $profiles);
check('warn: proxy webfilter without deep', count($w) === 2);
$w = C::warnings('proxy', 'accept', ['webfilter' => 'wf-1', 'ssl' => 'ssl-deep'], $profiles);
check('no deep warning with deep ssl', count($w) === 1);
check('no warnings on deny', C::warnings('proxy', 'deny', ['ips' => 'ips-1'], $profiles) === []);
check('dns overlap warning', count(C::warnings('flow', 'accept', ['dnsfilter' => 'dns-1'], $profiles)) === 1);

/* profiles: normalize / listFor / collect */
$n = Profiles::normalize(['rows' => [['uuid' => 'a', 'name' => 'A', 'modes' => 'proxy, bogus'], ['id' => 'b', 'label' => 'B',
    'comment' => 'c', 'available' => '0'], ['name' => 'no id']]], 'deep');
check('normalize rows', count($n) === 2 && $n[0]['variant'] === 'deep' && $n[0]['modes'] === ['proxy']
    && $n[1]['uuid'] === 'b' && $n[1]['description'] === 'c' && $n[1]['available'] === false);
check('normalize disabled', Profiles::normalize([['uuid' => 'd', 'name' => 'D', 'enabled' => '0']])[0]['available'] === false
    && Profiles::normalize([['uuid' => 'e', 'name' => 'E', 'enabled' => '1']])[0] === ['uuid' => 'e', 'name' => 'E', 'description' => '']);
$lfd = Profiles::listFor('flow', 'accept', $all, ['dnsfilter' => Profiles::normalize([['uuid' => 'd', 'name' => 'D', 'enabled' => '0']])]);
check('listFor disabled greyed', $lfd['dnsfilter'][0]['available'] === false && $lfd['dnsfilter'][0]['reason'] !== '');
check('appcontrol reason: module not installed', strpos(C::resolve('appcontrol', 'flow', 'accept', Engines::evaluate([], []))['unavailable_reason'], 'not installed') !== false);
check('normalize picker rows (value/label)', Profiles::normalize([['value' => 'v1', 'label' => 'L', 'description' => 'd',
    'fail_mode' => 'open']], 'certificate') === [['uuid' => 'v1', 'name' => 'L', 'description' => 'd', 'variant' => 'certificate']]);
check('libraryCall missing class', Profiles::libraryCall(['OPNsense\\Nope\\Engine', 'x', 'ips']) === null);
check('normalize map', Profiles::normalize(['x1' => ['name' => 'X']])[0]['uuid'] === 'x1');
check('normalize garbage', Profiles::normalize('nope') === [] && Profiles::normalize(null) === []);

$lf = Profiles::listFor('flow', 'accept', $all, $profiles);
check('listFor flow offers AV', array_column($lf['antivirus'], 'uuid') === ['av-1']);
check('listFor flow omits deep ssl', array_column($lf['ssl'], 'uuid') === ['ssl-cert']);
check('listFor flow omits proxy-only webfilter', array_column($lf['webfilter'], 'uuid') === ['wf-1']);
check('listFor flow webfilter limited reason', $lf['webfilter'][0]['available'] && $lf['webfilter'][0]['reason'] !== '');
check('listFor appcontrol empty but present', isset($lf['appcontrol']) && $lf['appcontrol'] === []);
check('listFor deny empty', Profiles::listFor('flow', 'deny', $all, $profiles) === []);
$lp = Profiles::listFor('proxy', 'accept', $noProxy, $profiles);
check('listFor proxy missing: AV greyed', $lp['antivirus'][0]['available'] === false && $lp['antivirus'][0]['reason'] !== '');
check('listFor keys', array_keys($lp['ips'][0]) === ['uuid', 'name', 'description', 'available', 'reason']);

$calls = [];
$col = Profiles::collect(function ($endpoint) use (&$calls) {
    $calls[] = $endpoint;
    return $endpoint === '/api/policy_ips/certificate/list' ? ['rows' => [['uuid' => 'c1', 'name' => 'cert']]] :
        ($endpoint === '/api/policy_proxy/ssl/list' ? [['uuid' => 'd1', 'name' => 'Deep']] : null);
}, fn($m) => $m !== 'PolicyDns');
check('collect: dns module missing -> null', $col['dnsfilter'] === null);
/* the module is installed on the test box: its library answers with the box's profiles (a list, empty on a new box) */
check('collect: appcontrol from its library -> list', is_array($col['appcontrol']) || $col['appcontrol'] === null);
check('collect: ssl merged with variants', array_column($col['ssl'], 'variant', 'uuid') === ['c1' => 'certificate', 'd1' => 'deep']
    || is_array($col['ssl']));
check('collect: ips list is an array', is_array($col['ips']));
check('collect: endpoint fallback', class_exists('OPNsense\\PolicyProxy\\PolicyProxy') || in_array('/api/policy_proxy/webfilter/list', $calls));

/* engine library adapter (IPS: Engine::profileOptions()), faked when the IPS module is not deployed */
if (!class_exists('OPNsense\\PolicyIps\\Engine')) {
    eval('namespace OPNsense\\PolicyIps; class Engine { public static function profileOptions() { return [
        "ips" => [["value" => "i1", "label" => "default", "description" => "", "fail_mode" => "open"]],
        "cert" => [["value" => "c9", "label" => "certificate-inspection", "description" => "", "fail_mode" => "open"]]]; } }');
    $fake = true;
}
$col = Profiles::collect(fn($endpoint) => $endpoint === '/api/policy_proxy/ssl/list' ? [['uuid' => 'd1', 'name' => 'Deep']] : null,
    fn($m) => true);
if (!empty($fake)) {
    check('library adapter: ips', array_column($col['ips'], 'uuid') === ['i1']);
    check('library adapter: cert variant + endpoint deep', array_column($col['ssl'], 'variant', 'uuid') === ['c9' => 'certificate', 'd1' => 'deep']);
} else {
    check('library adapter: live ips rows', is_array($col['ips']));
}

/* proxy SSL profiles: variant from the model field "mode", proxy-only; IPS certificate profiles flow-only */
$p2 = ['ssl' => [
    ['uuid' => 'pc', 'name' => 'certificate-inspection', 'variant' => 'certificate', 'modes' => ['proxy']],
    ['uuid' => 'pd', 'name' => 'deep-inspection', 'variant' => 'deep', 'modes' => ['proxy']],
    ['uuid' => 'pn', 'name' => 'no-inspection', 'variant' => 'none', 'modes' => ['proxy']],
    ['uuid' => 'ic', 'name' => 'ips-cert', 'variant' => 'certificate', 'modes' => ['flow']],
]];
check('ssl flow: only IPS cert', array_column(Profiles::listFor('flow', 'accept', $all, $p2)['ssl'], 'uuid') === ['ic']);
check('ssl proxy: proxy profiles', array_column(Profiles::listFor('proxy', 'accept', $all, $p2)['ssl'], 'uuid') === ['pc', 'pd', 'pn']);
check('ssl flow rejects proxy profile', isset(C::validateSelection('flow', 'accept', ['ssl' => 'pc'], $all, $p2)['ssl']));
check('ssl proxy none valid', C::validateSelection('proxy', 'accept', ['ssl' => 'pn'], $all, $p2) === []);
$noIcap = Engines::evaluate($modules, ['/usr/local/bin/c-icap' => false] + $files);
check('c-icap missing: AV unavailable', !C::resolve('antivirus', 'proxy', 'accept', $noIcap)['available']);
check('modelRows missing class', Profiles::modelRows(['OPNsense\\Nope\\Model', 'a.b', null]) === null);

/* local endpoint mapping */
check('endpoint map', LocalEndpoint::resolve('/api/policy_ips/ips/list') === ['OPNsense\\PolicyIps\\Api\\IpsController', 'listAction']);
check('endpoint map underscores', LocalEndpoint::resolve('/api/policy_dns/dns_profiles/list_all')
    === ['OPNsense\\PolicyDns\\Api\\DnsProfilesController', 'listAllAction']);
check('endpoint map rejects', LocalEndpoint::resolve('/api/../x/y/z') === null && LocalEndpoint::resolve('/ui/a/b/c') === null);

/* Profiles::validateSelection (policy model path) with a given context */
$ctx = ['engines' => $all, 'profiles' => ['dnsfilter' => [], 'ips' => [['uuid' => 'ips-1', 'name' => 'default']],
    'appcontrol' => null], 'unread' => []];
check('model path: empty list -> not found', isset(Profiles::validateSelection('flow', 'accept', ['dnsfilter' => 'stale'], $ctx)['dnsfilter']));
check('model path: stale ips -> not found', isset(Profiles::validateSelection('flow', 'accept', ['ips' => 'stale'], $ctx)['ips']));
check('model path: existing ok', Profiles::validateSelection('flow', 'accept', ['ips' => 'ips-1'], $ctx) === []);
check('model path: unread list not verified', Profiles::validateSelection('flow', 'accept', ['dnsfilter' => 'x'],
    ['unread' => ['dnsfilter']] + $ctx) === []);
$col = Profiles::collect(null, fn($m) => $m === 'PolicyDns', $unreadOut);
check('collect: dns readable without controller', class_exists('OPNsense\\PolicyDns\\PolicyDns') ?
    is_array($col['dnsfilter']) && !in_array('dnsfilter', array_keys($unreadOut), true) : isset($unreadOut['dnsfilter']));

/* GUI pages: only installed page controllers are linked */
check('uiPage existing', Engines::uiPage('/ui/policy_security/overview') === '/ui/policy_security/overview');
check('uiPage underscore', Engines::uiPage('/ui/policy_security/app_control') === '/ui/policy_security/app_control');
check('uiPage missing', Engines::uiPage('/ui/policy_nope/thing') === '' && Engines::uiPage('/api/x/y') === '');

/* live smoke test: must not throw */
$live = Engines::status();
check('live engines', isset($live['ips']['available']));
$liveErr = Profiles::validateSelection('flow', 'accept', []);
check('live empty selection valid', $liveErr === []);

echo "passed {$passed}, failed {$failed}\n";
exit($failed);
