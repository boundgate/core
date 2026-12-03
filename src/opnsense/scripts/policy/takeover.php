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
 * Take over the firewall: convert all enabled stock filter rules into Local-In / firewall policies,
 * disable the converted originals, enable the policy engine and Local-In, apply, verify, and roll back
 * automatically when the verification fails (or this process dies before confirming).
 *
 *   takeover.php --dry-run [--json]   print the conversion report, change nothing
 *   takeover.php [--timeout <secs>]   run (idempotent: rules already converted are skipped, imported
 *                                     objects are found again by their [takeover:<id>] marker)
 *   takeover.php --install            as the package installer calls it: run unless a run is already done
 *   takeover.php --rollback           undo the last run (re-enable its rules, remove its objects)
 *   takeover.php --restore            re-enable every rule any run disabled (package deinstall)
 *   takeover.php --status             state as JSON
 * Logs to syslog (ospolicy-takeover) and writes /var/db/ospolicy/takeover-report.json.
 */

require_once('script/load_phalcon.php');
require_once('config.inc');
require_once('util.inc');

use OPNsense\Core\Config;
use OPNsense\Policy\LocalIn;
use OPNsense\Policy\LocalInCompiler;
use OPNsense\Policy\Policy;
use OPNsense\Policy\Takeover;

const LOCK = '/tmp/ospolicy_takeover.lock';

openlog('ospolicy-takeover', LOG_ODELAY, LOG_USER);

function out($text)
{
    echo $text . "\n";
}

function note($text)
{
    out($text);
    syslog(LOG_NOTICE, $text);
}

function configctl($args)
{
    $output = [];
    exec('/usr/local/sbin/configctl ' . $args . ' 2>&1', $output);
    return trim(implode("\n", $output));
}

function print_report(array $report)
{
    $s = $report['summary'];
    out(sprintf('Takeover report (%s, %s)', $report['mode'], $report['generated']));
    out(sprintf('  policy engine enabled before: %s', $report['engine_was_enabled'] ? 'yes' : 'no'));
    out(sprintf('  stock rules: %d converted, %d duplicate, %d kept as stock rule, %d skipped, %d flagged',
        $s['converted'] ?? 0, $s['duplicate'] ?? 0, $s['kept'] ?? 0, $s['skipped'] ?? 0, $s['flagged'] ?? 0));
    out(sprintf('  new objects: %d Local-In policies, %d firewall policies, %d services; administrative access set on %d interface(s)',
        $s['local_in'] ?? 0, $s['firewall'] ?? 0, $s['services'] ?? 0, $s['admin_access'] ?? 0));
    foreach ($report['items'] as $item) {
        out('');
        out(sprintf('  [%s] %s "%s" (%s)', strtoupper($item['result']), $item['origin'], $item['description'], $item['id']));
        out('      stock: ' . ($item['summary'] ?? ''));
        foreach ($item['targets'] ?? [] as $t) {
            out(sprintf('      -> %s "%s"%s%s', ['local_in' => 'Local-In policy', 'admin_access' => 'interface setting',
                'policy' => 'firewall policy'][$t['type']] ?? $t['type'], $t['name'],
                !empty($t['existing']) ? ' (existing)' : '', isset($t['enabled']) && !$t['enabled'] ? ' DISABLED' : ''));
        }
        if (!empty($item['reason'])) {
            out('      reason: ' . $item['reason']);
        }
        foreach ($item['flags'] ?? [] as $flag) {
            out('      flag: ' . $flag);
        }
    }
    foreach ($report['planned']['policies'] ?? [] as $p) {
        out(sprintf('  + policy   "%s" %s -> %s %s src %s%s dst %s%s svc %s %s%s', $p['name'], implode(',', $p['srcintf']),
            implode(',', $p['dstintf']), $p['ipprotocol'], $p['source_not'] ? '!' : '', implode(',', $p['source_entries']),
            $p['destination_not'] ? '!' : '', implode(',', $p['destination_entries']),
            implode(',', array_column($p['services'], 'name')) ?: 'ALL', strtoupper($p['action']), $p['enabled'] == '1' ? '' : ' (disabled)'));
    }
    foreach ($report['planned']['localin'] ?? [] as $p) {
        out(sprintf('  + local-in "%s" on %s %s src %s%s dst %s%s svc %s %s', $p['name'], implode(',', $p['interface']),
            $p['ipprotocol'], $p['source_not'] ? '!' : '', implode(',', $p['source_entries']), $p['destination_not'] ? '!' : '',
            implode(',', $p['destination_entries']), implode(',', array_column($p['services'], 'name')) ?: 'ALL', strtoupper($p['action'])));
    }
    foreach ($report['planned']['services'] ?? [] as $svc) {
        out(sprintf('  + service  "%s" %s %s%s%s', $svc['name'], $svc['protocol'], $svc['dst'], $svc['icmptype'], $svc['ipproto']));
    }
    if (!empty($report['paths'])) {
        out('');
        out('  management paths (before -> after):');
        foreach ($report['paths'] as $path) {
            out(sprintf('    %-4s %-5s %s -> %s:%d  %s -> %s%s', $path['interface'], $path['family'], $path['source'],
                $path['destination'], $path['port'], $path['before'], $path['after'] ?? '?', !empty($path['ok']) || !isset($path['ok']) ? '' : '  FAIL'));
        }
    }
    foreach ($report['verification'] ?? [] as $check => $result) {
        out(sprintf('  check %-28s %s', $check, $result === true ? 'ok' : 'FAILED: ' . json_encode($result)));
    }
    if (!empty($report['status'])) {
        out('  status: ' . $report['status']);
    }
}

function build_report(Takeover $t, array $plan, string $mode): array
{
    return [
        'generated' => date('c'),
        'mode' => $mode,
        'engine_was_enabled' => $plan['engine_was_enabled'],
        'summary' => $plan['summary'],
        'items' => array_map(fn($i) => array_intersect_key($i, array_flip(['id', 'origin', 'description', 'summary', 'result',
            'targets', 'flags', 'reason'])), $plan['items']),
        'planned' => ['policies' => $plan['policies'], 'localin' => $plan['localin'], 'services' => $plan['services']],
    ];
}

/**
 * Evaluate the management paths with the stock rules (before) and the Local-In model + kept stock rules (after).
 */
function evaluate_paths(Takeover $t, array $rules, array $plan_items, ?LocalIn $local, array $env): array
{
    $paths = [];
    $kept = [];
    foreach ($plan_items as $item) {
        if (!in_array($item['result'], ['converted', 'duplicate'], true) || !empty($item['keep_enabled'])) {
            $kept[$item['id']] = true;
        }
    }
    $kept_rules = array_values(array_filter($rules, fn($r) => isset($kept[$r['id']])));
    foreach ($t->managementPaths($rules, $env) as $packet) {
        [$before, $by] = $t->evaluateStock($rules, $packet, $env['antilockout']);
        $row = ['interface' => $packet['interface'], 'family' => $packet['family'], 'source' => $packet['source'],
            'destination' => $packet['destination'], 'port' => $packet['destination_port'], 'before' => $before, 'before_by' => $by];
        if ($local !== null) {
            $eval = $t->matcher()->evaluateLocal($local, $packet, $env);
            $after = $eval['action'];
            $row['after_by'] = $eval['name'];
            if ($after == 'fallthrough') {
                [$after, $kby] = $t->evaluateStock($kept_rules, $packet, $env['antilockout']);
                $row['after_by'] .= ' / ' . $kby;
            }
            $row['after'] = $after;
            $row['ok'] = $before != 'accept' || $after == 'accept';
        }
        $paths[] = $row;
    }
    return $paths;
}

function pf_lines($args)
{
    $output = [];
    exec('/sbin/pfctl ' . $args . ' 2>/dev/null', $output);
    return $output;
}

/**
 * Checks on the loaded ruleset after the apply.
 */
function verify(Takeover $t, array $plan, array $rules, array $env, array &$report): bool
{
    $checks = [];
    $main = implode("\n", pf_lines('-sr'));
    $fwd = implode("\n", pf_lines('-a ospolicy -sr'));
    $loc = implode("\n", pf_lines('-a ospolicy_local -sr'));
    $exec_rc = 0;
    $output = [];
    exec('/sbin/pfctl -nf /tmp/rules.debug 2>&1', $output, $exec_rc);
    $checks['ruleset_parses'] = $exec_rc == 0 ? true : implode(' ', array_slice($output, 0, 3));
    $checks['anchors_referenced'] = strpos($main, 'anchor "ospolicy" all') !== false &&
        strpos($main, 'anchor "ospolicy_local" all') !== false ? true : 'anchor reference missing in the main ruleset';
    $checks['forward_implicit_deny'] = strpos($fwd, 'received-on any label "' . \OPNsense\Policy\PolicyCompiler::IMPLICIT_DENY_LABEL) !== false
        ? true : 'structural implicit deny (received-on any) missing';
    $enabled_policies = 0;
    foreach ((new Policy())->policies->policy->iterateItems() as $node) {
        $enabled_policies += empty((string)$node->enabled) ? 0 : 1;
    }
    $checks['forward_not_fail_closed'] = $enabled_policies == 0 || substr_count($fwd, "\n") > 1 ? true :
        'the policy anchor holds only the fail closed ruleset';
    /* the anti-lockout follows the administrative access: unticked services are blocked by its rule */
    $checks['antilockout'] = empty(array_filter(\OPNsense\Policy\LocalInCompiler::antilockoutUnticked($env))) ||
        strpos($loc, 'label "ospolicy_local:antilockout"') !== false ? true : 'anti-lockout rule missing in the Local-In anchor';
    $debug = @file_get_contents('/tmp/rules.debug') ?: '';
    $checks['stock_default_deny'] = preg_match('/^block in log inet from \{any\} to \{any\} label "([0-9a-f]+)" # Default deny/m', $debug, $m) &&
        strpos($main, $m[1]) !== false ? true : 'stock "Default deny / state violation rule" not loaded';
    /* Local-In policies that compile to rules must be loaded */
    $missing = [];
    $local = new LocalIn();
    foreach ($local->policies->policy->iterateItems() as $uuid => $node) {
        if (!empty((string)$node->enabled) && $node->schedule->isEmpty() && strpos($loc, $uuid) === false) {
            $missing[] = (string)$node->name;
        }
    }
    $checks['local_in_loaded'] = empty($missing) ? true : $missing;
    /* no stock user rule left that passes inbound traffic, except the ones kept on purpose */
    $kept = [];
    foreach ($plan['items'] as $item) {
        if (!in_array($item['result'], ['converted', 'duplicate'], true) || !empty($item['keep_enabled'])) {
            $kept[$item['id']] = true;
        }
    }
    $left = [];
    foreach ($t->stockRules() as $rule) {
        if ($rule['origin'] != 'dnat' && $rule['action'] == 'pass' && $rule['direction'] != 'out' && !isset($kept[$rule['id']])) {
            $left[] = $rule['id'];
        }
    }
    $checks['no_stock_pass_left'] = empty($left) ? true : $left;
    /* management paths */
    $report['paths'] = evaluate_paths($t, $rules, $plan['items'], $local, $env);
    $bad = array_values(array_filter($report['paths'], fn($p) => empty($p['ok'])));
    $checks['management_paths'] = empty($bad) ? true : array_map(fn($p) => "{$p['interface']} {$p['source']}->{$p['destination']}:{$p['port']}", $bad);
    $report['verification'] = $checks;
    foreach ($checks as $result) {
        if ($result !== true) {
            return false;
        }
    }
    return true;
}

function local_env(): array
{
    $ifmap = [];
    foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
        if ($ifkey != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
            $ifmap[$ifkey] = ['if' => (string)$node->if];
        }
    }
    $env = LocalInCompiler::environment($ifmap);
    $env['antilockout'] = LocalInCompiler::antilockout();
    return $env;
}

function undo_run(array &$run, string $why)
{
    Config::getInstance()->lock();
    $count = Takeover::reenable($run['disabled']);
    Takeover::removeCreated($run['created']);
    Takeover::restoreAdminAccess($run['admin_access_before'] ?? []);
    $policy = new Policy();
    $policy->general->enabled = $run['flags']['policy_enabled'] !== '' ? $run['flags']['policy_enabled'] : '0';
    $policy->serializeToConfig(false, true);
    $local = new LocalIn();
    $local->general->enabled = $run['flags']['localin_enabled'] !== '' ? $run['flags']['localin_enabled'] : '0';
    $local->serializeToConfig(false, true);
    Config::getInstance()->save();
    exec('/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot');
    $run['status'] = 'rolled_back';
    $run['rolled_back'] = date('c') . ': ' . $why;
    note(sprintf('takeover %s rolled back (%s): re-enabled %d MVC, %d legacy rules, %d port forwards', $run['id'], $why,
        $count['mvc'], $count['legacy'], $count['dnat']));
    configctl('filter reload');
}

$args = array_slice($argv, 1);
$opt = fn($name) => in_array($name, $args, true);
$value = function ($name, $default) use ($args) {
    $i = array_search($name, $args, true);
    return $i !== false && isset($args[$i + 1]) ? $args[$i + 1] : $default;
};

if (!$opt('--rollback-if-pending')) {
    /*
     * pid file lock, not flock(): the detached rollback timer would inherit an flock()ed descriptor and
     * keep the lock for its whole sleep
     */
    $holder = (int)@file_get_contents(LOCK);
    exec(sprintf('/bin/kill -0 %d 2>/dev/null', $holder), $unused, $rc);
    if ($holder > 1 && $holder != getmypid() && $rc == 0) {
        out('another takeover run is active');
        exit(1);
    }
    file_put_contents(LOCK, (string)getmypid());
    register_shutdown_function(function () {
        if ((int)@file_get_contents(LOCK) == getmypid()) {
            @unlink(LOCK);
        }
    });
}

if ($opt('--status')) {
    echo json_encode(Takeover::state(), JSON_PRETTY_PRINT) . "\n";
    exit(0);
}

if ($opt('--rollback-if-pending')) {
    /* timer: started detached before the apply, rolls back unless the run was confirmed meanwhile */
    $id = $value('--rollback-if-pending', '');
    sleep((int)$value('--after', 120));
    /* the run may still be verifying: wait (at most 5 more minutes) while its process is alive */
    for ($i = 0; $i < 60; $i++) {
        $pid = 0;
        foreach (Takeover::state()['runs'] as $run) {
            if ($run['id'] === $id && $run['status'] == 'pending') {
                $pid = (int)($run['pid'] ?? 0);
            }
        }
        exec(sprintf('/bin/kill -0 %d 2>/dev/null', $pid), $unused, $rc);
        if ($pid <= 1 || $rc != 0) {
            break;
        }
        sleep(5);
    }
    $state = Takeover::state();
    foreach ($state['runs'] as &$run) {
        if ($run['id'] === $id && $run['status'] == 'pending') {
            undo_run($run, 'not confirmed in time');
            Takeover::saveState($state);
        }
    }
    exit(0);
}

if ($opt('--rollback') || $opt('--restore')) {
    $state = Takeover::state();
    $done = 0;
    for ($i = count($state['runs']) - 1; $i >= 0; $i--) {
        $run = &$state['runs'][$i];
        if (!in_array($run['status'], ['done', 'pending'], true)) {
            continue;
        }
        if ($opt('--restore')) {
            /* deinstall: stock rules back on, the plugin's own objects stay in the configuration */
            Config::getInstance()->lock();
            $count = Takeover::reenable($run['disabled']);
            Config::getInstance()->save();
            $run['status'] = 'restored';
            note(sprintf('takeover %s restored: re-enabled %d MVC, %d legacy rules, %d port forwards (%d not found)',
                $run['id'], $count['mvc'], $count['legacy'], $count['dnat'], $count['missing']));
            $done++;
        } else {
            undo_run($run, 'manual rollback');
            $done++;
            break;
        }
        unset($run);
    }
    Takeover::saveState($state);
    if ($opt('--restore') && $done > 0) {
        /* the stock rules decide again: Local-In and the engine off (the anchors go with the package) */
        Config::getInstance()->lock();
        foreach ([new Policy(), new LocalIn()] as $mdl) {
            $mdl->general->enabled = '0';
            $mdl->serializeToConfig(false, true);
        }
        Config::getInstance()->save();
        exec('/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot');
        configctl('filter reload');
    }
    out($done > 0 ? 'done' : 'nothing to undo');
    exit(0);
}

if ($opt('--install')) {
    /*
     * package install / upgrade, first boot: only the first time, rules added later are converted by a manual
     * run. A run counts for this configuration when the policies it created are in it (a run of a former
     * configuration, before the whole configuration was replaced, does not)
     */
    $live = [];
    foreach ((new \OPNsense\Policy\Policy())->policies->policy->iterateItems() as $uuid => $item) {
        $live[] = $uuid;
    }
    foreach (Takeover::state()['runs'] as $run) {
        $created = $run['created']['policy'] ?? [];
        if ($run['status'] == 'done' && (empty($created) || array_intersect($created, $live))) {
            note(sprintf('takeover: already done (%s), run takeover.php manually to convert rules added since', $run['id']));
            exit(0);
        }
    }
}

$takeover = new Takeover();
$runs = Takeover::state()['runs'];
if (!empty($runs) && !in_array('done', array_column($runs, 'status'), true)) {
    /* after restores (upgrade = deinstall + install) the state before the very first run counts */
    foreach ($runs as $run) {
        if (in_array($run['status'], ['restored', 'done'], true) || isset($run['flags'])) {
            $takeover->setEngineWasEnabled(($run['flags']['policy_enabled'] ?? '0') === '1');
            break;
        }
    }
}
$rules = $takeover->stockRules();
$plan = $takeover->analyse();
$env = local_env();

if ($opt('--dry-run')) {
    $report = build_report($takeover, $plan, 'dry-run');
    /* the planned Local-In policies in memory only (never saved), services to be created are left out */
    $preview = new LocalIn();
    $preview->general->enabled = '1';
    $seq = 100000;
    foreach ($plan['localin'] as $p) {
        $node = $preview->policies->policy->Add();
        $node->setNodes([
            'enabled' => '1', 'sequence' => (string)$seq++, 'name' => $p['name'], 'interface' => implode(',', $p['interface']),
            'ipprotocol' => $p['ipprotocol'], 'source' => implode(',', $p['source_entries']),
            'source_not' => $p['source_not'] ? '1' : '0', 'destination' => implode(',', $p['destination_entries']),
            'destination_not' => $p['destination_not'] ? '1' : '0',
            'services' => implode(',', array_filter(array_column($p['services'], 'uuid'))), 'action' => $p['action'],
        ]);
    }
    foreach ($plan['admin_access'] as $ifkey => $fields) {
        foreach ($fields as $field => $values) {
            $env['access'][$ifkey][$field] = array_values(array_unique(array_merge($env['access'][$ifkey][$field] ?? [], $values)));
        }
    }
    $report['paths'] = evaluate_paths($takeover, $rules, $plan['items'], $preview, $env);
    if ($opt('--json')) {
        echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    } else {
        print_report($report);
    }
    exit(0);
}

$work = $plan['summary']['local_in'] + $plan['summary']['firewall'] + count($plan['disable']['mvc']) +
    count($plan['disable']['legacy']) + count($plan['disable']['dnat']);
$already = !empty((string)(new Policy())->general->enabled) && !empty((string)(new LocalIn())->general->enabled);
if ($work == 0 && $already) {
    note('takeover: nothing to convert, the policy engine and Local-In are enabled');
    exit(0);
}

$ts = date('YmdHis');
$id = $ts . '-' . substr(bin2hex(random_bytes(4)), 0, 8);
$backup = Config::getInstance()->backup();
@mkdir('/root/backups', 0700, true);
$copy = "/root/backups/ospolicy-takeover-{$ts}.xml";
copy('/conf/config.xml', $copy);
note(sprintf('takeover %s: config backup %s and %s', $id, $backup ?: '(none)', $copy));

$changes = $takeover->apply($plan);
Config::getInstance()->save();
$run = ['id' => $id, 'ts' => date('c'), 'status' => 'pending', 'pid' => getmypid(), 'backup' => [$backup, $copy]] + $changes;
$state = Takeover::state();
$state['runs'][] = $run;
Takeover::saveState($state);

$timeout = max(60, (int)$value('--timeout', 180));
exec(sprintf('/usr/sbin/daemon -f /usr/local/bin/php %s --rollback-if-pending %s --after %d',
    escapeshellarg(__FILE__), escapeshellarg($id), $timeout));
note(sprintf('takeover %s: %d policies, %d Local-In policies, %d services created; %d MVC / %d legacy rules and %d port forwards disabled; rollback armed (%ds)',
    $id, count($changes['created']['policy']), count($changes['created']['localin']), count($changes['created']['service']),
    count($changes['disabled']['mvc']), count($changes['disabled']['legacy']), count($changes['disabled']['dnat']), $timeout));

/* the Local-In state written here is the one to load (and to roll back to), see LocalInCompiler::pending() */
exec('/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot');
configctl('filter reload');
sleep(2);

$report = build_report($takeover, $plan, 'applied');
$ok = verify($takeover, $plan, $rules, local_env(), $report);
$state = Takeover::state();
foreach ($state['runs'] as &$entry) {
    if ($entry['id'] !== $id) {
        continue;
    }
    if (!$ok) {
        undo_run($entry, 'verification failed');
        $report['status'] = 'rolled back: verification failed';
    } else {
        $entry['status'] = 'done';
        $report['status'] = 'done';
        exec('/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot');
        /* the stock Rules pages are replaced now: hide them again (PolicyUi, as its settings API does) */
        if (class_exists('\OPNsense\PolicyUi\PolicyUi')) {
            Config::getInstance()->lock();
            $ui = new \OPNsense\PolicyUi\PolicyUi();
            $entry['flags']['policyui_firewall_rules'] = (string)$ui->general->firewall_rules;
            $ui->general->firewall_rules = '1';
            $ui->serializeToConfig(false, true);
            Config::getInstance()->save();
            $report['menu'] = configctl('policyui menu reload');
        }
    }
    $report['run'] = $id;
}
unset($entry);
Takeover::saveState($state);
Takeover::writeReport($report);
print_report($report);
note(sprintf('takeover %s: %s', $id, $report['status']));
exit($ok ? 0 : 1);
