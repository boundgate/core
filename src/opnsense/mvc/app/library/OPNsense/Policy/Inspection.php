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

namespace OPNsense\Policy;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Security profiles attached to firewall policies, the engine side (see
 * boundgate/docs-internal/security-profiles-integration.md):
 *  - sync(): run on every filter reload before the policies are compiled (policy_firewall_forward()):
 *    makes the engine modules serve exactly the profiles the enabled ACCEPT policies reference
 *    (IPS inspection instances per (IPS, certificate inspection, Application Control, web filter, AntiVirus,
 *    File Filter) set, proxy listeners per (web filter, SSL/SSH inspection, AntiVirus, IPS, File Filter)
 *    combination, DNS filter source assignments "policy:<uuid>").
 *    Engines that gained work are applied before the anchor is loaded; engines that only lost work are
 *    applied afterwards (the returned callables), so no rule points at a stopped engine.
 *  - resolver(): read only lookup for PolicyCompiler: what the rules of a policy have to do (divert,
 *    redirect to the proxy listener, DNS redirect), including the fail open / closed decision.
 * Missing engine modules are skipped (logged): the policy then compiles without that profile.
 * @package OPNsense\Policy
 */
class Inspection
{
    const OWNER = 'policy';
    const DNS_PREFIX = 'policy:';
    const PROXY_PID = '/var/run/ospolicy_proxy/squid.pid';
    const PROXY_SETTINGS = '/usr/local/etc/ospolicy_proxy/settings.json';

    /**
     * @param object $policy policy node
     * @return bool policy is ACCEPT, enabled and has at least one profile
     */
    private static function hasProfiles($policy): bool
    {
        return !empty((string)$policy->enabled) && (string)$policy->action == 'accept' &&
            !empty(array_filter(Policy::profileSelections($policy), 'strlen'));
    }

    /**
     * @param object $policy policy node
     * @return array ['mode', 'ips' => [ips, cert(, app(, webfilter(, antivirus, filefilter)))] or null,
     *               'proxy' => [webfilter, ssl, antivirus, ips(, filefilter(, appcontrol))] or null, 'dns' => uuid or '']
     *               (app: Application Control profile, present when selected or when a later member follows;
     *               webfilter: flow-based web filter; antivirus / filefilter: flow-based AntiVirus and File Filter,
     *               both present when one of them is selected)
     */
    public static function selection($policy): array
    {
        $sel = Policy::profileSelections($policy);
        $mode = (string)$policy->inspection_mode == 'proxy' ? 'proxy' : 'flow';
        $result = ['mode' => $mode, 'ips' => null, 'proxy' => null, 'dns' => $sel['dnsfilter']];
        if ($mode == 'flow') {
            /* flow: the SSL/SSH field holds a certificate inspection profile of the IPS module */
            if ($sel['ips'] !== '' || $sel['ssl'] !== '' || ($sel['appcontrol'] ?? '') !== '' || $sel['webfilter'] !== '' ||
                $sel['antivirus'] !== '' || ($sel['filefilter'] ?? '') !== '') {
                $result['ips'] = [$sel['ips'], $sel['ssl']];
            }
        } else {
            /*
             * proxy: IPS inspects the non-web services (flow fallback), the proxy's outgoing connections and,
             * with deep inspection, the decrypted web traffic: the listener carries the IPS profile
             */
            if ($sel['ips'] !== '' || ($sel['appcontrol'] ?? '') !== '') {
                $result['ips'] = [$sel['ips'], ''];
            }
            /*
             * AntiVirus / File Filter for the services the proxy does not carry (FTP, SMTP, SMB): the file signatures
             * of the flow-based mode in the policy's inspection instance, scope "nonweb" (no HTTP file rules, the web
             * stays with the proxy), only when a profile covers one of these protocols
             */
            if (self::nonWebFiles($sel['antivirus'], $sel['filefilter'] ?? '')) {
                $result['ips'] = array_pad($result['ips'] ?? [$sel['ips'], ''], 4, '');
                $result['ips'][] = $sel['antivirus'];
                $result['ips'][] = $sel['filefilter'] ?? '';
                $result['ips'][] = 'nonweb';
            }
            if ($sel['webfilter'] !== '' || $sel['ssl'] !== '' || $sel['antivirus'] !== '' || ($sel['filefilter'] ?? '') !== '') {
                $result['proxy'] = [$sel['webfilter'], $sel['ssl'], $sel['antivirus'], $sel['ips']];
                if (($sel['filefilter'] ?? '') !== '' || ($sel['appcontrol'] ?? '') !== '') {
                    $result['proxy'][] = $sel['filefilter'] ?? '';
                }
                /* Application Control: part of the listener key, each profile gets its own listener */
                if (($sel['appcontrol'] ?? '') !== '') {
                    $result['proxy'][] = $sel['appcontrol'];
                }
            }
        }
        /*
         * Application Control runs in the same inspection instance (third member of the profile set): flow-based
         * on the policy's traffic, proxy-based on the non-web services and the proxy's own connections
         */
        if ($result['ips'] !== null && ($sel['appcontrol'] ?? '') !== '') {
            if (count($result['ips']) > 2) {
                $result['ips'][2] = $sel['appcontrol'];
            } else {
                $result['ips'][] = $sel['appcontrol'];
            }
        }
        /* flow-based web filter: fourth member of the set, enforced by the same inspection instance */
        if ($mode == 'flow' && $sel['webfilter'] !== '') {
            if (count($result['ips']) < 3) {
                $result['ips'][] = '';
            }
            $result['ips'][] = $sel['webfilter'];
        }
        /* flow-based AntiVirus and File Filter: fifth and sixth member (file signatures of the same instance) */
        if ($mode == 'flow' && ($sel['antivirus'] !== '' || ($sel['filefilter'] ?? '') !== '')) {
            $result['ips'] = array_pad($result['ips'], 4, '');
            $result['ips'][] = $sel['antivirus'];
            $result['ips'][] = $sel['filefilter'] ?? '';
        }
        return $result;
    }

    /** @var array|null AntiVirus / File Filter profile uuid => covers FTP, SMTP or SMB (per request) */
    private static $nonWeb = null;

    /**
     * @return bool one of the profiles (proxy module) inspects a protocol the proxy does not carry
     */
    private static function nonWebFiles(string $av, string $ff): bool
    {
        if (($av === '' && $ff === '') || !class_exists('OPNsense\\PolicyProxy\\PolicyProxy') ||
                !class_exists('OPNsense\\PolicyIps\\Engine')) {
            return false;
        }
        if (self::$nonWeb === null) {
            self::$nonWeb = [];
            $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
            foreach ($proxy->antiviruses->antivirus->iterateItems() as $uuid => $node) {
                self::$nonWeb[$uuid] = (string)$node->enabled === '1' &&
                    ((string)$node->ftp === '1' || (string)$node->smtp === '1' || (string)$node->cifs === '1');
            }
            foreach ($proxy->filefilters->filefilter->iterateItems() as $uuid => $node) {
                $rules = json_decode((string)$node->rules, true);
                $hit = false;
                foreach (is_array($rules) ? $rules : [] as $rule) {
                    if (array_diff((array)($rule['protocols'] ?? []), ['http']) !== []) {
                        $hit = true;
                        break;
                    }
                }
                self::$nonWeb[$uuid] = $hit;
            }
        }
        return !empty(self::$nonWeb[$av]) || !empty(self::$nonWeb[$ff]);
    }

    /**
     * @param Policy $mdl
     * @return array ['ips' => pairKey => [ips, cert], 'proxy' => key => [wf, ssl, av, ips], 'dns' => items]
     */
    public static function wanted(Policy $mdl): array
    {
        $result = ['ips' => [], 'proxy' => [], 'dns' => []];
        if (empty((string)$mdl->general->enabled)) {
            return $result;
        }
        foreach ($mdl->policies->policy->iterateItems() as $uuid => $policy) {
            if (!self::hasProfiles($policy)) {
                continue;
            }
            $sel = self::selection($policy);
            if ($sel['ips'] !== null) {
                $result['ips'][implode('|', $sel['ips'])] = $sel['ips'];
            }
            if ($sel['proxy'] !== null) {
                $result['proxy'][implode('|', $sel['proxy'])] = $sel['proxy'];
            }
            if ($sel['dns'] !== '') {
                if (!$policy->source_not->isEmpty()) {
                    syslog(LOG_WARNING, sprintf(
                        'firewall policy: DNS filter of policy %s skipped, a negated source can not be assigned',
                        (string)$policy->sequence
                    ));
                    continue;
                }
                $result['dns'][] = [
                    'key' => self::DNS_PREFIX . $uuid,
                    'profile' => $sel['dns'],
                    'sources' => implode(',', $policy->source->getValues() ?: ['any']),
                    'description' => (string)$policy->name,
                ];
            }
        }
        return $result;
    }

    /**
     * Bring the engines in line with the policies (see class description).
     * @param Policy $mdl
     * @return array callables to run after the policy anchor was loaded (engines that only lost work)
     */
    public static function sync(Policy $mdl): array
    {
        $wanted = self::wanted($mdl);
        $before = [];
        $after = [];
        $config = Config::getInstance();
        $config->lock();
        $save = false;
        try {
            /* IPS: inspection instances */
            if (class_exists('OPNsense\\PolicyIps\\Engine') && class_exists('OPNsense\\PolicyIps\\PolicyIps')) {
                $ips = new \OPNsense\PolicyIps\PolicyIps();
                $known = \OPNsense\PolicyIps\Engine::profileOptions($ips);
                $ok = ['ips' => array_column($known['ips'], 'value'), 'cert' => array_column($known['cert'], 'value')];
                $apps = method_exists('OPNsense\\PolicyIps\\Engine', 'appProfiles') ? \OPNsense\PolicyIps\Engine::appProfiles() : [];
                $wfs = null;
                $files = null;
                $pairs = [];
                foreach ($wanted['ips'] as $key => $set) {
                    [$p, $c] = $set;
                    $a = $set[2] ?? '';
                    $w = $set[3] ?? '';
                    $v = $set[4] ?? '';
                    $f = $set[5] ?? '';
                    $scope = $set[6] ?? '';
                    if ($w !== '') {
                        $wfs = $wfs ?? (method_exists('OPNsense\\PolicyIps\\Engine', 'webfilterProfiles') ?
                            \OPNsense\PolicyIps\Engine::webfilterProfiles() : []);
                    }
                    if ($v !== '' || $f !== '') {
                        $files = $files ?? (method_exists('OPNsense\\PolicyIps\\Engine', 'fileProfiles') ?
                            \OPNsense\PolicyIps\Engine::fileProfiles() : ['av' => [], 'filefilter' => []]);
                    }
                    if (($p !== '' && !in_array($p, $ok['ips'], true)) || ($c !== '' && !in_array($c, $ok['cert'], true)) ||
                        ($a !== '' && empty($apps[$a])) || ($w !== '' && empty($wfs[$w])) ||
                        ($v !== '' && empty($files['av'][$v])) || ($f !== '' && empty($files['filefilter'][$f]))) {
                        syslog(LOG_WARNING, "firewall policy: IPS profile pair {$key} not found, not inspected");
                        continue;
                    }
                    $pair = ['ips' => $p, 'cert' => $c];
                    if ($a !== '') {
                        $pair['app'] = $a;
                    }
                    if ($w !== '') {
                        $pair['webfilter'] = $w;
                    }
                    if ($v !== '' || $f !== '') {
                        $pair['av'] = $v;
                        $pair['filefilter'] = $f;
                        $pair['files_scope'] = $scope;
                    }
                    $pairs[] = $pair;
                }
                $old = self::ipsSnapshot($ips);
                \OPNsense\PolicyIps\Engine::syncInstances(self::OWNER, $pairs, $ips);
                $new = self::ipsSnapshot($ips);
                if ($old !== $new) {
                    $ips->serializeToConfig(false, true);
                    $save = true;
                    $apply = fn() => \OPNsense\PolicyIps\Engine::apply();
                    if (count(array_diff_key($new, $old)) > 0) {
                        $before[] = $apply;
                    } else {
                        $after[] = $apply;
                    }
                }
            } elseif (!empty($wanted['ips'])) {
                syslog(LOG_WARNING, 'firewall policy: IPS profiles referenced but the IPS module is not installed');
            }

            /* proxy: listeners */
            if (class_exists('OPNsense\\PolicyProxy\\Listeners') && class_exists('OPNsense\\PolicyProxy\\PolicyProxy')) {
                $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
                $combos = [];
                foreach ($wanted['proxy'] as $key => $combo) {
                    [$wf, $ssl, $av, $pips, $pff, $papp] = array_pad($combo, 6, '');
                    $missing = ($wf !== '' && $proxy->getNodeByReference('webfilters.webfilter.' . $wf) === null) ||
                        ($ssl !== '' && $proxy->getNodeByReference('sslprofiles.ssl.' . $ssl) === null) ||
                        ($av !== '' && $proxy->getNodeByReference('antiviruses.antivirus.' . $av) === null) ||
                        ($pff !== '' && $proxy->getNodeByReference('filefilters.filefilter.' . $pff) === null);
                    if ($missing) {
                        syslog(LOG_WARNING, "firewall policy: proxy profile combination {$key} not found, not inspected");
                        continue;
                    }
                    $combos[] = [$wf, $ssl, $av, $pips, $pff, $papp];
                }
                $old = self::proxySnapshot($proxy);
                \OPNsense\PolicyProxy\Listeners::sync($proxy, self::OWNER, $combos);
                $new = self::proxySnapshot($proxy);
                /*
                 * the virus scanner of the proxy module also serves flow-based AntiVirus profiles with "scan extracted
                 * files": a change of that need is a proxy apply (starts / stops the scanner)
                 */
                $scanner = method_exists('OPNsense\\PolicyProxy\\ProxyConfig', 'flowScanWanted') &&
                    \OPNsense\PolicyProxy\ProxyConfig::flowScanWanted($proxy, $wanted['ips']) !==
                    \OPNsense\PolicyProxy\ProxyConfig::flowScanRunning();
                if ($old !== $new || $scanner) {
                    $proxy->serializeToConfig(false, true);
                    $save = true;
                    $apply = function () {
                        $out = trim((string)(new Backend())->configdRun('policy_proxy apply'));
                        syslog(LOG_NOTICE, 'firewall policy: proxy-based inspection applied: ' . substr($out, 0, 200));
                    };
                    if (count(array_diff_key($new, $old)) > 0) {
                        $before[] = $apply;
                    } else {
                        $after[] = $apply;
                    }
                }
            } elseif (!empty($wanted['proxy'])) {
                syslog(LOG_WARNING, 'firewall policy: proxy profiles referenced but the proxy module is not installed');
            }

            /* DNS filter: source assignments, applied in the background (may download block lists) */
            if (class_exists('OPNsense\\PolicyDns\\Assignments') && class_exists('OPNsense\\PolicyDns\\PolicyDns')) {
                $dns = new \OPNsense\PolicyDns\PolicyDns();
                if (\OPNsense\PolicyDns\Assignments::sync($dns, self::DNS_PREFIX, $wanted['dns'])) {
                    $dns->serializeToConfig(false, true);
                    $save = true;
                    $before[] = fn() => (new Backend())->configdRun('policy_dns update', true);
                }
            } elseif (!empty($wanted['dns'])) {
                syslog(LOG_WARNING, 'firewall policy: DNS filter profiles referenced but the DNS filter module is not installed');
            }

            if ($save) {
                $config->save();
            }
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'firewall policy: security profile engines could not be synchronised: ' . $e->getMessage());
            $before = [];
            $after = [];
        } finally {
            $config->unlock();
        }
        foreach ($before as $call) {
            try {
                $call();
            } catch (\Throwable $e) {
                syslog(LOG_ERR, 'firewall policy: engine apply failed: ' . $e->getMessage());
            }
        }
        return $after;
    }

    /**
     * @return array pair key => "port|owner" of the IPS instances
     */
    private static function ipsSnapshot($ips): array
    {
        $result = [];
        foreach ($ips->instances->instance->iterateItems() as $node) {
            $result[\OPNsense\PolicyIps\Engine::pairKey($node->ips, $node->cert, $node->app ?? '', $node->webfilter ?? '',
                $node->av ?? '', $node->filefilter ?? '', (string)($node->files_scope ?? ''))] =
                $node->port . '|' . $node->owner;
        }
        ksort($result);
        return $result;
    }

    /**
     * @return array listener key => "ports|owner"
     */
    private static function proxySnapshot($proxy): array
    {
        $result = [];
        foreach ($proxy->listeners->listener->iterateItems() as $node) {
            $key = \OPNsense\PolicyProxy\Listeners::nodeKey($node);
            $result[$key] = $node->http_port . '|' . $node->https_port . '|' . $node->owner;
        }
        ksort($result);
        return $result;
    }

    const NOTES_FILE = '/var/run/ospolicy_inspection.json';

    /**
     * Record the compiler's security profile notes for the policy list (codes per policy uuid:
     * proxy_down, ips_pass, ips_block, shadowed_web:<uuid>, shadowed_dns:<uuid>, no_target_inet6,
     * nat_exempt_negated).
     * @param array $notes uuid => list of codes
     */
    public static function writeNotes(array $notes): void
    {
        $tmp = self::NOTES_FILE . '.tmp';
        if (@file_put_contents($tmp, json_encode(['time' => time(), 'notes' => $notes])) !== false) {
            @chmod($tmp, 0644);
            @rename($tmp, self::NOTES_FILE);
        }
    }

    /**
     * @return array uuid => list of note codes of the loaded ruleset
     */
    public static function notes(): array
    {
        $data = json_decode((string)@file_get_contents(self::NOTES_FILE), true);
        return is_array($data['notes'] ?? null) ? $data['notes'] : [];
    }

    /**
     * @return bool the proxy engine runs (its pid file names a live process)
     */
    public static function proxyRunning(): bool
    {
        $settings = json_decode((string)@file_get_contents(self::PROXY_SETTINGS), true);
        if (empty($settings['proxy'])) {
            return false;
        }
        if (!is_file(self::PROXY_PID)) {
            return false;
        }
        /* no posix extension on the firewall: pgrep -F checks the pid file names a live process */
        exec(sprintf('/bin/pgrep -F %s > /dev/null 2>&1', escapeshellarg(self::PROXY_PID)), $output, $rc);
        return $rc === 0;
    }

    /**
     * Read only lookup for the compiler.
     * @return callable fn(policy node): array|null
     *   null without profiles, else ['mode',
     *     'ips' => null | Engine::divertTarget() (action divert|pass|block|none, port, fail_mode, reason),
     *     'proxy' => null | ['key', 'http', 'https' (null: https not inspected), 'up' (bool), 'quic' (block UDP 443),
     *                        'tos' (mark of the proxy's outgoing connections, null: not inspected),
     *                        'hop' (mirror port of the decrypted traffic, null: none)],
     *     'dns' => bool]
     */
    public static function resolver(): callable
    {
        $ips = null;
        $listeners = null;
        $proxyModel = null;
        $running = null;
        return function ($policy) use (&$ips, &$listeners, &$proxyModel, &$running) {
            if (!self::hasProfiles($policy)) {
                return null;
            }
            $sel = self::selection($policy);
            $result = ['mode' => $sel['mode'], 'ips' => null, 'proxy' => null, 'dns' => $sel['dns'] !== ''];
            if ($sel['ips'] !== null) {
                if (class_exists('OPNsense\\PolicyIps\\Engine')) {
                    $ips = $ips ?? new \OPNsense\PolicyIps\PolicyIps();
                    $result['ips'] = \OPNsense\PolicyIps\Engine::divertTarget(
                        $sel['ips'][0],
                        $sel['ips'][1],
                        $ips,
                        $sel['ips'][2] ?? '',
                        $sel['ips'][3] ?? '',
                        $sel['ips'][4] ?? '',
                        $sel['ips'][5] ?? '',
                        $sel['ips'][6] ?? ''
                    );
                    /* only the non-web file signatures: the proxy's own connections are not diverted to it */
                    $result['ips']['files_only'] = $sel['mode'] === 'proxy' && $sel['ips'][0] === '' && ($sel['ips'][2] ?? '') === '';
                } else {
                    $result['ips'] = ['action' => 'none', 'port' => null, 'fail_mode' => 'open', 'reason' => 'engine'];
                }
            }
            if ($sel['proxy'] !== null && class_exists('OPNsense\\PolicyProxy\\Listeners')) {
                if ($listeners === null) {
                    $proxyModel = new \OPNsense\PolicyProxy\PolicyProxy();
                    $listeners = [];
                    foreach (\OPNsense\PolicyProxy\Listeners::rows($proxyModel) as $row) {
                        $listeners[$row['key']] = $row;
                    }
                    $running = self::proxyRunning();
                }
                $key = \OPNsense\PolicyProxy\Listeners::key(...$sel['proxy']);
                $row = $listeners[$key] ?? null;
                $deep = $row !== null && $row['mode'] === 'deep';
                $result['proxy'] = [
                    'key' => $key,
                    'http' => $row['http_port'] ?? null,
                    'https' => $row !== null && $row['inspect_https'] ? $row['https_port'] : null,
                    'up' => $row !== null && $running,
                    'quic' => $sel['proxy'][0] !== '' || $deep,
                    'tos' => $row['tos'] ?? null,
                    /* SD-WAN steering of the proxy's connections: second mark (see Listeners::rows()) */
                    'tos_plain' => $row['tos_plain'] ?? null,
                    'hop' => $row['hop_port'] ?? null,
                ];
            }
            return $result;
        };
    }
}
