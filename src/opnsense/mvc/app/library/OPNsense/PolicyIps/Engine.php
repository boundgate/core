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

namespace OPNsense\PolicyIps;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Integration point of the flow based security profiles.
 *
 * An inspection instance is an engine process running one IPS profile and / or one certificate inspection
 * profile, listening on its own divert port (8101-8899, the core IDS keeps 8000). Policies divert their
 * accepted traffic to the port of their profile pair:
 *
 *   1. when policies are saved / applied: Engine::syncInstances('policy', [['ips' => uuid, 'cert' => uuid], ...])
 *      (creates / removes instances, returns pair key => port), then Engine::apply()
 *   2. while compiling the ruleset (read only, no config writes): Engine::divertTarget($ips, $cert) returns
 *      what the policy's pass rule has to do:
 *        ['action' => 'divert', 'port' => n]   pass ... to ! (self) divert-to n keep state
 *        ['action' => 'pass',   'port' => n]   fail open instance down: the plain pass rule, uninspected
 *        ['action' => 'block',  'port' => n, 'reason' => ...]
 *                                              fail closed instance down (failed / memory / engine missing /
 *                                              starting / stopped): emit an explicit "block ... log label" rule
 *                                              in place of the pass rule, never a divert to a dead port
 *        ['action' => 'none',   'port' => null] no instance for this pair (no profile attached)
 *      Every divert rule MUST exclude the firewall itself ("to ! (self)"): GUI, SSH, DNS and the proxy are
 *      never inspected by these instances and a fail closed instance that is down must not cut management.
 *      The diverted packets are reinjected without pf tags: NAT exemptions have to match by address.
 *   3. the divert state changes when an instance stops / starts: every executable in
 *      /usr/local/etc/policy_ips/hooks.d is run, the policy integration installs one that reloads its anchor.
 * An instance may also run an Application Control profile (module PolicyAppControl, field "app"): the profile
 * set is then a triple, every method takes the application control profile as an optional last argument and
 * pairKey() keeps the two part key "ips|cert" when there is none.
 * A flow-based web filter (web filter profile of module PolicyProxy, field "webfilter") is the fourth member:
 * key "ips|cert|app|webfilter" (app may be empty), keys without a web filter stay unchanged.
 * Flow-based AntiVirus and File Filter profiles (module PolicyProxy, fields "av" / "filefilter") are the fifth and
 * sixth member: key "ips|cert|app|webfilter|av|filefilter", present when one of them is set. Proxy-based policies use
 * the same file signatures for the services the proxy does not carry (FTP, SMTP, SMB): seventh member "nonweb"
 * (instance field files_scope), the HTTP file rules are left out (the proxy's own connections and the decrypted
 * web traffic pass the same instance, the proxy already decided on them).
 * @package OPNsense\PolicyIps
 */
class Engine
{
    public const PORT_MIN = 8101;
    public const PORT_MAX = 8899;
    public const CONF_DIR = '/usr/local/etc/policy_ips';
    public const STATE_FILE = '/var/run/policy_ips/state.json';
    public const CATALOG_FILE = '/var/db/policy_ips/catalog.json';

    public static function pairKey($ips, $cert, $app = '', $wf = '', $av = '', $ff = '', $scope = '')
    {
        $files = (string)$av !== '' || (string)$ff !== '';
        $key = ((string)$ips) . '|' . ((string)$cert);
        if ((string)$app !== '' || (string)$wf !== '' || $files) {
            $key .= '|' . (string)$app;
        }
        if ((string)$wf !== '' || $files) {
            $key .= '|' . (string)$wf;
        }
        if ($files) {
            $key .= '|' . (string)$av . '|' . (string)$ff;
            if ((string)$scope !== '') {
                $key .= '|' . (string)$scope;
            }
        }
        return $key;
    }

    /**
     * @param object $node instance node
     * @return string profile set key of an instance
     */
    public static function nodeKey($node)
    {
        return self::pairKey($node->ips, $node->cert, $node->app, $node->webfilter, $node->av, $node->filefilter,
            (string)($node->files_scope ?? ''));
    }

    /**
     * @return array ['av' => uuid => true, 'filefilter' => uuid => true] AntiVirus and File Filter profiles
     *               (module PolicyProxy, empty without the module)
     */
    public static function fileProfiles()
    {
        $result = ['av' => [], 'filefilter' => []];
        if (class_exists('OPNsense\\PolicyProxy\\PolicyProxy')) {
            $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
            foreach ($proxy->antiviruses->antivirus->iterateItems() as $uuid => $node) {
                $result['av'][$uuid] = true;
            }
            foreach ($proxy->filefilters->filefilter->iterateItems() as $uuid => $node) {
                $result['filefilter'][$uuid] = true;
            }
        }
        return $result;
    }

    /**
     * @return array uuid => true of the web filter profiles (module PolicyProxy, empty without the module)
     */
    public static function webfilterProfiles()
    {
        $result = [];
        if (class_exists('OPNsense\\PolicyProxy\\PolicyProxy')) {
            foreach ((new \OPNsense\PolicyProxy\PolicyProxy())->webfilters->webfilter->iterateItems() as $uuid => $node) {
                $result[$uuid] = true;
            }
        }
        return $result;
    }

    /**
     * @return array uuid => true of the Application Control profiles (empty without the module)
     */
    public static function appProfiles()
    {
        $result = [];
        if (class_exists('OPNsense\\PolicyAppControl\\PolicyAppControl')) {
            foreach ((new \OPNsense\PolicyAppControl\PolicyAppControl())->profiles->profile->iterateItems() as $uuid => $node) {
                $result[$uuid] = true;
            }
        }
        return $result;
    }

    /**
     * instances as last generated (runtime files, cheap: used by services / cron hooks)
     * @return array list of ['port', 'title', 'ips', 'cert', 'owner', 'fail_mode', 'rules']
     */
    public static function instances()
    {
        $result = [];
        foreach (glob(self::CONF_DIR . '/i*/instance.json') ?: [] as $filename) {
            $meta = json_decode(@file_get_contents($filename), true);
            if (is_array($meta) && !empty($meta['port'])) {
                $result[] = $meta;
            }
        }
        usort($result, fn($a, $b) => $a['port'] <=> $b['port']);
        return $result;
    }

    /**
     * replace the profile pairs used by one owner, instances without owners are removed
     * @param string $owner e.g. "policy"
     * @param array $pairs list of ['ips' => uuid|'', 'cert' => uuid|'', optional 'app', 'webfilter', 'av', 'filefilter' => uuid|'']
     * @param PolicyIps|null $mdl model to change (saved when changed and no model was passed)
     * @return array pair key (Engine::pairKey) => port
     * @throws \InvalidArgumentException on unknown profiles or when no divert port is left
     */
    public static function syncInstances($owner, array $pairs, $mdl = null)
    {
        $save = $mdl === null;
        $mdl = $mdl ?? new PolicyIps();
        $owner = preg_replace('/[^a-z0-9_-]/', '', strtolower((string)$owner));
        if ($owner === '') {
            throw new \InvalidArgumentException('owner required');
        }
        $ips_ok = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $node) {
            $ips_ok[$uuid] = true;
        }
        $cert_ok = [];
        foreach ($mdl->certprofiles->profile->iterateItems() as $uuid => $node) {
            $cert_ok[$uuid] = true;
        }
        $app_ok = null;
        $wf_ok = null;
        $file_ok = null;
        $wanted = [];
        foreach ($pairs as $pair) {
            $ips = (string)($pair['ips'] ?? '');
            $cert = (string)($pair['cert'] ?? '');
            $app = (string)($pair['app'] ?? '');
            $wf = (string)($pair['webfilter'] ?? '');
            $av = (string)($pair['av'] ?? '');
            $ff = (string)($pair['filefilter'] ?? '');
            $scope = $av !== '' || $ff !== '' ? (string)($pair['files_scope'] ?? '') : '';
            if ($ips === '' && $cert === '' && $app === '' && $wf === '' && $av === '' && $ff === '') {
                continue;
            }
            if ($app !== '') {
                $app_ok = $app_ok ?? self::appProfiles();
            }
            if ($wf !== '') {
                $wf_ok = $wf_ok ?? self::webfilterProfiles();
            }
            if ($av !== '' || $ff !== '') {
                $file_ok = $file_ok ?? self::fileProfiles();
            }
            $key = self::pairKey($ips, $cert, $app, $wf, $av, $ff, $scope);
            if (($ips !== '' && empty($ips_ok[$ips])) || ($cert !== '' && empty($cert_ok[$cert])) ||
                ($app !== '' && empty($app_ok[$app])) || ($wf !== '' && empty($wf_ok[$wf])) ||
                ($av !== '' && empty($file_ok['av'][$av])) || ($ff !== '' && empty($file_ok['filefilter'][$ff]))) {
                throw new \InvalidArgumentException(sprintf('unknown profile in pair %s', $key));
            }
            $wanted[$key] = ['ips' => $ips, 'cert' => $cert, 'app' => $app, 'webfilter' => $wf, 'av' => $av, 'filefilter' => $ff,
                'files_scope' => $scope];
        }

        $changed = false;
        $result = [];
        $used_ports = [];
        $existing = [];
        foreach ($mdl->instances->instance->iterateItems() as $uuid => $node) {
            $key = self::nodeKey($node);
            $owners = array_filter(explode(',', (string)$node->owner));
            $has = in_array($owner, $owners, true);
            if (isset($wanted[$key]) && !$has) {
                $owners[] = $owner;
            } elseif (!isset($wanted[$key]) && $has) {
                $owners = array_diff($owners, [$owner]);
            }
            if (count($owners) == 0) {
                $mdl->instances->instance->del($uuid);
                $changed = true;
                continue;
            }
            sort($owners);
            if (implode(',', $owners) !== (string)$node->owner) {
                $node->owner = implode(',', $owners);
                $changed = true;
            }
            $existing[$key] = (int)(string)$node->port;
            $used_ports[(int)(string)$node->port] = true;
        }
        foreach ($wanted as $key => $pair) {
            if (isset($existing[$key])) {
                $result[$key] = $existing[$key];
                continue;
            }
            $port = self::PORT_MIN;
            while (isset($used_ports[$port]) && $port <= self::PORT_MAX) {
                $port++;
            }
            if ($port > self::PORT_MAX) {
                throw new \InvalidArgumentException('no free divert port left');
            }
            $used_ports[$port] = true;
            $mdl->instances->instance->Add()->setNodes([
                'ips' => $pair['ips'], 'cert' => $pair['cert'], 'app' => $pair['app'], 'webfilter' => $pair['webfilter'],
                'av' => $pair['av'], 'filefilter' => $pair['filefilter'], 'files_scope' => $pair['files_scope'],
                'port' => (string)$port,
                'owner' => $owner,
            ]);
            $result[$key] = $port;
            $changed = true;
        }
        if ($changed && $save) {
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
        }
        return $result;
    }

    /**
     * @return int|null configured port of a profile pair (no state check)
     */
    public static function portFor($ips, $cert, $mdl = null, $app = '', $wf = '', $av = '', $ff = '', $scope = '')
    {
        $mdl = $mdl ?? new PolicyIps();
        $key = self::pairKey($ips, $cert, $app, $wf, $av, $ff, $scope);
        foreach ($mdl->instances->instance->iterateItems() as $node) {
            if (self::nodeKey($node) === $key) {
                return (int)(string)$node->port;
            }
        }
        return null;
    }

    public const ENGINE = '/usr/local/bin/suricata';

    /**
     * what a policy using this profile pair has to compile (see the class description)
     * @return array ['action' => divert|pass|block|none, 'port' => int|null, 'fail_mode' => open|closed,
     *               'reason' => null|starting|down|stopped|start|memory|engine]
     */
    public static function divertTarget($ips, $cert, $mdl = null, $app = '', $wf = '', $av = '', $ff = '', $scope = '')
    {
        $mdl = $mdl ?? new PolicyIps();
        $port = self::portFor($ips, $cert, $mdl, $app, $wf, $av, $ff, $scope);
        if ($port === null) {
            return ['action' => 'none', 'port' => null, 'fail_mode' => 'open', 'reason' => null];
        }
        $fail_mode = self::failMode($mdl, $ips, $cert);
        $down = $fail_mode == 'closed' ? 'block' : 'pass';
        if (!is_executable(self::ENGINE)) {
            return ['action' => $down, 'port' => $port, 'fail_mode' => $fail_mode, 'reason' => 'engine'];
        }
        $state = json_decode(@file_get_contents(self::STATE_FILE) ?: '{}', true) ?: [];
        $entry = $state[(string)$port] ?? null;
        if (!is_array($entry)) {
            /* not started yet (boot, apply pending) */
            return ['action' => $down, 'port' => $port, 'fail_mode' => $fail_mode, 'reason' => 'starting'];
        }
        if (!empty($entry['divert'])) {
            return ['action' => 'divert', 'port' => $port, 'fail_mode' => $fail_mode, 'reason' => null];
        }
        return ['action' => $down, 'port' => $port, 'fail_mode' => $fail_mode, 'reason' => $entry['reason'] ?? 'down'];
    }

    /**
     * @deprecated use divertTarget(): port for "divert-to" when the instance is ready, otherwise null
     * (null does not mean "pass" for a fail closed instance: check divertTarget()['action'])
     */
    public static function divertPort($ips, $cert, $mdl = null)
    {
        $target = self::divertTarget($ips, $cert, $mdl);
        return $target['action'] == 'divert' ? $target['port'] : null;
    }

    /**
     * an instance is fail closed when one of its profiles is
     */
    public static function failMode($mdl, $ips, $cert)
    {
        foreach ([['profiles', $ips], ['certprofiles', $cert]] as [$section, $uuid]) {
            if ((string)$uuid !== '') {
                $node = $mdl->getNodeByReference("{$section}.profile.{$uuid}");
                if ($node !== null && (string)$node->fail_mode == 'closed') {
                    return 'closed';
                }
            }
        }
        return 'open';
    }

    /**
     * write the runtime configuration and (re)start / stop instances, returns immediately
     * (instances start in the background, see status())
     */
    public static function apply()
    {
        $response = trim((new Backend())->configdRun('policy_ips apply'));
        $data = json_decode($response, true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => $response];
    }

    /**
     * @return array port => [state (running|starting|stopped|failed|memory), pid, rss_kb, rules, divert, ...]
     */
    public static function status()
    {
        $data = json_decode((new Backend())->configdRun('policy_ips status'), true);
        return is_array($data) ? $data : [];
    }

    /**
     * profiles for the policy editor
     * @return array ['ips' => [[value, label, description, fail_mode]], 'cert' => [...]]
     */
    public static function profileOptions($mdl = null)
    {
        $mdl = $mdl ?? new PolicyIps();
        $result = ['ips' => [], 'cert' => []];
        foreach (['ips' => 'profiles', 'cert' => 'certprofiles'] as $key => $section) {
            foreach ($mdl->$section->profile->iterateItems() as $uuid => $node) {
                $result[$key][] = [
                    'value' => $uuid,
                    'label' => (string)$node->name,
                    'description' => (string)$node->description,
                    'fail_mode' => (string)$node->fail_mode,
                ];
            }
            usort($result[$key], fn($a, $b) => strcasecmp($a['label'], $b['label']));
        }
        return $result;
    }

    /**
     * @return array owners of the instances using a profile (empty: not in use)
     */
    public static function usedBy($uuid, $mdl = null)
    {
        $mdl = $mdl ?? new PolicyIps();
        $owners = [];
        foreach ($mdl->instances->instance->iterateItems() as $node) {
            if ((string)$node->ips === (string)$uuid || (string)$node->cert === (string)$uuid ||
                (string)$node->app === (string)$uuid || (string)$node->webfilter === (string)$uuid ||
                (string)$node->av === (string)$uuid || (string)$node->filefilter === (string)$uuid) {
                $owners = array_merge($owners, explode(',', (string)$node->owner));
            }
        }
        return array_values(array_unique(array_filter($owners)));
    }

    /**
     * @return array category catalogue of the downloaded signature sources
     */
    public static function catalog()
    {
        $data = json_decode(@file_get_contents(self::CATALOG_FILE) ?: '', true);
        return is_array($data) ? $data : ['updated' => 0, 'version' => '', 'errors' => [], 'categories' => []];
    }
}
