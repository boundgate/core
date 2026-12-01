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

namespace OPNsense\PolicySecurity;

/**
 * Engine components the security profile types need (see Compatibility::types() "requires").
 *
 * A component is available when the module of this plugin that manages it is installed and its package
 * (binary) is present. An engine module may report its own status through its provider class
 * (OPNsense\<Module>\SecurityProfiles::status(), see SecurityProfilesProvider), which then replaces the
 * package check for the components it reports (e.g. "installed but the service is not configured").
 *
 * Labels and reasons never name the engine software, only the function ("IPS", "web proxy").
 * @package OPNsense\PolicySecurity
 */
class Engines
{
    /** @var array|null status cache for this request */
    private static $cache = null;

    /**
     * planned: never available in this release; pending: unavailable (shown as planned) until the module's
     * provider reports it available.
     * @return array component => [label, module, binaries, package, planned, pending]
     */
    public static function components()
    {
        return [
            'ips' => [
                'label' => gettext('IPS engine'),
                'module' => 'PolicyIps',
                'binaries' => ['/usr/local/bin/suricata'],
                'package' => 'suricata',
            ],
            'proxy' => [
                'label' => gettext('Web proxy'),
                'module' => 'PolicyProxy',
                'binaries' => ['/usr/local/sbin/squid'],
                'package' => 'squid',
            ],
            'antivirus' => [
                'label' => gettext('Virus scanner'),
                'module' => 'PolicyProxy',
                'binaries' => ['/usr/local/sbin/clamd', '/usr/local/bin/c-icap'],
                'package' => 'clamav c-icap c-icap-modules',
            ],
            'webfilter' => [
                'label' => gettext('Web Filter profiles'),
                'module' => 'PolicyProxy',
                'binaries' => [],
                'package' => '',
            ],
            'webfilter_flow' => [
                /*
                 * web filtering inside the IPS instances of flow-based policies (PolicyIps webfilter.py): only
                 * available while the IPS module reports it (SecurityProfiles::status() key "webfilter_flow"),
                 * otherwise flow-based policies can not carry a web filter profile
                 */
                'label' => gettext('Flow-based web filter'),
                'module' => 'PolicyIps',
                'binaries' => [],
                'package' => '',
                'pending' => true,
            ],
            'av_flow' => [
                /* malware hashes / file extraction inside the IPS instances of flow-based policies (PolicyIps reports it) */
                'label' => gettext('Flow-based AntiVirus'),
                'module' => 'PolicyIps',
                'binaries' => [],
                'package' => '',
                'pending' => true,
            ],
            'filefilter' => [
                /* File Filter profiles and the proxy's file filter service (scripts/policy_proxy/filefilter.py) */
                'label' => gettext('File Filter profiles'),
                'module' => 'PolicyProxy',
                'binaries' => [],
                'package' => '',
            ],
            'filefilter_flow' => [
                'label' => gettext('Flow-based File Filter'),
                'module' => 'PolicyIps',
                'binaries' => [],
                'package' => '',
                'pending' => true,
            ],
            'dns' => [
                'label' => gettext('DNS resolver'),
                'module' => 'PolicyDns',
                'binaries' => ['/usr/local/sbin/unbound'],
                'package' => 'unbound',
            ],
            'appcontrol' => [
                /* application signatures inside the IPS instances (module PolicyAppControl reports the status) */
                'label' => gettext('Application Control'),
                'module' => 'PolicyAppControl',
                'binaries' => ['/usr/local/bin/suricata'],
                'package' => 'suricata',
            ],
            'geoip' => [
                /* pf country tables from the GeoIP database (module PolicyGeo reports whether it is loaded) */
                'label' => gettext('Geo Blocking'),
                'module' => 'PolicyGeo',
                'binaries' => [],
                'package' => '',
            ],
        ];
    }

    /**
     * Is a module of this plugin installed (its controllers or models directory exists)?
     * @param string $module e.g. PolicyIps
     * @return bool
     */
    public static function moduleInstalled($module)
    {
        if ($module === '' || !preg_match('/^[A-Za-z0-9]+$/', $module)) {
            return false;
        }
        $app = dirname(__DIR__, 3); /* .../mvc/app/library/OPNsense/PolicySecurity -> .../mvc/app */
        return is_dir("{$app}/controllers/OPNsense/{$module}") || is_dir("{$app}/models/OPNsense/{$module}");
    }

    /**
     * A GUI page URL if its page controller is installed, else '' (engine modules may ship their API before
     * their pages, a link must never lead to a 404).
     * @param string $url /ui/<module>/<controller>[/...], e.g. /ui/policy_ips/ips
     * @return string
     */
    public static function uiPage($url)
    {
        if (!preg_match('#^/ui/([a-z0-9_]+)/([a-z0-9_]+)#', (string)$url, $m)) {
            return '';
        }
        $camel = fn($s) => str_replace(' ', '', ucwords(str_replace('_', ' ', $s)));
        $app = dirname(__DIR__, 3);
        if (is_file("{$app}/controllers/OPNsense/{$camel($m[1])}/{$camel($m[2])}Controller.php")) {
            return $url;
        }
        /* the router ignores case: policy_appcontrol is PolicyAppControl */
        $want = strtolower("{$camel($m[1])}/{$camel($m[2])}Controller.php");
        foreach (glob("{$app}/controllers/OPNsense/*/*Controller.php") ?: [] as $file) {
            if (strtolower(basename(dirname($file)) . '/' . basename($file)) === $want) {
                return $url;
            }
        }
        return '';
    }

    /**
     * Pure status computation from facts, for unit tests and status().
     * @param array $modules module => installed (bool)
     * @param array $files binary path => present (bool)
     * @param array $reported component => status array reported by engine providers
     * @return array component => [label, available, reason, install, package, planned]
     */
    public static function evaluate(array $modules, array $files, array $reported = [])
    {
        $result = [];
        foreach (self::components() as $id => $def) {
            $entry = [
                'label' => $def['label'],
                'available' => true,
                'reason' => '',
                'install' => '',
                'package' => $def['package'],
                'planned' => !empty($def['planned']),
            ];
            if (!empty($def['planned'])) {
                $entry['available'] = false;
                $entry['reason'] = sprintf(gettext('%s is not part of this installation.'), $def['label']);
            } elseif (!empty($def['pending']) && empty($reported[$id]['available'])) {
                /* needs an explicit report of the module, a missing or negative report keeps it planned */
                $entry['available'] = false;
                $entry['planned'] = true;
                $entry['reason'] = sprintf(gettext('%s is not available: the inspection engine does not provide it.'), $def['label']);
                $result[$id] = $entry;
                continue;
            } elseif (empty($modules[$def['module']])) {
                $entry['available'] = false;
                $entry['reason'] = sprintf(gettext('%s: this part of the product is not installed.'), $def['label']);
            } else {
                foreach ($def['binaries'] as $binary) {
                    if (empty($files[$binary])) {
                        $entry['available'] = false;
                        $entry['reason'] = sprintf(
                            gettext('%s is not installed (required packages: %s).'),
                            $def['label'],
                            $def['package']
                        );
                        $entry['install'] = $def['package'];
                        break;
                    }
                }
            }
            if (isset($reported[$id]) && is_array($reported[$id])) {
                /* the engine module knows best, e.g. service missing or not configured */
                $rep = $reported[$id];
                if (isset($rep['available'])) {
                    $entry['available'] = (bool)$rep['available'] && empty($def['planned']);
                    $entry['reason'] = $entry['available'] ? '' : (string)($rep['reason'] ?? $entry['reason']);
                    $entry['install'] = $entry['available'] ? '' : (string)($rep['install'] ?? $entry['install']);
                }
                foreach (['running', 'memory'] as $key) {
                    if (isset($rep[$key])) {
                        $entry[$key] = $rep[$key];
                    }
                }
            }
            $result[$id] = $entry;
        }
        return $result;
    }

    /**
     * Runtime figures (running, memory) of the engine instances, asks the services (configd): only for
     * status pages, never for validation or lists.
     * @param array $only components to ask for
     * @return array component => ['running' => bool, 'memory' => bytes]
     */
    public static function runtime(array $only = ['ips'])
    {
        $result = [];
        $class = 'OPNsense\\PolicyIps\\Engine';
        try {
            if (in_array('ips', $only, true) && class_exists($class) && method_exists($class, 'status')) {
                $ports = $class::status();
                if (is_array($ports) && !empty($ports)) {
                    $rss = 0;
                    $running = false;
                    foreach ($ports as $port) {
                        $rss += is_array($port) ? (int)($port['rss_kb'] ?? 0) : 0;
                        $running = $running || (is_array($port) && ($port['state'] ?? '') === 'running');
                    }
                    $result['ips'] = ['running' => $running, 'memory' => $rss * 1024];
                }
            }
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, 'policy_security: IPS status failed: ' . $e->getMessage());
        }
        return $result;
    }

    /**
     * Live status of every component on this box.
     * @param bool $refresh ignore the per request cache
     * @param bool $runtime include running / memory of the engine instances (see runtime())
     * @return array see evaluate()
     */
    public static function status($refresh = false, $runtime = false)
    {
        if (self::$cache !== null && !$refresh && !$runtime) {
            return self::$cache;
        }
        $modules = [];
        $files = [];
        foreach (self::components() as $def) {
            if ($def['module'] !== '') {
                $modules[$def['module']] = self::moduleInstalled($def['module']);
            }
            foreach ($def['binaries'] as $binary) {
                $files[$binary] = is_file($binary);
            }
        }
        $reported = [];
        foreach (array_keys(array_filter($modules)) as $module) {
            $status = Profiles::providerCall($module, 'status', []);
            if (is_array($status)) {
                $reported = array_merge($reported, $status);
            }
        }
        if ($runtime) {
            /* only for components whose provider does not report runtime figures itself */
            $missing = array_filter(array_keys(self::components()), fn($id) => !isset($reported[$id]['memory']));
            if (!empty($missing)) {
                foreach (self::runtime($missing) as $id => $figures) {
                    $reported[$id] = array_merge($reported[$id] ?? [], $figures);
                }
            }
            return self::evaluate($modules, $files, $reported);
        }
        self::$cache = self::evaluate($modules, $files, $reported);
        return self::$cache;
    }
}
