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

namespace OPNsense\PolicyProxy;

use OPNsense\Core\Config;

/**
 * Renders the configuration of the inspection engines from the model:
 *   squid.conf      proxy, one intercept http port + ssl-bump https port per listener (loopback only)
 *   profiles.json   web filter / SSL exemption settings per listener port for urlcheck.py
 *   c-icap.conf, clamd.conf, freshclam.conf   antivirus (only started when enabled)
 *   ipshop.json     inspection hop service (scripts/policy_proxy/ipshop.py, IPS listeners with deep inspection)
 *   filefilter.json file filter service (scripts/policy_proxy/filefilter.py, ICAP, listeners with a File Filter)
 *   ca/<refid>.pem  CA certificate and key used to sign generated host certificates
 * All files live in ETC, they are written by scripts/policy_proxy/setup.php (configd, as root).
 * @package OPNsense\PolicyProxy
 */
class ProxyConfig
{
    public const ETC = '/usr/local/etc/ospolicy_proxy';
    public const RUN = '/var/run/ospolicy_proxy';
    public const LOG = '/var/log/ospolicy_proxy';
    public const DB = '/var/db/ospolicy_proxy';
    public const SCRIPTS = '/usr/local/opnsense/scripts/policy_proxy';
    public const ICAP_PORT = 1345;
    /*
     * clamd over TCP (loopback): c-icap passes the path of its spool file (clamd runs as c_icap to read it),
     * the unix socket mode (file descriptor passing) fails on FreeBSD ("No file descriptor received")
     */
    public const CLAMD_PORT = 3311;
    public const PLACEHOLDER = 'placeholder';
    /*
     * IPS and Application Control on proxied traffic (listeners with an IPS profile or used by policies with an
     * Application Control profile, see Listeners):
     *  - outgoing connections of the proxy carry the listener's DSCP mark (tcp_outgoing_tos), the policy anchor
     *    diverts them to the inspection instance by mark and user ("squid") and clears the mark,
     *  - the HTTP requests (REQMOD) and responses (RESPMOD), decrypted HTTPS with deep inspection and plain HTTP,
     *    are handed to the inspection hop service over ICAP, which replays them as plain HTTP from HOP_CLIENT to HOP_SINK:<hop port> on the
     *    internal loopback HOP_IF (pf skips lo0, so the hop needs an interface of its own; never assigned, no
     *    checksum offload, addresses only reachable locally) and answers with a block page when the IPS
     *    instance drops it (naming the application when an Application Control signature blocked it). The anchor
     *    diverts the hop port to the listener's inspection instance.
     */
    public const HOP_IF = 'ospx0';
    public const HOP_CLIENT = '127.0.0.3';
    public const HOP_SINK = '127.0.0.4';
    public const HOP_ICAP_PORT = 1346;
    /* File Filter (scripts/policy_proxy/filefilter.py): REQMOD (uploads) + RESPMOD (downloads) per listener */
    public const FF_ICAP_PORT = 1348;
    /* seconds the replay may take before a stalled hop counts as dropped by the IPS */
    public const HOP_TIMEOUT = 4;
    public const PROXY_USER = 'squid';
    /*
     * Warning / Authenticate / quota of the web filter (urlcheck.py "user" helper, never cached): the warning page
     * posts to PORTAL_PATH/proceed on the warned host (answered by the helper), the login page to
     * PORTAL_PATH/login, which the proxy forwards to the portal service (scripts/policy_proxy/portal.py, root, it
     * checks the credentials) on 127.0.0.1:PORTAL_PORT. Client state: ospx_state.py (STATE).
     */
    public const PORTAL_PATH = '/__ospolicy__/';
    public const PORTAL_PORT = 1347;
    public const STATE = self::DB . '/state';
    /* pages selected by the tag of the user helper's answer (deny_info) */
    public const USER_PAGES = [
        'ospx_warn' => 'ERR_OSPOLICY_WARN',
        'ospx_auth' => 'ERR_OSPOLICY_AUTH',
        'ospx_quota' => 'ERR_OSPOLICY_QUOTA',
        'ospx_bad' => 'ERR_OSPOLICY_INVALID',
        /* blocked category with Override: sign-in (groups) or password form */
        'ospx_ovr' => 'ERR_OSPOLICY_OVERRIDE',
        'ospx_ovp' => 'ERR_OSPOLICY_OVERRIDE_PW',
        /* after a valid Proceed: back to the warned URL (squid 7 refuses a redirect deny_info without a literal URL) */
        'ospx_go' => 'ERR_OSPOLICY_PROCEED',
    ];
    public const PAGES = [
        'ERR_OSPOLICY_BLOCK', 'ERR_OSPOLICY_WARN', 'ERR_OSPOLICY_AUTH', 'ERR_OSPOLICY_QUOTA', 'ERR_OSPOLICY_INVALID',
        'ERR_OSPOLICY_PROCEED', 'ERR_OSPOLICY_OVERRIDE', 'ERR_OSPOLICY_OVERRIDE_PW',
        /* replaces the stock page: an ICAP service (file filter, antivirus, inspection hop) is down and fails closed */
        'ERR_ICAP_FAILURE',
    ];

    /**
     * @param PolicyProxy $mdl
     * @return array {files: [path => [content, mode, owner]], listeners: rows, warnings: [], av: bool, proxy: bool}
     */
    public static function render(PolicyProxy $mdl): array
    {
        $listeners = Listeners::rows($mdl);
        $warnings = [];
        $files = [];
        $cas = [];
        $plugin_ca = InspectionCa::current($mdl);
        $labels = Catalog::labels();
        $av_engine = !empty((string)$mdl->general->av_engine);

        $profiles = ['labels' => $labels, 'listeners' => []];
        $policies = self::policyNames();
        $portal = [];
        foreach ($listeners as &$listener) {
            $listener['user'] = false;
            $listener['auth'] = false;
            $listener['override'] = false;
            $listener['safe'] = false;
            $listener['effective_mode'] = $listener['mode'];
            $listener['cert'] = '';
            if ($listener['mode'] !== 'none') {
                $ssl = $mdl->getNodeByReference('sslprofiles.ssl.' . $listener['ssl']);
                $ca = InspectionCa::byRef((string)$ssl->ca !== '' ? (string)$ssl->ca : (string)$mdl->general->ca);
                if ($ca !== null && $ca['usable']) {
                    $cas[$ca['refid']] = $ca;
                    $listener['cert'] = $ca['refid'];
                } else {
                    /* the https port needs a certificate even when nothing gets decrypted */
                    $listener['cert'] = self::PLACEHOLDER;
                    if ($listener['mode'] === 'deep') {
                        $listener['effective_mode'] = 'certificate';
                        $warnings[] = sprintf(
                            'SSL/SSH inspection profile "%s": no CA certificate, decryption is disabled (certificate inspection only)',
                            $listener['ssl_name']
                        );
                    }
                }
            }
            if ($listener['av'] && !$av_engine) {
                $warnings[] = sprintf(
                    'AntiVirus profile "%s" is in use but the antivirus engine is disabled',
                    $listener['antivirus_name']
                );
            }
            $entry = ['uuid' => $listener['uuid'], 'webfilter' => null, 'ssl' => null];
            $wf = $mdl->getNodeByReference('webfilters.webfilter.' . $listener['webfilter']);
            if ($wf !== null) {
                $quota = [];
                foreach (PolicyProxy::parseQuota((string)$wf->quota) as $cat => $minutes) {
                    $quota[$cat] = $minutes * 60;
                }
                $entry['webfilter'] = [
                    'uuid' => $listener['webfilter'],
                    'name' => (string)$wf->name,
                    'policies' => implode(', ', $policies[$listener['key']] ?? []),
                    'block' => Catalog::split((string)$wf->block_categories),
                    'monitor' => Catalog::split((string)$wf->monitor_categories),
                    'warning' => Catalog::split((string)$wf->warning_categories),
                    'authenticate' => Catalog::split((string)$wf->auth_categories),
                    'warn_duration' => max(1, PolicyProxy::durationSeconds((string)$wf->warn_duration)),
                    'warning_prompt' => (string)$wf->warning_prompt,
                    /* category => groups allowed to sign in (shown on the authentication page) */
                    'auth_groups' => (object)array_intersect_key(
                        PolicyProxy::parseAuthGroups((string)$wf->auth_category_groups),
                        array_flip(Catalog::split((string)$wf->auth_categories))
                    ),
                    'quota' => (object)$quota,
                    'urls' => PolicyProxy::parseUrlFilter((string)$wf->url_filter),
                    'safe_search' => (string)$wf->safe_search === '1',
                    'youtube' => (string)$wf->youtube_restrict,
                    /* no password hash here (profiles.json is world readable), the portal has it */
                    'override' => (string)$wf->override === '1' ? [
                        'auth' => (string)$wf->override_auth,
                        'scope' => (string)$wf->override_auth === 'password' ? 'ip' : (string)$wf->override_scope,
                        'target' => (string)$wf->override_target,
                        'duration' => max(60, PolicyProxy::durationSeconds((string)$wf->override_duration)),
                    ] : null,
                ];
                $listener['override'] = $entry['webfilter']['override'] !== null;
                $listener['auth'] = !empty($entry['webfilter']['authenticate']);
                $listener['user'] = $listener['auth'] || $listener['override'] || !empty($entry['webfilter']['warning']) || !empty($quota);
                $listener['safe'] = $entry['webfilter']['safe_search'] || $entry['webfilter']['youtube'] !== 'off';
                if ($listener['auth'] || $listener['override']) {
                    $portal[$listener['webfilter']] = [
                        'groups' => $entry['webfilter']['auth_groups'],
                        'duration' => $entry['webfilter']['warn_duration'],
                        'warning_prompt' => $entry['webfilter']['warning_prompt'],
                        'override' => $listener['override'] ? $entry['webfilter']['override'] + [
                            'groups' => array_values(array_filter(array_map('trim', explode(',', (string)$wf->override_groups)))),
                            'hash' => (string)$wf->override_password,
                        ] : null,
                    ];
                }
            }
            $ssl = $mdl->getNodeByReference('sslprofiles.ssl.' . $listener['ssl']);
            if ($ssl !== null && $listener['effective_mode'] === 'deep') {
                $entry['ssl'] = [
                    'name' => (string)$ssl->name,
                    'exempt_categories' => Catalog::split((string)$ssl->exempt_categories),
                    'exempt_hosts' => Catalog::split((string)$ssl->exempt_hosts),
                ];
            }
            $profiles['listeners'][(string)$listener['http_port']] = $entry;
            $profiles['listeners'][(string)$listener['https_port']] = $entry;
        }
        unset($listener);

        $proxy = !empty((string)$mdl->general->enabled) && !empty($listeners);
        $av = $proxy && $av_engine && !empty(array_filter($listeners, fn($l) => $l['av']));
        /* the virus scanner also serves flow-based AntiVirus profiles that scan extracted files (detect only) */
        $clamd = $av || ($av_engine && self::flowScanWanted($mdl));

        /* file filter service: listeners with a File Filter profile */
        $ffs = [];
        foreach ($listeners as $listener) {
            if (!$proxy || empty($listener['ff'])) {
                continue;
            }
            $ff = $mdl->getNodeByReference('filefilters.filefilter.' . $listener['filefilter']);
            $ffs[(string)$listener['http_port']] = [
                'uuid' => $listener['filefilter'],
                'name' => (string)$ff->name,
                'log_all' => (string)$ff->log_all === '1',
                'policies' => implode(', ', $policies[$listener['key']] ?? []),
                'rules' => PolicyProxy::parseFileRules((string)$ff->rules),
            ];
        }
        $files[self::ETC . '/filefilter.json'] = [json_encode([
            'icap_port' => self::FF_ICAP_PORT,
            'log' => self::LOG . '/filefilter.log',
            'listeners' => (object)$ffs,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0644, 'root:wheel'];

        /*
         * inspection hop: listeners with IPS or Application Control, every HTTP transaction (decrypted HTTPS with deep
         * inspection, plain HTTP always) is replayed through the policy's inspection instance. The hop service names
         * the application on its block page (the verdict itself is the instance's).
         */
        $hops = [];
        foreach ($listeners as &$listener) {
            $listener['hop'] = $proxy && $listener['hop_port'] !== null;
            $listener['ips_fail'] = self::ipsFailMode($listener['ips']);
            if ($listener['hop']) {
                $hops[(string)$listener['hop_port']] = [
                    'listener' => $listener['http_port'],
                    'ips' => $listener['ips'],
                    'fail' => $listener['ips_fail'],
                    'policies' => implode(', ', $policies[$listener['key']] ?? []),
                    'app' => self::appProfile($listener['app'] ?? ''),
                ];
            }
        }
        unset($listener);
        $files[self::ETC . '/ipshop.json'] = [json_encode([
            'client' => self::HOP_CLIENT,
            'sink' => self::HOP_SINK,
            'interface' => self::HOP_IF,
            'icap_port' => self::HOP_ICAP_PORT,
            'timeout' => self::HOP_TIMEOUT,
            'log' => self::LOG . '/ipshop.log',
            'hops' => (object)$hops,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0644, 'root:wheel'];

        $files[self::ETC . '/squid.conf'] = [self::squidConf($mdl, $listeners, $av), 0644, 'root:wheel'];
        $portal_on = $proxy && !empty($portal);
        $files[self::ETC . '/portal.json'] = [json_encode([
            'port' => self::PORTAL_PORT,
            'path' => self::PORTAL_PATH,
            'profiles' => (object)$portal,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0600, 'root:wheel'];
        $profiles['listeners'] = (object)$profiles['listeners'];
        $files[self::ETC . '/profiles.json'] = [json_encode($profiles, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0644, 'root:wheel'];
        $files[self::ETC . '/settings.json'] = [json_encode([
            'categories_url' => (string)$mdl->general->categories_url,
            'categories_update' => (string)$mdl->general->categories_update,
            'proxy' => $proxy,
            'av' => $av,
            'clamd' => $clamd,
            'filefilter' => !empty($ffs),
            'ipshop' => !empty($hops),
            'portal' => $portal_on,
            'cas' => array_keys($cas),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0644, 'root:wheel'];
        $max = (int)(string)$mdl->general->av_max_size;
        $files[self::ETC . '/c-icap.conf'] = [self::icapConf($max), 0644, 'root:wheel'];
        $files[self::ETC . '/clamd.conf'] = [self::clamdConf($max), 0644, 'root:wheel'];
        $files[self::ETC . '/freshclam.conf'] = [self::freshclamConf(), 0644, 'root:wheel'];
        foreach ($cas as $refid => $ca) {
            $files[self::ETC . "/ca/{$refid}.pem"] = [trim($ca['crt']) . "\n" . trim($ca['prv']) . "\n", 0640, 'root:squid'];
        }

        return ['files' => $files, 'listeners' => $listeners, 'warnings' => $warnings, 'proxy' => $proxy, 'av' => $av];
    }

    /**
     * Flow-based AntiVirus profiles with "scan extracted files" in use (inspection instances of module PolicyIps):
     * they hand the stored files to the virus scanner of this module.
     * @param PolicyProxy $mdl
     * @param array|null $sets profile sets (Policy\Inspection::wanted() "ips": [ips, cert, app, wf, av, ff]) instead
     *                         of the configured instances (the policy integration asks before saving them)
     * @return bool
     */
    public static function flowScanWanted(PolicyProxy $mdl, ?array $sets = null): bool
    {
        $used = [];
        if ($sets !== null) {
            foreach ($sets as $set) {
                if (($set[4] ?? '') !== '') {
                    $used[$set[4]] = true;
                }
            }
        } elseif (class_exists('OPNsense\\PolicyIps\\PolicyIps')) {
            try {
                foreach ((new \OPNsense\PolicyIps\PolicyIps())->instances->instance->iterateItems() as $node) {
                    if (isset($node->av) && (string)$node->av !== '') {
                        $used[(string)$node->av] = true;
                    }
                }
            } catch (\Throwable $e) {
                return false;
            }
        }
        if (empty((string)$mdl->general->av_engine)) {
            return false;
        }
        foreach (array_keys($used) as $uuid) {
            $av = $mdl->getNodeByReference('antiviruses.antivirus.' . $uuid);
            if ($av !== null && (string)$av->enabled === '1' && (string)$av->flow_scan === '1') {
                return true;
            }
        }
        return false;
    }

    /**
     * @return bool the last rendered configuration runs the virus scanner (settings.json "clamd")
     */
    public static function flowScanRunning(): bool
    {
        $settings = json_decode((string)@file_get_contents(self::ETC . '/settings.json'), true);
        return !empty($settings['clamd']);
    }

    /**
     * @return array listener key => names of the enabled policies using that profile combination (shown on the
     *               warning page), empty without the policy module
     */
    private static function policyNames(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\Policy\\Policy') || !class_exists('OPNsense\\Policy\\Inspection')) {
            return $result;
        }
        try {
            $mdl = new \OPNsense\Policy\Policy();
            foreach ($mdl->policies->policy->iterateItems() as $policy) {
                if (empty((string)$policy->enabled)) {
                    continue;
                }
                $sel = \OPNsense\Policy\Inspection::selection($policy);
                if ($sel['proxy'] === null) {
                    continue;
                }
                $key = Listeners::key(...$sel['proxy']);
                $name = trim((string)$policy->name) !== '' ? (string)$policy->name : '#' . (string)$policy->sequence;
                $result[$key][] = $name;
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $result;
    }

    /**
     * Safe search of the web filter profiles (decrypted HTTPS and plain HTTP): search URLs of Google, Bing,
     * DuckDuckGo and Yandex get their safe search parameter (urlcheck.py "rewrite" url helper, transparent to the
     * client), YouTube requests the YouTube-Restrict header (Google's documented network setting).
     * @return string squid.conf lines
     */
    private static function safeSearchConf(PolicyProxy $mdl, array $listeners): string
    {
        $search = [];
        $youtube = ['strict' => [], 'moderate' => []];
        foreach ($listeners as $l) {
            $wf = $l['webfilter'] !== '' ? $mdl->getNodeByReference('webfilters.webfilter.' . $l['webfilter']) : null;
            if ($wf === null) {
                continue;
            }
            if ((string)$wf->safe_search === '1') {
                $search[] = "ospx_l{$l['http_port']}";
            }
            if (isset($youtube[(string)$wf->youtube_restrict])) {
                $youtube[(string)$wf->youtube_restrict][] = "ospx_l{$l['http_port']}";
            }
        }
        $conf = '';
        if (!empty($search)) {
            $scripts = self::SCRIPTS;
            $conf .= "# safe search of the web filter profiles\n";
            $conf .= "acl ospx_ss_connect method CONNECT\n";
            $conf .= "acl ospx_ss_hosts dstdom_regex -i (^|\\.)(google\\.[a-z]{2,3}(\\.[a-z]{2})?|bing\\.com|duckduckgo\\.com|yandex\\.[a-z]{2,3}(\\.[a-z]{2})?)\$\n";
            $conf .= "url_rewrite_program {$scripts}/urlcheck.py rewrite\n";
            $conf .= "url_rewrite_children 4 startup=1 idle=1 concurrency=32\n";
            $conf .= "url_rewrite_bypass off\n";
            foreach ($search as $acl) {
                $conf .= "url_rewrite_access allow {$acl} ospx_ss_hosts !ospx_ss_connect\n";
            }
            $conf .= "url_rewrite_access deny all\n";
        }
        if (!empty($youtube['strict']) || !empty($youtube['moderate'])) {
            $conf .= "acl ospx_yt dstdomain .youtube.com .youtube-nocookie.com youtubei.googleapis.com youtube.googleapis.com\n";
            foreach ($youtube as $level => $acls) {
                foreach ($acls as $acl) {
                    $conf .= "request_header_access YouTube-Restrict deny {$acl} ospx_yt\n";
                    $conf .= "request_header_add YouTube-Restrict " . ucfirst($level) . " {$acl} ospx_yt\n";
                }
            }
        }
        return $conf !== '' ? $conf . "\n" : '';
    }

    /**
     * @return bool content inspection services (file filter, antivirus) block the transfers while they are down
     */
    public static function failClosed(PolicyProxy $mdl): bool
    {
        return (string)$mdl->general->fail_closed !== '0';
    }

    /**
     * @return bool the file filter can decode brotli (python module or the library of package brotli, filetypes.py)
     */
    private static function brotliDecoder(): bool
    {
        return is_file('/usr/local/lib/libbrotlidec.so.1') || !empty(glob('/usr/local/lib/python3*/site-packages/brotli*'));
    }

    /**
     * Application Control profile (module PolicyAppControl) for the block page of the inspection hop, the same fields
     * the inspection instance gets (PolicyIps export_config.php), null without one.
     * @return array|null
     */
    private static function appProfile(string $uuid): ?array
    {
        if ($uuid === '' || !class_exists('OPNsense\\PolicyAppControl\\PolicyAppControl')) {
            return null;
        }
        try {
            $node = (new \OPNsense\PolicyAppControl\PolicyAppControl())->getNodeByReference('profiles.profile.' . $uuid);
        } catch (\Throwable $e) {
            return null;
        }
        if ($node === null) {
            return null;
        }
        return [
            'uuid' => $uuid,
            'name' => (string)$node->name,
            'categories' => (string)$node->categories,
            'overrides' => (string)$node->overrides,
            'filters' => json_decode((string)$node->filters, true) ?: [],
        ];
    }

    /**
     * @return string open | closed: fail mode of the IPS profile (PolicyIps), open without the module
     */
    private static function ipsFailMode(string $ips): string
    {
        if ($ips === '' || !class_exists('OPNsense\\PolicyIps\\Engine') || !class_exists('OPNsense\\PolicyIps\\PolicyIps')) {
            return 'open';
        }
        try {
            return \OPNsense\PolicyIps\Engine::failMode(new \OPNsense\PolicyIps\PolicyIps(), $ips, '');
        } catch (\Throwable $e) {
            return 'open';
        }
    }

    private static function names(array $listeners, callable $filter, bool $http = true, bool $https = true): array
    {
        $result = [];
        foreach ($listeners as $l) {
            if (!$filter($l)) {
                continue;
            }
            if ($http) {
                $result[] = "ospx{$l['http_port']}";
                $result[] = "ospx{$l['http_port']}v6";
            }
            if ($https && $l['effective_mode'] !== 'none') {
                $result[] = "ospx{$l['https_port']}";
                $result[] = "ospx{$l['https_port']}v6";
            }
        }
        return $result;
    }

    public static function squidConf(PolicyProxy $mdl, array $listeners, bool $av): string
    {
        $hostname = (string)(Config::getInstance()->object()->system->hostname ?? 'firewall');
        $etc = self::ETC;
        $run = self::RUN;
        $log = self::LOG;
        $db = self::DB;
        $scripts = self::SCRIPTS;
        $mgmt = Listeners::MGMT_PORT;
        $conf = <<<CONF
# Generated by Security Profiles (proxy-based inspection), do not edit.
pid_filename {$run}/squid.pid
cache_effective_user squid
cache_effective_group proxy
visible_hostname {$hostname}
httpd_suppress_version_string on
shutdown_lifetime 2 seconds
error_directory {$etc}/errors

# memory only, no disk cache
cache deny all
cache_mem 8 MB
maximum_object_size_in_memory 512 KB
memory_pools off
client_db off
netdb_filename none
pinger_enable off
coredump_dir {$db}

forwarded_for delete
via off
# the proxy always connects to the original destination; the OPNsense build skips the Host / destination
# check, so the url helper verifies that the judged name resolves to the original destination (%>la)
host_verify_strict off

# access log, read by Log & Report (scripts/policylog/lib/sources.py parse_proxy_line(), keep the field order):
# time, duration ms, client address / port, original destination address / port (intercepted: local address),
# outgoing address / port of the proxy, status, bytes from / to the client, method, url, server name, bump mode,
# error, error detail, certificate errors, antivirus verdict (ICAP), web filter and SSL inspection verdicts
# (annotations of the url helper), last external acl log; values with spaces are url encoded
logformat ospx %ts.%03tu %tr %>a %>p %>la %>lp %<la %<lp %Ss/%03>Hs %>st %<st %rm %ru %ssl::>sni %ssl::bump_mode %err_code %#err_detail %#ssl::<cert_errors %#{X-Infection-Found}adapt::<last_h %{ospx_wf}note %{ospx_ssl}note %ea
access_log daemon:{$log}/access.log ospx
cache_log {$log}/cache.log
cache_store_log none
logfile_rotate 0

# management port (loopback, required besides the intercept ports)
http_port 127.0.0.1:{$mgmt}

CONF;
        $https = false;
        foreach ($listeners as $l) {
            $conf .= "# listener {$l['uuid']}: web filter \"{$l['webfilter_name']}\", ssl \"{$l['ssl_name']}\" ({$l['effective_mode']}), antivirus \"{$l['antivirus_name']}\"\n";
            $conf .= "http_port 127.0.0.1:{$l['http_port']} intercept name=ospx{$l['http_port']}\n";
            $conf .= "http_port [::]:{$l['http_port']} intercept name=ospx{$l['http_port']}v6\n";
            if ($l['effective_mode'] !== 'none') {
                $https = true;
                $pem = "{$etc}/ca/{$l['cert']}.pem";
                $opts = "intercept ssl-bump tls-cert={$pem} tls-key={$pem} generate-host-certificates=on dynamic_cert_mem_cache_size=4MB";
                $conf .= "https_port 127.0.0.1:{$l['https_port']} {$opts} name=ospx{$l['https_port']}\n";
                $conf .= "https_port [::]:{$l['https_port']} {$opts} name=ospx{$l['https_port']}v6\n";
            }
        }
        $conf .= "\n";

        $all = self::names($listeners, fn($l) => true);
        $avports = $av ? self::names($listeners, fn($l) => $l['av']) : [];
        if (!empty($all)) {
            $conf .= "acl ospx_intercept myportname " . implode(' ', $all) . "\n";
        }
        if (!empty($avports)) {
            $conf .= "acl ospx_avports myportname " . implode(' ', $avports) . "\n";
        }
        /*
         * The local port seen by the proxy is the original destination port (80/443) of intercepted traffic,
         * the listener is selected by port name and handed to the helper as acl argument (its http port).
         */
        $conf .= "acl ospx_step1 at_step SslBump1\n";
        $conf .= "external_acl_type ospx_block ttl=300 negative_ttl=300 grace=0 children-max=4 children-startup=1 children-idle=1 concurrency=32 %ssl::>sni %>rd %>ru %>la {$scripts}/urlcheck.py block\n";
        $conf .= "external_acl_type ospx_exempt ttl=600 negative_ttl=600 grace=0 children-max=2 children-startup=1 children-idle=1 concurrency=32 %ssl::>sni %>rd %>la {$scripts}/urlcheck.py exempt\n";
        $users = array_values(array_filter($listeners, fn($l) => !empty($l['user'])));
        if (!empty($users)) {
            /*
             * Warning / Authenticate / quota depend on the client and change with every Proceed or login: never
             * cached (ttl=0). The answer's tag selects the page, the tag acls below only read it.
             */
            $conf .= "external_acl_type ospx_user ttl=0 negative_ttl=0 grace=0 children-max=4 children-startup=1 children-idle=1 concurrency=32 %>a %ssl::>sni %>rd %>ru %>rm %>la %{Sec-Fetch-Site}>h {$scripts}/urlcheck.py user\n";
            foreach (array_keys(self::USER_PAGES) as $tag) {
                $conf .= "acl ospx_t_" . substr($tag, 5) . " tag {$tag}\n";
            }
        }
        $bump = [];
        $access = [];
        $certerr = [];
        $tos = [];
        foreach ($listeners as $l) {
            $id = $l['http_port'];
            $conf .= "acl ospx_l{$id} myportname " . implode(' ', self::names([$l], fn($x) => true)) . "\n";
            if (!empty($l['tos'])) {
                /*
                 * outgoing connections of an IPS listener: diverted to its IPS instance by this mark. With the
                 * inspection hop, plain HTTP is inspected there (block page instead of a stalled connection),
                 * only TLS connections are marked (server name, certificate, fingerprints).
                 */
                $only = !empty($l['hop']) ? ' !ospx_plain' : '';
                if (!empty($l['hop']) && ($l['app'] ?? '') !== '' && $l['effective_mode'] === 'deep') {
                    /*
                     * Application Control: squid connects to the server before the first decrypted request (bump
                     * at step 2), the application's server name signature would end that connection before the
                     * hop can show the block page. Decrypted connections are judged on the hop, only the ones
                     * that stay encrypted (exempt, spliced) are inspected by their TLS metadata.
                     */
                    $only .= " ospx_exempted_{$id}";
                }
                $tos[] = sprintf('tcp_outgoing_tos 0x%02x ospx_l%d%s', $l['tos'], $id, $only);
                if (!empty($l['tos_plain'])) {
                    /* SD-WAN: the connections left out above are marked too, steered (not inspected) by this mark */
                    $tos[] = sprintf('tcp_outgoing_tos 0x%02x ospx_l%d', $l['tos_plain'], $id);
                }
            }
            if ($l['webfilter'] !== '') {
                $conf .= "acl ospx_blocked_{$id} external ospx_block {$id}\n";
                $access[] = "http_access deny ospx_l{$id} ospx_blocked_{$id}";
                $access[] = "deny_info ERR_OSPOLICY_BLOCK ospx_blocked_{$id}";
            }
            if (!empty($l['user'])) {
                /* the first line asks the helper (once per request), the others only test the tag it set */
                $conf .= "acl ospx_user_{$id} external ospx_user {$id}\n";
                $conf .= "acl ospx_usersni_{$id} external ospx_user {$id} sni\n";
                $access[] = "http_access deny ospx_l{$id} ospx_user_{$id} ospx_t_go";
                foreach (array_keys(self::USER_PAGES) as $tag) {
                    if ($tag !== 'ospx_go') {
                        $access[] = "http_access deny ospx_l{$id} ospx_t_" . substr($tag, 5);
                    }
                }
            }
            if ($l['effective_mode'] === 'deep') {
                $conf .= "acl ospx_exempted_{$id} external ospx_exempt {$id}\n";
                /*
                 * exempt (spliced) connections are never decrypted, the web filter can only judge the server name:
                 * end blocked ones here, the rest is bumped and gets the block page from http_access.
                 * The exemption itself only holds when the server name resolves to the original destination.
                 */
                if ($l['webfilter'] !== '') {
                    $bump[] = "ssl_bump terminate ospx_l{$id} ospx_exempted_{$id} ospx_blocked_{$id}";
                }
                if (!empty($l['user'])) {
                    /* warning / login / quota pages need decryption: without a grant the connection ends */
                    $bump[] = "ssl_bump terminate ospx_l{$id} ospx_exempted_{$id} ospx_usersni_{$id}";
                }
                $bump[] = "ssl_bump splice ospx_l{$id} ospx_exempted_{$id}";
                $bump[] = "ssl_bump bump ospx_l{$id}";
                $ssl = $mdl->getNodeByReference('sslprofiles.ssl.' . $l['ssl']);
                if ($ssl !== null && (string)$ssl->untrusted === 'allow') {
                    $certerr[] = "sslproxy_cert_error allow ospx_l{$id}";
                }
            } elseif ($l['effective_mode'] === 'certificate' && $l['webfilter'] !== '') {
                /* no decryption: a blocked server name ends the connection, there is no way to show a page */
                $bump[] = "ssl_bump terminate ospx_l{$id} ospx_blocked_{$id}";
                if (!empty($l['user'])) {
                    /* the same for Warning / Authenticate / quota (a grant from an http page still passes) */
                    $bump[] = "ssl_bump terminate ospx_l{$id} ospx_usersni_{$id}";
                }
            }
        }
        $conf .= "\n";

        if ($https) {
            $conf .= "sslcrtd_program /usr/local/libexec/squid/security_file_certgen -s {$db}/ssl_db -M 16MB\n";
            $conf .= "sslcrtd_children 4 startup=1 idle=1\n";
            $conf .= "tls_outgoing_options cafile=/usr/local/share/certs/ca-root-nss.crt\n";
            $conf .= "ssl_bump peek ospx_step1\n";
            foreach ($bump as $line) {
                $conf .= $line . "\n";
            }
            $conf .= "ssl_bump splice all\n";
            foreach ($certerr as $line) {
                $conf .= $line . "\n";
            }
            $conf .= "sslproxy_cert_error deny all\n\n";
        }

        if (!empty($tos)) {
            $conf .= "acl ospx_plain proto HTTP\n";
        }
        foreach ($tos as $line) {
            $conf .= $line . "\n";
        }
        if (!empty($tos)) {
            $conf .= "\n";
        }

        $conf .= self::safeSearchConf($mdl, $listeners);
        $ffports = self::names($listeners, fn($l) => !empty($l['ff']));
        if (!empty($ffports)) {
            /*
             * file filter listeners: servers may only answer with content encodings the file filter can read
             * (filetypes.py decode()), a request that offers others gets "gzip, deflate(, br)" instead
             */
            $other = ['zstd', 'sdch', 'dcb', 'dcz', 'compress', 'x-compress', 'bzip2', 'x-bzip2', 'lzma', 'xz', 'exi', '\\*'];
            if (!self::brotliDecoder()) {
                $other[] = 'br';
            }
            $conf .= "acl ospx_ffports myportname " . implode(' ', $ffports) . "\n";
            /* squid's req_header regex does not take anchors inside groups: the encoding names as substrings */
            $conf .= "acl ospx_ae_other req_header Accept-Encoding -i (" . implode('|', $other) . ")\n";
            $conf .= "request_header_access Accept-Encoding deny ospx_ffports ospx_ae_other\n";
            $conf .= "request_header_replace Accept-Encoding gzip, deflate" . (self::brotliDecoder() ? ', br' : '') . "\n\n";
        }
        $conf .= "http_access deny manager\n";
        foreach ($access as $line) {
            $conf .= $line . "\n";
        }
        if (!empty($users)) {
            foreach (self::USER_PAGES as $tag => $page) {
                $conf .= "deny_info {$page} ospx_t_" . substr($tag, 5) . "\n";
            }
        }
        $portal_acl = !empty(array_filter($listeners, fn($l) => !empty($l['auth']) || !empty($l['override'])));
        if ($portal_acl) {
            /* login form of the authentication page: carries the password, only for the portal (ICAP below) */
            $path = preg_quote(self::PORTAL_PATH, '/');
            $conf .= "acl ospx_portal urlpath_regex ^{$path}(login|override)\$\n";
            $conf .= "acl ospx_post method POST\n";
        }
        if (!empty($all)) {
            $conf .= "http_access allow ospx_intercept\n";
        }
        $conf .= "http_access allow localhost\n";
        $conf .= "http_access deny all\n\n";

        $avon = $av && !empty($avports);
        $hops = array_values(array_filter($listeners, fn($l) => !empty($l['hop'])));
        $ffl = array_values(array_filter($listeners, fn($l) => !empty($l['ff'])));
        if ($portal_acl) {
            /*
             * the login request is answered by the portal service (ICAP REQMOD, request satisfaction): it never
             * reaches the server. Declared before the other services, the first allowed service is used.
             * (A cache_peer does not work: intercepted requests are only forwarded to their original destination.)
             */
            $pport = self::PORTAL_PORT;
            if (!$avon && empty($hops) && empty($ffl)) {
                $conf .= "icap_enable on\n";
                $conf .= "icap_send_client_ip on\n";
            }
            $conf .= "icap_service ospx_portal reqmod_precache bypass=off icap://127.0.0.1:{$pport}/login\n";
            $conf .= "adaptation_access ospx_portal allow ospx_intercept ospx_portal ospx_post\n";
            $conf .= "adaptation_access ospx_portal deny all\n";
        }
        if ($avon || !empty($hops) || !empty($ffl)) {
            $conf .= "icap_enable on\n";
            $conf .= "icap_send_client_ip on\n";
            $conf .= "icap_preview_enable on\n";
            $conf .= "icap_preview_size 1024\n";
        }
        if ($avon) {
            /* fail closed (global setting) wins over the antivirus engine's own fail open switch */
            $bypass = !self::failClosed($mdl) && !empty((string)$mdl->general->av_failopen) ? 'on' : 'off';
            $icap = self::ICAP_PORT;
            $conf .= "icap_service ospx_av respmod_precache bypass={$bypass} icap://127.0.0.1:{$icap}/avscan\n";
        }
        if (!empty($hops) || !empty($ffl)) {
            /*
             * The client connection and the master transaction id link the request and response of a transaction
             * (inspection hop) and the verdicts of the hop / file filter to the client session (Log & Report).
             */
            $conf .= "acl ospx_connect method CONNECT\n";
            $conf .= "adaptation_meta X-Ospx-Xact \"%master_xaction\" !ospx_connect\n";
            $conf .= "adaptation_meta X-Ospx-Conn \"%>a %>p %>la %>lp\" !ospx_connect\n";
        }
        /*
         * Per listener the services of a vectoring point run as one chain (squid uses the first allowed service or
         * chain): REQMOD inspection hop -> file filter (uploads), RESPMOD inspection hop -> file filter (downloads)
         * -> antivirus. IPS on the decrypted traffic (hop): requests and responses (decrypted HTTPS and plain HTTP,
         * not the CONNECT step of a bumped connection) are replayed before the other services see them.
         */
        $chains = '';
        foreach ($listeners as $l) {
            $id = $l['http_port'];
            $req = [];
            $res = [];
            if (!empty($l['hop'])) {
                $port = self::HOP_ICAP_PORT;
                $bypass = $l['ips_fail'] === 'closed' ? 'off' : 'on';
                $conf .= "icap_service ospx_ipsq_{$id} reqmod_precache bypass={$bypass} icap://127.0.0.1:{$port}/reqmod/{$l['hop_port']}\n";
                $conf .= "icap_service ospx_ipsr_{$id} respmod_precache bypass={$bypass} icap://127.0.0.1:{$port}/respmod/{$l['hop_port']}\n";
                $req[] = "ospx_ipsq_{$id}";
                $res[] = "ospx_ipsr_{$id}";
            }
            if (!empty($l['ff'])) {
                /* service down: fail closed blocks the transfers (ERR_ICAP_FAILURE), fail open passes them */
                $port = self::FF_ICAP_PORT;
                $bypass = self::failClosed($mdl) ? 'off' : 'on';
                $conf .= "icap_service ospx_ffq_{$id} reqmod_precache bypass={$bypass} icap://127.0.0.1:{$port}/reqmod/{$id}\n";
                $conf .= "icap_service ospx_ffr_{$id} respmod_precache bypass={$bypass} icap://127.0.0.1:{$port}/respmod/{$id}\n";
                $req[] = "ospx_ffq_{$id}";
                $res[] = "ospx_ffr_{$id}";
            }
            if (empty($res)) {
                continue;
            }
            if ($avon && in_array("ospx{$l['http_port']}", $avports, true)) {
                $res[] = 'ospx_av';
            }
            foreach ([['q', $req], ['r', $res]] as [$point, $services]) {
                if (empty($services)) {
                    continue;
                }
                $name = count($services) > 1 ? "ospx_chain{$point}_{$id}" : $services[0];
                if (count($services) > 1) {
                    $chains .= "adaptation_service_chain {$name} " . implode(' ', $services) . "\n";
                }
                if ($point === 'q' && $portal_acl) {
                    /* the login form of the Authenticate page carries a password: never replayed or filtered */
                    $chains .= "adaptation_access {$name} deny ospx_portal\n";
                }
                $chains .= "adaptation_access {$name} allow ospx_l{$id} !ospx_connect\n";
                $chains .= "adaptation_access {$name} deny all\n";
                foreach ($services as $service) {
                    if ($service !== $name && $service !== 'ospx_av') {
                        $chains .= "adaptation_access {$service} deny all\n";
                    }
                }
            }
        }
        $conf .= $chains;
        if ($avon) {
            $conf .= "adaptation_access ospx_av allow ospx_avports\n";
            $conf .= "adaptation_access ospx_av deny all\n";
        }
        return $conf;
    }

    public static function icapConf(int $max): string
    {
        $run = self::RUN;
        $log = self::LOG;
        $port = self::ICAP_PORT;
        $pages = self::SCRIPTS . '/pages';
        $clamd = self::CLAMD_PORT;
        return <<<CONF
# Generated by Security Profiles (proxy-based inspection), do not edit.
PidFile {$run}/icap/c-icap.pid
CommandsSocket {$run}/icap/c-icap.ctl
User c_icap
Group c_icap
Port 127.0.0.1:{$port}
Timeout 300
MaxKeepAliveRequests 100
KeepAliveTimeout 600
StartServers 1
MaxServers 4
MinSpareThreads 5
MaxSpareThreads 20
ThreadsPerChild 10
MaxRequestsPerChild 0
ServerAdmin root@localhost
ServerName policy-inspection
TmpDir /var/tmp
MaxMemObject 131072
DebugLevel 1
Pipelining on
SupportBuggyClients off
ModulesDir /usr/local/lib/c_icap
ServicesDir /usr/local/lib/c_icap
TemplateDir {$pages}/
TemplateDefaultLanguage en
LoadMagicFile /usr/local/etc/c-icap/c-icap.magic
ServerLog {$log}/icap/server.log
AccessLog {$log}/icap/access.log
Module common clamd_mod.so
clamd_mod.ClamdHost 127.0.0.1
clamd_mod.ClamdPort {$clamd}
Service avscan virus_scan.so
virus_scan.ScanFileTypes TEXT DATA EXECUTABLE ARCHIVE GIF JPEG JPEG2000 BMP PNG TIFF SWF MSOFFICE PDF BINARY
virus_scan.SendPercentData 5
virus_scan.StartSendPercentDataAfter 2M
virus_scan.MaxObjectSize {$max}M
virus_scan.DefaultEngine clamd
virus_scan.Allow204Responces on

CONF;
    }

    public static function clamdConf(int $max): string
    {
        $port = self::CLAMD_PORT;
        $run = self::RUN;
        $log = self::LOG;
        return <<<CONF
# Generated by Security Profiles (proxy-based inspection), do not edit.
LogFile {$log}/clamd/clamd.log
LogTime yes
LogFileMaxSize 0
PidFile {$run}/clamd/clamd.pid
DatabaseDirectory /var/db/clamav
TCPSocket {$port}
TCPAddr 127.0.0.1
User c_icap
MaxThreads 4
MaxConnectionQueueLength 30
ConcurrentDatabaseReload no
SelfCheck 3600
StreamMaxLength {$max}M
MaxFileSize {$max}M
MaxScanSize {$max}M

CONF;
    }

    public static function freshclamConf(): string
    {
        $run = self::RUN;
        $log = self::LOG;
        $etc = self::ETC;
        return <<<CONF
# Generated by Security Profiles (proxy-based inspection), do not edit.
DatabaseDirectory /var/db/clamav
UpdateLogFile {$log}/clamd/freshclam.log
PidFile {$run}/clamd/freshclam.pid
DatabaseOwner clamav
DatabaseMirror database.clamav.net
NotifyClamd {$etc}/clamd.conf
ConnectTimeout 30
ReceiveTimeout 600

CONF;
    }
}
