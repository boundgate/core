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

namespace OPNsense\PolicyUpdates;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Plain-language explanation of a failed download (System > Updates, Firmware tab). The raw text of the module
 * stays available as "details". An "access denied" on connect (EACCES / EPERM: pf refused a packet of the
 * firewall itself) is checked against the Local-In Geo Blocking setting (configd policy_updates diagnose: address,
 * country, pf table membership, filter log) and, when it is not geo, against the rule in the filter log.
 * Multi-source errors ("<source>: <error>; <source>: <error>") give one item per source.
 * @package OPNsense\PolicyUpdates
 */
class Diagnose
{
    public const CACHE = State::DIR . '/diagnose.json';
    public const EVENTS = State::DIR . '/diagnose_events.json';
    private const TTL = 600;
    private const SETTINGS_LINK = '/ui/policy/local_in#settings';
    /* "<tool>: ..." prefixes that are no source names */
    private const TOOLS = ['curl', 'fetch', 'pkg', 'wget', 'error', 'warning', 'pkg-static', 'python', 'openssl', 'ssl', 'http', 'https', 'url'];

    /** @var array|null host => result of the configd check, this request */
    private static $hosts = [];

    /**
     * @param string $text raw error text
     * @param bool $probe check blocked connections (configd); false = classify only
     * @return array [] when nothing is recognised, else summary, items [{source, kind, host, ip, country, message,
     *               link, link_label, profile_link, profile_label, details}], details (raw text)
     */
    public static function explain(string $text, bool $probe = true): array
    {
        $text = trim($text);
        if ($text === '') {
            return [];
        }
        $items = [];
        $known = false;
        foreach (self::segments($text) as [$source, $segment]) {
            $item = self::classify($segment, $probe);
            $item['source'] = $source;
            $item['details'] = $segment;
            $known = $known || $item['kind'] !== 'other';
            $items[] = $item;
        }
        if (!$known) {
            return [];
        }
        /* lead texts without a source and without a known cause ("Loading the lists failed.") add nothing */
        $items = array_values(array_filter($items, fn($i) => $i['kind'] !== 'other' || $i['source'] !== ''));
        /* the same cause of one source repeated (several files of one repository) */
        $unique = [];
        foreach ($items as $item) {
            $unique[$item['source'] . '|' . $item['message']] = $unique[$item['source'] . '|' . $item['message']] ?? $item;
        }
        $items = array_values($unique);
        $multi = count($items) > 1;
        $summary = [];
        foreach ($items as $item) {
            $summary[] = ($multi && $item['source'] !== '' ? $item['source'] . ': ' : '') . $item['message'];
        }
        return ['summary' => implode(' ', $summary), 'items' => $items, 'details' => $text];
    }

    /**
     * @return array [[source, text], ...]
     */
    private static function segments(string $text): array
    {
        $text = preg_replace('/\s*\R\s*/', '; ', $text);
        $parts = preg_split('/(?:;|\.)\s+(?=[a-z0-9][a-z0-9_.\-]{1,47}: )/', $text);
        $result = [];
        foreach ($parts as $part) {
            $part = trim($part, " ;\t");
            if ($part === '') {
                continue;
            }
            $source = '';
            if (preg_match('/^([a-z0-9][a-z0-9_.\-]{1,47}): (.+)$/s', $part, $m) && !in_array($m[1], self::TOOLS, true)) {
                $source = $m[1];
                $part = $m[2];
            }
            $result[] = [$source, $part];
        }
        return $result;
    }

    /**
     * @return string host name of the request ('' when the text has none)
     */
    public static function host(string $text): string
    {
        foreach ([
            '/host=[\'"]([A-Za-z0-9.\-:\[\]]+)[\'"]/',
            '#[a-z][a-z0-9+.\-]*://(?:[^/@\s]*@)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)#',
            '/[Cc]ould not resolve (?:host|proxy):?\s*[\'"]?([A-Za-z0-9.\-]+)/',
            '/(?:[Ff]ailed to )?connect to ([A-Za-z0-9.\-]+) port/',
            '/(?:resolving|resolve|lookup) [\'"]?([A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+)/',
        ] as $re) {
            if (preg_match($re, $text, $m)) {
                return trim($m[1], '[]');
            }
        }
        return '';
    }

    /**
     * @return array kind, host, ip, country, message, link, link_label, profile_link, profile_label
     */
    private static function classify(string $text, bool $probe): array
    {
        $host = self::host($text);
        $h = $host !== '' ? $host : gettext('the server');
        $item = ['kind' => 'other', 'host' => $host, 'ip' => '', 'country' => '', 'message' => $text, 'link' => '',
            'link_label' => '', 'profile_link' => '', 'profile_label' => ''];
        $connect = $host !== '' || preg_match('/connect|connection|socket|fetch/i', $text);
        if ($connect && preg_match('/Errno 13\b|Permission denied|EACCES|Errno 1\b|Operation not permitted|EPERM/i', $text)) {
            $item['kind'] = 'blocked';
            $item['message'] = $host !== '' ? sprintf(gettext('Blocked by the firewall: the connection to %s was refused locally (outgoing traffic of this firewall).'), $host)
                : gettext('Blocked by the firewall (outgoing connection refused locally).');
            if ($probe && $host !== '') {
                $item = array_merge($item, self::blockedCause($host));
            }
        } elseif (preg_match('/NameResolutionError|Name or service not known|nodename nor servname|servname not supplied|No address record|Could not resolve|getaddrinfo failed|Temporary failure in name resolution|Name does not resolve|Non-recoverable failure in name resolution|NXDOMAIN|Host name lookup failure|hostname nor servname/i', $text)) {
            $item['kind'] = 'dns';
            $item['message'] = sprintf(gettext('DNS resolution failed: %s could not be resolved. Check the DNS servers (System > Settings > General) and the DNS resolver.'), $h);
        } elseif (preg_match('/CERTIFICATE_VERIFY_FAILED|certificate verify failed|SSL certificate problem|certificate has expired|self[- ]signed certificate|unable to get local issuer|hostname mismatch|doesn\'t match|SSLError|SSL routines|TLS handshake|tlsv1 alert|wrong version number/i', $text)) {
            $item['kind'] = 'tls';
            $item['message'] = sprintf(gettext('TLS / certificate error with %s: the secure connection could not be verified (check the system time, the trusted certificate authorities or a proxy that inspects TLS).'), $h);
        } elseif (preg_match('/timed out|Timeout|ETIMEDOUT|Operation timed out|Read timed out|ConnectTimeout/i', $text)) {
            $item['kind'] = 'timeout';
            $item['message'] = sprintf(gettext('Connection to %s timed out: the server did not answer (internet connection, gateway or a firewall on the way).'), $h);
        } elseif (preg_match('/Connection refused|ECONNREFUSED|Errno 61\b|Errno 111\b/i', $text)) {
            $item['kind'] = 'refused';
            $item['message'] = sprintf(gettext('%s refused the connection: the service is down or the port is wrong.'), $h);
        } elseif (preg_match('/No route to host|Network is unreachable|Host is unreachable|EHOSTUNREACH|ENETUNREACH|Errno 51\b|Errno 65\b/i', $text)) {
            $item['kind'] = 'unreachable';
            $item['message'] = sprintf(gettext('%s is not reachable (no route): check the internet connection and the gateways.'), $h);
        } elseif (preg_match('/Connection reset|ECONNRESET|Errno 54\b|RemoteDisconnected|Connection aborted/i', $text)) {
            $item['kind'] = 'reset';
            $item['message'] = sprintf(gettext('The connection to %s was closed unexpectedly (reset).'), $h);
        } elseif (($code = self::httpCode($text)) > 0) {
            $item['kind'] = 'http';
            if ($code === 401 || $code === 403) {
                $item['message'] = sprintf(gettext('%s refused access (HTTP %d): check the licence key, the credentials or the subscription of this source.'), $h, $code);
            } elseif ($code === 404 || $code === 410) {
                $item['message'] = sprintf(gettext('Not found on %s (HTTP %d): the file moved or the download address is wrong.'), $h, $code);
            } elseif ($code === 429) {
                $item['message'] = sprintf(gettext('%s limits the downloads (HTTP 429, too many requests): it is retried later.'), $h);
            } elseif ($code >= 500) {
                $item['message'] = sprintf(gettext('Server error at %s (HTTP %d): the source has a problem, it is retried later.'), $h, $code);
            } else {
                $item['message'] = sprintf(gettext('%s answered with HTTP %d.'), $h, $code);
            }
        }
        $item['message'] = ucfirst($item['message']);
        return $item;
    }

    private static function httpCode(string $text): int
    {
        foreach ([
            '/\b([45]\d\d) (?:Client|Server) Error/',
            '/HTTP(?:\/[\d.]+)?(?: Error| error| status| code)?:? ([45]\d\d)\b/i',
            '/(?:status(?: code)?|returned error|response code)[: =]+([45]\d\d)\b/i',
            '/\b([45]\d\d) (?:Unauthorized|Forbidden|Not Found|Gone|Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Time-?out)\b/i',
        ] as $re) {
            if (preg_match($re, $text, $m)) {
                return (int)$m[1];
            }
        }
        return 0;
    }

    /**
     * Why was the firewall's own connection to $host refused: Local-In Geo Blocking (outgoing) or another rule
     * @return array fields of the item to override
     */
    private static function blockedCause(string $host): array
    {
        $setting = ['profile' => '', 'interfaces' => [], 'out' => false];
        $info = null;
        if (class_exists('\OPNsense\PolicyGeo\Filter')) {
            try {
                $setting = \OPNsense\PolicyGeo\Filter::localSetting();
                $info = \OPNsense\PolicyGeo\Filter::profiles()[$setting['profile']] ?? null;
            } catch (\Throwable $e) {
                $info = null;
            }
        }
        $tables = $info !== null ? [$info['geo'], $info['exempt']] : [];
        $data = self::probe($host, $tables);
        $addresses = $data['addresses'] ?? [];
        $devices = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            $devices[(string)$node->if] = (string)$ifkey;
        }
        $result = [];
        foreach ($addresses as $a) {
            $block = is_array($a['block'] ?? null) ? $a['block'] : null;
            $anchor = (string)($block['anchor'] ?? '');
            $geoLogged = preg_match('/^go([0-9a-f]{6})$/', $anchor, $m) ? $m[1] : '';
            $geoInfo = null;
            if ($geoLogged !== '' && class_exists('\OPNsense\PolicyGeo\Filter')) {
                foreach (\OPNsense\PolicyGeo\Filter::profiles() as $p) {
                    if (substr($p['id'], 0, 6) === $geoLogged) {
                        $geoInfo = $p;
                    }
                }
            }
            if ($geoInfo === null && $info !== null && $setting['out'] && $info['enabled'] && !empty($a['global'])) {
                $ifkey = $devices[(string)($a['interface'] ?? '')] ?? '';
                $listed = !empty($a['tables'][$info['geo']]);
                $exempt = !empty($a['tables'][$info['exempt']]);
                if (in_array($ifkey, $setting['interfaces'], true) && !$exempt && ($info['mode'] === 'allow' ? !$listed : $listed)) {
                    $geoInfo = $info;
                }
            }
            $country = (string)($a['country'] ?? '');
            if ($geoInfo !== null) {
                $cc = $country !== '' ? $country : gettext('no country');
                $label = $geoInfo['mode'] === 'allow'
                    ? gettext("Blocked by Geo Blocking: %s (%s, %s) is not an allowed country in profile '%s' for this firewall's outgoing traffic. Add an exception or allow %s — Local-In Policy > Settings > Geo Blocking.")
                    : gettext("Blocked by Geo Blocking: %s (%s, %s) is a blocked country in profile '%s' for this firewall's outgoing traffic. Add an exception or unblock %s — Local-In Policy > Settings > Geo Blocking.");
                self::event($host, $country);
                return [
                    'kind' => 'geo', 'ip' => (string)$a['ip'], 'country' => $country,
                    'message' => sprintf($label, $host, $a['ip'], $cc, $geoInfo['name'], $cc),
                    'link' => self::SETTINGS_LINK, 'link_label' => gettext('Local-In Policy > Settings > Geo Blocking'),
                    'profile_link' => '/ui/policy_geo/profile#edit=' . $geoInfo['uuid'],
                    'profile_label' => sprintf(gettext("Geo Blocking profile '%s'"), $geoInfo['name']),
                ];
            }
            if ($block !== null && $result === []) {
                $rule = trim((string)($block['label'] ?? ''));
                $where = $rule !== '' ? $rule : ($anchor !== '' ? sprintf(gettext('anchor %s, rule %s'), $anchor, $block['rule'] ?? '?') : sprintf(gettext('rule %s'), $block['rule'] ?? '?'));
                $result = [
                    'kind' => 'blocked', 'ip' => (string)$a['ip'], 'country' => $country,
                    'message' => sprintf(gettext('Blocked by the firewall (outgoing connection refused locally): %s (%s). Matching rule in the firewall log: %s, interface %s.'),
                        $host, $a['ip'], $where, $devices[(string)($block['interface'] ?? '')] ?? (string)($block['interface'] ?? '')),
                    'link' => '/ui/policy/local_in', 'link_label' => gettext('Local-In Policy'),
                ];
            }
        }
        if ($result === [] && $addresses) {
            $result = ['ip' => (string)$addresses[0]['ip'], 'country' => (string)($addresses[0]['country'] ?? ''),
                'message' => sprintf(gettext('Blocked by the firewall (outgoing connection refused locally): %s (%s). No matching block was found in the firewall log (the rule may not log).'),
                    $host, $addresses[0]['ip']),
                'link' => '/ui/policy/local_in', 'link_label' => gettext('Local-In Policy')];
        }
        return $result;
    }

    /**
     * configd policy_updates diagnose, cached (file, TTL) because the list pages ask often. A missing or expired
     * entry is refreshed in the background (diagnose.py --store writes the cache): resolving a source without a
     * working resolver takes many seconds per host and must not hold the page. Until then the last result (or
     * none: the explanation without the address checks) is used.
     */
    private static function probe(string $host, array $tables): array
    {
        $key = $host . '|' . implode(',', $tables);
        if (isset(self::$hosts[$key])) {
            return self::$hosts[$key];
        }
        $cache = Util::json(self::CACHE);
        $entry = $cache[$key] ?? null;
        $age = time() - (int)($entry['time'] ?? 0);
        $pending = $cache[$key . '#pending'] ?? 0;
        if ($entry === null || $age >= self::TTL) {
            if (time() - (int)$pending >= 120) {
                /* one background probe per key at a time (the marker expires if the probe dies) */
                $cache[$key . '#pending'] = time();
                foreach ($cache as $k => $v) {
                    $stamp = is_array($v) ? (int)($v['time'] ?? 0) : (int)$v;
                    if (time() - $stamp >= 4 * self::TTL) {
                        unset($cache[$k]);
                    }
                }
                if (is_dir(State::DIR) || @mkdir(State::DIR, 0750, true)) {
                    @file_put_contents(self::CACHE . '.tmp', json_encode($cache));
                    @rename(self::CACHE . '.tmp', self::CACHE);
                }
                (new Backend())->configdpRun('policy_updates diagnose_store', [$host, $tables ? implode(',', $tables) : '-'], true);
            }
        }
        return self::$hosts[$key] = is_array($entry['data'] ?? null) ? $entry['data'] : [];
    }

    /**
     * System event (Log & Report > Events), once per source host and day
     */
    private static function event(string $host, string $country): void
    {
        $day = date('Y-m-d');
        $seen = Util::json(self::EVENTS);
        if (($seen[$host] ?? '') === $day) {
            return;
        }
        $seen = array_filter($seen, fn($d) => $d === $day);
        $seen[$host] = $day;
        if (is_dir(State::DIR) || @mkdir(State::DIR, 0750, true)) {
            @file_put_contents(self::EVENTS, json_encode($seen));
        }
        /* logger: the GUI process keeps its own syslog identity */
        exec(sprintf('/usr/bin/logger -t policy_updates -p local4.warning %s', escapeshellarg(
            sprintf('Update source blocked by Geo Blocking: %s (%s)', $host, $country !== '' ? $country : '-')
        )));
    }

    /**
     * Error lines of the stock firmware jobs: the update check output (/tmp/pkg_update.out) and, when it ended with
     * an error, the log of the last update / upgrade / install (/tmp/pkg_upgrade.progress). Lines without an
     * address get the configured mirror, so the cause can be checked for it.
     * @param string $mirror repository URL (product_mirror)
     * @param bool $progress also the job log
     * @return string error lines ('' when none)
     */
    public static function firmwareErrors(string $mirror = '', bool $progress = true): string
    {
        $files = ['/tmp/pkg_update.out'];
        /* the job log only when it is not older than the check output (an old failed job is history) */
        if ($progress && (int)@filemtime('/tmp/pkg_upgrade.progress') >= (int)@filemtime('/tmp/pkg_update.out') - 60) {
            $files[] = '/tmp/pkg_upgrade.progress';
        }
        $re = '/Permission denied|Operation not permitted|No address record|timed out|certificate verify|SSL routines|' .
            'SSL certificate|TLS handshake|Connection refused|No route to host|Network is unreachable|Connection reset|' .
            'Authentication error|Forbidden|Not Found|Unable to update repository|Unable to fetch|Error updating|' .
            'Could not resolve|\bHTTP\b.*\b[45]\d\d\b/i';
        $lines = [];
        foreach ($files as $file) {
            foreach (Util::tail($file, 32768) as $line) {
                $line = trim($line);
                if ($line !== '' && preg_match($re, $line)) {
                    if ($mirror !== '' && !preg_match('#://#', $line) && preg_match('/Permission denied|Operation not permitted|No address record|timed out|Connection refused|No route|unreachable|Connection reset|certificate verify|SSL routines|TLS handshake/i', $line)) {
                        $line = $mirror . ': ' . $line;
                    }
                    $lines[$line] = true;
                }
            }
        }
        return implode("\n", array_slice(array_keys($lines), -12));
    }

    /**
     * Add the explanation to a row of the list: error becomes the plain text, error_details keeps the original
     * @param array $row row with error
     * @return array row
     */
    public static function row(array $row, bool $probe = true): array
    {
        $row['diagnosis'] = null;
        if (($row['error'] ?? '') === '') {
            return $row;
        }
        try {
            $d = self::explain((string)$row['error'], $probe);
        } catch (\Throwable $e) {
            $d = [];
        }
        if ($d) {
            $row['diagnosis'] = $d;
            $row['error_details'] = $row['error'];
            $row['error'] = $d['summary'];
        }
        return $row;
    }
}
