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

namespace OPNsense\PolicyUpdates\Providers;

use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * AntiVirus database, one item for both AntiVirus modes:
 *  - the virus scanner's signatures (ClamAV databases, freshclam via configd policy_proxy freshclam), used by the
 *    proxy-based AntiVirus and the virus scan option of the flow-based AntiVirus;
 *  - the shared malware hash list (scripts/policy_ips/malware.py via configd policy_ips malware_update): built-in
 *    test files, the optional MalwareBazaar feed (Auth-Key in System > Firmware & Updates > Update Settings) and the hashes
 *    learned from flow-based scan detections; blocked in-line by the flow-based AntiVirus and exported to the
 *    virus scanner as a custom hash database (ospolicy.hsb) for the proxy-based AntiVirus.
 * @package OPNsense\PolicyUpdates
 */
class Antivirus extends Provider
{
    private const DB = '/var/db/clamav';
    private const LOG = '/var/log/ospolicy_proxy/clamd/freshclam.log';
    private const SETTINGS = '/usr/local/etc/ospolicy_proxy/settings.json';
    private const MALWARE = '/usr/local/opnsense/scripts/policy_ips/malware.py';
    /* the signature mirrors allow one check per hour */
    private const FRESHCLAM_MIN = 3600;

    private $hashState = null;

    public function id(): string
    {
        return 'av';
    }

    public function name(): string
    {
        return gettext('AntiVirus database');
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return gettext('Virus signatures of the antivirus engine and the malware hash list (built-in test files, hash feed, hashes learned from detections), shared by proxy-based and flow-based AntiVirus.');
    }

    public function source(): array
    {
        return [
            'name' => 'ClamAV signature databases (Cisco Talos); MalwareBazaar (abuse.ch) recent additions export',
            'home' => 'https://www.clamav.net/',
            'url' => 'https://database.clamav.net/ ; https://mb-api.abuse.ch/v2/files/exports/<Auth-Key>/recent.csv',
            'licence' => gettext('Signatures: free of charge, at most one update check per hour. Hash feed: free Auth-Key required, abuse.ch fair use terms (commercial or for-profit use may need a paid subscription).'),
            'licence_url' => 'https://abuse.ch/terms-of-use/',
            'commercial' => 'no',
        ];
    }

    private function hasScanner(): bool
    {
        return class_exists('\OPNsense\PolicyProxy\PolicyProxy') && is_executable('/usr/local/bin/freshclam');
    }

    private function hasHashes(): bool
    {
        return is_file(self::MALWARE);
    }

    public function installed(): bool
    {
        return $this->hasScanner() || $this->hasHashes();
    }

    public function installHint(): string
    {
        return gettext('Needs the proxy-based inspection module and the ClamAV package, or the IPS module.');
    }

    private function hashes(): array
    {
        if ($this->hashState === null) {
            $data = $this->hasHashes() ? json_decode($this->configd('policy_ips malware_status', [], 60), true) : null;
            $this->hashState = is_array($data) ? $data : [];
        }
        return $this->hashState;
    }

    public function enabled(): bool
    {
        $settings = Util::json(self::SETTINGS);
        return !empty($settings['av']) || !empty($settings['clamd']) || !empty($this->hashes()['enabled']);
    }

    public function disabledReason(): string
    {
        return gettext('No antivirus profile uses the engine and the hash feed is off.');
    }

    /**
     * @return array per database: [name, version, sigs, time, size, file]
     */
    private function databases(): array
    {
        $result = [];
        foreach (['main', 'daily', 'bytecode'] as $name) {
            foreach (['cld', 'cvd'] as $ext) {
                $file = self::DB . '/' . $name . '.' . $ext;
                if (is_file($file)) {
                    $hdr = Util::cvdHeader($file) ?? ['version' => null, 'sigs' => null, 'time' => null];
                    $result[$name] = $hdr + ['size' => Util::size($file), 'file' => $file, 'mtime' => Util::mtime($file)];
                    break;
                }
            }
        }
        return $result;
    }

    /**
     * freshclam runs from its log: start time and errors / warnings of the last run
     * @return array [last_start, last_error, last_ok_start]
     */
    private function runs(): array
    {
        $start = null;
        $okStart = null;
        $errors = [];
        foreach (Util::tail(self::LOG, 32768) as $line) {
            if (preg_match('/update process started at (.+)$/i', $line, $m)) {
                if ($start !== null && !$errors) {
                    $okStart = $start;
                }
                $start = strtotime(trim($m[1])) ?: null;
                $errors = [];
            } elseif (preg_match('/^(ERROR|WARNING):\s*(.+)$/', $line, $m) && stripos($line, 'outdated') === false) {
                $errors[] = $m[2];
            }
        }
        if ($start !== null && !$errors) {
            $okStart = $start;
        }
        return [$start, $errors ? implode(' ', array_slice(array_unique($errors), -3)) : '', $okStart];
    }

    /**
     * both parts in one summary (also used by the Update Settings tab (api/policy_proxy/avdb))
     */
    public function summary(): array
    {
        $dbs = $this->databases();
        [$start, $error, $okStart] = $this->runs();
        $h = $this->hashes();
        $newest = max(array_merge([0], array_map(fn($db) => (int)$db['mtime'], $dbs)));
        $sigs = 0;
        foreach ($dbs as $db) {
            $sigs += (int)$db['sigs'];
        }
        return [
            'signatures' => [
                'installed' => $this->hasScanner(),
                'databases' => array_map(fn($db) => ['version' => $db['version'], 'sigs' => $db['sigs'], 'time' => $db['time'],
                    'size' => $db['size']], $dbs),
                'entries' => $dbs ? $sigs : null,
                'content_date' => $dbs['daily']['time'] ?? null,
                'last_check' => $start ?? ($newest ?: null),
                'last_success' => $okStart ?? ($newest ?: null),
                'error' => $error,
            ],
            'hashes' => [
                'installed' => $this->hasHashes(),
                'builtin' => (int)($h['builtin'] ?? 0),
                'feed' => (int)($h['feed_entries'] ?? 0),
                'learned' => (int)($h['learned_entries'] ?? 0),
                'learned_last' => $h['learned_last'] ?? null,
                'feed_enabled' => !empty($h['enabled']),
                'has_key' => !empty($h['has_key']),
                'days' => (int)($h['days'] ?? 30),
                'updated' => $h['updated'] ?? null,
                'last_check' => $h['last_check'] ?? null,
                'error' => (string)($h['error'] ?? ''),
                'scanner_entries' => $h['hsb_entries'] ?? null,
                'scanner_loaded' => $h['clamd_reloaded'] ?? null,
                'size' => (int)($h['size'] ?? 0),
            ],
        ];
    }

    public function status(): array
    {
        $sum = $this->summary();
        $sig = $sum['signatures'];
        $h = $sum['hashes'];
        $versions = [];
        foreach ($sig['databases'] as $name => $db) {
            $versions[] = $name . ' ' . ($db['version'] ?? '?');
        }
        $list = $h['builtin'] + $h['feed'] + $h['learned'];
        if ($h['installed']) {
            $versions[] = sprintf(gettext('hash list %d'), $list);
        }
        $size = array_sum(array_map(fn($db) => (int)$db['size'], $sig['databases'])) + $h['size'];
        $errors = array_filter([$sig['error'], $h['error'] !== '' ? gettext('Hash feed:') . ' ' . $h['error'] : '']);
        $extra = [];
        if ($h['installed']) {
            $extra[] = [gettext('Hash list: built-in test files'), $h['builtin']];
            $extra[] = [gettext('Hash list: feed (MalwareBazaar)'), $h['feed_enabled'] ? $h['feed'] : gettext('off')];
            $extra[] = [gettext('Hash list: learned from detections'), $h['learned']];
            $extra[] = [gettext('Hashes kept for (days)'), $h['days']];
            if (!empty($h['updated'])) {
                $extra[] = [gettext('Hash feed updated'), date('Y-m-d H:i', (int)$h['updated'])];
            }
        }
        if (!empty($sig['content_date'])) {
            $extra[] = [gettext('Signatures built'), date('Y-m-d H:i', (int)$sig['content_date'])];
        }
        $checks = array_filter([$sig['last_check'], $h['last_check']]);
        $success = array_filter([$sig['last_success'], $h['updated']]);
        return [
            'version' => implode(' · ', $versions),
            'content_date' => $sig['content_date'],
            'entries' => $sig['entries'] !== null || $h['installed'] ? (int)$sig['entries'] + $list : null,
            'size' => $size ?: null,
            'last_check' => $checks ? max($checks) : null,
            'last_success' => $success ? max($success) : null,
            'error' => implode(' ', $errors),
            'note' => $h['installed'] && !$h['has_key'] ? gettext('no hash feed Auth-Key: built-in and learned hashes only') : '',
            'extra' => $extra,
        ];
    }

    public function details(): array
    {
        $rows = [];
        foreach ($this->databases() as $name => $db) {
            $rows[] = [
                'name' => $name,
                'version' => $db['version'],
                'entries' => $db['sigs'],
                'date' => $db['time'],
                'size' => $db['size'],
            ];
        }
        $h = $this->summary()['hashes'];
        if ($h['installed']) {
            foreach ([['builtin', gettext('hash list: built-in'), null], ['feed', gettext('hash list: feed'), $h['updated']],
                      ['learned', gettext('hash list: learned'), $h['learned_last']]] as [$key, $label, $date]) {
                $rows[] = ['name' => $label, 'version' => '', 'entries' => $h[$key], 'date' => $date, 'size' => null];
            }
        }
        return ['columns' => [
            ['name', gettext('Database')], ['version', gettext('Version')], ['entries', gettext('Signatures')],
            ['date', gettext('Built')], ['size', gettext('Size')],
        ], 'rows' => $rows];
    }

    /**
     * signatures (freshclam, at most once an hour, only while the engine is configured) and the hash list (feed
     * download when enabled, retention, export to the scanner, rule reload of the inspection instances)
     */
    public function update(bool $manual, array $args = []): array
    {
        $messages = [];
        $ok = true;
        $ran = false;
        if ($this->hasScanner() && is_file('/usr/local/etc/ospolicy_proxy/freshclam.conf')) {
            $before = $this->runs()[0];
            if ($before === null || time() - $before >= self::FRESHCLAM_MIN) {
                $ran = true;
                $out = $this->configd('policy_proxy freshclam', [], 1800);
                [$start, $error] = $this->runs();
                if ($start === null || $start === $before) {
                    $ok = $ok && $out === 'OK';
                    if ($out !== 'OK') {
                        $messages[] = gettext('freshclam did not run (configuration missing or another update is running).');
                    }
                } elseif ($error !== '' || $out !== 'OK') {
                    $ok = false;
                    $messages[] = $error !== '' ? $error : gettext('freshclam reported an error.');
                }
            } elseif ($manual) {
                $messages[] = gettext('Signatures were checked less than an hour ago (mirror limit), only the hash list was updated.');
            }
        }
        if ($this->hasHashes()) {
            $ran = true;
            /* "malware.py update" result, then the status: the first line holds the update's verdict */
            $lines = array_values(array_filter(explode("\n", $this->configd('policy_ips malware_update', [], 900)), 'strlen'));
            $data = json_decode($lines[0] ?? '', true);
            $this->hashState = null;
            if (!is_array($data)) {
                $ok = false;
                $messages[] = gettext('The hash list update did not answer.');
            } elseif (($data['status'] ?? '') === 'error' || !empty($data['error'])) {
                $ok = false;
                $messages[] = gettext('Hash feed:') . ' ' . Util::redact((string)($data['message'] ?? $data['error']));
            }
        }
        if (!$ran) {
            return ['ok' => true, 'skipped' => true, 'message' => implode(' ', $messages)];
        }
        return ['ok' => $ok, 'message' => implode(' ', $messages)];
    }

    public function recommendedInterval(): int
    {
        return 4 * 3600;
    }

    public function minManualInterval(): int
    {
        return 300;
    }

    public function maxAge(): int
    {
        return 3 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_updates#settings-av';
    }

    public function linkLabel(): string
    {
        return gettext('Update Settings: AntiVirus hash feed');
    }
}
