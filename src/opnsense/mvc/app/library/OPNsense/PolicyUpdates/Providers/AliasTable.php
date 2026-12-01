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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * Downloaded firewall alias (URL table / URL JSON), refreshed by the stock alias updater (update_tables.py, every
 * minute, per alias TTL = updatefreq). "Update now" expires the alias and runs the stock updater for it
 * (configd policy_updates alias, scripts/policy_updates/alias_refresh.py).
 * @package OPNsense\PolicyUpdates
 */
abstract class AliasTable extends Provider
{
    public const TABLES = '/var/db/aliastables';
    private static $logErrors = null;

    /** @return string firewall alias name */
    abstract protected function aliasName(): string;

    /** @return string updatefreq in days ('' = never) */
    abstract protected function updatefreq(): string;

    /** @return string[] download URLs */
    abstract protected function urls(): array;

    /**
     * last alias errors of the stock updater per alias name, from the firewall log
     * @return array name => [time, message]
     */
    public static function logErrors(): array
    {
        if (self::$logErrors === null) {
            self::$logErrors = [];
            foreach (Util::tail('/var/log/firewall/latest.log', 262144) as $line) {
                if (preg_match('/^\S+\s+(\S+)\s.*?(?:alias resolve error (\S+) \((.*)\)|Error loading alias \[([^\]]+)\]:?\s*(.*))$/', $line, $m)) {
                    $name = $m[2] !== '' ? $m[2] : ($m[4] ?? '');
                    $msg = $m[2] !== '' ? $m[3] : ($m[5] ?? '');
                    $ts = strtotime($m[1]);
                    if ($name !== '' && $ts) {
                        self::$logErrors[$name] = [$ts, Util::redact($msg)];
                    }
                }
            }
        }
        return self::$logErrors;
    }

    protected function file(string $kind): string
    {
        return self::TABLES . '/' . $this->aliasName() . ($kind === '' ? '' : '.' . $kind) . '.txt';
    }

    public function status(): array
    {
        $checked = Util::mtime($this->file('md5'));
        $changed = Util::mtime($this->file('self'));
        $entries = Util::countLines($this->file(''));
        $error = '';
        $err = self::logErrors()[$this->aliasName()] ?? null;
        if ($err !== null && ($checked === null || $err[0] >= $checked - 5)) {
            $error = $err[1];
        } elseif ($this->enabled() && $checked !== null && !$entries) {
            $error = gettext('The list is empty: the download failed or the source has no entries.');
        }
        return [
            'version' => '',
            'content_date' => $changed,
            'entries' => $entries,
            'size' => Util::size($this->file('')),
            'last_check' => $checked,
            'last_success' => $error === '' ? $checked : $changed,
            'error' => $error,
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $out = $this->configd('policy_updates alias', [$this->aliasName()], 1800);
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => false, 'message' => gettext('The alias updater did not answer.')];
        }
        $alias = $data['aliases'][$this->aliasName()] ?? [];
        if (!empty($alias['error']) || ($data['status'] ?? '') !== 'ok') {
            return ['ok' => false, 'message' => Util::redact((string)($alias['error'] ?? '') ?: implode('; ', $data['messages'] ?? []))];
        }
        return ['ok' => true, 'message' => sprintf(gettext('%s entries loaded.'), number_format((int)($alias['entries'] ?? 0)))];
    }

    public function scheduling(): string
    {
        return 'stock';
    }

    public function nativeInterval(): ?int
    {
        $days = (float)$this->updatefreq();
        if ($days > 0 && abs($days - 0.04) < 0.00001) {
            /* "0.04" is how hourly is stored (ThreatFeed::setInterval(), the stock field keeps two decimals) */
            return 3600;
        }
        return $days > 0 ? (int)round($days * 86400) : null;
    }

    public function nativeChoices(): array
    {
        return [
            3600 => gettext('Every hour'), 6 * 3600 => gettext('Every 6 hours'), 12 * 3600 => gettext('Every 12 hours'),
            86400 => gettext('Daily'), 604800 => gettext('Weekly'),
        ];
    }

    /** @return string days for updatefreq */
    protected static function days(int $seconds): string
    {
        return rtrim(rtrim(sprintf('%.4f', $seconds / 86400), '0'), '.');
    }

    public function stockSchedule(): string
    {
        $interval = $this->nativeInterval();
        if ($interval === null) {
            return gettext('Only when the firewall rules are reloaded (no refresh frequency set)');
        }
        $choices = $this->nativeChoices();
        return ($choices[$interval] ?? \OPNsense\PolicyUpdates\Overview::intervalLabel((int)$interval)) . ' ' .
            gettext('(alias updater)');
    }

    public function stockNext(): ?int
    {
        $interval = $this->nativeInterval();
        $checked = Util::mtime($this->file('md5'));
        if ($interval === null || !$this->enabled()) {
            return null;
        }
        return $checked ? max(time() + 60, $checked + $interval + 60) : time() + 60;
    }

    public function maxAge(): int
    {
        $interval = $this->nativeInterval();
        return $interval ? max(3 * $interval, 86400) : 0;
    }

    public function source(): array
    {
        $urls = array_map([Util::class, 'url'], $this->urls());
        return ['name' => parse_url($urls[0] ?? '', PHP_URL_HOST) ?: '', 'url' => implode(' ', $urls)];
    }

    /** reload the alias configuration of the stock updater after a frequency change */
    protected function reloadTables(): void
    {
        Config::getInstance()->save();
        (new Backend())->configdRun('template reload OPNsense/Filter');
    }
}
