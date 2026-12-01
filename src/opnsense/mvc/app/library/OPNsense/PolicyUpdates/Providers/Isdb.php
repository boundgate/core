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
 * Internet Service Database: the vendor address lists (scripts/policy_isdb/isdb.py via configd policy_isdb update).
 * isdb.py keeps a cadence per source and the rate limits of the vendors (also for forced updates), so the
 * scheduler runs it every hour. "Automatic updates" is the module setting general.enabled.
 * @package OPNsense\PolicyUpdates
 */
class Isdb extends Provider
{
    private $st = null;

    public function id(): string
    {
        return 'isdb';
    }

    public function name(): string
    {
        return gettext('Internet Service Database');
    }

    public function category(): string
    {
        return self::NETWORK;
    }

    public function description(): string
    {
        return gettext('Address ranges of cloud and internet services, published by the vendors and downloaded by this firewall.');
    }

    public function source(): array
    {
        return [
            'name' => gettext('Vendor-published address lists (Microsoft, AWS, Google, Cloudflare, GitHub, ...)'),
            'licence' => gettext('Terms of each vendor, see details; the data is downloaded by this firewall and never redistributed.'),
            'commercial' => 'yes',
        ];
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\PolicyIsdb\Catalog');
    }

    public function installHint(): string
    {
        return gettext('Needs the Internet Service Database module.');
    }

    private function st(bool $fresh = false): array
    {
        if ($this->st === null || $fresh) {
            $this->st = json_decode((string)(new Backend())->configdRun('policy_isdb status'), true) ?: [];
        }
        return $this->st;
    }

    private function disabledSources(): array
    {
        return array_filter(explode(',', (string)(new \OPNsense\PolicyIsdb\PolicyIsdb())->general->disabled_sources));
    }

    public function status(): array
    {
        $st = $this->st();
        $catalog = \OPNsense\PolicyIsdb\Catalog::sources();
        $disabled = $this->disabledSources();
        $records = 0;
        $checked = 0;
        $changed = 0;
        $ok = 0;
        $total = 0;
        $errors = [];
        foreach ($catalog as $sid => $src) {
            if (($src['format'] ?? '') === 'static' || in_array($sid, $disabled, true)) {
                continue;
            }
            $total++;
            $s = $st['sources'][$sid] ?? [];
            $records += (int)($s['records'] ?? 0);
            $checked = max($checked, (int)($s['checked'] ?? 0));
            $changed = max($changed, (int)($s['changed'] ?? 0));
            if (($s['status'] ?? '') === 'error') {
                $errors[] = ($src['name'] ?? $sid) . ': ' . ($s['error'] ?? '');
            } elseif (!empty($s['has_data']) || in_array($s['status'] ?? '', ['ok', 'unchanged'], true)) {
                $ok++;
            }
        }
        return [
            'version' => '',
            'content_date' => $changed ?: null,
            'entries' => $records,
            'size' => Util::globSize('/var/db/ospolicy/isdb/sources/*'),
            'last_check' => $checked ?: null,
            'last_success' => !empty($st['built']) ? (int)$st['built'] : null,
            'error' => Util::redact(implode('; ', $errors)),
            'note' => sprintf(gettext('%d of %d sources OK'), $ok, $total) . (!empty($st['running']) ? ' · ' . gettext('update running') : ''),
            'extra' => [[gettext('Sources'), $total], [gettext('Sources with data'), $ok]],
        ];
    }

    public function details(): array
    {
        $st = $this->st();
        $disabled = $this->disabledSources();
        $rows = [];
        foreach (\OPNsense\PolicyIsdb\Catalog::sources() as $sid => $src) {
            if (($src['format'] ?? '') === 'static') {
                continue;
            }
            $s = $st['sources'][$sid] ?? [];
            $rows[] = [
                'id' => $sid,
                'name' => (string)$src['name'],
                'source' => (string)($src['vendor'] ?? ''),
                'terms' => (string)($src['terms'] ?? ''),
                'url' => Util::url(preg_replace('/\?.*$/', '', (string)($src['urls'][0] ?? ''))),
                'interval' => (int)($src['interval'] ?? 0),
                'entries' => (int)($s['records'] ?? 0),
                'version' => (string)($s['version'] ?? ''),
                'checked' => !empty($s['checked']) ? (int)$s['checked'] : null,
                'date' => !empty($s['changed']) ? (int)$s['changed'] : null,
                'status' => in_array($sid, $disabled, true) ? 'disabled' : (($s['status'] ?? '') === 'error' ? 'failed' : (!empty($s['checked']) ? 'ok' : 'pending')),
                'error' => Util::redact((string)($s['error'] ?? '')),
                'update' => !in_array($sid, $disabled, true),
            ];
        }
        return ['columns' => [
            ['name', gettext('Source')], ['source', gettext('Vendor')], ['entries', gettext('Ranges')],
            ['interval', gettext('Cadence')], ['checked', gettext('Last check')], ['date', gettext('Changed')],
            ['status', gettext('Status')],
        ], 'rows' => $rows, 'item_action' => 'source'];
    }

    public function update(bool $manual, array $args = []): array
    {
        $params = $manual ? ['force'] : [''];
        if (!empty($args['source']) && preg_match('/^[a-z0-9_]{1,40}$/', (string)$args['source'])) {
            $params = ['force', (string)$args['source']];
        }
        $res = $this->jsonResult($this->configd('policy_isdb update', $params, 3600), 'ISDB');
        if ($res['ok']) {
            /* source failures are kept per source by isdb.py (the last good data stays in use) */
            $failed = [];
            foreach ($this->st(true)['sources'] ?? [] as $sid => $s) {
                if (($s['status'] ?? '') === 'error' && (empty($args['source']) || $args['source'] === $sid)) {
                    $failed[] = $sid . ': ' . ($s['error'] ?? '');
                }
            }
            if ($failed) {
                return ['ok' => false, 'message' => Util::redact(implode('; ', $failed))];
            }
        }
        return $res;
    }

    public function recommendedInterval(): int
    {
        return 3600;
    }

    public function nativeAuto(): ?bool
    {
        return (string)(new \OPNsense\PolicyIsdb\PolicyIsdb())->general->enabled === '1';
    }

    public function setNativeAuto(bool $on): void
    {
        $mdl = new \OPNsense\PolicyIsdb\PolicyIsdb();
        $mdl->general->enabled = $on ? '1' : '0';
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
    }

    public function maxAge(): int
    {
        return 7 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_isdb/database';
    }

    public function linkLabel(): string
    {
        return gettext('Policy & Objects: Internet Service Database');
    }
}
