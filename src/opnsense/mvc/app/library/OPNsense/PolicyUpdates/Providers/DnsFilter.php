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
 * DNS filter block lists: the category lists of the DNS filter profiles (Unbound blocklist handler ospolicy_bl.py)
 * and the stock Unbound blocklists; both are loaded by configd "unbound dnsbl" (run by configd policy_dns update).
 * The handler downloads a list again when its cached copy is older than the module interval (update_interval,
 * hours); an update from here expires the cached copies first, a failed download keeps the old copy.
 * @package OPNsense\PolicyUpdates
 */
class DnsFilter extends Provider
{
    private const CACHE = '/var/db/ospolicy_dns/cache';
    private $state = null;

    public function id(): string
    {
        return 'dnsfilter';
    }

    public function name(): string
    {
        return gettext('DNS filter block lists');
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return gettext('Domain lists of the DNS filter profiles and the stock DNS blocklists of the resolver.');
    }

    public function source(): array
    {
        $providers = [];
        $licences = [];
        foreach ($this->usedCategories() as $id) {
            $c = \OPNsense\PolicyDns\Catalog::get($id);
            if ($c !== null) {
                $providers[$c['provider'] ?? ''] = true;
                $licences[($c['licence'] ?? '') . (($c['commercial'] ?? '') !== 'yes' ? ' (' . gettext('non-commercial / opt-in') . ')' : '')] = true;
            }
        }
        return [
            'name' => $providers ? implode(', ', array_filter(array_keys($providers))) : gettext('Per list, see details'),
            'licence' => $licences ? implode(', ', array_filter(array_keys($licences))) : gettext('Per list, see details'),
            'licence_url' => '',
            'commercial' => 'mixed',
        ];
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\PolicyDns\Catalog') &&
            is_file('/usr/local/opnsense/scripts/unbound/blocklists/ospolicy_bl.py');
    }

    public function installHint(): string
    {
        return gettext('Needs the DNS filter module.');
    }

    private function state(bool $fresh = false): array
    {
        if ($this->state === null || $fresh) {
            $this->state = json_decode((string)(new Backend())->configdRun('policy_dns state'), true) ?: [];
        }
        return $this->state;
    }

    private function usedCategories(): array
    {
        return array_keys($this->state()['applied']['categories'] ?? []);
    }

    private function stockLists(): int
    {
        $count = 0;
        if (class_exists('\OPNsense\Unbound\Unbound')) {
            foreach ((new \OPNsense\Unbound\Unbound())->dnsbl->blocklist->iterateItems() as $bl) {
                $count += (string)$bl->enabled === '1' ? 1 : 0;
            }
        }
        return $count;
    }

    public function enabled(): bool
    {
        return count($this->usedCategories()) > 0 || $this->stockLists() > 0;
    }

    public function disabledReason(): string
    {
        return gettext('No DNS filter profile with block lists is in use.');
    }

    public function status(): array
    {
        $st = $this->state();
        $cats = $st['applied']['categories'] ?? [];
        $errors = [];
        $oldest = null;
        $newest = null;
        foreach ($cats as $id => $c) {
            if (!empty($c['error'])) {
                $errors[] = $id . ': ' . $c['error'];
            }
            /* > 1: a copy whose download failed during an update still carries the expiry mark (mtime 1) */
            if (!empty($c['updated']) && (int)$c['updated'] > 1) {
                $oldest = $oldest === null ? (int)$c['updated'] : min($oldest, (int)$c['updated']);
                $newest = max((int)$newest, (int)$c['updated']);
            }
        }
        $dnsbl = $st['dnsbl'] ?? [];
        $applied = isset($st['applied']['time']) ? (int)$st['applied']['time'] : null;
        return [
            'version' => '',
            'content_date' => $oldest,
            'entries' => isset($dnsbl['loaded_domains']) ? (int)$dnsbl['loaded_domains'] : null,
            'size' => isset($dnsbl['size']) ? (int)$dnsbl['size'] : null,
            'last_check' => isset($dnsbl['mtime']) ? (int)$dnsbl['mtime'] : $applied,
            'last_success' => $errors ? $newest : (isset($dnsbl['mtime']) ? (int)$dnsbl['mtime'] : $newest),
            'error' => Util::redact(implode('; ', $errors)),
            'warning' => empty($st['unbound_running']) && $this->enabled() ? gettext('The DNS resolver is not running.') : '',
            'extra' => [
                [gettext('Filter lists'), count($cats)],
                [gettext('Stock DNS blocklist policies'), $this->stockLists()],
            ],
        ];
    }

    public function details(): array
    {
        $rows = [];
        foreach ($this->state()['applied']['categories'] ?? [] as $id => $c) {
            $meta = \OPNsense\PolicyDns\Catalog::get($id) ?? [];
            $rows[] = [
                'name' => (string)($meta['name'] ?? $id),
                'source' => (string)($meta['provider'] ?? ''),
                'licence' => (string)($meta['licence'] ?? ''),
                'licence_url' => (string)($meta['licence_url'] ?? ''),
                'url' => Util::url((string)($meta['url'] ?? '')),
                'entries' => (int)($c['entries'] ?? 0),
                'date' => (int)($c['updated'] ?? 0) > 1 ? (int)$c['updated'] : null,
                'status' => !empty($c['error']) ? 'failed' : 'ok',
                'error' => Util::redact((string)($c['error'] ?? '')),
            ];
        }
        return ['columns' => [
            ['name', gettext('List')], ['source', gettext('Source')], ['licence', gettext('Licence')],
            ['entries', gettext('Entries')], ['date', gettext('Downloaded')], ['status', gettext('Status')],
        ], 'rows' => $rows];
    }

    public function update(bool $manual, array $args = []): array
    {
        /* expire the cached copies so the handler downloads them now, remember their times for failures */
        $times = [];
        foreach ($this->usedCategories() as $id) {
            $file = self::CACHE . '/' . basename($id) . '.txt';
            if (is_file($file)) {
                $times[$file] = filemtime($file);
                @touch($file, 1);
            }
        }
        $out = $this->configd('policy_dns update', [], 1800);
        $failed = [];
        foreach ($this->state(true)['applied']['categories'] ?? [] as $id => $c) {
            if (!empty($c['error'])) {
                $failed[] = $id . ': ' . $c['error'];
            }
        }
        /* a failed download keeps the old copy: give it back its real age */
        foreach ($times as $file => $mtime) {
            if (is_file($file) && filemtime($file) <= 1) {
                @touch($file, $mtime);
            }
        }
        if ($out !== 'OK') {
            return ['ok' => false, 'message' => gettext('Loading the DNS block lists failed.') . ($failed ? ' ' . implode('; ', $failed) : '')];
        }
        return ['ok' => !$failed, 'message' => implode('; ', $failed)];
    }

    private function model()
    {
        return new \OPNsense\PolicyDns\PolicyDns();
    }

    public function nativeInterval(): ?int
    {
        return max(1, (int)(string)$this->model()->general->update_interval) * 3600;
    }

    public function nativeChoices(): array
    {
        return [
            3600 => gettext('Every hour'), 4 * 3600 => gettext('Every 4 hours'), 6 * 3600 => gettext('Every 6 hours'),
            12 * 3600 => gettext('Every 12 hours'), 86400 => gettext('Daily'), 604800 => gettext('Weekly'),
        ];
    }

    public function setNativeInterval(int $seconds): void
    {
        $mdl = $this->model();
        $mdl->general->update_interval = (string)max(1, min(168, intdiv($seconds, 3600)));
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        /* the handler reads its interval from the rendered configuration */
        (new Backend())->configdRun('template reload OPNsense/PolicyDns');
    }

    public function maxAge(): int
    {
        return max(3 * 86400, 3 * (int)$this->nativeInterval());
    }

    public function link(): string
    {
        return '/ui/policy_dns/profile';
    }

    public function linkLabel(): string
    {
        return gettext('Security Profiles: DNS Filter');
    }
}
