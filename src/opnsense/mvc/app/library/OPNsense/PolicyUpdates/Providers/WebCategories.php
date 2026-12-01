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

use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * Web filter categories (UT1 lists of the proxy-based web filter, configd policy_proxy categories).
 * The interval is the module setting "categories_update" (daily | weekly | never).
 * @package OPNsense\PolicyUpdates
 */
class WebCategories extends Provider
{
    private const STATUS = '/var/db/ospolicy_proxy/categories.status.json';
    private const DB = '/var/db/ospolicy_proxy/categories.db';
    private const CATALOG = '/usr/local/opnsense/scripts/policy_proxy/categories.json';
    private const SETTINGS = '/usr/local/etc/ospolicy_proxy/settings.json';

    public function id(): string
    {
        return 'webcat';
    }

    public function name(): string
    {
        return gettext('Web filter categories');
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return gettext('Domain and URL category lists of the web filter profiles (proxy-based inspection).');
    }

    public function source(): array
    {
        $src = Util::json(self::CATALOG)['source'] ?? [];
        $url = (string)(Util::json(self::STATUS)['url'] ?? ($src['url'] ?? ''));
        return [
            'name' => (string)($src['name'] ?? 'UT1 web categories'),
            'home' => (string)($src['home'] ?? ''),
            'url' => Util::url($url),
            'licence' => (string)($src['licence'] ?? ''),
            'licence_url' => (string)($src['licence_url'] ?? ''),
            'attribution' => (string)($src['attribution'] ?? ''),
            'commercial' => 'yes',
        ];
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\PolicyProxy\Catalog') && is_file(self::CATALOG);
    }

    public function installHint(): string
    {
        return gettext('Needs the proxy-based inspection module.');
    }

    public function enabled(): bool
    {
        return !empty(Util::json(self::SETTINGS)['proxy']);
    }

    public function disabledReason(): string
    {
        return gettext('No proxy-based web filter is in use.');
    }

    public function status(): array
    {
        $st = Util::json(self::STATUS);
        $lm = Util::time($st['last_modified'] ?? null);
        $ok = ($st['status'] ?? 'ok') !== 'error';
        return [
            'version' => $lm ? date('Y-m-d H:i', $lm) : '',
            'content_date' => $lm ?? (isset($st['updated']) ? (int)$st['updated'] : null),
            'entries' => isset($st['domains']) ? (int)$st['domains'] + (int)($st['urls'] ?? 0) : null,
            'size' => Util::size(self::DB),
            'last_check' => isset($st['checked']) ? (int)$st['checked'] : null,
            'last_success' => $ok && isset($st['checked']) ? (int)$st['checked'] : (isset($st['updated']) ? (int)$st['updated'] : null),
            'error' => Util::redact((string)($st['error'] ?? '')),
            'extra' => [
                [gettext('Domains'), (int)($st['domains'] ?? 0)],
                [gettext('URLs'), (int)($st['urls'] ?? 0)],
                [gettext('Categories'), count($st['per_category'] ?? [])],
            ],
        ];
    }

    public function details(): array
    {
        $st = Util::json(self::STATUS);
        $labels = [];
        foreach (Util::json(self::CATALOG)['categories'] ?? [] as $c) {
            if (!empty($c['id'])) {
                $labels[$c['id']] = (string)($c['label'] ?? $c['name'] ?? $c['id']);
            }
        }
        $rows = [];
        foreach ($st['per_category'] ?? [] as $id => $count) {
            $rows[] = ['name' => $labels[$id] ?? $id, 'id' => $id, 'entries' => (int)$count];
        }
        usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        return ['columns' => [['name', gettext('Category')], ['id', gettext('List')], ['entries', gettext('Entries')]], 'rows' => $rows];
    }

    public function update(bool $manual, array $args = []): array
    {
        /* not forced: the list is downloaded when the server has a newer one (Last-Modified) */
        return $this->jsonResult($this->configd('policy_proxy categories', [''], 3600), 'categories');
    }

    private function model()
    {
        return new \OPNsense\PolicyProxy\PolicyProxy();
    }

    public function nativeInterval(): ?int
    {
        $v = (string)$this->model()->general->categories_update;
        return $v === 'weekly' ? 604800 : 86400;
    }

    public function nativeChoices(): array
    {
        return [86400 => gettext('Daily'), 604800 => gettext('Weekly')];
    }

    public function setNativeInterval(int $seconds): void
    {
        $mdl = $this->model();
        if ((string)$mdl->general->categories_update !== 'never') {
            $mdl->general->categories_update = $seconds >= 604800 ? 'weekly' : 'daily';
            $this->store($mdl);
        }
    }

    public function nativeAuto(): ?bool
    {
        return (string)$this->model()->general->categories_update !== 'never';
    }

    public function setNativeAuto(bool $on): void
    {
        $mdl = $this->model();
        $cur = (string)$mdl->general->categories_update;
        if ($on && $cur === 'never') {
            $mdl->general->categories_update = 'daily';
        } elseif (!$on) {
            $mdl->general->categories_update = 'never';
        }
        $this->store($mdl);
    }

    private function store($mdl): void
    {
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
    }

    public function maxAge(): int
    {
        return 10 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_proxy/webfilter';
    }

    public function linkLabel(): string
    {
        return gettext('Security Profiles: Web Filter');
    }
}
