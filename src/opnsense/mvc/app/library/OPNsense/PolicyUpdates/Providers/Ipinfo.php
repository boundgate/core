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
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * IP information database of Log & Report (country, AS, provider of an address; configd policy_report ipinfo build).
 * Built from IPinfo Lite when the GeoIP source is IPinfo, else from the stock GeoIP data.
 * @package OPNsense\PolicyUpdates
 */
class Ipinfo extends Provider
{
    private const SCRIPT = '/usr/local/opnsense/scripts/policy_report/ipinfo.py';
    private const DIR = '/var/db/ospolicy/ipinfo';
    private $st = null;

    public function id(): string
    {
        return 'ipinfo';
    }

    public function name(): string
    {
        return gettext('IP information database');
    }

    public function category(): string
    {
        return self::NETWORK;
    }

    public function description(): string
    {
        return gettext('Country, AS number and provider of addresses, shown in Log & Report and the address cards.');
    }

    public function installed(): bool
    {
        return is_file(self::SCRIPT);
    }

    public function installHint(): string
    {
        return gettext('Needs the Log & Report module.');
    }

    private function st(bool $fresh = false): array
    {
        if ($this->st === null || $fresh) {
            $this->st = json_decode((string)(new Backend())->configdRun('policy_report ipinfo status'), true) ?: [];
        }
        return $this->st;
    }

    public function source(): array
    {
        $kind = (string)($this->st()['meta']['kind'] ?? '');
        if ($kind === 'ipinfo') {
            return [
                'name' => 'IPinfo Lite', 'home' => 'https://ipinfo.io/lite',
                'licence' => 'CC BY-SA 4.0 (' . gettext('attribution required') . ')',
                'licence_url' => 'https://ipinfo.io/lite', 'commercial' => 'yes',
            ];
        }
        return ['name' => gettext('Built from the GeoIP database'), 'licence' => gettext('Same as the GeoIP database')];
    }

    public function status(): array
    {
        $st = $this->st();
        $meta = $st['meta'] ?? [];
        $counts = $meta['counts'] ?? [];
        $built = isset($meta['built']) ? (int)$meta['built'] : null;
        $attempt = Util::mtime('/var/db/ospolicy/ipinfo.attempt');
        /* the attempt file is written when a build starts, a build that did not finish leaves it newer */
        $failed = $attempt !== null && ($built === null || $attempt > $built + 900) && time() - $attempt > 900;
        return [
            'version' => $meta ? (($meta['kind'] ?? '') === 'ipinfo' ? 'IPinfo Lite' : gettext('GeoIP')) : '',
            'content_date' => $built,
            'entries' => $meta ? (int)($counts['v4'] ?? 0) + (int)($counts['v6'] ?? 0) : null,
            'size' => Util::globSize(self::DIR . '/*'),
            'last_check' => max((int)$built, (int)$attempt) ?: null,
            'last_success' => $built,
            'error' => $failed ? gettext('The last rebuild did not finish (no source data or the download failed).') : '',
            'note' => !empty($st['due']) ? sprintf(gettext('Rebuild due (%s)'), (string)$st['due']) : '',
            'extra' => [
                [gettext('IPv4 ranges'), (int)($counts['v4'] ?? 0)],
                [gettext('IPv6 ranges'), (int)($counts['v6'] ?? 0)],
                [gettext('Networks with AS information'), (int)($counts['info'] ?? 0)],
            ],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        /* manual: rebuild now (downloads IPinfo Lite again); scheduled: only when due */
        $out = $this->configd('policy_report ipinfo build', [$manual ? 'force' : ''], 3600);
        $data = json_decode($out, true);
        switch (is_array($data) ? (string)($data['status'] ?? '') : '') {
            case 'ok':
                return ['ok' => true, 'message' => sprintf(gettext('Rebuilt (%s).'), (string)($data['reason'] ?? ''))];
            case 'current':
                return ['ok' => true, 'skipped' => true, 'message' => gettext('Up to date, nothing to rebuild.')];
            case 'waiting':
                return ['ok' => true, 'skipped' => true, 'message' => gettext('A failed rebuild is retried after an hour.')];
            case 'busy':
                return ['ok' => false, 'message' => gettext('Another rebuild is running.')];
            case 'failed':
                return ['ok' => false, 'message' => gettext('No source data: neither IPinfo Lite nor the GeoIP database is available.')];
        }
        return $this->jsonResult($out, 'IP information');
    }

    public function recommendedInterval(): int
    {
        return 86400;
    }

    public function minManualInterval(): int
    {
        return 1800;
    }

    public function maxAge(): int
    {
        return 14 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_report/settings';
    }

    public function linkLabel(): string
    {
        return gettext('Log & Report: Settings');
    }
}
