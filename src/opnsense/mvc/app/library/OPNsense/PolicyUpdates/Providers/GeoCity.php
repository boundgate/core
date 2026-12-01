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
use OPNsense\PolicyUpdates\GeoCity as GeoCityModel;
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * MaxMind GeoLite2 City (city level locations of the VPN Location Map; configd policy_geocity update). An extra
 * source: the IP information database (IPinfo Lite) stays the main IP data. Off until switched on in the update
 * settings with a MaxMind account ID and licence key; MaxMind publishes it twice a week, it is fetched weekly.
 * @package OPNsense\PolicyUpdates
 */
class GeoCity extends Provider
{
    private const SCRIPT = '/usr/local/opnsense/scripts/policy_geocity/geocity.py';
    private $st = null;

    public function id(): string
    {
        return 'geocity';
    }

    public function name(): string
    {
        return gettext('City level locations');
    }

    public function category(): string
    {
        return self::NETWORK;
    }

    public function description(): string
    {
        return gettext('Approximate city and coordinates of addresses (VPN Location Map), next to the IP information database.');
    }

    public function installed(): bool
    {
        return is_file(self::SCRIPT);
    }

    private function st(): array
    {
        if ($this->st === null) {
            $this->st = json_decode((string)(new Backend())->configdRun('policy_geocity status'), true) ?: [];
        }
        return $this->st;
    }

    public function source(): array
    {
        return [
            'name' => 'MaxMind GeoLite2 City', 'home' => 'https://dev.maxmind.com/geoip/geolite2-free-geolocation-data',
            'url' => 'https://download.maxmind.com/geoip/databases/GeoLite2-City/download',
            'licence' => 'GeoLite2 End User License Agreement (' .
                gettext('attribution: "This product includes GeoLite2 data created by MaxMind"') . ')',
            'licence_url' => 'https://www.maxmind.com/en/geolite2/eula', 'commercial' => 'yes',
        ];
    }

    public function enabled(): bool
    {
        return (string)(new GeoCityModel())->enabled === '1';
    }

    public function disabledReason(): string
    {
        return gettext('Off: switch it on with a MaxMind account ID and licence key in the update settings.');
    }

    public function status(): array
    {
        $st = $this->st();
        $meta = $st['meta'] ?? [];
        $downloaded = isset($meta['downloaded']) ? (int)$meta['downloaded'] : null;
        return [
            'version' => !empty($meta['build_epoch']) ? date('Y-m-d', (int)$meta['build_epoch']) : '',
            'content_date' => !empty($meta['build_epoch']) ? (int)$meta['build_epoch'] : null,
            'entries' => isset($meta['node_count']) ? (int)$meta['node_count'] : null,
            'size' => $meta['size'] ?? Util::globSize('/var/db/ospolicy/geocity/*.mmdb'),
            'last_check' => !empty($st['attempt']) ? (int)$st['attempt'] : $downloaded,
            'last_success' => $downloaded,
            'error' => $this->enabled() ? (string)($st['error'] ?? '') : '',
            'note' => ($meta['kind'] ?? '') === 'test' ? gettext('MaxMind test database (lab)') : '',
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $out = $this->configd('policy_geocity update', [$manual ? 'force' : ''], 1800);
        $data = json_decode($out, true);
        switch (is_array($data) ? (string)($data['status'] ?? '') : '') {
            case 'ok':
                return ['ok' => true, 'message' => ($data['reason'] ?? '') === 'unchanged'
                    ? gettext('Unchanged at MaxMind, nothing downloaded.') : gettext('Downloaded and checked.')];
            case 'current':
                return ['ok' => true, 'skipped' => true, 'message' => gettext('Up to date (weekly download).')];
            case 'disabled':
                return ['ok' => true, 'skipped' => true, 'message' => gettext('Off.')];
            case 'waiting':
                return ['ok' => false, 'skipped' => true, 'message' => gettext('One download attempt per hour (MaxMind limits downloads per day).') .
                    (!empty($data['message']) ? ' ' . Util::redact((string)$data['message']) : '')];
            case 'busy':
                return ['ok' => false, 'message' => gettext('Another download is running.')];
            case 'failed':
                return ['ok' => false, 'message' => Util::redact((string)($data['message'] ?? gettext('The download failed.')))];
        }
        return $this->jsonResult($out, 'GeoLite2 City');
    }

    public function recommendedInterval(): int
    {
        return 7 * 86400;
    }

    public function minManualInterval(): int
    {
        return 3600;
    }

    public function maxAge(): int
    {
        return $this->enabled() ? 30 * 86400 : 0;
    }

    public function link(): string
    {
        return '/ui/policy_updates#settings-geocity';
    }

    public function linkLabel(): string
    {
        return gettext('Update Settings: City level locations');
    }
}
