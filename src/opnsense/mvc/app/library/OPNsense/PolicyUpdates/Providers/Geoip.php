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
 * GeoIP database of the stock alias updater (alias.geoip.url, configd filter update geoip). Country addresses
 * (Geography) use it; the stock updater downloads it again once a day while such addresses exist.
 * The download URL contains the provider token: it is never shown unredacted.
 * @package OPNsense\PolicyUpdates
 */
class Geoip extends Provider
{
    private const STATS = '/usr/local/share/GeoIP/alias.stats';
    private const DIR = '/usr/local/share/GeoIP/alias';
    /* shipped with the core package, used while no source URL is configured */
    private const BUNDLED = '/usr/local/share/boundgate/geoip-country-lite.csv.gz';

    public function id(): string
    {
        return 'geoip';
    }

    public function name(): string
    {
        return gettext('GeoIP database');
    }

    public function category(): string
    {
        return self::NETWORK;
    }

    public function description(): string
    {
        return gettext('Country address ranges used by Geography addresses and country lookups.');
    }

    private function url(): string
    {
        return class_exists('\OPNsense\Firewall\Alias') ? (string)(new \OPNsense\Firewall\Alias())->geoip->url : '';
    }

    public function source(): array
    {
        $url = $this->url();
        if (strpos($url, 'ipinfo.io/') !== false) {
            return [
                'name' => 'IPinfo Lite', 'home' => 'https://ipinfo.io/lite', 'url' => Util::url($url),
                'licence' => 'CC BY-SA 4.0 (' . gettext('attribution required') . ')',
                'licence_url' => 'https://ipinfo.io/lite', 'commercial' => 'yes',
            ];
        } elseif (strpos($url, 'maxmind.com/') !== false) {
            return [
                'name' => 'MaxMind GeoLite2 Country', 'home' => 'https://dev.maxmind.com/geoip/geolite2-free-geolocation-data',
                'url' => Util::url($url), 'licence' => 'GeoLite2 End User License Agreement',
                'licence_url' => 'https://www.maxmind.com/en/geolite2/eula', 'commercial' => 'yes',
            ];
        }
        if ($url === '' && is_file(self::BUNDLED)) {
            /* no source configured: the country database the product package ships (filter_geoip.conf) */
            return [
                'name' => 'DB-IP IP to Country Lite (' . gettext('included') . ')', 'home' => 'https://db-ip.com',
                'url' => 'https://db-ip.com/db/download/ip-to-country-lite',
                'licence' => 'CC BY 4.0 (' . gettext('IP Geolocation by DB-IP') . ')',
                'licence_url' => 'https://creativecommons.org/licenses/by/4.0/', 'commercial' => 'yes',
            ];
        }
        return ['name' => $url !== '' ? gettext('Custom URL') : gettext('Not configured'), 'url' => Util::url($url)];
    }

    public function enabled(): bool
    {
        return $this->url() !== '' || is_file(self::BUNDLED);
    }

    public function disabledReason(): string
    {
        return gettext('No GeoIP database source is configured.');
    }

    private function geoAliases(): int
    {
        $count = 0;
        if (class_exists('\OPNsense\Firewall\Alias')) {
            foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $alias) {
                $count += (string)$alias->type === 'geoip' && (string)$alias->enabled !== '0' ? 1 : 0;
            }
        }
        return $count;
    }

    public function status(): array
    {
        $stats = Util::json(self::STATS);
        $ts = Util::time($stats['timestamp'] ?? null);
        return [
            'version' => '',
            'content_date' => $ts,
            'entries' => isset($stats['address_count']) ? (int)$stats['address_count'] : null,
            'size' => Util::globSize(self::DIR . '/*'),
            'last_check' => $ts,
            'last_success' => !empty($stats['address_count']) ? $ts : null,
            'error' => $this->enabled() && $stats && empty($stats['address_count']) ? gettext('The last download produced no address ranges.') : '',
            'extra' => [
                [gettext('Countries'), (int)($stats['file_count'] ?? 0)],
                [gettext('Geography addresses'), $this->geoAliases()],
            ],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $before = Util::json(self::STATS)['timestamp'] ?? null;
        $out = $this->configd('filter update geoip', [], 1800);
        $stats = Util::json(self::STATS);
        $ok = ($stats['timestamp'] ?? null) !== $before && !empty($stats['address_count']);
        /* same follow-up as the GeoIP settings page: reload country addresses, rebuild the IP information database */
        $backend = new Backend();
        $backend->configdRun('filter refresh_aliases', true);
        if (is_file('/usr/local/opnsense/scripts/policy_report/ipinfo.py')) {
            $backend->configdRun('policy_report ipinfo build', true);
        }
        if ($ok) {
            return ['ok' => true, 'message' => sprintf(gettext('%s address ranges in %d countries.'),
                number_format((int)$stats['address_count']), (int)($stats['file_count'] ?? 0))];
        }
        return ['ok' => false, 'message' => Util::redact($out !== '' && $out !== 'OK' ? substr($out, 0, 400) : gettext('The download failed or produced no address ranges, see the system log.'))];
    }

    public function scheduling(): string
    {
        return 'stock';
    }

    public function stockSchedule(): string
    {
        return $this->geoAliases() > 0
            ? gettext('Daily (alias updater, while Geography addresses exist)')
            : gettext('Only when Geography addresses exist, or on request');
    }

    public function stockNext(): ?int
    {
        $ts = Util::time(Util::json(self::STATS)['timestamp'] ?? null);
        return $this->enabled() && $this->geoAliases() > 0 && $ts ? max(time() + 60, $ts + 86400) : null;
    }

    public function minManualInterval(): int
    {
        return 1800;
    }

    public function maxAge(): int
    {
        return $this->geoAliases() > 0 ? 7 * 86400 : 0;
    }

    public function link(): string
    {
        return '/ui/policy_updates#settings-geoip';
    }

    public function linkLabel(): string
    {
        return gettext('Update Settings: GeoIP source');
    }
}
