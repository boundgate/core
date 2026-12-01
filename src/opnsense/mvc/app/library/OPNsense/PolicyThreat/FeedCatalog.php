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

namespace OPNsense\PolicyThreat;

/**
 * Built-in IP reputation feeds. Feeds are seeded (disabled) into the model by the migration, their source
 * (urls, format, path expression) always comes from here so catalogue updates apply to existing installs.
 *
 * commercial: "yes" free for commercial use, "no" non-commercial only, "unknown" terms not published.
 * Anything but "yes" requires the licence to be acknowledged before the feed can be enabled.
 * updatefreq / min_updatefreq are in days, like the alias updatefreq (0.25 = 6 hours).
 * @package OPNsense\PolicyThreat
 */
class FeedCatalog
{
    public const FEEDS = [
        'spamhaus_drop' => [
            'name' => 'Spamhaus DROP',
            'urls' => ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'],
            'format' => 'json',
            'path_expression' => '.cidr',
            'families' => 'IPv4, IPv6',
            'licence' => 'Free for any use, including commercial, with attribution to Spamhaus. Download at most once per day. EDROP was merged into DROP in 2024.',
            'licence_url' => 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/',
            'commercial' => 'yes',
            'updatefreq' => '1',
            'min_updatefreq' => 1,
            'warning' => '',
        ],
        'feodo' => [
            'name' => 'abuse.ch Feodo Tracker (recommended)',
            'urls' => ['https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'CC0 (public domain), free for any use.',
            'licence_url' => 'https://feodotracker.abuse.ch/blocklist/',
            'commercial' => 'yes',
            'updatefreq' => '0.25',
            'min_updatefreq' => 0.04,
            'warning' => 'Botnet command and control servers. The list is often empty, an empty table is normal.',
        ],
        'firehol_level1' => [
            'name' => 'FireHOL level 1',
            'urls' => ['https://iplists.firehol.org/files/firehol_level1.netset'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'Aggregated list, inherits the terms of its sources, including DShield (CC BY-NC-SA, non-commercial use only).',
            'licence_url' => 'https://iplists.firehol.org/?ipset=firehol_level1',
            'commercial' => 'no',
            'updatefreq' => '1',
            'min_updatefreq' => 0.04,
            'warning' => 'WAN inbound only: contains private (RFC1918) and other bogon ranges. Never use it for traffic of internal networks or as destination of outbound policies.',
        ],
        'firehol_level2' => [
            'name' => 'FireHOL level 2',
            'urls' => ['https://iplists.firehol.org/files/firehol_level2.netset'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'Aggregated list, inherits the terms of its sources, including DShield (CC BY-NC-SA, non-commercial use only).',
            'licence_url' => 'https://iplists.firehol.org/?ipset=firehol_level2',
            'commercial' => 'no',
            'updatefreq' => '1',
            'min_updatefreq' => 0.04,
            'warning' => 'Attacks seen in the last 48 hours, includes dynamic addresses. Recommended for inbound traffic only.',
        ],
        'et_compromised' => [
            'name' => 'Emerging Threats compromised hosts',
            'urls' => ['https://rules.emergingthreats.net/blockrules/compromised-ips.txt'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'Licence not published. Check the terms with the provider before production or commercial use.',
            'licence_url' => 'https://rules.emergingthreats.net/',
            'commercial' => 'unknown',
            'updatefreq' => '1',
            'min_updatefreq' => 0.04,
            'warning' => '',
        ],
        'cins' => [
            'name' => 'CINS Army',
            'urls' => ['https://cinsscore.com/list/ci-badguys.txt'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'Terms of use unclear. Check the terms with the provider before production or commercial use.',
            'licence_url' => 'https://cinsscore.com/',
            'commercial' => 'unknown',
            'updatefreq' => '1',
            'min_updatefreq' => 0.04,
            'warning' => '',
        ],
        'dshield' => [
            'name' => 'DShield top attackers',
            /* block.txt lists start/end addresses, the FireHOL copy holds the same networks in CIDR notation */
            'urls' => ['https://iplists.firehol.org/files/dshield.netset'],
            'format' => 'text',
            'path_expression' => '',
            'families' => 'IPv4',
            'licence' => 'DShield / SANS ISC data, CC BY-NC-SA: non-commercial use only, attribution required.',
            'licence_url' => 'https://www.dshield.org/',
            'commercial' => 'no',
            'updatefreq' => '1',
            'min_updatefreq' => 0.04,
            'warning' => '',
        ],
    ];

    /**
     * @param string $id catalogue id
     * @return array|null catalogue entry
     */
    public static function get(string $id): ?array
    {
        return self::FEEDS[$id] ?? null;
    }

    /**
     * @param string $id catalogue id, empty for custom feeds
     * @return bool enabling requires an acknowledged licence
     */
    public static function requiresAck(string $id): bool
    {
        return isset(self::FEEDS[$id]) && self::FEEDS[$id]['commercial'] !== 'yes';
    }

    /**
     * Source of a feed: built-in feeds from the catalogue, custom feeds from their configuration.
     * @param \OPNsense\Base\FieldTypes\BaseField $feed feed node
     * @return array [urls, format, path_expression]
     */
    public static function source($feed): array
    {
        $entry = self::get((string)$feed->builtin);
        if ($entry !== null) {
            return [$entry['urls'], $entry['format'], $entry['path_expression']];
        }
        $urls = preg_split('/[\s,]+/', (string)$feed->url, -1, PREG_SPLIT_NO_EMPTY);
        return [$urls, (string)$feed->format, (string)$feed->path_expression];
    }
}
