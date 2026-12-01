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

use OPNsense\PolicyUpdates\Providers;

/**
 * All items of System > Updates in display order. Providers of optional modules are always listed, they report
 * "not installed" themselves; list providers (threat feeds, URL tables) only exist for configured entries.
 * @package OPNsense\PolicyUpdates
 */
class Registry
{
    /** items whose module cron job steps aside for the update scheduler (see plugins.inc.d/policy_updates.inc) */
    public const OWNED = ['av', 'ips', 'webcat', 'dnsfilter', 'isdb', 'ipinfo', 'acme', 'geocity'];

    private static $all = null;

    /**
     * @param bool $fresh build the list again
     * @return Provider[] id => provider
     */
    public static function all(bool $fresh = false): array
    {
        if (self::$all !== null && !$fresh) {
            return self::$all;
        }
        $list = [
            new Providers\Antivirus(),
            new Providers\Ips(),
            new Providers\AppControl(),
            new Providers\WebCategories(),
            new Providers\DnsFilter(),
        ];
        $list = array_merge($list, self::safe(fn() => Providers\ThreatFeed::all()));
        $list[] = new Providers\Geoip();
        $list[] = new Providers\Ipinfo();
        $list[] = new Providers\GeoCity();
        $list[] = new Providers\Isdb();
        $list[] = new Providers\Asn();
        $list = array_merge($list, self::safe(fn() => Providers\UrlAlias::all()));
        $list[] = new Providers\HostAliases();
        $list[] = new Providers\Bogons();
        $list[] = new Providers\Firmware();
        $list[] = new Providers\Acme();
        self::$all = [];
        foreach ($list as $provider) {
            $id = $provider->id();
            while (isset(self::$all[$id])) {
                $id .= '_';
            }
            self::$all[$id] = $provider;
        }
        return self::$all;
    }

    private static function safe(callable $fn): array
    {
        try {
            return $fn();
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'policy_updates: ' . $e->getMessage());
            return [];
        }
    }

    public static function get(string $id): ?Provider
    {
        return self::all()[$id] ?? null;
    }

    /**
     * @param Provider $p provider
     * @return bool installed (an exception of a broken module counts as not installed)
     */
    public static function installed(Provider $p): bool
    {
        try {
            return $p->installed();
        } catch (\Throwable $e) {
            return false;
        }
    }
}
