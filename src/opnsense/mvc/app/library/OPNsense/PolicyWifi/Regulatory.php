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

namespace OPNsense\PolicyWifi;

use OPNsense\Core\Config;

/**
 * Regulatory data of the WiFi controller: channels per country and band from wireless-regdb (the database the
 * OpenWrt access points use; scripts/policy_wifi/regdb.json, built by boundgate/tools/wifi-regdb/gen.py), country
 * names from the system's ISO 3166 table and the default country from the firewall's time zone.
 * @package OPNsense\PolicyWifi
 */
class Regulatory
{
    const REGDB = '/usr/local/opnsense/scripts/policy_wifi/regdb.json';
    /* FreeBSD: code, alpha-3, numeric, name (tab separated); zoneinfo's table as fallback */
    const ISO3166 = ['/usr/share/misc/iso3166', '/usr/share/zoneinfo/iso3166.tab'];
    const ZONES = ['/usr/share/zoneinfo/zone1970.tab', '/usr/share/zoneinfo/zone.tab'];

    private static ?array $countries = null;

    /**
     * @return array country code => ['2g' => [{ch, dfs, indoor}], '5g' => [...], '6g' => [...]], [] when missing
     */
    public static function countries(): array
    {
        if (self::$countries === null) {
            $data = is_file(self::REGDB) ? json_decode((string)file_get_contents(self::REGDB), true) : null;
            self::$countries = is_array($data['countries'] ?? null) ? $data['countries'] : [];
        }
        return self::$countries;
    }

    /**
     * @return string[] channel numbers allowed in the country on the band
     */
    public static function channels(string $country, string $band): array
    {
        return array_map(fn($c) => (string)$c['ch'], self::countries()[$country][$band] ?? []);
    }

    /**
     * @return array code => name (ISO 3166), for the codes the regulatory database knows
     */
    public static function names(): array
    {
        $names = [];
        foreach (self::ISO3166 as $file) {
            foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
                $cols = explode("\t", $line);
                if ($line !== '' && $line[0] !== '#' && strlen($cols[0]) === 2 && !isset($names[$cols[0]])) {
                    $names[$cols[0]] = trim(end($cols));
                }
            }
        }
        $result = [];
        foreach (array_keys(self::countries()) as $code) {
            $result[$code] = $names[$code] ?? $code;
        }
        asort($result, SORT_NATURAL | SORT_FLAG_CASE);
        return $result;
    }

    /**
     * country of the firewall's time zone (System > Settings), '' when unknown
     */
    public static function defaultCountry(): string
    {
        $tz = (string)(Config::getInstance()->object()->system->timezone ?? '');
        foreach (self::ZONES as $file) {
            foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
                $cols = explode("\t", $line);
                if (count($cols) >= 3 && $line[0] !== '#' && $cols[2] === $tz) {
                    $code = substr($cols[0], 0, 2);
                    return isset(self::countries()[$code]) ? $code : '';
                }
            }
        }
        return '';
    }
}
