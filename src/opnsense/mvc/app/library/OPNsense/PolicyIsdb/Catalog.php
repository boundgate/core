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

namespace OPNsense\PolicyIsdb;

/**
 * Internet Service Database catalogue (catalog.json next to this file): the predefined internet services, where
 * their addresses come from and which ports they use. Shared with scripts/policy_isdb/isdb.py, which downloads the
 * sources and builds the tables. The catalogue holds no vendor data apart from a few curated documentation facts.
 * @package OPNsense\PolicyIsdb
 */
class Catalog
{
    private static ?array $data = null;

    /**
     * @return array decoded catalog.json
     */
    public static function data(): array
    {
        if (self::$data === null) {
            $data = json_decode((string)@file_get_contents(__DIR__ . '/catalog.json'), true);
            self::$data = is_array($data) ? $data : ['sources' => [], 'services' => [], 'port_presets' => [], 'asn_names' => []];
        }
        return self::$data;
    }

    /**
     * @return array name => service definition (vendor, direction, description, tuples)
     */
    public static function services(): array
    {
        $result = [];
        foreach (self::data()['services'] as $svc) {
            $result[$svc['name']] = $svc;
        }
        return $result;
    }

    /**
     * @param string $name service name
     * @return array|null
     */
    public static function service(string $name): ?array
    {
        return self::services()[$name] ?? null;
    }

    /**
     * @return array source id => source definition (name, vendor, format, urls, interval, terms)
     */
    public static function sources(): array
    {
        return self::data()['sources'];
    }

    /**
     * @return array AS number (string) => owner name, for the AS numbers the catalogue uses
     */
    public static function asnNames(): array
    {
        return self::data()['asn_names'] ?? [];
    }

    /**
     * Source ids a service gets its addresses from ('static' for curated prefixes, 'asn' for AS numbers)
     * @param array $svc service definition
     * @return array
     */
    public static function serviceSources(array $svc): array
    {
        $result = [];
        foreach ($svc['tuples'] as $tuple) {
            $addr = $tuple['addr'] ?? [];
            $id = isset($addr['static']) ? 'static' : (isset($addr['asn']) ? 'asn' : ($addr['src'] ?? ''));
            if ($id !== '' && !in_array($id, $result, true)) {
                $result[] = $id;
            }
            if (!empty($addr['minus']['src']) && !in_array($addr['minus']['src'], $result, true)) {
                $result[] = $addr['minus']['src'];
            }
        }
        return $result;
    }

    /**
     * Documentation links of the curated prefixes of a service
     * @param array $svc service definition
     * @return array urls
     */
    public static function curatedDocs(array $svc): array
    {
        $result = [];
        foreach ($svc['tuples'] as $tuple) {
            if (!empty($tuple['addr']['doc'])) {
                $result[] = $tuple['addr']['doc'];
            }
        }
        return array_values(array_unique($result));
    }
}
