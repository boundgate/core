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

namespace OPNsense\PolicyDns;

/**
 * DNS filter categories: curated free domain lists with their licence. The catalogue is a JSON file
 * shared with the Unbound blocklist handler (scripts/unbound/blocklists/ospolicy_bl.py), which maps
 * the category ids of a profile to the download URLs.
 * @package OPNsense\PolicyDns
 */
class Catalog
{
    public const FILE = '/usr/local/opnsense/scripts/policy_dns/catalog.json';

    private static $data = null;

    /**
     * @return array {version, groups: [{id, name}], categories: [{id, group, name, provider, url, format,
     *               licence, licence_url, commercial, entries, description}]}
     */
    public static function load(): array
    {
        if (self::$data === null) {
            $data = @json_decode((string)@file_get_contents(self::FILE), true);
            self::$data = is_array($data) ? $data : ['version' => 0, 'groups' => [], 'categories' => []];
            /* local categories of Web Category Overrides (no list: only the domains re-rated into them) */
            try {
                if (class_exists('OPNsense\PolicyRating\Ratings')) {
                    $local = \OPNsense\PolicyRating\Ratings::dnsCatalogEntries();
                    if (!empty($local)) {
                        self::$data['groups'][] = ['id' => 'local', 'name' => gettext('Local Categories')];
                        self::$data['categories'] = array_merge(self::$data['categories'], $local);
                    }
                }
            } catch (\Throwable $e) {
                /* lists only */
            }
        }
        return self::$data;
    }

    /**
     * @return array category id => category
     */
    public static function categories(): array
    {
        $result = [];
        foreach (self::load()['categories'] as $category) {
            $result[$category['id']] = $category;
        }
        return $result;
    }

    public static function get(string $id): ?array
    {
        return self::categories()[$id] ?? null;
    }

    /**
     * @return bool category may only be used non-commercially (licence acknowledgement required)
     */
    public static function requiresAck(string $id): bool
    {
        $entry = self::get($id);
        return $entry !== null && ($entry['commercial'] ?? 'no') !== 'yes';
    }
}
