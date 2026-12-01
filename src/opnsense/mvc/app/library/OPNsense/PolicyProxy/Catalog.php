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

namespace OPNsense\PolicyProxy;

/**
 * Web categories (UT1, CC BY-SA 4.0), the catalogue is shared with the helper scripts:
 * /usr/local/opnsense/scripts/policy_proxy/categories.json
 * @package OPNsense\PolicyProxy
 */
class Catalog
{
    public const FILE = '/usr/local/opnsense/scripts/policy_proxy/categories.json';
    public const STATUS = '/var/db/ospolicy_proxy/categories.status.json';
    public const DB = '/var/db/ospolicy_proxy/categories.db';

    private static $data = null;
    private static $lists = null;

    /**
     * @return array {source, groups, categories, defaults}, list categories followed by the local categories of
     *               Web Category Overrides (group "local", \OPNsense\PolicyRating\Ratings::catalogEntries())
     */
    public static function get(): array
    {
        if (self::$data === null) {
            self::$data = self::lists();
            try {
                if (class_exists('OPNsense\PolicyRating\Ratings')) {
                    $local = \OPNsense\PolicyRating\Ratings::catalogEntries();
                    if (!empty($local)) {
                        self::$data['groups'][] = ['id' => 'local', 'label' => gettext('Local Categories')];
                        self::$data['categories'] = array_merge(self::$data['categories'], $local);
                    }
                }
            } catch (\Throwable $e) {
                /* list categories only */
            }
        }
        return self::$data;
    }

    /**
     * @return array the shipped catalogue (list categories only)
     */
    public static function lists(): array
    {
        if (self::$lists === null) {
            $data = json_decode((string)@file_get_contents(self::FILE), true);
            self::$lists = is_array($data) ? $data : ['source' => [], 'groups' => [], 'categories' => [], 'defaults' => []];
        }
        return self::$lists;
    }

    /**
     * @return array category id => label (list and local categories)
     */
    public static function labels(): array
    {
        $result = [];
        foreach (self::get()['categories'] as $cat) {
            $result[$cat['id']] = $cat['label'];
        }
        return $result;
    }

    /**
     * @return array category id => label of the list categories only
     */
    public static function listLabels(): array
    {
        $result = [];
        foreach (self::lists()['categories'] as $cat) {
            $result[$cat['id']] = $cat['label'];
        }
        return $result;
    }

    /**
     * @param string $csv comma separated category ids
     * @return array unknown ids
     */
    public static function unknown(string $csv): array
    {
        $labels = self::labels();
        return array_values(array_filter(self::split($csv), fn($id) => !isset($labels[$id])));
    }

    /**
     * @return array list of non-empty items of a comma (or newline) separated string
     */
    public static function split(string $value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', $value)), 'strlen'));
    }

    /**
     * @return array download / build state of the category database
     */
    public static function status(): array
    {
        $status = json_decode((string)@file_get_contents(self::STATUS), true);
        $status = is_array($status) ? $status : [];
        $status['installed'] = is_file(self::DB);
        $status['size'] = $status['installed'] ? filesize(self::DB) : 0;
        return $status;
    }
}
