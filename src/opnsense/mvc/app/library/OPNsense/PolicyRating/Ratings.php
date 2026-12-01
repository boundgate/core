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

namespace OPNsense\PolicyRating;

/**
 * Web Category Overrides: catalogue entries of the local categories (web filter and DNS filter category tables),
 * the export for the engines (ratings.json, read by scripts/policy_rating/ratings.py) and where the categories
 * are used.
 */
class Ratings
{
    public const DIR = '/usr/local/etc/ospolicy_rating';
    public const FILE = self::DIR . '/ratings.json';
    public const DNS_CATALOG = '/usr/local/opnsense/scripts/policy_dns/catalog.json';
    public const PAGE = '/ui/policy_rating/overrides';

    /*
     * DNS filter lists (other than the UT1 ones, which map by name: ut1_<category>) that stand for a web
     * category: a domain re-rated to the category is blocked / monitored by a DNS filter profile that blocks /
     * monitors one of these lists.
     */
    private const DNS_LISTS = [
        'hgz_gambling_mini' => ['gambling'], 'hgz_gambling_medium' => ['gambling'], 'sb_gambling' => ['gambling'],
        'hgz_nsfw' => ['adult'], 'oisd_nsfw' => ['adult'], 'sb_porn' => ['adult'],
        'hgz_social' => ['social_networks'], 'sb_social' => ['social_networks'],
        'hgz_antipiracy' => ['warez'], 'hgz_dyndns' => ['dynamic-dns'], 'sb_fakenews' => ['fakenews'],
        'hgz_doh' => ['doh', 'vpn', 'redirector'],
        'hgz_tif_mini' => ['malware', 'phishing'], 'hgz_tif_medium' => ['malware', 'phishing'],
        'hgz_fake' => ['phishing'], 'hgz_hoster' => ['malware'],
        'hgz_light' => ['publicite'], 'hgz_multi' => ['publicite'], 'hgz_pro' => ['publicite'],
        'hgz_proplus' => ['publicite'], 'hgz_popupads' => ['publicite'], 'oisd_small' => ['publicite'],
        'oisd_big' => ['publicite'], 'sb_unified' => ['publicite'],
    ];

    private static $model = null;
    private static $local = null;

    public static function model(): PolicyRating
    {
        if (self::$model === null) {
            self::$model = new PolicyRating();
        }
        return self::$model;
    }

    /** forget cached data (after a save in the same request) */
    public static function reset(): void
    {
        self::$model = null;
        self::$local = null;
    }

    /** @return array local category id => ['name', 'enabled', 'uuid', 'number', 'comment'] */
    public static function localCategories(): array
    {
        if (self::$local === null) {
            self::$local = self::model()->localCategories();
        }
        return self::$local;
    }

    /** @return array category id => number of enabled overrides into it */
    public static function overrideCounts(): array
    {
        $result = [];
        foreach (self::model()->overrides->override->iterateItems() as $node) {
            if ((string)$node->enabled === '1') {
                $cat = (string)$node->category;
                $result[$cat] = ($result[$cat] ?? 0) + 1;
            }
        }
        return $result;
    }

    /** @return array web filter catalogue entries of the local categories (\OPNsense\PolicyProxy\Catalog::get()) */
    public static function catalogEntries(): array
    {
        $result = [];
        foreach (self::localCategories() as $id => $cat) {
            $result[] = [
                'id' => $id, 'label' => $cat['name'], 'group' => 'local', 'local' => true, 'enabled' => $cat['enabled'],
                'description' => $cat['enabled'] ? gettext('Local category (Web Category Overrides)') :
                    gettext('Local category (Web Category Overrides), disabled: its overrides do not apply'),
            ];
        }
        return $result;
    }

    /** @return array DNS filter catalogue entries of the local categories (\OPNsense\PolicyDns\Catalog::load()) */
    public static function dnsCatalogEntries(): array
    {
        $counts = self::overrideCounts();
        $result = [];
        foreach (self::localCategories() as $id => $cat) {
            $result[] = [
                'id' => $id, 'group' => 'local', 'name' => $cat['name'], 'provider' => gettext('Local category'),
                'url' => '', 'format' => 'local', 'licence' => gettext('Web Category Overrides'),
                'licence_url' => self::PAGE . '#categories', 'commercial' => 'yes', 'entries' => $counts[$id] ?? 0,
                'local' => true,
                'description' => gettext('Domains re-rated to this local category in Web Category Overrides.'),
            ];
        }
        return $result;
    }

    /** @return array web category => [DNS filter list ids standing for it] */
    public static function dnsMap(): array
    {
        $web = [];
        try {
            $web = \OPNsense\PolicyProxy\Catalog::listLabels();
        } catch (\Throwable $e) {
            $web = [];
        }
        $catalog = json_decode((string)@file_get_contents(self::DNS_CATALOG), true);
        $result = [];
        foreach (($catalog['categories'] ?? []) as $list) {
            $id = (string)($list['id'] ?? '');
            $cats = self::DNS_LISTS[$id] ?? [];
            if (empty($cats) && str_starts_with($id, 'ut1_')) {
                $name = substr($id, 4);
                foreach ([$name, str_replace('_', '-', $name)] as $candidate) {
                    if (isset($web[$candidate])) {
                        $cats = [$candidate];
                        break;
                    }
                }
            }
            foreach ($cats as $cat) {
                $result[$cat][] = $id;
            }
        }
        ksort($result);
        return $result;
    }

    /** @return array the engines' view: categories, enabled overrides, all overrides, DNS map */
    public static function render(): array
    {
        $mdl = self::model();
        $categories = [];
        foreach (self::localCategories() as $id => $cat) {
            $categories[] = ['id' => $id, 'code' => 128 + $cat['number'], 'label' => $cat['name'], 'enabled' => $cat['enabled']];
        }
        $overrides = [];
        $all = [];
        foreach ($mdl->overrides->override->iterateItems() as $uuid => $node) {
            $norm = PolicyRating::normalizeUrl((string)$node->url);
            if ($norm === null) {
                continue;
            }
            $entry = ['uuid' => $uuid, 'url' => $norm[0], 'host' => $norm[1], 'path' => $norm[2],
                'category' => (string)$node->category, 'comment' => (string)$node->comment];
            $all[] = $entry;
            if ((string)$node->enabled === '1') {
                $overrides[] = $entry;
            }
        }
        return ['version' => 1, 'categories' => $categories, 'overrides' => $overrides, 'all' => $all, 'dns' => self::dnsMap()];
    }

    /**
     * write ratings.json when it changed (world readable: the proxy helpers run as the proxy user)
     * @return bool changed
     */
    public static function export(): bool
    {
        $data = self::render();
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        if (@file_get_contents(self::FILE) === $json) {
            return false;
        }
        if (!is_dir(self::DIR)) {
            @mkdir(self::DIR, 0755, true);
        }
        /* the proxy's helpers run as the proxy user */
        @chmod(self::DIR, 0755);
        $tmp = self::FILE . '.tmp';
        file_put_contents($tmp, $json);
        chmod($tmp, 0644);
        rename($tmp, self::FILE);
        return true;
    }

    /**
     * Profiles that act on a category (other than allow): web filter (proxy and flow) and DNS filter profiles.
     * @return array [['type' => webfilter|dnsfilter, 'uuid', 'name', 'action', 'link']]
     */
    public static function usage(string $category, ?array $dnsMap = null): array
    {
        $result = [];
        try {
            $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
            $fields = ['block_categories' => 'block', 'auth_categories' => 'authenticate',
                'warning_categories' => 'warning', 'monitor_categories' => 'monitor'];
            foreach ($proxy->webfilters->webfilter->iterateItems() as $uuid => $wf) {
                foreach ($fields as $field => $action) {
                    if (in_array($category, \OPNsense\PolicyProxy\Catalog::split((string)$wf->$field), true)) {
                        $result[] = ['type' => 'webfilter', 'uuid' => $uuid, 'name' => (string)$wf->name, 'action' => $action,
                            'link' => '/ui/policy_proxy/webfilter#edit=' . $uuid];
                        break;
                    }
                }
            }
        } catch (\Throwable $e) {
            /* web filter module missing */
        }
        try {
            $dnsMap = $dnsMap ?? self::dnsMap();
            $lists = str_starts_with($category, PolicyRating::LOCAL_PREFIX) ? [$category] : ($dnsMap[$category] ?? []);
            if (!empty($lists)) {
                $dns = new \OPNsense\PolicyDns\PolicyDns();
                foreach ($dns->profiles->profile->iterateItems() as $uuid => $p) {
                    $blocked = array_intersect($lists, array_filter(explode(',', (string)$p->categories)));
                    $monitored = array_intersect($lists, array_filter(explode(',', (string)$p->monitor_categories)));
                    if (!empty($blocked) || !empty($monitored)) {
                        $result[] = ['type' => 'dnsfilter', 'uuid' => $uuid, 'name' => (string)$p->name,
                            'action' => !empty($blocked) ? 'block' : 'monitor',
                            'lists' => array_values(array_merge($blocked, $monitored)),
                            'link' => '/ui/policy_dns/profile#edit=' . $uuid];
                    }
                }
            }
        } catch (\Throwable $e) {
            /* DNS filter module missing */
        }
        return $result;
    }
}
