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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Util;

/**
 * Security Profiles > Web Category Overrides: domains / URLs re-rated to another web category or to a local
 * category, local categories that web filter and DNS filter profiles can allow / monitor / block like the
 * list categories. Exported to /usr/local/etc/ospolicy_rating/ratings.json (Ratings::export()), read by every
 * engine (scripts/policy_rating/ratings.py).
 */
class PolicyRating extends BaseModel
{
    public const LOCAL_PREFIX = 'local-';
    public const MAX_LOCAL = 127;

    /**
     * @param string $value domain, URL or domain/path as typed
     * @return array [normalised "host[/path]", host, path] or null when not a valid domain / address / URL
     */
    public static function normalizeUrl(string $value): ?array
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > 1024 || preg_match('/[\s\x00-\x1f\x7f]/', $value)) {
            return null;
        }
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $value)) {
            $value = 'http://' . $value;
        } elseif (!preg_match('#^https?://#i', $value)) {
            return null;
        }
        $parts = parse_url($value);
        if ($parts === false || empty($parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $host = rtrim(strtolower(trim($parts['host'], '[]')), '.');
        if (Util::isIpAddress($host)) {
            /* addresses as typed in a browser: IPv6 in brackets */
            $shown = strpos($host, ':') !== false ? '[' . $host . ']' : $host;
        } elseif (
            strlen($host) <= 253 && strpos($host, '.') !== false &&
            preg_match('/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)+$/', $host)
        ) {
            $shown = $host;
        } else {
            return null;
        }
        $path = (string)($parts['path'] ?? '');
        if (isset($parts['query']) && $parts['query'] !== '') {
            $path .= '?' . $parts['query'];
        }
        $path = rtrim($path, '/');
        if (strpos($path, '#') !== false || strpos($path, '*') !== false) {
            return null;
        }
        return [$shown . $path, $host, $path];
    }

    /**
     * @return array local category id => ['name', 'enabled', 'uuid', 'number']
     */
    public function localCategories(): array
    {
        $result = [];
        foreach ($this->categories->category->iterateItems() as $uuid => $node) {
            $num = (int)(string)$node->number;
            if ($num > 0) {
                $result[self::LOCAL_PREFIX . $num] = [
                    'name' => (string)$node->name, 'enabled' => (string)$node->enabled === '1',
                    'uuid' => $uuid, 'number' => $num, 'comment' => (string)$node->comment,
                ];
            }
        }
        return $result;
    }

    /** @return int smallest unused local category number, 0 when all are used */
    public function nextNumber(): int
    {
        $used = [];
        foreach ($this->categories->category->iterateItems() as $node) {
            $used[(int)(string)$node->number] = true;
        }
        for ($i = 1; $i <= self::MAX_LOCAL; $i++) {
            if (empty($used[$i])) {
                return $i;
            }
        }
        return 0;
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = [];
        try {
            $known = \OPNsense\PolicyProxy\Catalog::listLabels();
        } catch (\Throwable $e) {
            $known = [];
        }
        $local = $this->localCategories();
        foreach ($this->overrides->override->iterateItems() as $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            $url = (string)$node->url;
            if ($url !== '' && self::normalizeUrl($url) === null) {
                $messages->appendMessage(new Message(
                    gettext('Enter a domain (example.com), an address or a URL (example.com/path).'),
                    $node->url->__reference
                ));
            }
            $cat = (string)$node->category;
            if ($cat !== '' && !isset($known[$cat]) && !isset($local[$cat])) {
                $messages->appendMessage(new Message(gettext('Unknown category.'), $node->category->__reference));
            }
        }
        return $messages;
    }
}
