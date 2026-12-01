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

namespace OPNsense\PolicyUser;

/**
 * RADIUS has no directory to list groups from: remember the Class values (text) seen in Access-Accepts per server,
 * so User Groups can offer them as suggestions. Recorded by Connectors\Radius on every accepted authentication
 * (firewall user sign-ins, Test User Credentials, remote administrators). Values only, no user names.
 * Store: /var/db/ospolicy_user/radius_seen.json {server name: {value: {count, last}}}.
 */
class RadiusSeen
{
    private const FILE = '/var/db/ospolicy_user/radius_seen.json';

    /** values kept per server (least recently seen dropped) */
    private const MAX = 50;

    /**
     * @param string $server server name
     * @param string[] $values Class values of one Access-Accept
     */
    public static function record(string $server, array $values): void
    {
        $values = array_values(array_unique(array_filter(array_map('trim', $values), fn($v) => $v !== '' && strlen($v) <= 253)));
        if ($server === '' || empty($values)) {
            return;
        }
        $dir = dirname(self::FILE);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $fp = @fopen(self::FILE, 'c+');
        if ($fp === false) {
            return;
        }
        if (flock($fp, LOCK_EX)) {
            $data = json_decode(stream_get_contents($fp) ?: '{}', true);
            $data = is_array($data) ? $data : [];
            $now = time();
            $known = Servers::all();
            $data = array_intersect_key($data, $known + [$server => true]);
            foreach ($values as $v) {
                $data[$server][$v] = ['count' => (int)($data[$server][$v]['count'] ?? 0) + 1, 'last' => $now];
            }
            if (count($data[$server]) > self::MAX) {
                uasort($data[$server], fn($a, $b) => $b['last'] <=> $a['last']);
                $data[$server] = array_slice($data[$server], 0, self::MAX, true);
            }
            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            fflush($fp);
            flock($fp, LOCK_UN);
        }
        fclose($fp);
        @chmod(self::FILE, 0600);
    }

    /**
     * @param string $server server name
     * @return array [{value, count, last}] most recently seen first
     */
    public static function values(string $server): array
    {
        $data = is_readable(self::FILE) ? json_decode((string)@file_get_contents(self::FILE), true) : [];
        $rows = [];
        foreach ((is_array($data) ? ($data[$server] ?? []) : []) as $value => $meta) {
            $rows[] = ['value' => (string)$value, 'count' => (int)($meta['count'] ?? 0), 'last' => (int)($meta['last'] ?? 0)];
        }
        usort($rows, fn($a, $b) => $b['last'] <=> $a['last'] ?: strnatcasecmp($a['value'], $b['value']));
        return $rows;
    }
}
