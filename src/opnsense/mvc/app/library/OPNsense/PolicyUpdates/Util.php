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

/**
 * Small helpers shared by the providers
 * @package OPNsense\PolicyUpdates
 */
class Util
{
    /**
     * Remove secrets from text shown in the GUI: URL query values of token / key style parameters,
     * user:password@ in URLs, bearer tokens and long hex / base64 strings after "token" / "key".
     * @param string $text URL, error message or command output
     * @return string
     */
    public static function redact(string $text): string
    {
        $text = preg_replace(
            '/([?&;](?:[a-z_]*token|[a-z_]*key|license_key|licence_key|secret|password|passwd|pass|auth|sig|signature|apikey|access_token|client_secret)=)[^&\s"\'<>()]*/i',
            '$1***',
            $text
        );
        $text = preg_replace('#(https?://)[^/\s:@"\']+:[^/\s@"\']+@#i', '$1***:***@', $text);
        $text = preg_replace('/(bearer\s+)[a-z0-9._\-]+/i', '$1***', $text);
        $text = preg_replace('/((?:token|key|secret)\s*[=:]\s*)[a-z0-9._\-]{8,}/i', '$1***', $text);
        return (string)$text;
    }

    /**
     * @param string|null $url download URL
     * @return string the URL without query secrets
     */
    public static function url(?string $url): string
    {
        return self::redact((string)$url);
    }

    /**
     * @param string $file path
     * @return int|null modification time
     */
    public static function mtime(string $file): ?int
    {
        $t = @filemtime($file);
        return $t === false ? null : $t;
    }

    /**
     * @param string $file path
     * @return int|null size in bytes
     */
    public static function size(string $file): ?int
    {
        $s = @filesize($file);
        return $s === false ? null : $s;
    }

    /**
     * total size of files matching a glob pattern
     */
    public static function globSize(string $pattern): ?int
    {
        $files = glob($pattern) ?: [];
        if (!$files) {
            return null;
        }
        $total = 0;
        foreach ($files as $f) {
            $total += is_file($f) ? (int)@filesize($f) : 0;
        }
        return $total;
    }

    /**
     * @param string $file JSON file
     * @return array decoded content, [] when missing or invalid
     */
    public static function json(string $file): array
    {
        $data = json_decode((string)@file_get_contents($file), true);
        return is_array($data) ? $data : [];
    }

    /**
     * Count the data lines (not empty, not comments) of a file, cached by path, size and mtime
     * (large files such as the ASN table are only read again after a change).
     * @param string $file path
     * @param string $comment comment prefix characters
     * @return int|null line count, null when the file does not exist
     */
    public static function countLines(string $file, string $comment = '#'): ?int
    {
        if (!is_file($file)) {
            return null;
        }
        $key = md5($file . '|' . filesize($file) . '|' . filemtime($file) . '|' . $comment);
        $cacheFile = State::DIR . '/linecount.json';
        $cache = self::json($cacheFile);
        if (isset($cache[$file]) && $cache[$file][0] === $key) {
            return (int)$cache[$file][1];
        }
        $count = 0;
        $fh = @fopen($file, 'r');
        if ($fh === false) {
            return null;
        }
        while (($line = fgets($fh)) !== false) {
            $line = trim($line);
            if ($line !== '' && strpos($comment, $line[0]) === false) {
                $count++;
            }
        }
        fclose($fh);
        $cache[$file] = [$key, $count];
        if (is_dir(State::DIR) || @mkdir(State::DIR, 0750, true)) {
            @file_put_contents($cacheFile, json_encode($cache));
        }
        return $count;
    }

    /**
     * Header of a ClamAV .cvd / .cld database: "ClamAV-VDB:<build time>:<version>:<signatures>:<flevel>:..."
     * @param string $file database file
     * @return array|null [version, sigs, time]
     */
    public static function cvdHeader(string $file): ?array
    {
        $fh = @fopen($file, 'r');
        if ($fh === false) {
            return null;
        }
        $head = (string)fread($fh, 512);
        fclose($fh);
        $parts = explode(':', $head);
        if (count($parts) < 4 || strpos($parts[0], 'ClamAV-VDB') === false) {
            return null;
        }
        /* e.g. "28 Nov 2026 07-42 -0500": the time uses a dash because ':' separates the fields */
        $time = strtotime(preg_replace('/\b(\d{1,2})-(\d{2})\b(?=\s*[+-]\d{4}|\s*$)/', '$1:$2', trim($parts[1])));
        return ['version' => (int)$parts[2], 'sigs' => (int)$parts[3], 'time' => $time ?: null];
    }

    /**
     * last lines of a (log) file
     */
    public static function tail(string $file, int $bytes = 16384): array
    {
        $fh = @fopen($file, 'r');
        if ($fh === false) {
            return [];
        }
        $size = (int)@filesize($file);
        fseek($fh, max(0, $size - $bytes));
        $data = (string)fread($fh, $bytes);
        fclose($fh);
        $lines = preg_split('/\r?\n/', $data);
        if ($size > $bytes) {
            array_shift($lines);
        }
        return array_values(array_filter($lines, fn($l) => trim($l) !== ''));
    }

    /**
     * ISO-like time to a unix timestamp
     */
    public static function time($value): ?int
    {
        if ($value === null || $value === '' || $value === false) {
            return null;
        }
        if (is_numeric($value)) {
            return (int)$value;
        }
        $t = strtotime((string)$value);
        return $t === false ? null : $t;
    }
}
