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

namespace OPNsense\PolicyWireguard;

/**
 * WireGuard keys with the stock tools (/usr/bin/wg), in process: the secrets go through a pipe (stdin / stdout),
 * never through configd, a command line or a log.
 */
class Keys
{
    const WG = '/usr/bin/wg';
    const KEY_PATTERN = '/^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw480]=$/';

    /**
     * @param string[] $args wg sub command
     * @param string $stdin
     * @return string|null trimmed output, null on failure
     */
    private static function wg(array $args, string $stdin = ''): ?string
    {
        $proc = proc_open(array_merge([self::WG], $args), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            return null;
        }
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        $rc = proc_close($proc);
        $out = trim((string)$out);
        return $rc === 0 && preg_match(self::KEY_PATTERN, $out) ? $out : null;
    }

    public static function valid(string $key): bool
    {
        return preg_match(self::KEY_PATTERN, trim($key)) === 1;
    }

    /** @return array|null ['privkey' => ..., 'pubkey' => ...] */
    public static function pair(): ?array
    {
        $priv = self::wg(['genkey']);
        $pub = $priv !== null ? self::publicOf($priv) : null;
        return $pub !== null ? ['privkey' => $priv, 'pubkey' => $pub] : null;
    }

    public static function publicOf(string $privkey): ?string
    {
        return self::valid($privkey) ? self::wg(['pubkey'], trim($privkey) . "\n") : null;
    }

    public static function psk(): ?string
    {
        return self::wg(['genpsk']);
    }
}
