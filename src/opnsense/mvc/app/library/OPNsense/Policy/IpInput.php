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

namespace OPNsense\Policy;

/**
 * Tolerant IP input: every address / network box accepts the forms admins type and stores what pf and the
 * OPNsense models expect (CIDR, compressed lower case IPv6). Mirrored client side by OSPolicy.ip
 * (www/js/ospolicy/ospolicy_form.js); keep both in step.
 *
 * Accepted: "a.b.c.d", "a.b.c.d/n", "a.b.c.d m.m.m.m", "a.b.c.d/m.m.m.m" (contiguous masks only),
 * "x::y", "x::y/n" (compressed or full, any case), ranges "first-last".
 *
 * Kinds (what the field expects):
 *   network  address or network; a network's host bits are cleared (192.0.2.5/24 => 192.0.2.0/24, like
 *            the reference firewall), a plain address stays an address
 *   cidr     network; a plain address becomes /32 or /128, host bits cleared
 *   prefix   address with prefix length, host bits kept (interface addresses: 192.0.2.1/24)
 *   address  address, range or network; a network keeps its host bits (virtual IPs: 203.0.113.4,
 *            2001:db8:1::/64 mapped onto 2001:db8:2::/64 by position)
 *   host     plain address only (gateway, DNS server, NTP server); a mask is refused (error())
 *
 * normalize() never refuses: anything it does not recognise (names, hostnames, "any", "lan", invalid input)
 * is returned unchanged for the field's own validation, so it can run before every existing check.
 */
class IpInput
{
    /**
     * @param string $mask dotted IPv4 netmask
     * @return int|null prefix length, null for anything but a contiguous mask
     */
    public static function maskToPrefix(string $mask): ?int
    {
        $mask = trim($mask);
        if (!self::isV4($mask)) {
            return null;
        }
        $bits = ip2long($mask);
        $inverted = ~$bits & 0xffffffff;
        /* contiguous: the inverted mask is 2^n - 1 */
        if (($inverted & ($inverted + 1)) !== 0) {
            return null;
        }
        return $inverted === 0 ? 32 : 32 - strlen(decbin($inverted));
    }

    /**
     * A prefix length as typed in a separate prefix / netmask box: "24", "/24" or "255.255.255.0".
     * @return int|null null when invalid for the family (4 or 6)
     */
    public static function prefixLength(string $value, int $family = 4): ?int
    {
        $value = ltrim(trim($value), '/');
        if (ctype_digit($value) && strlen($value) <= 3) {
            $len = (int)$value;
            return $len <= ($family === 6 ? 128 : 32) ? $len : null;
        }
        return $family === 4 ? self::maskToPrefix($value) : null;
    }

    /**
     * @return array|null ['family' => 4|6, 'address' => canonical address, 'prefix' => int|null, 'error' => ?string]
     *   null when the value is not an address (with or without mask) at all; 'error' set when it is an address
     *   with an invalid mask (non-contiguous, out of range).
     */
    public static function parse(string $value): ?array
    {
        $value = trim($value);
        if ($value === '') {
            return null;
        }
        $addr = $value;
        $mask = null;
        if (preg_match('/^([^\s\/]+)\s*\/\s*(\S+)$/', $value, $m) || preg_match('/^(\S+)\s+(\S+)$/', $value, $m)) {
            $addr = $m[1];
            $mask = $m[2];
        } elseif (preg_match('/\s/', $value)) {
            return null;
        }
        $family = self::isV4($addr) ? 4 : (self::isV6($addr) ? 6 : 0);
        if ($family === 0) {
            return null;
        }
        $result = ['family' => $family, 'address' => self::canonical($addr), 'prefix' => null, 'error' => null];
        if ($mask === null) {
            return $result;
        }
        if (ctype_digit($mask) && strlen($mask) <= 3) {
            if ((int)$mask > ($family === 4 ? 32 : 128)) {
                $result['error'] = sprintf(gettext('The prefix length must be between 0 and %d.'), $family === 4 ? 32 : 128);
            } else {
                $result['prefix'] = (int)$mask;
            }
        } elseif ($family === 4 && self::isV4($mask)) {
            $len = self::maskToPrefix($mask);
            if ($len === null && strpos($value, '/') !== false) {
                /* "a.b.c.d/0.0.255.0" is a wildcard mask (network address objects), left to the field */
                return null;
            } elseif ($len === null) {
                $result['error'] = gettext('The netmask must be contiguous (e.g. 255.255.255.0).');
            } else {
                $result['prefix'] = $len;
            }
        } elseif ($family === 4 && strpos($value, '/') === false && !preg_match('/^[0-9.]+$/', $mask)) {
            /* "10.0.0.1 something": not an address with a mask */
            return null;
        } else {
            $result['error'] = $family === 4
                ? gettext('Enter a prefix length (/24) or a netmask (255.255.255.0).')
                : gettext('Enter a prefix length between 0 and 128 (e.g. /64).');
        }
        return $result;
    }

    /**
     * @param string $value one entry
     * @param string $kind network, cidr, prefix, address or host
     * @return string the stored form, or the input unchanged when it is no (valid) address entry
     */
    public static function normalize(string $value, string $kind = 'network'): string
    {
        $trimmed = trim($value);
        $neg = '';
        if (strpos($trimmed, '!') === 0) {
            $neg = '!';
            $trimmed = ltrim(substr($trimmed, 1));
        }
        $range = self::range($trimmed);
        if ($range !== null) {
            return $neg . $range;
        }
        $p = self::parse($trimmed);
        if ($p === null || $p['error'] !== null) {
            return $value;
        }
        $max = $p['family'] === 4 ? 32 : 128;
        if ($p['prefix'] === null) {
            return $neg . ($kind === 'cidr' ? $p['address'] . '/' . $max : $p['address']);
        }
        if ($kind === 'host') {
            /* left as typed, the field refuses it with a clear message (error()) */
            return $value;
        }
        if ($kind === 'prefix' || $kind === 'address') {
            return $neg . $p['address'] . '/' . $p['prefix'];
        }
        return $neg . self::maskAddress($p['address'], $p['prefix']) . '/' . $p['prefix'];
    }

    /**
     * normalize() every entry of a separated list (empty entries dropped).
     * Newline separated lists also split on commas only when $sep is ','.
     */
    public static function normalizeList(string $value, string $sep = ',', string $kind = 'network'): string
    {
        if (trim($value) === '') {
            return $value;
        }
        $items = $sep === "\n" ? preg_split('/\r?\n/', $value) : explode($sep, $value);
        $out = [];
        foreach ($items as $item) {
            if (trim($item) === '') {
                continue;
            }
            $out[] = trim(self::normalize($item, $kind));
        }
        return implode($sep, $out);
    }

    /**
     * Message for an entry that is meant as an address but is not acceptable for $kind, null when fine or
     * when it is no address at all (a name, a hostname: the field's own checks decide).
     */
    public static function error(string $value, string $kind = 'network'): ?string
    {
        $value = trim($value);
        if (strpos($value, '!') === 0) {
            $value = ltrim(substr($value, 1));
        }
        if (self::range($value) !== null) {
            return null;
        }
        $p = self::parse($value);
        if ($p === null) {
            return null;
        }
        if ($p['error'] !== null) {
            return $p['error'];
        }
        if ($kind === 'host' && $p['prefix'] !== null) {
            return sprintf(gettext('%s: enter an address without a netmask or prefix length.'), $value);
        }
        if ($kind === 'prefix' && $p['prefix'] === null) {
            return sprintf(gettext('%s: add the prefix length (/24) or netmask (255.255.255.0).'), $value);
        }
        return null;
    }

    /**
     * Address with mask in one box (interface address): "192.0.2.1/24", "192.0.2.1 255.255.255.0".
     * @return array|null [address, prefix] or null
     */
    public static function splitPrefix(string $value): ?array
    {
        $p = self::parse($value);
        if ($p === null || $p['error'] !== null || $p['prefix'] === null) {
            return null;
        }
        return [$p['address'], $p['prefix']];
    }

    /**
     * "first-last" range of one family, both ends canonical, null when no range.
     */
    public static function range(string $value): ?string
    {
        if (!preg_match('/^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*$/', $value, $m)) {
            return null;
        }
        if ((self::isV4($m[1]) && self::isV4($m[2])) || (self::isV6($m[1]) && self::isV6($m[2]))) {
            return self::canonical($m[1]) . '-' . self::canonical($m[2]);
        }
        return null;
    }

    /**
     * @return string address with every bit past $prefix cleared
     */
    public static function maskAddress(string $address, int $prefix): string
    {
        $bin = inet_pton($address);
        if ($bin === false) {
            return $address;
        }
        $bytes = strlen($bin);
        $out = '';
        for ($i = 0; $i < $bytes; $i++) {
            $keep = max(0, min(8, $prefix - $i * 8));
            $out .= chr(ord($bin[$i]) & ((0xff << (8 - $keep)) & 0xff));
        }
        return inet_ntop($out);
    }

    public static function isV4(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    public static function isV6(string $value): bool
    {
        return strpos($value, '%') === false && filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    /** compressed lower case IPv6, IPv4 unchanged */
    public static function canonical(string $address): string
    {
        if (self::isV6($address)) {
            $bin = inet_pton($address);
            return $bin === false ? strtolower($address) : inet_ntop($bin);
        }
        return $address;
    }
}
