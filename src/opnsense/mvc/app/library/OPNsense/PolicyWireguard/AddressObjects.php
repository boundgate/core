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

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Address objects (Policy & Objects > Addresses) in WireGuard network lists: only objects that are fixed addresses
 * are offered and resolved, i.e. subnets (alias type network), hosts and ranges (type host without host names) and
 * groups whose members are all such objects. Host names, countries, feeds and other dynamic objects are not used: a
 * device configuration (QR / .conf) is a fixed list. Entries of a list are CIDRs, addresses or object names.
 */
class AddressObjects
{
    /** @var array|null name => ['type', 'content' (entries), 'uuid', 'description'] */
    private static $aliases = null;

    private static function aliases(): array
    {
        if (self::$aliases === null) {
            self::$aliases = [];
            $cfg = Config::getInstance()->object();
            foreach ($cfg->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
                if (empty((string)$alias->enabled) && (string)$alias->enabled !== '') {
                    continue;
                }
                self::$aliases[(string)$alias->name] = [
                    'type' => (string)$alias->type,
                    'content' => array_values(array_filter(array_map('trim', preg_split('/[\n,]+/', (string)$alias->content)), 'strlen')),
                    'uuid' => (string)$alias['uuid'],
                    'description' => (string)$alias->description,
                ];
            }
        }
        return self::$aliases;
    }

    /**
     * @param bool $hostsOnly only single addresses (DNS servers)
     * @return bool the object can be used (fixed addresses only)
     */
    public static function eligible(string $name, bool $hostsOnly = false, array $seen = []): bool
    {
        $alias = self::aliases()[$name] ?? null;
        if ($alias === null || isset($seen[$name]) || empty($alias['content'])) {
            return false;
        }
        $seen[$name] = true;
        foreach ($alias['content'] as $entry) {
            switch ($alias['type']) {
                case 'network':
                    if (!Util::isSubnet($entry) || ($hostsOnly && !self::isHostCidr($entry))) {
                        return false;
                    }
                    break;
                case 'host':
                    if (!Util::isIpAddress($entry) && ($hostsOnly || self::range($entry) === null)) {
                        return false;
                    }
                    break;
                case 'networkgroup':
                    if (!self::eligible($entry, $hostsOnly, $seen)) {
                        return false;
                    }
                    break;
                default:
                    return false;
            }
        }
        return true;
    }

    private static function isHostCidr(string $cidr): bool
    {
        $parts = explode('/', $cidr);
        return !isset($parts[1]) || $parts[1] === (strpos($parts[0], ':') !== false ? '128' : '32');
    }

    /** @return array|null [start, end] of "a-b" */
    private static function range(string $entry): ?array
    {
        $parts = array_map('trim', explode('-', $entry));
        if (count($parts) !== 2 || !Util::isIpAddress($parts[0]) || !Util::isIpAddress($parts[1]) ||
            (strpos($parts[0], ':') === false) !== (strpos($parts[1], ':') === false) || strcmp(inet_pton($parts[0]), inet_pton($parts[1])) > 0) {
            return null;
        }
        return $parts;
    }

    /** @return array rows for the picker: [{value, label, type, description, family, cidrs}] */
    public static function options(bool $hostsOnly = false): array
    {
        $rows = [];
        foreach (self::aliases() as $name => $alias) {
            if (str_starts_with($name, '__') || !self::eligible($name, $hostsOnly)) {
                continue;
            }
            $cidrs = self::resolve([$name], $hostsOnly);
            $v4 = count(array_filter($cidrs, fn($c) => strpos($c, ':') === false));
            $rows[] = [
                'value' => $name, 'label' => $name,
                'type' => ['network' => 'subnet', 'host' => 'host', 'networkgroup' => 'group'][$alias['type']] ?? $alias['type'],
                'description' => $alias['description'] !== '' ? $alias['description'] : implode(', ', array_slice($cidrs, 0, 4)) . (count($cidrs) > 4 ? ', ...' : ''),
                'family' => $v4 === count($cidrs) ? 'inet' : ($v4 === 0 ? 'inet6' : 'both'),
                'uuid' => $alias['uuid'],
            ];
        }
        usort($rows, fn($a, $b) => strcasecmp($a['label'], $b['label']));
        return $rows;
    }

    /**
     * entries (CIDRs, addresses, object names) -> CIDRs; objects that are not eligible are left out
     * @return string[]
     */
    public static function resolve(array $entries, bool $hostsOnly = false, array $seen = []): array
    {
        $out = [];
        foreach ($entries as $entry) {
            $entry = trim((string)$entry);
            if ($entry === '') {
                continue;
            }
            if (Util::isIpAddress($entry)) {
                $out[] = $hostsOnly ? $entry : $entry . (strpos($entry, ':') !== false ? '/128' : '/32');
            } elseif (Util::isSubnet($entry)) {
                $out[] = Apply::networkOf($entry);
            } elseif (($r = self::range($entry)) !== null) {
                $out = array_merge($out, self::rangeToCidrs($r[0], $r[1]));
            } elseif (isset(self::aliases()[$entry]) && !isset($seen[$entry]) && self::eligible($entry, $hostsOnly)) {
                $seen[$entry] = true;
                $resolved = self::resolve(self::aliases()[$entry]['content'], $hostsOnly, $seen);
                $out = array_merge($out, $hostsOnly ? array_map(fn($c) => explode('/', $c)[0], $resolved) : $resolved);
            }
        }
        return array_values(array_unique($out));
    }

    /** @return bool entry is a CIDR / address or an eligible object */
    public static function valid(string $entry, bool $hostsOnly = false): bool
    {
        $entry = trim($entry);
        if (Util::isIpAddress($entry)) {
            return true;
        }
        if (!$hostsOnly && Util::isSubnet($entry)) {
            return true;
        }
        return self::eligible($entry, $hostsOnly);
    }

    /** @return string[] object names in a list (for references) */
    public static function objectsIn(array $entries): array
    {
        return array_values(array_filter($entries, fn($e) => isset(self::aliases()[trim($e)])));
    }

    /** smallest set of CIDRs covering start..end exactly (IPv4 and IPv6, byte arithmetic) */
    public static function rangeToCidrs(string $start, string $end): array
    {
        $a = inet_pton($start);
        $b = inet_pton($end);
        $bits = strlen($a) * 8;
        $result = [];
        for ($guard = 0; strcmp($a, $b) <= 0 && $guard < 300; $guard++) {
            /* largest block aligned at a: trailing zero bits of a, shrunk until it ends at or before b */
            $k = self::trailingZeros($a, $bits);
            while ($k > 0 && strcmp(self::addPow($a, $k, -1), $b) > 0) {
                $k--;
            }
            $result[] = inet_ntop($a) . '/' . ($bits - $k);
            $next = self::addPow($a, $k, 0);
            if ($next === null) {
                break;
            }
            $a = $next;
        }
        return $result;
    }

    private static function trailingZeros(string $bin, int $bits): int
    {
        $n = 0;
        for ($i = strlen($bin) - 1; $i >= 0; $i--) {
            $byte = ord($bin[$i]);
            if ($byte === 0) {
                $n += 8;
                continue;
            }
            while (($byte & 1) === 0) {
                $n++;
                $byte >>= 1;
            }
            return $n;
        }
        return $bits;
    }

    /**
     * $bin + 2^k (+ $minus: -1 gives the last address of the block); null on overflow
     */
    private static function addPow(string $bin, int $k, int $minus): ?string
    {
        $bytes = array_values(unpack('C*', $bin));
        $len = count($bytes);
        if ($minus === -1) {
            /* last address of the block = bin with the k low bits set */
            for ($i = $len - 1; $i >= 0 && $k > 0; $i--) {
                $take = min(8, $k);
                $bytes[$i] |= (1 << $take) - 1;
                $k -= $take;
            }
            return pack('C*', ...$bytes);
        }
        $pos = $len - 1 - intdiv($k, 8);
        if ($pos < 0) {
            return null;
        }
        $carry = 1 << ($k % 8);
        for ($i = $pos; $i >= 0 && $carry; $i--) {
            $sum = $bytes[$i] + $carry;
            $bytes[$i] = $sum & 0xff;
            $carry = $sum >> 8;
        }
        return $carry ? null : pack('C*', ...$bytes);
    }
}
