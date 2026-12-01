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

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * NAT objects of the firewall policy engine and the NAT mode (see boundgate/docs-internal/nat-modes.md).
 *
 *  - NAT mode (Policy general.nat_mode): "policy" (default) translates per policy (NAT switch, outgoing
 *    interface address or IP pools) and applies a virtual IP only for the policies naming it as destination;
 *    "central" translates with the Central SNAT table and applies every enabled virtual IP on its own
 *    (policies match the mapped, real destination).
 *  - IP pools (model IpPool): external address ranges, compiled to pf nat-to options (see poolNat()).
 *  - Virtual IPs (model Vip): static destination NAT, compiled to rdr rules (see vipRdr()).
 *  - ARP reply: IPv4 pool / virtual IP addresses that are no address of the firewall but lie in a connected
 *    network are published as proxy ARP entries (see syncProxyArp()).
 *  - IPv6: NAT66 with the same objects (IPv6 pools, IPv6 virtual IPs), NPTv6 pools (prefix to prefix, stateful
 *    "nat-to <prefix> bitmask"), NAT64 / NAT46 (pf af-to) with pools flagged nat64 / nat46 and virtual IPs mapping
 *    to the other address family (see boundgate/docs-internal/nat-modes.md section 6).
 *
 * Reads the configuration directly (no model validation), cached per request; reset() after changes.
 */
class NatObjects
{
    const MODE_CENTRAL = 'central';
    const MODE_POLICY = 'policy';
    /* tag of the policy-based fixed port range classification (one per policy and interface pair) */
    const TAG_PREFIX = 'pnat_';
    /* most addresses expanded into single rules (fixed port range hosts, virtual IP ranges, proxy ARP) */
    const MAX_EXPAND = 256;
    /* the nat-to port range of overload translation (pf default would be 50001:65535) */
    const NAT_PORTS = '1024:65535';
    const PROXY_ARP_FILE = '/var/db/policy_proxyarp.json';
    /* NAT64 / DNS64 well-known prefix (RFC 6052), used unless the DNS service sets another one */
    const NAT64_PREFIX = '64:ff9b::/96';
    /* prefix lengths RFC 6052 (and pf af-to) can embed an IPv4 address in */
    const NAT64_LENGTHS = [32, 40, 48, 56, 64, 96];

    private static $pools = null;
    private static $vips = null;

    public static function reset(): void
    {
        self::$pools = null;
        self::$vips = null;
    }

    /**
     * Without stored policy settings the model default (policy) applies; stored settings without a NAT mode
     * date from the former default central (migration MP1_0_3 writes it, this covers the time before).
     * @return string central | policy
     */
    public static function mode(): string
    {
        $cnf = Config::getInstance()->object();
        $stored = $cnf->OPNsense->Policy->Policy ?? null;
        if ($stored === null || $stored->count() === 0) {
            return self::MODE_POLICY;
        }
        $mode = trim((string)($stored->general->nat_mode ?? ''));
        if ($mode === '') {
            return self::MODE_CENTRAL;
        }
        return $mode === self::MODE_CENTRAL ? self::MODE_CENTRAL : self::MODE_POLICY;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* objects                                                                                          */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @return array uuid => pool attributes (name, type, startip, endip, source_startip, source_endip, startport,
     *               endport, block_size, blocks_per_user, arp_reply, comments, family)
     */
    public static function pools(): array
    {
        if (self::$pools === null) {
            self::$pools = [];
            $cnf = Config::getInstance()->object();
            $node = $cnf->OPNsense->Policy->IpPool->pools ?? null;
            if ($node !== null) {
                foreach ($node->children() as $pool) {
                    $uuid = (string)$pool->attributes()['uuid'];
                    $item = [];
                    foreach ($pool->children() as $key => $value) {
                        $item[$key] = (string)$value;
                    }
                    $item['family'] = self::poolFamily($item);
                    self::$pools[$uuid] = $item;
                }
            }
        }
        return self::$pools;
    }

    /**
     * @param array $pool pool attributes (configuration or search row)
     * @return string|null inet / inet6: the external range, the external prefix of an NPTv6 pool
     */
    public static function poolFamily(array $pool): ?string
    {
        if (($pool['type'] ?? '') === 'nptv6') {
            $range = self::parseRange((string)($pool['external_prefix'] ?? ''));
            return $range !== null ? self::family($range[0]) : null;
        }
        return self::family((string)($pool['startip'] ?? ''));
    }

    /**
     * @return array name => virtual IP attributes (uuid, status, interface, extip, mappedip, src_filter, arp_reply,
     *               portforward, protocol, extport, mappedport, comments, family)
     */
    public static function vips(): array
    {
        if (self::$vips === null) {
            self::$vips = [];
            $cnf = Config::getInstance()->object();
            $node = $cnf->OPNsense->Policy->Vip->vips ?? null;
            if ($node !== null) {
                foreach ($node->children() as $vip) {
                    $item = ['uuid' => (string)$vip->attributes()['uuid']];
                    foreach ($vip->children() as $key => $value) {
                        $item[$key] = (string)$value;
                    }
                    $item['family'] = self::family(preg_split('#[-/]#', $item['extip'] ?? '')[0]);
                    self::$vips[$item['name'] ?? ''] = $item;
                }
            }
        }
        return self::$vips;
    }

    /**
     * @param string $entry policy destination entry
     * @return array|null the virtual IP named so, null otherwise
     */
    public static function vip(string $entry): ?array
    {
        return self::vips()[$entry] ?? null;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* address helpers                                                                                  */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @param string $address IP address
     * @return string|null inet / inet6
     */
    public static function family(string $address): ?string
    {
        if (!Util::isIpAddress($address)) {
            return null;
        }
        return strpos($address, ':') === false ? 'inet' : 'inet6';
    }

    /**
     * @param string $text network "address/length"
     * @return array|null [network address (host bits cleared), length, inet|inet6], null when invalid
     */
    public static function parsePrefix(string $text): ?array
    {
        if (!preg_match('#^([0-9a-fA-F:.]+)/([0-9]{1,3})$#', trim($text), $m)) {
            return null;
        }
        $family = self::family($m[1]);
        $len = (int)$m[2];
        if ($family === null || $len > ($family === 'inet' ? 32 : 128)) {
            return null;
        }
        return [self::maskAddress($m[1], $len), $len, $family];
    }

    /**
     * @param string $address IP address
     * @param int $len prefix length
     * @param bool $ones set the host bits instead of clearing them (last address of the network)
     * @return string the address with its host bits cleared (or set)
     */
    public static function maskAddress(string $address, int $len, bool $ones = false): string
    {
        $bytes = array_values(unpack('C*', inet_pton($address)));
        foreach ($bytes as $i => $byte) {
            $keep = max(0, min(8, $len - $i * 8));
            $mask = (0xff << (8 - $keep)) & 0xff;
            $bytes[$i] = $ones ? ($byte | (~$mask & 0xff)) : ($byte & $mask);
        }
        return inet_ntop(pack('C*', ...$bytes));
    }

    /**
     * Embed an IPv4 address in a NAT64 prefix (RFC 6052 section 2.2: bits 64 - 71 stay zero).
     * @param string $ipv4 IPv4 address
     * @param string $network prefix network address
     * @param int $len prefix length (32, 40, 48, 56, 64 or 96)
     * @return string|null IPv6 address, null for an unsupported length
     */
    public static function embedIpv4(string $ipv4, string $network, int $len): ?string
    {
        if (!in_array($len, self::NAT64_LENGTHS, true) || self::family($ipv4) !== 'inet' || self::family($network) !== 'inet6') {
            return null;
        }
        $bytes = array_values(unpack('C*', inet_pton(self::maskAddress($network, $len))));
        $v4 = array_values(unpack('C*', inet_pton($ipv4)));
        $pos = intdiv($len, 8);
        foreach ($v4 as $octet) {
            if ($pos == 8) {
                /* the "u" octet */
                $pos++;
            }
            $bytes[$pos++] = $octet;
        }
        return inet_ntop(pack('C*', ...$bytes));
    }

    /**
     * The NAT64 prefix: DNS64 prefix of the DNS service (Network > DNS), else of the resolver, else 64:ff9b::/96.
     * @return array [network, length]
     */
    public static function nat64Prefix(): array
    {
        $cnf = Config::getInstance()->object();
        foreach ([
            (string)($cnf->OPNsense->PolicyNet->NetServices->dns->dns64prefix ?? ''),
            (string)($cnf->OPNsense->unboundplus->general->dns64prefix ?? ''),
        ] as $value) {
            $prefix = self::parsePrefix($value);
            if ($prefix !== null && $prefix[2] === 'inet6' && in_array($prefix[1], self::NAT64_LENGTHS, true)) {
                return [$prefix[0], $prefix[1]];
            }
        }
        $prefix = self::parsePrefix(self::NAT64_PREFIX);
        return [$prefix[0], $prefix[1]];
    }

    /**
     * @param string $text "a", "a-b" or a network "a/len"
     * @return array|null [first, last] of one family, first <= last, null when invalid
     */
    public static function parseRange(string $text): ?array
    {
        if (strpos($text, '/') !== false) {
            $prefix = self::parsePrefix($text);
            return $prefix === null ? null : [$prefix[0], self::maskAddress($prefix[0], $prefix[1], true)];
        }
        $parts = explode('-', trim($text));
        if (count($parts) > 2) {
            return null;
        }
        $first = trim($parts[0]);
        $last = trim($parts[1] ?? $parts[0]);
        $family = self::family($first);
        if ($family === null || self::family($last) !== $family || strcmp(inet_pton($first), inet_pton($last)) > 0) {
            return null;
        }
        return [$first, $last];
    }

    /**
     * @return string|int number of addresses in the range (as string when it exceeds PHP_INT_MAX)
     */
    public static function rangeSize(string $first, string $last)
    {
        $a = inet_pton($first);
        $b = inet_pton($last);
        /* count on the low 7 bytes (enough for every practical range), anything larger is "huge" */
        if (substr($a, 0, -7) !== substr($b, 0, -7)) {
            return PHP_INT_MAX;
        }
        $lo = hexdec(bin2hex(substr($a, -7)));
        $hi = hexdec(bin2hex(substr($b, -7)));
        return (int)($hi - $lo + 1);
    }

    /**
     * @param string $address IP address
     * @param int $offset addresses to add
     * @return string the address $offset further
     */
    public static function addOffset(string $address, int $offset): string
    {
        $bin = inet_pton($address);
        $bytes = array_values(unpack('C*', $bin));
        for ($i = count($bytes) - 1; $i >= 0 && $offset > 0; $i--) {
            $sum = $bytes[$i] + ($offset & 0xff);
            $offset >>= 8;
            $bytes[$i] = $sum & 0xff;
            $offset += $sum >> 8;
        }
        return inet_ntop(pack('C*', ...$bytes));
    }

    /**
     * @return array the addresses of the range, at most $max
     */
    public static function rangeAddresses(string $first, string $last, int $max = self::MAX_EXPAND): array
    {
        $result = [];
        $count = min((int)self::rangeSize($first, $last), $max);
        for ($i = 0; $i < $count; $i++) {
            $result[] = self::addOffset($first, $i);
        }
        return $result;
    }

    /**
     * Smallest list of networks covering exactly the range.
     * @return array CIDR networks
     */
    public static function rangeToCidrs(string $first, string $last): array
    {
        $bits = strpos($first, ':') === false ? 32 : 128;
        $toBits = fn($ip) => implode('', array_map(fn($c) => str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT), str_split(inet_pton($ip))));
        $fromBits = fn($s) => inet_ntop(implode('', array_map(fn($b) => chr(bindec($b)), str_split($s, 8))));
        $cur = $toBits($first);
        $end = $toBits($last);
        $result = [];
        for ($guard = 0; $guard < 512 && strcmp($cur, $end) <= 0; $guard++) {
            /* largest block aligned at $cur that does not pass $end */
            $prefix = $bits;
            while ($prefix > 0 && $cur[$prefix - 1] === '0') {
                $candidateEnd = substr($cur, 0, $prefix - 1) . str_repeat('1', $bits - $prefix + 1);
                if (strcmp($candidateEnd, $end) > 0) {
                    break;
                }
                $prefix--;
            }
            $result[] = $fromBits($cur) . '/' . $prefix;
            $blockEnd = substr($cur, 0, $prefix) . str_repeat('1', $bits - $prefix);
            if ($blockEnd === $end) {
                break;
            }
            /* increment */
            $next = $blockEnd;
            $i = $bits - 1;
            while ($i >= 0 && $next[$i] === '1') {
                $next[$i] = '0';
                $i--;
            }
            if ($i < 0) {
                break;
            }
            $next[$i] = '1';
            $cur = $next;
        }
        return $result;
    }

    /**
     * @return string pf address list of the range: a single network or "{ net net ... }"
     */
    private static function pfList(array $cidrs): string
    {
        $cidrs = array_map(fn($c) => preg_replace('#/(32|128)$#', '', $c), $cidrs);
        return count($cidrs) == 1 ? $cidrs[0] : '{ ' . implode(' ', $cidrs) . ' }';
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* source NAT (policy-based mode)                                                                   */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @param string $mode port translation of the policy: always | conflict | never
     * @return string port option of an overload translation
     */
    public static function portOption(string $mode): string
    {
        return $mode === 'never' ? ' static-port' : ' port ' . self::NAT_PORTS;
    }

    /**
     * Translations of one policy towards one outgoing interface (policy-based mode).
     * Pools with an associated interface translate only towards that interface (SD-WAN: one pool per member,
     * e.g. an NPTv6 prefix of WAN2): towards another interface the pool of the same IP version without associated
     * interface applies, or, when every pool of that version is bound to other interfaces, no translation.
     * @param object $policy policy node (nat, nat_pool, ippools, port_translation)
     * @param string $device outgoing interface device
     * @param string|null $family family of the rule (null: both)
     * @param string|null $ifkey outgoing interface key (associated interfaces of the pools)
     * @return array list of ['family' => inet|inet6, 'nat' => nat-to option, "" for no translation] or, fixed port
     *               range / NPTv6, ['family', 'nat' => option of the other sources (null: none, they are not
     *               passed), 'hosts' => [[source, option]]]
     */
    public static function policyNat($policy, string $device, ?string $family, ?string $ifkey = null): array
    {
        $families = $family === null ? ['inet', 'inet6'] : [$family];
        $result = [];
        $port = self::portOption((string)$policy->port_translation);
        if ((string)$policy->nat_pool !== 'pool') {
            foreach ($families as $fam) {
                $result[] = ['family' => $fam, 'nat' => "nat-to ({$device}:0){$port}"];
            }
            return $result;
        }
        $selected = self::selectPools(array_filter(explode(',', (string)$policy->ippools)));
        foreach ($families as $fam) {
            if (!isset($selected[$fam])) {
                /* no pool of this IP version (refused by validation): no rule, the implicit deny drops it */
                continue;
            }
            $pool = self::poolFor($selected[$fam], $ifkey);
            if ($pool === null) {
                $result[] = ['family' => $fam, 'nat' => ''];
                continue;
            }
            $entry = self::poolNat($pool, $port);
            if ($entry !== null) {
                $result[] = $entry;
            }
        }
        return $result;
    }

    /**
     * @param array $uuids selected pool uuids, in order
     * @param string|null $kind null: plain NAT pools, nat64 / nat46: pools flagged for that translation
     * @return array family => ['bound' => [interface key => pool], 'any' => pool|null] of the existing pools
     */
    public static function selectPools(array $uuids, ?string $kind = null): array
    {
        $pools = self::pools();
        $result = [];
        foreach ($uuids as $uuid) {
            $pool = $pools[$uuid] ?? null;
            if ($pool === null || $pool['family'] === null) {
                continue;
            }
            if ($kind !== null && empty($pool[$kind])) {
                continue;
            }
            $fam = $pool['family'];
            $result[$fam] ??= ['bound' => [], 'any' => null];
            $if = (string)($pool['interface'] ?? '');
            if ($if !== '') {
                $result[$fam]['bound'][$if] ??= $pool;
            } else {
                $result[$fam]['any'] ??= $pool;
            }
        }
        return $result;
    }

    /**
     * @param array $selected one family of selectPools()
     * @param string|null $ifkey outgoing interface key
     * @return array|null the pool translating towards this interface, null for none
     */
    public static function poolFor(array $selected, ?string $ifkey): ?array
    {
        if ($ifkey !== null && isset($selected['bound'][$ifkey])) {
            return $selected['bound'][$ifkey];
        }
        return $selected['any'];
    }

    /**
     * pf translation of an IP pool:
     *  - overload: the range, round robin with sticky-address (one external address per source, like the
     *    reference's source address based selection), ports per the policy's port translation,
     *  - one-to-one: the same without port translation (static-port); pf does not limit the number of sources,
     *  - fixed port range: every internal address gets its own external address and port block (one rule each),
     *  - port block allocation: no pf equivalent (blocks are not allocated on demand), refused by validation,
     *  - IPv6 one-to-one (stored as "nptv6", the reference's NPTv6): internal address / range / network mapped by
     *    position onto an external one of the same size, in aligned blocks ("nat-to <block> bitmask", no port
     *    translation, see nptBlocks()). Unlike RFC 6296 (stateless, checksum neutral, both
     *    directions) this is stateful: only sessions from the inside are translated, checksums are recomputed,
     *    inbound sessions need a virtual IP (prefix to prefix) and a policy. Other sources are not translated
     *    by the pool.
     * @param array $pool pool attributes (see pools())
     * @param string $port overload port option (see portOption())
     * @return array|null see policyNat(), null when the pool can not be used
     */
    public static function poolNat(array $pool, string $port = ' port ' . self::NAT_PORTS): ?array
    {
        if (($pool['type'] ?? '') === 'nptv6') {
            $blocks = self::nptBlocks($pool);
            if ($blocks === null) {
                return null;
            }
            $hosts = [];
            foreach ($blocks as [$internal, $external]) {
                $hosts[] = [$internal, strpos($external, '/') !== false ? "nat-to {$external} bitmask static-port" : "nat-to {$external} static-port"];
            }
            return ['family' => 'inet6', 'nat' => null, 'hosts' => $hosts];
        }
        $range = self::parseRange(($pool['startip'] ?? '') . '-' . ($pool['endip'] ?? ''));
        if ($range === null) {
            return null;
        }
        $cidrs = self::rangeToCidrs($range[0], $range[1]);
        $addresses = self::pfList($cidrs);
        $pool_opts = count($cidrs) == 1 && strpos($cidrs[0], '/') !== false && !preg_match('#/(32|128)$#', $cidrs[0])
            ? 'source-hash' : 'round-robin sticky-address';
        if (count($cidrs) == 1 && preg_match('#/(32|128)$#', $cidrs[0])) {
            $pool_opts = '';
        }
        $suffix = $pool_opts !== '' ? ' ' . $pool_opts : '';
        switch ($pool['type'] ?? 'overload') {
            case 'one-to-one':
                return ['family' => $pool['family'], 'nat' => "nat-to {$addresses} static-port{$suffix}"];
            case 'fixed-port-range':
                return self::fixedPortRange($pool, $range, "nat-to {$addresses}{$port}{$suffix}");
            case 'port-block-allocation':
                return null;
            default:
                return ['family' => $pool['family'], 'nat' => "nat-to {$addresses}{$port}{$suffix}"];
        }
    }

    /* most pf rules (aligned blocks) one IPv6 one-to-one pool may expand to */
    const MAX_BLOCKS = 1024;

    /**
     * IPv6 one-to-one pool (stored type "nptv6", the reference's NPTv6): internal and external side are an address,
     * a range "a-b" or a network, of equal size, mapped by position (offset). The mapping is cut into the largest
     * blocks that are aligned on both sides, each translated with "nat-to <block> bitmask" (host bits kept).
     * @param array $pool pool attributes (internal_prefix, external_prefix)
     * @return array|null list of [internal block, external block] (pf networks, /128 as plain address), null when
     *                    invalid or more than MAX_BLOCKS blocks
     */
    public static function nptBlocks(array $pool): ?array
    {
        $int = self::parseRange((string)($pool['internal_prefix'] ?? ''));
        $ext = self::parseRange((string)($pool['external_prefix'] ?? ''));
        if ($int === null || $ext === null || self::family($int[0]) !== 'inet6' || self::family($ext[0]) !== 'inet6') {
            return null;
        }
        return self::offsetBlocks($int[0], $int[1], $ext[0], $ext[1]);
    }

    /**
     * @return string 128 (or 32) character bit string of an address
     */
    private static function bits(string $address): string
    {
        return implode('', array_map(fn($c) => str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT), str_split(inet_pton($address))));
    }

    /**
     * @return string address of a bit string
     */
    private static function unbits(string $bits): string
    {
        return inet_ntop(implode('', array_map(fn($b) => chr(bindec($b)), str_split($bits, 8))));
    }

    /**
     * @return string $a + $b (bit strings of equal length, overflow dropped)
     */
    private static function bitsAdd(string $a, string $b): string
    {
        $carry = 0;
        for ($i = strlen($a) - 1; $i >= 0; $i--) {
            $sum = (int)$a[$i] + (int)$b[$i] + $carry;
            $a[$i] = (string)($sum & 1);
            $carry = $sum >> 1;
        }
        return $a;
    }

    /**
     * @return string $a - $b (bit strings of equal length, $a >= $b)
     */
    private static function bitsSub(string $a, string $b): string
    {
        $borrow = 0;
        for ($i = strlen($a) - 1; $i >= 0; $i--) {
            $diff = (int)$a[$i] - (int)$b[$i] - $borrow;
            $borrow = $diff < 0 ? 1 : 0;
            $a[$i] = (string)($diff & 1);
        }
        return $a;
    }

    /**
     * Map [i0, i1] onto [e0, e1] by offset in blocks aligned on both sides.
     * @return array|null list of [internal block, external block], null when the sizes differ or too many blocks
     */
    public static function offsetBlocks(string $i0, string $i1, string $e0, string $e1): ?array
    {
        $bi0 = self::bits($i0);
        $bi1 = self::bits($i1);
        $be0 = self::bits($e0);
        if (strlen($bi0) !== strlen($be0) || strcmp($bi0, $bi1) > 0 || self::bitsSub($bi1, $bi0) !== self::bitsSub(self::bits($e1), $be0)) {
            return null;
        }
        $width = strlen($bi0);
        $one = str_repeat('0', $width - 1) . '1';
        $result = [];
        $ci = $bi0;
        $ce = $be0;
        while (true) {
            if (count($result) >= self::MAX_BLOCKS) {
                return null;
            }
            /* largest block aligned on both sides that does not pass the end */
            $k = 0;
            while ($k < $width && $ci[$width - 1 - $k] === '0' && $ce[$width - 1 - $k] === '0') {
                $k++;
            }
            while ($k > 0 && strcmp(substr($ci, 0, $width - $k) . str_repeat('1', $k), $bi1) > 0) {
                $k--;
            }
            $len = $width - $k;
            $fmt = fn($b) => self::unbits($b) . ($k > 0 ? '/' . $len : '');
            $result[] = [$fmt($ci), $fmt($ce)];
            $lastI = substr($ci, 0, $width - $k) . str_repeat('1', $k);
            if ($lastI === $bi1) {
                return $result;
            }
            $ci = self::bitsAdd($lastI, $one);
            $ce = self::bitsAdd(substr($ce, 0, $width - $k) . str_repeat('1', $k), $one);
        }
    }

    /**
     * Source of an af-to translation from a pool (NAT64: IPv4 pool, NAT46: IPv6 pool; an IPv6 /96 network embeds
     * the IPv4 source, RFC 6052).
     * @param array $pool pool attributes
     * @return string|null pf address or address list, null when the pool can not be used
     */
    public static function afPoolSource(array $pool): ?string
    {
        if (!in_array($pool['type'] ?? 'overload', ['overload', 'one-to-one'], true)) {
            return null;
        }
        $range = self::parseRange(($pool['startip'] ?? '') . '-' . ($pool['endip'] ?? ''));
        if ($range === null) {
            return null;
        }
        $cidrs = self::rangeToCidrs($range[0], $range[1]);
        return self::pfList($cidrs) . (count($cidrs) > 1 ? ' round-robin' : '');
    }

    /**
     * Virtual IP mapping to the other address family (VIP46: IPv4 external, IPv6 mapped; VIP64: the reverse).
     * @param array $vip virtual IP attributes
     * @return array list of [external address, mapped address] (equal size ranges pairwise), empty for none
     */
    public static function vipAltPairs(array $vip): array
    {
        $ext = self::parseRange((string)($vip['extip'] ?? ''));
        $alt = self::parseRange((string)($vip['mappedip_alt'] ?? ''));
        if ($ext === null || $alt === null || self::family($ext[0]) === self::family($alt[0])) {
            return [];
        }
        $extAddr = self::rangeAddresses($ext[0], $ext[1]);
        $altAddr = self::rangeAddresses($alt[0], $alt[1]);
        $result = [];
        foreach ($extAddr as $i => $address) {
            $result[] = [$address, $altAddr[$i] ?? end($altAddr)];
        }
        return $result;
    }

    /**
     * Fixed port range: internal address i (of n) maps to external address floor(i / per) with the i-th port block
     * of that address, per = ceil(n / external addresses), block = floor(ports / per). Same layout as the
     * reference's deterministic mapping, the exact block numbers may differ.
     * @return array|null see policyNat()
     */
    private static function fixedPortRange(array $pool, array $range, string $fallback): ?array
    {
        $internal = self::parseRange(($pool['source_startip'] ?? '') . '-' . ($pool['source_endip'] ?? ''));
        if ($internal === null) {
            return null;
        }
        $hosts = self::rangeAddresses($internal[0], $internal[1]);
        $external = self::rangeAddresses($range[0], $range[1]);
        $start = (int)($pool['startport'] ?? 5117);
        $end = (int)($pool['endport'] ?? 65533);
        $ports = $end - $start + 1;
        $per = (int)ceil(count($hosts) / max(1, count($external)));
        $block = intdiv($ports, max(1, $per));
        if ($block < 1) {
            return null;
        }
        $result = [];
        foreach ($hosts as $i => $host) {
            $ext = $external[intdiv($i, $per)] ?? null;
            if ($ext === null) {
                break;
            }
            $first = $start + ($i % $per) * $block;
            $result[] = [$host, sprintf('nat-to %s port %d:%d', $ext, $first, $first + $block - 1)];
        }
        return ['family' => $pool['family'], 'nat' => $fallback, 'hosts' => $result];
    }

    /**
     * @return array per internal address [internal, external, first port, last port] of a fixed port range pool
     */
    public static function fixedPortTable(array $pool): array
    {
        $range = self::parseRange(($pool['startip'] ?? '') . '-' . ($pool['endip'] ?? ''));
        $entry = $range !== null ? self::fixedPortRange($pool, $range, '') : null;
        $result = [];
        foreach ($entry['hosts'] ?? [] as [$host, $nat]) {
            if (preg_match('/^nat-to (\S+) port (\d+):(\d+)$/', $nat, $m)) {
                $result[] = [$host, $m[1], (int)$m[2], (int)$m[3]];
            }
        }
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* destination NAT                                                                                  */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @param array $vip virtual IP attributes
     * @return array|null pf addresses of the mapped (real) destination, null when invalid
     */
    public static function vipMapped(array $vip): ?array
    {
        $range = self::parseRange($vip['mappedip'] ?? '');
        return $range === null ? null : array_map(fn($c) => preg_replace('#/(32|128)$#', '', $c), self::rangeToCidrs($range[0], $range[1]));
    }

    /**
     * rdr rules of a virtual IP.
     * @param array $vip virtual IP attributes
     * @param string|null $device incoming interface device, null for every interface
     * @param array $sources pf source addresses (with "! " for negation), ["any"] for all
     * @return array rules
     */
    public static function vipRdr(array $vip, ?string $device, array $sources = ['any']): array
    {
        $ext = self::parseRange($vip['extip'] ?? '');
        $mapped = self::parseRange($vip['mappedip'] ?? '');
        if ($ext === null || $mapped === null) {
            return [];
        }
        $family = self::family($ext[0]);
        $pairs = [];
        $extPrefix = self::parsePrefix((string)$vip['extip']);
        $mapPrefix = self::parsePrefix((string)$vip['mappedip']);
        if ($extPrefix !== null && $mapPrefix !== null && $extPrefix[1] === $mapPrefix[1] && $extPrefix[2] === $mapPrefix[2]) {
            /* prefix to prefix (inbound side of NPTv6): host bits kept */
            $pairs[] = [$extPrefix[0] . '/' . $extPrefix[1], $mapPrefix[0] . '/' . $mapPrefix[1] . ' bitmask'];
        } elseif (self::rangeSize($ext[0], $ext[1]) === 1) {
            $pairs[] = [$ext[0], self::rangeSize($mapped[0], $mapped[1]) === 1 ? $mapped[0] : self::pfList(self::rangeToCidrs($mapped[0], $mapped[1])) . ' round-robin'];
        } else {
            $extAddr = self::rangeAddresses($ext[0], $ext[1]);
            $mapAddr = self::rangeAddresses($mapped[0], $mapped[1]);
            foreach ($extAddr as $i => $address) {
                $pairs[] = [$address, $mapAddr[$i] ?? end($mapAddr)];
            }
        }
        $proto = '';
        $extPort = '';
        $mapPort = '';
        if (!empty($vip['portforward'])) {
            $proto = ' proto ' . (in_array($vip['protocol'] ?? '', ['tcp', 'udp', 'sctp'], true) ? $vip['protocol'] : 'tcp');
            $ep = explode('-', (string)($vip['extport'] ?? ''));
            $mp = explode('-', (string)($vip['mappedport'] ?? '') ?: (string)($vip['extport'] ?? ''));
            if ($ep[0] !== '') {
                $extPort = ' port ' . (count($ep) == 2 ? $ep[0] . ':' . $ep[1] : $ep[0]);
                $mapPort = ' port ' . (count($ep) == 2 ? $mp[0] . ':*' : $mp[0]);
            }
        }
        $filters = array_filter(explode(',', (string)($vip['src_filter'] ?? '')));
        $result = [];
        foreach ($sources as $source) {
            foreach ($filters ?: ['any'] as $filter) {
                $from = $source;
                if ($filter !== 'any') {
                    $address = PolicyCompiler::pfAddress($filter);
                    if ($address === null) {
                        continue;
                    }
                    /* one source restriction per rule: the filter when the policy allows any, else the policy's source */
                    $from = $source === 'any' ? $address : $source;
                }
                foreach ($pairs as [$to, $target]) {
                    /* pool options follow the port: "-> address [port p] [pool type]" */
                    $opts = '';
                    if (preg_match('/^(.*?)( round-robin| bitmask)$/', $target, $m)) {
                        [$target, $opts] = [$m[1], $m[2]];
                    }
                    $result[] = sprintf(
                        'rdr %s%s%s from %s to %s%s -> %s%s%s',
                        $device !== null ? "on {$device} " : '',
                        $family,
                        $proto,
                        $from,
                        $to,
                        $extPort,
                        $target,
                        $mapPort,
                        $opts
                    );
                }
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * Central NAT mode: every enabled virtual IP, on its interface.
     * @param array $devices interface key => device
     * @return array rules
     */
    public static function centralRdr(array $devices): array
    {
        $result = [];
        foreach (self::vips() as $vip) {
            if (empty($vip['status'])) {
                continue;
            }
            $if = $vip['interface'] ?? 'any';
            if ($if !== 'any' && !isset($devices[$if])) {
                continue;
            }
            foreach (self::vipRdr($vip, $if === 'any' ? null : $devices[$if]) as $line) {
                $result[] = $line;
            }
        }
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* references and mode switching                                                                    */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @return array policies referencing NAT objects: list of ['uuid', 'name', 'sequence', 'pools' => names,
     *               'vips' => names]
     */
    public static function policyReferences(): array
    {
        $result = [];
        $cnf = Config::getInstance()->object();
        $node = $cnf->OPNsense->Policy->Policy->policies ?? null;
        if ($node === null) {
            return [];
        }
        $pools = self::pools();
        $vips = self::vips();
        foreach ($node->children() as $policy) {
            $poolNames = [];
            foreach (array_filter(explode(',', (string)$policy->ippools)) as $uuid) {
                $poolNames[] = $pools[$uuid]['name'] ?? $uuid;
            }
            $vipNames = array_values(array_filter(explode(',', (string)$policy->destination), fn($d) => isset($vips[$d])));
            if (empty($poolNames) && empty($vipNames)) {
                continue;
            }
            $result[] = [
                'uuid' => (string)$policy->attributes()['uuid'],
                'name' => (string)$policy->name,
                'sequence' => (string)$policy->sequence,
                'pools' => $poolNames,
                'vips' => $vipNames,
                /* NAT46 / NAT64 policy: its virtual IPs (other IP version mapping) are allowed in both modes */
                'af' => (string)$policy->action === 'accept' && in_array((string)$policy->nat_af, ['nat46', 'nat64'], true),
            ];
        }
        return $result;
    }

    /**
     * What blocks switching to a NAT mode (like the reference: central NAT can not be enabled while firewall
     * policies use virtual IPs or IP pools; switching to policy-based NAT is always possible, the Central SNAT
     * rules are kept, hidden and not applied).
     * @param string $mode wanted mode
     * @return array list of ['uuid', 'name', 'sequence', 'pools', 'vips'] (empty: the switch is possible)
     */
    public static function switchConflicts(string $mode): array
    {
        if ($mode !== self::MODE_CENTRAL) {
            return [];
        }
        $result = [];
        foreach (self::policyReferences() as $ref) {
            if ($ref['af']) {
                $ref['vips'] = array_values(array_filter($ref['vips'], fn($n) => empty(self::vipAltPairs(self::vips()[$n] ?? []))));
            }
            if (!empty($ref['vips']) || !empty($ref['pools'])) {
                $result[] = $ref;
            }
        }
        return $result;
    }

    /**
     * @return array pool uuid => list of policies ['uuid', 'name', 'sequence']
     */
    public static function poolReferences(): array
    {
        $result = [];
        $byName = [];
        foreach (self::pools() as $uuid => $pool) {
            $byName[$pool['name']] = $uuid;
        }
        foreach (self::policyReferences() as $ref) {
            foreach ($ref['pools'] as $name) {
                if (isset($byName[$name])) {
                    $result[$byName[$name]][] = ['uuid' => $ref['uuid'], 'name' => $ref['name'], 'sequence' => $ref['sequence']];
                }
            }
        }
        return $result;
    }

    /**
     * @return array pool uuid => list of central SNAT rules ['uuid', 'name', 'sequence'] using it (mode ippool)
     */
    public static function snatPoolReferences(): array
    {
        $result = [];
        $cnf = Config::getInstance()->object();
        foreach (($cnf->OPNsense->Policy->CentralSnat->rules ?? null)?->children() ?? [] as $rule) {
            $pool = (string)$rule->ippool;
            if ((string)$rule->mode === 'ippool' && $pool !== '') {
                $result[$pool][] = [
                    'uuid' => (string)$rule->attributes()['uuid'],
                    'name' => (string)$rule->name,
                    'sequence' => (string)$rule->sequence,
                ];
            }
        }
        return $result;
    }

    /**
     * @return array virtual IP name => list of policies ['uuid', 'name', 'sequence']
     */
    public static function vipReferences(): array
    {
        $result = [];
        foreach (self::policyReferences() as $ref) {
            foreach ($ref['vips'] as $name) {
                $result[$name][] = ['uuid' => $ref['uuid'], 'name' => $ref['name'], 'sequence' => $ref['sequence']];
            }
        }
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* ARP reply                                                                                        */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * IPv4 addresses to answer ARP for: external addresses of IP pools and virtual IPs in use (central mode: enabled
     * virtual IPs, policy-based mode: the pools and virtual IPs of enabled policies) with ARP reply on.
     * @return array address => true
     */
    public static function arpAddresses(): array
    {
        $result = [];
        $add = function ($range) use (&$result) {
            $parsed = self::parseRange($range);
            if ($parsed !== null && self::family($parsed[0]) === 'inet') {
                foreach (self::rangeAddresses($parsed[0], $parsed[1]) as $address) {
                    $result[$address] = true;
                }
            }
        };
        $mode = self::mode();
        if ($mode === self::MODE_CENTRAL) {
            foreach (self::vips() as $vip) {
                if (!empty($vip['status']) && !empty($vip['arp_reply'])) {
                    $add($vip['extip']);
                }
            }
            return $result;
        }
        $cnf = Config::getInstance()->object();
        $pools = self::pools();
        $vips = self::vips();
        foreach (($cnf->OPNsense->Policy->Policy->policies ?? null)?->children() ?? [] as $policy) {
            if (empty((string)$policy->enabled) || (string)$policy->action !== 'accept') {
                continue;
            }
            if (!empty((string)$policy->nat) && (string)$policy->nat_pool === 'pool') {
                foreach (array_filter(explode(',', (string)$policy->ippools)) as $uuid) {
                    if (!empty($pools[$uuid]['arp_reply'])) {
                        $add($pools[$uuid]['startip'] . '-' . $pools[$uuid]['endip']);
                    }
                }
            }
            foreach (explode(',', (string)$policy->destination) as $entry) {
                if (!empty($vips[$entry]['arp_reply'])) {
                    $add($vips[$entry]['extip']);
                }
            }
        }
        return $result;
    }

    /**
     * syncProxyArp() with the connected IPv4 networks and addresses of this firewall (ifconfig)
     */
    public static function syncProxyArpLocal(): void
    {
        $networks = [];
        $local = [];
        $device = '';
        exec('/sbin/ifconfig -a inet 2>/dev/null', $lines);
        foreach ($lines as $line) {
            if (preg_match('/^([a-z0-9_.]+):/i', $line, $m)) {
                $device = $m[1];
            } elseif (preg_match('/^\s+inet ([0-9.]+) netmask 0x([0-9a-f]{8})/', $line, $m)) {
                $local[$m[1]] = true;
                $bits = substr_count(decbin(hexdec($m[2])), '1');
                if ($bits < 32 && strpos($device, 'lo') !== 0) {
                    $net = long2ip(ip2long($m[1]) & (int)hexdec($m[2]));
                    $networks[] = [$device, $net, $bits];
                }
            }
        }
        self::syncProxyArp($networks, $local);
    }

    /**
     * Publish proxy ARP entries for arpAddresses() that lie in a connected IPv4 network and are no address of the
     * firewall, remove the ones published earlier that are no longer wanted.
     * @param array $networks list of [device, network address, prefix length] of the connected IPv4 networks
     * @param array $local addresses of the firewall (address => true)
     */
    public static function syncProxyArp(array $networks, array $local): void
    {
        $wanted = [];
        foreach (array_keys(self::arpAddresses()) as $address) {
            if (isset($local[$address])) {
                continue;
            }
            foreach ($networks as [$device, $net, $bits]) {
                if (Util::isIPInCIDR($address, "{$net}/{$bits}")) {
                    $wanted[$address] = $device;
                    break;
                }
            }
        }
        $previous = json_decode((string)@file_get_contents(self::PROXY_ARP_FILE), true);
        $previous = is_array($previous) ? $previous : [];
        foreach (array_keys($previous) as $address) {
            if (!isset($wanted[$address])) {
                /* only entries this sync published (state file), "arp -d <ip> pub" is refused by FreeBSD 15 */
                exec(sprintf('/usr/sbin/arp -d %s 2>/dev/null', escapeshellarg($address)));
            }
        }
        foreach ($wanted as $address => $device) {
            if (!isset($previous[$address])) {
                exec(sprintf('/usr/sbin/arp -s %s auto pub only 2>&1', escapeshellarg($address)), $out, $rc);
                if ($rc != 0) {
                    syslog(LOG_WARNING, sprintf('firewall policy: ARP reply for %s on %s failed', $address, $device));
                }
            }
        }
        @file_put_contents(self::PROXY_ARP_FILE, json_encode($wanted));
    }
}
