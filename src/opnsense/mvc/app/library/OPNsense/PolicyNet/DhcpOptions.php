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
namespace OPNsense\PolicyNet;

use OPNsense\Firewall\Util;

/**
 * "Additional DHCP Options" of a DHCP scope, like the reference firewall: option code, value type (hexadecimal,
 * string, IP, FQDN) and value(s), optionally forced (sent even when the client does not ask for it, e.g. 43, 66,
 * 67 for phones). Stored as JSON in the scope (v4_options / v6_options), checked strictly per type so nothing
 * but the option reaches dnsmasq.conf, written by DhcpSync as dnsmasq dhcp-option(-force) entries.
 * @package OPNsense\PolicyNet
 */
class DhcpOptions
{
    public const TYPES = ['hex', 'string', 'ip', 'fqdn'];

    /* well-known options have a fixed value format (the editor offers no type choice for them) */
    public const PRESET_TYPES = [
        4 => [4 => 'ip', 43 => 'hex', 44 => 'ip', 46 => 'hex', 60 => 'string', 66 => 'string', 67 => 'string',
            119 => 'fqdn', 150 => 'ip', 252 => 'string'],
        6 => [22 => 'ip', 31 => 'ip', 56 => 'ip'],
    ];
    /* 46 NetBIOS node type: B, P, M or H node */
    private const NODE_TYPES = ['01', '02', '04', '08'];

    /* set by dedicated fields of the scope or by the DHCP protocol itself */
    private const RESERVED4 = [
        0 => 'pad', 1 => 'subnet mask', 3 => 'Default gateway', 6 => 'DNS server', 12 => 'host name', 15 => 'Domain',
        42 => 'NTP server', 50 => 'requested address', 51 => 'lease time', 52 => 'overload', 53 => 'message type',
        54 => 'server identifier', 55 => 'parameter list', 57 => 'maximum size', 58 => 'renewal time',
        59 => 'rebinding time', 61 => 'client identifier', 82 => 'relay agent', 108 => 'IPv6-only preferred',
        255 => 'end',
    ];
    private const RESERVED6 = [
        1 => 'client id', 2 => 'server id', 3 => 'IA_NA', 4 => 'IA_TA', 5 => 'IA address', 6 => 'option request',
        7 => 'preference', 8 => 'elapsed time', 9 => 'relay message', 11 => 'authentication', 12 => 'unicast',
        13 => 'status code', 14 => 'rapid commit', 18 => 'interface id', 19 => 'reconfigure', 20 => 'reconfigure accept',
        23 => 'DNS servers', 24 => 'Domain (search list)', 25 => 'IA_PD', 26 => 'IA prefix',
    ];

    /**
     * @param string $json stored value
     * @return array [['code' => int, 'type' => .., 'values' => [..], 'force' => bool, 'description' => ..], ...]
     */
    public static function parse(string $json, int $family = 0): array
    {
        $list = json_decode($json, true);
        $result = [];
        foreach (is_array($list) ? $list : [] as $item) {
            if (!is_array($item)) {
                continue;
            }
            $values = $item['values'] ?? [];
            $code = is_numeric($item['code'] ?? null) ? (int)$item['code'] : -1;
            $result[] = [
                'code' => $code,
                /* stored before the formats were fixed: a well-known option takes its own format */
                'type' => self::PRESET_TYPES[$family][$code] ?? (string)($item['type'] ?? ''),
                'values' => array_values(array_filter(array_map(fn($v) => trim((string)$v), is_array($values) ? $values : [$values]), 'strlen')),
                'force' => !empty($item['force']) && $item['force'] !== '0',
                'description' => trim((string)($item['description'] ?? '')),
            ];
        }
        return $result;
    }

    /**
     * @param string $json stored value
     * @param int $family 4 or 6
     * @return array error messages
     */
    public static function validate(string $json, int $family): array
    {
        if (trim($json) === '') {
            return [];
        }
        if (!is_array(json_decode($json, true))) {
            return [gettext('The DHCP options could not be read.')];
        }
        $errors = [];
        $seen = [];
        $reserved = $family == 4 ? self::RESERVED4 : self::RESERVED6;
        foreach (self::parse($json, $family) as $opt) {
            $code = $opt['code'];
            /* the dnsmasq model knows DHCPv6 options up to 150 */
            $max = $family == 4 ? 254 : 150;
            if ($code < 1 || $code > $max) {
                $errors[] = sprintf(gettext('Option code must be between 1 and %d.'), $max);
                continue;
            }
            if ($family == 4 && $code == 108) {
                /* RFC 8925, the per-interface switch writes it (with its wait time) */
                $errors[] = gettext('Option 108 (IPv6-only preferred) is set with the "IPv6-only preferred" switch of the DHCP server settings, not as additional option.');
                continue;
            }
            if (isset($reserved[$code])) {
                $errors[] = sprintf(gettext('Option %d (%s) is set by the DHCP server settings, not as additional option.'), $code, $reserved[$code]);
                continue;
            }
            if (isset($seen[$code])) {
                $errors[] = sprintf(gettext('Option %d is listed twice.'), $code);
                continue;
            }
            $seen[$code] = true;
            if (!in_array($opt['type'], self::TYPES, true)) {
                $errors[] = sprintf(gettext('Option %d: unknown value type.'), $code);
                continue;
            }
            if (empty($opt['values'])) {
                $errors[] = sprintf(gettext('Option %d: enter a value.'), $code);
                continue;
            }
            if (in_array($opt['type'], ['hex', 'string'], true) && count($opt['values']) > 1) {
                $errors[] = sprintf(gettext('Option %d: a hexadecimal or string value is a single value.'), $code);
                continue;
            }
            if (mb_strlen($opt['description']) > 255 || preg_match('/[\x00-\x1f]/', $opt['description'])) {
                $errors[] = sprintf(gettext('Option %d: the description is too long or contains control characters.'), $code);
            }
            if ($family == 4 && $code == 46 && !in_array(strtolower(str_replace(':', '', $opt['values'][0])), self::NODE_TYPES, true)) {
                $errors[] = gettext('Option 46: choose B-node (1), P-node (2), M-node (4) or H-node (8).');
                continue;
            }
            foreach ($opt['values'] as $value) {
                $why = self::valueError($opt['type'], $value, $family);
                if ($why !== null) {
                    $errors[] = sprintf(gettext('Option %d: %s'), $code, $why);
                    break;
                }
            }
        }
        return $errors;
    }

    /**
     * @return string|null why the value is not valid for the type
     */
    private static function valueError(string $type, string $value, int $family): ?string
    {
        switch ($type) {
            case 'hex':
                $hex = str_replace(':', '', $value);
                if (!preg_match('/^([0-9a-fA-F]{2})+$/', $hex) || strlen($hex) > 510 ||
                    (str_contains($value, ':') && !preg_match('/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})*$/', $value))) {
                    return gettext('hexadecimal bytes like 01:02:0a or 01020a.');
                }
                return null;
            case 'string':
                /* printable ASCII, no quote / backslash: the value is written quoted into dnsmasq.conf */
                return preg_match('/^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,255}$/', $value) ? null
                    : gettext('printable text without quotes or backslashes, up to 255 characters.');
            case 'ip':
                $ok = $family == 4 ? Util::isIpv4Address($value) : Util::isIpv6Address($value);
                return $ok ? null : ($family == 4 ? gettext('IPv4 addresses, one per row.') : gettext('IPv6 addresses, one per row.'));
            case 'fqdn':
                return preg_match('/^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/', $value)
                    ? null : gettext('domain names, one per row.');
        }
        return gettext('unknown value type.');
    }

    /**
     * dnsmasq dhcp_options entries of a scope (validated content only)
     * @param string $json stored value
     * @param int $family 4 or 6
     * @param string $if interface key
     * @param string $marker description prefix
     * @return array [description => [option fields]]
     */
    public static function entries(string $json, int $family, string $if, string $marker): array
    {
        if (!empty(self::validate($json, $family))) {
            return [];
        }
        $result = [];
        foreach (self::parse($json, $family) as $opt) {
            $values = $opt['values'];
            switch ($opt['type']) {
                case 'hex':
                    $value = implode(':', str_split(strtolower(str_replace(':', '', $values[0])), 2));
                    break;
                case 'string':
                    $value = '"' . $values[0] . '"';
                    break;
                case 'ip':
                    $value = implode(',', $family == 6 ? array_map(fn($a) => "[$a]", $values) : $values);
                    break;
                default:
                    $value = implode(',', $values);
            }
            $result[$marker . "$if option" . ($family == 6 ? '6' : '') . " {$opt['code']}"] = [
                'type' => 'set',
                'option' => $family == 4 ? (string)$opt['code'] : '',
                'option6' => $family == 6 ? (string)$opt['code'] : '',
                'interface' => $if,
                'tag' => '',
                'set_tag' => '',
                'value' => $value,
                'force' => $opt['force'] ? '1' : '0',
            ];
        }
        return $result;
    }
}
