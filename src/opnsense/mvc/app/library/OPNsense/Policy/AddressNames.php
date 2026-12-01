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
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\FieldTypes\AliasNameField;
use OPNsense\Firewall\Util;

/**
 * Display name layer of the address objects (firewall aliases), the one place that maps between the
 * user visible name and the internal alias name.
 *
 * Why a separate model (AddressMeta, keyed by alias uuid) instead of a marker in the alias description:
 *  - the alias name is what pf and every reference (policies, Local-In, Central SNAT, groups, stock rules)
 *    use; it must stay [A-Za-z0-9_] (AliasNameField, pfAddress()) and never change, so renaming only
 *    touches the display name and can not break a reference;
 *  - the description stays the user's "Comments", editable on the stock alias page without corrupting
 *    a marker, and nothing else (exports, the stock alias page) shows plumbing text;
 *  - the uuid survives a rename on the stock alias page (which refactors stock references only).
 * Aliases without an entry show their alias name, so existing aliases keep working unchanged.
 *
 * Used by the name map endpoint (/api/policy/address/names), the list chips (ListSupport), the header
 * search (Api\SearchController) and the address editor (Api\AddressController).
 * @package OPNsense\Policy
 */
class AddressNames
{
    /** names shown by the pickers for "any", not usable as display name */
    private const RESERVED_DISPLAY = ['any', 'all', 'none'];

    /** longest generated alias name; AliasNameField allows 31, room left for a "_NN" suffix */
    private const INTERNAL_MAX = 28;

    /** common Latin letters with diacritics, the box has neither intl nor iconv */
    private const TRANSLIT = [
        'À' => 'A', 'Á' => 'A', 'Â' => 'A', 'Ã' => 'A', 'Ä' => 'A', 'Å' => 'A', 'Æ' => 'AE', 'Ç' => 'C',
        'È' => 'E', 'É' => 'E', 'Ê' => 'E', 'Ë' => 'E', 'Ì' => 'I', 'Í' => 'I', 'Î' => 'I', 'Ï' => 'I',
        'Ð' => 'D', 'Ñ' => 'N', 'Ò' => 'O', 'Ó' => 'O', 'Ô' => 'O', 'Õ' => 'O', 'Ö' => 'O', 'Ø' => 'O',
        'Ù' => 'U', 'Ú' => 'U', 'Û' => 'U', 'Ü' => 'U', 'Ý' => 'Y', 'Þ' => 'Th', 'ß' => 'ss',
        'à' => 'a', 'á' => 'a', 'â' => 'a', 'ã' => 'a', 'ä' => 'a', 'å' => 'a', 'æ' => 'ae', 'ç' => 'c',
        'è' => 'e', 'é' => 'e', 'ê' => 'e', 'ë' => 'e', 'ì' => 'i', 'í' => 'i', 'î' => 'i', 'ï' => 'i',
        'ð' => 'd', 'ñ' => 'n', 'ò' => 'o', 'ó' => 'o', 'ô' => 'o', 'õ' => 'o', 'ö' => 'o', 'ø' => 'o',
        'ù' => 'u', 'ú' => 'u', 'û' => 'u', 'ü' => 'u', 'ý' => 'y', 'þ' => 'th', 'ÿ' => 'y',
        'Œ' => 'OE', 'œ' => 'oe', 'Š' => 'S', 'š' => 's', 'Ž' => 'Z', 'ž' => 'z', 'Ł' => 'L', 'ł' => 'l',
        'Č' => 'C', 'č' => 'c', 'Ř' => 'R', 'ř' => 'r', 'Ś' => 'S', 'ś' => 's', 'Ż' => 'Z', 'ż' => 'z',
        'Ą' => 'A', 'ą' => 'a', 'Ę' => 'E', 'ę' => 'e', 'Ő' => 'O', 'ő' => 'o', 'Ű' => 'U', 'ű' => 'u',
    ];

    /** @var array|null alias name => entry, see map() */
    private static $map = null;

    /** @var array|null alias uuid => meta row */
    private static $meta = null;

    /** @var array|null family per interface key */
    private static $ifFamilies = null;

    public static function flush(): void
    {
        self::$map = null;
        self::$meta = null;
        self::$ifFamilies = null;
    }

    /**
     * @return array alias uuid => ['uuid' => meta uuid, 'display_name', 'color', 'interface', 'predefined']
     */
    public static function meta(): array
    {
        if (self::$meta === null) {
            self::$meta = [];
            $content = class_exists(AddressMeta::class) ? AddressMeta::getCachedData() : [];
            foreach ($content['addresses']['address'] ?? [] as $uuid => $row) {
                if (!is_array($row) || empty($row['alias'])) {
                    continue;
                }
                self::$meta[(string)$row['alias']] = [
                    'uuid' => (string)$uuid,
                    'display_name' => (string)($row['display_name'] ?? ''),
                    'color' => self::scalar($row['color'] ?? ''),
                    'interface' => (string)($row['interface'] ?? ''),
                    'predefined' => (string)($row['predefined'] ?? '') === '1',
                ];
            }
        }
        return self::$meta;
    }

    /** selected key of an option field in getNodeContent() output (string or option map) */
    private static function scalar($value): string
    {
        if (is_array($value)) {
            foreach ($value as $key => $opt) {
                if (is_array($opt) && !empty($opt['selected'])) {
                    return (string)$key;
                }
            }
            return '';
        }
        return (string)$value;
    }

    /** @return array alias uuid => raw alias data (name, type, content, proto, ...) */
    private static function aliases(): array
    {
        $content = Alias::getCachedData();
        return is_array($content['aliases']['alias'] ?? null) ? $content['aliases']['alias'] : [];
    }

    /** @return array list of entries of the alias content (newline or comma separated) */
    private static function entries($content): array
    {
        if (is_array($content)) {
            $content = implode("\n", array_keys(array_filter($content, fn($o) => is_array($o) && !empty($o['selected']))));
        }
        return array_values(array_filter(array_map('trim', preg_split('/[\n,]+/', (string)$content)), 'strlen'));
    }

    /** @return array list of selected protocols ("IPv4", "IPv6") */
    private static function protocols($proto): array
    {
        if (is_array($proto)) {
            return array_keys(array_filter($proto, fn($o) => is_array($o) && !empty($o['selected'])));
        }
        return array_values(array_filter(explode(',', (string)$proto), 'strlen'));
    }

    /** families an interface network can hold, by its configured addresses */
    private static function interfaceFamily(string $ifname): string
    {
        if (self::$ifFamilies === null) {
            self::$ifFamilies = [];
            foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
                $v4 = !empty((string)$node->ipaddr);
                $v6 = !empty((string)$node->ipaddrv6);
                self::$ifFamilies[$key] = $v4 && $v6 ? 'both' : ($v4 ? 'inet' : ($v6 ? 'inet6' : ''));
            }
        }
        return self::$ifFamilies[$ifname] ?? '';
    }

    /** union of families: '', inet, inet6, both */
    private static function union(string $a, string $b): string
    {
        if ($a === '' || $a === $b) {
            return $b === '' ? $a : $b;
        }
        if ($b === '') {
            return $a;
        }
        return 'both';
    }

    /**
     * Address family of one alias: 'inet', 'inet6', 'both' or '' (unknown / empty), plus per family counts
     * (entries of host / network aliases, members of groups).
     * @param string $name alias name
     * @param array $byName alias name => raw data
     * @param array $seen recursion guard
     * @return array ['family' => .., 'v4' => int, 'v6' => int]
     */
    private static function familyOf(string $name, array $byName, array $seen = []): array
    {
        $result = ['family' => '', 'v4' => 0, 'v6' => 0];
        if (!isset($byName[$name]) || isset($seen[$name])) {
            return $result;
        }
        $seen[$name] = true;
        $alias = $byName[$name];
        $type = (string)($alias['type'] ?? '');
        switch ($type) {
            case 'host':
            case 'network':
            case 'networkgroup':
                foreach (self::entries($alias['content'] ?? '') as $entry) {
                    $entry = ltrim($entry, '!');
                    $range = explode('-', $entry);
                    if (Util::isIpAddress($entry) || Util::isSubnet($entry)) {
                        $fam = strpos($entry, ':') === false ? 'inet' : 'inet6';
                    } elseif (count($range) == 2 && Util::isIpAddress($range[0]) && Util::isIpAddress($range[1])) {
                        $fam = strpos($range[0], ':') === false ? 'inet' : 'inet6';
                    } elseif (isset($byName[$entry])) {
                        $fam = self::familyOf($entry, $byName, $seen)['family'];
                    } else {
                        /* hostnames resolve to A and AAAA records */
                        $fam = 'both';
                    }
                    $result['v4'] += in_array($fam, ['inet', 'both'], true) ? 1 : 0;
                    $result['v6'] += in_array($fam, ['inet6', 'both'], true) ? 1 : 0;
                    $result['family'] = self::union($result['family'], $fam);
                }
                break;
            case 'geoip':
            case 'asn':
                $proto = self::protocols($alias['proto'] ?? '');
                $v4 = empty($proto) || in_array('IPv4', $proto, true);
                $v6 = empty($proto) || in_array('IPv6', $proto, true);
                $result['family'] = $v4 && $v6 ? 'both' : ($v4 ? 'inet' : 'inet6');
                break;
            case 'dynipv6host':
                $result['family'] = 'inet6';
                break;
            case 'internal':
                $result['family'] = self::interfaceFamily(preg_replace('/^__(.*)_network$/', '$1', $name));
                break;
            case 'external':
                $result['family'] = in_array($name, ['bogons', PredefinedAddresses::PUBLIC_V4], true) ? 'inet'
                    : ($name === 'bogonsv6' ? 'inet6' : 'both');
                break;
            default:
                /* feeds, MAC addresses: can hold both */
                $result['family'] = 'both';
        }
        return $result;
    }

    /**
     * Name map of all address objects (port aliases excluded).
     * @return array alias name => ['uuid', 'name' (display name), 'color', 'interface', 'type', 'family', 'v4', 'v6',
     *               'predefined']
     */
    public static function map(): array
    {
        if (self::$map !== null) {
            return self::$map;
        }
        $byName = [];
        $uuids = [];
        foreach (self::aliases() as $uuid => $alias) {
            if (!is_array($alias) || empty($alias['name']) || self::scalar($alias['type'] ?? '') === 'port') {
                continue;
            }
            $alias['type'] = self::scalar($alias['type'] ?? '');
            $byName[(string)$alias['name']] = $alias;
            $uuids[(string)$alias['name']] = (string)$uuid;
        }
        $meta = self::meta();
        self::$map = [];
        $ports = null;
        foreach ($byName as $name => $alias) {
            $uuid = $uuids[$name];
            $entry = $meta[$uuid] ?? null;
            $family = self::familyOf($name, $byName);
            $shown = $entry !== null && $entry['display_name'] !== '' ? $entry['display_name'] : $name;
            if ($shown === $name && preg_match('/^__(.+)_network$/', $name, $m)) {
                /* interface subnets read like the reference firewall: "port1 address" (port name, not the key) */
                if ($ports === null) {
                    try {
                        $ports = class_exists('OPNsense\PolicyNet\InterfaceInventory') ?
                            (new \OPNsense\PolicyNet\InterfaceInventory())->names() : [];
                    } catch (\Throwable $e) {
                        $ports = [];
                    }
                }
                $shown = ($ports[$m[1]]['name'] ?? $m[1]) . ' address';
            }
            self::$map[$name] = [
                'uuid' => $uuid,
                'name' => $shown,
                'color' => $entry['color'] ?? '',
                'interface' => $entry['interface'] ?? '',
                'type' => $alias['type'],
                'family' => $family['family'],
                'v4' => $family['v4'],
                'v6' => $family['v6'],
                /* predefined object (PredefinedAddresses): not deletable, definition locked */
                'predefined' => !empty($entry['predefined']),
            ];
        }
        return self::$map;
    }

    /**
     * @param string $name alias name (or any other network entry)
     * @return string display name, the entry itself when it is no alias
     */
    public static function display(string $name): string
    {
        return self::map()[$name]['name'] ?? $name;
    }

    /**
     * Display name problems for an alias.
     * @param string $display wanted display name (trimmed)
     * @param string|null $aliasUuid the alias being edited, null for a new one
     * @return string|null message, null when the name is free
     */
    public static function displayNameError(string $display, ?string $aliasUuid): ?string
    {
        $needle = mb_strtolower($display);
        if (in_array($needle, self::RESERVED_DISPLAY, true)) {
            return sprintf(gettext('"%s" is reserved, choose another name.'), $display);
        }
        foreach (self::map() as $entry) {
            if ($entry['uuid'] !== $aliasUuid && mb_strtolower($entry['name']) === $needle) {
                return gettext('An address with this name already exists.');
            }
        }
        return null;
    }

    /**
     * References of an alias in the policy models, which the stock where-used check does not know.
     * @param string $name alias name
     * @return array "<kind> <name>" per referencing policy / rule
     */
    public static function policyReferences(string $name): array
    {
        $result = [];
        $policy = Config::getInstance()->object()->OPNsense->Policy ?? null;
        if ($policy === null) {
            return $result;
        }
        $sets = [
            ['Firewall Policy', $policy->Policy->policies->policy ?? null],
            ['Local-In Policy', $policy->LocalIn->policies->policy ?? null],
            ['Central SNAT', $policy->CentralSnat->rules->rule ?? null],
        ];
        foreach ($sets as [$kind, $items]) {
            foreach ($items ?? [] as $item) {
                foreach (['source', 'destination', 'target'] as $field) {
                    if (isset($item->$field) && in_array($name, explode(',', (string)$item->$field), true)) {
                        $result[] = $kind . ' ' . (string)$item->name;
                        break;
                    }
                }
            }
        }
        return $result;
    }

    /** reserved pf keywords of the stock alias name validator */
    private static function reservedWords(): array
    {
        try {
            $prop = new \ReflectionProperty(AliasNameField::class, 'reservedWords');
            $prop->setAccessible(true);
            return (array)$prop->getValue();
        } catch (\ReflectionException $e) {
            return ['all', 'any', 'inet', 'inet6', 'table', 'from', 'to', 'port', 'group', 'user', 'self'];
        }
    }

    /**
     * Lower case names an alias can not get: existing aliases, interface keys and "<if>ip"
     * (pfAddress() reads those as interface networks / addresses) and the special networks.
     * @param string|null $exceptUuid alias whose own name does not count
     * @return array lower case name => true
     */
    public static function takenNames(?string $exceptUuid = null): array
    {
        $taken = ['any' => true, 'self' => true];
        foreach (self::aliases() as $uuid => $alias) {
            if ((string)$uuid !== $exceptUuid && !empty($alias['name'])) {
                $taken[strtolower((string)$alias['name'])] = true;
            }
        }
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            $taken[strtolower($key)] = true;
            $taken[strtolower($key) . 'ip'] = true;
            if (!empty((string)$node->if)) {
                $taken[strtolower((string)$node->if)] = true;
            }
        }
        foreach (self::reservedWords() as $word) {
            $taken[strtolower($word)] = true;
        }
        return $taken;
    }

    /**
     * Generate a pf safe alias name for a display name: ASCII letters, digits and single underscores,
     * starting with a letter, at most 31 characters (AliasNameField), not a service / protocol name,
     * unique (case insensitive) with a "_2", "_3", ... suffix.
     * @param string $display display name
     * @param array $taken lower case name => true, see takenNames()
     * @return string
     */
    public static function internalName(string $display, array $taken): string
    {
        $base = strtr($display, self::TRANSLIT);
        $base = trim(preg_replace('/[^A-Za-z0-9]+/', '_', $base), '_');
        if ($base === '') {
            $base = 'address';
        }
        if (!preg_match('/^[A-Za-z]/', $base)) {
            $base = 'a_' . $base;
        }
        /* prefixes of aliases maintained by other modules */
        if (preg_match('/^(pol|dev)_/i', $base)) {
            $base = 'x' . $base;
        }
        $base = rtrim(substr($base, 0, self::INTERNAL_MAX), '_');
        $candidate = $base;
        for ($i = 2; $i < 1000; $i++) {
            $lower = strtolower($candidate);
            $service = Util::getservbyname($candidate) || @getprotobyname($candidate) !== false;
            if (!isset($taken[$lower]) && !$service) {
                return $candidate;
            }
            $suffix = '_' . $i;
            $candidate = rtrim(substr($base, 0, self::INTERNAL_MAX - strlen($suffix)), '_') . $suffix;
        }
        return 'a_' . substr(md5($display . microtime()), 0, 12);
    }
}
