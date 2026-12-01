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

use OPNsense\Base\UserException;
use OPNsense\Core\Config;

/**
 * Where used: one index of every reference between configuration objects, read from the configuration (not
 * from the models, so modules that are not installed simply contribute nothing and the check can not be
 * bypassed by a GUI that showed something else).
 *
 * Object kinds and their key (the value the referencing fields hold, resolved where names are stored):
 *   address (alias uuid), service (service or service group uuid), schedule (name), interface (identifier),
 *   netdev (device name), zone / member / sla (SD-WAN uuids), ifzone (interface zone uuid), antivirus, webfilter, dnsfilter, appcontrol, ips,
 *   filefilter, ssl, certinspect (profile uuids), ippool, vip, feed, geo, device (uuids), isdb (internet
 *   service or group name), cert (trust store refid), usergroup (group name), fwuser (firewall user uuid),
 *   authserver (stock authentication server name).
 *
 * Providers (see providers()) declare per referencing object type which fields point at which kind; a few
 * special cases (DHCP servers, devices of interfaces, certificates of other services) are scan callbacks.
 * An entry: ['type', 'name', 'field', 'url', 'disabled', 'stock', 'implicit', 'object', 'id', 'label'];
 * entries of the same referencing object are merged (fields joined).
 *
 * Users: the generic API (PolicyObjects references), the "Ref." columns, editor asides and the delete checks
 * of the object APIs (throwInUse()).
 * @package OPNsense\Policy
 */
class References
{
    /** @var array|null kind => key => [entries], built once per request */
    private static $index = null;

    /** @var array lookup tables of the current build */
    private static $lookup = [];

    /** stock pages live in the "To Sort" menu */
    private const STOCK_NOTE = 'To Sort';

    /**
     * @return array kind => human readable object type (singular)
     */
    public static function kinds(): array
    {
        return [
            'address' => gettext('Address'),
            'service' => gettext('Service'),
            'schedule' => gettext('Schedule'),
            'interface' => gettext('Interface'),
            'netdev' => gettext('Network device'),
            'zone' => gettext('SD-WAN zone'),
            'ifzone' => gettext('Zone'),
            'member' => gettext('SD-WAN member'),
            'sla' => gettext('Performance SLA'),
            'antivirus' => gettext('AntiVirus profile'),
            'webfilter' => gettext('Web filter profile'),
            'dnsfilter' => gettext('DNS filter profile'),
            'appcontrol' => gettext('Application Control profile'),
            'ips' => gettext('IPS profile'),
            'filefilter' => gettext('File Filter profile'),
            'geoip' => gettext('Geo Blocking profile'),
            'ssl' => gettext('SSL/SSH inspection profile'),
            'certinspect' => gettext('Certificate inspection profile'),
            'ippool' => gettext('IP pool'),
            'vip' => gettext('Virtual IP'),
            'isdb' => gettext('Internet service'),
            'feed' => gettext('Threat feed'),
            'geo' => gettext('Geography address'),
            'device' => gettext('Device'),
            'cert' => gettext('Certificate'),
            'usergroup' => gettext('User group'),
            'fwuser' => gettext('User'),
            'authserver' => gettext('Authentication server'),
            'vserver' => gettext('Virtual server'),
            'healthcheck' => gettext('Health check'),
        ];
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* public API                                                                                       */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * Forget the index (after a configuration change in the same request).
     */
    public static function flush(): void
    {
        self::$index = null;
        self::$lookup = [];
    }

    /**
     * Key of an object: names of aliases, virtual IPs and SD-WAN zones are resolved to their uuid,
     * a device name of an assigned interface to its identifier.
     * @param string $kind object kind
     * @param string $id key, uuid or name
     * @return string key
     */
    public static function resolve(string $kind, string $id): string
    {
        self::index();
        $id = trim($id);
        $byName = ['address' => 'alias', 'vip' => 'vip', 'zone' => 'zone', 'ifzone' => 'ifzone', 'feed' => 'feed', 'geo' => 'geo', 'device' => 'device', 'vserver' => 'vserver'];
        if (isset($byName[$kind]) && isset(self::$lookup[$byName[$kind]][$id])) {
            return self::$lookup[$byName[$kind]][$id];
        }
        if ($kind === 'interface' && isset(self::$lookup['ifdev'][$id])) {
            return self::$lookup['ifdev'][$id];
        }
        return $id;
    }

    /**
     * Where an object is used.
     * @param string $kind object kind
     * @param string $id key (uuid, name, interface identifier, see resolve())
     * @return array list of entries, sorted by type and name
     */
    public static function find(string $kind, string $id): array
    {
        $index = self::index();
        $key = self::resolve($kind, $id);
        $entries = $index[$kind][$key] ?? [];
        if ($kind === 'interface' && isset(self::$lookup['ifkeys'][$key])) {
            /* the device of the interface (VLAN parent, aggregate member, PPP port, ...) */
            $entries = array_merge($entries, $index['netdev'][self::$lookup['ifkeys'][$key]] ?? []);
        }
        return self::merge($entries);
    }

    /**
     * @param string $kind object kind
     * @param string $id key
     * @return int number of referencing objects
     */
    public static function count(string $kind, string $id): int
    {
        return count(self::find($kind, $id));
    }

    /**
     * Reference counts of every referenced object of a kind (objects without references are absent).
     * @param string $kind object kind
     * @return array key => count
     */
    public static function counts(string $kind): array
    {
        $index = self::index();
        $result = [];
        foreach (array_keys($index[$kind] ?? []) as $key) {
            $result[(string)$key] = self::count($kind, (string)$key);
        }
        if ($kind === 'interface') {
            foreach (self::$lookup['ifkeys'] ?? [] as $ifkey => $device) {
                if (!isset($result[$ifkey]) && !empty($index['netdev'][$device])) {
                    $result[$ifkey] = self::count($kind, (string)$ifkey);
                }
            }
        }
        return $result;
    }

    /**
     * Every referenced object of a kind with its entries in the older ['kind', 'name', 'uuid', 'url'] row format
     * of the profile lists.
     * @param string $kind object kind
     * @return array key => [['kind', 'name', 'uuid', 'url', 'disabled', 'stock']]
     */
    public static function rowsByKey(string $kind): array
    {
        $result = [];
        foreach (array_keys(self::counts($kind)) as $key) {
            foreach (self::find($kind, (string)$key) as $e) {
                if (!empty($e['implicit'])) {
                    continue;
                }
                $result[$key][] = [
                    'kind' => $e['type'], 'name' => $e['name'] !== '' ? $e['name'] : $e['type'], 'uuid' => $e['id'],
                    'url' => $e['url'], 'field' => $e['field'], 'disabled' => $e['disabled'], 'stock' => $e['stock'],
                ];
            }
        }
        return $result;
    }

    /**
     * Human readable lines, for messages and older string based lists.
     * @param array $entries result of find()
     * @return array
     */
    public static function labels(array $entries): array
    {
        return array_values(array_map(fn($e) => $e['label'], $entries));
    }

    /**
     * Refuse a delete (or rename) while an object is referenced.
     * @param string $kind object kind
     * @param string $ids comma separated keys
     * @param string|null $title dialog title
     * @param string|null $format message with %1$s = object name, %2$s = references (default "... is still used by ...")
     * @param array $names optional key => display name for the message
     * @throws UserException
     */
    public static function throwInUse(string $kind, string $ids, ?string $title = null, ?string $format = null, array $names = []): void
    {
        foreach (array_filter(array_map('trim', explode(',', $ids)), 'strlen') as $id) {
            $refs = array_values(array_filter(self::find($kind, $id), fn($e) => empty($e['implicit'])));
            if (empty($refs)) {
                continue;
            }
            $labels = self::labels($refs);
            $shown = array_slice($labels, 0, 10);
            if (count($labels) > count($shown)) {
                $shown[] = sprintf(gettext('%d more'), count($labels) - count($shown));
            }
            $name = $names[$id] ?? self::displayName($kind, $id);
            throw new UserException(
                sprintf($format ?? gettext('%1$s is still used by: %2$s. Remove these references first.'), $name, implode('; ', $shown)),
                $title ?? gettext('Item in use')
            );
        }
    }

    /**
     * Refusal result of a delete API that answers with a result instead of an exception.
     * @param string $kind object kind
     * @param string $ids comma separated keys
     * @param string|null $format message with %1$s = object name, %2$s = references
     * @return array|null ['result' => 'failed', 'message', 'references' => entries], null when unused
     */
    public static function refusal(string $kind, string $ids, ?string $format = null): ?array
    {
        try {
            self::throwInUse($kind, $ids, null, $format);
        } catch (UserException $e) {
            $refs = [];
            foreach (array_filter(array_map('trim', explode(',', $ids)), 'strlen') as $id) {
                $refs = array_merge($refs, array_values(array_filter(self::find($kind, $id), fn($x) => empty($x['implicit']))));
            }
            return ['result' => 'failed', 'message' => $e->getMessage(), 'in_use' => self::labels($refs), 'references' => $refs];
        }
        return null;
    }

    /**
     * @return string a readable name of an object (for messages)
     */
    public static function displayName(string $kind, string $id): string
    {
        self::index();
        $key = self::resolve($kind, $id);
        return self::$lookup['names'][$kind][$key] ?? $id;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* index                                                                                            */
    /* ---------------------------------------------------------------------------------------------- */

    /**
     * @return array kind => key => [entries]
     */
    public static function index(): array
    {
        if (self::$index !== null) {
            return self::$index;
        }
        self::$index = [];
        $cfg = Config::getInstance()->object();
        self::buildLookup($cfg);
        foreach (self::providers() as $provider) {
            try {
                if (isset($provider['scan'])) {
                    $provider['scan']($cfg);
                    continue;
                }
                foreach ($cfg->xpath($provider['xpath']) ?: [] as $pos => $node) {
                    self::scanNode($provider, $node, $pos);
                }
            } catch (\Throwable $e) {
                syslog(LOG_WARNING, sprintf('references: %s: %s', $provider['type'] ?? '?', $e->getMessage()));
            }
        }
        return self::$index;
    }

    /**
     * Name tables used to resolve the values of referencing fields.
     */
    private static function buildLookup($cfg): void
    {
        $l = ['alias' => [], 'aliasName' => [], 'aliasType' => [], 'vip' => [], 'zone' => [], 'ifzone' => [], 'feed' => [], 'geo' => [],
            'device' => [], 'extra' => [], 'ifkeys' => [], 'ifdev' => [], 'names' => [], 'display' => []];
        foreach ($cfg->xpath('//OPNsense/Policy/AddressMeta/addresses/address') ?: [] as $meta) {
            if ((string)$meta->display_name !== '') {
                $l['display'][(string)$meta->alias] = (string)$meta->display_name;
            }
        }
        foreach ($cfg->xpath('//OPNsense/PolicyUser/users/user') ?: [] as $fwuser) {
            $l['names']['fwuser'][(string)$fwuser['uuid']] = (string)$fwuser->name;
        }
        foreach ($cfg->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
            $uuid = (string)$alias['uuid'];
            $name = (string)$alias->name;
            $l['alias'][$name] = $uuid;
            $l['alias'][$uuid] = $uuid;
            $l['aliasName'][$uuid] = $name;
            $l['aliasType'][$uuid] = (string)$alias->type;
            $l['names']['address'][$uuid] = $l['display'][$uuid] ?? $name;
        }
        foreach ($cfg->xpath('//OPNsense/Policy/Vip/vips/vip') ?: [] as $vip) {
            $l['vip'][(string)$vip->name] = (string)$vip['uuid'];
            $l['names']['vip'][(string)$vip['uuid']] = (string)$vip->name;
        }
        /* virtual servers (module PolicyLb): policy destinations by name */
        $l['vserver'] = [];
        foreach ($cfg->xpath('//OPNsense/PolicyLb/vservers/vserver') ?: [] as $vs) {
            $l['vserver'][(string)$vs->name] = (string)$vs['uuid'];
            $l['names']['vserver'][(string)$vs['uuid']] = (string)$vs->name;
        }
        foreach ($cfg->xpath('//OPNsense/PolicyLb/monitors/monitor') ?: [] as $hc) {
            $l['names']['healthcheck'][(string)$hc['uuid']] = (string)$hc->name;
        }
        foreach ($cfg->xpath('//OPNsense/PolicySdwan/zones/zone') ?: [] as $zone) {
            $l['zone'][(string)$zone->name] = (string)$zone['uuid'];
            $l['names']['zone'][(string)$zone['uuid']] = (string)$zone->name;
        }
        /* interface zones (PolicyNet), referenced as "zone:<name>" by the policy interface fields */
        foreach ($cfg->xpath('//OPNsense/PolicyNet/Zones/zones/zone') ?: [] as $zone) {
            $l['ifzone'][(string)$zone->name] = (string)$zone['uuid'];
            $l['names']['ifzone'][(string)$zone['uuid']] = (string)$zone->name;
        }
        /* aliases maintained for other objects: a reference to the alias is a reference to that object too */
        foreach ($cfg->xpath('//OPNsense/PolicyThreat/feeds/feed') ?: [] as $feed) {
            $l['feed'][(string)$feed->name] = (string)$feed['uuid'];
            $l['names']['feed'][(string)$feed['uuid']] = (string)$feed->name;
            $l['extra']['pol_rep_' . (string)$feed->name][] = ['feed', (string)$feed['uuid']];
        }
        foreach ($cfg->xpath('//OPNsense/PolicyThreat/geo/set') ?: [] as $set) {
            $l['geo'][(string)$set->name] = (string)$set['uuid'];
            $l['names']['geo'][(string)$set['uuid']] = (string)$set->name;
            $l['extra']['pol_geo_' . (string)$set->name][] = ['geo', (string)$set['uuid']];
        }
        foreach ($cfg->xpath('//OPNsense/PolicyNet/Devices/devices/device') ?: [] as $device) {
            $l['device'][(string)$device->name] = (string)$device['uuid'];
            $l['names']['device'][(string)$device['uuid']] = (string)$device->name;
            $alias = 'dev_' . strtolower(str_replace('-', '_', (string)$device->name));
            $l['extra'][$alias][] = ['device', (string)$device['uuid']];
        }
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            $device = (string)$node->if;
            $l['ifkeys'][$ifkey] = $device;
            if ($device !== '') {
                $l['ifdev'][$device] = $ifkey;
            }
            $descr = (string)$node->descr;
            $l['names']['interface'][$ifkey] = $descr !== '' ? sprintf('%s (%s)', $descr, $ifkey) : strtoupper($ifkey);
        }
        foreach (['//OPNsense/Policy/Service/services/service', '//OPNsense/Policy/Service/groups/group'] as $xp) {
            foreach ($cfg->xpath($xp) ?: [] as $svc) {
                $l['names']['service'][(string)$svc['uuid']] = (string)$svc->name;
                if ((string)$svc->name === 'ALL' && (string)$svc->builtin === '1') {
                    $l['serviceAll'] = (string)$svc['uuid'];
                }
            }
        }
        $profiles = [
            'antivirus' => '//OPNsense/PolicyProxy/antiviruses/antivirus', 'webfilter' => '//OPNsense/PolicyProxy/webfilters/webfilter',
            'filefilter' => '//OPNsense/PolicyProxy/filefilters/filefilter', 'ssl' => '//OPNsense/PolicyProxy/sslprofiles/ssl',
            'dnsfilter' => '//OPNsense/PolicyDns/profiles/profile', 'ips' => '//OPNsense/PolicyIps/profiles/profile',
            'certinspect' => '//OPNsense/PolicyIps/certprofiles/profile', 'appcontrol' => '//OPNsense/PolicyAppControl/profiles/profile',
            'geoip' => '//OPNsense/PolicyGeo/profiles/profile',
            'ippool' => '//OPNsense/Policy/IpPool/pools/pool', 'member' => '//OPNsense/PolicySdwan/members/member',
            'sla' => '//OPNsense/PolicySdwan/checks/check',
        ];
        foreach ($profiles as $kind => $xp) {
            foreach ($cfg->xpath($xp) ?: [] as $node) {
                $l['names'][$kind][(string)$node['uuid']] = isset($node->name) ? (string)$node->name : (string)$node->interface;
            }
        }
        foreach ($cfg->xpath('//OPNsense/PolicySdwan/members/member') ?: [] as $member) {
            $ifkey = (string)$member->interface;
            $l['names']['member'][(string)$member['uuid']] = $l['names']['interface'][$ifkey] ?? $ifkey;
        }
        self::$lookup = $l;
    }

    /**
     * @param string $raw comma, newline or space separated list
     * @return array
     */
    private static function split(string $raw): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', $raw)), 'strlen'));
    }

    /**
     * Referenced objects of one field value.
     * @param string $mode addr | intf | ifonly | schedule | isdb | usergroup | srcusers | catgroups | uuid:<kind>[,<kind>]
     * @param string $raw field value
     * @return array list of [kind, key]
     */
    private static function targets(string $mode, string $raw): array
    {
        $l = self::$lookup;
        $result = [];
        $values = $mode === 'isdb' || $mode === 'usergroup'
            ? array_values(array_filter(array_map('trim', preg_split('/[,\r\n]+/', $raw)), 'strlen')) : self::split($raw);
        if ($mode === 'srcusers') {
            /* "group:<name>,user:<name>" (users / user groups of a policy source): the groups */
            $values = [];
            foreach (explode(',', $raw) as $item) {
                if (str_starts_with(trim($item), 'group:')) {
                    $values[] = trim(substr(trim($item), 6));
                }
            }
            $mode = 'usergroup';
        }
        if ($mode === 'catgroups') {
            /* category=group|group,category=group */
            $values = [];
            foreach (explode(',', $raw) as $pair) {
                $parts = explode('=', $pair, 2);
                foreach (explode('|', $parts[1] ?? '') as $group) {
                    if (trim($group) !== '') {
                        $values[] = trim($group);
                    }
                }
            }
            $mode = 'usergroup';
        }
        foreach ($values as $value) {
            $value = ltrim($value, '!');
            switch (true) {
                case $mode === 'addr':
                    if (isset($l['alias'][$value])) {
                        $result[] = ['address', $l['alias'][$value]];
                        foreach ($l['extra'][$l['aliasName'][$l['alias'][$value]]] ?? [] as $extra) {
                            $result[] = $extra;
                        }
                    } elseif (isset($l['vip'][$value])) {
                        $result[] = ['vip', $l['vip'][$value]];
                    } elseif (isset($l['vserver'][$value])) {
                        $result[] = ['vserver', $l['vserver'][$value]];
                    } else {
                        /* interface networks / addresses ("lan", "lanip", "lan_net" in older formats) */
                        $base = preg_replace('/(ip|_net)$/', '', $value);
                        foreach ([$value, $base] as $candidate) {
                            if (isset($l['ifkeys'][$candidate])) {
                                $result[] = ['interface', $candidate];
                                break;
                            }
                        }
                    }
                    break;
                case $mode === 'intf' || $mode === 'ifonly':
                    if ($mode === 'intf' && str_starts_with($value, 'sdwan:')) {
                        $zone = substr($value, 6);
                        if (isset($l['zone'][$zone])) {
                            $result[] = ['zone', $l['zone'][$zone]];
                        }
                    } elseif ($mode === 'intf' && str_starts_with($value, 'zone:')) {
                        $zone = substr($value, 5);
                        if (isset($l['ifzone'][$zone])) {
                            $result[] = ['ifzone', $l['ifzone'][$zone]];
                        }
                    } elseif ($mode === 'intf' && str_starts_with($value, 'vpn:')) {
                        /* IPsec dial-up tunnel interface (PolicyVpn\Dialup): referenced by its key */
                        $result[] = ['interface', $value];
                    } else {
                        /* stock lists may carry a "_vip" suffix (virtual IP of the interface) */
                        $value = explode('_vip', $value)[0];
                        if (isset($l['ifkeys'][$value])) {
                            $result[] = ['interface', $value];
                        }
                    }
                    break;
                case $mode === 'netdev':
                    $result[] = ['netdev', $value];
                    break;
                case in_array($mode, ['schedule', 'isdb', 'usergroup', 'cert'], true):
                    $result[] = [$mode, $value];
                    break;
                case str_starts_with($mode, 'uuid:'):
                    $key = explode(':', $value)[0];   /* "<uuid>:<n>" lists (SD-WAN SLA targets) */
                    foreach (explode(',', substr($mode, 5)) as $kind) {
                        $result[] = [$kind, $key];
                    }
                    break;
            }
        }
        return $result;
    }

    /**
     * child value by path ("source/address")
     */
    private static function value($node, string $path): string
    {
        foreach (explode('/', $path) as $part) {
            if ($node === null || !isset($node->$part)) {
                return '';
            }
            $node = $node->$part;
        }
        return (string)$node;
    }

    private static function scanNode(array $p, $node, int $pos): void
    {
        $uuid = (string)($node['uuid'] ?? '');
        $hits = [];
        foreach ($p['fields'] as $path => [$mode, $label]) {
            $raw = self::value($node, $path);
            if ($raw === '') {
                continue;
            }
            foreach (self::targets($mode, $raw) as [$kind, $key]) {
                $hits[$kind . "\0" . $key][] = $label;
            }
        }
        if (isset($p['implicit'])) {
            foreach (($p['implicit'])($node) as [$kind, $key, $label]) {
                $hits[$kind . "\0" . $key][] = $label;
                $hits[$kind . "\0" . $key]['implicit'] = true;
            }
        }
        if (empty($hits)) {
            return;
        }
        $base = [
            'type' => $p['type'],
            'name' => ($p['name'])($node, $pos),
            'url' => isset($p['url']) ? ($p['url'])($node, $uuid, $pos) : null,
            'disabled' => isset($p['disabled']) ? (bool)($p['disabled'])($node) : false,
            'stock' => !empty($p['stock']),
            'object' => $p['object'],
            'id' => $uuid !== '' ? $uuid : (string)$pos,
        ];
        foreach ($hits as $target => $labels) {
            [$kind, $key] = explode("\0", $target, 2);
            $implicit = !empty($labels['implicit']);
            unset($labels['implicit']);
            self::add($kind, $key, $base + ['field' => implode(', ', array_unique($labels)), 'implicit' => $implicit]);
        }
    }

    /**
     * add one entry (used by the scan callbacks)
     */
    private static function add(string $kind, string $key, array $entry): void
    {
        $entry += ['field' => '', 'url' => null, 'disabled' => false, 'stock' => false, 'implicit' => false, 'id' => '', 'object' => ''];
        self::$index[$kind][$key][] = $entry;
    }

    /**
     * Merge entries of the same referencing object, add the label, sort.
     */
    private static function merge(array $entries): array
    {
        $merged = [];
        foreach ($entries as $e) {
            $id = $e['object'] . '|' . $e['id'] . '|' . $e['name'];
            if (isset($merged[$id])) {
                $fields = array_filter(array_unique(array_merge(explode(', ', $merged[$id]['field']), explode(', ', $e['field']))), 'strlen');
                $merged[$id]['field'] = implode(', ', $fields);
                $merged[$id]['implicit'] = $merged[$id]['implicit'] && $e['implicit'];
            } else {
                $merged[$id] = $e;
            }
        }
        foreach ($merged as &$e) {
            $notes = [];
            if ($e['disabled']) {
                $notes[] = gettext('disabled');
            }
            if ($e['stock']) {
                $notes[] = gettext(self::STOCK_NOTE);
            }
            $e['label'] = $e['type'] . ($e['name'] !== '' ? " '" . $e['name'] . "'" : '') .
                ($e['field'] !== '' ? ': ' . $e['field'] : '') . (!empty($notes) ? ' (' . implode(', ', $notes) . ')' : '');
        }
        unset($e);
        $merged = array_values($merged);
        usort($merged, fn($a, $b) => [(int)$a['stock'], $a['type']] <=> [(int)$b['stock'], $b['type']] ?: strnatcasecmp($a['name'], $b['name']));
        return $merged;
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* providers                                                                                        */
    /* ---------------------------------------------------------------------------------------------- */

    /** "#<sequence> <name>" of sequenced rules */
    private static function seqName($node): string
    {
        $seq = isset($node->sequence) ? trim((string)$node->sequence) : '';
        $name = trim((string)($node->name ?? ''));
        return trim(($seq !== '' ? '#' . $seq . ' ' : '') . $name);
    }

    private static function off(string $field = 'enabled'): callable
    {
        return fn($n) => isset($n->$field) && (string)$n->$field === '0';
    }

    private static function descr(string $field): callable
    {
        return function ($n, $pos) use ($field) {
            $text = trim(str_replace('[policynet]', '', (string)($n->$field ?? '')));
            return $text !== '' ? $text : '#' . ($pos + 1);
        };
    }

    /** stock filter page, filtered on the rule's interface and description */
    private static function stockFilterUrl(string $page): callable
    {
        return function ($n) use ($page) {
            $if = self::split((string)($n->interface ?? ''))[0] ?? '';
            $search = trim((string)($n->description ?? $n->descr ?? ''));
            $hash = array_filter(['interface' => $if, 'search' => $search], 'strlen');
            return $page . (!empty($hash) ? '#' . http_build_query($hash, '', '&', PHP_QUERY_RFC3986) : '');
        };
    }

    /**
     * Registry of the referencing object types.
     * Each entry: object (code), type (label), xpath, fields [path => [mode, field label]], name(node, pos),
     * url(node, uuid, pos), disabled(node), stock, implicit(node) => [[kind, key, label]]; or a scan(cfg) callback.
     */
    private static function providers(): array
    {
        $policyFields = [
            'srcintf' => ['intf', gettext('Incoming Interface')],
            'dstintf' => ['intf', gettext('Outgoing Interface')],
            'source' => ['addr', gettext('Source')],
            'destination' => ['addr', gettext('Destination')],
            'internet_service_src' => ['isdb', gettext('Source internet service')],
            'internet_service_dst' => ['isdb', gettext('Destination internet service')],
            'services' => ['uuid:service', gettext('Service')],
            'schedule' => ['schedule', gettext('Schedule')],
            'av_profile' => ['uuid:antivirus', gettext('AntiVirus')],
            'webfilter_profile' => ['uuid:webfilter', gettext('Web Filter')],
            'dnsfilter_profile' => ['uuid:dnsfilter', gettext('DNS Filter')],
            'appcontrol_profile' => ['uuid:appcontrol', gettext('Application Control')],
            'ips_profile' => ['uuid:ips', gettext('IPS')],
            'filefilter_profile' => ['uuid:filefilter', gettext('File Filter')],
            'geoip_profile' => ['uuid:geoip', gettext('Geo Blocking')],
            'ssl_profile' => ['uuid:ssl,certinspect', gettext('SSL/SSH Inspection')],
            'ippools' => ['uuid:ippool', gettext('IP Pool')],
            'source_users' => ['srcusers', gettext('Source users')],
        ];
        $allService = function ($n) {
            /* no service selected (and no destination internet service): the policy matches ALL */
            $all = self::$lookup['serviceAll'] ?? '';
            return $all !== '' && trim((string)$n->services) === '' && trim((string)($n->internet_service_dst ?? '')) === ''
                ? [['service', $all, gettext('Service (none selected: ALL)')]] : [];
        };
        $editor = fn(string $prefix) => fn($n, $uuid) => $prefix . $uuid;
        $ifEditor = fn($n, $uuid, $pos) => '/ui/policy_net/interfaces/edit/' . rawurlencode((string)$n->getName());

        return [
            /* ------------------------------------------------------------ policies and rules of this plugin */
            [
                'object' => 'policy', 'type' => gettext('Firewall policy'), 'xpath' => '//OPNsense/Policy/Policy/policies/policy',
                'fields' => $policyFields, 'implicit' => $allService,
                'name' => fn($n) => self::seqName($n), 'url' => $editor('/ui/policy/policy_edit/'), 'disabled' => self::off(),
            ],
            [
                'object' => 'localin', 'type' => gettext('Local-In policy'), 'xpath' => '//OPNsense/Policy/LocalIn/policies/policy',
                'fields' => [
                    'interface' => ['intf', gettext('Interface')],
                    'source' => ['addr', gettext('Source')],
                    'destination' => ['addr', gettext('Destination')],
                    'services' => ['uuid:service', gettext('Service')],
                    'schedule' => ['schedule', gettext('Schedule')],
                    'geoip_profile' => ['uuid:geoip', gettext('Geo Blocking')],
                ],
                'implicit' => $allService,
                'name' => fn($n) => self::seqName($n), 'url' => $editor('/ui/policy/local_in_edit/'), 'disabled' => self::off(),
            ],
            [
                /* Geo Blocking of the traffic to the firewall (Local-In settings) */
                'object' => 'localinsettings', 'type' => gettext('Local-In settings'), 'xpath' => '//OPNsense/Policy/LocalIn/general',
                'fields' => ['geo_profile' => ['uuid:geoip', gettext('Geo Blocking')], 'geo_interfaces' => ['intf', gettext('Geo Blocking interfaces')]],
                'name' => fn() => gettext('Geo Blocking'), 'url' => fn() => '/ui/policy/local_in#settings',
            ],
            [
                'object' => 'shapingpolicy', 'type' => gettext('Traffic shaping policy'), 'xpath' => '//OPNsense/PolicyShaper/policies/policy',
                'fields' => [
                    'srcintf' => ['intf', gettext('Source interface')],
                    'dstintf' => ['intf', gettext('Outgoing interface')],
                    'source' => ['addr', gettext('Source')],
                    'destination' => ['addr', gettext('Destination')],
                    'internet_service_dst' => ['isdb', gettext('Internet service')],
                    'services' => ['uuid:service', gettext('Service')],
                    'schedule' => ['schedule', gettext('Schedule')],
                ],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_shaper#edit-policy='), 'disabled' => self::off(),
            ],
            [
                'object' => 'snat', 'type' => gettext('Central SNAT rule'), 'xpath' => '//OPNsense/Policy/CentralSnat/rules/rule',
                'fields' => [
                    'srcintf' => ['intf', gettext('Incoming Interface')],
                    'dstintf' => ['intf', gettext('Outgoing Interface')],
                    'source' => ['addr', gettext('Source')],
                    'destination' => ['addr', gettext('Destination')],
                    'services' => ['uuid:service', gettext('Service')],
                    'target' => ['addr', gettext('Translated address')],
                    'ippool' => ['uuid:ippool', gettext('IP Pool')],
                ],
                'name' => fn($n) => self::seqName($n), 'url' => $editor('/ui/policy/central_snat#edit='), 'disabled' => self::off(),
            ],
            [
                'object' => 'servicegroup', 'type' => gettext('Service group'), 'xpath' => '//OPNsense/Policy/Service/groups/group',
                'fields' => ['members' => ['uuid:service', gettext('Members')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy/service#edit-group='),
            ],
            [
                'object' => 'vip', 'type' => gettext('Virtual IP'), 'xpath' => '//OPNsense/Policy/Vip/vips/vip',
                'fields' => ['interface' => ['intf', gettext('Interface')], 'src_filter' => ['addr', gettext('Source filter')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy/vip#edit='), 'disabled' => self::off('status'),
            ],
            [
                'object' => 'vserver', 'type' => gettext('Virtual server'), 'xpath' => '//OPNsense/PolicyLb/vservers/vserver',
                'fields' => [
                    'interface' => ['intf', gettext('Interface')],
                    'monitor' => ['uuid:healthcheck', gettext('Health check')],
                    'ssl_certificate' => ['cert', gettext('Certificate')],
                ],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_lb/virtual_server#edit='), 'disabled' => self::off(),
            ],
            /*
             * central NAT: firewall policies admit the clients of a virtual server by its real server addresses and
             * ports without naming it (PolicyLb\Admission); listed as implicit references (they never block a delete)
             */
            [
                'scan' => function ($cfg) {
                    if (!class_exists('OPNsense\\PolicyLb\\Admission')) {
                        return;
                    }
                    $uuids = self::$lookup['vserver'] ?? [];
                    foreach (\OPNsense\PolicyLb\Admission::centralReferences() as $name => $refs) {
                        if (!isset($uuids[$name])) {
                            continue;
                        }
                        foreach ($refs as $ref) {
                            self::add('vserver', $uuids[$name], [
                                'type' => gettext('Firewall policy'), 'name' => trim('#' . $ref['sequence'] . ' ' . $ref['name']),
                                'field' => gettext('Destination (real servers, central NAT)'),
                                'url' => '/ui/policy/policy_edit/' . $ref['uuid'], 'object' => 'policy', 'id' => $ref['uuid'],
                                'implicit' => true,
                            ]);
                        }
                    }
                },
            ],
            [
                'object' => 'ippool', 'type' => gettext('IP pool'), 'xpath' => '//OPNsense/Policy/IpPool/pools/pool',
                'fields' => ['interface' => ['intf', gettext('Interface')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy/ip_pool#edit='),
            ],
            [
                'object' => 'addressmeta', 'type' => gettext('Address'), 'xpath' => '//OPNsense/Policy/AddressMeta/addresses/address',
                'fields' => ['interface' => ['intf', gettext('Interface binding')]],
                'name' => fn($n) => (string)$n->display_name !== '' ? (string)$n->display_name : (self::$lookup['aliasName'][(string)$n->alias] ?? ''),
                'url' => fn($n) => '/ui/policy/address#edit=' . (string)$n->alias,
            ],
            /* aliases: nesting (address groups) and the interface of dynamic types */
            [
                'scan' => function ($cfg) {
                    foreach ($cfg->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
                        $uuid = (string)$alias['uuid'];
                        $type = (string)$alias->type;
                        if (str_starts_with((string)$alias->name, 'pol_gf')) {
                            /* tables of the Geo Blocking profiles, listed as the profile itself (provider geoprofile) */
                            continue;
                        }
                        $name = self::$lookup['names']['address'][$uuid] ?? (string)$alias->name;
                        $base = [
                            'type' => in_array($type, ['networkgroup', 'group'], true) ? gettext('Address group') : gettext('Address'),
                            'name' => $name, 'url' => '/ui/policy/address#edit=' . $uuid, 'object' => 'address', 'id' => $uuid,
                            'disabled' => isset($alias->enabled) && (string)$alias->enabled === '0',
                        ];
                        if (!in_array($type, ['geoip', 'urltable', 'urljson', 'mac', 'asn', 'dynipv6host', 'authgroup', 'internal', 'external'], true)) {
                            foreach (self::targets('addr', str_replace("\n", ',', (string)$alias->content)) as [$kind, $key]) {
                                if ($kind === 'address' && $key === $uuid) {
                                    continue;
                                }
                                self::add($kind, $key, $base + ['field' => gettext('Members')]);
                            }
                        }
                        foreach (self::targets('ifonly', (string)($alias->interface ?? '')) as [$kind, $key]) {
                            self::add($kind, $key, $base + ['field' => gettext('Interface')]);
                        }
                    }
                },
            ],
            /* ------------------------------------------------------------ security profiles */
            [
                'object' => 'webfilter', 'type' => gettext('Web filter profile'), 'xpath' => '//OPNsense/PolicyProxy/webfilters/webfilter',
                'fields' => [
                    'auth_groups' => ['usergroup', gettext('Authenticate groups')],
                    'auth_category_groups' => ['catgroups', gettext('Authenticate groups')],
                    'override_groups' => ['usergroup', gettext('Override groups')],
                ],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_proxy/webfilter#edit='),
            ],
            [
                'object' => 'ssl', 'type' => gettext('SSL/SSH inspection profile'), 'xpath' => '//OPNsense/PolicyProxy/sslprofiles/ssl',
                'fields' => ['ca' => ['cert', gettext('CA certificate')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_proxy/ssl#edit='),
            ],
            [
                'object' => 'proxy', 'type' => gettext('SSL inspection settings'), 'xpath' => '//OPNsense/PolicyProxy/general',
                'fields' => ['ca' => ['cert', gettext('CA certificate')]],
                'name' => fn() => '', 'url' => fn() => '/ui/policy_proxy/ssl',
            ],
            [
                'object' => 'geoprofile', 'type' => gettext('Geo Blocking profile'), 'xpath' => '//OPNsense/PolicyGeo/profiles/profile',
                'fields' => ['exceptions' => ['addr', gettext('Exceptions')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_geo/profile#edit='), 'disabled' => self::off(),
            ],
            [
                'object' => 'dnsassignment', 'type' => gettext('DNS filter assignment'), 'xpath' => '//OPNsense/PolicyDns/assignments/assignment[not(key) or key=""]',
                'fields' => ['profile' => ['uuid:dnsfilter', gettext('Profile')], 'sources' => ['addr', gettext('Sources')]],
                'name' => fn($n, $pos) => trim((string)$n->description) !== '' ? trim((string)$n->description) : (string)$n->sources,
                'url' => fn() => '/ui/policy_dns/profile', 'disabled' => self::off(),
            ],
            /* ------------------------------------------------------------ internet services */
            [
                'object' => 'isdbgroup', 'type' => gettext('Internet service group'), 'xpath' => '//OPNsense/PolicyIsdb/groups/group',
                'fields' => ['members' => ['isdb', gettext('Members')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_isdb/database#edit-group='),
            ],
            /* ------------------------------------------------------------ interface zones: membership */
            [
                'object' => 'ifzone', 'type' => gettext('Zone'), 'xpath' => '//OPNsense/PolicyNet/Zones/zones/zone',
                'fields' => ['members' => ['ifonly', gettext('Interface members')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_net/interfaces/zone/'),
            ],
            /* ------------------------------------------------------------ SD-WAN */
            [
                'object' => 'member', 'type' => gettext('SD-WAN member'), 'xpath' => '//OPNsense/PolicySdwan/members/member',
                'fields' => ['interface' => ['ifonly', gettext('Interface')], 'zone' => ['uuid:zone', gettext('SD-WAN zone')]],
                'name' => fn($n) => self::$lookup['names']['interface'][(string)$n->interface] ?? (string)$n->interface,
                'url' => $editor('/ui/policy_sdwan#edit-member='), 'disabled' => self::off(),
            ],
            [
                'object' => 'sla', 'type' => gettext('Performance SLA'), 'xpath' => '//OPNsense/PolicySdwan/checks/check',
                'fields' => ['members' => ['uuid:member', gettext('Participants')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_sdwan#edit-sla='), 'disabled' => self::off(),
            ],
            [
                'object' => 'sdwanrule', 'type' => gettext('SD-WAN rule'), 'xpath' => '//OPNsense/PolicySdwan/rules/rule',
                'fields' => [
                    'srcintf' => ['intf', gettext('Incoming Interface')],
                    'source' => ['addr', gettext('Source')],
                    'destination' => ['addr', gettext('Destination')],
                    'internet_service' => ['isdb', gettext('Internet service')],
                    'services' => ['uuid:service', gettext('Service')],
                    'members' => ['uuid:member', gettext('Interface preference')],
                    'zones' => ['uuid:zone', gettext('Zone preference')],
                    'healthcheck' => ['uuid:sla', gettext('Measured SLA')],
                    'sla' => ['uuid:sla', gettext('Required SLA target')],
                ],
                'name' => fn($n) => self::seqName($n), 'url' => $editor('/ui/policy_sdwan#edit-rule='), 'disabled' => self::off(),
            ],
            /* ------------------------------------------------------------ routing */
            [
                'object' => 'route', 'type' => gettext('Static route'), 'xpath' => '//OPNsense/PolicyRoute/routes/route',
                'fields' => ['interface' => ['intf', gettext('Interface')], 'dst_address' => ['addr', gettext('Destination')]],
                'name' => fn($n) => trim((string)$n->destination) !== '' ? trim((string)$n->destination) : (string)$n->dst_address,
                'url' => $editor('/ui/policy_route#edit='), 'disabled' => self::off(),
            ],
            [
                'object' => 'policyroute', 'type' => gettext('Policy route'), 'xpath' => '//OPNsense/PolicyRoute/policy_routes/policy_route',
                'fields' => [
                    'srcintf' => ['intf', gettext('Incoming Interface')],
                    'source' => ['addr', gettext('Source')],
                    'destination' => ['addr', gettext('Destination')],
                    'internet_service' => ['isdb', gettext('Internet service')],
                    'interface' => ['intf', gettext('Outgoing Interface')],
                ],
                'name' => fn($n) => '#' . (string)$n->sequence . (trim((string)($n->comments ?? '')) !== '' ? ' ' . trim((string)$n->comments) : ''),
                'url' => $editor('/ui/policy_route/policy#edit='), 'disabled' => self::off(),
            ],
            /* ------------------------------------------------------------ VPN: outgoing interface of an IPsec tunnel */
            [
                'object' => 'ipsectunnel', 'type' => gettext('IPsec tunnel'), 'xpath' => '//OPNsense/PolicyVpn/tunnels/tunnel',
                'fields' => ['interface' => ['ifonly', gettext('Interface')], 'user_group' => ['usergroup', gettext('User group')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_vpn#edit='), 'disabled' => self::off(),
            ],
            /* ------------------------------------------------------------ VPN > WireGuard: device networks / DNS, site networks */
            [
                'object' => 'wginstance', 'type' => gettext('WireGuard interface'), 'xpath' => '//OPNsense/PolicyWireguard/instances/instance',
                'fields' => [
                    'client_allowed' => ['addr', gettext('Device networks')],
                    'client_dns' => ['addr', gettext('Device DNS servers')],
                    'interface' => ['ifonly', gettext('Interface')],
                    'allowed_groups' => ['usergroup', gettext('Allowed user groups')],
                ],
                'name' => fn($n) => (string)((\OPNsense\Core\Config::getInstance()->object()->xpath(
                    '//OPNsense/wireguard/server/servers/server[@uuid="' . (string)$n->server . '"]/name') ?: [''])[0]),
                'url' => fn($n) => '/ui/policy_wireguard#edit=' . (string)$n->server,
            ],
            [
                'object' => 'wgpeer', 'type' => gettext('WireGuard peer'), 'xpath' => '//OPNsense/PolicyWireguard/peers/peer',
                'fields' => [
                    'client_allowed' => ['addr', gettext('Additional device networks')],
                    'client_dns' => ['addr', gettext('Device DNS servers')],
                    'networks' => ['addr', gettext('Networks behind the peer')],
                ],
                'name' => fn($n) => (string)((\OPNsense\Core\Config::getInstance()->object()->xpath(
                    '//OPNsense/wireguard/client/clients/client[@uuid="' . (string)$n->client . '"]/name') ?: [''])[0]),
                'url' => fn($n) => '/ui/policy_wireguard#edit-peer=' . (string)$n->client,
            ],
            [
                'object' => 'wgglobal', 'type' => gettext('WireGuard global settings'), 'xpath' => '//OPNsense/PolicyWireguard/general',
                'fields' => [
                    'client_allowed' => ['addr', gettext('Device networks')],
                    'client_dns' => ['addr', gettext('Device DNS servers')],
                ],
                'name' => fn($n) => gettext('Global settings'),
                'url' => fn($n) => '/ui/policy_wireguard#interfaces',
            ],
            /* ------------------------------------------------------------ network services */
            [
                'scan' => function ($cfg) {
                    foreach ($cfg->xpath('//OPNsense/PolicyNet/NetServices/dhcp/scope') ?: [] as $scope) {
                        $ifkey = (string)$scope->interface;
                        if (!isset(self::$lookup['ifkeys'][$ifkey])) {
                            continue;
                        }
                        $parts = [];
                        if ((string)$scope->v4_enabled === '1') {
                            $parts[] = sprintf(gettext('IPv4 range %s-%s'), (string)$scope->v4_start, (string)$scope->v4_end);
                        }
                        if (!in_array((string)$scope->v6_mode, ['', 'off', 'disabled', 'none'], true)) {
                            $parts[] = (string)$scope->v6_start !== ''
                                ? sprintf(gettext('IPv6 range %s-%s'), (string)$scope->v6_start, (string)$scope->v6_end)
                                : sprintf(gettext('IPv6 %s'), (string)$scope->v6_mode);
                        }
                        if (empty($parts)) {
                            continue;   /* nothing served */
                        }
                        self::add('interface', $ifkey, [
                            'type' => gettext('DHCP server'), 'name' => implode(', ', $parts), 'field' => gettext('Interface'),
                            'url' => '/ui/policy_net/interfaces/edit/' . rawurlencode($ifkey) . '#dhcp',
                            'object' => 'dhcp', 'id' => (string)$scope['uuid'],
                        ]);
                    }
                },
            ],
            [
                'object' => 'device', 'type' => gettext('Device'), 'xpath' => '//OPNsense/PolicyNet/Devices/devices/device',
                'fields' => ['interface' => ['ifonly', gettext('Interface')]],
                'name' => fn($n) => (string)$n->name . ((string)$n->ipv4 !== '' ? ' (' . (string)$n->ipv4 . ')' : ''),
                /* devices and their reservations are edited in the DHCP section of their interface */
                'url' => fn($n) => (string)$n->interface !== ''
                    ? '/ui/policy_net/interfaces/edit/' . rawurlencode((string)$n->interface) . '#dhcp' : '/ui/policy_net/devices',
            ],
            [
                'object' => 'dnsservice', 'type' => gettext('DNS service'), 'xpath' => '//OPNsense/PolicyNet/NetServices/dns/service',
                'fields' => ['interface' => ['ifonly', gettext('Interface')], 'dnsfilter_profile' => ['uuid:dnsfilter', gettext('DNS Filter')]],
                'name' => fn($n) => self::$lookup['names']['interface'][(string)$n->interface] ?? (string)$n->interface,
                'url' => fn() => '/ui/policy_net/dns_servers', 'disabled' => fn($n) => (string)$n->dns === '0' && (string)$n->dot === '0' && (string)$n->doh === '0',
            ],
            [
                'object' => 'dnssettings', 'type' => gettext('DNS settings'), 'xpath' => '//OPNsense/PolicyNet/NetServices/dns',
                'fields' => ['interfaces' => ['ifonly', gettext('Listening interfaces')], 'tls_cert' => ['cert', gettext('DoT / DoH certificate')]],
                'name' => fn() => '', 'url' => fn() => '/ui/policy_net/dns_servers',
            ],
            [
                'object' => 'acme', 'type' => gettext('Certificate settings'), 'xpath' => '//OPNsense/PolicyCert/acme',
                'fields' => ['interfaces' => ['ifonly', gettext('Validation interfaces')]],
                'name' => fn() => '', 'url' => fn() => '/ui/policy_cert',
            ],
            /* ------------------------------------------------------------ stock configuration (To Sort) */
            [
                'object' => 'stockrule', 'type' => gettext('Legacy firewall rule'), 'xpath' => '//OPNsense/Firewall/Filter/rules/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')],
                    'source_net' => ['addr', gettext('Source')], 'source_port' => ['addr', gettext('Source port')],
                    'destination_net' => ['addr', gettext('Destination')], 'destination_port' => ['addr', gettext('Destination port')],
                    'sched' => ['schedule', gettext('Schedule')],
                ],
                'name' => self::descr('description'), 'url' => self::stockFilterUrl('/ui/firewall/filter'), 'disabled' => self::off(),
            ],
            [
                'object' => 'stockrule', 'type' => gettext('Legacy firewall rule'), 'xpath' => '/*/filter/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')], 'source/address' => ['addr', gettext('Source')],
                    'source/network' => ['addr', gettext('Source')], 'destination/address' => ['addr', gettext('Destination')],
                    'destination/network' => ['addr', gettext('Destination')], 'sched' => ['schedule', gettext('Schedule')],
                ],
                'name' => self::descr('descr'), 'url' => self::stockFilterUrl('/ui/firewall/filter'), 'disabled' => fn($n) => isset($n->disabled),
            ],
            [
                'object' => 'stocksnat', 'type' => gettext('Legacy source NAT rule'), 'xpath' => '//OPNsense/Firewall/Filter/snatrules/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')], 'source_net' => ['addr', gettext('Source')],
                    'destination_net' => ['addr', gettext('Destination')], 'target' => ['addr', gettext('Translation')],
                ],
                'name' => self::descr('description'), 'url' => self::stockFilterUrl('/ui/firewall/source_nat'), 'disabled' => self::off(),
            ],
            [
                'object' => 'stocksnat', 'type' => gettext('Legacy outbound NAT rule'), 'xpath' => '/*/nat/outbound/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')], 'source/network' => ['addr', gettext('Source')],
                    'destination/network' => ['addr', gettext('Destination')], 'target' => ['addr', gettext('Translation')],
                ],
                'name' => self::descr('descr'), 'url' => fn() => '/ui/firewall/source_nat', 'disabled' => fn($n) => isset($n->disabled),
            ],
            [
                'object' => 'stockdnat', 'type' => gettext('Legacy port forward'), 'xpath' => '/*/nat/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')], 'source/address' => ['addr', gettext('Source')],
                    'source/network' => ['addr', gettext('Source')], 'destination/address' => ['addr', gettext('Destination')],
                    'destination/network' => ['addr', gettext('Destination')], 'target' => ['addr', gettext('Redirect target')],
                ],
                'name' => self::descr('descr'), 'url' => self::stockFilterUrl('/ui/firewall/d_nat'), 'disabled' => fn($n) => isset($n->disabled) && (string)$n->disabled !== '0',
            ],
            [
                'object' => 'stocknpt', 'type' => gettext('Legacy NPTv6 rule'), 'xpath' => '//OPNsense/Firewall/Filter/npt/rule', 'stock' => true,
                'fields' => ['interface' => ['ifonly', gettext('Interface')]],
                'name' => self::descr('description'), 'url' => fn() => '/ui/firewall/npt', 'disabled' => self::off(),
            ],
            [
                'object' => 'stockbinat', 'type' => gettext('Legacy one-to-one NAT rule'), 'xpath' => '//OPNsense/Firewall/Filter/onetoone/rule', 'stock' => true,
                'fields' => [
                    'interface' => ['ifonly', gettext('Interface')], 'source_net' => ['addr', gettext('Internal')],
                    'destination_net' => ['addr', gettext('Destination')],
                ],
                'name' => self::descr('description'), 'url' => fn() => '/ui/firewall/one_to_one', 'disabled' => self::off(),
            ],
            [
                'object' => 'stockvip', 'type' => gettext('Legacy virtual IP'), 'xpath' => '/*/virtualip/vip', 'stock' => true,
                'fields' => ['interface' => ['ifonly', gettext('Interface')]],
                'name' => fn($n) => trim((string)$n->subnet . ' ' . (string)$n->descr), 'url' => fn() => '/ui/interfaces/vip',
            ],
            [
                'object' => 'gateway', 'type' => gettext('Gateway'), 'xpath' => '//OPNsense/Gateways/gateway_item', 'stock' => true,
                'fields' => ['interface' => ['ifonly', gettext('Interface')]],
                'name' => fn($n) => (string)$n->name, 'url' => fn() => '/ui/routing/configuration', 'disabled' => fn($n) => (string)($n->disabled ?? '') === '1',
            ],
            [
                'object' => 'gateway', 'type' => gettext('Gateway'), 'xpath' => '/*/gateways/gateway_item', 'stock' => true,
                'fields' => ['interface' => ['ifonly', gettext('Interface')]],
                'name' => fn($n) => (string)$n->name, 'url' => fn() => '/ui/routing/configuration', 'disabled' => fn($n) => isset($n->disabled),
            ],
            [
                'object' => 'ifgroup', 'type' => gettext('Interface group'), 'xpath' => '/*/ifgroups/ifgroupentry', 'stock' => true,
                'fields' => ['members' => ['ifonly', gettext('Members')]],
                'name' => fn($n) => (string)$n->ifname, 'url' => fn() => '/ui/firewall/group',
            ],
            [
                'object' => 'bridge', 'type' => gettext('Bridge'), 'xpath' => '/*/bridges/bridged',
                'fields' => ['members' => ['ifonly', gettext('Members')]],
                'name' => fn($n) => (string)$n->bridgeif,
                'url' => fn($n) => '/ui/policy_net/interfaces/edit/' . rawurlencode(self::$lookup['ifdev'][(string)$n->bridgeif] ?? (string)$n->bridgeif),
            ],
            [
                'object' => 'gre', 'type' => gettext('GRE tunnel'), 'xpath' => '/*/gres/gre', 'stock' => true,
                'fields' => ['if' => ['ifonly', gettext('Parent interface')]],
                'name' => fn($n) => (string)$n->greif, 'url' => fn() => '/ui/interfaces/gre',
            ],
            [
                'object' => 'gif', 'type' => gettext('GIF tunnel'), 'xpath' => '/*/gifs/gif', 'stock' => true,
                'fields' => ['if' => ['ifonly', gettext('Parent interface')]],
                'name' => fn($n) => (string)$n->gifif, 'url' => fn() => '/ui/interfaces/gif',
            ],
            [
                'object' => 'track6', 'type' => gettext('IPv6 prefix tracking'), 'xpath' => '/*/interfaces/*',
                'fields' => ['track6-interface' => ['ifonly', gettext('Track interface')]],
                'name' => fn($n) => self::$lookup['names']['interface'][$n->getName()] ?? $n->getName(), 'url' => $ifEditor,
            ],
            /* stock DHCP servers: ranges written by the interface editor carry a marker and are covered by "DHCP server" */
            [
                'scan' => function ($cfg) {
                    foreach ($cfg->xpath('/*/dnsmasq/dhcp_ranges') ?: [] as $range) {
                        if (str_starts_with((string)$range->description, '[policynet]')) {
                            continue;
                        }
                        foreach (self::targets('ifonly', (string)$range->interface) as [$kind, $key]) {
                            $descr = trim((string)$range->description);
                            self::add($kind, $key, [
                                'type' => gettext('Legacy DHCP range (dnsmasq)'),
                                'name' => ($descr !== '' ? $descr . ' ' : '') . trim((string)$range->start_addr . '-' . (string)$range->end_addr, '-'),
                                'field' => gettext('Interface'), 'url' => '/ui/dnsmasq/settings#dhcpranges', 'stock' => true,
                                'object' => 'dnsmasq', 'id' => (string)$range['uuid'],
                            ]);
                        }
                    }
                    foreach (['dhcp4' => gettext('Legacy DHCPv4 server (Kea)'), 'dhcp6' => gettext('Legacy DHCPv6 server (Kea)')] as $sect => $type) {
                        foreach ($cfg->xpath("//OPNsense/Kea/{$sect}/general") ?: [] as $kea) {
                            foreach (self::targets('ifonly', (string)$kea->interfaces) as [$kind, $key]) {
                                self::add($kind, $key, [
                                    'type' => $type, 'name' => '', 'field' => gettext('Interfaces'), 'stock' => true,
                                    'disabled' => (string)$kea->enabled !== '1', 'url' => '/ui/kea/dhcp/' . ($sect === 'dhcp4' ? 'v4' : 'v6'),
                                    'object' => 'kea' . $sect, 'id' => $sect,
                                ]);
                            }
                        }
                    }
                    foreach (['dhcpd' => gettext('Legacy DHCPv4 server (ISC)'), 'dhcpdv6' => gettext('Legacy DHCPv6 server (ISC)')] as $sect => $type) {
                        foreach ($cfg->xpath("/*/{$sect}/*") ?: [] as $node) {
                            $ifkey = $node->getName();
                            if (isset(self::$lookup['ifkeys'][$ifkey]) && !empty((string)$node->enable)) {
                                self::add('interface', $ifkey, [
                                    'type' => $type, 'name' => trim((string)($node->range->from ?? '') . '-' . (string)($node->range->to ?? ''), '-'),
                                    'field' => gettext('Interface'), 'stock' => true, 'object' => $sect, 'id' => $ifkey,
                                ]);
                            }
                        }
                    }
                },
            ],
            /* devices built on top of other devices (keyed by device name, see find()) */
            [
                'scan' => function ($cfg) {
                    $ifUrl = fn(string $dev) => '/ui/policy_net/interfaces/edit/' . rawurlencode(self::$lookup['ifdev'][$dev] ?? $dev);
                    foreach ($cfg->xpath('/*/vlans/vlan') ?: [] as $vlan) {
                        self::add('netdev', (string)$vlan->if, [
                            'type' => gettext('VLAN'), 'name' => sprintf('%s (%s)', (string)$vlan->vlanif, (string)$vlan->tag),
                            'field' => gettext('Parent interface'), 'url' => $ifUrl((string)$vlan->vlanif), 'object' => 'vlan', 'id' => (string)$vlan->vlanif,
                        ]);
                    }
                    foreach ($cfg->xpath('/*/laggs/lagg') ?: [] as $lagg) {
                        foreach (self::split((string)$lagg->members) as $member) {
                            self::add('netdev', $member, [
                                'type' => gettext('Aggregate'), 'name' => (string)$lagg->laggif, 'field' => gettext('Members'),
                                'url' => $ifUrl((string)$lagg->laggif), 'object' => 'lagg', 'id' => (string)$lagg->laggif,
                            ]);
                        }
                    }
                    foreach ($cfg->xpath('/*/ppps/ppp') ?: [] as $pos => $ppp) {
                        foreach (self::split((string)$ppp->ports) as $port) {
                            self::add('netdev', $port, [
                                'type' => gettext('Point-to-point link'), 'name' => (string)$ppp->if, 'field' => gettext('Link interface'),
                                'url' => '/interfaces_ppps_edit.php?id=' . $pos, 'stock' => true, 'object' => 'ppp', 'id' => (string)$ppp->if,
                            ]);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/Interfaces/vxlans/vxlan') ?: [] as $vxlan) {
                        self::add('netdev', (string)$vxlan->vxlandev, [
                            'type' => gettext('VXLAN'), 'name' => 'vxlan' . (string)$vxlan->deviceId, 'field' => gettext('Device'),
                            'url' => '/ui/interfaces/vxlan', 'stock' => true, 'object' => 'vxlan', 'id' => (string)$vxlan['uuid'],
                        ]);
                    }
                },
            ],
            /* ------------------------------------------------------------ user groups of VPN, captive portal, administrators */
            [
                'object' => 'ovpninstance', 'type' => gettext('OpenVPN instance'), 'xpath' => '//OPNsense/PolicyOvpn/instances/instance',
                'fields' => ['user_group' => ['usergroup', gettext('User group')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_ovpn#edit='), 'disabled' => self::off(),
            ],
            [
                'object' => 'captiveportal', 'type' => gettext('Captive portal'), 'xpath' => '//OPNsense/PolicyPortal/portals/portal',
                'fields' => ['groups' => ['usergroup', gettext('User access')]],
                'name' => fn($n) => (string)(\OPNsense\Core\Config::getInstance()->object()->interfaces->{(string)$n->ifkey}->descr ?? '') ?:
                    strtoupper((string)$n->ifkey),
                'url' => fn($n) => '/ui/policy_net/interfaces/edit/' . rawurlencode((string)$n->ifkey),
                'disabled' => fn($n) => (string)$n->enabled !== '1' || (string)$n->user_access !== 'groups',
            ],
            [
                /* remote / wildcard administrators: their user group (stored by uuid) */
                'scan' => function ($cfg) {
                    $names = [];
                    foreach ($cfg->xpath('//OPNsense/PolicyUser/groups/group') ?: [] as $g) {
                        $names[(string)$g['uuid']] = (string)$g->name;
                    }
                    foreach ($cfg->xpath('//OPNsense/PolicyAdmin/admins/admin') ?: [] as $a) {
                        $group = $names[(string)$a->remote_group] ?? '';
                        if ($group !== '' && in_array((string)$a->type, ['remote', 'wildcard'], true)) {
                            self::add('usergroup', $group, ['type' => gettext('Administrator'), 'name' => (string)$a->username,
                                'field' => gettext('User group'), 'url' => '/ui/policy_admin/admins#edit=' . $a['uuid'],
                                'object' => 'admin', 'id' => (string)$a['uuid']]);
                        }
                    }
                },
            ],
            /* ------------------------------------------------------------ User & Authentication */
            [
                'object' => 'fwgroup', 'type' => gettext('User group'), 'xpath' => '//OPNsense/PolicyUser/groups/group',
                'fields' => ['members' => ['uuid:fwuser', gettext('Members')]],
                'name' => fn($n) => (string)$n->name, 'url' => $editor('/ui/policy_user/groups#edit='),
            ],
            /* authentication servers (by name): user groups, remote users, administrator login, VPN, captive portal */
            [
                'scan' => function ($cfg) {
                    $add = function (string $server, array $entry) {
                        if ($server !== '' && $server !== 'Local Database') {
                            self::add('authserver', $server, $entry);
                        }
                    };
                    foreach ($cfg->xpath('//OPNsense/PolicyUser/groups/group') ?: [] as $g) {
                        foreach (preg_split('/\r?\n/', (string)$g->remote) as $line) {
                            $add(trim(explode('|', $line, 2)[0]), ['type' => gettext('User group'), 'name' => (string)$g->name,
                                'field' => gettext('Remote groups'), 'url' => '/ui/policy_user/groups#edit=' . $g['uuid'],
                                'object' => 'fwgroup', 'id' => (string)$g['uuid']]);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/PolicyUser/users/user') ?: [] as $u) {
                        if ((string)$u->type !== 'local') {
                            $add((string)$u->server, ['type' => gettext('User'), 'name' => (string)$u->name, 'field' => gettext('Server'),
                                'url' => '/ui/policy_user/users#edit=' . $u['uuid'], 'object' => 'fwuser', 'id' => (string)$u['uuid']]);
                        }
                    }
                    foreach (explode(',', (string)($cfg->system->webgui->authmode ?? '')) as $server) {
                        $add(trim($server), ['type' => gettext('Administrator login'), 'name' => gettext('GUI / SSH / console'),
                            'field' => gettext('Authentication servers'), 'url' => '/ui/policy/system_settings', 'object' => 'webgui', 'id' => 'webgui']);
                    }
                    foreach ($cfg->xpath('//OPNsense/OpenVPN/Instances/Instance') ?: [] as $inst) {
                        foreach (explode(',', (string)($inst->authmode ?? '')) as $server) {
                            $add(trim($server), ['type' => gettext('OpenVPN instance'), 'name' => (string)$inst->description,
                                'field' => gettext('Authentication'), 'url' => '/ui/openvpn/instances', 'stock' => true, 'object' => 'ovpn', 'id' => (string)$inst['uuid']]);
                        }
                    }
                    foreach ($cfg->xpath('//openvpn/openvpn-server') ?: [] as $pos => $srv) {
                        foreach (explode(',', (string)($srv->authmode ?? '')) as $server) {
                            $add(trim($server), ['type' => gettext('OpenVPN server'), 'name' => (string)$srv->description,
                                'field' => gettext('Authentication'), 'stock' => true, 'object' => 'ovpnlegacy', 'id' => (string)$pos]);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/captiveportal/zones/zone') ?: [] as $zone) {
                        foreach (explode(',', (string)($zone->authservers ?? '')) as $server) {
                            $add(trim($server), ['type' => gettext('Captive portal zone'), 'name' => (string)$zone->description,
                                'field' => gettext('Authenticate using'), 'url' => '/ui/captiveportal', 'stock' => true, 'object' => 'portal', 'id' => (string)$zone['uuid']]);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/IPsec/general') ?: [] as $gen) {
                        foreach (explode(',', (string)($gen->user_source ?? '')) as $server) {
                            $add(trim($server), ['type' => gettext('IPsec'), 'name' => gettext('Mobile clients'),
                                'field' => gettext('User authentication'), 'stock' => true, 'object' => 'ipsec', 'id' => 'mobile']);
                        }
                    }
                },
            ],
            /* certificates of other services (trust store refid) */
            [
                'scan' => function ($cfg) {
                    $add = function (string $raw, string $type, string $name, ?string $url, string $field, bool $stock, string $object, string $id) {
                        foreach (self::split($raw) as $refid) {
                            self::add('cert', $refid, [
                                'type' => $type, 'name' => $name, 'url' => $url, 'field' => $field, 'stock' => $stock, 'object' => $object, 'id' => $id,
                            ]);
                        }
                    };
                    $add((string)($cfg->system->webgui->{'ssl-certref'} ?? ''), gettext('Administrative access'), gettext('Web GUI'),
                        '/ui/policy/system_settings', gettext('HTTPS certificate'), false, 'webgui', 'webgui');
                    foreach ($cfg->xpath('//OPNsense/OpenVPN/Instances/Instance') ?: [] as $inst) {
                        foreach (['cert' => gettext('Certificate'), 'ca' => gettext('CA')] as $f => $label) {
                            $add((string)($inst->$f ?? ''), gettext('OpenVPN instance'), (string)$inst->description, '/ui/openvpn/instances', $label, true, 'ovpn', (string)$inst['uuid']);
                        }
                    }
                    foreach ($cfg->xpath('//openvpn/openvpn-server') ?: [] as $pos => $srv) {
                        foreach (['certref' => gettext('Certificate'), 'caref' => gettext('CA')] as $f => $label) {
                            $add((string)($srv->$f ?? ''), gettext('OpenVPN server'), (string)$srv->description, null, $label, true, 'ovpnlegacy', (string)$pos);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/Swanctl/locals/local') ?: [] as $local) {
                        $add((string)($local->certs ?? ''), gettext('IPsec local authentication'), (string)$local->description, '/ui/ipsec/connections',
                            gettext('Certificates'), true, 'swanctl', (string)$local['uuid']);
                    }
                    foreach ($cfg->xpath('//ipsec/phase1') ?: [] as $pos => $p1) {
                        foreach (['certref' => gettext('Certificate'), 'caref' => gettext('CA')] as $f => $label) {
                            $add((string)($p1->$f ?? ''), gettext('IPsec phase 1'), (string)$p1->descr, null, $label, true, 'ipsec', (string)$pos);
                        }
                    }
                    foreach ($cfg->xpath('//OPNsense/captiveportal/zones/zone') ?: [] as $zone) {
                        $add((string)($zone->certificate ?? ''), gettext('Captive portal zone'), (string)$zone->description, '/ui/captiveportal',
                            gettext('Certificate'), true, 'portal', (string)$zone['uuid']);
                    }
                    foreach ($cfg->xpath('/*/system/user') ?: [] as $user) {
                        foreach ($user->cert ?? [] as $cert) {
                            $add((string)$cert, gettext('User'), (string)$user->name, '/ui/auth/user', gettext('Certificate'), true, 'user', (string)$user->name);
                        }
                    }
                    /* the trust store itself (System > Certificates): issued certificates, intermediate CAs, CRLs */
                    foreach ($cfg->xpath('/*/cert') ?: [] as $cert) {
                        $add((string)($cert->caref ?? ''), gettext('Certificate'), (string)$cert->descr, '/ui/policy_cert#details=' . (string)$cert->refid,
                            gettext('Issued by'), false, 'trustcert', (string)$cert->refid);
                    }
                    foreach ($cfg->xpath('/*/ca') ?: [] as $ca) {
                        $add((string)($ca->caref ?? ''), gettext('Certificate authority'), (string)$ca->descr, '/ui/policy_cert#details=' . (string)$ca->refid,
                            gettext('Issued by'), false, 'trustca', (string)$ca->refid);
                    }
                    foreach ($cfg->xpath('/*/crl') ?: [] as $crl) {
                        $add((string)($crl->caref ?? ''), gettext('Certificate revocation list'), (string)$crl->descr, '/ui/policy_cert#details=' . (string)$crl->refid,
                            gettext('CA'), false, 'trustcrl', (string)$crl->refid);
                    }
                },
            ],
            /* any other configuration value holding a trust store refid (stock services, plugins: syslog, LDAP CA,
               wireless EAP, ...), so a delete is never allowed while something still points at the record */
            [
                'scan' => function ($cfg) {
                    $refids = [];
                    foreach (['ca', 'cert', 'crl'] as $kind) {
                        foreach ($cfg->xpath('/*/' . $kind . '/refid') ?: [] as $r) {
                            if (preg_match('/^[0-9a-f]{13}$/', (string)$r)) {
                                $refids[(string)$r] = true;
                            }
                        }
                    }
                    if (empty($refids)) {
                        return;
                    }
                    /* covered above (by their own providers) or the owner of the record */
                    $covered = '#^(ca|cert|crl|system/webgui|system/user|openvpn|ipsec/phase1|OPNsense/(OpenVPN|Swanctl|captiveportal|'
                        . 'PolicyProxy|PolicyNet|PolicyLb|AcmeClient|PolicyCert))(/|$)#';
                    $cond = implode(' or ', array_map(fn($r) => "contains(text(),'{$r}')", array_keys($refids)));
                    foreach ($cfg->xpath("//*[not(*)][{$cond}]") ?: [] as $leaf) {
                        $parts = [$leaf->getName()];
                        $parent = $leaf;
                        $owner = null;
                        while (($up = $parent->xpath('..')) && $up[0]->xpath('..')) {
                            $parent = $up[0];
                            if ($owner === null && (isset($parent['uuid']) || isset($parent->descr) || isset($parent->description) || isset($parent->name))) {
                                $owner = $parent;
                            }
                            array_unshift($parts, $parent->getName());
                        }
                        $path = implode('/', $parts);
                        if (preg_match($covered, $path)) {
                            continue;
                        }
                        $owner = $owner ?? $leaf->xpath('..')[0];
                        $name = '';
                        foreach (['description', 'descr', 'name'] as $f) {
                            if (isset($owner->$f) && trim((string)$owner->$f) !== '') {
                                $name = trim((string)$owner->$f);
                                break;
                            }
                        }
                        $module = $parts[0] === 'OPNsense' && isset($parts[1]) ? $parts[1] : $parts[0];
                        $known = [
                            'PolicyUser' => [gettext('Authentication settings'), '/ui/policy_user/settings', false],
                            'Syslog' => [gettext('Remote logging'), null, true],
                            'system' => [gettext('System'), null, true],
                            'wireless' => [gettext('Wireless'), null, true],
                        ];
                        [$type, $url, $stock] = $known[$module] ?? [ucfirst($module), null, true];
                        if ($module === 'system' && ($parts[1] ?? '') === 'authserver') {
                            [$type, $url, $stock] = [gettext('LDAP server'), '/ui/policy_user/ldap', false];
                        }
                        foreach (self::split((string)$leaf) as $value) {
                            if (isset($refids[$value])) {
                                self::add('cert', $value, [
                                    'type' => $type, 'name' => $name, 'url' => $url, 'field' => $leaf->getName(),
                                    'stock' => $stock, 'object' => 'cfg:' . $path, 'id' => (string)($owner['uuid'] ?? $name),
                                ]);
                            }
                        }
                    }
                },
            ],
        ];
    }
}
