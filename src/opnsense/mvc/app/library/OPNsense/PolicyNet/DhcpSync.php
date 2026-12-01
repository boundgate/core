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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Dnsmasq\Dnsmasq;
use OPNsense\Firewall\Alias;
use OPNsense\Kea\KeaDhcpv4;
use OPNsense\Kea\KeaDhcpv6;
use OPNsense\Radvd\Radvd;
use OPNsense\Unbound\Unbound;

/**
 * Translates the DHCP scopes and devices into the stock dnsmasq model (DHCPv4, DHCPv6, router advertisements,
 * reservations) and the devices into firewall MAC aliases. Entries we own in stock models are recognised by
 * the MARKER prefix in their description, anything else is left alone.
 * @package OPNsense\PolicyNet
 */
class DhcpSync
{
    public const MARKER = '[policynet] ';
    /* dnsmasq only serves DHCP and its own lease names, Unbound owns port 53 and forwards local zones to it */
    public const DNSMASQ_PORT = '53053';

    private const RA_MODES = ['slaac' => 'ra-only', 'slaac_dns' => 'ra-stateless', 'managed' => ''];

    /**
     * Make the marked entries of an array field match $desired, entries without our marker are untouched.
     * @param object $items ArrayField of a stock model
     * @param string $descrField description field holding the marker key
     * @param array $desired [marker key => [field => value]], every managed field should be listed
     * @param callable|null $mayDelete fn($node): bool, return false to keep a stale entry
     */
    public static function reconcile($items, string $descrField, array $desired, ?callable $mayDelete = null): void
    {
        foreach (iterator_to_array($items->iterateItems()) as $uuid => $node) {
            $key = (string)$node->$descrField;
            if (!str_starts_with($key, self::MARKER)) {
                continue;
            }
            if (isset($desired[$key])) {
                $node->setNodes($desired[$key]);
                unset($desired[$key]);
            } elseif ($mayDelete === null || $mayDelete($node)) {
                $items->del($uuid);
            }
        }
        foreach ($desired as $key => $fields) {
            $items->Add()->setNodes(array_merge($fields, [$descrField => $key]));
        }
    }

    /**
     * @return array dnsmasq dhcp_options entry
     */
    private static function option(string $interface, string $option, string $option6, string $value): array
    {
        return [
            'type' => 'set',
            'option' => $option,
            'option6' => $option6,
            'interface' => $interface,
            'tag' => '',
            'set_tag' => '',
            'value' => $value,
            'force' => '0',
        ];
    }

    /**
     * @return array ['inet' => bool, 'inet6' => bool] address families turned on (System > Settings, IP versions)
     */
    public static function families(): array
    {
        if (!class_exists('OPNsense\\Policy\\IpVersions')) {
            return ['inet' => true, 'inet6' => true];
        }
        $s = \OPNsense\Policy\IpVersions::settings();
        return ['inet' => $s['inet'], 'inet6' => $s['inet6']];
    }

    /**
     * DHCP option 108 value (RFC 8925): V6ONLY_WAIT, a 32-bit number of seconds, at least 300 (MIN_V6ONLY_WAIT)
     * @param string $wait seconds ('' = 1800)
     * @return string four hexadecimal bytes for dnsmasq ("00:00:07:08")
     */
    public static function v6onlyValue(string $wait): string
    {
        $secs = ctype_digit($wait) ? (int)$wait : 1800;
        $secs = max(300, min($secs, 4294967295));
        return implode(':', str_split(sprintf('%08x', $secs), 2));
    }

    /**
     * IPv4 DNS servers of the system (System > Settings > General), loopback addresses left out
     * @return array
     */
    public static function systemDns4(): array
    {
        $servers = [];
        foreach (Config::getInstance()->object()->system->dnsserver ?? [] as $server) {
            $server = trim((string)$server);
            if (filter_var($server, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !str_starts_with($server, '127.')) {
                $servers[] = $server;
            }
        }
        return array_values(array_unique($servers));
    }

    /**
     * IPv6 DNS servers of the system (System > Settings > General), loopback and link-local left out
     * @return array
     */
    public static function systemDns6(): array
    {
        $servers = [];
        foreach (Config::getInstance()->object()->system->dnsserver ?? [] as $server) {
            $server = trim((string)$server);
            if (filter_var($server, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && $server !== '::1' && !str_starts_with(strtolower($server), 'fe80:')) {
                $servers[] = $server;
            }
        }
        return array_values(array_unique($servers));
    }

    /**
     * Write scopes and device reservations into the dnsmasq model (not saved)
     * @param NetServices $net
     * @param Devices $devices
     * @param Dnsmasq $dnsmasq
     * @param string $domain local DNS domain
     */
    public static function sync(NetServices $net, Devices $devices, Dnsmasq $dnsmasq, string $domain): void
    {
        $ranges = [];
        $options = [];
        $interfaces = [];
        $with_ra = false;
        /* IP versions (System > Settings): nothing of a disabled family is served, also not on interfaces kept for
           the firewall itself; the scopes stay as they are */
        $families = self::families();

        foreach ($net->dhcp->scope->iterateItems() as $scope) {
            $if = (string)$scope->interface;
            $base = [
                'interface' => $if,
                'set_tag' => '',
                'subnet_mask' => '',
                'mode' => '',
                'prefix_len' => '',
                'lease_time' => (string)$scope->lease_time,
                'domain_type' => 'interface',
                'domain' => (string)$scope->domain,
                'nosync' => '0',
                'ra_priority' => '',
                'ra_mtu' => '',
                'ra_interval' => '',
                'ra_router_lifetime' => '',
            ];

            /* relay: dhcrelay forwards the requests, dnsmasq leaves the interface alone */
            if ($families['inet'] && !$scope->v4_enabled->isEmpty() && (string)$scope->v4_role !== 'relay') {
                $interfaces[] = $if;
                $ranges[self::MARKER . "$if DHCPv4"] = array_merge($base, [
                    'start_addr' => (string)$scope->v4_start,
                    'end_addr' => (string)$scope->v4_end,
                    'constructor' => '',
                    'ra_mode' => '',
                ]);
                /* one domain line per interface is enough */
                $base['domain'] = '';
                if (!$scope->v4_gateway->isEmpty()) {
                    $options[self::MARKER . "$if router"] = self::option($if, '3', '', (string)$scope->v4_gateway);
                }
                /* no option: dnsmasq hands out the address of the interface (dhcp-option=6,0.0.0.0) */
                $dns = match ((string)$scope->v4_dns_mode) {
                    'specify' => $scope->v4_dns->getValues(),
                    'system' => self::systemDns4(),
                    default => [],
                };
                if (!empty($dns)) {
                    $options[self::MARKER . "$if DNS servers"] = self::option($if, '6', '', implode(',', $dns));
                }
                $ntp = match ((string)$scope->v4_ntp_mode) {
                    'specify' => $scope->v4_ntp->getValues(),
                    'local' => ['0.0.0.0'], /* dnsmasq: the address of the receiving interface */
                    default => [],
                };
                if (!empty($ntp)) {
                    $options[self::MARKER . "$if NTP servers"] = self::option($if, '42', '', implode(',', $ntp));
                }
                /* RFC 8925 "IPv6-only preferred": sent to clients requesting option 108 only (not forced), capable
                   clients drop IPv4 and use IPv6 + NAT64, the others keep their lease */
                if ((string)$scope->v4_v6only === '1') {
                    $options[self::MARKER . "$if IPv6-only preferred"] = self::option($if, '108', '', self::v6onlyValue((string)$scope->v4_v6only_wait));
                }
                $options = array_merge($options, DhcpOptions::entries((string)$scope->v4_options, 4, $if, self::MARKER));
            }

            $mode = (string)$scope->v6_mode;
            if (!$families['inet6'] || !isset(self::RA_MODES[$mode]) || ($mode != 'slaac' && (string)$scope->v6_role === 'relay')) {
                continue;   /* off, or relayed DHCPv6: radvd announces (syncRelays()) */
            }
            $interfaces[] = $if;
            $with_ra = true;
            /* constructor ranges are host parts, dnsmasq applies them to whatever prefix the interface has */
            $ra_mode = self::RA_MODES[$mode];
            if ($mode == 'managed' && !$scope->v6_slaac->isEmpty()) {
                $ra_mode = 'slaac'; /* managed (M) plus autonomous (A) flag */
            }
            $ranges[self::MARKER . "$if IPv6"] = array_merge($base, [
                'start_addr' => $mode == 'managed' ? (string)$scope->v6_start : '::',
                'end_addr' => $mode == 'managed' ? (string)$scope->v6_end : '',
                'constructor' => $if,
                'ra_mode' => $ra_mode,
                'ra_priority' => (string)$scope->v6_ra_priority,
                'ra_mtu' => (string)$scope->v6_ra_mtu,
                'ra_interval' => (string)$scope->v6_ra_interval,
                'ra_router_lifetime' => (string)$scope->v6_ra_lifetime,
            ]);
            if ($mode == 'managed' || $mode == 'slaac_dns') {
                $options = array_merge($options, DhcpOptions::entries((string)$scope->v6_options, 6, $if, self::MARKER));
            }
            /* DNSSL: the search domain, announced in router advertisements and DHCPv6 */
            $domains = (string)$scope->v6_domain_mode === 'specify' ? $scope->v6_domains->getValues()
                : array_filter([(string)$scope->domain]);
            if (!empty($domains) && $mode != 'slaac') {
                $options[self::MARKER . "$if DNSSL"] = self::option($if, '', '24', implode(',', $domains));
            }
            if ($mode == 'slaac') {
                /* an empty DNS server option keeps dnsmasq from announcing itself via RDNSS */
                $options[self::MARKER . "$if no RDNSS"] = self::option($if, '', '23', '');
            } else {
                /* no option: dnsmasq announces the interface address ([::]) */
                $dns6 = match ((string)$scope->v6_dns_mode) {
                    'specify' => $scope->v6_dns->getValues(),
                    'system' => self::systemDns6(),
                    default => [],
                };
                if (!empty($dns6)) {
                    $servers = array_map(fn($addr) => "[$addr]", $dns6);
                    $options[self::MARKER . "$if DNS servers IPv6"] = self::option($if, '', '23', implode(',', $servers));
                }
            }
        }

        $hosts = [];
        foreach ($devices->devices->device->iterateItems() as $device) {
            $name = (string)$device->name;
            $mac = strtolower((string)$device->mac);
            $duid = strtolower((string)$device->duid);
            $ipv4 = (string)$device->ipv4;
            $ipv6 = (string)$device->ipv6;
            $base = [
                'host' => (string)$device->dns_name ?: trim(strtolower(str_replace('_', '-', $name)), '-'),
                'domain' => DnsSync::interfaceDomain($net, (string)$device->interface),
                'local' => '0',
                'cnames' => '',
                'client_id' => '',
                'hwaddr' => '',
                'lease_time' => '',
                'ignore' => '0',
                'set_tag' => '',
                'comments' => '',
            ];
            /*
             * dnsmasq matches DHCPv6 clients by MAC when it can learn it (directly connected clients,
             * or relays with RFC 6939), a DUID is the reliable fallback, so it takes the IPv6 reservation.
             */
            if ($mac !== '' && (string)$device->dhcp_action == 'block') {
                /* never answered by DHCP (DHCPv4 and DHCPv6 by MAC) */
                /* the host name keeps the line well formed: dhcp-host=<mac>,<name>,ignore */
                $hosts[self::MARKER . "device $name"] = array_merge($base, [
                    'hwaddr' => $mac,
                    'ip' => '',
                    'ignore' => '1',
                ]);
                continue;
            }
            if ($mac !== '') {
                $hosts[self::MARKER . "device $name"] = array_merge($base, [
                    'hwaddr' => $mac,
                    'ip' => implode(',', array_filter([$ipv4, $duid === '' ? $ipv6 : ''])),
                ]);
            }
            if ($duid !== '' && $mac === '' && (string)$device->dhcp_action == 'block') {
                $hosts[self::MARKER . "device $name DUID"] = array_merge($base, ['client_id' => $duid, 'ip' => '', 'ignore' => '1']);
                continue;
            }
            if ($duid !== '' && ($mac === '' || $ipv6 !== '')) {
                $hosts[self::MARKER . "device $name DUID"] = array_merge($base, [
                    'client_id' => $duid,
                    'ip' => $ipv6,
                ]);
            }
        }

        self::reconcile($dnsmasq->dhcp_ranges, 'description', $ranges);
        self::reconcile($dnsmasq->dhcp_options, 'description', $options);
        self::reconcile($dnsmasq->hosts, 'descr', $hosts);

        $interfaces = array_values(array_unique($interfaces));
        if (empty($interfaces)) {
            return;
        }
        $dnsmasq->enable = '1';
        /* an empty listen list means all interfaces, otherwise ours have to be in it */
        if (!$dnsmasq->interface->isEmpty()) {
            $dnsmasq->interface->setValues(array_unique(array_merge($dnsmasq->interface->getValues(), $interfaces)));
        }
        $dnsmasq->dhcp->no_interface->setValues(array_diff($dnsmasq->dhcp->no_interface->getValues(), $interfaces));
        if (in_array((string)$dnsmasq->port, ['', '53'])) {
            $dnsmasq->port = self::DNSMASQ_PORT;
        }
        /* answer unknown private reverse lookups itself, Unbound forwards those zones here (loop otherwise) */
        $dnsmasq->no_private_reverse = '1';
        $dnsmasq->dhcp->domain = $domain;
        if ($with_ra) {
            $dnsmasq->dhcp->enable_ra = '1';
        }
    }

    /**
     * DHCP relay of the scopes in relay mode: stock DHCRelay destinations / relays (marked by the destination name)
     * and, for DHCPv6 relay, a radvd entry per interface (owned through the scope's v6_radvd uuid) for the router
     * advertisements dnsmasq no longer sends there. Models are changed, not saved.
     * @return array ['dhcrelay' => changed, 'radvd' => changed]
     */
    public static function syncRelays(NetServices $net, \OPNsense\DHCRelay\DHCRelay $relay, Radvd $radvd): array
    {
        $wanted = [];
        $radvdWanted = [];
        $families = self::families();
        foreach ($net->dhcp->scope->iterateItems() as $scope) {
            $if = (string)$scope->interface;
            if ($families['inet'] && !$scope->v4_enabled->isEmpty() && (string)$scope->v4_role === 'relay' && !$scope->v4_relay->isEmpty()) {
                $wanted[self::MARKER . "$if DHCPv4"] = [$if, implode(',', $scope->v4_relay->getValues()), (string)$scope->relay_agent_info];
            }
            $mode = (string)$scope->v6_mode;
            if ($families['inet6'] && in_array($mode, ['slaac_dns', 'managed']) && (string)$scope->v6_role === 'relay' && !$scope->v6_relay->isEmpty()) {
                $wanted[self::MARKER . "$if DHCPv6"] = [$if, implode(',', $scope->v6_relay->getValues()), (string)$scope->relay_agent_info];
                $radvdWanted[$scope->getAttribute('uuid')] = [$scope, $mode == 'managed' ? ((string)$scope->v6_slaac === '1' ? 'assist' : 'managed') : 'stateless'];
            }
        }
        $before = json_encode([$relay->destinations->getNodes(), $relay->relays->getNodes()]);
        $removed = [];
        /* destinations: ours by name */
        $destByName = [];
        foreach (iterator_to_array($relay->destinations->iterateItems()) as $uuid => $dest) {
            $name = (string)$dest->name;
            if (!str_starts_with($name, self::MARKER)) {
                continue;
            }
            if (!isset($wanted[$name])) {
                foreach (iterator_to_array($relay->relays->iterateItems()) as $ruuid => $r) {
                    if ((string)$r->destination === $uuid) {
                        $relay->relays->del($ruuid);
                        $removed[] = (string)$ruuid;
                    }
                }
                $relay->destinations->del($uuid);
                continue;
            }
            $destByName[$name] = $uuid;
        }
        foreach ($wanted as $name => [$if, $servers, $agent]) {
            if (!isset($destByName[$name])) {
                $dest = $relay->destinations->Add();
                $dest->name = $name;
                $destByName[$name] = $dest->getAttribute('uuid');
            }
            $relay->getNodeByReference('destinations.' . $destByName[$name])->server = $servers;
            $node = null;
            foreach ($relay->relays->iterateItems() as $r) {
                if ((string)$r->destination === $destByName[$name]) {
                    $node = $r;
                }
            }
            $node = $node ?? $relay->relays->Add();
            $node->setNodes(['enabled' => '1', 'interface' => $if, 'destination' => $destByName[$name], 'agent_info' => $agent]);
        }
        $relayChanged = $before !== json_encode([$relay->destinations->getNodes(), $relay->relays->getNodes()]);

        /* radvd entries for relayed DHCPv6 */
        $radvdBefore = json_encode($radvd->entries->getNodes());
        foreach ($net->dhcp->scope->iterateItems() as $uuid => $scope) {
            $own = (string)$scope->v6_radvd;
            $entry = $own !== '' ? $radvd->getNodeByReference('entries.' . $own) : null;
            if (!isset($radvdWanted[$uuid])) {
                if ($entry !== null) {
                    $radvd->entries->del($own);
                }
                $scope->v6_radvd = '';
                continue;
            }
            [, $mode] = $radvdWanted[$uuid];
            $entry = $entry ?? $radvd->entries->Add();
            $entry->setNodes(['enabled' => '1', 'interface' => (string)$scope->interface, 'mode' => $mode]);
            $scope->v6_radvd = $entry->getAttribute('uuid');
        }
        return ['dhcrelay' => $relayChanged, 'radvd' => $radvdBefore !== json_encode($radvd->entries->getNodes()),
            'removed' => $removed];
    }

    /**
     * restart what syncRelays() changed; the Local-In rules follow the relay interfaces and servers
     * @param array $changed syncRelays() result
     */
    private static function restartRelays(Backend $backend, array $changed): void
    {
        /* the stock configure only stops relays that still exist: stop the removed ones by their pid file */
        foreach ($changed['removed'] ?? [] as $uuid) {
            $pidfile = '/var/run/dhcrelay-' . preg_replace('/[^0-9a-f-]/', '', $uuid) . '.pid';
            $pid = is_file($pidfile) ? (int)trim((string)file_get_contents($pidfile)) : 0;
            if ($pid > 1) {
                exec('/bin/kill -TERM ' . $pid);
                @unlink($pidfile);
            }
        }
        if ($changed['dhcrelay']) {
            $backend->configdRun('dhcrelay configure');
            $backend->configdRun('filter reload skip_alias');
        }
        if ($changed['radvd']) {
            $backend->configdRun('radvd restart');
        }
    }

    /**
     * Is an alias name or uuid referenced anywhere in the configuration, other than by its own definition
     * (name, description and other fields of the alias with this uuid are skipped)
     * @param string $name alias name or uuid, [a-z0-9_-] only
     * @param string $uuid uuid of the alias itself
     * @return bool
     */
    private static function aliasInUse(string $name, string $uuid): bool
    {
        foreach (Config::getInstance()->object()->xpath("//text()[contains(., '{$name}')]/..") as $node) {
            $parent = $node->xpath('..')[0] ?? null;
            if ($parent !== null && $parent->getName() == 'alias' && (string)$parent['uuid'] === $uuid) {
                continue;
            }
            if (in_array($name, preg_split('/[\s,]+/', (string)$node))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Does this device carry a DHCPv4 reservation (client address rule "Reserve IP"), which gets an address object
     * @param object $device Devices device node
     * @return bool
     */
    public static function isReservation($device): bool
    {
        return !$device->mac->isEmpty() && !$device->ipv4->isEmpty() && (string)$device->dhcp_action !== 'block';
    }

    /**
     * Where an alias is referenced (stock where-used check plus the policies of this plugin), human readable
     * @param string $name alias name
     * @return array
     */
    public static function aliasUses(string $name): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (policies, rules, groups, DNS filter assignments, stock rules, ...) */
            $uses = \OPNsense\Policy\References::labels(\OPNsense\Policy\References::find('address', $name));
            if (!empty($uses)) {
                return $uses;
            }
        }
        $uses = [];
        foreach ((new Alias())->whereUsed($name) as $key => $value) {
            /* keys are config paths, e.g. aliases.alias.<uuid> for groups */
            $uses[] = str_starts_with((string)$key, 'aliases.alias.') ? sprintf(gettext('Address group %s'), $value)
                : (trim((string)$value) ?: (string)$key);
        }
        if (class_exists('OPNsense\\Policy\\AddressNames')) {
            $uses = array_merge($uses, \OPNsense\Policy\AddressNames::policyReferences($name));
        }
        return array_values(array_unique($uses));
    }

    /**
     * One MAC alias per DHCP reservation (plain devices get none), it resolves to every IPv4 and IPv6 address (including SLAAC and privacy
     * addresses) the firewall sees for that MAC via ARP/NDP or host discovery.
     * @param Devices $devices
     * @param Alias $aliases
     * @return array warnings
     */
    public static function syncAliases(Devices $devices, Alias $aliases): array
    {
        $warnings = [];
        $unmanaged = [];
        foreach ($aliases->aliases->alias->iterateItems() as $alias) {
            if (!str_starts_with((string)$alias->description, self::MARKER)) {
                $unmanaged[] = (string)$alias->name;
            }
        }

        $desired = [];
        foreach ($devices->devices->device->iterateItems() as $device) {
            if (!self::isReservation($device)) {
                continue;
            }
            $name = Devices::aliasName((string)$device->name);
            if (in_array($name, $unmanaged)) {
                $warnings[] = sprintf(
                    gettext('An address object named %s already exists, device %s has no address object.'),
                    $name,
                    (string)$device->name
                );
                continue;
            }
            /* keyed by alias name, so a rename that keeps the alias name keeps the alias */
            $desired[self::MARKER . "device $name"] = [
                'enabled' => '1',
                'name' => $name,
                'type' => 'mac',
                'proto' => '',
                'interface' => '',
                'content' => strtolower((string)$device->mac),
            ];
        }

        self::reconcile($aliases->aliases->alias, 'description', $desired, function ($node) use (&$warnings) {
            $uuid = $node->getAttributes()['uuid'];
            if (!self::aliasInUse((string)$node->name, $uuid) && !self::aliasInUse($uuid, $uuid)) {
                return true;
            }
            $warnings[] = sprintf(
                gettext('Address object %s is still used, remove it from your policies before it can be removed.'),
                (string)$node->name
            );
            return false;
        });

        return $warnings;
    }

    /**
     * Other DHCP or router advertisement services configured per interface, they clash with dnsmasq
     * @return array [interface => [message, ...]]
     */
    public static function conflicts(): array
    {
        $config = Config::getInstance()->object();
        $found = [];

        foreach (['DHCPv4' => new KeaDhcpv4(), 'DHCPv6' => new KeaDhcpv6()] as $family => $kea) {
            if (!$kea->general->enabled->isEmpty()) {
                foreach ($kea->general->interfaces->getValues() as $if) {
                    $found[$if][] = sprintf(gettext('Kea %s is enabled on this interface.'), $family);
                }
            }
        }

        $radvd_off = [];
        $owned = [];
        foreach ((new NetServices())->dhcp->scope->iterateItems() as $scope) {
            if ((string)$scope->v6_radvd !== '') {
                $owned[] = (string)$scope->v6_radvd;
            }
        }
        foreach ((new Radvd())->entries->iterateItems() as $ruuid => $entry) {
            if (in_array((string)$ruuid, $owned, true)) {
                continue;   /* router advertisements of a relayed DHCPv6 interface, written by syncRelays() */
            }
            if ($entry->enabled->isEmpty()) {
                $radvd_off[] = (string)$entry->interface;
            } else {
                $found[(string)$entry->interface][] =
                    gettext('Router advertisements (radvd) are enabled on this interface.');
            }
        }

        foreach ($config->interfaces->children() as $if => $ifcfg) {
            if (
                !empty((string)$ifcfg->enable) && (string)$ifcfg->ipaddrv6 == 'track6' &&
                empty((string)$ifcfg->dhcpd6track6allowoverride) && !in_array($if, $radvd_off)
            ) {
                $found[$if][] = gettext('Router advertisements (radvd) run automatically for this tracking interface.');
            }
            foreach (['dhcpd' => 'ISC DHCPv4', 'dhcpdv6' => 'ISC DHCPv6'] as $section => $label) {
                if (!empty((string)($config->$section->$if->enable ?? ''))) {
                    $found[$if][] = sprintf(gettext('%s is enabled on this interface.'), $label);
                }
            }
        }

        foreach ((new Dnsmasq())->dhcp_ranges->iterateItems() as $range) {
            if (!str_starts_with((string)$range->description, self::MARKER)) {
                $found[(string)$range->interface ?: 'any'][] =
                    gettext('dnsmasq has additional DHCP ranges for this interface, configured outside this page.');
            }
        }

        return array_map('array_unique', $found);
    }

    /**
     * Readable validation errors of a stock model
     * @param object $mdl model
     * @param array $ignore messages to skip
     * @return array
     */
    private static function errors($mdl, array $ignore = []): array
    {
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            if (in_array($msg->getMessage(), $ignore, true)) {
                continue;
            }
            $field = $msg->getField();
            $item = $mdl->getNodeByReference(substr($field, 0, (int)strrpos($field, '.')));
            $label = $item !== null ? trim((string)($item->description ?? $item->descr ?? '')) : '';
            $errors[] = sprintf('%s: %s', $label !== '' ? $label : $field, $msg->getMessage());
        }
        return $errors;
    }

    /**
     * Apply only the DHCP side (dnsmasq), used by the interface editor: leaves Unbound, the DNS port and
     * the global DHCP domain as they are, so saving one interface never changes name resolution.
     * @return array ['status' => ok|failed, 'status_msg' => string]
     */
    public static function applyDhcp(): array
    {
        Config::getInstance()->lock();
        $net = new NetServices();
        $dnsmasq = new Dnsmasq();
        $keep = [
            'port' => (string)$dnsmasq->port,
            'no_private_reverse' => (string)$dnsmasq->no_private_reverse,
            'domain' => (string)$dnsmasq->dhcp->domain,
        ];
        self::sync($net, new Devices(), $dnsmasq, DnsSync::localDomain($net));
        $dnsmasq->port = $keep['port'];
        $dnsmasq->no_private_reverse = $keep['no_private_reverse'];
        if ($keep['domain'] !== '') {
            $dnsmasq->dhcp->domain = $keep['domain'];
        }
        $relayMdl = new \OPNsense\DHCRelay\DHCRelay();
        $radvdMdl = new Radvd();
        $relays = self::syncRelays($net, $relayMdl, $radvdMdl);
        $errors = array_merge(self::errors($dnsmasq), self::errors($relayMdl), self::errors($radvdMdl));
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['status' => 'failed', 'status_msg' => implode("\n", $errors)];
        }
        foreach ([$dnsmasq, $relayMdl, $radvdMdl, $net] as $mdl) {
            $mdl->serializeToConfig(false, true);
        }
        Config::getInstance()->save();
        $backend = new Backend();
        $backend->configdRun('dnsmasq restart');
        self::restartRelays($backend, $relays);
        return ['status' => 'ok'];
    }

    /**
     * Apply DHCP, DNS and device objects together, they depend on each other (domain, ports, addresses).
     * Writes the dnsmasq, Unbound and alias models and reconfigures the services.
     * @return array ['status' => ok|failed, 'status_msg' => string, 'warnings' => [...]]
     */
    public static function apply(): array
    {
        $backend = new Backend();
        $ifconfig = json_decode($backend->configdRun('interface list ifconfig'), true) ?? [];

        Config::getInstance()->lock();
        $net = new NetServices();
        $devices = new Devices();
        $dnsmasq = new Dnsmasq();
        $unbound = new Unbound();
        $aliases = new Alias();

        $domain = DnsSync::localDomain($net);
        self::sync($net, $devices, $dnsmasq, $domain);
        $warnings = array_merge(
            DnsSync::sync($net, $devices, $unbound, $dnsmasq, $ifconfig),
            self::syncAliases($devices, $aliases)
        );

        /* the port check of Unbound sees the running dnsmasq port, which this apply moves off port 53 */
        $moved = ((string)$dnsmasq->port ?: '53') !== (string)$unbound->general->port ?
            [sprintf(gettext('%s is currently using this port.'), gettext('Dnsmasq DNS/DHCP'))] : [];
        $relayMdl = new \OPNsense\DHCRelay\DHCRelay();
        $radvdMdl = new Radvd();
        $relays = self::syncRelays($net, $relayMdl, $radvdMdl);
        $errors = array_merge(self::errors($dnsmasq), self::errors($unbound, $moved), self::errors($aliases),
            self::errors($relayMdl), self::errors($radvdMdl));
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return [
                'status' => 'failed',
                'status_msg' => gettext('Nothing was applied, please correct:') . "\n" . implode("\n", $errors),
                'warnings' => $warnings,
            ];
        }

        foreach ([$dnsmasq, $unbound, $aliases, $relayMdl, $radvdMdl, $net] as $mdl) {
            $mdl->serializeToConfig(false, true);
        }
        Config::getInstance()->save();

        /* dnsmasq first, Unbound forwards the local zones to it */
        $backend->configdRun('dnsmasq restart');
        self::restartRelays($backend, $relays);
        $backend->configdRun('unbound restart');
        $backend->configdRun('filter reload skip_alias');
        $backend->configdRun('template reload OPNsense/Filter');
        $backend->configdRun('filter refresh_aliases');

        /* the DNS database and per interface DNS service are written by the Unbound start hook */
        $dnsStatus = DnsServer::status();
        if ($dnsStatus['ok'] === false) {
            $warnings = array_merge($warnings, $dnsStatus['errors'] ?? []);
        }

        return ['status' => 'ok', 'warnings' => $warnings];
    }
}
