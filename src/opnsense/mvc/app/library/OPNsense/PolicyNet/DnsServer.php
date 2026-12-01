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

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * DNS servers on Unbound: the DNS service per interface (mode, view, DNS / DoT / DoH) and the
 * DNS database, written as an Unbound include file. The stock Unbound start (configd "unbound restart",
 * boot, new WAN address) runs the policynet plugin hook first, which calls write() with the current
 * interface addresses: the per interface access rules and listen addresses follow address changes.
 *
 *   shadow zones           global local-zone / local-data: every client, the firewall itself and shadow interfaces
 *   public zones           view "ospolicy_public", for the networks of public interfaces (view-first: no,
 *                          internal names never leak to them)
 *   non-recursive          access-control refuse_non_local: only the DNS database is answered
 *   forward to system DNS  view "ospolicy_forward" without local data
 *   zone DNS forwarders    global forward-zone (Unbound forwards per server, not per view), private and insecure;
 *                          hidden from the public view when only a shadow zone forwards the domain
 *   other interfaces       access-control refuse
 *   DoT / DoH              tls-port 853 / https-port, listen lines for the addresses of those interfaces
 *
 * Unbound returns a local CNAME without following it, so a CNAME to a name of the DNS database is answered
 * with the target's addresses, a CNAME to any other name uses a redirect zone, which Unbound does resolve.
 * @package OPNsense\PolicyNet
 */
class DnsServer
{
    public const INCLUDE_FILE = '/usr/local/etc/unbound.opnsense.d/ospolicy_dns.conf';
    public const STATUS_FILE = '/var/run/ospolicy_dns.json';
    public const TLS_KEY = '/var/unbound/ospolicy_dns_tls.key';
    public const TLS_PEM = '/var/unbound/ospolicy_dns_tls.pem';
    public const TLS_SIG = '/var/run/ospolicy_dns_tls.sig';
    public const DOT_PORT = '853';
    public const DOH_PATH = '/dns-query';

    private const VIEW_PUBLIC = 'ospolicy_public';
    private const VIEW_FORWARD = 'ospolicy_forward';

    /**
     * @return array DNS service entries [ifkey => [mode, view, dns, dot, doh]], configuration order
     */
    public static function services(?NetServices $net = null): array
    {
        $net = $net ?? new NetServices();
        $result = [];
        foreach ($net->dns->service->iterateItems() as $node) {
            $result[(string)$node->interface] = [
                'mode' => (string)$node->mode,
                'view' => (string)$node->view,
                'dns' => !$node->dns->isEmpty(),
                'dot' => !$node->dot->isEmpty(),
                'doh' => !$node->doh->isEmpty(),
                'dnsfilter_profile' => (string)$node->dnsfilter_profile,
            ];
        }
        return $result;
    }

    /** key prefix of the DNS filter assignments owned by the DNS service list (PolicyDns assignments) */
    public const DNSFILTER_PREFIX = 'dnsservice:';

    /**
     * DNS filter profiles (PolicyDns), empty when the module is not installed. Memoized per request.
     * @return array uuid => ['name', 'description', 'enabled' (bool)]
     */
    public static function dnsFilterProfiles(): array
    {
        static $profiles = null;
        if ($profiles === null) {
            $profiles = [];
            if (class_exists('OPNsense\\PolicyDns\\PolicyDns')) {
                foreach ((new \OPNsense\PolicyDns\PolicyDns())->profiles->profile->iterateItems() as $uuid => $node) {
                    $profiles[$uuid] = [
                        'name' => (string)$node->name,
                        'description' => (string)$node->description,
                        'enabled' => !$node->enabled->isEmpty(),
                    ];
                }
            }
        }
        return $profiles;
    }

    /**
     * Keep the DNS filter assignments "dnsservice:<interface>" in line with the DNS service list: the profile of
     * an interface applies to the clients whose queries arrive there. The DNS filter module resolves the
     * interface to its connected IPv4 / IPv6 networks (also tracked / delegated prefixes and VLAN interfaces,
     * which have their own key) when it builds the lists, and rebuilds them when those addresses change.
     * The PolicyDns model is written into the configuration, the caller saves it.
     * @return bool true when the assignments changed (the DNS filter lists need to be rebuilt)
     */
    public static function syncDnsFilter(NetServices $net): bool
    {
        if (!class_exists('OPNsense\\PolicyDns\\Assignments') || !class_exists('OPNsense\\PolicyDns\\PolicyDns')) {
            return false;
        }
        $interfaces = Config::getInstance()->object()->interfaces;
        $items = [];
        foreach (self::services($net) as $ifkey => $svc) {
            if ($svc['dnsfilter_profile'] === '' || $ifkey === '') {
                continue;
            }
            $descr = isset($interfaces->$ifkey) ? (string)$interfaces->$ifkey->descr : '';
            $items[] = [
                'key' => self::DNSFILTER_PREFIX . $ifkey,
                'profile' => $svc['dnsfilter_profile'],
                'sources' => $ifkey,
                'description' => $descr !== '' ? $descr : strtoupper($ifkey),
            ];
        }
        $mdl = new \OPNsense\PolicyDns\PolicyDns();
        if (!\OPNsense\PolicyDns\Assignments::sync($mdl, self::DNSFILTER_PREFIX, $items)) {
            return false;
        }
        $mdl->serializeToConfig(false, true);
        @mkdir('/var/db/ospolicy_dns', 0750, true);
        @touch('/var/db/ospolicy_dns/saved');
        return true;
    }

    /**
     * Interfaces Unbound binds port 53 on (stock active_interface): the ones with plain DNS. Without any,
     * the DoT / DoH interfaces are used (Unbound needs at least one, an empty list means every address).
     * @return array interface keys
     */
    public static function listenInterfaces(array $services): array
    {
        $plain = array_keys(array_filter($services, fn($s) => $s['dns']));
        return !empty($plain) ? $plain : array_keys(array_filter($services, fn($s) => $s['dot'] || $s['doh']));
    }

    /**
     * Implicit Local-In services (LocalInCompiler): DNS on port 53 and the DoT / DoH ports per interface.
     * @return array ['dns' => [ifkey, ...], 'extra' => [[ifkey, name, port, proto], ...]]
     */
    public static function localInServices(): array
    {
        $net = new NetServices();
        $services = self::services($net);
        $result = ['dns' => [], 'extra' => []];
        foreach ($services as $ifkey => $svc) {
            if ($svc['dns']) {
                $result['dns'][] = $ifkey;
            }
            if ($svc['dot']) {
                $result['extra'][] = [$ifkey, 'DNS-TLS', self::DOT_PORT, 'TCP'];
            }
            if ($svc['doh']) {
                $result['extra'][] = [$ifkey, 'DNS-HTTPS', (string)$net->dns->doh_port, 'TCP'];
            }
        }
        return $result;
    }

    /**
     * DNS over HTTPS for clients per interface: not possible while the web GUI listens on the DoH port there
     * (HTTPS administrative access, or the HTTP redirect on port 80). Used by the GUI up front and by the save
     * time check (portConflicts()).
     * @param string|null $port DoH port, default the configured one
     * @return array [ifkey => ['description' => text, 'gui_ports' => [..], 'doh_port' => port, 'doh_available' => bool, 'reason' => text]]
     */
    public static function dohAvailability(NetServices $net, ?string $port = null): array
    {
        $port = $port ?? (string)$net->dns->doh_port;
        /* read now, from the same source as the Local-In compiler: follows a changed GUI port */
        $settings = \OPNsense\Policy\ManagementListen::settings();
        $guiPorts = [$settings['ports']['https']];
        if ($settings['redirect']) {
            $guiPorts[] = '80';
        }
        /* a free alternative to suggest (8443 is a common GUI port too) */
        $suggest = '8443';
        foreach (['8443', '9443', '10443'] as $candidate) {
            if (!in_array($candidate, $guiPorts, true)) {
                $suggest = $candidate;
                break;
            }
        }
        $gui = array_filter(explode(',', $settings['webgui']));
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            if ($ifkey == 'lo0') {
                continue;
            }
            $listens = empty($gui) || in_array($ifkey, $gui, true);
            $ports = $listens ? $guiPorts : [];
            $blocked = in_array($port, $ports, true);
            $result[$ifkey] = [
                'description' => (string)$node->descr !== '' ? (string)$node->descr : strtoupper($ifkey),
                'gui_ports' => $ports,
                'doh_port' => $port,
                'doh_available' => !$blocked,
                'reason' => $blocked ? sprintf(
                    gettext('Port %s is used by the web GUI on this interface (HTTPS administrative access). Change the DNS over HTTPS port on the DNS page (e.g. %s) or remove HTTPS administrative access.'),
                    $port,
                    $suggest
                ) : '',
            ];
        }
        return $result;
    }

    /**
     * Port conflicts of the DoH listener with the web GUI on the same interface (interfaces with DoH enabled).
     * @return array [ifkey => message]
     */
    public static function portConflicts(NetServices $net, ?array $services = null): array
    {
        $services = $services ?? self::services($net);
        $conflicts = [];
        foreach (self::dohAvailability($net) as $ifkey => $state) {
            if (!$state['doh_available'] && !empty($services[$ifkey]['doh'])) {
                $conflicts[$ifkey] = $state['reason'];
            }
        }
        return $conflicts;
    }

    /**
     * Addresses of an interface from "interface list ifconfig" / legacy_interfaces_details()
     * @return array [[address, prefix length, family], ...] without link-local and deprecated IPv6 addresses
     */
    private static function addresses(string $ifkey, array $ifconfig): array
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        if (!isset($interfaces->$ifkey)) {
            return [];
        }
        $device = (string)$interfaces->$ifkey->if;
        $result = [];
        foreach ($ifconfig[$device]['ipv4'] ?? [] as $addr) {
            if (!empty($addr['ipaddr'])) {
                $result[] = [$addr['ipaddr'], (int)($addr['subnetbits'] ?? 32), 4];
            }
        }
        foreach ($ifconfig[$device]['ipv6'] ?? [] as $addr) {
            if (empty($addr['ipaddr']) || !empty($addr['link-local']) || !empty($addr['deprecated']) || !empty($addr['tentative'])) {
                continue;
            }
            $result[] = [$addr['ipaddr'], (int)($addr['subnetbits'] ?? 128), 6];
        }
        return $result;
    }

    /**
     * @return string network address/bits of an address
     */
    private static function network(string $address, int $bits): string
    {
        $packed = inet_pton($address);
        $out = '';
        for ($i = 0, $left = $bits; $i < strlen($packed); $i++, $left -= 8) {
            $mask = $left >= 8 ? 0xff : ($left <= 0 ? 0 : (0xff << (8 - $left)) & 0xff);
            $out .= chr(ord($packed[$i]) & $mask);
        }
        return inet_ntop($out) . '/' . $bits;
    }

    /**
     * @return string a quoted local-data line
     */
    private static function data(string $record): string
    {
        return str_contains($record, '"') ? "local-data: '{$record}'" : "local-data: \"{$record}\"";
    }

    /**
     * Zones that may not be authoritative: the local domain and the system domain hold the DHCP and device
     * names (dnsmasq / host entries), a static zone would hide them.
     * @return array lower case domains
     */
    public static function dynamicDomains(?NetServices $net = null): array
    {
        $net = $net ?? new NetServices();
        $domains = [strtolower(DnsSync::localDomain($net)), strtolower((string)Config::getInstance()->object()->system->domain)];
        foreach ($net->dhcp->scope->iterateItems() as $scope) {
            if ((string)$scope->domain !== '') {
                $domains[] = strtolower((string)$scope->domain);
            }
        }
        return array_values(array_unique(array_filter($domains)));
    }

    /**
     * Unbound statements of the DNS database, per view
     * @return array ['shadow' => [lines], 'public' => [lines], 'forward' => [lines]]
     */
    public static function zoneLines(DnsDatabase $db, array $dynamic): array
    {
        $result = ['shadow' => [], 'public' => [], 'forward' => []];
        $zones = [];
        foreach ($db->zones->zone->iterateItems() as $uuid => $zone) {
            if (!$zone->enabled->isEmpty()) {
                $zones[$uuid] = $zone;
            }
        }
        $entries = [];
        foreach ($db->entries->entry->iterateItems() as $entry) {
            if (!$entry->enabled->isEmpty() && isset($zones[(string)$entry->zone])) {
                $entries[(string)$entry->zone][] = $entry;
            }
        }

        /* addresses per owner name and view, for CNAMEs pointing into the database */
        $addresses = [];
        foreach ($entries as $uuid => $list) {
            $zone = $zones[$uuid];
            foreach ($list as $entry) {
                if (in_array((string)$entry->type, ['A', 'AAAA'])) {
                    $owner = DnsDatabase::ownerName((string)$entry->hostname, (string)$zone->domain);
                    $addresses[(string)$zone->view][$owner][] = [(string)$entry->type, (string)$entry->ip];
                }
            }
        }

        foreach ($zones as $uuid => $zone) {
            $view = (string)$zone->view;
            $domain = rtrim(strtolower((string)$zone->domain), '.');
            $apex = $domain . '.';
            $zttl = (int)(string)$zone->ttl;
            $lines = ["# zone " . (string)$zone->name];
            $isDynamic = in_array($domain, $dynamic, true);
            $authoritative = !$zone->authoritative->isEmpty() && !$isDynamic;
            $body = [];
            $ptrs = [];
            foreach ($entries[$uuid] ?? [] as $entry) {
                $type = (string)$entry->type;
                $owner = DnsDatabase::ownerName((string)$entry->hostname, $domain);
                $ttl = $entry->ttl->isEmpty() ? $zttl : (int)(string)$entry->ttl;
                $target = DnsDatabase::targetName((string)$entry->target, $domain);
                switch ($type) {
                    case 'A':
                    case 'AAAA':
                        $body[] = self::data("{$owner} {$ttl} IN {$type} " . (string)$entry->ip);
                        if (!$entry->ptr->isEmpty()) {
                            $ptrs[(string)$entry->ip] = $owner;
                        }
                        break;
                    case 'PTR':
                        $ptrs[(string)$entry->ip] = $owner;
                        break;
                    case 'CNAME':
                        if (!empty($addresses[$view][$target])) {
                            foreach ($addresses[$view][$target] as [$rr, $ip]) {
                                $body[] = self::data("{$owner} {$ttl} IN {$rr} {$ip}");
                            }
                        } else {
                            $body[] = "local-zone: \"{$owner}\" redirect";
                            $body[] = self::data("{$owner} {$ttl} IN CNAME {$target}");
                        }
                        break;
                    case 'MX':
                        $body[] = self::data("{$owner} {$ttl} IN MX " . (int)(string)$entry->preference . " {$target}");
                        break;
                    case 'NS':
                        $body[] = self::data("{$owner} {$ttl} IN NS {$target}");
                        break;
                    case 'TXT':
                        $chunks = array_map(fn($c) => '"' . $c . '"', str_split((string)$entry->text, 255));
                        $body[] = self::data("{$owner} {$ttl} IN TXT " . implode(' ', $chunks));
                        break;
                    case 'SRV':
                        $body[] = self::data(sprintf(
                            '%s %d IN SRV %d %d %d %s',
                            $owner,
                            $ttl,
                            (int)(string)$entry->preference,
                            (int)(string)$entry->weight,
                            (int)(string)$entry->port,
                            $target
                        ));
                        break;
                }
            }
            if ($isDynamic && $view == 'shadow') {
                /* the stock host entries already declare this zone (local and system domain) */
                $lines[] = "# {$apex} holds DHCP and device names: zone type of the system / local domain";
            } else {
                $lines[] = "local-zone: \"{$apex}\" " . ($authoritative ? 'static' : 'transparent');
            }
            if ($authoritative) {
                $primary = DnsDatabase::targetName((string)$zone->primary_name, $domain);
                $contact = (string)$zone->contact;
                $contact = str_contains($contact, '@') ? str_replace('@', '.', $contact) . '.' :
                    $contact . '.' . $apex;
                $serial = sprintf('%u', crc32(implode("\n", $body) . $primary . $contact . $zttl));
                $lines[] = self::data("{$apex} {$zttl} IN SOA {$primary} {$contact} {$serial} 3600 900 604800 " . min($zttl, 3600));
                $lines[] = self::data("{$apex} {$zttl} IN NS {$primary}");
            }
            $lines = array_merge($lines, $body);
            foreach ($ptrs as $ip => $name) {
                $lines[] = "local-data-ptr: \"{$ip} " . rtrim($name, '.') . "\"";
            }
            $result[$view] = array_merge($result[$view], $lines);
        }
        return $result;
    }

    /**
     * Domains the stock Unbound query forwarding already forwards (DNS registration of DHCP names to dnsmasq,
     * Services > Unbound > Query Forwarding): Unbound ignores a second forward-zone of the same name.
     * @return array lower case domains without the trailing dot
     */
    private static function stockForwards(): array
    {
        $domains = [];
        $unbound = Config::getInstance()->object()->OPNsense->unboundplus->dots ?? null;
        foreach ($unbound->dot ?? [] as $dot) {
            if ((string)$dot->enabled === '1' && (string)$dot->type === 'forward' && (string)$dot->domain !== '') {
                $domains[] = rtrim(strtolower((string)$dot->domain), '.');
            }
        }
        return $domains;
    }

    /**
     * Forward zones of zones with a "DNS Forwarder": the names of the domain the zone does not list are resolved
     * by these servers instead of the upstream DNS servers (e.g. an internal directory domain). Only for zones
     * that let unlisted names through: non-authoritative zones and the local / system domain.
     *
     * Unbound has no forwarding per view, a forward-zone applies to every client. So:
     *  - the domain is private (answers may hold private addresses) and insecure (internal zones are not signed,
     *    a validating resolver would otherwise reject them as bogus), like the stock query forwarding does;
     *  - a domain forwarded only for the shadow view is answered NXDOMAIN in the public view (returned as
     *    'hidden'), internal names never reach clients of public interfaces. A public zone of the domain
     *    is resolved through the forwarder in both views.
     * @return array [server lines, forward-zone lines, domains to hide from the public view]
     */
    private static function forwardLines(DnsDatabase $db, array $dynamic): array
    {
        $stock = self::stockForwards();
        $forwarders = [];
        $views = [];
        $skipped = [];
        foreach ($db->zones->zone->iterateItems() as $zone) {
            $domain = rtrim(strtolower((string)$zone->domain), '.');
            if ($zone->enabled->isEmpty() || $zone->forwarder->isEmpty() || $domain === '') {
                continue;
            }
            if (!$zone->authoritative->isEmpty() && !in_array($domain, $dynamic, true)) {
                /* authoritative: unlisted names do not exist, nothing to forward */
                continue;
            }
            if (in_array($domain, $stock, true)) {
                $skipped[$domain] = true;
                continue;
            }
            foreach ($zone->forwarder->getValues() as $server) {
                $server = trim((string)$server);
                if ($server !== '') {
                    $forwarders[$domain][$server] = true;
                }
            }
            $views[$domain][(string)$zone->view] = true;
        }

        $server = [];
        $lines = [];
        $hidden = [];
        foreach (array_keys($skipped) as $domain) {
            $server[] = "# {$domain}. is forwarded by the Unbound query forwarding, its DNS forwarder is not used";
        }
        foreach ($forwarders as $domain => $list) {
            $server[] = "private-domain: \"{$domain}.\"";
            $server[] = "domain-insecure: \"{$domain}.\"";
            $lines[] = 'forward-zone:';
            $lines[] = "  name: \"{$domain}.\"";
            foreach (array_keys($list) as $addr) {
                $lines[] = "  forward-addr: {$addr}";
            }
            if (empty($views[$domain]['public'])) {
                $hidden[] = $domain;
            }
        }
        return [$server, $lines, $hidden];
    }

    /**
     * Certificate chain and key of a trust store certificate
     * @return array|null [pem chain, key, signature]
     */
    public static function certificate(string $refid): ?array
    {
        if ($refid === '') {
            return null;
        }
        $cfg = Config::getInstance()->object();
        foreach ($cfg->cert as $cert) {
            if ((string)$cert->refid !== $refid) {
                continue;
            }
            $crt = base64_decode((string)$cert->crt);
            $prv = base64_decode((string)$cert->prv);
            if (empty($crt) || empty($prv)) {
                return null;
            }
            $chain = rtrim($crt) . "\n";
            $caref = (string)$cert->caref;
            for ($depth = 0; $caref !== '' && $depth < 5; $depth++) {
                $next = '';
                foreach ($cfg->ca as $ca) {
                    if ((string)$ca->refid === $caref) {
                        $chain .= rtrim(base64_decode((string)$ca->crt)) . "\n";
                        $next = (string)$ca->caref;
                        break;
                    }
                }
                $caref = $next;
            }
            return [$chain, $prv, md5($refid . (string)$cert->crt . (string)$cert->prv)];
        }
        return null;
    }

    /**
     * Signature of the certificate DoT / DoH uses (as written by write()), '' when none is used. The config
     * syshook compares it to TLS_SIG to restart Unbound when the certificate changed (renewal).
     */
    public static function certificateSignature(?NetServices $net = null): string
    {
        $net = $net ?? new NetServices();
        $tls = array_filter(self::services($net), fn($s) => $s['dot'] || $s['doh']);
        if (empty($tls)) {
            return '';
        }
        $cert = self::certificate((string)$net->dns->tls_cert);
        return $cert === null ? 'missing' : $cert[2];
    }

    /**
     * Build the include file
     * @param array $ifconfig "interface list ifconfig" / legacy_interfaces_details()
     * @return array ['content' => string, 'errors' => [..], 'tls' => [chain, key, sig] or null]
     */
    public static function build(array $ifconfig): array
    {
        $net = new NetServices();
        $db = new DnsDatabase();
        $services = self::services($net);
        $dynamic = self::dynamicDomains($net);
        $errors = [];

        $zones = self::zoneLines($db, $dynamic);
        [$private, $forwards, $hiddenForwards] = self::forwardLines($db, $dynamic);

        $acl = [];
        $listen = [];
        $tlsUsed = false;
        $conflicts = self::portConflicts($net, $services);
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            if ($ifkey == 'lo0' || empty((string)$node->enable)) {
                continue;
            }
            $svc = $services[$ifkey] ?? null;
            foreach (self::addresses($ifkey, $ifconfig) as [$address, $bits, $family]) {
                $network = self::network($address, $bits);
                if ($svc === null) {
                    $acl[] = "access-control: {$network} refuse";
                    continue;
                }
                $acl[] = "access-control: {$network} " . ($svc['mode'] == 'nonrecursive' ? 'refuse_non_local' : 'allow');
                if ($svc['mode'] == 'forward') {
                    $acl[] = "access-control-view: {$network} " . self::VIEW_FORWARD;
                } elseif ($svc['view'] == 'public') {
                    $acl[] = "access-control-view: {$network} " . self::VIEW_PUBLIC;
                }
                $host = $family == 6 ? $address : $address;
                if ($svc['dot']) {
                    $listen[] = "interface: {$host}@" . self::DOT_PORT;
                    $tlsUsed = true;
                }
                if ($svc['doh'] && !isset($conflicts[$ifkey])) {
                    $listen[] = "interface: {$host}@" . (string)$net->dns->doh_port;
                    $tlsUsed = true;
                }
            }
        }
        foreach ($conflicts as $ifkey => $message) {
            $errors[] = sprintf('%s: %s', $ifkey, $message);
        }

        $tls = null;
        if ($tlsUsed) {
            $tls = self::certificate((string)$net->dns->tls_cert);
            if ($tls === null) {
                $errors[] = gettext('DNS over TLS / HTTPS needs a server certificate with a private key, the listeners were left out.');
                $listen = [];
            }
        }

        $out = [
            '# Generated by Boundgate (Network > DNS Servers) from //OPNsense/PolicyNet, do not edit.',
            'server:',
        ];
        $indent = fn($lines) => array_map(fn($l) => '  ' . $l, $lines);
        $out = array_merge($out, $indent($acl), $indent($private));
        if (!empty($listen)) {
            $out = array_merge($out, $indent([
                'tls-service-key: "' . self::TLS_KEY . '"',
                'tls-service-pem: "' . self::TLS_PEM . '"',
                'tls-port: ' . self::DOT_PORT,
                'https-port: ' . (string)$net->dns->doh_port,
                'http-endpoint: "' . self::DOH_PATH . '"',
            ]), $indent($listen));
        }
        $out = array_merge($out, $indent($zones['shadow']));

        /* views without local data of their own fall back to the global data, the marker zone prevents that */
        $localDomain = rtrim(strtolower(DnsSync::localDomain($net)), '.');
        $publicDomains = [];
        foreach ($db->zones->zone->iterateItems() as $zone) {
            if ((string)$zone->view == 'public' && !$zone->enabled->isEmpty()) {
                $publicDomains[] = rtrim(strtolower((string)$zone->domain), '.');
            }
        }
        $public = ['local-zone: "ospolicy-public.invalid." always_nxdomain'];
        foreach (array_unique(array_merge($dynamic, $hiddenForwards)) as $domain) {
            if (!in_array($domain, $publicDomains, true)) {
                /* DHCP / device names and domains forwarded for the shadow view only are internal */
                $public[] = "local-zone: \"{$domain}.\" always_nxdomain";
            }
        }
        $out[] = 'view:';
        $out[] = '  name: "' . self::VIEW_PUBLIC . '"';
        $out[] = '  view-first: no';
        $out = array_merge($out, $indent(array_merge($public, $zones['public'])));
        $out[] = 'view:';
        $out[] = '  name: "' . self::VIEW_FORWARD . '"';
        $out[] = '  view-first: no';
        $out[] = '  local-zone: "ospolicy-forward.invalid." always_nxdomain';
        $out = array_merge($out, $forwards);
        $out[] = 'server:';

        return ['content' => implode("\n", $out) . "\n", 'errors' => $errors, 'tls' => $tls];
    }

    /**
     * Check a generated include together with the stock host entries
     * @return string|null error output, null when valid
     */
    private static function check(string $file): ?string
    {
        $wrapper = tempnam('/tmp', 'ospdns');
        $lines = ["server:", "  chroot: \"\"", "  username: \"\"", "  directory: \"/var/unbound\""];
        if (is_file('/var/unbound/host_entries.conf')) {
            $lines[] = '  include: "/var/unbound/host_entries.conf"';
        }
        $lines[] = "include: \"{$file}\"";
        file_put_contents($wrapper, implode("\n", $lines) . "\n");
        exec('/usr/local/sbin/unbound-checkconf ' . escapeshellarg($wrapper) . ' 2>&1', $output, $rc);
        @unlink($wrapper);
        if ($rc === 0) {
            return null;
        }
        return trim(str_replace([$file, $wrapper], ['ospolicy_dns.conf', 'unbound.conf'], implode("\n", $output)));
    }

    /**
     * Render and install the include file and the TLS key / certificate (root only, plugin hook).
     * An include that fails unbound-checkconf is not installed, the previous one stays.
     * @param array $ifconfig legacy_interfaces_details()
     * @return array status ['ok' => bool, 'errors' => [..], 'changed' => bool]
     */
    public static function write(array $ifconfig): array
    {
        $build = self::build($ifconfig);
        $errors = $build['errors'];
        $changed = false;

        if ($build['tls'] !== null) {
            [$chain, $key, $sig] = $build['tls'];
            foreach ([self::TLS_KEY => $key, self::TLS_PEM => $chain] as $path => $data) {
                if (@file_get_contents($path) !== $data) {
                    file_put_contents($path, $data);
                    $changed = true;
                }
                chmod($path, 0600);
                @chown($path, 'unbound');
            }
            file_put_contents(self::TLS_SIG, $sig);
        } else {
            /* no copy of a private key stays around when DoT / DoH are not in use */
            foreach ([self::TLS_KEY, self::TLS_PEM] as $path) {
                if (is_file($path)) {
                    @unlink($path);
                    $changed = true;
                }
            }
            file_put_contents(self::TLS_SIG, self::certificateSignature());
        }

        $tmp = self::INCLUDE_FILE . '.new';
        file_put_contents($tmp, $build['content']);
        $error = self::check($tmp);
        if ($error !== null) {
            @unlink($tmp);
            $errors[] = gettext('The DNS database was not applied, Unbound rejected it:') . "\n" . $error;
            syslog(LOG_ERR, 'ospolicy dns: include rejected: ' . str_replace("\n", ' ', $error));
        } else {
            $changed = $changed || @file_get_contents(self::INCLUDE_FILE) !== $build['content'];
            rename($tmp, self::INCLUDE_FILE);
        }
        $status = ['ok' => empty($errors), 'errors' => $errors, 'changed' => $changed, 'time' => time()];
        file_put_contents(self::STATUS_FILE, json_encode($status));
        return $status;
    }

    /**
     * @return array last write() status, ['ok' => null] when there is none
     */
    public static function status(): array
    {
        $data = json_decode((string)@file_get_contents(self::STATUS_FILE), true);
        return is_array($data) ? $data : ['ok' => null, 'errors' => []];
    }
}
