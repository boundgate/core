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

namespace OPNsense\PolicyConfig;

use OPNsense\Core\AppConfig;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * System > Configuration > Restore: factory reset.
 *
 *   full   the stock factory reset (configuration, revisions, logs and shell history removed), but the system
 *          restarts instead of powering off: the factory configuration (config.xml.sample) is loaded on the next
 *          boot, with the setup wizard on the first sign-in (scripts/policy_config/factory_reset.sh full)
 *   keep   a new configuration from the factory configuration plus the parts that keep the firewall reachable
 *          (keptConfig()), written as the only revision, then the system restarts
 *          (scripts/policy_config/factory_reset.sh keep)
 */
class FactoryReset
{
    public const MODES = ['full', 'keep'];

    /* top level sections kept whole: interfaces, their devices and addresses, static routes */
    private const KEEP_TOP = [
        'interfaces', 'vlans', 'laggs', 'bridges', 'gifs', 'gres', 'ppps', 'wireless', 'ifgroups', 'virtualip',
        'staticroutes',
    ];

    /* system settings kept: name, management access, DNS servers, console */
    private const KEEP_SYSTEM = [
        'hostname', 'domain', 'webgui', 'ssh', 'dnsserver', 'dnsallowoverride', 'dnsallowoverride_exclude',
        'usevirtualterminal', 'primaryconsole', 'secondaryconsole', 'serialspeed', 'serialusb', 'disableconsolemenu',
        'nextuid', 'nextgid',
    ];

    /* OPNsense/... sections kept whole */
    private const KEEP_MVC = [
        'Interfaces', 'Gateways', 'PolicyNet/Interfaces', 'PolicyNet/InterfaceNames', 'PolicyNet/Zones',
        'Policy/LocalIn', 'Policy/Lockout', 'Policy/Service',
    ];

    /* stock groups of the administrators (PolicyAdmin\Sync) */
    private const ADMIN_GROUPS = ['admins', 'shelladmins'];

    /**
     * @return string host name of this firewall (what the confirmation asks for)
     */
    public static function hostname(): string
    {
        return (string)Config::getInstance()->object()->system->hostname;
    }

    /**
     * @param string $typed host name typed by the administrator
     * @return bool it names this firewall (case and surrounding spaces ignored)
     */
    public static function confirmed(string $typed): bool
    {
        $host = self::hostname();
        return $host !== '' && strcasecmp(trim($typed), $host) === 0;
    }

    /**
     * @return string path of the factory configuration
     */
    private static function samplePath(): string
    {
        /* the packaged factory configuration; configDefault (/usr/local/etc/config.xml) is only created from it
           on the first install and can be older than the installed product */
        $sample = '/usr/local/etc/config.xml.sample';
        return is_readable($sample) ? $sample : (string)(new AppConfig())->application->configDefault;
    }

    /**
     * @return array factory LAN address and prefix length of the factory configuration, ['192.168.1.1', '24']
     */
    public static function factoryLan(): array
    {
        $xml = @simplexml_load_file(self::samplePath(), 'SimpleXMLElement', LIBXML_NOERROR | LIBXML_ERR_NONE);
        if ($xml !== false && !empty((string)$xml->interfaces->lan->ipaddr)) {
            return [(string)$xml->interfaces->lan->ipaddr, (string)$xml->interfaces->lan->subnet];
        }
        return ['192.168.1.1', '24'];
    }

    /**
     * Configuration of "reset but keep network access": the factory configuration with the current interfaces
     * (assignments, devices, addresses, virtual addresses, interface settings and administrative access), static
     * routes and gateways, host name and DNS servers, web GUI and SSH settings with the GUI certificate, local
     * administrators (accounts, profiles, trusted hosts), Local-In policies with the address objects they use,
     * the lockout settings and the service objects. Everything else comes from the factory configuration;
     * the setup wizard is not shown again.
     * @param string $current current configuration (XML)
     * @param string $sample factory configuration (XML)
     * @return string|null the new configuration, null when one of them can not be read
     */
    public static function keptConfig(string $current, string $sample): ?string
    {
        $cur = new \DOMDocument();
        $out = new \DOMDocument();
        $out->preserveWhiteSpace = false;
        $out->formatOutput = true;
        if (!@$cur->loadXML($current, LIBXML_NONET) || !@$out->loadXML($sample, LIBXML_NONET)) {
            return null;
        }
        $cx = new \DOMXPath($cur);
        $ox = new \DOMXPath($out);
        $root = $out->documentElement;
        if ($cur->documentElement === null || $root === null || $root->nodeName !== 'opnsense') {
            return null;
        }

        /* the network is configured: no setup wizard */
        foreach (iterator_to_array($ox->query('/opnsense/trigger_initial_wizard')) as $node) {
            $root->removeChild($node);
        }

        foreach (self::KEEP_TOP as $name) {
            self::replace($cx, $ox, '/opnsense', $name);
        }

        /* system */
        $system = self::ensurePath($ox, 'system');
        foreach (self::KEEP_SYSTEM as $name) {
            self::replace($cx, $ox, '/opnsense/system', $name);
        }
        foreach (iterator_to_array($cx->query('/opnsense/system/*')) as $node) {
            if (preg_match('/^dns[0-9]+gw$/', $node->nodeName)) {
                self::replace($cx, $ox, '/opnsense/system', $node->nodeName);
            }
        }
        /* the GUI signs in with the local database: remote servers are not kept */
        foreach (iterator_to_array($ox->query('/opnsense/system/webgui/authmode')) as $node) {
            $node->parentNode->removeChild($node);
        }

        /* local administrators: root, local and REST API administrators of System: Administrators */
        $admins = ['root' => true];
        foreach ($cx->query('/opnsense/OPNsense/PolicyAdmin/admins/admin') as $admin) {
            $type = self::text($cx, 'type', $admin);
            if (in_array($type, ['', 'local', 'api'], true)) {
                $admins[self::text($cx, 'username', $admin)] = true;
            }
        }
        foreach (iterator_to_array($ox->query('/opnsense/system/user | /opnsense/system/group')) as $node) {
            $system->removeChild($node);
        }
        $uids = [];
        foreach ($cx->query('/opnsense/system/user') as $user) {
            if (isset($admins[self::text($cx, 'name', $user)])) {
                $uids[] = self::text($cx, 'uid', $user);
                $system->appendChild($out->importNode($user, true));
            }
        }
        foreach ($cx->query('/opnsense/system/group') as $group) {
            if (!in_array(self::text($cx, 'name', $group), self::ADMIN_GROUPS, true)) {
                continue;
            }
            $copy = $out->importNode($group, true);
            foreach (iterator_to_array($copy->getElementsByTagName('member')) as $member) {
                /* one uid per element or a comma separated list, depending on the writer */
                $left = array_intersect(array_filter(explode(',', $member->textContent), 'strlen'), $uids);
                if (empty($left)) {
                    $copy->removeChild($member);
                } else {
                    $member->textContent = implode(',', $left);
                }
            }
            $system->appendChild($copy);
        }
        $adminNode = self::copySection($cx, $ox, 'PolicyAdmin');
        if ($adminNode !== null) {
            $oax = new \DOMXPath($out);
            foreach (iterator_to_array($oax->query('admins/admin', $adminNode)) as $admin) {
                if (!isset($admins[self::text($oax, 'username', $admin)])) {
                    $admin->parentNode->removeChild($admin);
                }
            }
        }

        foreach (self::KEEP_MVC as $path) {
            self::copySection($cx, $ox, $path);
        }

        /*
         * VPN tunnel interfaces (IPsec, OpenVPN, WireGuard) go with the VPN configuration that is reset, and so
         * does what refers to them: interface settings, zone members, gateways and routes over them, virtual
         * addresses, GUI listen interfaces, Local-In policies only on them
         */
        $dropIf = [];
        foreach (iterator_to_array($ox->query('/opnsense/interfaces/*')) as $iface) {
            $dev = self::text($ox, 'if', $iface);
            if (
                in_array($iface->nodeName, ['enc0', 'openvpn', 'wireguard'], true) ||
                preg_match('/^(ipsec[0-9]+|ovpn[cs][0-9]+|wg[0-9]+)$/', $dev)
            ) {
                $dropIf[] = $iface->nodeName;
                $iface->parentNode->removeChild($iface);
            }
        }
        foreach (iterator_to_array($ox->query('/opnsense/OPNsense/PolicyNet/Interfaces/*[ifkey]')) as $node) {
            if (in_array(self::text($ox, 'ifkey', $node), $dropIf, true)) {
                $node->parentNode->removeChild($node);
            }
        }
        foreach ($ox->query('/opnsense/OPNsense/PolicyNet/Zones/zones/zone/members') as $node) {
            $node->textContent = implode(',', self::without($node->textContent, $dropIf));
        }
        foreach ($ox->query('/opnsense/system/webgui/interfaces') as $node) {
            $node->textContent = implode(',', self::without($node->textContent, $dropIf));
        }
        foreach (iterator_to_array($ox->query('/opnsense/virtualip/vip')) as $node) {
            if (in_array(self::text($ox, 'interface', $node), $dropIf, true)) {
                $node->parentNode->removeChild($node);
            }
        }
        $dropGw = [];
        foreach (iterator_to_array($ox->query('/opnsense/OPNsense/Gateways/gateway_item')) as $node) {
            if (in_array(self::text($ox, 'interface', $node), $dropIf, true)) {
                $dropGw[] = self::text($ox, 'name', $node);
                $node->parentNode->removeChild($node);
            }
        }
        foreach (iterator_to_array($ox->query('/opnsense/staticroutes/route')) as $node) {
            if (in_array(self::text($ox, 'gateway', $node), $dropGw, true)) {
                $node->parentNode->removeChild($node);
            }
        }

        /*
         * Local-In: Geo Blocking profiles are reset; address objects of reset features (threat feeds, Geo Blocking:
         * "pol_" aliases) are taken out of the policies, a policy left without source, destination or interface
         * goes
         */
        foreach (['/opnsense/OPNsense/Policy/LocalIn/general/geo_profile',
                  '/opnsense/OPNsense/Policy/LocalIn/policies/policy/geoip_profile'] as $q) {
            foreach ($ox->query($q) as $node) {
                $node->textContent = '';
            }
        }
        foreach (iterator_to_array($ox->query('/opnsense/OPNsense/Policy/LocalIn/policies/policy')) as $policy) {
            $empty = false;
            foreach (['source' => [], 'destination' => [], 'interface' => $dropIf] as $field => $drop) {
                $node = $ox->query($field, $policy)->item(0);
                if ($node === null) {
                    continue;
                }
                $left = array_filter(self::without($node->textContent, $drop), fn($t) => !self::managedAlias($t));
                $empty = $empty || empty($left);
                $node->textContent = implode(',', $left);
            }
            if ($empty) {
                $policy->parentNode->removeChild($policy);
            }
        }
        foreach (['/opnsense/OPNsense/Policy/LocalIn/general/scan_exceptions',
                  '/opnsense/OPNsense/Policy/Lockout/whitelist'] as $q) {
            foreach ($ox->query($q) as $node) {
                $left = array_filter(self::without($node->textContent, []), fn($t) => !self::managedAlias($t));
                $node->textContent = implode(',', $left);
            }
        }

        /*
         * static routes page: routes to subnets and address objects over interfaces (routes over SD-WAN zones and
         * VPN tunnels are reset, policy routes too)
         */
        $routeNode = self::copySection($cx, $ox, 'PolicyRoute');
        $dropStock = [];
        if ($routeNode !== null) {
            foreach (iterator_to_array($ox->query('policy_routes', $routeNode)) as $node) {
                $routeNode->removeChild($node);
            }
            foreach (iterator_to_array($ox->query('routes/route', $routeNode)) as $route) {
                $iface = self::text($ox, 'interface', $route);
                if (str_starts_with($iface, 'sdwan:') || in_array($iface, $dropIf, true)) {
                    $dropStock = array_merge($dropStock, explode(',', self::text($ox, 'stock_routes', $route)));
                    $route->parentNode->removeChild($route);
                }
            }
        }
        $dropStock = array_filter($dropStock, 'strlen');
        if (!empty($dropStock)) {
            foreach (iterator_to_array($ox->query('/opnsense/staticroutes/route')) as $route) {
                if (in_array($route->getAttribute('uuid'), $dropStock, true)) {
                    $route->parentNode->removeChild($route);
                }
            }
        }

        /* address objects used by what is kept (Local-In, lockout exceptions, routes), with their members */
        $names = [];
        foreach ([
            '/opnsense/OPNsense/Policy/LocalIn/policies/policy/source',
            '/opnsense/OPNsense/Policy/LocalIn/policies/policy/destination',
            '/opnsense/OPNsense/Policy/LocalIn/general/scan_exceptions',
            '/opnsense/OPNsense/Policy/Lockout/whitelist',
            '/opnsense/OPNsense/PolicyRoute/routes/route/dst_address',
        ] as $q) {
            foreach ($ox->query($q) as $node) {
                foreach (preg_split('/[\s,]+/', $node->textContent) as $token) {
                    if ($token !== '') {
                        $names[$token] = true;
                    }
                }
            }
        }
        $aliases = [];
        foreach ($cx->query('/opnsense/OPNsense/Firewall/Alias/aliases/alias') as $alias) {
            $aliases[self::text($cx, 'name', $alias)] = $alias;
        }
        $keep = [];
        $todo = array_filter(array_keys(array_intersect_key($names, $aliases)), fn($n) => !self::managedAlias($n));
        while (!empty($todo)) {
            $name = array_pop($todo);
            if (isset($keep[$name])) {
                continue;
            }
            $keep[$name] = $aliases[$name];
            foreach (preg_split('/[\s,]+/', self::text($cx, 'content', $aliases[$name])) as $token) {
                if (isset($aliases[$token]) && !isset($keep[$token]) && !self::managedAlias($token)) {
                    $todo[] = $token;
                }
            }
        }
        if (!empty($keep)) {
            $aliasNode = self::ensurePath($ox, 'OPNsense/Firewall/Alias');
            $src = $cx->query('/opnsense/OPNsense/Firewall/Alias')->item(0);
            foreach ($src->attributes as $attr) {
                $aliasNode->setAttribute($attr->nodeName, $attr->nodeValue);
            }
            foreach (iterator_to_array($aliasNode->childNodes) as $child) {
                $aliasNode->removeChild($child);
            }
            $list = $out->createElement('aliases');
            $aliasNode->appendChild($list);
            $uuids = [];
            foreach ($keep as $alias) {
                $uuids[] = $alias->getAttribute('uuid');
                $list->appendChild($out->importNode($alias, true));
            }
            $metaNode = self::copySection($cx, $ox, 'Policy/AddressMeta');
            if ($metaNode !== null) {
                foreach (iterator_to_array($ox->query('addresses/address', $metaNode)) as $meta) {
                    if (!in_array(self::text($ox, 'alias', $meta), $uuids, true)) {
                        $meta->parentNode->removeChild($meta);
                    }
                }
            }
        }

        /* the GUI certificate and the authorities that signed it */
        $refs = [];
        $certref = self::text($cx, '/opnsense/system/webgui/ssl-certref');
        foreach ($cx->query('/opnsense/cert') as $cert) {
            if ($certref !== '' && self::text($cx, 'refid', $cert) === $certref) {
                $root->appendChild($out->importNode($cert, true));
                $refs[] = self::text($cx, 'caref', $cert);
            }
        }
        $seen = [];
        while (!empty($refs)) {
            $ref = array_pop($refs);
            if ($ref === '' || isset($seen[$ref])) {
                continue;
            }
            $seen[$ref] = true;
            foreach ($cx->query('/opnsense/ca') as $ca) {
                if (self::text($cx, 'refid', $ca) === $ref) {
                    $root->appendChild($out->importNode($ca, true));
                    $refs[] = self::text($cx, 'caref', $ca);
                }
            }
        }

        /* DHCP of the factory configuration: only ranges inside the kept LAN network */
        $lanAddr = self::text($cx, '/opnsense/interfaces/lan/ipaddr');
        $lanBits = (int)self::text($cx, '/opnsense/interfaces/lan/subnet');
        foreach (iterator_to_array($ox->query('/opnsense/dnsmasq/dhcp_ranges')) as $range) {
            $start = self::text($ox, 'start_addr', $range);
            $end = self::text($ox, 'end_addr', $range);
            if (strpos($start, ':') !== false) {
                continue; /* IPv6: constructed from the LAN prefix */
            }
            if (!self::inNet($start, $lanAddr, $lanBits) || !self::inNet($end, $lanAddr, $lanBits)) {
                $range->parentNode->removeChild($range);
            }
        }

        return $out->saveXML();
    }

    /**
     * @return bool $addr is in the IPv4 network of $net / $bits
     */
    private static function inNet(string $addr, string $net, int $bits): bool
    {
        $a = ip2long($addr);
        $n = ip2long($net);
        if ($a === false || $n === false || $bits < 1 || $bits > 32) {
            return false;
        }
        $mask = $bits === 32 ? -1 : ~((1 << (32 - $bits)) - 1);
        return ($a & $mask) === ($n & $mask);
    }

    /**
     * @return array the tokens of a comma separated list without $drop
     */
    private static function without(string $list, array $drop): array
    {
        return array_values(array_filter(
            array_map('trim', explode(',', $list)),
            fn($t) => $t !== '' && !in_array($t, $drop, true)
        ));
    }

    /**
     * @return bool address object maintained by a feature that is reset (threat feeds, Geo Blocking)
     */
    private static function managedAlias(string $name): bool
    {
        return str_starts_with($name, 'pol_');
    }

    private static function text(\DOMXPath $x, string $query, ?\DOMNode $context = null): string
    {
        $node = $context === null ? $x->query($query)->item(0) : $x->query($query, $context)->item(0);
        return $node === null ? '' : trim($node->textContent);
    }

    /**
     * the element /opnsense/<path> of the output, created when missing
     */
    private static function ensurePath(\DOMXPath $ox, string $path): \DOMElement
    {
        $node = $ox->document->documentElement;
        foreach (explode('/', $path) as $name) {
            $child = null;
            foreach ($node->childNodes as $c) {
                if ($c instanceof \DOMElement && $c->nodeName === $name) {
                    $child = $c;
                    break;
                }
            }
            if ($child === null) {
                $child = $ox->document->createElement($name);
                $node->appendChild($child);
            }
            $node = $child;
        }
        return $node;
    }

    /**
     * every <name> child of $parent in the output replaced by the current ones (removed when there are none)
     */
    private static function replace(\DOMXPath $cx, \DOMXPath $ox, string $parent, string $name): void
    {
        $target = $ox->query($parent)->item(0);
        if ($target === null) {
            return;
        }
        foreach (iterator_to_array($ox->query($parent . '/' . $name)) as $node) {
            $target->removeChild($node);
        }
        foreach ($cx->query($parent . '/' . $name) as $node) {
            $target->appendChild($ox->document->importNode($node, true));
        }
    }

    /**
     * the section OPNsense/<path> of the output replaced by the current one
     * @return \DOMElement|null the copy, null when the current configuration has no such section
     */
    private static function copySection(\DOMXPath $cx, \DOMXPath $ox, string $path): ?\DOMElement
    {
        $src = $cx->query('/opnsense/OPNsense/' . $path)->item(0);
        foreach (iterator_to_array($ox->query('/opnsense/OPNsense/' . $path)) as $node) {
            $node->parentNode->removeChild($node);
        }
        if ($src === null) {
            return null;
        }
        $parts = explode('/', $path);
        array_pop($parts);
        $parent = self::ensurePath($ox, implode('/', array_merge(['OPNsense'], $parts)));
        $copy = $ox->document->importNode($src, true);
        $parent->appendChild($copy);
        return $copy;
    }

    /**
     * Reset everything: the reset script removes the configuration and restarts (in the background, so the request
     * can answer first).
     */
    public static function full(): void
    {
        (new Backend())->configdRun('policy_config factory_reset full', true);
    }

    /**
     * Reset but keep network access: write the new configuration as the only revision, then restart.
     * @return string|null error message, null when the restart was started
     */
    public static function keep(): ?string
    {
        $sample = @file_get_contents(self::samplePath());
        $current = @file_get_contents('/conf/config.xml');
        $data = is_string($sample) && is_string($current) ? self::keptConfig($current, $sample) : null;
        if ($data === null) {
            return gettext('The factory configuration could not be read.');
        }
        $tmp = tempnam('/var/lib/php/tmp', 'policyconfig-reset-');
        file_put_contents($tmp, $data);
        $cnf = Config::getInstance();
        $ok = $cnf->restoreBackup($tmp);
        @unlink($tmp);
        if (!$ok) {
            return gettext('The new configuration could not be loaded; nothing was changed.');
        }
        /* the revisions hold the former configuration: removed, the new one becomes the only revision */
        $backend = new Backend();
        $backend->configdRun('system flush config_history');
        $cnf->save(['description' => 'Factory reset, network access kept']);
        Backup::restored(true);
        $backend->configdRun('policy_config factory_reset keep', true);
        return null;
    }
}
