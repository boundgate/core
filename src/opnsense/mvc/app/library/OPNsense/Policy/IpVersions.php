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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * IP versions of the firewall (System > Settings): IPv4 + IPv6 (default), IPv6 only or IPv4 only, see
 * boundgate/docs-internal/ip-versions-design.md.
 *
 * Stored in the stock interface settings (OPNsense.Interfaces.settings): disableipv6 is the stock "Allow IPv6"
 * (inverted, read by is_ipv6_allowed()), disableipv4 its IPv4 counterpart (is_ipv4_allowed()), ipversions_keep the
 * interfaces that keep the disabled family for the firewall's own traffic (management, NAT64 uplink, resolver).
 * Both default to "on", so configurations without the fields run dual stack.
 *
 * The disabled family is dropped by the anchor "ospolicy_family" (anchorRules(), loaded by policy_firewall_family()
 * in plugins.inc.d/policy.inc at the head of the filter ruleset), not configured on the interfaces
 * (interface_configure()), not served by DHCP / router advertisements (PolicyNet\DhcpSync) and left out of the
 * IPsec configuration (PolicyVpn\SwanctlConfig). Objects of the family stay in the configuration.
 * @package OPNsense\Policy
 */
class IpVersions
{
    const ANCHOR = 'ospolicy_family';
    const LABEL_PREFIX = 'ospolicy:family:';
    const FAMILIES = ['inet', 'inet6'];
    /* mode => [inet on, inet6 on] */
    const MODES = ['dual' => [true, true], 'ipv6' => [false, true], 'ipv4' => [true, false]];
    /* unassigned tunnel devices / interface groups, dropped like non-kept interfaces when interfaces are kept */
    const TUNNEL_GROUPS = ['enc0', 'openvpn', 'wireguard'];

    /**
     * @param object|null $cfg configuration root (SimpleXML), default the running configuration
     * @return array ['inet' => bool, 'inet6' => bool, 'keep' => [interface keys]]
     */
    public static function settings($cfg = null): array
    {
        $cfg = $cfg ?? Config::getInstance()->object();
        $node = $cfg->OPNsense->Interfaces->settings ?? null;
        $keep = $node !== null ? array_values(array_filter(array_map('trim', explode(',', (string)$node->ipversions_keep)))) : [];
        return [
            'inet' => $node === null || empty((string)$node->disableipv4),
            'inet6' => $node === null || empty((string)$node->disableipv6),
            'keep' => $keep,
        ];
    }

    /**
     * @param array|null $s settings()
     * @return string dual | ipv6 (IPv6 only) | ipv4 (IPv4 only)
     */
    public static function mode(?array $s = null): string
    {
        $s = $s ?? self::settings();
        if ($s['inet'] && !$s['inet6']) {
            return 'ipv4';
        } elseif (!$s['inet'] && $s['inet6']) {
            return 'ipv6';
        }
        return 'dual';
    }

    /**
     * @param string $mode dual | ipv6 | ipv4
     * @param array $keep interface keys
     * @return array settings() shape
     */
    public static function fromMode(string $mode, array $keep = []): array
    {
        [$v4, $v6] = self::MODES[$mode] ?? self::MODES['dual'];
        return ['inet' => $v4, 'inet6' => $v6, 'keep' => $mode === 'dual' ? [] : array_values(array_unique($keep))];
    }

    /**
     * @return string|null the disabled family (inet / inet6), null in dual mode
     */
    public static function offFamily(?array $s = null): ?string
    {
        $s = $s ?? self::settings();
        foreach (self::FAMILIES as $family) {
            if (!$s[$family]) {
                return $family;
            }
        }
        return null;
    }

    /**
     * @param string $family inet / inet6
     * @param string|null $ifkey interface: a kept interface still counts as enabled
     * @param array|null $s settings()
     */
    public static function enabled(string $family, ?string $ifkey = null, ?array $s = null): bool
    {
        $s = $s ?? self::settings();
        return !empty($s[$family]) || $ifkey === 'lo0' || ($ifkey !== null && in_array($ifkey, $s['keep'], true));
    }

    /**
     * @return string IPv4 / IPv6 for messages
     */
    public static function familyName(string $family): string
    {
        return $family === 'inet6' ? 'IPv6' : 'IPv4';
    }

    /**
     * @param string $value address, network, range ("a-b") or anything else
     * @return string|null inet / inet6, null when no IP value
     */
    public static function familyOf(string $value): ?string
    {
        $value = trim(ltrim(trim($value), '!'));
        $first = trim(explode('/', explode('-', $value)[0])[0]);
        if (filter_var($first, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return 'inet6';
        }
        if (filter_var($first, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return 'inet';
        }
        return null;
    }

    /**
     * Validation of a NEW object (address object, virtual IP, IP pool): entries of a disabled family are refused.
     * Existing objects are not checked (they stay as they are and work again when the family is turned on).
     * @param array $values entries (addresses, networks, ranges; other values are ignored)
     * @param array|null $s settings()
     * @return string|null message
     */
    public static function newObjectError(array $values, ?array $s = null): ?string
    {
        $s = $s ?? self::settings();
        foreach ($values as $value) {
            foreach (preg_split('/[\s,\n]+/', (string)$value) as $item) {
                $family = $item !== '' ? self::familyOf($item) : null;
                if ($family !== null && !$s[$family]) {
                    return sprintf(
                        gettext('%s is turned off (System > Settings, IP versions): %s can not be used in new objects.'),
                        self::familyName($family),
                        $item
                    );
                }
            }
        }
        return null;
    }

    /**
     * pf rules of the anchor "ospolicy_family" (empty in dual mode: the anchor is not referenced at all).
     * No kept interface: the family is dropped in and out everywhere (lo0 is skipped by pf).
     * Kept interfaces: the family is dropped in and out on every other interface (assigned devices and the tunnel
     * groups), and forwarded traffic of the family ("received-on any") is dropped wherever it leaves; on a kept
     * interface traffic to the firewall goes on to Local-In / the stock rules and the firewall's own traffic leaves.
     * NAT64 translations (pf af-to) leave without an outbound ruleset pass, their replies match the state.
     * @param array $s settings()
     * @param array $ifmap interface key => ['if' => device, ...]
     * @param bool $log log the dropped packets (stock "Log packets blocked by the default rule")
     * @return array rules
     */
    public static function anchorRules(array $s, array $ifmap, bool $log = true): array
    {
        $family = self::offFamily($s);
        if ($family === null) {
            return [];
        }
        $lg = $log ? ' log' : '';
        $label = fn($what) => sprintf('label "%s%s%s"', self::LABEL_PREFIX, $family, $what !== '' ? ':' . $what : '');
        $lines = [sprintf('# IP versions: %s is turned off (System > Settings), see \\OPNsense\\Policy\\IpVersions', self::familyName($family))];
        $kept = [];
        $others = [];
        foreach ($ifmap as $ifkey => $ifcfg) {
            $device = is_array($ifcfg) ? (string)($ifcfg['if'] ?? '') : '';
            if ($device === '' || $ifkey === 'lo0' || $device === 'lo0' || !preg_match('/^[A-Za-z0-9_.-]{1,32}$/', $device)) {
                continue;
            }
            if (in_array((string)$ifkey, $s['keep'], true)) {
                $kept[$device] = (string)$ifkey;
            } else {
                $others[$device] = (string)$ifkey;
            }
        }
        if (empty($kept)) {
            $lines[] = sprintf('block drop in%s quick %s all %s', $lg, $family, $label(''));
            $lines[] = sprintf('block drop out%s quick %s all %s', $lg, $family, $label(''));
            return $lines;
        }
        $lines[] = '# kept for the firewall itself: ' . implode(', ', array_map(fn($d) => "{$kept[$d]} ({$d})", array_keys($kept)));
        foreach (self::TUNNEL_GROUPS as $group) {
            if (!isset($kept[$group]) && !isset($others[$group])) {
                $others[$group] = $group;
            }
        }
        foreach (array_keys($others) as $device) {
            $lines[] = sprintf('block drop in%s quick on %s %s all %s', $lg, $device, $family, $label(''));
            $lines[] = sprintf('block drop out%s quick on %s %s all %s', $lg, $device, $family, $label(''));
        }
        /* never forwarded, also between two kept interfaces */
        $lines[] = sprintf('block drop out%s quick %s all received-on any %s', $lg, $family, $label('fwd'));
        return $lines;
    }

    /**
     * Interfaces that are manageable (administrative access over a family that is enabled or kept there and an
     * address of that family configured) under settings $s.
     * @param array $s settings()
     * @param array $access PolicyNet accessMap(): ifkey => [admin_access, admin_access6]
     * @param array $configured ifkey => ['inet' => bool, 'inet6' => bool] address of the family configured
     * @return array interface keys
     */
    public static function manageable(array $s, array $access, array $configured): array
    {
        $result = [];
        foreach ($access as $ifkey => $entry) {
            foreach (['inet' => 'admin_access', 'inet6' => 'admin_access6'] as $family => $field) {
                if (!empty($entry[$field]) && !empty($configured[$ifkey][$family]) && self::enabled($family, (string)$ifkey, $s)) {
                    $result[] = (string)$ifkey;
                    break;
                }
            }
        }
        return $result;
    }

    /**
     * Lockout and consistency check of a change from $old to $new.
     * @param array $old settings() now
     * @param array $new settings() wanted
     * @param array|null $session ManagementListen::session() of the request (null: local / unknown)
     * @param array $access PolicyNet accessMap()
     * @param array $configured ifkey => ['inet' => bool, 'inet6' => bool]
     * @param array $names ifkey => display name
     * @return array messages (empty: allowed)
     */
    public static function guard(array $old, array $new, ?array $session, array $access, array $configured, array $names = []): array
    {
        $errors = [];
        if (!$new['inet'] && !$new['inet6']) {
            return [gettext('IPv4 and IPv6 can not both be turned off.')];
        }
        $name = fn($ifkey) => $names[$ifkey] ?? strtoupper((string)$ifkey);
        foreach ($new['keep'] as $ifkey) {
            if (!isset($configured[$ifkey])) {
                $errors[] = sprintf(gettext('Unknown interface %s.'), $ifkey);
            }
        }
        if ($session !== null) {
            $family = str_contains((string)$session['server'], ':') ? 'inet6' : 'inet';
            $ifkey = (string)($session['interface'] ?? '');
            if (self::enabled($family, $ifkey, $old) && !self::enabled($family, $ifkey, $new)) {
                $errors[] = sprintf(
                    gettext('Your session (%s to %s on %s) uses %s: turning it off would end it. Connect over the other IP version first, or keep %s for the firewall itself on %s.'),
                    $session['client'],
                    $session['server'],
                    $name($ifkey),
                    self::familyName($family),
                    self::familyName($family),
                    $name($ifkey)
                );
            }
        }
        $before = self::manageable($old, $access, $configured);
        $after = self::manageable($new, $access, $configured);
        foreach (array_diff($before, $after) as $ifkey) {
            $errors[] = sprintf(
                gettext('%s would have no administrative access left: its administrative access uses only the IP version that is turned off. Keep it for the firewall itself or allow access over the other version first (Network > Interfaces).'),
                $name($ifkey)
            );
        }
        return $errors;
    }

    /**
     * @return array ifkey => ['inet' => bool, 'inet6' => bool] (an address mode of the family is configured)
     */
    public static function configuredFamilies(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            $result[$ifkey] = [
                'inet' => !in_array((string)$node->ipaddr, ['', 'none'], true),
                'inet6' => !in_array((string)$node->ipaddrv6, ['', 'none'], true),
            ];
        }
        return $result;
    }

    /**
     * Write the settings into the interface settings model (configuration not saved).
     * @param array $s settings()
     */
    public static function write(array $s): void
    {
        $mdl = new \OPNsense\Interfaces\Settings();
        $mdl->disableipv6 = $s['inet6'] ? '0' : '1';
        $mdl->disableipv4 = $s['inet'] ? '0' : '1';
        $mdl->ipversions_keep = implode(',', $s['keep']);
        $mdl->serializeToConfig(false, true);
    }

    /**
     * State for the pages (window.OSPolicyIpVersions)
     * @return array
     */
    public static function client(): array
    {
        try {
            $s = self::settings();
        } catch (\Throwable $e) {
            $s = ['inet' => true, 'inet6' => true, 'keep' => []];
        }
        return ['inet' => $s['inet'], 'inet6' => $s['inet6'], 'mode' => self::mode($s)];
    }

    /**
     * Apply a change of the IP versions (the new settings are saved already). Turning a family off: firewall
     * first, then interfaces, routes, DHCP / DNS; turning it on: interfaces, routes, DHCP / DNS, firewall.
     * Only interfaces where the family is configured and its state changes are reconfigured.
     * @param array $old settings() before
     * @param array $new settings() now
     * @return array actions run
     */
    public static function apply(array $old, array $new): array
    {
        $backend = new Backend();
        $ran = [];
        $run = function (string $action) use ($backend, &$ran) {
            $backend->configdRun($action);
            $ran[] = $action;
        };
        $reconfigure = [];
        foreach (self::configuredFamilies() as $ifkey => $families) {
            $node = Config::getInstance()->object()->interfaces->$ifkey;
            /* the loopback keeps both versions (is_ipv4_allowed() / is_ipv6_allowed()) */
            if ($ifkey === 'lo0' || empty((string)$node->enable)) {
                continue;
            }
            foreach (self::FAMILIES as $family) {
                if ($families[$family] && self::enabled($family, $ifkey, $old) !== self::enabled($family, $ifkey, $new)) {
                    $reconfigure[] = $ifkey;
                    break;
                }
            }
        }
        $off = false;
        foreach (self::FAMILIES as $family) {
            foreach (array_keys(self::configuredFamilies()) as $ifkey) {
                if (self::enabled($family, $ifkey, $old) && !self::enabled($family, $ifkey, $new)) {
                    $off = true;
                }
            }
        }
        if ($off) {
            $run('filter reload');
        }
        foreach ($reconfigure as $ifkey) {
            if (preg_match('/^[a-z0-9_]+$/i', $ifkey)) {
                $run('interface reconfigure ' . $ifkey);
            }
        }
        if (!empty($reconfigure)) {
            $run('interface routes configure');
        }
        /* DHCP / DHCPv6 / RA without the family, DNS64 and Unbound (do-ip6) */
        if (class_exists('OPNsense\\PolicyNet\\DhcpSync')) {
            $res = \OPNsense\PolicyNet\DhcpSync::apply();
            $ran[] = 'dhcp/dns: ' . ($res['status'] ?? 'failed');
        } else {
            $run('unbound restart');
        }
        /* IPsec: pools and traffic selectors of the family (PolicyVpn\SwanctlConfig) */
        if (class_exists('OPNsense\\PolicyVpn\\Apply') && is_file(\OPNsense\PolicyVpn\SwanctlConfig::FILE)) {
            $res = \OPNsense\PolicyVpn\Apply::run();
            $ran[] = 'ipsec: ' . (!empty($res['applied']) ? 'applied' : 'failed');
        }
        $run('filter reload');
        return $ran;
    }
}
