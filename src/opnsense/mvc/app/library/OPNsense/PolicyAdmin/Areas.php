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

namespace OPNsense\PolicyAdmin;

use OPNsense\Base\Menu\MenuSystem;
use OPNsense\Core\ACL;

/**
 * Admin profile areas (reference firewall "access permissions") and their stock ACL privileges.
 *
 * An area is one of our top level menu sections. Every stock privilege (ACL.xml of any module, plugins
 * included) is assigned to the area whose menu pages its patterns match, so a page belongs to the area it is
 * shown in; a stock page in "To Sort" belongs to the area of its original section (TOSORT_SECTIONS: System
 * pages to System, VPN pages to VPN, ...), Services and unknown sections stay in To Sort. Privileges
 * that match no menu page (API helpers, widgets) are assigned by the area named in front of their
 * description ("Network: ...") or by OVERRIDES; unknown ones fall into To Sort.
 *
 * Privileges that allow taking over the box (user management, root shell, configuration restore, ...) are in
 * no area: only super_admin (the stock "admins" group, page-all) has them.
 */
class Areas
{
    /* area id => [label, top level menu ids], in menu order */
    public const AREAS = [
        'dashboard' => ['Dashboard', ['Lobby']],
        /* WiFi Controller pages belong to the Network area (the reference firewall has a separate WiFi & Switch area) */
        'network' => ['Network', ['Network', 'WifiController']],
        'policy' => ['Policy & Objects', ['PolicyObjects']],
        'security' => ['Security Profiles', ['SecurityProfiles']],
        'vpn' => ['VPN', ['VPN']],
        'userauth' => ['User & Authentication', ['UserAuth']],
        'system' => ['System', ['System']],
        'logreport' => ['Log & Report', ['LogReport']],
        'tosort' => ['To Sort (stock pages)', ['ToSort']],
    ];

    /*
     * To Sort keeps the stock sections as sub groups (PolicyUi Menu.php); their pages belong to the area of the
     * section they came from, so System = None also hides the stock System pages there. Sections without a clear
     * area (Services: DHCP, DNS, IDS, ACME, ... mixed) stay in To Sort.
     */
    private const TOSORT_SECTIONS = [
        'Lobby' => 'dashboard',
        'NetworkOurs' => 'network',
        'Interfaces' => 'network',
        'Firewall' => 'policy',
        'VPN' => 'vpn',
        'System' => 'system',
        'SystemOurs' => 'system',
        'Reporting' => 'logreport',
    ];

    /* description prefixes of privileges without a menu page */
    private const PREFIXES = [
        'Dashboard:' => 'dashboard',
        'Lobby:' => 'dashboard',
        'Network:' => 'network',
        'Policy & Objects:' => 'policy',
        'Policy:' => 'policy',
        'Security Profiles:' => 'security',
        'User & Authentication:' => 'userauth',
        'VPN:' => 'vpn',
        'System:' => 'system',
        'Log & Report:' => 'logreport',
    ];

    /* explicit area of a privilege (wins over the menu) */
    private const OVERRIDES = [
        'page-policydashboard-admins' => 'dashboard',
        'page-policydashboard-security' => 'dashboard',
        'page-policylog-filters' => 'logreport',
        'page-diagnostics-haltsystem' => 'system',
        'page-diagnostics-rebootsystem' => 'system',
    ];

    /* every administrator: own password / user portal, the status notices of the top bar */
    public const ALWAYS = [
        'page-system-usermanager-passwordmg',
        'page-system-status',
        'page-policyadmin-self',
    ];

    /*
     * shared lookups of the object pickers and info cards (read only lists), granted with any area of
     * Network, Policy & Objects, Security Profiles or Log & Report; writable when Policy & Objects or
     * Security Profiles is Read-Write (the policy editor selects security profiles through them)
     */
    public const HELPERS = [
        'page-policy-references', 'page-policy-infocards', 'page-policy-isdb-picker', 'page-policy-threat-objects',
        'page-policy-appcontrol-list', 'page-policy-ips-list', 'page-policy-dns-recording',
        'page-policy-security-select', 'page-policy-search',
    ];
    private const HELPER_AREAS = ['network', 'policy', 'security', 'logreport'];
    private const HELPER_RW_AREAS = ['policy', 'security'];

    /* super_admin only: user / privilege management, root shell, configuration restore and similar */
    public const SUPER_ONLY = [
        'page-all',
        'user-config-readonly',
        'page-system-usermanager',
        'page-system-advanced-admin',
        'page-system-authservers',
        'page-policy-cli',
        'page-diagnostics-backup-restore',
        'page-diagnostics-configurationhistory',
        'page-policyconfig-backup',
        'page-policyconfig-revisions',
        'page-diagnostics-factorydefaults',
        'page-wizard-system',
        'page-xmlrpclibrary',
        'page-policyadmin-admins',
        'page-policyadmin-profiles',
    ];

    /* our own pages that every System reader may open (writes need super_admin, checked by the API) */
    private const SYSTEM_VIEW = ['page-policyadmin-admins', 'page-policyadmin-profiles'];

    private static ?array $map = null;

    /**
     * @return array privilege => area id, for every privilege that can be granted by a profile
     */
    public static function privilegeAreas(): array
    {
        if (self::$map !== null) {
            return self::$map;
        }
        $acl = new ACL();
        $privs = $acl->getPrivList();
        $urls = [];
        try {
            self::menuUrls((new MenuSystem())->getItems(''), null, $urls);
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, 'policyadmin: menu not available for the area mapping: ' . $e->getMessage());
        }
        $sectionArea = [];
        foreach (self::AREAS as $area => [, $sections]) {
            foreach ($sections as $section) {
                $sectionArea[$section] = $area;
            }
        }
        foreach (self::TOSORT_SECTIONS as $sub => $area) {
            $sectionArea['ToSort/' . $sub] = $area;
        }
        $sectionArea['ToSort/*'] = 'tosort';
        $map = [];
        foreach ($privs as $key => $priv) {
            if (in_array($key, self::SUPER_ONLY) || in_array($key, self::ALWAYS) || in_array($key, self::HELPERS)) {
                continue;
            }
            if (isset(self::OVERRIDES[$key])) {
                $map[$key] = self::OVERRIDES[$key];
                continue;
            }
            $hits = [];
            foreach ($priv['match'] ?? [] as $pattern) {
                foreach ($urls as [$section, $url]) {
                    if (isset($sectionArea[$section]) && $acl->urlMatch($url, $pattern)) {
                        /* our own sections outweigh the stock pages in To Sort (e.g. Authentication Test) */
                        $weight = str_starts_with($section, 'ToSort') ? 1 : 2;
                        $hits[$sectionArea[$section]] = ($hits[$sectionArea[$section]] ?? 0) + $weight;
                    }
                }
            }
            /* a monitor page on the dashboard shares the privilege of its configuration page: the latter decides */
            if (count($hits) > 1) {
                unset($hits['dashboard']);
            }
            if (!empty($hits)) {
                arsort($hits);
                $map[$key] = array_key_first($hits);
                continue;
            }
            $name = (string)($priv['name'] ?? '');
            $area = 'tosort';
            foreach (self::PREFIXES as $prefix => $candidate) {
                if (str_starts_with($name, $prefix)) {
                    $area = $candidate;
                    break;
                }
            }
            $map[$key] = $area;
        }
        foreach (self::SYSTEM_VIEW as $key) {
            if (isset($privs[$key])) {
                $map[$key] = 'system';
            }
        }
        return self::$map = $map;
    }

    private static function menuUrls(array $items, ?string $section, array &$urls): void
    {
        foreach ($items as $item) {
            /* top level id; inside To Sort "ToSort/<stock section id>" (TOSORT_SECTIONS) */
            $top = $section === null ? $item->Id : ($section === 'ToSort' ? 'ToSort/' . $item->Id : $section);
            if ($section === 'ToSort' && !isset(self::TOSORT_SECTIONS[$item->Id])) {
                $top = 'ToSort/*';
            }
            if (!empty($item->Url)) {
                $urls[] = [$top, $item->Url];
            }
            if (!empty($item->Children)) {
                self::menuUrls($item->Children, $top, $urls);
            }
        }
    }

    /**
     * stock privileges of a profile
     * @param array $levels area id => none | read | rw
     * @return array ['rw' => [privileges], 'read' => [privileges]]
     */
    public static function derive(array $levels): array
    {
        $rw = [];
        $read = [];
        foreach (self::privilegeAreas() as $priv => $area) {
            $level = $levels[$area] ?? 'none';
            if ($level === 'rw' && !in_array($priv, self::SYSTEM_VIEW)) {
                $rw[] = $priv;
            } elseif ($level === 'rw' || $level === 'read') {
                $read[] = $priv;
            }
        }
        $any = false;
        $helperRw = false;
        foreach (self::HELPER_AREAS as $area) {
            $any = $any || in_array($levels[$area] ?? 'none', ['read', 'rw']);
        }
        foreach (self::HELPER_RW_AREAS as $area) {
            $helperRw = $helperRw || ($levels[$area] ?? 'none') === 'rw';
        }
        if ($any) {
            if ($helperRw) {
                $rw = array_merge($rw, self::HELPERS);
            } else {
                $read = array_merge($read, self::HELPERS);
            }
        }
        $read = array_merge($read, self::ALWAYS);
        sort($rw);
        sort($read);
        return ['rw' => array_values(array_unique($rw)), 'read' => array_values(array_diff(array_unique($read), $rw))];
    }

    /**
     * @return array area id => list of [privilege, description], for the profile editor and the documentation
     */
    public static function describe(): array
    {
        $privs = (new ACL())->getPrivList();
        $result = array_fill_keys(array_keys(self::AREAS), []);
        foreach (self::privilegeAreas() as $priv => $area) {
            $result[$area][] = [$priv, (string)($privs[$priv]['name'] ?? $priv)];
        }
        foreach ($result as &$list) {
            usort($list, fn($a, $b) => strcasecmp($a[1], $b[1]));
        }
        return $result;
    }
}
