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

namespace OPNsense\PolicyUi\Menu;

use OPNsense\Base\Menu\MenuContainer;
use OPNsense\Base\Menu\MenuSystem;
use OPNsense\Core\AppConfig;
use ReflectionClass;

/**
 * "To Sort" section: every menu entry that is not one of our reworked pages (or a stock page we
 * placed on purpose) moves to ToSort.<original section>, so the main menu only shows the
 * reference firewall sections and the rest is a visible to-do list.
 *
 * Runs at request time on the merged menu (all Menu.xml files plus the dynamic entries of the
 * other Menu.php collectors, e.g. one node per assigned interface), so pages of plugins installed
 * later land in To Sort without any rendering step. A moved entry is copied with its whole
 * subtree (hidden sub page nodes with url patterns included, they keep the page highlighting and
 * breadcrumbs of edit pages), the original gets visibility "delete". The stock sidebar renders
 * three levels (section, group, page): deeper stock levels are flattened into the page name
 * ("NAT: One-to-One NAT"), in their original order.
 */
class Menu extends MenuContainer
{
    private const SECTION = 'ToSort';

    /* top level sections that are ours as a whole (nothing moves, except TO_PLACE) */
    private const OURS = ['Favorites', 'Network', 'WifiController', 'PolicyObjects', 'SecurityProfiles', 'UserAuth', 'LogReport', 'ToSort'];

    /* top level sections we share with stock pages: only our pages and KEEP stay */
    private const MIXED = ['Lobby', 'VPN', 'System'];

    /* stock pages placed on purpose (the reference firewall has them in the same section) */
    private const KEEP = [
        'Lobby.Dashboard',
        /* System.Settings.* moved to To Sort: our System > Settings page replaces General / Administration */
        /* System.Firmware moved to To Sort: System > Firmware & Updates (PolicyUpdates) replaces it */
        /* System.HighAvailability: System > High Availability (PolicyHa) replaces it, marked "(replaced)" */
        /* System.Trust: merged into System > Certificates (PolicyCert), removed from the menu in Menu.xml */
    ];

    /* our own pages that wait for their final place: listed as "<section> (ours, to place)" */
    private const TO_PLACE = [
        'System.CliConsole',    /* the >_ button of the top bar, the link proves the privilege */
    ];

    /* our page urls */
    private const OURS_URL = '#^/ui/policy#';

    /* groups a policy page replaces (always marked),
       marked "(replaced)" in To Sort; urls: url prefixes below the listed sections */
    private const REPLACED = [
        'firewall_rules' => ['paths' => ['Firewall.Rule', 'Firewall.Rules']],
        'source_nat' => ['paths' => ['Firewall.NAT.SourceNat', 'Firewall.NAT.Outbound']],
        'dnat_alias_duplicates' => ['paths' => ['Firewall.NAT.DNat', 'Firewall.Aliases']],
        'interfaces' => [
            'paths' => [
                'Interfaces.Assignments', 'Interfaces.Overview', 'Interfaces.Devices.Bridge',
                'Interfaces.Devices.LAGG', 'Interfaces.Devices.Loopback', 'Interfaces.Devices.VLAN',
            ],
            'urls' => ['Interfaces' => '/interfaces.php?if='],
        ],
        'dhcp_dns' => ['paths' => ['Services.Unbound', 'Services.Dnsmasq', 'Services.KeaDHCP', 'Services.RouterAdv']],
        'live_log' => ['paths' => ['Firewall.LogFiles.Live']],
        /* User & Authentication > LDAP Servers / RADIUS Servers (the same stock records) */
        'auth_servers' => ['paths' => ['System.Access.Servers']],
        /* System > Administrators / Admin Profiles, User & Authentication > User Definition / User Groups; kept in
           To Sort for OpenVPN per-user certificates and stock group enforcement (see RETIRED_PATHS) */
        'stock_access' => ['paths' => ['System.Access.Users', 'System.Access.Groups', 'System.Access.Privileges']],
        /* Policy & Objects > Traffic Shaping (pf dummynet; the stock ipfw shaper does not see SD-WAN steered packets) */
        'traffic_shaper' => ['paths' => ['Firewall.Shaper']],
        'routes' => ['paths' => ['System.Routes.Configuration']],
        /* System > Certificates (module PolicyCert); the section is removed from the menu (Menu.xml), listed in
           case a plugin adds a page below it again */
        'trust' => ['paths' => ['System.Trust']],
        /* Policy & Objects > Virtual Servers / Health Check, Dashboard > Load Balance Monitor (module PolicyLb, os-haproxy) */
        'load_balancer' => ['paths' => ['Services.HAProxy']],
        /* System > High Availability (module PolicyHa: cluster with heartbeat, config and session sync) */
        'high_availability' => ['paths' => ['System.HighAvailability']],
        /* System > SNMP (module PolicySnmp, os-net-snmp) */
        'snmp' => ['paths' => ['Services.Net-SNMP']],
        /* Network > Diagnostics (capture, debug flow, ping / traceroute / DNS, route lookup, sessions) */
        'diagnostics' => [
            'paths' => [
                'Interfaces.Diagnostics.PacketCapture', 'Interfaces.Diagnostics.Ping', 'Interfaces.Diagnostics.Traceroute',
                'Interfaces.Diagnostics.DNSLookup', 'Firewall.Diagnostics.States', 'Firewall.Diagnostics.Sessions',
                'Firewall.Diagnostics.Statistics', 'System.Routes.Status',
            ],
        ],
    ];

    /* sidebar groups per section (entry ids in menu order), a divider is drawn between groups;
       follows the reference firewall's grouping, our extra entries join the closest group */
    private const SEPARATOR_GROUPS = [
        'Lobby' => [
            /* system / users and devices / network / VPN (user decision 2026-11-30) */
            ['Dashboard', 'SecurityDashboard'],
            ['UserMonitor', 'AssetIdentityCenter'],
            ['DhcpMonitor', 'RoutingMonitor', 'TrafficShapingMonitor', 'LoadBalanceMonitor', 'WifiClients'],
            ['IpsecMonitor', 'OpenVpnMonitor', 'WireGuardMonitor', 'VpnLocationMap'],
        ],
        'Network' => [
            ['Interfaces', 'DNS', 'DNSServers'],
            ['SDWAN'],
            ['StaticRoutes', 'PolicyRoutes'],
            ['Diagnostics'],
        ],
        'PolicyObjects' => [
            ['FirewallPolicy', 'CentralSnat', 'LocalIn'],
            ['Addresses', 'InternetServiceDatabase', 'ThreatFeeds', 'Services', 'VirtualIPs', 'IPPools'],
            ['TrafficShaping'],
            ['VirtualServers', 'HealthCheck'],
        ],
        'SecurityProfiles' => [
            ['Overview'],
            [
                'AntiVirus', 'WebFilter', 'DnsFilter', 'ApplicationControl', 'IntrusionPrevention', 'FileFilter',
                'SslInspection', 'CertificateInspection',
            ],
            ['ApplicationSignatures'],
            ['Diagnostics'],
        ],
        'UserAuth' => [
            ['Users', 'Groups', 'Guests'],
            ['LdapServers', 'RadiusServers', 'AuthSettings'],
        ],
        'System' => [
            ['Administrators', 'AdminProfiles', 'SystemUpdates', 'SettingsPage'],
            ['HA', 'SNMP'],
            ['Certificates'],
        ],
        'LogReport' => [
            ['ForwardTraffic', 'LocalTraffic'],
            ['Events'],
            ['Security'],
            ['TopViews'],
            ['Settings'],
        ],
    ];

    /* removed from the menu while the stock user / group / privilege pages are retired
       (PolicyAdmin\Access::RETIRE_STOCK_ACCESS) */
    private const RETIRED_PATHS = ['System.Access.Users', 'System.Access.Groups', 'System.Access.Privileges'];

    /* stock plugin pages replaced by a setting of ours, removed from the menu: the QEMU guest agent plugin
       (os-qemu-guest-agent; System > Settings, Hypervisor guest agent starts the agents; os-vmware has no page) */
    private const HIDDEN_PATHS = ['Services.QemuGuestAgent'];

    private MenuSystem $menu;

    /** @var array groups: key => [name, icon, order, entries: [[name, node, replaced]]] */
    private array $groups = [];

    /** @var string[] dotted paths of the nodes to hide */
    private array $hide = [];

    /** @var array urls of the entries that stay in our sections */
    private array $keptUrls = [];

    private array $replacedPaths = [];
    private array $replacedUrls = [];

    public function __construct(MenuSystem $menusystem)
    {
        parent::__construct($menusystem);
        $this->menu = $menusystem;
    }

    public function collect()
    {
        $target = $this->menu->getItem(self::SECTION);
        if ($target === null) {
            return;
        }
        $this->runLaterCollectors();
        $this->loadReplaced();
        foreach (self::HIDDEN_PATHS as $path) {
            $this->menu->getItem($path)?->setVisibility('delete');
        }
        if (class_exists('OPNsense\\PolicyAdmin\\Access') && \OPNsense\PolicyAdmin\Access::RETIRE_STOCK_ACCESS) {
            foreach (self::RETIRED_PATHS as $path) {
                $this->menu->getItem($path)?->setVisibility('delete');
            }
        }

        /* snapshot of the merged tree (visible and hidden nodes, sorted), no selection yet */
        foreach ($this->menu->getItems('') as $top) {
            $id = $top->Id;
            if ($id == self::SECTION) {
                continue;
            }
            $mode = in_array($id, self::OURS) ? 'ours' : (in_array($id, self::MIXED) ? 'mixed' : 'stock');
            $this->walk($top, [$id], [], $mode, $top);
        }

        /* hide first (findNodeByPath only sees visible nodes, the deepest paths go first) */
        $this->hide = array_unique($this->hide);
        usort($this->hide, fn($a, $b) => substr_count($b, '.') <=> substr_count($a, '.'));
        foreach ($this->hide as $path) {
            $this->menu->getItem($path)?->setVisibility('delete');
        }

        $count = 0;
        foreach ($this->groups as $key => $group) {
            $entries = array_filter($group['entries'], fn($e) => $e[1]->Url == '' || !isset($this->keptUrls[$e[1]->Url]));
            if (empty($entries)) {
                continue;
            }
            $node = $target->append($key, [
                'fixedname' => $group['name'],
                'cssclass' => $group['icon'],
                'order' => $group['order'],
            ]);
            $seq = 0;
            foreach ($entries as $entry) {
                [$name, $src, $replaced] = $entry;
                $seq += 10;
                $this->copy($node, 'e' . $seq . '_' . $src->Id, $src, [
                    'fixedname' => $replaced ? sprintf(gettext('%s (replaced)'), $name) : $name,
                    'order' => $seq,
                ]);
                $count++;
            }
        }
        /* To Sort is shown on developer firewalls only (system.developer, scripts/firmware/developer.sh);
           its pages stay reachable by their address */
        if ($count == 0 || !self::developer()) {
            $target->setVisibility('delete');
        }
        $this->markGroups();
    }

    /** the hidden developer flag <system><developer>1</developer></system> */
    private static function developer(): bool
    {
        return (string)(\OPNsense\Core\Config::getInstance()->object()->system->developer ?? '') === '1';
    }

    /**
     * Sidebar dividers like the reference firewall: every listed entry gets the link class
     * "osp-g<group index mod 3>", the theme draws a line where two adjacent rendered entries carry
     * different classes. Done in CSS on the rendered links, so entries hidden by ACL or NAT mode
     * never leave a divider behind; unlisted entries (plugins added later) get none.
     */
    private function markGroups()
    {
        foreach (self::SEPARATOR_GROUPS as $section => $groups) {
            foreach ($groups as $idx => $ids) {
                foreach ($ids as $id) {
                    $this->menu->getItem($section . '.' . $id)?->setLinkClass('osp-g' . ($idx % 3));
                }
            }
        }
    }

    /**
     * classify a node and its subtree
     * @return bool something of this node stays in place
     */
    private function walk($node, array $path, array $names, string $mode, $section): bool
    {
        $dotted = implode('.', $path);
        $depth = count($path);

        if ($depth > 1) {
            if ($this->inList($dotted, self::TO_PLACE)) {
                $this->move($node, $path, $names, $section, true);
                return false;
            }
            $keep = $mode == 'ours' || $this->inList($dotted, self::KEEP) ||
                ($node->Url != '' && preg_match(self::OURS_URL, $node->Url));
            if ($node->Url != '' || empty($node->Children)) {
                if ($keep) {
                    $this->keepUrls($node);
                    return true;
                }
                if ($mode == 'stock') {
                    return false;   /* the section moves as a whole */
                }
                $this->move($node, $path, $names, $section, false);
                return false;
            }
            if ($keep && $mode != 'ours') {
                $this->keepUrls($node);
                return true;
            }
        } elseif ($mode == 'stock') {
            /* whole stock section: copy its pages, hide the section */
            foreach ($node->Children as $child) {
                $this->move($child, [$path[0], $child->Id], [], $section, false);
            }
            if ($node->Url != '') {
                $this->move($node, $path, [], $section, false);
            }
            $this->hide[] = $dotted;
            return false;
        }

        /* container: recurse, hide it when nothing stays */
        $stays = false;
        foreach ($node->Children as $child) {
            $childNames = $depth > 1 ? array_merge($names, [$node->VisibleName]) : $names;
            $stays = $this->walk($child, array_merge($path, [$child->Id]), $childNames, $mode, $section) || $stays;
        }
        if (!$stays && $depth > 0) {
            $this->hide[] = $dotted;
        }
        return $stays;
    }

    /**
     * queue a node (with its subtree) for To Sort, flatten containers into "Group: Page" names
     */
    private function move($node, array $path, array $names, $section, bool $ours)
    {
        if ($node->Url == '' && !empty($node->Children)) {
            foreach ($node->Children as $child) {
                $this->move($child, array_merge($path, [$child->Id]), array_merge($names, [$node->VisibleName]), $section, $ours);
            }
        } else {
            $key = $section->Id . ($ours ? 'Ours' : '');
            if (!isset($this->groups[$key])) {
                $this->groups[$key] = [
                    'name' => $ours ? sprintf(gettext('%s (ours, to place)'), $section->VisibleName) : $section->VisibleName,
                    'icon' => $section->CssClass,
                    'order' => (int)$section->Order,
                    'entries' => [],
                ];
            }
            $this->groups[$key]['entries'][] = [
                implode(': ', array_merge($names, [$node->VisibleName])),
                $node,
                !$ours && $this->isReplaced(implode('.', $path), $node->Url),
            ];
        }
        $this->hide[] = implode('.', $path);
    }

    /**
     * copy a snapshot node with its subtree below $parent
     */
    private function copy($parent, string $id, $src, array $override = [])
    {
        $item = $parent->append($id, array_merge([
            'fixedname' => $src->VisibleName,
            'url' => $src->Url,
            'cssclass' => $src->CssClass,
            'visibility' => $src->Visibility,
            'isexternal' => $src->IsExternal,
            'order' => $src->Order,
        ], $override));
        foreach ($src->Children as $child) {
            $this->copy($item, $child->Id, $child);
        }
    }

    private function keepUrls($node)
    {
        if ($node->Url != '') {
            $this->keptUrls[$node->Url] = true;
        }
        foreach ($node->Children as $child) {
            $this->keepUrls($child);
        }
    }

    /* path equals or lies below one of the listed paths (ids compare case-insensitive) */
    private function inList(string $path, array $list): bool
    {
        foreach ($list as $item) {
            if (!strcasecmp($path, $item) || !strncasecmp($path, $item . '.', strlen($item) + 1)) {
                return true;
            }
        }
        return false;
    }

    private function loadReplaced()
    {
        /* always on: stock pages a policy page replaces are marked "(replaced)" in To Sort (no settings page) */
        foreach (self::REPLACED as $spec) {
            $this->replacedPaths = array_merge($this->replacedPaths, $spec['paths']);
            foreach ($spec['urls'] ?? [] as $section => $prefix) {
                $this->replacedUrls[] = [$section, $prefix];
            }
        }
    }

    private function isReplaced(string $path, string $url): bool
    {
        if ($this->inList($path, $this->replacedPaths)) {
            return true;
        }
        foreach ($this->replacedUrls as [$section, $prefix]) {
            if ($this->inList($path, [$section]) && str_starts_with($url, $prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * MenuSystem runs the collectors in directory order. Collectors after this one would add
     * their entries to sections that are moved by then, run them first so their entries are
     * part of the snapshot. Their second run (by MenuSystem) only reaches the hidden originals:
     * appendItem() skips hidden paths and reuses existing nodes by id.
     */
    private function runLaterCollectors()
    {
        $dirs = (new AppConfig())->application->modelsDir ?? [];
        if (!is_array($dirs) && !is_object($dirs)) {
            $dirs = [$dirs];
        }
        $after = false;
        foreach ($dirs as $modelDir) {
            foreach (glob(preg_replace('#/+#', '/', "{$modelDir}/*")) as $vendor) {
                foreach (glob($vendor . '/*') as $module) {
                    if (!is_file($module . '/Menu/Menu.php')) {
                        continue;
                    }
                    $classname = str_replace('/', '\\', substr($module . '/Menu/', strlen($modelDir))) . 'Menu';
                    $classname = ltrim($classname, '\\');
                    if ($classname == ltrim(static::class, '\\')) {
                        $after = true;
                        continue;
                    }
                    if (!$after) {
                        continue;
                    }
                    try {
                        $cls = new ReflectionClass($classname);
                        if (!$cls->isInstantiable() || !$cls->isSubclassOf(MenuContainer::class)) {
                            continue;
                        }
                    } catch (\ReflectionException) {
                        continue;
                    }
                    $cls->newInstance($this->menu)->collect();
                }
            }
        }
    }
}
