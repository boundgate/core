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

/**
 * Network > Interfaces: list page (port panel, grouped list, Create New menu, references) and
 * the local widgets of the full page editor. Consumer of ospolicy_form / _picker / _list.js,
 * extends OSPolicy.List locally instead of changing the shared component.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const append = util.append;
    const API = '/api/policy_net/interfaces/';
    const EDIT = '/ui/policy_net/interfaces/edit/';
    /* interface zones (own editor) and SD-WAN zones (edited on the SD-WAN page) are rows of the list too */
    const ZONE_EDIT = '/ui/policy_net/interfaces/zone/';
    const ZONE_API = '/api/policy_net/zones/';
    const SDWAN_EDIT = '/ui/policy_sdwan#edit-zone=';
    const isZone = (row) => row.kind === 'zone' || row.kind === 'sdwan';

    const PN = OSP.PolicyNet = OSP.PolicyNet || {};
    const t = PN.i18n = Object.assign({
        vlan: 'VLAN',
        lagg: 'Aggregate',
        bridge: 'Bridge',
        loopback: 'Loopback',
        physical: 'Physical Interface',
        tunnel: 'Tunnel Interface',
        other: 'Other',
        groupVlan: 'VLAN',
        groupLagg: 'Aggregate',
        groupBridge: 'Bridge',
        groupLoopback: 'Loopback Interface',
        byType: 'Group by type',
        byRole: 'Group by role',
        alphabetical: 'No grouping',
        byStatus: 'Group by status',
        byZone: 'Group by zone',
        statusUp: 'Up',
        statusDown: 'Down',
        statusDisabled: 'Disabled',
        roleLan: 'LAN', roleWan: 'WAN', roleDmz: 'DMZ', roleUndefined: 'Undefined',
        references: 'Show references...',
        referencesTitle: 'References',
        noReferences: 'Nothing refers to this interface.',
        inUse: '%s is in use and cannot be deleted. Remove these references first:',
        notDeletable: 'Physical ports, tunnels and SD-WAN zones cannot be deleted here. Selected: %s',
        zone: 'Zone',
        sdwanZone: 'SD-WAN Zone',
        zoneInUse: 'Zone in use',
        disableTitle: 'Disable interface',
        disableMessage: 'Disabling an interface interrupts all traffic through it. Disable %s?',
        notAssigned: 'not assigned',
        disabled: 'disabled',
        up: 'up', down: 'down', nocarrier: 'no carrier', absent: 'not present',
        configureDhcp: 'DHCP server',
        portPanel: 'Ports',
        close: 'Close',
        expand: 'Expand',
        collapse: 'Collapse',
        expandAll: 'Expand all',
        collapseAll: 'Collapse all',
        vlanOne: '%s VLAN',
        vlanMany: '%s VLANs',
        subMany: '%s sub-interfaces',
        enabled: 'Enabled',
        configure: 'Configure',
        notEnforcedHelp: 'Not enforced while Local-In Policy is off: takes effect when it is enabled.',
        v6Stateless: 'SLAAC + DNS',
        v6ManagedSlaac: 'DHCPv6 + SLAAC'
    }, PN.i18n || {});

    const KIND_ORDER = ['physical', 'lagg', 'vlan', 'bridge', 'loopback', 'tunnel', 'sdwan', 'zone', 'other'];
    const KIND_ICON = {
        physical: 'fa-ethernet', lagg: 'fa-link', vlan: 'fa-tags', bridge: 'fa-exchange',
        loopback: 'fa-refresh', tunnel: 'fa-lock', sdwan: 'fa-cloud', zone: 'fa-square-o', other: 'fa-question-circle'
    };
    const MODE_LABEL = {
        dhcp: 'DHCP', dhcp6: 'DHCPv6', slaac: 'SLAAC', idassoc6: 'delegated', track6: 'tracking',
        pppoe: 'PPPoE', ppp: 'PPP', pppoev6: 'PPPoE', linklocal: 'link-local', '6rd': '6rd', '6to4': '6to4'
    };
    const LINK = {
        up: ['fa-arrow-circle-up', 'pn-link--up'],
        down: ['fa-arrow-circle-down', 'pn-link--down'],
        nocarrier: ['fa-arrow-circle-down', 'pn-link--nocarrier'],
        absent: ['fa-question-circle', 'pn-link--absent']
    };

    function groupTitle(kind) {
        return {
            physical: t.physical, lagg: t.groupLagg, vlan: t.groupVlan, bridge: t.groupBridge,
            loopback: t.groupLoopback, tunnel: t.tunnel, sdwan: t.sdwanZone, zone: t.zone, other: t.other
        }[kind] || kind;
    }

    function roleTitle(role) {
        return {lan: t.roleLan, wan: t.roleWan, dmz: t.roleDmz}[role] || t.roleUndefined;
    }

    function typeText(row) {
        switch (row.kind) {
            case 'vlan':
                return t.vlan + ' ' + row.tag;
            case 'physical':
                return t.physicalShort || 'Physical';
            case 'loopback':
                return t.loopback;
            case 'zone':
                return t.zone;
            case 'sdwan':
                return t.sdwanZone;
            default:
                return row.type;
        }
    }

    function linkNode(link, speed) {
        const info = LINK[link] || LINK.absent;
        const text = link === 'up' && speed ? speed : (t[link] || link);
        return el('span', {class: ['pn-link', info[1]], title: t[link] || link}, [icon(info[0]), el('span', {text: text})]);
    }

    function addressNode(info) {
        info = info || {};
        if (!info.address && !(info.mode && MODE_LABEL[info.mode])) {
            return '';
        }
        const parts = [];
        if (info.address) {
            /* break opportunities only after ':' and before the prefix length, never inside a group */
            const pieces = [];
            String(info.address).replace(/:/g, ':\u0000').replace('/', '\u0000/').split('\u0000').filter((p) => p !== '').forEach((piece, idx) => {
                if (idx > 0) {
                    pieces.push(el('wbr'));
                }
                pieces.push(piece);
            });
            parts.push(el('span', {class: 'pn-addr', title: info.address}, pieces));
        }
        if (info.more > 0) {
            parts.push(el('span', {class: 'pn-muted', text: ' +' + info.more}));
        }
        if (info.mode && MODE_LABEL[info.mode]) {
            parts.push(el('span', {class: 'pn-mode', text: MODE_LABEL[info.mode]}));
        }
        return el('div', {class: 'pn-address'}, parts);
    }

    const V6_LABEL = () => ({slaac: 'SLAAC', stateless: t.v6Stateless, managed: 'DHCPv6', managed_slaac: t.v6ManagedSlaac});

    /** ["Enabled · 192.0.2.100-199", "IPv6: DHCPv6 + SLAAC"], no engine names */
    function dhcpLines(dhcp) {
        if (!dhcp) {
            return [];
        }
        const v4 = dhcp.v4 || [];
        const v6 = Array.from(new Set(dhcp.v6 || [])).map((m) => V6_LABEL()[m] || m);
        if (!v4.length && !v6.length && !dhcp.other) {
            return [];
        }
        return [t.enabled].concat(v4).concat(v6.length ? ['IPv6: ' + v6.join(', ')] : []);
    }

    /** [["v4", "HTTPS SSH"], ["v6", "PING"]], families without anything left out */
    function accessLines(row) {
        const fmt = (list) => (list || []).map((a) => a.toUpperCase()).join(' ');
        return [['v4', fmt(row.admin_access)], ['v6', fmt(row.admin_access6)]].filter((l) => l[1] !== '');
    }

    function addressText(info) {
        info = info || {};
        return [info.address || '', MODE_LABEL[info.mode] || ''].join(' ').trim();
    }

    /** flatten the server tree, children directly below their parent */
    function flatten(tree) {
        const out = [];
        const walk = (row, depth, top, ancestors) => {
            const copy = Object.assign({}, row, {uuid: row.id, depth: depth, topKind: top, ancestors: ancestors});
            delete copy._children;
            const count = (r) => (r._children || []).reduce((n, c) => n + 1 + count(c), 0);
            copy.childCount = count(row);
            copy.childKinds = Array.from(new Set((row._children || []).map((c) => c.kind)));
            out.push(copy);
            (row._children || []).slice()
                .sort((a, b) => String(a.name).localeCompare(String(b.name), undefined, {numeric: true}))
                .forEach((child) => walk(child, depth + 1, top, ancestors.concat([row.id])));
        };
        tree.slice().sort((a, b) => {
            const ka = KIND_ORDER.indexOf(a.kind);
            const kb = KIND_ORDER.indexOf(b.kind);
            return ka !== kb ? ka - kb : String(a.name).localeCompare(String(b.name), undefined, {numeric: true});
        }).forEach((row) => walk(row, 0, row.kind, []));
        return out;
    }

    function post(url, payload) {
        return OSP.List.api.post(url, payload);
    }

    function get(url) {
        return OSP.List.api.get(url, {}, true);
    }

    /* ------------------------------------------------------------------------------------ */
    /* references slide-out                                                                 */
    /* ------------------------------------------------------------------------------------ */

    /* shared "Where used" panel (OSPolicy.Refs): assigned interfaces by identifier, other devices by name */
    PN.showReferences = function (row, intro) {
        if (isZone(row)) {
            return OSP.Refs.open(row.ref_kind, row.zone_uuid, (row.kind === 'sdwan' ? t.sdwanZone : t.zone) + ' · ' + row.name, intro)
                .then((res) => (res ? res.references : []));
        }
        const title = row.name + (row.identifier ? ' · ' + row.descr : '') + ' · ' + row.device;
        return OSP.Refs.open(row.identifier ? 'interface' : 'netdev', row.identifier || row.device, title, intro)
            .then((res) => (res ? res.references : []));
    };

    /* ------------------------------------------------------------------------------------ */
    /* list                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    class InterfaceList extends OSP.List {
        /** "Create New" becomes a menu of the kinds this page creates */
        _build() {
            super._build();
            this._buildViewMenu();
            const left = this.root.querySelector('.ospl-toolbar-left');
            const plain = left ? left.querySelector(':scope > .btn-primary') : null;
            if (!plain || !this.opts.createKinds) {
                return;
            }
            const menu = el('ul', {class: 'dropdown-menu pn-create-menu', role: 'menu'}, this.opts.createKinds.map((kind) =>
                el('li', {}, el('a', {href: kind.href || EDIT + '?type=' + kind.id, role: 'menuitem'}, [icon(kind.icon), el('span', {text: kind.label})]))
            ));
            const toggle = el('button', {
                type: 'button',
                class: 'btn btn-sm btn-primary dropdown-toggle pn-create',
                'data-toggle': 'dropdown',
                'aria-haspopup': 'true',
                'aria-expanded': 'false'
            }, [icon('fa-plus'), el('span', {text: OSP.i18n.createNew}), el('span', {class: 'caret'})]);
            plain.replaceWith(el('div', {class: 'btn-group pn-create-group'}, [toggle, menu]));
        }

        /** views as one dropdown ("Group by type ▾") instead of a row of buttons, keeps the toolbar narrow */
        _buildViewMenu() {
            const group = this.root.querySelector('.ospl-views');
            if (!group) {
                return;
            }
            this.viewLabel = el('span', {});
            this.viewIcon = icon('fa-th-list');
            const toggle = el('button', {
                type: 'button',
                class: 'btn btn-sm btn-default dropdown-toggle pn-view-toggle',
                'data-toggle': 'dropdown',
                'aria-haspopup': 'true',
                'aria-expanded': 'false'
            }, [this.viewIcon, this.viewLabel, el('span', {class: 'caret'})]);
            this.viewItems = {};
            const menu = el('ul', {class: 'dropdown-menu dropdown-menu-right pn-view-menu', role: 'menu'}, this.opts.views.map((v) => {
                const item = el('li', {}, el('a', {href: '#', role: 'menuitemradio', on: {click: (e) => {
                    e.preventDefault();
                    this.setView(v.id);
                }}}, [icon(v.icon || 'fa-list'), el('span', {text: v.label})]));
                this.viewItems[v.id] = item;
                return item;
            }));
            group.replaceWith(el('div', {class: 'btn-group pn-view-group'}, [toggle, menu]));
            this._paintViewMenu();
        }

        _paintViewMenu() {
            if (!this.viewLabel) {
                return;
            }
            this.viewLabel.textContent = this.view.label;
            this.viewIcon.className = 'fa fa-fw ' + (this.view.icon || 'fa-list');
            Object.keys(this.viewItems).forEach((id) => {
                this.viewItems[id].classList.toggle('active', id === this.view.id);
                this.viewItems[id].firstChild.setAttribute('aria-checked', id === this.view.id ? 'true' : 'false');
            });
        }

        /* physical ports and tunnels can't be deleted: grey out Delete when they are selected */
        _paintSelection() {
            super._paintSelection();
            if (this.deleteBtn) {
                const rows = this.selected();
                this.deleteBtn.disabled = rows.length === 0 || rows.some((r) => r.deletable !== '1');
                this.deleteBtn.title = this.deleteBtn.disabled && rows.length ? OSP.fmt(t.notDeletable, rows
                    .filter((r) => r.deletable !== '1').map((r) => r.name).join(', ')) : '';
            }
        }

        _contextMenu(e, rowComponent) {
            let items = super._contextMenu(e, rowComponent) || [];
            if (this.selected().some((r) => r.deletable !== '1')) {
                const delText = OSP.i18n && OSP.i18n.delete ? String(OSP.i18n.delete) : 'Delete';
                items = items.filter((i) => !(i.label && (i.label.textContent || String(i.label)).trim() === delText));
            }
            /* interfaces carrying the management session / anti-lockout cannot be disabled: greyed out */
            const locked = this.selected().filter((r) => r.management);
            if (locked.length) {
                const disText = OSP.i18n && OSP.i18n.disable ? String(OSP.i18n.disable) : 'Disable';
                items.forEach((i) => {
                    if (i.label && (i.label.textContent || '').trim() === disText) {
                        i.disabled = true;
                        i.label.title = locked.map((r) => r.name + ': ' + r.management).join('\n');
                    }
                });
            }
            const data = rowComponent.getData();
            if (!data._pinned) {
                const entry = {
                    label: this._menuLabel('fa-sitemap', t.references),
                    action: () => PN.showReferences(data)
                };
                /* after the row actions, before "Filter by" */
                const sep = items.findIndex((i) => i.separator);
                items.splice(sep === -1 ? items.length : sep, 0, entry);
            }
            return items.length ? items : false;
        }

        /* collapsed sub-interfaces are left out of the data, a search brings them back */
        setQuery(text, fromInput) {
            const wasEmpty = this.query.trim() === '';
            super.setQuery(text, fromInput);
            if (wasEmpty !== (this.query.trim() === '') && typeof this.opts.onQueryMode === 'function') {
                this.opts.onQueryMode();
            }
        }

        setView(id) {
            const before = this.view;
            super.setView(id);
            this._paintViewMenu();
            if (this.loaded && before !== this.view) {
                this.reload();
            }
        }
    }

    /**
     * @param {string} target list container selector
     * @param {object} opts {dhcpPage, panel: port panel container selector}
     */
    PN.initList = function (target, opts) {
        opts = opts || {};
        const panel = opts.panel ? document.querySelector(opts.panel) : null;
        let list = null;
        /* LLDP neighbours by interface identifier / device */
        let lldp = [];
        const lldpOf = (row) => lldp.filter((n) => (row.identifier && n.interface === row.identifier) || n.device === row.device);

        /*
         * Fluid columns: minimum widths in em of the list's own font size, low priority columns
         * (priority = container width in em they need) collapse when the list gets narrow,
         * unless the user picked them in the column chooser.
         */
        const rootNode = document.querySelector(target);
        const emPx = () => parseFloat(window.getComputedStyle(rootNode).fontSize) || 15;
        const em = (n) => Math.round(n * emPx());
        const fits = (n) => !n || rootNode.clientWidth >= n * emPx();

        const nameColumn = {
            id: 'name', title: t.name || 'Name', fixed: true, minWidth: em(11), grow: 2,
            render: (row, l) => {
                const byZone = l.view.id === 'zone';
                const nested = (l.view.id === 'type' || byZone) && row.depth > 0;
                const unassigned = row.identifier === '';
                const tree = l.view.id === 'type' || byZone;
                const parent = tree && row.childCount > 0;
                /* zone view: zones start collapsed, "+" shows their members */
                const isCollapsed = parent && (byZone ? !zoneOpen.has(row.id) : collapsed.has(row.id)) && list.query.trim() === '';
                const flip = () => (byZone ? toggleZone(row.id) : toggleParent(row.id));
                const toggle = parent ? el('button', {
                    type: 'button',
                    class: 'pn-twisty',
                    title: isCollapsed ? t.expand : t.collapse,
                    'aria-expanded': isCollapsed ? 'false' : 'true',
                    on: {click: (e) => { e.stopPropagation(); flip(); }, dblclick: (e) => e.stopPropagation()}
                }, icon(byZone ? (isCollapsed ? 'fa-plus-square-o' : 'fa-minus-square-o') : (isCollapsed ? 'fa-caret-right' : 'fa-caret-down')))
                    : (tree && row.depth === 0 ? el('span', {class: 'pn-twisty-space'}) : null);
                return el('div', {class: 'pn-name', style: {paddingLeft: nested ? (row.depth * 1.4) + 'em' : '0'}}, [
                    toggle,
                    nested ? el('span', {class: 'pn-tree', 'aria-hidden': 'true'}) : null,
                    el('span', {class: 'pn-kind-icon', title: typeText(row)}, icon(KIND_ICON[row.kind] || KIND_ICON.other)),
                    el('div', {class: 'pn-name-text'}, [
                        el('div', {}, [
                            el('span', {class: 'pn-name-main', text: row.name}),
                            row.identifier && row.descr && row.descr.toLowerCase() !== String(row.name).toLowerCase()
                                ? el('span', {class: 'pn-alias', text: '(' + row.descr + ')'}) : null
                        ]),
                        isCollapsed ? el('button', {type: 'button', class: 'pn-sub-badge', on: {click: (e) => { e.stopPropagation(); flip(); }}},
                            subLabel(row)) : null,
                        el('div', {class: 'pn-device'}, [
                            el('span', {text: isZone(row) ? (row.comment || '') : row.device}),
                            unassigned ? el('span', {class: 'pn-flag', text: t.notAssigned}) : null,
                            !unassigned && row.enabled !== '1' ? el('span', {class: 'pn-flag pn-flag--off', text: t.disabled}) : null
                        ])
                    ])
                ]);
            },
            text: (row) => [row.name, row.descr, row.device, row.identifier].join(' ')
        };

        const columns = [
            nameColumn,
            {id: 'type', title: t.colType || 'Type', minWidth: em(6), priority: 44, render: (row) => typeText(row), text: (row) => typeText(row) + ' ' + row.type},
            {id: 'members', title: t.colMembers || 'Members', minWidth: em(6), priority: 80,
                render: (row) => el('div', {class: 'pn-stack'}, (row.members || []).map((m) => el('div', {text: m}))),
                text: (row) => (row.members || []).join(' ')},
            {id: 'ipv4', title: t.colIpv4 || 'IP/Netmask', minWidth: em(9.5), grow: 1.4, render: (row) => addressNode(row.ipv4), text: (row) => addressText(row.ipv4)},
            {id: 'ipv6', title: t.colIpv6 || 'IPv6 Address', minWidth: em(9), grow: 2, render: (row) => addressNode(row.ipv6), text: (row) => addressText(row.ipv6)},
            {id: 'admin_access', title: t.colAccess || 'Admin. Access', minWidth: em(7), priority: 56,
                render: (row) => el('div', {class: 'pn-stack' + (opts.localInActive ? '' : ' pn-unenforced'),
                    title: opts.localInActive ? undefined : t.notEnforcedHelp}, accessLines(row).map((line) => el('div', {}, [
                        el('span', {class: 'pn-family', text: line[0]}), el('span', {text: line[1]})]))),
                text: (row) => accessLines(row).map((l) => l.join(' ')).join(' · ')},
            {id: 'dhcp', title: t.colDhcp || 'DHCP Server', minWidth: em(9), priority: 66,
                render: (row) => {
                    const lines = dhcpLines(row.dhcp);
                    if (!lines.length) {
                        return '';
                    }
                    return el('div', {class: 'pn-dhcp'}, [
                        el('div', {}, [icon('fa-check pn-ok'), el('span', {text: lines[0]})]),
                    ].concat(lines.slice(1).map((line) => el('div', {class: 'pn-dhcp-detail', text: line}))).concat([
                        row.editable !== '' ? el('a', {href: EDIT + encodeURIComponent(row.id) + '#dhcp', class: 'pn-dhcp-configure',
                            text: t.configure, on: {click: (ev) => ev.stopPropagation()}}) : null
                    ]));
                },
                text: (row) => dhcpLines(row.dhcp).join(' ')},
            {id: 'link', title: t.colStatus || 'Status', minWidth: em(5), render: (row) => linkNode(row.link, row.speed),
                text: (row) => (t[row.link] || row.link) + ' ' + (row.speed || '')},
            {id: 'role', title: t.colRole || 'Role', minWidth: em(5), visible: false,
                render: (row) => (row.role && row.role !== 'undefined' ? el('span', {class: 'pn-role pn-role--' + row.role, text: roleTitle(row.role)}) : ''),
                text: (row) => (row.role && row.role !== 'undefined' ? roleTitle(row.role) : '')},
            {id: 'mac', title: t.colMac || 'MAC Address', minWidth: em(9), visible: false, text: (row) => row.mac || ''},
            {id: 'lldp', title: t.colLldp || 'LLDP neighbour', minWidth: em(8), priority: 70,
                render: (row) => {
                    const list = lldpOf(row);
                    return list.length ? el('div', {class: 'pn-stack'}, list.map((n) => el('div', {title: [n.system_descr, (n.mgmt_ip || []).join(', ')]
                        .filter(Boolean).join('\n')}, [el('span', {text: n.chassis || n.chassis_id}),
                        n.port_descr || n.port_id ? el('span', {class: 'pn-muted', text: ' · ' + (n.port_descr || n.port_id)}) : null]))) : '';
                },
                text: (row) => lldpOf(row).map((n) => n.chassis + ' ' + n.port_descr).join(' ')},
            {id: 'refs', title: t.colRefs || 'Ref.', minWidth: em(3.5), align: 'right',
                render: (row) => el('a', {href: '#', class: 'pn-refs' + (row.refs ? '' : ' pn-muted'), text: String(row.refs || 0), on: {click: (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    PN.showReferences(row);
                }}}),
                text: (row) => String(row.refs || 0)}
        ];

        columns.forEach((col) => {
            if (col.priority) {
                col.visible = fits(col.priority);
            }
        });

        /* collapsed parents, remembered per interface */
        const COLLAPSE_KEY = 'ospolicy.list.policynet.interfaces.collapsedParents';
        const collapsed = new Set((() => {
            try {
                return JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '[]');
            } catch (e) {
                return [];
            }
        })());
        const saveCollapsed = () => localStorage.setItem(COLLAPSE_KEY, JSON.stringify(Array.from(collapsed)));
        let cachedTree = null;
        let useCache = false;
        const refresh = () => {
            useCache = cachedTree !== null;
            return list.reload();
        };
        /* "Group by zone": expanded zones (this page visit only) */
        const zoneOpen = new Set();
        const toggleZone = (id) => {
            zoneOpen.has(id) ? zoneOpen.delete(id) : zoneOpen.add(id);
            refresh();
        };
        /** zone view rows: only zones (SD-WAN and interface zones), each followed by copies of its member rows */
        const zoneRows = (rows, query) => {
            const byKey = {};
            rows.forEach((r) => { if (r.identifier) { byKey[r.identifier] = r; } });
            const out = [];
            sortByName(rows.filter(isZone)).forEach(function (zone) {
                const members = (zone.member_keys || []).map((k) => byKey[k]).filter(Boolean);
                out.push(Object.assign({}, zone, {depth: 0, childCount: members.length, childKinds: [], ancestors: []}));
                if (!zoneOpen.has(zone.id) && !(query && query.trim() !== '')) {
                    return;
                }
                sortByName(members).forEach((m) => out.push(Object.assign({}, m, {uuid: zone.id + '>' + m.id, depth: 1, childCount: 0,
                    ancestors: [zone.id], zoneMember: zone.id})));
            });
            return out;
        };
        const toggleParent = (id) => {
            collapsed.has(id) ? collapsed.delete(id) : collapsed.add(id);
            saveCollapsed();
            refresh();
        };
        const subLabel = (row) => {
            const kinds = row.childKinds || [];
            const noun = kinds.length === 1 && kinds[0] === 'vlan' ? (row.childCount === 1 ? t.vlanOne : t.vlanMany) : t.subMany;
            return [icon('fa-caret-right'), el('span', {text: OSP.fmt(noun, row.childCount)})];
        };
        const setAll = (expand) => {
            if (expand) {
                collapsed.clear();
            } else {
                list.rows.concat(hiddenRows).forEach((r) => { if (r.childCount > 0) { collapsed.add(r.id); } });
            }
            saveCollapsed();
            refresh().then(() => {
                /* group headers follow (expand only: collapsing them all would leave nothing but headers) */
                if (expand && list.table && list.view.groupBy) {
                    list.table.getGroups().forEach((g) => g.show());
                }
            });
        };
        let hiddenRows = [];

        const sortByName = (rows) => rows.slice().sort((a, b) => String(a.name).localeCompare(String(b.name), undefined, {numeric: true}));

        const remove = (rows) => {
            const blocked = rows.filter((r) => r.deletable !== '1');
            if (blocked.length) {
                BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: OSP.i18n.delete,
                    message: OSP.fmt(t.notDeletable, blocked.map((r) => r.name).join(', '))});
                return Promise.resolve();
            }
            return OSP.List.api.sequential(rows, (row) => (isZone(row) ? post(ZONE_API + 'del_zone/' + encodeURIComponent(row.zone_uuid)).then((res) => {
                /* refused while policies use the zone: the answer names them */
                if (res && res.data && res.data.result === 'failed') {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: t.zoneInUse, message: res.data.message || ''});
                    return null;
                }
                return res;
            }) : get(API + 'references/' + encodeURIComponent(row.id)).then((res) => {
                const refs = (res.data && res.data.entries) || [];
                if (refs.length) {
                    PN.showReferences(row, OSP.fmt(t.inUse, row.name));
                    return null;
                }
                return post(API + 'del_item/' + encodeURIComponent(row.id));
            })));
        };

        const toggle = (rows, enable) => {
            /* refusals (e.g. the interface of this session) come back as validation messages: show them */
            const run = () => OSP.List.api.sequential(rows.filter((r) => r.editable !== '' && !isZone(r)), (row) =>
                post(API + 'set_item/' + encodeURIComponent(row.id), {netif: {enable: enable ? '1' : '0'}})).then((results) => {
                const messages = [];
                results.forEach((res) => {
                    const v = res && res.data && res.data.validations ? res.data.validations : {};
                    Object.keys(v).forEach((k) => [].concat(v[k]).forEach((m) => messages.push(m)));
                });
                if (messages.length) {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: t.disableTitle,
                        message: $(el('ul', {class: 'pn-ref-list'}, messages.map((m) => el('li', {text: m}))))});
                }
                return results;
            });
            if (enable) {
                return run();
            }
            return new Promise((resolve) => {
                BootstrapDialog.confirm({
                    title: t.disableTitle,
                    message: OSP.fmt(t.disableMessage, rows.map((r) => r.name).join(', ')),
                    type: BootstrapDialog.TYPE_WARNING,
                    btnOKLabel: OSP.i18n.disable,
                    btnOKClass: 'btn-warning',
                    btnCancelLabel: OSP.i18n.cancel,
                    callback: (ok) => (ok ? run().then(resolve) : resolve())
                });
            });
        };

        list = new InterfaceList(target, {
            id: 'policynet.interfaces',
            primaryColumn: 'name',
            columns: columns,
            createKinds: [
                {id: 'vlan', label: t.vlan, icon: KIND_ICON.vlan},
                {id: 'lagg', label: t.lagg, icon: KIND_ICON.lagg},
                {id: 'bridge', label: t.bridge, icon: KIND_ICON.bridge},
                {id: 'loopback', label: t.loopback, icon: KIND_ICON.loopback},
                {id: 'zone', label: t.zone, icon: KIND_ICON.zone, href: ZONE_EDIT}
            ],
            views: [
                {id: 'type', label: t.byType, icon: 'fa-th-list', groupBy: (row) => KIND_ORDER.indexOf(row.topKind) + ':' + row.topKind,
                    groupLabel: (key) => {
                        const kind = key.split(':')[1];
                        const label = document.createDocumentFragment();
                        label.append(icon(KIND_ICON[kind] || KIND_ICON.other), el('span', {text: groupTitle(kind)}));
                        return label;
                    }},
                {id: 'role', label: t.byRole, icon: 'fa-users', groupBy: (row) => row.role && row.role !== 'undefined' ? row.role : 'zz',
                    groupLabel: (key) => roleTitle(key)},
                {id: 'status', label: t.byStatus, icon: 'fa-arrow-circle-up',
                    groupBy: (row) => (row.identifier !== '' && row.enabled !== '1' ? 'disabled' : (row.link === 'up' ? 'up' : 'down')),
                    groupLabel: (key) => ({up: t.statusUp, down: t.statusDown, disabled: t.statusDisabled})[key] || key},
                {id: 'zone', label: t.byZone, icon: 'fa-object-group'},
                {id: 'alpha', label: t.alphabetical, icon: 'fa-list'}
            ],
            defaultView: 'type',
            /* group bands as on Firewall Policy: dark band, +/- box, count badge */
            groupCountBadge: true,
            isDisabled: (row) => row.identifier !== '' && row.enabled !== '1',
            label: (row) => row.name + (row.identifier && row.descr ? ' (' + row.descr + ')' : '') + ' · ' + row.device,
            onQueryMode: () => refresh(),
            tools: [
                {icon: 'fa-plus-square-o', title: t.expandAll, onClick: () => setAll(true)},
                {icon: 'fa-minus-square-o', title: t.collapseAll, onClick: () => setAll(false)}
            ],
            load: (l) => (useCache ? Promise.resolve(cachedTree) : Promise.all([OSP.List.api.search(API + 'search_item'),
                get('/api/policy_net/lldp/neighbors').then((res) => { lldp = (res.data && res.data.rows) || []; })])
                .then((both) => both[0])).then((tree) => {
                useCache = false;
                cachedTree = tree || [];
                let rows = flatten(cachedTree);
                hiddenRows = [];
                if (l.view && l.view.id === 'type' && (!l.query || l.query.trim() === '')) {
                    hiddenRows = rows.filter((r) => r.ancestors.some((a) => collapsed.has(a)));
                    rows = rows.filter((r) => !r.ancestors.some((a) => collapsed.has(a)));
                }
                if (l.view && l.view.id === 'zone') {
                    return zoneRows(rows, l.query);
                }
                if (l.view && (l.view.id === 'alpha' || l.view.id === 'status')) {
                    return sortByName(rows);
                }
                if (l.view && l.view.id === 'role') {
                    const order = {lan: 0, wan: 1, dmz: 2, zz: 3};
                    return sortByName(rows).sort((a, b) => (order[a.role] ?? 3) - (order[b.role] ?? 3));
                }
                return rows;
            }),
            actions: {
                create: () => { window.location.href = EDIT + '?type=vlan'; },
                edit: (row) => {
                    if (row.kind === 'zone') {
                        window.location.href = ZONE_EDIT + encodeURIComponent(row.zone_uuid);
                    } else if (row.kind === 'sdwan') {
                        window.location.href = SDWAN_EDIT + encodeURIComponent(row.zone_uuid);
                    } else if (row.editable !== '') {
                        window.location.href = EDIT + encodeURIComponent(row.id);
                    }
                },
                remove: remove,
                toggle: toggle
            },
            empty: {text: t.empty || 'No interfaces.'}
        });

        list.reload().then((rows) => paintPanel(rows));

        /* column priority follows the list's own width (window resize, sidebar toggle, zoom) */
        if (window.ResizeObserver) {
            let lastWidth = 0;
            new ResizeObserver(() => {
                const width = rootNode.clientWidth;
                if (!list.table || Math.abs(width - lastWidth) < 8) {
                    return;
                }
                lastWidth = width;
                let changed = false;
                columns.filter((col) => col.priority && !Object.prototype.hasOwnProperty.call(list.visibility, col.id)).forEach((col) => {
                    const column = list.table.getColumn(col.id);
                    const want = fits(col.priority);
                    col.visible = want;
                    if (column && column.isVisible() !== want) {
                        want ? column.show() : column.hide();
                        changed = true;
                    }
                });
                if (changed) {
                    list.table.redraw(true);
                }
            }).observe(rootNode);
        }

        /* live link state without rebuilding the table */
        window.setInterval(() => {
            if (document.hidden || !list.table) {
                return;
            }
            get(API + 'status').then((res) => {
                const devices = (res.data && res.data.devices) || {};
                const updates = [];
                list.rows.forEach((row) => {
                    /* zones: up while one member is up */
                    const state = isZone(row) ? {speed: '', link: (row.member_devices || []).some((d) => (devices[d] || {}).link === 'up') ? 'up' : 'down'}
                        : (devices[row.device] || {link: 'absent', speed: ''});
                    if (state.link !== row.link || state.speed !== row.speed) {
                        row.link = state.link;
                        row.speed = state.speed;
                        updates.push({uuid: row.uuid, link: row.link, speed: row.speed});
                    }
                });
                if (updates.length) {
                    list.table.updateData(updates);
                    paintPanel(list.rows);
                }
            });
        }, 10000);

        /* port panel: one tile per physical port, like a front panel */
        function paintPanel(rows) {
            if (!panel) {
                return;
            }
            const ports = (rows || []).filter((r) => r.kind === 'physical');
            clear(panel);
            panel.hidden = ports.length === 0;
            append(panel, [
                el('div', {class: 'pn-panel-title', text: t.portPanel}),
                el('div', {class: 'pn-panel-ports'}, ports.map((row) => el('button', {
                    type: 'button',
                    class: ['pn-port', 'pn-port--' + row.link],
                    title: [row.name, row.descr, row.device, t[row.link] || row.link, row.speed].filter(Boolean).join(' · '),
                    on: {
                        click: () => {
                            list.setQuery('');
                            list.table.deselectRow();
                            list.table.selectRow(row.uuid);
                            const r = list.table.getRow(row.uuid);
                            if (r) {
                                list.table.scrollToRow(r, 'center', false);
                            }
                        },
                        dblclick: () => list.actions.edit(row)
                    }
                }, [
                    el('span', {class: 'pn-port-jack'}, icon('fa-ethernet')),
                    el('span', {class: 'pn-port-name', text: row.name}),
                    el('span', {class: 'pn-port-alias', text: row.identifier ? row.descr : t.notAssigned})
                ])))
            ]);
        }

        return list;
    };

    /* ------------------------------------------------------------------------------------ */
    /* editor widgets                                                                       */
    /* ------------------------------------------------------------------------------------ */

    /* checkbox group for small multi value enums (administrative access) */
    OSP.widgets.checkboxes = function (field, fs) {
        const group = el('div', {class: 'pn-checks', id: fs.inputId(field), role: 'group'});
        let inputs = [];
        let value = [];
        const paint = () => inputs.forEach((i) => { i.checked = value.indexOf(i.value) !== -1; });
        return {
            node: group,
            get focusNode() {
                return inputs[0];
            },
            get: () => inputs.filter((i) => i.checked).map((i) => i.value),
            set: (v) => { value = Array.isArray(v) ? v.slice() : OSP.model.toList(v, ','); paint(); },
            setOptions: (opts) => {
                clear(group);
                inputs = opts.map((opt) => {
                    const input = el('input', {type: 'checkbox', value: opt.value, on: {change: () => fs.changed(field.id)}});
                    group.appendChild(el('label', {class: 'pn-check'}, [input, el('span', {text: opt.label})]));
                    return input;
                });
                paint();
            },
            setDisabled: (b) => inputs.forEach((i) => { i.disabled = b; })
        };
    };

    /* ------------------------------------------------------------------------------------ */
    /* full page editor                                                                     */
    /* ------------------------------------------------------------------------------------ */

    const DEVICE_KINDS = ['vlan', 'lagg', 'bridge', 'loopback'];
    const ADDRESSABLE = ['physical', 'vlan', 'lagg', 'bridge', 'loopback'];

    /** combine a routed prefix and a host part like InterfaceForm::routedAddress(), for the preview */
    function routedPreview(prefix, host) {
        const parts = String(prefix || '').split('/');
        const bits = parseInt(parts[1], 10);
        const expand = (addr) => {
            if (!util.isIPv6(addr)) {
                return null;
            }
            const halves = addr.split('::');
            const head = halves[0] ? halves[0].split(':') : [];
            const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
            const fill = halves.length > 1 ? new Array(8 - head.length - tail.length).fill('0') : [];
            const groups = head.concat(fill, tail);
            return groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g)) ? groups.map((g) => parseInt(g, 16)) : null;
        };
        const net = expand(parts[0]);
        const hostGroups = expand(String(host || ''));
        if (!net || !hostGroups || !(bits >= 1 && bits <= 127)) {
            return '';
        }
        const out = [];
        for (let i = 0; i < 8; i++) {
            const pbits = Math.max(0, Math.min(16, bits - i * 16));
            const mask = pbits === 0 ? 0 : (0xffff << (16 - pbits)) & 0xffff;
            if (hostGroups[i] & mask) {
                return '';
            }
            out.push(((net[i] & mask) | hostGroups[i]).toString(16));
        }
        /* compress the longest zero run */
        let best = [-1, 0];
        for (let i = 0; i < 8;) {
            if (out[i] !== '0') {
                i++;
                continue;
            }
            let j = i;
            while (j < 8 && out[j] === '0') {
                j++;
            }
            if (j - i > best[1]) {
                best = [i, j - i];
            }
            i = j;
        }
        let text = out.join(':');
        if (best[1] > 1) {
            text = out.slice(0, best[0]).join(':') + '::' + out.slice(best[0] + best[1]).join(':');
        }
        return text + '/' + bits;
    }

    /** a DHCP range inside the interface network, like .100 - .199 in a /24 */
    function suggestRange(cidr) {
        const parts = String(cidr || '').split('/');
        const bits = parseInt(parts[1], 10);
        if (!util.isIPv4(parts[0]) || !(bits >= 8 && bits <= 29)) {
            return null;
        }
        const ip = parts[0].split('.').reduce((n, o) => n * 256 + parseInt(o, 10), 0);
        const size = Math.pow(2, 32 - bits);
        const network = ip - (ip % size);
        const toIp = (n) => [24, 16, 8, 0].map((sh) => Math.floor(n / Math.pow(2, sh)) % 256).join('.');
        const first = size >= 256 ? network + 100 : network + Math.max(2, Math.floor(size / 4));
        const last = size >= 256 ? network + 199 : network + size - 2;
        return [toIp(first), toIp(last)];
    }

    /**
     * @param {string} target container selector
     * @param {object} opts {id, kind (preset for new), formXml, dhcpPage, i18n}
     */
    PN.initEditor = function (target, opts) {
        const e = Object.assign({}, opts.i18n || {});
        const isNew = !opts.id;
        let info = null;
        let form = null;
        const asideNode = el('div', {class: 'pn-aside'});

        const kindLabel = (k) => ({vlan: t.vlan, lagg: t.lagg, bridge: t.bridge, loopback: t.loopback, physical: t.physical,
            tunnel: t.tunnel, other: t.other})[k] || k;

        const addressable = (values) => ADDRESSABLE.indexOf(values.kind) !== -1;
        /* reference firewall, loopback: manual addressing only, no DHCP server, no link layer (LLDP, device detection) */
        const isLoopback = (values) => values.kind === 'loopback';
        const LOOPBACK_V4 = ['none', 'static', 'keep'];
        const LOOPBACK_V6 = ['none', 'static', 'keep'];
        const linkLayer = (values) => addressable(values) && !isLoopback(values);
        /* IPsec tunnel interface (VPN > IPsec Tunnels): IP + Remote IP/Netmask like the reference, nothing else */
        let vpnTunnel = null;
        let vpnSnapshot = '';
        const VPN_FIELDS = ['vpn_tunnel_ip', 'vpn_tunnel_remote', 'vpn_tunnel_ip6', 'vpn_tunnel_remote6'];
        const isVpnTunnel = () => !!vpnTunnel;

        /* DHCP / router advertisement scope of this interface (NetServices), loaded after the interface */
        const DHCP_FIELDS = ['v4_enabled', 'v4_start', 'v4_end', 'v4_gateway', 'v4_dns_mode', 'v4_dns', 'v4_ntp_mode', 'v4_ntp',
            'lease_time', 'domain', 'v6_mode', 'v6_slaac', 'v6_start', 'v6_end', 'v6_dns_mode', 'v6_dns', 'v6_ra_priority', 'v6_ra_interval',
            'v6_ra_lifetime', 'v6_ra_mtu', 'v4_options', 'v6_options', 'v6_domain_mode', 'v6_domains', 'v4_role', 'v4_relay', 'v6_role', 'v6_relay',
            'relay_agent_info', 'v4_v6only', 'v4_v6only_wait'];
        /* system values shown next to the "same as system" choices */
        let systemDns = [];
        let systemDns6 = [];
        /* DNS / NTP server lists: one address per row (shared multitext field), stored comma separated */
        const LIST_FIELDS = ['v4_dns', 'v4_ntp', 'v6_dns', 'v6_domains', 'v4_relay', 'v6_relay'];
        /* client address rules (reservations), staged until the interface is saved */
        const rules = PN.DhcpRules ? PN.DhcpRules({
            i18n: opts.rulesI18n || {},
            network: () => (form ? form.get('ipv4_address') : ''),
            range: () => (form ? [form.get('v4_start'), form.get('v4_end')] : null),
            onChange: () => form && form.set('rules_state', rules.state())
        }) : null;
        /* additional DHCP options (reference "Additional DHCP Options"), JSON in the scope */
        const optsV4 = PN.DhcpOptions ? PN.DhcpOptions({family: 'v4', i18n: opts.optionsI18n || {},
            onChange: () => form && form.set('v4_options', optsV4.get())}) : null;
        const optsV6 = PN.DhcpOptions ? PN.DhcpOptions({family: 'v6', i18n: Object.assign({}, opts.optionsI18n || {}, opts.options6I18n || {}),
            onChange: () => form && form.set('v6_options', optsV6.get())}) : null;
        /* DHCPv6 reservations: by DUID (preferred) or MAC, host part or full address in the interface prefix */
        const rules6 = PN.DhcpRules ? PN.DhcpRules({
            family: 'v6',
            i18n: Object.assign({}, opts.rulesI18n || {}, opts.rules6I18n || {}),
            network: () => (form ? form.get('ipv6_address') : ''),
            range: () => (form ? [form.get('v6_start'), form.get('v6_end')] : null),
            onChange: () => form && form.set('rules6_state', rules6.state())
        }) : null;
        let scopeUuid = '';
        let scopeSnapshot = '';
        /* DHCP served by configuration not made here (e.g. the stock pages): shown, not edited */
        const unmanaged = {v4: [], v6: []};
        /* reference firewall: no DHCP server / IPv6 address services on WAN and DMZ interfaces (hidden, settings kept) */
        const servesClients = (v) => v.role !== 'wan' && v.role !== 'dmz' && !isLoopback(v);
        const raVisible = (v) => addressable(v) && servesClients(v) && v.ipv6_mode && v.ipv6_mode !== 'none' &&
            !(unmanaged.v6.length > 0 && !scopeUuid);
        const dhcpVisible = (v) => addressable(v) && servesClients(v) && v.ipv4_mode === 'static';
        /* stored state of the scope when loaded: was something serving clients that the role now hides */
        let servedBefore = false;
        const dhcpOn = (v) => dhcpVisible(v) && v.v4_enabled === '1' && !(unmanaged.v4.length > 0 && !scopeUuid);
        /* reference "Mode: Server | Relay": the server fields only for Server */
        const dhcpServe = (v) => dhcpOn(v) && v.v4_role !== 'relay';
        const dhcpRelay = (v) => dhcpOn(v) && v.v4_role === 'relay';
        const v6Stateful = (v) => raVisible(v) && ['slaac_dns', 'managed'].indexOf(v.v6_mode) !== -1;
        const v6Serve = (v) => v6Stateful(v) && v.v6_role !== 'relay';
        const v6Relay = (v) => v6Stateful(v) && v.v6_role === 'relay';

        const shaping = {available: false, options: []};
        /* captive portal of the interface (reference "Security mode: Captive Portal"), module PolicyPortal, saved next to the
           interface like the shaping profiles */
        const portal = {available: false, unsupported: '', callerOn: false, groups: [], certs: [], snapshot: '', status: null};
        const PORTAL_FIELDS = ['cp_enabled', 'cp_auth_portal', 'cp_external_url', 'cp_user_access', 'cp_groups', 'cp_redirect',
            'cp_redirect_url', 'cp_timeout_mode', 'cp_idle_timeout', 'cp_hard_timeout', 'cp_concurrent', 'cp_title', 'cp_message',
            'cp_disclaimer', 'cp_exemptions', 'cp_https', 'cp_certificate', 'cp_hostname'];
        const exemptions = PN.PortalExemptions ? PN.PortalExemptions({i18n: opts.exemptionsI18n || {},
            onChange: () => form && form.set('cp_exemptions', JSON.stringify(exemptions.get()))}) : null;
        const portalVisible = (v) => linkLayer(v) && v.role !== 'wan' && !isNew && portal.available;
        /* device detection never runs on WAN: WAN role, SD-WAN member or member of a zone with WAN interfaces */
        const detectionWan = (v) => v.role === 'wan' || !!(form && form.record && form.record.detection_blocked);
        const portalOn = (v) => portalVisible(v) && !portal.unsupported && v.cp_enabled === '1';
        const portalLocal = (v) => portalOn(v) && v.cp_auth_portal !== 'external';
        const groupSource = {id: 'usergroups', label: e.userGroups || 'User Groups', icon: 'fa-users',
            rows: () => portal.groups.map((g) => ({value: g.value, label: g.label, type: g.remote ? (e.remoteGroup || 'remote') : '',
                description: ''}))};
        const sections = [
            {title: e.secInterface, fields: [
                /* reference firewall: the name is fixed once the interface exists (ports: portN), the alias stays editable */
                {id: 'name', required: true, maxlength: 15, visibleWhen: () => isNew},
                {id: 'name_info', type: 'static', label: e.name, visibleWhen: () => !isNew,
                    render: (fs) => el('span', {class: 'pn-name-fixed', title: e.nameFixed}, [
                        icon(KIND_ICON[fs.get('kind')] || KIND_ICON.other), ' ', el('span', {text: fs.get('name') || ''})])},
                {id: 'descr', maxlength: 32},
                {id: 'kind', type: 'toggle', label: e.type, visibleWhen: () => isNew,
                    options: (fs, model) => model.filter((o) => DEVICE_KINDS.indexOf(o.value) !== -1)
                        .map((o) => Object.assign({}, o, {label: kindLabel(o.value), icon: KIND_ICON[o.value]}))},
                {id: 'kind_info', type: 'static', label: e.type, visibleWhen: () => !isNew,
                    render: (fs) => {
                        const k = fs.get('kind');
                        return el('span', {}, [icon(KIND_ICON[k] || KIND_ICON.other), ' ',
                            k === 'vlan' ? t.vlan + ' ' + fs.get('vlan_tag') : kindLabel(k)]);
                    }},
                {id: 'device_info', type: 'static', label: e.device, visibleWhen: () => !isNew,
                    render: (fs) => el('code', {text: (fs.record.device || '') + (fs.record.identifier ? '  ·  ' + fs.record.identifier : '')})},
                {id: 'vlan_parent', type: 'select', dropdownKind: 'interface', label: e.parent, required: true, visibleWhen: {field: 'kind', is: 'vlan'}},
                {id: 'vlan_tag', label: e.vlanId, required: true, maxlength: 4, visibleWhen: {field: 'kind', is: 'vlan'}},
                {id: 'lagg_members', type: 'checkboxes', multiple: true, required: true, visibleWhen: {field: 'kind', is: 'lagg'}},
                {id: 'lagg_proto', type: 'select', visibleWhen: {field: 'kind', is: 'lagg'}},
                {id: 'bridge_members', type: 'checkboxes', multiple: true, required: true, visibleWhen: {field: 'kind', is: 'bridge'}},
                {id: 'role', type: 'toggle', labels: {lan: t.roleLan, wan: t.roleWan, dmz: t.roleDmz, undefined: t.roleUndefined}},
                {id: 'bw_up', type: 'bandwidth', label: e.estimatedBandwidth, hint: e.kbpsUp, help: e.bandwidthHelp, min: 0, max: 100000000,
                    visibleWhen: bwVisible},
                {id: 'bw_down', type: 'bandwidth', label: '\u00a0', hint: e.kbpsDown, min: 0, max: 100000000,
                    visibleWhen: bwVisible},
                {id: 'role_note', type: 'static', noLabel: true,
                    visibleWhen: (v) => !servesClients(v) && servedBefore,
                    render: () => el('div', {class: 'alert alert-warning pn-role-note'}, [icon('fa-exclamation-triangle'),
                        el('span', {text: ' ' + e.roleNoDhcp})])}
            ]},
            /* reference firewall: one "Address" section, IPv4 then IPv6 */
            {title: e.secAddress, fields: [
                /* IP versions (System > Settings): the addresses of a turned off version stay, a note says so */
                {id: 'ipv4_off_note', type: 'static', local: true, noLabel: true, visibleWhen: (v) => addressable(v) && !OSP.ipFamilyOn('inet'),
                    render: () => OSP.ipFamilyNote('inet')},
                {id: 'ipv4_mode', type: 'toggle', label: e.addressingMode, visibleWhen: addressable,
                    labels: {static: e.manual, dhcp: 'DHCP', none: e.none, keep: e.keep},
                    options: (fs, model) => model.filter((o) => o.value !== 'keep' || fs.record.ipv4_mode && OSP.model.selected(fs.record.ipv4_mode)[0] === 'keep')
                        .filter((o) => !isLoopback(fs.values) || LOOPBACK_V4.indexOf(o.value) !== -1)},
                /* High Availability: the address is the cluster address, shared by every member (no own address) */
                Object.assign({id: 'ipv4_address', required: true, ip: 'prefix'}, window.OSPolicyCluster && window.OSPolicyCluster.mgmt !== opts.id
                    ? {label: e.clusterIpv4, help: e.clusterAddressHelp} : {}, {visibleWhen: [{field: 'ipv4_mode', is: 'static'}, {field: 'kind', is: ADDRESSABLE}], clearWhenHidden: true}),
                {id: 'secondary', type: 'hidden'},
                {id: 'sec4_on', type: 'switch', local: true, label: e.secondaryIp, default: '0',
                    visibleWhen: (v) => addressable(v) && v.ipv4_mode === 'static' && !isNew},
                {id: 'sec4_list', type: 'static', label: '\u00a0', visibleWhen: (v) => addressable(v) && v.ipv4_mode === 'static' && v.sec4_on === '1',
                    render: () => secondaryEditor('inet')},
                {id: 'ipv6_off_note', type: 'static', local: true, noLabel: true, visibleWhen: (v) => addressable(v) && !OSP.ipFamilyOn('inet6'),
                    render: () => OSP.ipFamilyNote('inet6')},
                {id: 'ipv6_mode', type: 'toggle', label: e.ipv6AddressingMode, visibleWhen: addressable,
                    labels: {none: e.none, static: e.static, routed: e.routed, slaac: 'SLAAC', dhcp6: 'DHCPv6', track: e.delegated, keep: e.keep},
                    options: (fs, model) => model.filter((o) => o.value !== 'keep' || fs.record.ipv6_mode && OSP.model.selected(fs.record.ipv6_mode)[0] === 'keep')
                        .filter((o) => !isLoopback(fs.values) || LOOPBACK_V6.indexOf(o.value) !== -1)},
                {id: 'ipv6_address', label: e.ipv6Address, ip: 'prefix', required: true, visibleWhen: [{field: 'ipv6_mode', is: 'static'}, {field: 'kind', is: ADDRESSABLE}], clearWhenHidden: true},
                {id: 'ipv6_routed_prefix', required: true, ip: 'network', visibleWhen: [{field: 'ipv6_mode', is: 'routed'}, {field: 'kind', is: ADDRESSABLE}], clearWhenHidden: true},
                {id: 'ipv6_host', required: true, visibleWhen: [{field: 'ipv6_mode', is: 'routed'}, {field: 'kind', is: ADDRESSABLE}], clearWhenHidden: true},
                {id: 'ipv6_preview', type: 'static', label: e.resultingAddress, visibleWhen: [{field: 'ipv6_mode', is: 'routed'}, {field: 'kind', is: ADDRESSABLE}],
                    render: (fs) => el('div', {class: 'pn-preview', text: routedPreview(fs.get('ipv6_routed_prefix'), fs.get('ipv6_host')) || '–'})},
                {id: 'sec6_on', type: 'switch', local: true, label: e.secondaryIp6, default: '0',
                    visibleWhen: (v) => addressable(v) && v.ipv6_mode === 'static' && !isNew},
                {id: 'sec6_list', type: 'static', label: '\u00a0', visibleWhen: (v) => addressable(v) && v.ipv6_mode === 'static' && v.sec6_on === '1',
                    render: () => secondaryEditor('inet6')},
                {id: 'ipv6_pd_len', type: 'select', visibleWhen: [{field: 'ipv6_mode', is: 'dhcp6'}, {field: 'kind', is: ADDRESSABLE}]},
                {id: 'ipv6_track_interface', type: 'select', required: true, visibleWhen: [{field: 'ipv6_mode', is: 'track'}, {field: 'kind', is: ADDRESSABLE}]},
                {id: 'ipv6_prefix_id', required: true, visibleWhen: [{field: 'ipv6_mode', is: 'track'}, {field: 'kind', is: ADDRESSABLE}]},
                {id: 'vpn_tunnel_info', type: 'static', label: e.vpnTunnel || 'IPsec tunnel', visibleWhen: isVpnTunnel,
                    render: () => (vpnTunnel ? el('a', {href: '/ui/policy_vpn#edit=' + encodeURIComponent(vpnTunnel.uuid)},
                        [icon('fa-lock'), el('span', {text: ' ' + vpnTunnel.name + (vpnTunnel.remote_gateway ? ' (' + vpnTunnel.remote_gateway + ')' : '')})]) : '')},
                {id: 'vpn_tunnel_ip', local: true, label: e.vpnIp || 'IP', hint: '198.51.100.1', maxlength: 64, visibleWhen: isVpnTunnel,
                    help: e.vpnIpHelp},
                {id: 'vpn_tunnel_remote', local: true, label: e.vpnRemoteIp || 'Remote IP/Netmask', hint: '198.51.100.2/30', maxlength: 64,
                    visibleWhen: isVpnTunnel},
                {id: 'vpn_tunnel_ip6', local: true, label: e.vpnIp6 || 'IPv6 Address', hint: '2001:db8::1/127', maxlength: 64,
                    visibleWhen: isVpnTunnel},
                {id: 'vpn_tunnel_remote6', local: true, label: e.vpnRemoteIp6 || 'Remote IPv6 Address', hint: '2001:db8::2', maxlength: 64,
                    visibleWhen: isVpnTunnel}
            ]},
            {title: e.secAccess, fields: [
                {id: 'admin_access', type: 'checkboxes', multiple: true, label: 'IPv4', help: e.accessHelp},
                {id: 'admin_access6', type: 'checkboxes', multiple: true, label: 'IPv6',
                    /* VPN tunnels (IPsec, WireGuard, OpenVPN) may carry IPv6 whatever is set here: always offer IPv6 (the
                       rules follow the interface's current addresses) */
                    visibleWhen: (v) => (v.ipv6_mode && v.ipv6_mode !== 'none') || isVpnTunnel() || v.kind === 'tunnel'},
                {id: 'access_note', type: 'static', noLabel: true, visibleWhen: () => !opts.localInActive,
                    render: () => el('span', {class: 'pn-note', title: e.notEnforcedHelp}, [icon('fa-info-circle'), el('span', {text: ' ' + e.notEnforced})])}
            ]},
            /* reference layout: status, address range, netmask, gateway, DNS, lease time, advanced, assignment rules */
            {id: 'dhcp', title: e.secDhcp, family: 'inet', fields: [
                {id: 'dhcp_unavailable', type: 'static', label: e.dhcpServer, visibleWhen: (v) => linkLayer(v) && v.ipv4_mode !== 'static',
                    render: () => el('span', {class: 'pn-muted', text: e.dhcpNeedsStatic})},
                {id: 'dhcp_unmanaged', type: 'static', label: e.dhcpServer, visibleWhen: (v) => dhcpVisible(v) && unmanaged.v4.length > 0 && !scopeUuid,
                    render: () => unmanagedNode('v4')},
                {id: 'v4_enabled', type: 'toggle', local: true, label: e.dhcpStatus, default: '0',
                    visibleWhen: (v) => dhcpVisible(v) && !(unmanaged.v4.length > 0 && !scopeUuid),
                    options: [{value: '1', label: e.enabled, icon: 'fa-arrow-circle-up', variant: 'accept'},
                        {value: '0', label: e.disabled, icon: 'fa-arrow-circle-down', variant: 'deny'}]},
                {id: 'v4_role', type: 'toggle', local: true, label: e.dhcpMode, default: 'server', visibleWhen: (v) => dhcpOn(v),
                    options: [{value: 'server', label: e.modeServer}, {value: 'relay', label: e.modeRelay}]},
                {id: 'v4_relay', type: 'multitext', ip: 'host', local: true, label: e.relayServers, required: true, hint: '192.0.2.67',
                    help: e.relayHelp, addLabel: e.addServer, validateItem: (v) => (util.isIPv4(v) ? '' : e.invalidIp4),
                    visibleWhen: (v) => dhcpRelay(v)},
                {id: 'v4_range', local: true, ip: 'host', label: e.dhcpRange, required: true, hint: e.dhcpRangeHint, help: e.dhcpRangeHelp,
                    visibleWhen: (v) => dhcpServe(v)},
                {id: 'v4_start', type: 'hidden', local: true},
                {id: 'v4_end', type: 'hidden', local: true},
                {id: 'v4_netmask', type: 'static', label: e.netmask, visibleWhen: (v) => dhcpServe(v),
                    render: (fs) => el('span', {class: 'pn-readonly', text: netmaskOf(fs.get('ipv4_address')) || '–'})},
                {id: 'v4_gw_mode', type: 'toggle', local: true, label: e.dhcpGateway, default: 'interface', visibleWhen: (v) => dhcpServe(v),
                    options: [{value: 'interface', label: e.sameAsInterfaceIp}, {value: 'specify', label: e.specify}]},
                {id: 'v4_gateway', local: true, ip: 'host', label: e.gatewayAddress, required: true,
                    visibleWhen: (v) => dhcpServe(v) && v.v4_gw_mode === 'specify'},
                {id: 'v4_dns_mode', type: 'toggle', local: true, label: e.dhcpDnsServer, default: 'interface', visibleWhen: (v) => dhcpServe(v),
                    help: () => (systemDns.length ? OSP.fmt(e.systemDnsHelp, systemDns.join(', ')) : e.noSystemDnsHelp),
                    options: [{value: 'system', label: e.sameAsSystemDns}, {value: 'interface', label: e.sameAsInterfaceIp},
                        {value: 'specify', label: e.specify}]},
                {id: 'v4_dns', type: 'multitext', ip: 'host', local: true, label: e.dnsServers, required: true, hint: '192.0.2.53', addLabel: e.addServer,
                    validateItem: (v) => (util.isIPv4(v) ? '' : e.invalidIp4),
                    visibleWhen: (v) => dhcpServe(v) && v.v4_dns_mode === 'specify'},
                {id: 'lease_time', local: true, label: e.leaseTime, default: '86400', help: e.leaseTimeHelp, inputMode: 'numeric',
                    visibleWhen: (v) => dhcpServe(v) || v6Serve(v) || (raVisible(v) && v.v6_mode === 'slaac')},
                /* DHCP option 108 (RFC 8925): capable clients drop IPv4 and use IPv6 + NAT64, legacy clients keep IPv4 */
                {id: 'v4_v6only', type: 'switch', local: true, label: e.v6only, help: e.v6onlyHelp, default: '0', family: 'inet',
                    onLabel: e.enabled, offLabel: e.disabled, visibleWhen: (v) => dhcpServe(v)},
                {id: 'v4_v6only_wait', local: true, label: e.v6onlyWait, help: e.v6onlyWaitHelp, default: '1800', inputMode: 'numeric', family: 'inet',
                    visibleWhen: (v) => dhcpServe(v) && v.v4_v6only === '1'},
                {id: 'rules_state', type: 'hidden', local: true},
                {id: 'dhcp_rules', type: 'static', noLabel: true, className: 'pn-row-full',
                    visibleWhen: (v) => dhcpServe(v) && !!rules && !!(form && form.record && form.record.identifier),
                    render: () => (rules ? rules.node : '')},
                {id: 'v4_ntp_mode', type: 'toggle', local: true, advanced: true, label: e.ntpServer, default: 'none',
                    visibleWhen: (v) => dhcpServe(v), help: e.ntpHelp,
                    options: [{value: 'none', label: e.none}, {value: 'local', label: e.local}, {value: 'specify', label: e.specify}]},
                {id: 'v4_ntp', type: 'multitext', ip: 'host', local: true, advanced: true, label: e.ntpServers, required: true, hint: '192.0.2.123',
                    addLabel: e.addServer, validateItem: (v) => (util.isIPv4(v) ? '' : e.invalidIp4),
                    visibleWhen: (v) => dhcpServe(v) && v.v4_ntp_mode === 'specify'},
                {id: 'domain', local: true, advanced: true, label: e.dhcpDomain, help: e.dhcpDomainHelp,
                    visibleWhen: (v) => dhcpServe(v) || v6Serve(v) || (raVisible(v) && v.v6_mode === 'slaac')},
                {id: 'v4_options', type: 'hidden', local: true},
                {id: 'v4_opts_ui', type: 'static', advanced: true, className: 'pn-row-full',
                    visibleWhen: (v) => dhcpServe(v) && !!optsV4, render: () => (optsV4 ? optsV4.node : '')},
                {id: 'relay_agent_info', type: 'switch', local: true, advanced: true, label: e.relayAgent, default: '1',
                    help: e.relayAgentHelp, onLabel: e.enabled, offLabel: e.disabled, visibleWhen: (v) => dhcpRelay(v) || v6Relay(v)}
            ]},
            {id: 'ra', title: e.secRa, description: e.raHelp, family: 'inet6', fields: [
                {id: 'v6_mode', type: 'toggle', local: true, label: e.raMode, default: 'off', visibleWhen: raVisible,
                    help: e.raModeHelp,
                    options: [{value: 'off', label: e.off}, {value: 'slaac', label: 'SLAAC'},
                        {value: 'slaac_dns', label: e.raStateless}, {value: 'managed', label: e.raManaged}]},
                {id: 'v6_role', type: 'toggle', local: true, label: e.dhcpMode, default: 'server', visibleWhen: (v) => v6Stateful(v),
                    options: [{value: 'server', label: e.modeServer}, {value: 'relay', label: e.modeRelay}]},
                {id: 'v6_relay', type: 'multitext', ip: 'host', local: true, label: e.relayServers, required: true, hint: '2001:db8::547',
                    help: e.relay6Help, addLabel: e.addServer, validateItem: (v) => (util.isIPv6(v) ? '' : e.invalidIp6),
                    visibleWhen: (v) => v6Relay(v)},
                {id: 'v6_slaac', type: 'switch', local: true, label: e.raSlaac, default: '1', onLabel: e.raSlaacOn, offLabel: e.raSlaacOff,
                    visibleWhen: (v) => raVisible(v) && v.v6_mode === 'managed'},
                {id: 'v6_start', local: true, label: e.raStart, hint: '::1000', help: e.hostPartHelp,
                    visibleWhen: (v) => raVisible(v) && v.v6_mode === 'managed' && v.v6_role !== 'relay'},
                {id: 'v6_end', local: true, label: e.raEnd, hint: '::2000', visibleWhen: (v) => raVisible(v) && v.v6_mode === 'managed' && v.v6_role !== 'relay'},
                {id: 'v6_dns_mode', type: 'toggle', local: true, label: e.dhcpDnsServer, default: 'interface', help: e.rdnssHelp,
                    visibleWhen: (v) => v6Serve(v),
                    options: [{value: 'system', label: e.sameAsSystemDns}, {value: 'interface', label: e.sameAsInterfaceIp},
                        {value: 'specify', label: e.specify}]},
                {id: 'v6_dns', type: 'multitext', ip: 'host', local: true, label: e.dnsServers, required: true, hint: '2001:db8::53', addLabel: e.addServer,
                    validateItem: (v) => (util.isIPv6(v) ? '' : e.invalidIp6),
                    visibleWhen: (v) => v6Serve(v) && v.v6_dns_mode === 'specify'},
                {id: 'v6_flags', type: 'static', label: e.raFlags, visibleWhen: (v) => raVisible(v) && v.v6_mode !== 'off',
                    render: (fs) => raFlags(fs)},
                {id: 'ra_unmanaged', type: 'static', label: e.raMode, visibleWhen: (v) => linkLayer(v) && unmanaged.v6.length > 0 && !scopeUuid,
                    render: () => unmanagedNode('v6')},
                {id: 'rules6_state', type: 'hidden', local: true},
                {id: 'dhcp6_rules', type: 'static', noLabel: true, className: 'pn-row-full',
                    visibleWhen: (v) => v6Serve(v) && v.v6_mode === 'managed' && !!rules6 && !!(form && form.record && form.record.identifier),
                    render: () => (rules6 ? rules6.node : '')},
                {id: 'v6_domain_mode', type: 'toggle', local: true, advanced: true, label: e.domainSearch, default: 'same',
                    help: e.domainSearchHelp, visibleWhen: (v) => v6Serve(v),
                    options: [{value: 'same', label: e.sameAsV4Domain}, {value: 'specify', label: e.specify}]},
                {id: 'v6_domain_info', type: 'static', advanced: true, label: '\u00a0',
                    visibleWhen: (v) => v6Serve(v) && v.v6_domain_mode !== 'specify',
                    render: (fs) => el('span', {class: 'pn-readonly', text: fs.get('domain') || e.noDomain})},
                {id: 'v6_domains', type: 'multitext', local: true, advanced: true, label: e.domains, required: true,
                    hint: 'corp.example.com', addLabel: e.addDomain, validateItem: (v) => (util.isFqdn(v) || /^[A-Za-z0-9-]+$/.test(v) ? '' : e.invalidDomain),
                    visibleWhen: (v) => v6Serve(v) && v.v6_domain_mode === 'specify'},
                {id: 'v6_ra_priority', type: 'toggle', local: true, advanced: true, label: e.raPriority, default: '',
                    visibleWhen: (v) => raVisible(v) && v.v6_mode !== 'off',
                    options: [{value: 'low', label: e.low}, {value: '', label: e.medium}, {value: 'high', label: e.high}]},
                {id: 'v6_ra_interval', local: true, advanced: true, label: e.raInterval, hint: '600', help: e.raIntervalHelp,
                    visibleWhen: (v) => raVisible(v) && v.v6_mode !== 'off'},
                {id: 'v6_ra_lifetime', local: true, advanced: true, label: e.raLifetime, hint: '1800', help: e.raLifetimeHelp,
                    visibleWhen: (v) => raVisible(v) && v.v6_mode !== 'off'},
                {id: 'v6_ra_mtu', local: true, advanced: true, label: e.raMtu, hint: e.raMtuHint,
                    visibleWhen: (v) => raVisible(v) && v.v6_mode !== 'off'},
                {id: 'v6_options', type: 'hidden', local: true},
                {id: 'v6_opts_ui', type: 'static', advanced: true, className: 'pn-row-full',
                    visibleWhen: (v) => v6Serve(v) && !!optsV6,
                    render: () => (optsV6 ? optsV6.node : '')}
            ]},
            /* reference firewall "Network": device detection, LAN on by default, never on WAN */
            {id: 'network', title: e.secNetwork, fields: [
                {id: 'device_detection', type: 'switch', onLabel: e.enabled, offLabel: e.disabled,
                    visibleWhen: (v) => linkLayer(v) && !detectionWan(v)},
                {id: 'detection_note', type: 'static', label: e.deviceDetection || 'Device detection',
                    visibleWhen: (v) => linkLayer(v) && detectionWan(v),
                    render: () => el('span', {class: 'pn-muted', text: e.detectionWan || 'Not available on WAN interfaces.'})},
                /* reference "Security mode" (Captive Portal), "Authentication portal", "User access", the page after
                   the login; the login page settings and timeouts are advanced options */
                {id: 'cp_enabled', type: 'switch', local: true, label: e.securityMode || 'Security mode', default: '0',
                    onLabel: e.captivePortal || 'Captive Portal', offLabel: e.disabled, help: e.securityModeHelp,
                    visibleWhen: (v) => portalVisible(v) && !portal.unsupported},
                {id: 'cp_unsupported', type: 'static', label: e.securityMode || 'Security mode',
                    visibleWhen: (v) => portalVisible(v) && !!portal.unsupported,
                    render: () => el('span', {class: 'pn-muted', text: portal.unsupported})},
                {id: 'cp_mgmt_note', type: 'static', noLabel: true, visibleWhen: (v) => portalOn(v) && portal.callerOn,
                    render: () => el('div', {class: 'alert alert-warning pn-role-note'}, [icon('fa-exclamation-triangle'),
                        el('span', {text: ' ' + (e.portalMgmtNote || '')})])},
                {id: 'cp_auth_portal', type: 'toggle', local: true, label: e.authPortal || 'Authentication portal', default: 'local',
                    help: e.authPortalHelp, visibleWhen: portalOn,
                    options: [{value: 'local', label: e.local}, {value: 'external', label: e.external || 'External'}]},
                {id: 'cp_external_url', local: true, label: e.externalUrl || 'URL', required: true, hint: 'https://portal.example.com/login',
                    help: e.externalUrlHelp, maxlength: 512, visibleWhen: (v) => portalOn(v) && v.cp_auth_portal === 'external'},
                {id: 'cp_user_access', type: 'toggle', local: true, label: e.userAccess || 'User access', default: 'all',
                    help: e.userAccessHelp, visibleWhen: portalOn,
                    options: [{value: 'groups', label: e.restrictedGroups || 'Restricted to Groups'}, {value: 'all', label: e.allowAll || 'Allow all'}]},
                {id: 'cp_groups', type: 'picker', local: true, label: e.userGroups || 'User Groups', required: true,
                    visibleWhen: (v) => portalOn(v) && v.cp_user_access === 'groups',
                    picker: {title: e.userGroups || 'User Groups', sources: [groupSource], emptyValue: [], labels: {}}},
                {id: 'cp_redirect', type: 'toggle', local: true, label: e.redirectAfter || 'After login, open', default: 'original',
                    visibleWhen: portalOn,
                    options: [{value: 'original', label: e.originalRequest || 'Requested page'}, {value: 'specific', label: e.specificUrl || 'This URL'}]},
                {id: 'cp_redirect_url', local: true, label: e.redirectUrl || 'URL', required: true, hint: 'https://www.example.com/', maxlength: 512,
                    visibleWhen: (v) => portalOn(v) && v.cp_redirect === 'specific'},
                {id: 'cp_https', type: 'switch', local: true, advanced: true, label: e.portalHttps || 'HTTPS login page', default: '1',
                    onLabel: e.enabled, offLabel: e.disabled, help: e.portalHttpsHelp, visibleWhen: portalLocal},
                {id: 'cp_certificate', type: 'select', local: true, advanced: true, label: e.certificate || 'Certificate',
                    visibleWhen: (v) => portalLocal(v) && v.cp_https === '1', options: () => portal.certs},
                {id: 'cp_hostname', local: true, advanced: true, label: e.portalHost || 'Host name', maxlength: 255,
                    hint: e.portalHostHint || 'interface address', help: e.portalHostHelp, visibleWhen: portalLocal},
                {id: 'cp_title', local: true, advanced: true, label: e.portalTitle || 'Page title', maxlength: 80,
                    visibleWhen: portalLocal},
                {id: 'cp_message', type: 'textarea', local: true, advanced: true, label: e.portalMessage || 'Message', help: e.portalMessageHelp,
                    visibleWhen: portalLocal},
                {id: 'cp_disclaimer', type: 'switch', local: true, advanced: true, label: e.disclaimer || 'Disclaimer', default: '0',
                    onLabel: e.enabled, offLabel: e.disabled, help: e.disclaimerHelp, visibleWhen: portalLocal},
                {id: 'cp_timeout_mode', type: 'toggle', local: true, advanced: true, label: e.portalTimeout || 'Timeout', default: 'settings',
                    help: e.portalTimeoutHelp, visibleWhen: portalOn,
                    options: [{value: 'settings', label: e.authSettings || 'Authentication settings'}, {value: 'specify', label: e.specify}]},
                {id: 'cp_idle_timeout', local: true, advanced: true, label: e.idleTimeout || 'Idle timeout (min)', inputMode: 'numeric', hint: '0',
                    visibleWhen: (v) => portalOn(v) && v.cp_timeout_mode === 'specify'},
                {id: 'cp_hard_timeout', local: true, advanced: true, label: e.hardTimeout || 'Hard timeout (min)', inputMode: 'numeric', hint: '0',
                    visibleWhen: (v) => portalOn(v) && v.cp_timeout_mode === 'specify'},
                {id: 'cp_concurrent', type: 'switch', local: true, advanced: true, label: e.concurrent || 'Concurrent logins', default: '1',
                    onLabel: e.allowed || 'Allowed', offLabel: e.notAllowed || 'One device per user', help: e.concurrentHelp, visibleWhen: portalOn},
                {id: 'cp_exemptions', type: 'hidden', local: true},
                /* reference "Receive LLDP" / "Transmit LLDP": use the global setting, enable, disable */
                {id: 'lldp_rx', type: 'toggle', label: e.lldpRx, help: e.lldpHelp, visibleWhen: linkLayer,
                    options: [{value: '', label: e.lldpGlobal}, {value: 'enable', label: e.enabled}, {value: 'disable', label: e.disabled}]},
                {id: 'lldp_tx', type: 'toggle', label: e.lldpTx, visibleWhen: linkLayer,
                    options: [{value: '', label: e.lldpGlobal}, {value: 'enable', label: e.enabled}, {value: 'disable', label: e.disabled}]},
                {id: 'lldp_global_link', type: 'static', label: '\u00a0', visibleWhen: (v) => linkLayer(v) && (v.lldp_rx === '' || v.lldp_tx === ''),
                    render: () => el('a', {href: '/ui/policy/system_settings#lldp', class: 'pn-muted'},
                        [icon('fa-cog'), el('span', {text: ' ' + e.lldpGlobalLink})])}
            ]},
            /* reference "Network Exemptions" of the captive portal: create / edit / delete entries */
            {id: 'portal_exempt', title: e.secExemptions || 'Network Exemptions', description: e.exemptionsHelp, fields: [
                {id: 'cp_exempt_ui', type: 'static', noLabel: true, className: 'pn-row-full', visibleWhen: portalOn,
                    render: () => (exemptions ? exemptions.node : '')}
            ]},
            /* reference firewall "Traffic Shaping": class based shaping profiles (Policy & Objects > Traffic Shaping) */
            {id: 'shaping', title: e.secShaping || 'Traffic Shaping', fields: [
                {id: 'ts_egress', type: 'select', local: true, label: e.egressProfile || 'Outbound shaping profile',
                    help: e.egressProfileHelp, visibleWhen: () => !isNew && shaping.available, options: () => shaping.options},
                {id: 'ts_ingress', type: 'select', local: true, label: e.ingressProfile || 'Inbound shaping profile',
                    help: e.ingressProfileHelp, visibleWhen: () => !isNew && shaping.available, options: () => shaping.options}
            ]},
            {id: 'misc', title: e.secOther, fields: [
                {id: 'enable', type: 'switch', onLabel: e.enabled, offLabel: e.disabled,
                    help: () => (info && info.management ? OSP.fmt(e.mgmtLocked, info.management) : undefined)},
                {id: 'mtu', advanced: true, visibleWhen: addressable}
            ]}
        ];

        /* shaping profiles of the interface, kept by the traffic shaping module (saved after the interface) */
        function bwVisible(v) {
            return v.role === 'wan' || !!v.ts_egress || !!v.ts_ingress;
        }

        /* tunnel addresses live in the tunnel (PolicyVpn), loaded and saved next to the interface */
        function vpnLoad(f) {
            if (isNew || f.get('kind') !== 'tunnel' || !f.record.identifier) {
                return;
            }
            get('/api/policy_vpn/tunnels/interface/' + encodeURIComponent(f.record.identifier)).then((res) => {
                vpnTunnel = res.data && res.data.tunnel ? res.data.tunnel : null;
                if (!vpnTunnel) {
                    return;
                }
                f.fieldset.set('vpn_tunnel_ip', vpnTunnel.tunnel_ip || '', true);
                f.fieldset.set('vpn_tunnel_remote', vpnTunnel.tunnel_remote || '', true);
                f.fieldset.set('vpn_tunnel_ip6', vpnTunnel.tunnel_ip6 || '', true);
                f.fieldset.set('vpn_tunnel_remote6', vpnTunnel.tunnel_remote6 || '', true);
                vpnSnapshot = JSON.stringify(VPN_FIELDS.map((id) => f.get(id) || ''));
                f.fieldset.updateVisibility();
                f.fieldset.widgets.vpn_tunnel_info && f.fieldset.widgets.vpn_tunnel_info.refresh();
                f.initial = f.fieldset.snapshot();
                f._paintDirty && f._paintDirty();
            });
        }

        function vpnSave(ifkey, f) {
            const now = JSON.stringify(VPN_FIELDS.map((id) => f.get(id) || ''));
            if (!vpnTunnel || now === vpnSnapshot) {
                return Promise.resolve(true);
            }
            return OSP.List.api.post('/api/policy_vpn/tunnels/set_interface/' + encodeURIComponent(ifkey), {
                tunnel_ip: f.get('vpn_tunnel_ip') || '', tunnel_remote: f.get('vpn_tunnel_remote') || '',
                tunnel_ip6: f.get('vpn_tunnel_ip6') || '', tunnel_remote6: f.get('vpn_tunnel_remote6') || ''
            }).then((res) => {
                const data = res.data || {};
                if (data.result === 'saved') {
                    vpnSnapshot = now;
                    return true;
                }
                const v = {};
                Object.keys(data.validations || {}).forEach((k) => { v['netif.vpn_' + k] = data.validations[k]; });
                f.fieldset.showErrors(v, 'netif');
                f.showAlert(OSP.i18n.validationFailed || 'Validation failed', data.errorMessage ? [String(data.errorMessage)] : []);
                return false;
            });
        }

        function shapingLoad(f) {
            if (isNew) {
                return;
            }
            $.ajax({url: '/api/policy_shaper/objects/interfaces', dataType: 'json'}).done(function (answer) {
                const res = OSP.util.decodeResponse(answer || {});
                const row = ((res && res.rows) || []).find((r) => r.ifkey === opts.id);
                shaping.available = true;
                shaping.options = [{value: '', label: e.noProfile || 'None'}].concat((res.profiles || []).map((p) => ({value: p.value, label: p.label})));
                ['ts_egress', 'ts_ingress'].forEach(function (id) {
                    const widget = f.fieldset.widgets[id];
                    if (widget && widget.setOptions) {
                        widget.setOptions(shaping.options);
                    }
                    f.fieldset.set(id, row ? row[id === 'ts_egress' ? 'egress_profile' : 'ingress_profile'] : '', true);
                });
                f.fieldset.updateVisibility();
                f.initial = f.fieldset.snapshot();
                f._paintDirty && f._paintDirty();
            });
        }

        function shapingSave(ifkey, f) {
            if (!shaping.available) {
                return Promise.resolve(true);
            }
            return new Promise(function (resolve) {
                $.ajax({
                    type: 'POST', url: '/api/policy_shaper/objects/set_interface/' + encodeURIComponent(ifkey), dataType: 'json',
                    contentType: 'application/json',
                    data: JSON.stringify({interface: {egress_profile: f.get('ts_egress') || '', ingress_profile: f.get('ts_ingress') || ''}}),
                    complete: () => resolve(true)
                });
            });
        }

        function unmanagedNode(family) {
            const text = family === 'v4' ? unmanaged.v4.join(', ')
                : unmanaged.v6.map((m) => V6_LABEL()[m] || m).join(', ');
            return el('div', {class: 'pn-dhcp-summary'}, [
                el('div', {}, [icon('fa-check pn-ok'), el('span', {text: ' ' + t.enabled + ' · ' + text})]),
                el('div', {class: 'pn-muted', text: e.dhcpElsewhere})
            ]);
        }

        /*
         * Secondary IPv4 / additional IPv6 addresses (reference firewall "Secondary IP address"): one row per
         * address with its own administrative access, kept as JSON in the hidden "secondary" field.
         */
        const SEC_SERVICES = [['https', 'HTTPS'], ['http', 'HTTP'], ['ssh', 'SSH'], ['ping', 'PING'], ['snmp', 'SNMP']];
        const secNodes = {};
        function secondaryList() {
            try {
                const list = JSON.parse(form.get('secondary') || '[]');
                return Array.isArray(list) ? list : [];
            } catch (err) {
                return [];
            }
        }
        function secondaryWrite(list) {
            form.set('secondary', JSON.stringify(list));
        }
        function secondaryEditor(family) {
            const isV6 = family === 'inet6';
            if (!secNodes[family]) {
                secNodes[family] = el('div', {class: 'pn-secondary'});
            }
            const node = secNodes[family];
            clear(node);
            if (!form) {
                return node;
            }
            const all = secondaryList();
            const mine = all.filter((item) => String(item.address || '').indexOf(':') !== -1 === isV6);
            const rowsNode = el('div', {class: 'pn-secondary-rows'});
            const update = () => {
                const others = secondaryList().filter((item) => String(item.address || '').indexOf(':') !== -1 !== isV6);
                secondaryWrite(others.concat(mine.filter((item) => item.address !== '' || (item.admin_access || []).length)));
            };
            const paintRows = () => {
                clear(rowsNode);
                if (!mine.length) {
                    rowsNode.appendChild(el('div', {class: 'pn-muted', text: e.noSecondary}));
                }
                mine.forEach((item, idx) => {
                    const input = el('input', {type: 'text', class: 'form-control osp-input pn-secondary-addr', value: item.address || '',
                        placeholder: isV6 ? '2001:db8::10/64' : '192.0.2.10/24', 'aria-label': e.ipNetmask,
                        on: {
                            input: (ev) => { item.address = OSP.ip.normalize(ev.target.value.trim(), 'prefix').trim(); update(); },
                            /* "192.0.2.10 255.255.255.0" => "192.0.2.10/24", shown as it will be stored */
                            blur: (ev) => { ev.target.value = item.address || ''; }
                        }});
                    const checks = SEC_SERVICES.map(([key, label]) => {
                        const box = el('input', {type: 'checkbox', checked: (item.admin_access || []).indexOf(key) !== -1,
                            on: {change: (ev) => {
                                const set = new Set(item.admin_access || []);
                                if (ev.target.checked) {
                                    set.add(key);
                                } else {
                                    set.delete(key);
                                }
                                item.admin_access = Array.from(set);
                                update();
                            }}});
                        return el('label', {class: 'pn-secondary-check'}, [box, el('span', {text: ' ' + label})]);
                    });
                    const remove = el('button', {type: 'button', class: 'btn btn-default btn-xs', title: e.removeAddress,
                        'aria-label': e.removeAddress, on: {click: () => { mine.splice(idx, 1); update(); paintRows(); }}}, icon('fa-trash-o'));
                    rowsNode.appendChild(el('div', {class: 'pn-secondary-row'}, [input, el('div', {class: 'pn-secondary-checks'}, checks), remove]));
                });
            };
            paintRows();
            const add = el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => {
                mine.push({address: '', admin_access: []});
                paintRows();
                const inputs = rowsNode.querySelectorAll('.pn-secondary-addr');
                if (inputs.length) {
                    inputs[inputs.length - 1].focus();
                }
            }}}, [icon('fa-plus'), el('span', {text: ' ' + e.addAddress})]);
            append(node, [el('div', {class: 'pn-secondary-head'}, [el('span', {text: e.ipNetmask}), el('span', {text: e.adminAccessCol})]),
                rowsNode, add]);
            return node;
        }

        /** 255.255.255.0 for "192.0.2.1/24" */
        function netmaskOf(cidr) {
            const bits = parseInt(String(cidr || '').split('/')[1], 10);
            if (!util.isIPv4(String(cidr || '').split('/')[0]) || !(bits >= 0 && bits <= 32)) {
                return '';
            }
            const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
            return [24, 16, 8, 0].map((sh) => (mask >>> sh) & 255).join('.');
        }

        /** "a - b", "a-b" or "a b" into [start, end] */
        function parseRange(text) {
            const parts = String(text || '').trim().split(/\s*[-–\s]\s*/).filter((p) => p !== '');
            return [parts[0] || '', parts[1] || ''];
        }

        /** which flags the router advertisements carry, spelled out */
        function raFlags(fs) {
            const mode = fs.get('v6_mode');
            const m = mode === 'managed';
            const o = mode === 'slaac_dns' || mode === 'managed';
            const a = mode === 'slaac' || mode === 'slaac_dns' || (m && fs.get('v6_slaac') === '1');
            const flag = (name, on, title) => el('span', {class: 'pn-flag-chip' + (on ? ' is-on' : ''), title: title}, name + (on ? ' = 1' : ' = 0'));
            return el('div', {class: 'pn-flags'}, [
                flag('M', m, e.flagM), flag('O', o, e.flagO), flag('A', a, e.flagA),
                el('span', {class: 'pn-muted', text: e.flagsNote})
            ]);
        }

        /** the scope as it would be stored, local helper fields resolved */
        function scopeValues(raw) {
            const scope = {};
            DHCP_FIELDS.forEach((id) => {
                const value = form.get(id) ?? '';
                scope[id] = Array.isArray(value) ? value.filter((x) => String(x).trim() !== '').join(',') : value;
            });
            const range = parseRange(form.get('v4_range'));
            scope.v4_start = range[0];
            scope.v4_end = range[1];
            if (form.get('v4_gw_mode') !== 'specify') {
                scope.v4_gateway = '';
            }
            if (scope.v4_dns_mode !== 'specify') {
                scope.v4_dns = '';
            }
            if (scope.v4_ntp_mode !== 'specify') {
                scope.v4_ntp = '';
            }
            if (scope.v6_dns_mode !== 'specify') {
                scope.v6_dns = '';
            }
            if (scope.v6_domain_mode !== 'specify') {
                scope.v6_domains = '';
            }
            if (scope.v4_role !== 'relay') {
                scope.v4_relay = '';
            }
            if (scope.v6_role !== 'relay') {
                scope.v6_relay = '';
            }
            /* hidden by the addressing or the role: off, the other settings are kept */
            if (raw) {
                return scope;
            }
            if (!dhcpVisible(form.fieldset.values) || (unmanaged.v4.length && !scopeUuid)) {
                scope.v4_enabled = '0';
            }
            if (!raVisible(form.fieldset.values) && !(unmanaged.v6.length && !scopeUuid)) {
                scope.v6_mode = 'off';
            }
            return scope;
        }

        function dhcpSnapshot(raw) {
            return JSON.stringify(scopeValues(raw));
        }

        function loadScope(ifkey) {
            const fill = (record) => {
                const fs = form.fieldset;
                DHCP_FIELDS.forEach((id) => {
                    const raw = record[id];
                    if (raw === undefined) {
                        return;
                    }
                    let value = OSP.model.isOptionMap(raw) ? (OSP.model.selected(raw)[0] || '') : String(raw);
                    if (LIST_FIELDS.indexOf(id) !== -1) {
                        value = OSP.model.isOptionMap(raw) ? OSP.model.selected(raw) : String(raw).split(',').filter((x) => x !== '');
                    }
                    fs.set(id, value, true);
                });
                fs.set('v4_range', fs.get('v4_start') ? fs.get('v4_start') + '-' + fs.get('v4_end') : '', true);
                fs.set('v4_gw_mode', fs.get('v4_gateway') ? 'specify' : 'interface', true);
                optsV4 && optsV4.set(fs.get('v4_options'));
                optsV6 && optsV6.set(fs.get('v6_options'));
                /* open the sections' advanced options when something in them is set */
                if ((fs.get('v4_ntp_mode') || 'none') !== 'none' || !!fs.get('domain') || !!fs.get('v4_options')) {
                    form.setAdvanced('dhcp', true);
                }
                if (!!fs.get('v6_options') || fs.get('v6_domain_mode') === 'specify' || !!fs.get('v6_ra_priority') || !!fs.get('v6_ra_interval') ||
                    !!fs.get('v6_ra_lifetime') || !!fs.get('v6_ra_mtu')) {
                    form.setAdvanced('ra', true);
                }
                servedBefore = fs.get('v4_enabled') === '1' || (fs.get('v6_mode') || 'off') !== 'off';
                fs.updateVisibility();
                fs.widgets.role_note && fs.widgets.role_note.refresh();
                ['v6_flags', 'dhcp_unmanaged', 'ra_unmanaged', 'v4_netmask'].forEach((id) => fs.widgets[id] && fs.widgets[id].refresh());
                [rules, rules6].forEach((r) => r && r.refresh());
                /* as stored: a role that hides the DHCP server makes the forced "off" a change to save */
                scopeSnapshot = dhcpSnapshot(true);
                form.initial = form.fieldset.snapshot();
                form._paintDirty();
                form._paintSections();
            };
            OSP.List.api.get('/api/policy_net/dhcp/system', {}, true).then((res) => {
                systemDns = res.ok && res.data && Array.isArray(res.data.dns) ? res.data.dns : [];
                systemDns6 = res.ok && res.data && Array.isArray(res.data.dns6) ? res.data.dns6 : [];
                const row6 = form.fieldset.rows.v6_dns_mode;
                const help6 = row6 ? row6.querySelector('.osp-help') : null;
                if (help6) {
                    help6.textContent = systemDns6.length ? OSP.fmt(e.systemDns6Help, systemDns6.join(', ')) : e.noSystemDns6Help;
                }
                /* the help text was rendered before the system values arrived */
                const row = form.fieldset.rows.v4_dns_mode;
                const help = row ? row.querySelector('.osp-help') : null;
                const text = systemDns.length ? OSP.fmt(e.systemDnsHelp, systemDns.join(', ')) : e.noSystemDnsHelp;
                if (help) {
                    help.textContent = text;
                }
                const btn = row ? row.querySelector('.osp-help-btn') : null;
                if (btn) {
                    btn.title = text;
                }
            });
            const rulesLoaded = loadRules(ifkey);
            const search = ifkey ? OSP.List.api.get('/api/policy_net/dhcp/search_scope', {interface: ifkey}, true)
                : Promise.resolve({ok: true, data: {rows: []}});
            return search.then((res) => {
                const rows = res.ok && res.data && Array.isArray(res.data.rows) ? res.data.rows : [];
                scopeUuid = rows.length ? rows[0].uuid : '';
                return OSP.List.api.get('/api/policy_net/dhcp/get_scope/' + encodeURIComponent(scopeUuid), {}, true);
            }).then((res) => fill(res.ok && res.data && res.data.scope ? res.data.scope : {}))
                .then(() => rulesLoaded)
                .then(() => new Promise((resolve) => window.setTimeout(resolve, 50)));
        }

        /** both rule lists (DHCPv4, DHCPv6), clean afterwards */
        function loadRules(ifkey) {
            if (!ifkey) {
                return Promise.resolve();
            }
            return Promise.all([rules ? rules.load(ifkey) : null, rules6 ? rules6.load(ifkey) : null]).then(() => {
                rules && form.fieldset.set('rules_state', rules.state(), true);
                rules6 && form.fieldset.set('rules6_state', rules6.state(), true);
                form.initial = form.fieldset.snapshot();
                form._paintDirty();
            });
        }

        /** commit DHCPv4 then DHCPv6 rules (they may touch the same device: field level changes only) */
        function commitRules(ifkey) {
            const lists = [rules, rules6].filter((r) => r && r.dirty());
            const total = {ok: true, changed: false, errors: []};
            return lists.reduce((p, r) => p.then(() => r.commit(ifkey).then((res) => {
                total.ok = total.ok && res.ok;
                total.changed = total.changed || res.changed;
                total.errors = total.errors.concat(res.errors);
            })), Promise.resolve()).then(() => total);
        }

        /**
         * after the interface is saved: store its DHCP scope and the staged assignment rules, then apply once
         * (only DHCP when only the scope changed; DHCP, DNS names and address objects when rules changed)
         */
        function saveScope(ifkey) {
            const scopeChanged = dhcpSnapshot() !== scopeSnapshot;
            const rulesChanged = (!!rules && rules.dirty()) || (!!rules6 && rules6.dirty());
            if (!scopeChanged && !rulesChanged) {
                return Promise.resolve(true);
            }
            const storeScope = () => {
                if (!scopeChanged) {
                    return Promise.resolve(true);
                }
                const scope = Object.assign(scopeValues(), {interface: ifkey});
                const url = scopeUuid ? '/api/policy_net/dhcp/set_scope/' + encodeURIComponent(scopeUuid) : '/api/policy_net/dhcp/add_scope';
                /* applied below, once for scope and rules */
                return OSP.List.api.post(url + '?autoapply=0', {scope: scope, autoapply: '0'}).then((res) => {
                    if (res.data && res.data.result === 'saved') {
                        scopeUuid = scopeUuid || res.data.uuid || '';
                        return true;
                    }
                    const validations = Object.assign({}, (res.data && res.data.validations) || {});
                    ['v4_start', 'v4_end'].forEach((k) => {
                        if (validations['scope.' + k] !== undefined) {
                            validations['scope.v4_range'] = validations['scope.' + k];
                            delete validations['scope.' + k];
                        }
                    });
                    const unmatched = form.fieldset.showErrors(validations, 'scope');
                    form._paintAdvanced();
                    form.showAlert(e.dhcpSaveFailed, unmatched);
                    return false;
                });
            };
            return storeScope().then((ok) => {
                if (!ok) {
                    return false;
                }
                const storeRules = rulesChanged ? commitRules(ifkey) : Promise.resolve({ok: true, changed: false, errors: []});
                return storeRules.then((result) => {
                    const applyUrl = result.changed ? '/api/policy_net/devices/apply' : '/api/policy_net/dhcp/apply_dhcp';
                    return OSP.List.api.post(applyUrl, {}).then((applied) => {
                        if (!applied.data || applied.data.status !== 'ok') {
                            form.showAlert(e.dhcpApplyFailed, applied.data && applied.data.status_msg ? [applied.data.status_msg] : []);
                            return false;
                        }
                        scopeSnapshot = dhcpSnapshot();
                        if (!result.ok) {
                            form.showAlert(e.rulesSaveFailed, result.errors);
                            return loadRules(ifkey).then(() => false);
                        }
                        return true;
                    });
                });
            });
        }

        function paintAside() {
            clear(asideNode);
            if (isNew) {
                append(asideNode, [el('h3', {class: 'osp-aside-title', text: e.asideNew}), el('p', {class: 'pn-muted', text: e.asideNewHelp})]);
                return;
            }
            if (!info) {
                return;
            }
            const refs = info.reference_entries || [];
            const dl = el('dl', {class: 'pn-info'}, [
                el('dt', {text: e.status}), el('dd', {}, linkNode(info.link, info.speed)),
                el('dt', {text: e.device}), el('dd', {}, el('code', {text: info.device})),
                info.identifier ? el('dt', {text: e.identifier}) : null, info.identifier ? el('dd', {}, el('code', {text: info.identifier})) : null,
                info.mac ? el('dt', {text: e.mac}) : null, info.mac ? el('dd', {}, el('code', {text: info.mac})) : null,
                el('dt', {text: t.referencesTitle + ' (' + refs.length + ')'}),
                el('dd', {}, refs.length ? el('ul', {class: 'ospl-refs-aside'}, refs.map((r) => el('li', {class: r.disabled ? 'ospl-refs-off' : ''}, [
                    el('span', {class: 'ospl-refs-type', text: r.type}), OSP.Refs.link(r),
                    r.field ? el('span', {class: 'ospl-refs-field', text: r.field}) : null, OSP.Refs.notes(r)
                ]))) : el('span', {class: 'pn-muted', text: t.noReferences}))
            ]);
            append(asideNode, [el('h3', {class: 'osp-aside-title', text: e.asideTitle}), dl]);
            /* LLDP neighbours of this interface (a loopback has no link) */
            if (info.identifier && info.kind !== 'loopback') {
                const box = el('div', {class: 'pn-lldp-aside'});
                asideNode.appendChild(box);
                get('/api/policy_net/lldp/neighbors?interface=' + encodeURIComponent(info.identifier)).then((res) => {
                    const rows = (res.data && res.data.rows) || [];
                    if (!res.data || res.data.available !== '1') {
                        return;
                    }
                    append(box, [el('dt', {class: 'pn-lldp-title', text: e.lldpNeighbors + ' (' + rows.length + ')'}),
                        rows.length ? el('ul', {class: 'pn-lldp-list'}, rows.map((n) => el('li', {}, [
                            el('strong', {text: n.chassis || n.chassis_id}),
                            el('div', {class: 'pn-muted', text: [n.port_descr || n.port_id, (n.mgmt_ip || []).join(', '), (n.capabilities || []).join(', ')]
                                .filter(Boolean).join(' · ')})
                        ]))) : el('span', {class: 'pn-muted', text: e.lldpNone})]);
                });
            }
        }

        function portalValues(f) {
            const out = {};
            PORTAL_FIELDS.forEach((id) => {
                const v = f.get(id);
                out[id] = Array.isArray(v) ? v.join(',') : String(v === undefined || v === null ? '' : v);
            });
            return JSON.stringify(out);
        }

        function portalLoad(f) {
            if (isNew) {
                return;
            }
            get('/api/policy_portal/portal/get/' + encodeURIComponent(opts.id)).then((res) => {
                const data = res.data || {};
                if (!data.portal) {
                    return;
                }
                const p = data.portal;
                portal.available = true;
                portal.unsupported = data.unsupported || '';
                portal.callerOn = !!data.caller_on_interface;
                portal.groups = data.groups || [];
                portal.certs = (data.certificates || []).map((c) => ({value: c.value, label: c.label}));
                f.fieldset.widgets.cp_certificate && f.fieldset.widgets.cp_certificate.setOptions &&
                    f.fieldset.widgets.cp_certificate.setOptions(portal.certs);
                portal.status = data.status || null;
                const set = (id, v) => f.fieldset.set(id, v, true);
                set('cp_enabled', p.enabled === '1' ? '1' : '0');
                set('cp_auth_portal', p.auth_portal || 'local');
                set('cp_external_url', p.external_url || '');
                set('cp_user_access', p.user_access || 'all');
                set('cp_groups', p.groups || []);
                set('cp_redirect', p.redirect || 'original');
                set('cp_redirect_url', p.redirect_url || '');
                set('cp_timeout_mode', p.timeout_mode || 'settings');
                set('cp_idle_timeout', p.idle_timeout || '0');
                set('cp_hard_timeout', p.hard_timeout || '0');
                set('cp_concurrent', p.concurrent === '0' ? '0' : '1');
                set('cp_title', p.title || '');
                set('cp_message', p.message || '');
                set('cp_disclaimer', p.disclaimer === '1' ? '1' : '0');
                set('cp_https', p.https === '0' ? '0' : '1');
                set('cp_certificate', p.certificate || '');
                set('cp_hostname', p.hostname || '');
                if (exemptions) {
                    exemptions.set(p.exemptions || []);
                }
                set('cp_exemptions', JSON.stringify(exemptions ? exemptions.get() : (p.exemptions || [])));
                const title = f.fieldset.widgets.cp_title && f.fieldset.widgets.cp_title.focusNode;
                if (title) {
                    title.placeholder = f.get('descr') || String(opts.id).toUpperCase();
                }
                if (p.title || p.message || p.disclaimer === '1' || p.timeout_mode === 'specify' || p.concurrent === '0' ||
                    p.https === '0' || p.certificate || p.hostname) {
                    f.setAdvanced('network', true);
                }
                portal.snapshot = portalValues(f);
                f.fieldset.updateVisibility();
                ['cp_unsupported', 'cp_mgmt_note', 'cp_exempt_ui'].forEach((id) => f.fieldset.widgets[id] && f.fieldset.widgets[id].refresh());
                exemptions && exemptions.refresh();
                f.initial = f.fieldset.snapshot();
                f._paintDirty && f._paintDirty();
            });
        }

        function portalSave(ifkey, f) {
            if (!portal.available || portal.unsupported) {
                return Promise.resolve(true);
            }
            const now = portalValues(f);
            if (now === portal.snapshot) {
                return Promise.resolve(true);
            }
            const v = (id) => String(f.get(id) || '');
            const groups = f.get('cp_groups');
            return OSP.List.api.post('/api/policy_portal/portal/set/' + encodeURIComponent(ifkey), {portal: {
                enabled: v('cp_enabled') === '1' ? '1' : '0', auth_portal: v('cp_auth_portal'), external_url: v('cp_external_url'),
                user_access: v('cp_user_access'), groups: Array.isArray(groups) ? groups.join('\n') : String(groups || ''),
                redirect: v('cp_redirect'), redirect_url: v('cp_redirect_url'), timeout_mode: v('cp_timeout_mode'),
                idle_timeout: v('cp_idle_timeout') || '0', hard_timeout: v('cp_hard_timeout') || '0', concurrent: v('cp_concurrent') === '0' ? '0' : '1',
                title: v('cp_title'), message: v('cp_message'), disclaimer: v('cp_disclaimer') === '1' ? '1' : '0',
                https: v('cp_https') === '0' ? '0' : '1', certificate: v('cp_certificate'), hostname: v('cp_hostname'),
                exemptions: JSON.stringify(exemptions ? exemptions.get() : [])
            }}).then((res) => {
                const data = res.data || {};
                if (data.result === 'saved') {
                    portal.snapshot = now;
                    if (data.errors && data.errors.length) {
                        f.showAlert(e.portalApplyFailed || 'The captive portal was saved, applying it reported:', data.errors.map(String));
                        return false;
                    }
                    return true;
                }
                const errs = {};
                Object.keys(data.validations || {}).forEach((k) => {
                    errs['netif.' + k.replace(/^portal\./, 'cp_').replace(/^cp_exemptions$/, 'cp_exempt_ui')] = data.validations[k];
                });
                f.fieldset.showErrors(errs, 'netif');
                f.showAlert(OSP.i18n.validationFailed || 'Validation failed', Object.values(data.validations || {}).map(String));
                return false;
            });
        }

        form = new OSP.Form(target, {
            modelKey: 'netif',
            getUrl: API + 'get_item/',
            addUrl: API + 'add_item',
            setUrl: API + 'set_item/',
            uuid: opts.id || '',
            formXml: opts.formXml,
            returnUrl: '/ui/policy_net/interfaces',
            title: () => (isNew ? e.titleNew : e.titleEdit),
            subtitle: (f) => (!isNew && f.record ? f.get('name') + (f.get('descr') ? ' (' + f.get('descr') + ')' : '') : ''),
            sections: sections,
            aside: (f, node) => {
                node.appendChild(asideNode);
                paintAside();
            },
            onLoaded: (f) => {
                shapingLoad(f);
                portalLoad(f);
                vpnLoad(f);
                if (f.get('mtu')) {
                    f.setAdvanced('misc', true);
                }
                /* lists measure their width when shown */
                f.on('advanced', () => [optsV4, optsV6].forEach((x) => x && x.refresh()));
                /* secondary address lists open when the interface has some */
                const secs = secondaryList();
                f.fieldset.set('sec4_on', secs.some((x) => String(x.address).indexOf(':') === -1) ? '1' : '0', true);
                f.fieldset.set('sec6_on', secs.some((x) => String(x.address).indexOf(':') !== -1) ? '1' : '0', true);
                f.fieldset.updateVisibility();
                ['sec4_list', 'sec6_list'].forEach((id) => f.fieldset.widgets[id] && f.fieldset.widgets[id].refresh());
                f.initial = f.fieldset.snapshot();
                const alias = f.fieldset.widgets.descr && f.fieldset.widgets.descr.focusNode;
                if (alias && f.record.identifier) {
                    alias.placeholder = String(f.record.identifier).toUpperCase();
                } else if (alias) {
                    alias.placeholder = e.aliasHint || '';
                }
                if (isNew) {
                    const r = OSP.model.isOptionMap(f.record.role) ? (OSP.model.selected(f.record.role)[0] || '') : f.get('role');
                    f.set('lldp_rx', r === 'wan' ? 'enable' : '');
                    f.set('lldp_tx', r === 'lan' ? 'enable' : '');
                    f.set('kind', opts.kind || 'vlan');
                    f.initial = f.fieldset.snapshot();
                } else {
                    ['vlan_parent', 'vlan_tag'].forEach((id) => f.fieldset.widgets[id] && f.fieldset.widgets[id].setDisabled(true));
                    ['ipv4_mode', 'ipv6_mode'].forEach((id) => f.fieldset.refreshOptions(id));
                    get(API + 'info/' + encodeURIComponent(opts.id)).then((res) => {
                        info = res.data && res.data.interface ? res.data.interface : null;
                        unmanaged.v4 = (info && info.dhcp && info.dhcp.v4) || [];
                        unmanaged.v6 = (info && info.dhcp && info.dhcp.v6) || [];
                        if (info && info.management && f.get('enable') === '1') {
                            /* this session or the anti-lockout rule depends on it: keep it enabled */
                            f.fieldset.widgets.enable.setDisabled(true);
                            const row = f.fieldset.rows.enable;
                            const control = row ? row.querySelector('.osp-control') : null;
                            if (control) {
                                control.appendChild(el('div', {class: 'osp-help pn-note', text: OSP.fmt(e.mgmtLocked, info.management)}));
                            }
                        }
                        paintAside();
                        return loadScope(f.record.identifier);
                    }).then(() => {
                        if (window.location.hash === '#dhcp' && f.sectionNodes && f.sectionNodes.dhcp) {
                            f.sectionNodes.dhcp.scrollIntoView({block: 'start'});
                        }
                    });
                }
                if (isNew) {
                    loadScope('');
                }
                f.fieldset.widgets.kind_info && f.fieldset.widgets.kind_info.refresh();
            },
            onSaved: (data, f) => {
                const ifkey = data.uuid || f.uuid;
                if (f.isNew) {
                    /* the interface exists now: further saves change it instead of creating another one */
                    f.isNew = false;
                    f.uuid = ifkey;
                    window.history.replaceState(null, '', EDIT + encodeURIComponent(ifkey));
                }
                f._setSaving(true);
                shapingSave(ifkey, f).then(() => vpnSave(ifkey, f)).then((vpnOk) => (vpnOk ? portalSave(ifkey, f) : false))
                    .then((portalOk) => (portalOk ? saveScope(ifkey) : false)).then((ok) => {
                    f._setSaving(false);
                    if (ok) {
                        f.leave();
                    }
                });
            },
            onChange: (id, value, f) => {
                if (id === 'kind') {
                    /* loopback: no DHCP client, SLAAC, DHCPv6, delegated or routed prefix; no link layer */
                    ['ipv4_mode', 'ipv6_mode'].forEach((m) => f.fieldset.refreshOptions(m));
                    if (value === 'loopback') {
                        if (LOOPBACK_V4.indexOf(f.get('ipv4_mode')) === -1) {
                            f.set('ipv4_mode', 'static');
                        }
                        if (LOOPBACK_V6.indexOf(f.get('ipv6_mode')) === -1) {
                            f.set('ipv6_mode', 'none');
                        }
                        f.set('device_detection', '0');
                        f.set('lldp_rx', 'disable');
                        f.set('lldp_tx', 'disable');
                    } else if (f.get('lldp_rx') === 'disable' && f.get('lldp_tx') === 'disable') {
                        const r = f.get('role');
                        f.set('device_detection', r === 'lan' && !f.record.detection_blocked ? '1' : '0');
                        f.set('lldp_rx', r === 'wan' ? 'enable' : '');
                        f.set('lldp_tx', r === 'lan' ? 'enable' : '');
                    }
                }
                if (id === 'ipv6_routed_prefix' || id === 'ipv6_host') {
                    f.fieldset.widgets.ipv6_preview.refresh();
                }
                if ((id === 'v6_mode' || id === 'v6_slaac') && f.fieldset.widgets.v6_flags) {
                    f.fieldset.widgets.v6_flags.refresh();
                }
                if (id === 'v4_enabled' && value === '1' && !f.get('v4_range')) {
                    const range = suggestRange(f.get('ipv4_address'));
                    if (range) {
                        f.set('v4_range', range[0] + '-' + range[1]);
                    }
                }
                if ((id === 'sec4_on' || id === 'sec6_on') && value === '0') {
                    /* switched off: the addresses of that family go (as on the reference) */
                    const v6 = id === 'sec6_on';
                    secondaryWrite(secondaryList().filter((x) => String(x.address).indexOf(':') !== -1 !== v6));
                }
                if (id === 'sec4_on' || id === 'sec6_on') {
                    f.fieldset.widgets[id === 'sec4_on' ? 'sec4_list' : 'sec6_list'] &&
                        f.fieldset.widgets[id === 'sec4_on' ? 'sec4_list' : 'sec6_list'].refresh();
                }
                if (id === 'role' && !isLoopback(f.fieldset.values)) {
                    /* the reference resets device detection to the role default: LAN on, others off */
                    f.set('device_detection', value === 'lan' && !(f.record && f.record.detection_blocked) ? '1' : '0');
                    /* and LLDP: LAN transmits, WAN receives, the rest uses the global setting */
                    f.set('lldp_rx', value === 'wan' ? 'enable' : '');
                    f.set('lldp_tx', value === 'lan' ? 'enable' : '');
                }
                if (id === 'v4_enabled' && rules) {
                    rules.refresh();
                }
                if ((id === 'v6_mode' || id === 'v6_start' || id === 'v6_end' || id === 'role') && rules6) {
                    rules6.refresh();
                }
                if (id === 'v4_range') {
                    const range = parseRange(value);
                    f.fieldset.set('v4_start', range[0], true);
                    f.fieldset.set('v4_end', range[1], true);
                    if (rules) {
                        rules.refresh();
                    }
                }
                if (id === 'cp_enabled' && exemptions) {
                    ['cp_mgmt_note', 'cp_exempt_ui'].forEach((w) => f.fieldset.widgets[w] && f.fieldset.widgets[w].refresh());
                    exemptions.refresh();
                }
                if (id === 'domain' && f.fieldset.widgets.v6_domain_info) {
                    f.fieldset.widgets.v6_domain_info.refresh();
                }
                if (id === 'ipv4_address' && f.fieldset.widgets.v4_netmask) {
                    f.fieldset.widgets.v4_netmask.refresh();
                }
            },
            beforeSave: (record) => {
                delete record.kind_info;
                delete record.device_info;
                delete record.ipv6_preview;
                DHCP_FIELDS.forEach((id) => { delete record[id]; });
                ['v4_range', 'v4_gw_mode', 'v4_netmask', 'rules_state', 'dhcp_rules', 'rules6_state', 'dhcp6_rules',
                    'sec4_list', 'sec6_list', 'v4_opts_ui', 'v6_opts_ui', 'v6_domain_info'].forEach((id) => { delete record[id]; });
                delete record.access_note;
                if (detectionWan(record)) {
                    record.device_detection = '0';
                }
                delete record.detection_note;
                delete record.detection_blocked;
                PORTAL_FIELDS.concat(['cp_unsupported', 'cp_mgmt_note', 'cp_exempt_ui']).forEach((id) => { delete record[id]; });
                VPN_FIELDS.concat(['vpn_tunnel_info']).forEach((id) => { delete record[id]; });
                return record;
            }
        });
        /* errors of the hidden "secondary" field belong to the visible address list */
        const showErrors = form.fieldset.showErrors.bind(form.fieldset);
        form.fieldset.showErrors = function (validations, prefix) {
            const mapped = Object.assign({}, validations || {});
            if (mapped['netif.secondary'] !== undefined) {
                const v6Only = !form.fieldset.isVisible(form.fieldset.field('sec4_list'));
                mapped['netif.' + (v6Only ? 'sec6_list' : 'sec4_list')] = mapped['netif.secondary'];
                delete mapped['netif.secondary'];
            }
            return showErrors(mapped, prefix);
        };
        form.load();
        return form;
    };

    PN.linkNode = linkNode;
    PN.typeText = typeText;
    PN.roleTitle = roleTitle;
    PN.KIND_ICON = KIND_ICON;
    PN.API = API;
})(window, jQuery);
