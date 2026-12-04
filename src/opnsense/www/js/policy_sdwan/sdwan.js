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

/**
 * Network: SD-WAN page (views/OPNsense/PolicySdwan/index.volt): tabs SD-WAN Zones, SD-WAN Rules and Performance
 * SLAs, full page editors of the same URL (#new-member, #edit-zone=<uuid>, #edit-sla=<uuid>, #edit-rule=<uuid>,
 * #edit-implicit=1), monitor charts (member bandwidth on the zones tab, latency / jitter / packet loss of the
 * selected performance SLA). Built on the shared os-policy components (list, form, picker, objects, page tabs).
 *
 *   OSPolicy.Sdwan.init(strings)   strings: translated texts (see index.volt)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_sdwan/';
    const PAGE = '/ui/policy_sdwan';
    const FLASH = 'ospolicy.flash.sdwan';
    const TABS = ['zones', 'rules', 'slas'];
    const TAB_KEY = 'ospolicy.sdwan.tab';
    /* categorical series colours (fixed order, a member keeps its colour), light and dark surface steps */
    const SERIES = {
        light: ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2', '#ec4647'],
        dark: ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263']
    };
    let tr = {};
    let names = {};

    const Sdwan = OSP.Sdwan = {};

    /* ------------------------------------------------------------------------------------ */
    /* helpers                                                                              */
    /* ------------------------------------------------------------------------------------ */

    function searchFull(url) {
        return new Promise(function (resolve) {
            $.ajax({
                type: 'POST', url: url, dataType: 'json', contentType: 'application/json',
                data: JSON.stringify({current: 1, rowCount: -1, sort: {}, searchPhrase: ''}),
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : {rows: []})
            });
        });
    }

    function getJson(url, quiet) {
        return L.api.get(url, {}, quiet).then((res) => (res.ok ? res.data : null));
    }

    function fmtBps(bps) {
        if (bps === null || bps === undefined) {
            return '';
        }
        const units = ['bps', 'kbps', 'Mbps', 'Gbps'];
        let value = Number(bps);
        let unit = 0;
        while (value >= 1000 && unit < units.length - 1) {
            value /= 1000;
            unit++;
        }
        return (unit === 0 ? Math.round(value) : value.toFixed(value < 10 ? 2 : 1)) + ' ' + units[unit];
    }

    /* template with several %s */
    function fmtAll(template, ...values) {
        let i = 0;
        return String(template).replace(/%s/g, () => String(values[i++] ?? ''));
    }

    /*
     * Rate with the utilisation of the interface's estimated bandwidth (kbit/s, Network > Interfaces): "12.3 Mbps 41 %",
     * amber from 80 %, red from 95 %, both numbers in the tooltip; only the rate without an estimate.
     */
    function utilCell(bps, kbps, direction) {
        const text = fmtBps(bps);
        const estimate = Number(kbps) || 0;
        if (!estimate || bps === null || bps === undefined) {
            return el('span', {text: text});
        }
        const pct = Number(bps) * 100 / (estimate * 1000);
        const level = pct >= 95 ? 'critical' : (pct >= 80 ? 'warning' : '');
        const shown = (pct >= 10 ? Math.round(pct) : Math.round(pct * 10) / 10) + ' %';
        const title = fmtAll(tr.utilTip, direction, text, fmtBps(estimate * 1000), shown) +
            (level ? ' · ' + (level === 'critical' ? tr.utilCritical : tr.utilWarning) : '');
        return el('span', {class: 'sdw-util' + (level ? ' sdw-util--' + level : ''), title: title}, [
            el('span', {text: text}),
            el('span', {class: 'sdw-util-pct'}, [level ? icon(level === 'critical' ? 'fa-exclamation-circle' : 'fa-exclamation-triangle') : null,
                el('span', {text: shown})])
        ]);
    }

    /*
     * Effective shares of a pool (Compiler::weights()): {shares: {uuid: n}, basis: manual | up | down | total | equal}
     * as "auto from estimates 9:1", "manual 3:1" or '' (equal); order: the uuids given
     */
    function sharesText(info, order) {
        if (!info || !info.shares) {
            return '';
        }
        const uuids = (order || Object.keys(info.shares)).filter((u) => info.shares[u] !== undefined);
        if (uuids.length < 2 || info.basis === 'equal') {
            return '';
        }
        const ratio = uuids.map((u) => info.shares[u]).join(':');
        return info.basis === 'manual' ? OSP.fmt(tr.sharesManual, ratio) : OSP.fmt(tr.autoShares, ratio);
    }
    const basisText = (basis) => ({up: tr.autoUp, down: tr.autoDown, total: tr.autoTotal}[basis] || '');

    function fmtMs(value) {
        return value === null || value === undefined ? '–' : Number(value).toFixed(value < 10 ? 2 : 1) + ' ms';
    }

    function fmtPct(value) {
        return value === null || value === undefined ? '–' : Number(value).toFixed(value > 0 && value < 1 ? 2 : 0) + ' %';
    }

    function ifLabel(key) {
        return O.ifLabel(names, key, key);
    }

    function memberLabel(member) {
        return member ? ifLabel(member.interface) : '?';
    }

    function darkSurface() {
        const node = document.querySelector('.page-content-main .content-box') || document.body;
        const rgb = window.getComputedStyle(node).backgroundColor.match(/\d+/g) || [255, 255, 255];
        return (0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]) < 128;
    }

    function seriesColor(index) {
        const set = darkSurface() ? SERIES.dark : SERIES.light;
        return set[index % set.length];
    }

    /** state chip: alive (up arrow), dead (down arrow), unknown; never colour alone */
    function stateChip(state, family) {
        const map = {
            alive: ['sdw-state--alive', 'fa-arrow-circle-up', tr.alive],
            dead: ['sdw-state--dead', 'fa-arrow-circle-down', tr.dead],
            unknown: ['sdw-state--unknown', 'fa-question-circle', tr.unknown]
        };
        const item = map[state] || map.unknown;
        return el('span', {class: 'sdw-state ' + item[0], title: (family ? family + ': ' : '') + item[2]}, [
            icon(item[1]), el('span', {text: (family ? family + ' ' : '') + item[2]})
        ]);
    }

    function flashAttach(target, extra) {
        return OSP.AutoApply.attach(target, Object.assign({
            retryUrl: API + 'settings/reconfigure',
            flashKey: FLASH
        }, extra || {}));
    }

    function onSaved(data, f) {
        OSP.AutoApply.flash(FLASH, data);
        f.leave();
    }

    function infoLinks() {
        return [
            {href: '/ui/routing/configuration', icon: 'fa-location-arrow', text: tr.gateways},
            {href: '/ui/policy_net/interfaces', icon: 'fa-ethernet', text: tr.interfaces},
            {href: '/ui/policy/policy', icon: 'fa-shield', text: tr.policies},
            {href: '/ui/policy_report/report#events', icon: 'fa-list', text: tr.events}
        ];
    }

    /* ------------------------------------------------------------------------------------ */
    /* page / tabs                                                                          */
    /* ------------------------------------------------------------------------------------ */

    Sdwan.init = function (strings) {
        tr = {};
        Object.keys(strings || {}).forEach((k) => { tr[k] = util.decodeEntities(String(strings[k])); });
        OSP.i18n.moveUp = tr.moveUp || OSP.i18n.moveUp;
        OSP.i18n.moveDown = tr.moveDown || OSP.i18n.moveDown;
        O.page('#sdw_page');
        const route = O.watchRoute(function (hash) {
            if (TABS.indexOf(hash) !== -1) {
                showTab(hash);
            }
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('sdw_editor').hidden = true;
                buildLists(TABS.indexOf(route.hash) !== -1 ? route.hash : (sessionStorage.getItem(TAB_KEY) || 'zones'));
            } else {
                ['sdw_tabs', 'sdw_panels'].forEach((id) => { document.getElementById(id).hidden = true; });
                buildEditor(route);
            }
        });
    };

    const built = {};
    let current = null;

    function showTab(tab) {
        if (TABS.indexOf(tab) === -1) {
            tab = 'zones';
        }
        current = tab;
        sessionStorage.setItem(TAB_KEY, tab);
        document.querySelectorAll('#sdw_tabs li').forEach((li) => {
            li.classList.toggle('active', li.querySelector('a').dataset.tab === tab);
        });
        TABS.forEach((t) => { document.getElementById('sdw_panel_' + t).hidden = t !== tab; });
        if (!built[tab]) {
            built[tab] = {zones: buildZones, rules: buildRules, slas: buildSlas}[tab]();
        } else if (built[tab].list) {
            built[tab].list.redraw();
        }
    }

    function buildLists(tab) {
        document.querySelectorAll('#sdw_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                if (window.location.hash !== '#' + a.dataset.tab) {
                    history.replaceState(null, '', '#' + a.dataset.tab);
                }
                showTab(a.dataset.tab);
            });
        });
        showTab(tab);
        if (OSP.SdwanConflicts) {
            OSP.SdwanConflicts.attach('#sdw_conflicts');
        }
        /* live values: refresh the visible tab */
        window.setInterval(function () {
            if (document.hidden || !current || !built[current] || typeof built[current].refresh !== 'function') {
                return;
            }
            if (document.querySelector('.ospl-popup, .modal.in')) {
                return;
            }
            built[current].refresh();
        }, 10000);
    }

    /* ------------------------------------------------------------------------------------ */
    /* SD-WAN Zones                                                                         */
    /* ------------------------------------------------------------------------------------ */

    function gatewayCell(gw, raw) {
        if (!gw) {
            if (raw) {
                return el('span', {class: 'sdw-warn', title: tr.gatewayMissing}, [icon('fa-exclamation-triangle'), el('span', {text: raw})]);
            }
            return el('span', {class: 'ospl-muted', text: '–'});
        }
        /* "dynamic" only for gateways learnt by DHCP / PPPoE / SLAAC / DHCPv6, like the reference */
        const title = gw.name + (gw.from_interface && !gw.dynamic ? ' · ' + tr.fromInterface : '');
        return el('span', {class: 'sdw-gw', title: title}, [
            el('span', {text: gw.address}),
            gw.dynamic ? el('span', {class: 'sdw-badge', text: tr.dynamic}) : null
        ]);
    }

    function buildZones() {
        let tree = {rows: [], prober: {}};
        let list = null;
        const autoApply = flashAttach('#sdw_zones_list', {onApplied: () => list && list.reload()});
        const defer = OSP.AutoApply.defer;
        const columns = [
            {
                id: 'interface', title: tr.interface, minWidth: 220, grow: 2, fixed: true,
                render: function (r) {
                    if (r.kind === 'zone') {
                        return el('span', {class: 'sdw-zone', title: r.comments || r.name}, [
                            icon('fa-cloud sdw-zone-icon'), el('span', {class: 'sdw-zone-name', text: r.name}),
                            el('span', {class: 'ospl-muted sdw-count', text: '(' + r.members.length + ')'})
                        ]);
                    }
                    return el('span', {class: 'sdw-member', title: r.comments || ''}, [
                        el('span', {class: 'sdw-branch', 'aria-hidden': 'true'}), icon('fa-exchange'),
                        el('span', {text: ifLabel(r.interface)})
                    ]);
                },
                text: (r) => (r.kind === 'zone' ? r.name : ifLabel(r.interface))
            },
            {
                id: 'gateway', title: tr.gateway, minWidth: 140, grow: 1, priority: 1,
                render: (r) => (r.kind === 'member' ? gatewayCell(r.gateway, r.gateway_raw) : ''),
                text: (r) => (r.kind === 'member' && r.gateway ? r.gateway.address : '')
            },
            {
                id: 'gateway6', title: tr.gateway6, minWidth: 160, grow: 1.2, priority: 2,
                render: (r) => (r.kind === 'member' ? gatewayCell(r.gateway6, r.gateway6_raw) : ''),
                text: (r) => (r.kind === 'member' && r.gateway6 ? r.gateway6.address : '')
            },
            {id: 'cost', title: tr.cost, minWidth: 60, grow: 0.4, priority: 2, align: 'right', text: (r) => (r.kind === 'member' ? String(r.cost) : '')},
            {
                id: 'status', title: tr.status, minWidth: 150, grow: 1.2, priority: 1,
                render: function (r) {
                    if (r.kind !== 'member') {
                        return '';
                    }
                    if (!r.enabled) {
                        return el('span', {class: 'ospl-muted', text: tr.disabled});
                    }
                    const chips = [];
                    if (r.gateway) {
                        chips.push(stateChip(r.state.inet, 'IPv4'));
                    }
                    if (r.gateway6) {
                        chips.push(stateChip(r.state.inet6, 'IPv6'));
                    }
                    return el('div', {class: 'sdw-states'}, chips);
                },
                text: (r) => (r.kind === 'member' ? [r.gateway ? 'IPv4 ' + r.state.inet : '',
                    r.gateway6 ? 'IPv6 ' + r.state.inet6 : ''].filter(Boolean).join(', ') : '')
            },
            /* rate, and the utilisation of the estimated bandwidth when the interface has one (down = received, up = sent) */
            {id: 'download', title: tr.download, minWidth: 110, grow: 0.7, priority: 3, align: 'right',
                render: (r) => (r.kind === 'member' ? utilCell(r.rx_bps, r.est_down, tr.utilDown) : ''),
                text: (r) => (r.kind === 'member' ? fmtBps(r.rx_bps) : '')},
            {id: 'upload', title: tr.upload, minWidth: 110, grow: 0.7, priority: 3, align: 'right',
                render: (r) => (r.kind === 'member' ? utilCell(r.tx_bps, r.est_up, tr.utilUp) : ''),
                text: (r) => (r.kind === 'member' ? fmtBps(r.tx_bps) : '')},
            {id: 'priority', title: tr.priority, visible: false, minWidth: 70, priority: 4, text: (r) => (r.kind === 'member' ? String(r.priority) : '')},
            /* effective session weight of the zone pool: manual, or automatic from the estimates ("9 auto") */
            {id: 'weight', title: tr.weight, minWidth: 80, grow: 0.5, priority: 3,
                render: function (r) {
                    if (r.kind === 'zone') {
                        const info = {basis: r.weight_basis, shares: {}};
                        r.members.forEach((m) => { if (m.weight_effective !== null && m.weight_effective !== undefined) { info.shares[m.uuid] = m.weight_effective; } });
                        const text = info.basis === 'manual' ? '' : sharesText(info, r.members.map((m) => m.uuid));
                        return text ? el('span', {class: 'ospl-muted', title: basisText(r.weight_basis), text: text}) : '';
                    }
                    if (r.weight_effective === null || r.weight_effective === undefined) {
                        return el('span', {class: 'ospl-muted', text: '–'});
                    }
                    const auto = !Number(r.weight);
                    return el('span', {title: auto ? basisText(r.zone_weight_basis) || tr.sharesEqual : ''}, [
                        el('span', {text: String(r.weight_effective)}),
                        auto ? el('span', {class: 'sdw-badge', text: tr.auto}) : null
                    ]);
                },
                text: (r) => (r.kind === 'member' ? String(r.weight_effective ?? '') : '')},
            {id: 'comments', title: tr.comments, visible: false, minWidth: 120, priority: 4, text: (r) => String(r.comments || '')},
            {
                /* where used (shared index): zones and members by uuid */
                id: 'ref', title: tr.ref || OSP.i18n.ref, minWidth: 64, grow: 0.3, priority: 2,
                render: (r) => OSP.Refs.cell(r.kind, r.uuid, zoneRefCount(r), r.kind === 'zone' ? r.name : ifLabel(r.interface)),
                text: (r) => String(zoneRefCount(r))
            }
        ];
        let zoneRefs = {};
        const zoneRefCount = (r) => ((zoneRefs[r.kind] || {})[r.uuid] || 0);
        const charts = Monitor.bandwidth(document.getElementById('sdw_zone_charts'));
        list = new O.List('#sdw_zones_list', {
            id: 'sdwan_zones',
            load: () => Promise.all([getJson(API + 'zones/tree'), OSP.Refs.counts(['zone', 'member'])]).then(function (res) {
                const data = res[0];
                zoneRefs = res[1] || {};
                tree = data || {rows: [], prober: {}};
                const rows = [];
                const members = [];
                (tree.rows || []).forEach(function (zone) {
                    rows.push(zone);
                    zone.members.forEach((m) => {
                        m.zone_weight_basis = zone.weight_basis;
                        rows.push(m);
                        members.push(m);
                    });
                });
                charts.setMembers(members);
                paintNotice();
                return rows;
            }),
            columns: columns,
            views: [{id: 'tree', label: tr.zones}],
            defaultView: 'tree',
            primaryColumn: 'interface',
            isDisabled: (r) => r.kind === 'member' && !r.enabled,
            canRemove: (r) => !(r.kind === 'zone' && (r.factory || r.members.length)),
            removeBlocked: (rows) => {
                const used = rows.filter((r) => zoneRefCount(r) > 0);
                return used.length ? used.map((r) => OSP.fmt(OSP.i18n.refsInUse, zoneRefCount(r))).join('\n') : null;
            },
            onRemoveBlocked: (rows) => {
                const r = rows.find((x) => zoneRefCount(x) > 0);
                const title = r.kind === 'zone' ? r.name : ifLabel(r.interface);
                OSP.Refs.open(r.kind, r.uuid, title, OSP.fmt(OSP.i18n.refsInUseTitle, title) + '. ' + OSP.i18n.refsInUseText);
            },
            label: (r) => (r.kind === 'zone' ? r.name : ifLabel(r.interface)),
            actions: {
                create: function () {
                    const anchor = list.root.querySelector('.ospl-create');
                    list._menuPopup(anchor, [
                        {icon: 'fa-exchange', label: tr.newMember, onClick: () => O.go('new', 'member')},
                        {icon: 'fa-cloud', label: tr.newZone, onClick: () => O.go('new', 'zone')}
                    ]);
                },
                edit: (row) => O.go('edit', row.kind, row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + (row.kind === 'zone' ? 'zones/del_zone/' : 'members/del_member/') + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows.filter((r) => r.kind === 'member'),
                    (row, d) => L.api.post(defer(API + 'members/toggle_member/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: tr.zonesEmpty, createLabel: tr.newMember}
        });
        function paintNotice() {
            const members = (tree.rows || []).reduce((n, z) => n + z.members.length, 0);
            if (!tree.enabled) {
                list.setNotice([icon('fa-info-circle'), ' ', tr.sdwanDisabled], 'info');
            } else if (members && !(tree.prober || {}).running) {
                list.setNotice([icon('fa-info-circle'), ' ', tr.proberStopped], 'info');
            } else {
                list.setNotice(null);
            }
        }
        list.reload();
        return {list: list, refresh: () => { list.reload(); charts.refresh(); }};
    }

    /* ------------------------------------------------------------------------------------ */
    /* SD-WAN Rules                                                                         */
    /* ------------------------------------------------------------------------------------ */

    function buildRules() {
        let extra = {members: {}, implicit: {decisions: {}, checks: [], load_balance: 'source_ip'}};
        let list = null;
        const autoApply = flashAttach('#sdw_rules_list', {onApplied: () => list && list.reload()});
        const defer = OSP.AutoApply.defer;
        const strategyText = {manual: tr.manual, best_quality: tr.bestQuality, lowest_cost: tr.lowestCost};
        const qualityText = {latency: tr.latency, jitter: tr.jitter, loss: tr.packetLoss};
        const lbText = {source_ip: tr.lbSourceIp, session: tr.lbSession, spillover: tr.lbSpillover,
            source_dest_ip: tr.lbSourceDest, volume: tr.lbVolume};

        function memberChips(uuids, selected, family, numbered) {
            if (!uuids.length) {
                return L.chipList([L.chip(tr.any, 'fa-asterisk', {cls: 'ospl-chip--any'})]);
            }
            return L.chipList(uuids.map(function (uuid, i) {
                const m = extra.members[uuid];
                const on = selected.indexOf(uuid) !== -1;
                const dead = m && m.state[family] === 'dead';
                return L.chip((numbered ? (i + 1) + ' ' : '') + (m ? ifLabel(m.interface) : uuid), on ? 'fa-check-circle' : (dead ? 'fa-arrow-circle-down' : 'fa-exchange'), {
                    cls: ['sdw-chip', on ? 'sdw-chip--selected' : '', dead ? 'sdw-chip--dead' : ''].join(' '),
                    title: on ? tr.selectedMember : (dead ? tr.dead : '')
                });
            }));
        }

        function ruleMembers(r) {
            const listed = r.members_order || [];
            const zones = L.splitList(r.zones);
            const result = listed.slice();
            if (zones.length) {
                Object.keys(extra.members).forEach(function (uuid) {
                    if (zones.indexOf(extra.members[uuid].zone) !== -1 && result.indexOf(uuid) === -1) {
                        result.push(uuid);
                    }
                });
            }
            return result;
        }

        /* automatic shares of a decision ("auto from estimates 9:1"), utilisation compared by bandwidth methods */
        function decisionShares(d) {
            if (!d) {
                return '';
            }
            if (d.weights && (d.weights_basis === 'up' || d.weights_basis === 'down')) {
                return sharesText({shares: d.weights, basis: d.weights_basis}, d.members);
            }
            if (d.ratios && d.ratios_basis && d.ratios_basis !== 'manual') {
                return sharesText({shares: d.ratios, basis: d.ratios_basis}, Object.keys(d.ratios));
            }
            if (d.utilisation) {
                return Object.keys(d.utilisation).map((u) => memberLabel(extra.members[u]) + ' ' + d.utilisation[u] + ' %').join(', ');
            }
            return '';
        }

        function criteria(r) {
            if (r._pinned) {
                const decisions = extra.implicit.decisions || {};
                const shares = Object.keys(decisions).map((z) => decisionShares(decisions[z].inet)).filter(Boolean);
                return (lbText[extra.implicit.load_balance] || extra.implicit.load_balance) + (shares.length ? ' · ' + shares.join('; ') : '');
            }
            let text = strategyText[r.strategy] || r.strategy;
            if (r.strategy === 'best_quality') {
                text += ' (' + (qualityText[r.quality] || r.quality) + ')';
            } else if (r.strategy === 'lowest_cost' && r.load_balance === '1') {
                text += ' + ' + tr.loadBalancing + ' (' + L.plainText(r['%hash_mode'] || r.hash_mode || '') + ')';
                const shares = decisionShares(r.selected);
                text += shares ? ' · ' + shares : '';
            }
            return text;
        }

        function slaCell(r) {
            if (r._pinned) {
                return O.lines(extra.implicit.checks || [], 5);
            }
            if (r.strategy === 'best_quality') {
                return O.lines([L.plainText(r['%healthcheck'] || '')]);
            }
            if (r.strategy === 'lowest_cost') {
                return O.lines(L.splitList(r.sla).map((v) => {
                    const parts = v.split(':');
                    return (slaNames[parts[0]] || '?') + ' #' + parts[1];
                }));
            }
            return '';
        }
        let slaNames = {};

        function implicitRow() {
            const decisions = extra.implicit.decisions || {};
            const selected = [];
            Object.keys(decisions).forEach((z) => (decisions[z].inet || {members: []}).members.forEach((u) => selected.push(u)));
            return {
                uuid: 'implicit', name: tr.implicit, sequence: '', _implicitSelected: selected,
                source: 'any', destination: 'any', family: 'inet'
            };
        }

        const columns = [
            {id: 'sequence', title: tr.id, minWidth: 48, grow: 0.3, priority: 3, text: (r) => String(r.sequence || '')},
            {id: 'name', title: tr.name, minWidth: 140, grow: 1.5, fixed: true,
                render: (r) => O.nameCell(String(r.name || ''), null, L.plainText(r.comments || '')), text: (r) => String(r.name || '')},
            {id: 'source', title: tr.source, minWidth: 110, grow: 1.2, priority: 2,
                render: (r) => (r._pinned ? L.chipList([L.chip(tr.all, 'fa-asterisk', {cls: 'ospl-chip--any'})]) : L.addressChips(r, 'source')),
                text: (r) => (r._pinned ? tr.all : L.addressText(r, 'source'))},
            {id: 'destination', title: tr.destination, minWidth: 130, grow: 1.4, priority: 2,
                render: function (r) {
                    if (r._pinned) {
                        return L.chipList([L.chip(tr.all, 'fa-asterisk', {cls: 'ospl-chip--any'})]);
                    }
                    const isdb = L.splitList(r.internet_service);
                    if (isdb.length) {
                        return L.chipList(isdb.map((n) => L.chip(n, 'fa-cloud', {title: tr.internetService})));
                    }
                    return L.addressChips(r, 'destination');
                },
                text: (r) => (r._pinned ? tr.all : (L.splitList(r.internet_service).join(', ') || L.addressText(r, 'destination')))},
            {id: 'members', title: tr.members, minWidth: 160, grow: 1.6, priority: 1,
                render: function (r) {
                    if (r._pinned) {
                        return memberChips(Object.keys(extra.members), r._implicitSelected || [], 'inet');
                    }
                    return memberChips(ruleMembers(r), (r.selected && r.selected.members) || [], r.family || 'inet', true);
                },
                text: (r) => (r._pinned ? tr.any : ruleMembers(r).map((u, i) => (i + 1) + ' ' + memberLabel(extra.members[u])).join(', '))},
            {id: 'criteria', title: tr.criteria, minWidth: 110, grow: 1, priority: 2, text: criteria},
            {id: 'sla', title: tr.performanceSla, minWidth: 120, grow: 1, priority: 3, render: slaCell,
                text: (r) => (r._pinned ? (extra.implicit.checks || []).join(', ') : L.plainText(r['%healthcheck'] || r.sla || ''))},
            {id: 'services', title: tr.protocol, minWidth: 80, grow: 0.8, priority: 3,
                render: (r) => (r._pinned ? tr.anyProto : L.serviceChips(r, 'services', tr.anyProto)),
                text: (r) => (r._pinned ? tr.anyProto : L.serviceText(r, 'services', tr.anyProto))},
            {id: 'family', title: tr.ipVersion, visible: false, minWidth: 60, priority: 4, text: (r) => (r.family === 'inet6' ? 'IPv6' : 'IPv4')},
            {id: 'enabled', title: tr.status, minWidth: 70, grow: 0.4, align: 'center', priority: 3,
                render: (r) => (r._pinned ? '' : L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled)),
                text: (r) => (r._pinned ? '' : (r.enabled === '1' ? tr.enabled : tr.disabled))}
        ];

        function showRoutes() {
            getJson(API + 'monitor/routes').then(function (data) {
                data = data || {routes: [], members: {}};
                const table = el('table', {class: 'table table-condensed sdw-routes'}, [
                    el('thead', {}, el('tr', {}, [tr.rule, tr.ipVersion, tr.selectedMember, tr.reason, tr.route].map((h) => el('th', {text: h})))),
                    el('tbody', {}, (data.routes || []).map((r) => el('tr', {}, [
                        el('td', {text: r.rule}),
                        el('td', {text: r.family === 'inet6' ? 'IPv6' : 'IPv4'}),
                        el('td', {text: r.members.map((u) => data.members[u] || u).join(r.pool ? ' + ' : ', ') || '–'}),
                        el('td', {text: tr['reason_' + r.reason] || r.reason}),
                        el('td', {class: 'osp-mono', text: r.route || '–'})
                    ])))
                ]);
                const layer = OSP.Slideout.open({
                    title: tr.sdwanRoutes, subtitle: data.running ? tr.routesHelp : tr.proberStopped, size: 'wide',
                    body: [table],
                    footer: [el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: OSP.i18n.close}))]
                });
            });
        }

        list = new O.List('#sdw_rules_list', {
            id: 'sdwan_rules',
            load: () => Promise.all([searchFull(API + 'rules/search_rule'), L.api.search(API + 'checks/search_check', true)]).then(function (res) {
                extra = res[0];
                slaNames = {};
                (res[1] || []).forEach((c) => { slaNames[c.uuid] = c.name; });
                return extra.rows || [];
            }),
            columns: columns,
            views: [{id: 'sequence', label: tr.bySequence, movable: true}],
            defaultView: 'sequence',
            primaryColumn: 'name',
            pinned: () => implicitRow(),
            pinnedEdit: () => O.go('edit', 'implicit', '1'),
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.sequence + ' ' + r.name,
            tools: [{icon: 'fa-list-ul', title: tr.sdwanRoutes, onClick: showRoutes}],
            actions: {
                create: () => O.go('new', 'rule'),
                edit: (row) => O.go('edit', 'rule', row.uuid),
                clone: (row) => O.go('clone', 'rule', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'rules/del_rule/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows,
                    (row, d) => L.api.post(defer(API + 'rules/toggle_rule/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                move: (uuids, before) => autoApply.wrap(L.api.post(API + 'rules/move_rule_before/' + uuids.join(',') + '/' + encodeURIComponent(before))),
                moveEnd: (uuids) => autoApply.wrap(L.api.post(API + 'rules/move_rule_end/' + uuids.join(',')))
            },
            empty: {text: tr.rulesEmpty, createLabel: tr.newRule}
        });
        list.reload();
        return {list: list, refresh: () => list.reload()};
    }

    /* ------------------------------------------------------------------------------------ */
    /* Performance SLAs                                                                     */
    /* ------------------------------------------------------------------------------------ */

    function buildSlas() {
        let members = {};
        let list = null;
        const autoApply = flashAttach('#sdw_slas_list', {onApplied: () => list && list.reload()});
        const defer = OSP.AutoApply.defer;
        const protoText = {ping: 'Ping', http: 'HTTP', https: 'HTTPS', dns: 'DNS', tcp_connect: 'TCP'};
        const charts = Monitor.checks(document.getElementById('sdw_sla_charts'));

        /** per member value chips, red when an SLA target is missed */
        function liveCell(r, metric, fmt) {
            const live = r.live || {};
            const keys = Object.keys(live);
            if (!keys.length) {
                return el('span', {class: 'ospl-muted', text: '–'});
            }
            return el('div', {class: 'sdw-live'}, keys.map(function (uuid) {
                const m = live[uuid];
                const sla = m.sla || {};
                const targets = Object.keys(sla);
                const missed = m.state === 'dead' || targets.some((t) => !sla[t]);
                const cls = m.state === 'dead' ? 'sdw-live--dead' : (targets.length ? (missed ? 'sdw-live--missed' : 'sdw-live--met') : '');
                return el('div', {class: 'sdw-live-item ' + cls, title: [m.server, m.error].filter(Boolean).join(' · ')}, [
                    icon(m.state === 'dead' ? 'fa-arrow-circle-down' : (missed && targets.length ? 'fa-exclamation-circle' : 'fa-arrow-circle-up')),
                    el('span', {class: 'sdw-live-name', text: memberLabel(members[uuid])}),
                    el('span', {class: 'sdw-live-value', text: fmt(m[metric])})
                ]);
            }));
        }
        const liveText = (r, metric, fmt) => Object.keys(r.live || {}).map((u) => memberLabel(members[u]) + ' ' + fmt(r.live[u][metric])).join(', ');

        /* where used (shared index): SD-WAN rules measuring the SLA */
        const slaRefs = OSP.Refs.tracker('sla', (r) => r.uuid, (r) => r.name);
        class SlaList extends O.List {
            _paintSelection() {
                super._paintSelection();
                const rows = this.selected();
                charts.select(rows.length === 1 ? rows[0] : null, members);
            }
        }
        const columns = [
            {id: 'name', title: tr.name, minWidth: 140, grow: 1.4, fixed: true,
                render: (r) => O.nameCell(r.name, null, L.plainText(r.comments || '')), text: (r) => r.name},
            {id: 'servers', title: tr.detectServer, minWidth: 130, grow: 1.2, priority: 1, render: (r) => O.lines(serverList(r)), text: (r) => serverList(r).join(', ')},
            {id: 'protocol', title: tr.protocol, minWidth: 70, grow: 0.5, priority: 2,
                text: (r) => (protoText[r.protocol] || r.protocol) + (r.family === 'inet6' ? ' (IPv6)' : '')},
            {id: 'latency', title: tr.latency, minWidth: 150, grow: 1.2, priority: 1, render: (r) => liveCell(r, 'latency', fmtMs), text: (r) => liveText(r, 'latency', fmtMs)},
            {id: 'loss', title: tr.packetLoss, minWidth: 150, grow: 1.2, priority: 2, render: (r) => liveCell(r, 'loss', fmtPct), text: (r) => liveText(r, 'loss', fmtPct)},
            {id: 'jitter', title: tr.jitter, minWidth: 150, grow: 1.2, priority: 2, render: (r) => liveCell(r, 'jitter', fmtMs), text: (r) => liveText(r, 'jitter', fmtMs)},
            {id: 'window', title: tr.window, minWidth: 120, grow: 0.8, priority: 3, text: windowText},
            {id: 'targets', title: tr.slaTargets, minWidth: 120, grow: 1, priority: 3, visible: false,
                render: (r) => O.lines((r.targets || []).map(targetText)), text: (r) => (r.targets || []).map(targetText).join('; ')},
            {id: 'participants', title: tr.participants, minWidth: 110, grow: 1, priority: 4, visible: false,
                text: (r) => (L.splitList(r.members).map((u) => memberLabel(members[u])).join(', ') || tr.allMembers)},
            slaRefs.column({title: tr.ref || OSP.i18n.ref})
        ];
        list = new SlaList('#sdw_slas_list', {
            id: 'sdwan_slas',
            load: () => slaRefs.load(Promise.all([L.api.search(API + 'checks/search_check'), L.api.search(API + 'members/search_member', true)]).then(function (res) {
                members = {};
                (res[1] || []).forEach((m) => { members[m.uuid] = m; });
                return res[0] || [];
            })),
            columns: columns,
            views: [{id: 'name', label: tr.name}],
            defaultView: 'name',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            removeBlocked: slaRefs.removeBlocked,
            onRemoveBlocked: slaRefs.onRemoveBlocked,
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', 'sla'),
                edit: (row) => O.go('edit', 'sla', row.uuid),
                clone: (row) => O.go('clone', 'sla', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'checks/del_check/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows,
                    (row, d) => L.api.post(defer(API + 'checks/toggle_check/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: tr.slasEmpty, createLabel: tr.newSla}
        });
        list.reload();
        return {list: list, refresh: () => { list.reload(); charts.refresh(); }};
    }

    /** measurement window of an SLA: "last 30 probes ≈ 15 s" */
    /* servers of a check: ping and DNS checks may probe the system DNS servers instead of their own list */
    function serverList(r) {
        if (r.server_source === 'system_dns' && ['ping', 'dns'].indexOf(r.protocol) !== -1) {
            return (Array.isArray(r.system_servers) ? r.system_servers : []).concat(['(' + tr.systemDns + ')']);
        }
        return L.splitList(r.servers);
    }

    function windowText(r) {
        const count = parseInt(r.probe_count, 10) || 30;
        const seconds = count * (parseInt(r.interval, 10) || 500) / 1000;
        return tr.windowText.replace('%s', count).replace('%s', seconds >= 10 ? Math.round(seconds) : seconds.toFixed(1).replace(/\.0$/, ''));
    }

    function targetText(t) {
        const parts = [];
        if (t.latency !== null) {
            parts.push(tr.latency + ' ≤ ' + t.latency + ' ms');
        }
        if (t.jitter !== null) {
            parts.push(tr.jitter + ' ≤ ' + t.jitter + ' ms');
        }
        if (t.loss !== null) {
            parts.push(tr.packetLoss + ' ≤ ' + t.loss + ' %');
        }
        return parts.join(', ');
    }

    /* ------------------------------------------------------------------------------------ */
    /* monitor charts (Chart.js, time axis), one measure per chart, never two y axes        */
    /* ------------------------------------------------------------------------------------ */

    const RANGES = [[3600, '1h'], [6 * 3600, '6h'], [86400, '24h'], [7 * 86400, '7d']];

    function rangeBar(onChange, initial) {
        let value = initial;
        const group = el('div', {class: 'btn-group btn-group-xs sdw-range', role: 'group', 'aria-label': tr.timeRange});
        RANGES.forEach(function (item) {
            const btn = el('button', {type: 'button', class: 'btn btn-default' + (item[0] === value ? ' active' : ''), text: item[1],
                on: {click: () => {
                    value = item[0];
                    group.querySelectorAll('.btn').forEach((b) => b.classList.toggle('active', b === btn));
                    onChange(value);
                }}});
            group.appendChild(btn);
        });
        return group;
    }

    function lineChart(canvas, unit, max) {
        const text = window.getComputedStyle(document.querySelector('.page-content-main') || document.body).color;
        const grid = darkSurface() ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.07)';
        return new window.Chart(canvas, {
            type: 'line',
            data: {datasets: []},
            options: {
                animation: false,
                maintainAspectRatio: false,
                interaction: {mode: 'index', intersect: false},
                elements: {line: {borderWidth: 2, tension: 0}, point: {radius: 0, hoverRadius: 4, hitRadius: 8}},
                plugins: {
                    legend: {position: 'bottom', labels: {color: text, boxWidth: 12, boxHeight: 2}},
                    tooltip: {callbacks: {label: (ctx) => ctx.dataset.label + ': ' + (ctx.parsed.y === null ? '–' : ctx.parsed.y.toFixed(2) + ' ' + unit)}}
                },
                scales: {
                    x: {type: 'time', ticks: {color: text, maxRotation: 0, autoSkipPadding: 24}, grid: {color: grid}},
                    y: {beginAtZero: true, suggestedMax: max, ticks: {color: text, callback: (v) => v + ' ' + unit}, grid: {color: grid}}
                }
            }
        });
    }

    function chartBox(title) {
        const canvas = el('canvas');
        const node = el('div', {class: 'sdw-chart'}, [el('div', {class: 'sdw-chart-title', text: title}), el('div', {class: 'sdw-chart-body'}, canvas)]);
        return {node: node, canvas: canvas};
    }

    const Monitor = {
        /** zones tab: download / upload per member */
        bandwidth: function (root) {
            let seconds = 3600;
            let members = [];
            let charts = null;
            const boxes = [chartBox(tr.download), chartBox(tr.upload)];
            function ensure() {
                if (charts || !window.Chart || !members.length) {
                    return;
                }
                root.appendChild(el('div', {class: 'sdw-chart-head'}, [el('h3', {class: 'sdw-chart-heading', text: tr.bandwidth}),
                    rangeBar((v) => { seconds = v; refresh(); }, seconds)]));
                root.appendChild(el('div', {class: 'sdw-charts-row'}, boxes.map((b) => b.node)));
                charts = boxes.map((b) => lineChart(b.canvas, 'Mbps'));
                root.hidden = false;
            }
            function refresh() {
                ensure();
                if (!charts) {
                    return;
                }
                getJson(API + 'monitor/history/bandwidth/' + seconds, true).then(function (data) {
                    const series = (data && data.series) || {};
                    [1, 2].forEach(function (col, idx) {
                        charts[idx].data.datasets = members.map((m, i) => ({
                            label: ifLabel(m.interface),
                            borderColor: seriesColor(i),
                            backgroundColor: seriesColor(i),
                            data: (series[m.uuid] || []).map((p) => ({x: p[0] * 1000, y: p[col] === null ? null : p[col] / 1e6}))
                        }));
                        charts[idx].update();
                    });
                });
            }
            root.hidden = true;
            return {
                setMembers: function (list) {
                    const changed = list.map((m) => m.uuid).join() !== members.map((m) => m.uuid).join();
                    members = list;
                    if (changed || !charts) {
                        refresh();
                    }
                },
                refresh: refresh
            };
        },

        /** performance SLAs tab: latency / jitter / loss of the selected check per member */
        checks: function (root) {
            let seconds = 3600;
            let row = null;
            let members = {};
            let charts = null;
            const hint = el('div', {class: 'alert alert-info sdw-select-hint'}, [icon('fa-info-circle'), ' ', tr.selectSla]);
            const boxes = [chartBox(tr.latency), chartBox(tr.jitter), chartBox(tr.packetLoss)];
            const title = el('h3', {class: 'sdw-chart-heading'});
            const panel = el('div', {class: 'sdw-chart-panel', hidden: true}, [
                el('div', {class: 'sdw-chart-head'}, [title, rangeBar((v) => { seconds = v; refresh(); }, seconds)]),
                el('div', {class: 'sdw-charts-row'}, boxes.map((b) => b.node))
            ]);
            root.appendChild(hint);
            root.appendChild(panel);
            function refresh() {
                if (!row || !window.Chart) {
                    return;
                }
                if (!charts) {
                    charts = [lineChart(boxes[0].canvas, 'ms'), lineChart(boxes[1].canvas, 'ms'), lineChart(boxes[2].canvas, '%', 5)];
                }
                const uuid = row.uuid;
                getJson(API + 'monitor/history/checks/' + seconds + '/' + encodeURIComponent(uuid), true).then(function (data) {
                    if (!row || row.uuid !== uuid) {
                        return;
                    }
                    const series = ((data && data.series) || {})[uuid] || {};
                    const order = Object.keys(members);
                    [1, 2, 3].forEach(function (col, idx) {
                        charts[idx].data.datasets = Object.keys(series).map((m) => ({
                            label: memberLabel(members[m]),
                            borderColor: seriesColor(Math.max(0, order.indexOf(m))),
                            backgroundColor: seriesColor(Math.max(0, order.indexOf(m))),
                            spanGaps: false,
                            data: series[m].map((p) => ({x: p[0] * 1000, y: p[col]}))
                        }));
                        charts[idx].update();
                    });
                });
            }
            return {
                select: function (selected, memberMap) {
                    members = memberMap || {};
                    const changed = (selected && selected.uuid) !== (row && row.uuid);
                    row = selected;
                    hint.hidden = !!row;
                    panel.hidden = !row;
                    if (row) {
                        title.textContent = row.name + ' · ' + serverList(row).join(', ') + ' · ' + windowText(row);
                        if (changed) {
                            refresh();
                        }
                    }
                },
                refresh: refresh
            };
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* editors                                                                              */
    /* ------------------------------------------------------------------------------------ */

    /* SLA targets: "latency:jitter:loss" per target, comma separated (model field sla_targets) */
    OSP.widgets.slatargets = function (field, fs) {
        const body = el('tbody');
        const root = el('div', {class: 'sdw-targets', id: fs.inputId(field)});
        const add = el('button', {type: 'button', class: 'btn btn-default btn-xs sdw-targets-add'}, [icon('fa-plus'), el('span', {text: tr.addTarget})]);
        const table = el('table', {class: 'table table-condensed sdw-targets-table'}, [
            el('thead', {}, el('tr', {}, [el('th', {text: tr.id}), el('th', {text: tr.latency + ' (ms)'}), el('th', {text: tr.jitter + ' (ms)'}),
                el('th', {text: tr.packetLoss + ' (%)'}), el('th')])),
            body
        ]);
        root.appendChild(table);
        root.appendChild(add);
        function input(value, label) {
            return el('input', {type: 'number', min: '0', step: 'any', class: 'form-control input-sm', value: value || '', 'aria-label': label,
                on: {input: () => fs.changed(field.id)}});
        }
        function renumber() {
            Array.from(body.children).forEach((tr2, i) => { tr2.firstChild.textContent = String(i + 1); });
            table.hidden = body.children.length === 0;
            add.disabled = body.children.length >= 8;
        }
        function addRow(parts) {
            const row = el('tr', {}, [
                el('td', {class: 'sdw-target-id'}),
                el('td', {}, input(parts[0], tr.latency)),
                el('td', {}, input(parts[1], tr.jitter)),
                el('td', {}, input(parts[2], tr.packetLoss)),
                el('td', {}, el('button', {type: 'button', class: 'btn btn-default btn-xs', title: OSP.i18n.remove,
                    on: {click: () => { row.remove(); renumber(); fs.changed(field.id); }}}, icon('fa-trash-o')))
            ]);
            body.appendChild(row);
            renumber();
        }
        add.addEventListener('click', () => { addRow(['', '', '']); fs.changed(field.id); });
        renumber();
        return {
            node: root,
            focusNode: add,
            get: () => Array.from(body.children).map((row) => Array.from(row.querySelectorAll('input')).map((i) => i.value.trim()).join(':'))
                .filter((v) => v !== '::').join(','),
            set: function (value) {
                util.clear(body);
                String(value || '').split(',').filter((v) => v.trim() !== '').forEach((v) => addRow(v.split(':')));
                renumber();
            }
        };
    };

    function buildEditor(rt) {
        O.formUi();
        const kind = rt.kind;
        const back = PAGE + '#' + ({member: 'zones', zone: 'zones', sla: 'slas', rule: 'rules', implicit: 'rules'}[kind] || 'zones');
        const common = {
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            returnUrl: back,
            onSaved: onSaved,
            onLoaded: (f) => O.compactHelp(f)
        };
        const aside = (url) => (frm, node) => O.infoAside(frm, node, {
            apiUrl: (f) => (f.isNew ? API + url[0] : API + url[1] + f.uuid),
            /* where used (shared index) of zones, members and SLAs */
            blocks: [frm.isNew || ['zone', 'member', 'sla'].indexOf(kind) === -1 ? null : OSP.Refs.block(kind, frm.uuid)],
            links: infoLinks()
        });
        let form = null;
        if (kind === 'zone') {
            form = new OSP.Form('#sdw_editor', Object.assign({
                modelKey: 'zone',
                getUrl: API + 'zones/get_zone/', addUrl: API + 'zones/add_zone', setUrl: API + 'zones/set_zone/',
                title: (f) => (f.isNew ? tr.newZoneTitle : tr.editZoneTitle),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                sections: [{id: 'zone', title: '', fields: [
                    {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35, help: tr.zoneNameHelp},
                    {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
                ]}],
                aside: aside(['zones/add_zone', 'zones/set_zone/'])
            }, common));
        } else if (kind === 'member') {
            let ifGateways = {};
            /* effective session weights / volume ratios of the zone pool (saved values; manual, automatic, equal) */
            const sharesHint = el('span', {class: 'sdw-hint'});
            const updateShares = function (f) {
                const zone = f.fieldset.get('zone');
                util.clear(sharesHint);
                if (!zone) {
                    return;
                }
                getJson(API + 'members/shares?zones=' + encodeURIComponent(zone), true).then(function (data) {
                    util.clear(sharesHint);
                    const parts = [];
                    [['weight', tr.weight], ['volume', tr.volumeRatio]].forEach(function (kindLabel) {
                        const info = (data || {})[kindLabel[0]];
                        const text = sharesText(info, (data || {}).members);
                        if (text) {
                            parts.push(kindLabel[1] + ': ' + text + ' (' + (data.members || []).map((u) => ifLabel(data.interfaces[u]) + ' ' + info.shares[u]).join(', ') +
                                (basisText(info.basis) ? ', ' + basisText(info.basis) : '') + ')');
                        }
                    });
                    sharesHint.appendChild(el('span', {text: parts.length ? parts.join(' · ') : tr.sharesEqual}));
                });
            };
            /*
             * Like the reference: a static interface needs its gateway (prefilled from the interface gateway), a
             * dynamic one (DHCP / PPPoE / SLAAC / DHCPv6) learns it, the field is greyed out and stays empty.
             */
            const updateGateways = function (f, initial) {
                const intf = f.fieldset.get('interface');
                ['inet', 'inet6'].forEach(function (family) {
                    const id = family === 'inet' ? 'gateway' : 'gateway6';
                    const widget = f.fieldset.widgets[id];
                    const info = (ifGateways[intf] || {})[family] || {addressing: 'none'};
                    if (!widget || !widget.focusNode) {
                        return;
                    }
                    const input = widget.focusNode;
                    if (info.addressing === 'dynamic') {
                        f.fieldset.set(id, '', true);
                        widget.setDisabled(true);
                        input.placeholder = info.address ? OSP.fmt(tr.dynamicGateway, info.address) : tr.dynamicGatewayNone;
                    } else if (info.addressing === 'static') {
                        widget.setDisabled(false);
                        input.placeholder = tr.gatewayAddress;
                        if (f.fieldset.get(id) === '' && info.address && (initial || f.isNew)) {
                            f.fieldset.set(id, info.address, true);
                        }
                    } else {
                        f.fieldset.set(id, '', true);
                        widget.setDisabled(true);
                        input.placeholder = family === 'inet' ? tr.noIpv4 : tr.noIpv6;
                    }
                });
            };
            form = new OSP.Form('#sdw_editor', Object.assign({
                modelKey: 'member',
                getUrl: API + 'members/get_member/', addUrl: API + 'members/add_member', setUrl: API + 'members/set_member/',
                title: (f) => (f.isNew ? tr.newMemberTitle : tr.editMemberTitle),
                subtitle: (f) => (!f.isNew && f.record ? ifLabel(OSP.model.selected(f.record.interface || {})[0] || '') : ''),
                sections: [{id: 'member', title: '', fields: [
                    {id: 'interface', type: 'select', label: tr.interface, required: true, help: tr.interfaceHelp,
                        options: (fs, opts) => opts.filter((o) => o.value !== '').map((o) => Object.assign({}, o, {label: ifLabel(o.value)}))},
                    {id: 'zone', type: 'select', label: tr.zone, required: true},
                    {id: 'gateway', type: 'text', ip: 'host', label: tr.gateway, help: tr.gatewayHelp, maxlength: 15},
                    {id: 'gateway6', type: 'text', ip: 'host', label: tr.gateway6, help: tr.gatewayHelp, maxlength: 45},
                    {id: 'cost', type: 'number', label: tr.cost, help: tr.costHelp},
                    {id: 'priority', type: 'number', label: tr.fallbackPriority, help: tr.priorityHelp},
                    {id: 'priority6', type: 'number', label: tr.fallbackPriority6, help: tr.priorityHelp},
                    {id: 'weight', type: 'number', label: tr.weight, help: tr.weightHelp, hint: tr.auto},
                    {id: 'spillover_up', type: 'number', label: tr.spilloverUp, help: tr.spilloverHelp},
                    {id: 'spillover_down', type: 'number', label: tr.spilloverDown, help: tr.spilloverHelp},
                    {id: 'spillover_up_pct', type: 'number', label: tr.spilloverUpPct, help: tr.spilloverPctHelp},
                    {id: 'spillover_down_pct', type: 'number', label: tr.spilloverDownPct, help: tr.spilloverPctHelp},
                    {id: 'volume_ratio', type: 'number', label: tr.volumeRatio, help: tr.volumeRatioHelp, hint: tr.auto},
                    {id: 'shares_hint', type: 'static', label: tr.effectiveShares, local: true, render: () => sharesHint},
                    {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                    {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
                ]}],
                aside: aside(['members/add_member', 'members/set_member/']),
                onChange: (id, value, f) => {
                    if (id === 'interface') {
                        updateGateways(f, false);
                    }
                    if (id === 'zone') {
                        updateShares(f);
                    }
                },
                onLoaded: (f) => {
                    O.compactHelp(f);
                    getJson(API + 'members/interface_gateways', true).then((data) => { ifGateways = data || {}; updateGateways(f, true); });
                    updateShares(f);
                }
            }, (({onLoaded, ...rest}) => rest)(common)));
        } else if (kind === 'sla') {
            const proto = (list) => ({field: 'protocol', is: list});
            let memberLabels = {};
            form = new OSP.Form('#sdw_editor', Object.assign({
                modelKey: 'check',
                getUrl: API + 'checks/get_check/', addUrl: API + 'checks/add_check', setUrl: API + 'checks/set_check/',
                title: (f) => (f.clone ? tr.cloneSlaTitle : (f.isNew ? tr.newSlaTitle : tr.editSlaTitle)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                sections: [
                    {id: 'check', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                        {id: 'family', type: 'toggle', label: tr.ipVersion},
                        {id: 'protocol', type: 'toggle', label: tr.protocol, help: tr.protocolHelp},
                        /* ping and DNS checks: own servers or the system DNS servers (like the reference's System DNS) */
                        {id: 'server_source', type: 'toggle', label: tr.server, help: tr.serverSourceHelp, visibleWhen: proto(['ping', 'dns'])},
                        /* one or two servers, one per row (shared multitext field), stored comma separated */
                        {id: 'servers', type: 'multitext', ip: 'host', label: tr.servers, required: true, help: tr.serverHelp, hint: '203.0.113.53',
                            visibleWhen: (v) => v.server_source !== 'system_dns' || ['ping', 'dns'].indexOf(v.protocol) === -1,
                            max: 2, addLabel: tr.addServer,
                            validateItem: (v) => (OSP.util.addressFamily(v) && v.indexOf('/') === -1 || OSP.util.isFqdn(v) ? '' : tr.badServer)},
                        {id: 'port', type: 'number', label: tr.port, help: tr.portHelp, visibleWhen: proto(['http', 'https', 'dns', 'tcp_connect'])},
                        {id: 'http_path', type: 'text', label: tr.httpPath, visibleWhen: proto(['http', 'https'])},
                        {id: 'http_match', type: 'text', label: tr.httpMatch, help: tr.httpMatchHelp, visibleWhen: proto(['http', 'https'])},
                        {id: 'dns_domain', type: 'text', label: tr.dnsDomain, visibleWhen: proto('dns')},
                        {id: 'dns_match_ip', type: 'text', ip: 'host', label: tr.dnsMatch, help: tr.dnsMatchHelp, visibleWhen: proto('dns')},
                        {id: 'members', type: 'picker', label: tr.participants, help: tr.participantsHelp,
                            picker: {title: tr.participants, icon: 'fa-exchange', emptyLabel: tr.allMembers, labels: memberLabels}}
                    ]},
                    {id: 'targets', title: tr.slaTarget, fields: [
                        {id: 'sla_targets', type: 'slatargets', label: tr.slaTargets, help: tr.slaTargetsHelp}
                    ]},
                    {id: 'link', title: tr.linkStatus, fields: [
                        {id: 'interval', type: 'number', label: tr.checkInterval, help: tr.intervalHelp},
                        {id: 'failtime', type: 'number', label: tr.failures, help: tr.failuresHelp},
                        {id: 'recoverytime', type: 'number', label: tr.restore, help: tr.restoreHelp},
                        {id: 'probe_count', type: 'number', label: tr.probeCount, help: tr.probeCountHelp},
                        {id: 'timeout', type: 'number', label: tr.timeout, help: tr.timeoutHelp, advanced: true}
                    ]},
                    {id: 'actions', title: tr.actionsInactive, fields: [
                        {id: 'update_routes', type: 'switch', label: tr.updateRoutes, help: tr.updateRoutesHelp, onLabel: tr.on, offLabel: tr.off},
                        {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                        {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
                    ]}
                ],
                aside: aside(['checks/add_check', 'checks/set_check/'])
            }, common));
            L.api.search(API + 'members/search_member', true).then(function (rows) {
                (rows || []).forEach((m) => { memberLabels[m.uuid] = ifLabel(m.interface); });
                form.load();
            });
            return;
        } else if (kind === 'implicit') {
            form = new OSP.Form('#sdw_editor', {
                modelKey: 'implicit',
                getUrl: API + 'rules/get_implicit/', setUrl: API + 'rules/set_implicit/', addUrl: API + 'rules/set_implicit/1',
                uuid: '1',
                returnUrl: back,
                onSaved: onSaved,
                title: tr.editImplicitTitle,
                sections: [{id: 'implicit', title: '', description: tr.implicitHelp, fields: [
                    {id: 'load_balance', type: 'toggle', label: tr.lbAlgorithm, help: tr.lbHelp, labels: {source_ip: tr.lbSourceIp, session: tr.lbSession, spillover: tr.lbSpillover,
                        source_dest_ip: tr.lbSourceDest, volume: tr.lbVolume}}
                ]}],
                aside: (frm, node) => O.infoAside(frm, node, {links: infoLinks()})
            });
        } else {
            buildRuleEditor(rt, common);
            return;
        }
        form.load();
    }

    function buildRuleEditor(rt, common) {
        const P = OSP.Picker.presets;
        let form = null;
        const family = () => (form ? form.get('family') : 'inet');
        const familyFilter = (row) => util.familyCompatible(row.family, family());
        const memberLabels = {};
        const zoneLabels = {};
        const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
        const addressPicker = {
            sources: [
                P.addresses({label: tr.addresses, exclude: notManaged}),
                P.networks({label: tr.networks, endpoint: API + 'rules/list_network_select_options'}),
                P.countries({label: tr.countries})
            ],
            exclusive: ['any'], emptyValue: ['any'], labels: {any: tr.all}, filter: familyFilter
        };
        const isdbSource = P.endpoint({
            id: 'isdb', label: tr.internetService, icon: 'fa-cloud',
            url: '/api/policy_isdb/catalog/picker', data: {direction: 'dst'}, hideWhenEmpty: true,
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                value: row.value, label: row.label || row.value, type: row.type || '',
                icon: row.kind === 'group' ? 'fa-folder-o' : 'fa-cloud', description: row.description || '', family: row.family || ''
            })) : null)
        });
        const strategy = (list) => ({field: 'strategy', is: list});
        const strategyHelp = {manual: tr.manualHelp, best_quality: tr.bestQualityHelp, lowest_cost: tr.lowestCostHelp};
        /* effective weights of the rule's members (weighted methods) or how the bandwidth methods compare */
        const sharesHint = el('span', {class: 'sdw-hint'});
        const BANDWIDTH = {inbandwidth: ['down'], outbandwidth: ['up'], bibandwidth: ['down', 'up']};
        let sharesSeq = 0;
        const updateShares = function () {
            if (!form) {
                return;
            }
            const seq = ++sharesSeq;
            const value = (id) => [].concat(form.get(id) || []).join(',');
            const query = 'members=' + encodeURIComponent(value('members')) + '&zones=' + encodeURIComponent(value('zones')) +
                '&family=' + encodeURIComponent(family());
            getJson(API + 'members/shares?' + query, true).then(function (data) {
                if (seq !== sharesSeq) {
                    return;
                }
                util.clear(sharesHint);
                data = data || {members: []};
                const mode = form.get('hash_mode');
                let text;
                if (BANDWIDTH[mode]) {
                    const missing = (data.members || []).filter((u) => BANDWIDTH[mode].some((d) => !Number((data.estimates[u] || {})[d])));
                    text = missing.length ? fmtAll(tr.bwByRate, missing.map((u) => ifLabel(data.interfaces[u])).join(', ')) : tr.bwByUtil;
                } else {
                    const info = data.weight || {};
                    const auto = info.basis === 'up' || info.basis === 'down';
                    text = auto ? sharesText(info, data.members) + ' (' + data.members.map((u) => ifLabel(data.interfaces[u]) + ' ' + info.shares[u]).join(', ') +
                        ', ' + basisText(info.basis) + ')' : tr.sharesEqual;
                }
                sharesHint.appendChild(el('span', {text: text}));
            });
        };
        const sections = [
            {id: 'rule', title: '', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 64},
                {id: 'family', type: 'toggle', label: tr.ipVersion},
                {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
            ]},
            {id: 'source', title: tr.source, fields: [
                {id: 'srcintf', type: 'picker', label: tr.incomingInterface, help: tr.incomingHelp,
                    picker: {title: tr.incomingInterface, icon: 'fa-exchange', interfaces: true, emptyLabel: tr.any}},
                {id: 'source', type: 'picker', label: tr.address, picker: addressPicker},
                {id: 'source_not', type: 'switch', label: tr.negateSource, onLabel: tr.on, offLabel: tr.off, advanced: true}
            ]},
            {id: 'destination', title: tr.destination, fields: [
                {id: 'destination', type: 'picker', label: tr.address, picker: addressPicker,
                    visibleWhen: {field: 'internet_service', empty: true}},
                {id: 'internet_service', type: 'picker', label: tr.internetService, help: tr.internetServiceHelp,
                    picker: {title: tr.internetService, sources: [isdbSource], filter: familyFilter}},
                {id: 'services', type: 'picker', label: tr.protocol, visibleWhen: {field: 'internet_service', empty: true},
                    picker: {sources: [P.services({label: tr.services, type: 'service'}), P.services({label: tr.groups, type: 'group'})],
                        emptyLabel: tr.anyProto, filter: familyFilter}},
                {id: 'destination_not', type: 'switch', label: tr.negateDestination, onLabel: tr.on, offLabel: tr.off, advanced: true}
            ]},
            {id: 'outgoing', title: tr.outgoingInterfaces, fields: [
                {id: 'strategy', type: 'toggle', label: tr.strategy, help: (fs) => strategyHelp[fs.get('strategy')] || ''},
                {id: 'members', type: 'picker', label: tr.interfacePreference, help: tr.interfacePreferenceHelp,
                    fromModel: (raw, record) => (record.members_order || []),
                    picker: {title: tr.interfacePreference, icon: 'fa-exchange', labels: memberLabels, ordered: true}},
                {id: 'zones', type: 'picker', label: tr.zonePreference, help: tr.zonePreferenceHelp,
                    picker: {title: tr.zonePreference, icon: 'fa-cloud', labels: zoneLabels, ordered: true},
                    fromModel: (raw, record) => (record.zones_order || [])},
                {id: 'healthcheck', type: 'select', label: tr.measuredSla, visibleWhen: strategy('best_quality'),
                    options: (fs, opts) => opts.map((o) => (o.value === '' ? Object.assign({}, o, {label: tr.none}) : o))},
                {id: 'quality', type: 'toggle', label: tr.qualityCriteria, visibleWhen: strategy('best_quality')},
                {id: 'link_cost_threshold', type: 'number', label: tr.costThreshold, help: tr.costThresholdHelp,
                    visibleWhen: strategy('best_quality'), advanced: true},
                {id: 'sla', type: 'picker', label: tr.requiredSla, visibleWhen: strategy('lowest_cost'), clearWhenHidden: true,
                    picker: {title: tr.requiredSla, icon: 'fa-tachometer',
                        sources: [{id: 'targets', label: tr.slaTargets, icon: 'fa-tachometer', url: API + 'checks/targets'}], filter: familyFilter}},
                {id: 'load_balance', type: 'switch', label: tr.loadBalancing, help: tr.loadBalancingHelp, onLabel: tr.on, offLabel: tr.off,
                    visibleWhen: strategy('lowest_cost'), clearWhenHidden: true, emptyValue: '0'},
                {id: 'hash_mode', type: 'select', label: tr.lbMethod, help: tr.lbMethodHelp,
                    visibleWhen: [strategy('lowest_cost'), {field: 'load_balance', is: '1'}]},
                {id: 'shares_hint', type: 'static', label: tr.effectiveShares, local: true, render: () => sharesHint,
                    visibleWhen: [strategy('lowest_cost'), {field: 'load_balance', is: '1'}]},
                {id: 'spread_hint', type: 'static', label: '\u00a0', local: true,
                    render: () => el('span', {class: 'sdw-hint'}, [icon('fa-info-circle'), ' ', tr.spreadHint]),
                    visibleWhen: strategy(['manual', 'best_quality'])}
            ]}
        ];
        Promise.all([L.api.search(API + 'members/search_member', true), L.api.search(API + 'zones/search_zone', true)]).then(function (res) {
            (res[0] || []).forEach((m) => { memberLabels[m.uuid] = ifLabel(m.interface); });
            (res[1] || []).forEach((z) => { zoneLabels[z.uuid] = z.name; });
            form = new OSP.Form('#sdw_editor', Object.assign({
                modelKey: 'rule',
                getUrl: API + 'rules/get_rule/', addUrl: API + 'rules/add_rule', setUrl: API + 'rules/set_rule/',
                passthrough: ['sequence'],
                title: (f) => (f.clone ? tr.cloneRuleTitle : (f.isNew ? tr.newRuleTitle : tr.editRuleTitle)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                sections: sections,
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'rules/add_rule' : API + 'rules/set_rule/' + f.uuid),
                    links: infoLinks()
                }),
                onChange: function (id) {
                    if (['members', 'zones', 'hash_mode', 'family', 'load_balance'].indexOf(id) !== -1) {
                        updateShares();
                    }
                    if (id === 'family') {
                        ['source', 'destination', 'services', 'internet_service', 'sla'].forEach(function (field) {
                            const widget = form.fieldset.widgets[field];
                            if (widget && widget.refresh) {
                                widget.refresh();
                            }
                        });
                    }
                    if (id === 'strategy') {
                        const row = form.fieldset.rows.strategy;
                        const help = row ? row.querySelector('.osp-help') : null;
                        if (help) {
                            help.textContent = strategyHelp[form.get('strategy')] || '';
                        }
                    }
                }
            }, Object.assign({}, common, {onLoaded: (f) => { common.onLoaded(f); updateShares(); }})));
            form.load();
        });
    }
})(window, jQuery);
