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
 * Policy & Objects: Traffic Shaping (views/OPNsense/PolicyShaper/index.volt) and the Traffic Shaping Monitor
 * (monitor.volt).
 *
 * Like the reference firewall: tabs Traffic Shaping Policy (first match, drag to reorder), Traffic Shaper (Shared /
 * Per-IP switch, live bandwidth utilization and drops in the list), Traffic Shaping Profile (class based profiles of
 * the interfaces, with the shaping class IDs below). Full page editors: #new-<kind>, #edit-<kind>=<uuid>,
 * #clone-<kind>=<uuid>, kinds policy, shaper, perip, profile, class.
 *
 *   OSPolicy.Shaping.init(strings)              page
 *   OSPolicy.Shaping.monitor(target, strings)   monitor (read only)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_shaper/';
    const PAGE = '/ui/policy_shaper';
    const FLASH = 'ospolicy.flash.shaping';
    const TAB_KEY = 'ospolicy.shaping.tab';
    const TYPE_KEY = 'ospolicy.shaping.shapertype';
    const TABS = ['policies', 'shapers', 'profiles'];
    const PRIORITIES = ['top', 'critical', 'high', 'medium', 'low'];
    let tr = {};
    let names = {};

    const S = OSP.Shaping = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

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

    /** "30 Mbps" from a value and its unit (kbps / mbps / gbps), in the largest fitting unit */
    function bw(value, unit) {
        const v = Number(value || 0);
        if (!v) {
            return '–';
        }
        return OSP.bandwidth.format(OSP.bandwidth.toKbps(String(value), unit));
    }

    /** kbit/s for display: "12.3 Mbps" */
    function rate(kbps) {
        const v = Number(kbps || 0);
        if (v >= 1000000) {
            return (v / 1000000).toFixed(2) + ' Gbps';
        }
        if (v >= 1000) {
            return (v / 1000).toFixed(v >= 10000 ? 1 : 2) + ' Mbps';
        }
        return Math.round(v) + ' kbps';
    }

    function dscp(on, code) {
        return String(on) === '1' ? code + ' (0x' + (parseInt(code, 2) << 2).toString(16).padStart(2, '0') + ')' : '';
    }

    /* live usage, one row per shaper / per-IP shaper / profile (monitor API), by uuid */
    let usagePromise = null;
    function usage(force) {
        if (!usagePromise || force) {
            usagePromise = getJson(API + 'monitor/usage', true).then(function (data) {
                const byUuid = {};
                ((data && data.rows) || []).forEach(function (r) {
                    if (!r.uuid || r.unused || r.kind === 'profile') {
                        return;
                    }
                    byUuid[r.uuid] = {
                        kbps: Number(r.kbps || 0), fwd: Number(r.up_kbps || 0), rev: Number(r.down_kbps || 0),
                        fwdUsed: !!r.up_used, revUsed: !!r.down_used, drops: Number(r.drops || 0),
                        sessions: Number(r.sessions || 0), measured: r.up_kbps !== null || r.down_kbps !== null,
                        policies: (r.policies || []).length
                    };
                });
                return byUuid;
            });
        }
        return usagePromise;
    }

    function meter(used, max) {
        const pct = max > 0 ? Math.min(100, Math.round(used * 100 / max)) : 0;
        return el('span', {class: 'tsh-meter', title: rate(used) + ' / ' + rate(max)}, [
            el('span', {class: 'tsh-meter-bar'}, [el('span', {class: 'tsh-meter-fill' + (pct >= 90 ? ' is-full' : ''), style: {width: pct + '%'}})]),
            el('span', {class: 'tsh-meter-text', text: rate(used) + ' (' + pct + '%)'})
        ]);
    }

    function utilizationCell(r) {
        const u = r._usage;
        if (!u || !u.measured) {
            return el('span', {class: 'ospl-muted', text: u ? tr.measuring : tr.notInUse});
        }
        /* the bandwidth applies per direction (and per policy with "per policy"): a shaper used both ways can carry
           twice its maximum in total */
        return meter(u.fwd + u.rev, u.kbps * (u.fwdUsed && u.revUsed ? 2 : 1) * Math.max(1, u.policies || 0));
    }

    function refCell(r) {
        return el('span', {class: Number(r.refs) ? '' : 'ospl-muted', text: String(r.refs || 0)});
    }

    function shaperCell(name, iconCls) {
        return name ? L.chipList([L.chip(name, iconCls || 'fa-tachometer')]) : el('span', {class: 'ospl-muted', text: '–'});
    }

    /* ------------------------------------------------------------------------------------ */
    /* page and tabs                                                                         */
    /* ------------------------------------------------------------------------------------ */

    S.init = function (src) {
        strings(src);
        O.page('#tsh_page');
        const route = O.watchRoute(function (hash) {
            if (TABS.indexOf(hash) !== -1) {
                showTab(hash);
            }
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('tsh_editor').hidden = true;
                const tab = TABS.indexOf(route.hash) !== -1 ? route.hash : (sessionStorage.getItem(TAB_KEY) || 'policies');
                buildTabs(TABS.indexOf(tab) === -1 ? 'policies' : tab);
            } else {
                ['tsh_tabs', 'tsh_panels'].forEach((id) => { document.getElementById(id).hidden = true; });
                buildEditor(route);
            }
        });
    };

    const built = {};
    let showTab = function () {};

    function buildTabs(tab) {
        showTab = function (name) {
            sessionStorage.setItem(TAB_KEY, name);
            document.querySelectorAll('#tsh_tabs li').forEach((li) => {
                li.classList.toggle('active', li.querySelector('a').dataset.tab === name);
            });
            TABS.forEach((t) => { document.getElementById('tsh_panel_' + t).hidden = t !== name; });
            if (!built[name]) {
                built[name] = {policies: policyList, shapers: shaperLists, profiles: profileLists}[name]();
            } else {
                built[name].forEach((list) => list.redraw());
            }
        };
        document.querySelectorAll('#tsh_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                history.replaceState(null, '', a.getAttribute('href'));
                showTab(a.dataset.tab);
            });
        });
        showTab(tab);
    }

    function autoApplyFor(target, getList) {
        return OSP.AutoApply.attach(target, {
            retryUrl: API + 'objects/reconfigure',
            flashKey: FLASH,
            onApplied: () => getList() && getList().reload()
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Traffic Shaping Policy                                                                */
    /* ------------------------------------------------------------------------------------ */

    function destinationCell(r) {
        const isdb = L.splitList(r.internet_service_dst);
        if (isdb.length) {
            return L.chipList(isdb.map((n) => L.chip(n, 'fa-cloud', {title: tr.internetService})));
        }
        return L.addressChips(r, 'destination');
    }

    function policyColumns() {
        return [
            {id: 'sequence', title: tr.seq, minWidth: 50, grow: 0.3, priority: 4, text: (r) => String(r._pos || '')},
            {id: 'name', title: tr.name, minWidth: 140, grow: 1.2, fixed: true, text: (r) => r.name || ''},
            {id: 'srcintf', title: tr.from, minWidth: 100, grow: 0.8, priority: 3,
                render: (r) => L.interfaceChips(r, 'srcintf', tr.any), text: (r) => L.interfaceText(r, 'srcintf', tr.any)},
            {id: 'dstintf', title: tr.to, minWidth: 110, grow: 0.9, priority: 1,
                render: (r) => L.interfaceChips(r, 'dstintf', tr.any), text: (r) => L.interfaceText(r, 'dstintf', tr.any)},
            {id: 'source', title: tr.source, minWidth: 100, grow: 1, priority: 2,
                render: (r) => L.addressChips(r, 'source'), text: (r) => L.addressText(r, 'source')},
            {id: 'destination', title: tr.destination, minWidth: 120, grow: 1.2, priority: 1, render: destinationCell,
                text: (r) => (L.splitList(r.internet_service_dst).join(', ') || L.addressText(r, 'destination'))},
            {id: 'services', title: tr.service, minWidth: 80, grow: 0.7, priority: 3,
                render: (r) => (L.splitList(r.internet_service_dst).length ? el('span', {class: 'ospl-muted', text: tr.byService})
                    : L.serviceChips(r, 'services', 'ALL')),
                text: (r) => L.serviceText(r, 'services', 'ALL')},
            {id: 'traffic_shaper', title: tr.sharedShaper, minWidth: 110, grow: 0.9, priority: 0,
                render: (r) => shaperCell(r.traffic_shaper_name), text: (r) => r.traffic_shaper_name || ''},
            {id: 'traffic_shaper_reverse', title: tr.reverseShaper, minWidth: 110, grow: 0.9, priority: 1,
                render: (r) => shaperCell(r.traffic_shaper_reverse_name), text: (r) => r.traffic_shaper_reverse_name || ''},
            {id: 'per_ip_shaper', title: tr.perIpShaper, minWidth: 100, grow: 0.8, priority: 2,
                render: (r) => shaperCell(r.per_ip_shaper_name, 'fa-user'), text: (r) => r.per_ip_shaper_name || ''},
            {id: 'class_id', title: tr.classId, minWidth: 80, grow: 0.6, priority: 2,
                text: (r) => (Number(r.class_id) ? r.class_id + (r.class_name ? ' ' + r.class_name : '') : '')},
            {id: 'schedule', title: tr.schedule, minWidth: 80, grow: 0.6, priority: 4, text: (r) => r.schedule || tr.always},
            {id: 'enabled', title: tr.status, minWidth: 70, grow: 0.4, align: 'center', priority: 3,
                render: (r) => L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled),
                text: (r) => (r.enabled === '1' ? tr.enabled : tr.disabled)},
            {id: 'comments', title: tr.comments, minWidth: 120, grow: 1, priority: 5, visible: false,
                text: (r) => L.plainText(r.comments || '')}
        ];
    }

    function policyList() {
        let list = null;
        const target = '#tsh_list_policies';
        const autoApply = autoApplyFor(target, () => list);
        const defer = OSP.AutoApply.defer;
        const P = API + 'policies/';
        list = new O.List(target, {
            id: 'shaping_policies',
            load: () => searchFull(P + 'search_policy').then((data) => ((data && data.rows) || []).map((r, i) => Object.assign(r, {_pos: i + 1}))),
            columns: policyColumns(),
            views: [{id: 'sequence', label: tr.bySequence, movable: true}],
            defaultView: 'sequence',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.name,
            tools: [{icon: 'fa-flask', title: tr.testPolicies, onClick: () => tester()},
                {icon: 'fa-tachometer', title: tr.monitor, onClick: () => { window.location.href = PAGE + '/monitor'; }},
                {icon: 'fa-download', title: tr.importStock, onClick: () => importStock(() => list.reload())}],
            actions: {
                create: () => O.go('new', 'policy'),
                edit: (row) => O.go('edit', 'policy', row.uuid),
                clone: (row) => O.go('clone', 'policy', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(P + 'del_policy/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    P + 'toggle_policy/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                move: (uuids, before) => autoApply.wrap(L.api.post(P + 'move_policy_before/' + uuids.join(',') + '/' + encodeURIComponent(before))),
                moveEnd: (uuids) => autoApply.wrap(L.api.post(P + 'move_policy_end/' + uuids.join(',')))
            },
            empty: {text: tr.emptyPolicies, createLabel: tr.createNew}
        });
        list.reload();
        return [list];
    }

    /* one-time import of the stock shaper (Firewall > Shaper): preview, then create + disable the stock items */
    function importStock(done) {
        getJson(API + 'import/preview').then(function (plan) {
            const body = el('div', {class: 'tsh-import'});
            const section = (title, items) => {
                if (items.length) {
                    body.appendChild(el('h4', {text: title}));
                    body.appendChild(el('ul', {}, items.map((t) => el('li', {text: t}))));
                }
            };
            const create = ((plan && plan.create) || []).map((c) => c.kind + ': ' + c.name + (c.detail ? ' (' + c.detail + ')' : ''));
            if (!create.length) {
                body.appendChild(el('p', {text: tr.importNothing}));
            }
            section(tr.importCreate, create);
            section(tr.importDisable, (plan && plan.disable_summary) || []);
            section(tr.importNotes, (plan && plan.notes) || []);
            const buttons = [{label: tr.cancel || 'Cancel', action: (d) => d.close()}];
            if (create.length) {
                buttons.push({label: tr.importRun, cssClass: 'btn-primary', action: function (d) {
                    d.enableButtons(false);
                    L.api.post(API + 'import/run').then(function (res) {
                        d.close();
                        if (res && res.ok) {
                            done();
                        }
                    });
                }});
            }
            BootstrapDialog.show({title: tr.importStock, message: $(body), buttons: buttons});
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Traffic Shaper (Shared / Per-IP)                                                      */
    /* ------------------------------------------------------------------------------------ */

    function shaperLists() {
        const type = sessionStorage.getItem(TYPE_KEY) === 'perip' ? 'perip' : 'shared';
        const switcher = el('div', {class: 'tsh-typeswitch btn-group', role: 'group'});
        const panels = {shared: el('div', {id: 'tsh_list_shared'}), perip: el('div', {id: 'tsh_list_perip'})};
        ['shared', 'perip'].forEach(function (t) {
            const b = el('button', {type: 'button', class: 'btn btn-default btn-sm', text: t === 'shared' ? tr.shared : tr.perIp});
            b.addEventListener('click', () => select(t));
            switcher.appendChild(b);
        });
        const host = document.getElementById('tsh_list_shapers');
        host.appendChild(el('div', {class: 'tsh-typeswitch-row'}, [el('span', {class: 'tsh-typeswitch-label', text: tr.shaperType}), switcher]));
        host.appendChild(panels.shared);
        host.appendChild(panels.perip);
        const lists = {};
        function select(t) {
            sessionStorage.setItem(TYPE_KEY, t);
            switcher.querySelectorAll('button').forEach((b, i) => b.classList.toggle('active', (i === 0) === (t === 'shared')));
            panels.shared.hidden = t !== 'shared';
            panels.perip.hidden = t !== 'perip';
            if (!lists[t]) {
                lists[t] = t === 'shared' ? sharedList() : perIpList();
            } else {
                lists[t].redraw();
            }
        }
        select(type);
        /* live utilization */
        window.setInterval(function () {
            Object.keys(lists).forEach(function (t) {
                if (!document.hidden && !panels[t].hidden && !panels[t].closest('[hidden]') && !document.querySelector('.ospl-popup, .modal.in')) {
                    lists[t].reload();
                }
            });
        }, 10000);
        return [{redraw: () => Object.keys(lists).forEach((t) => lists[t].redraw())}];
    }

    function withUsage(rows) {
        return usage(true).then(function (byUuid) {
            rows.forEach((r) => { r._usage = byUuid[r.uuid] || null; });
            return rows;
        });
    }

    function sharedList() {
        let list = null;
        const target = '#tsh_list_shared';
        const autoApply = autoApplyFor(target, () => list);
        const defer = OSP.AutoApply.defer;
        const A = API + 'objects/';
        list = new O.List(target, {
            id: 'shaping_shared',
            load: () => searchFull(A + 'search_shaper').then((data) => withUsage((data && data.rows) || [])),
            columns: [
                {id: 'name', title: tr.name, minWidth: 140, grow: 1.2, fixed: true, text: (r) => r.name || ''},
                {id: 'guaranteed_bandwidth', title: tr.guaranteedBandwidth, minWidth: 100, grow: 0.8, priority: 2,
                    text: (r) => bw(r.guaranteed_bandwidth, r.bandwidth_unit)},
                {id: 'maximum_bandwidth', title: tr.maxBandwidth, minWidth: 100, grow: 0.8, priority: 0,
                    text: (r) => bw(r.maximum_bandwidth, r.bandwidth_unit)},
                {id: 'utilization', fit: false, title: tr.utilization, minWidth: 150, grow: 1.2, priority: 1, render: utilizationCell,
                    text: (r) => (r._usage ? rate(r._usage.fwd + r._usage.rev) : '')},
                {id: 'drops', fit: false, title: tr.droppedPackets, minWidth: 80, grow: 0.6, priority: 2,
                    text: (r) => L.fmtNumber(r._usage ? r._usage.drops : 0)},
                {id: 'priority', title: tr.priority, minWidth: 70, grow: 0.5, priority: 3, text: (r) => r['%priority'] || r.priority},
                {id: 'diffserv', title: tr.dscp, minWidth: 80, grow: 0.6, priority: 3, text: (r) => dscp(r.diffserv, r.diffservcode)},
                {id: 'per_policy', title: tr.perPolicy, minWidth: 70, grow: 0.5, priority: 4, visible: false,
                    render: (r) => L.boolIcon(r.per_policy === '1', tr.perPolicyOn, tr.perPolicyOff),
                    text: (r) => (r.per_policy === '1' ? tr.perPolicyOn : tr.perPolicyOff)},
                {id: 'refs', title: tr.ref, minWidth: 50, grow: 0.3, priority: 2, render: refCell, text: (r) => String(r.refs || 0)}
            ],
            primaryColumn: 'name',
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', 'shaper'),
                edit: (row) => O.go('edit', 'shaper', row.uuid),
                clone: (row) => O.go('clone', 'shaper', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(A + 'del_shaper/' + encodeURIComponent(row.uuid), d)))
            },
            empty: {text: tr.emptyShapers, createLabel: tr.createNew}
        });
        list.reload();
        return list;
    }

    function perIpList() {
        let list = null;
        const target = '#tsh_list_perip';
        const autoApply = autoApplyFor(target, () => list);
        const defer = OSP.AutoApply.defer;
        const A = API + 'objects/';
        list = new O.List(target, {
            id: 'shaping_perip',
            load: () => searchFull(A + 'search_per_ip').then((data) => withUsage((data && data.rows) || [])),
            columns: [
                {id: 'name', title: tr.name, minWidth: 140, grow: 1.2, fixed: true, text: (r) => r.name || ''},
                {id: 'max_bandwidth', title: tr.maxBandwidth, minWidth: 100, grow: 0.8, priority: 0,
                    text: (r) => bw(r.max_bandwidth, r.bandwidth_unit)},
                {id: 'utilization', fit: false, title: tr.utilization, minWidth: 150, grow: 1.2, priority: 1, render: utilizationCell,
                    text: (r) => (r._usage ? rate(r._usage.fwd + r._usage.rev) : '')},
                {id: 'drops', fit: false, title: tr.droppedPackets, minWidth: 80, grow: 0.6, priority: 2,
                    text: (r) => L.fmtNumber(r._usage ? r._usage.drops : 0)},
                {id: 'max_concurrent_session', title: tr.maxSessions, minWidth: 90, grow: 0.6, priority: 3,
                    text: (r) => (Number(r.max_concurrent_session) ? String(r.max_concurrent_session) : tr.unlimited)},
                {id: 'diffserv_forward', title: tr.forwardDscp, minWidth: 80, grow: 0.6, priority: 3,
                    text: (r) => dscp(r.diffserv_forward, r.diffservcode_forward)},
                {id: 'diffserv_reverse', title: tr.reverseDscp, minWidth: 80, grow: 0.6, priority: 3,
                    text: (r) => dscp(r.diffserv_reverse, r.diffservcode_rev)},
                {id: 'refs', title: tr.ref, minWidth: 50, grow: 0.3, priority: 2, render: refCell, text: (r) => String(r.refs || 0)}
            ],
            primaryColumn: 'name',
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', 'perip'),
                edit: (row) => O.go('edit', 'perip', row.uuid),
                clone: (row) => O.go('clone', 'perip', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(A + 'del_per_ip/' + encodeURIComponent(row.uuid), d)))
            },
            empty: {text: tr.emptyPerIp, createLabel: tr.createNew}
        });
        list.reload();
        return list;
    }

    /* ------------------------------------------------------------------------------------ */
    /* Traffic Shaping Profile + classes                                                     */
    /* ------------------------------------------------------------------------------------ */

    function profileLists() {
        const A = API + 'objects/';
        const defer = OSP.AutoApply.defer;
        let profiles = null;
        let classes = null;
        const pApply = autoApplyFor('#tsh_list_profiles', () => profiles);
        profiles = new O.List('#tsh_list_profiles', {
            id: 'shaping_profiles',
            load: () => searchFull(A + 'search_profile').then((data) => (data && data.rows) || []),
            columns: [
                {id: 'name', title: tr.profileName, minWidth: 150, grow: 1.2, fixed: true, text: (r) => r.name || ''},
                {id: 'default_class', title: tr.defaultClass, minWidth: 110, grow: 0.8, priority: 0,
                    text: (r) => r.default_class + (r.default_class_name ? ' ' + r.default_class_name : '')},
                {id: 'classes', title: tr.additionalClasses, minWidth: 160, grow: 1.4, priority: 1,
                    render: (r) => L.chipList((r.classes || []).filter((c) => String(c.class_id) !== String(r.default_class)).map((c) =>
                        L.chip(c.class_id + (c.name ? ' ' + c.name : ''), 'fa-tag', {
                            title: OSP.fmt(tr.classSummary, c.guaranteed, c.maximum, tr['prio_' + c.priority] || c.priority)
                        }))),
                    text: (r) => (r.classes || []).map((c) => c.class_id).join(', ')},
                {id: 'interfaces', title: tr.appliedTo, minWidth: 140, grow: 1, priority: 1,
                    render: (r) => L.chipList((r.interfaces || []).map((i) => L.chip(O.ifLabel(names, i.ifkey, i.label) + ' ' +
                        (i.direction === 'egress' ? tr.egress : tr.ingress), 'fa-ethernet'))),
                    text: (r) => (r.interfaces || []).map((i) => i.label + ' ' + i.direction).join(', ')},
                {id: 'comments', title: tr.comments, minWidth: 120, grow: 1, priority: 3, text: (r) => L.plainText(r.comments || '')},
                {id: 'refs', title: tr.ref, minWidth: 50, grow: 0.3, priority: 2, render: refCell, text: (r) => String(r.refs || 0)}
            ],
            primaryColumn: 'name',
            label: (r) => r.name,
            tools: [{icon: 'fa-ethernet', title: tr.interfacesLink, onClick: () => { window.location.href = '/ui/policy_net/interfaces'; }}],
            actions: {
                create: () => O.go('new', 'profile'),
                edit: (row) => O.go('edit', 'profile', row.uuid),
                clone: (row) => O.go('clone', 'profile', row.uuid),
                remove: (rows) => pApply.batch(rows, (row, d) => L.api.post(defer(A + 'del_profile/' + encodeURIComponent(row.uuid), d)))
            },
            empty: {text: tr.emptyProfiles, createLabel: tr.createNew}
        });
        const cApply = autoApplyFor('#tsh_list_classes', () => classes);
        classes = new O.List('#tsh_list_classes', {
            id: 'shaping_classes',
            load: () => searchFull(A + 'search_class').then((data) => (data && data.rows) || []),
            columns: [
                {id: 'class_id', title: tr.classId, minWidth: 80, grow: 0.4, fixed: true, text: (r) => String(r.class_id || '')},
                {id: 'name', title: tr.className, minWidth: 140, grow: 1.4, priority: 0, text: (r) => r.name || ''},
                {id: 'refs', title: tr.ref, minWidth: 50, grow: 0.3, priority: 1, render: refCell, text: (r) => String(r.refs || 0)}
            ],
            primaryColumn: 'class_id',
            label: (r) => r.class_id + ' ' + r.name,
            actions: {
                create: () => O.go('new', 'class'),
                edit: (row) => O.go('edit', 'class', row.uuid),
                remove: (rows) => cApply.batch(rows, (row, d) => L.api.post(defer(A + 'del_class/' + encodeURIComponent(row.uuid), d)))
            },
            empty: {text: tr.emptyClasses, createLabel: tr.createNew}
        });
        profiles.reload();
        classes.reload();
        return [profiles, classes];
    }

    /* ------------------------------------------------------------------------------------ */
    /* editors                                                                               */
    /* ------------------------------------------------------------------------------------ */

    const EDITORS = {
        policy: {model: 'policy', api: 'policies/', get: 'get_policy/', add: 'add_policy', set: 'set_policy/', tab: 'policies',
            titles: ['newPolicy', 'editPolicy', 'clonePolicy'], sections: policySections, passthrough: ['sequence']},
        shaper: {model: 'shaper', api: 'objects/', get: 'get_shaper/', add: 'add_shaper', set: 'set_shaper/', tab: 'shapers',
            titles: ['newShaper', 'editShaper', 'cloneShaper'], sections: shaperSections},
        perip: {model: 'shaper', api: 'objects/', get: 'get_per_ip/', add: 'add_per_ip', set: 'set_per_ip/', tab: 'shapers',
            titles: ['newPerIp', 'editPerIp', 'clonePerIp'], sections: perIpSections},
        profile: {model: 'profile', api: 'objects/', get: 'get_profile/', add: 'add_profile', set: 'set_profile/', tab: 'profiles',
            titles: ['newProfile', 'editProfile', 'cloneProfile'], sections: profileSections},
        'class': {model: 'class', api: 'objects/', get: 'get_class/', add: 'add_class', set: 'set_class/', tab: 'profiles',
            titles: ['newClass', 'editClass', 'newClass'], sections: classSections}
    };

    function buildEditor(rt) {
        const spec = EDITORS[rt.kind];
        if (!spec) {
            window.location.hash = '';
            return;
        }
        O.formUi();
        const base = API + spec.api;
        const ctx = {classes: [], data: null};
        searchFull(API + 'objects/search_class').then(function (data) {
            ctx.classes = ((data && data.rows) || []).map((r) => ({value: String(r.class_id), label: r.class_id + ' ' + r.name}));
            const form = new OSP.Form('#tsh_editor', {
                modelKey: spec.model,
                getUrl: base + spec.get, addUrl: base + spec.add, setUrl: base + spec.set,
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                passthrough: spec.passthrough || [],
                returnUrl: PAGE + '#' + spec.tab,
                title: (f) => tr[spec.titles[f.clone ? 2 : (f.isNew ? 0 : 1)]],
                sections: spec.sections(ctx),
                aside: (frm, node) => {
                    O.infoAside(frm, node, {
                        apiUrl: (f) => (f.isNew ? base + spec.add : base + spec.set + f.uuid),
                        blocks: [el('div', {class: 'osp-aside-block tsh-aside-note'}, [
                            el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                            el('p', {text: tr['help_' + rt.kind] || ''})
                        ])],
                        links: [
                            {href: PAGE + '/monitor', icon: 'fa-tachometer', text: tr.monitor},
                            {href: '/ui/policy_net/interfaces', icon: 'fa-ethernet', text: tr.interfacesLink},
                            {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.firewallPolicy}
                        ]
                    });
                    return true;
                },
                beforeSave: function (record) {
                    if (rt.kind === 'shaper' || rt.kind === 'perip') {
                        /* the bandwidth widgets send kbps */
                        record.bandwidth_unit = 'kbps';
                    }
                    return record;
                },
                onSaved: function (data, f) {
                    OSP.AutoApply.flash(FLASH, data);
                    f.leave();
                },
                onLoaded: function (f) {
                    ctx.data = f.data || null;
                    if (spec.onLoaded) {
                        spec.onLoaded(f, ctx);
                    }
                    if (rt.kind === 'policy') {
                        f.set('apply_shaper', f.get('traffic_shaper') || f.get('traffic_shaper_reverse') || f.get('per_ip_shaper') ? '1' : '0');
                        f.set('assign_class', Number(f.get('class_id')) ? '1' : '0');
                        f.set('schedule_on', f.get('schedule') ? '1' : '0');
                    }
                    if (rt.kind === 'shaper') {
                        f.set('guaranteed_on', Number(f.get('guaranteed_bandwidth')) ? '1' : '0');
                    }
                    f.initial = f.fieldset.snapshot();
                    f._paintDirty();
                    f._paintTitle();
                },
                onChange: function (id, value, f) {
                    if (id === 'apply_shaper' && value !== '1') {
                        ['traffic_shaper', 'traffic_shaper_reverse', 'per_ip_shaper'].forEach((k) => f.set(k, ''));
                    }
                    if (id === 'assign_class' && value !== '1') {
                        f.set('class_id', '0');
                    }
                    if (id === 'schedule_on' && value !== '1') {
                        f.set('schedule', '');
                    }
                    if (id === 'guaranteed_on' && value !== '1') {
                        f.set('guaranteed_bandwidth', '0');
                    }
                }
            });
            form.load();
        });
    }

    function policySections(ctx) {
        const P = OSP.Picker.presets;
        const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
        const addressPicker = {
            sources: [
                P.addresses({label: tr.addresses, exclude: notManaged}),
                P.networks({label: tr.networks, endpoint: API + 'policies/list_network_select_options'}),
                P.countries({label: tr.countries})
            ],
            exclusive: ['any'], emptyValue: ['any'], labels: {any: tr.all}
        };
        const isdbSource = P.endpoint({
            id: 'isdb', label: tr.internetService, icon: 'fa-cloud',
            url: '/api/policy_isdb/catalog/picker', data: {direction: 'dst'}, hideWhenEmpty: true,
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                value: row.value, label: row.label || row.value, type: row.type || '',
                icon: row.kind === 'group' ? 'fa-folder-o' : 'fa-cloud', description: row.description || '', family: row.family || ''
            })) : null)
        });
        const on = (field) => ({field: field, is: '1'});
        return [
            {id: 'main', title: '', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
            ]},
            {id: 'match', title: tr.ifMatches, fields: [
                {id: 'srcintf', type: 'picker', label: tr.sourceInterface, help: tr.sourceInterfaceHelp,
                    picker: {title: tr.sourceInterface, icon: 'fa-exchange', interfaces: true}},
                {id: 'dstintf', type: 'picker', label: tr.outgoingInterface, required: true, help: tr.outgoingInterfaceHelp,
                    picker: {title: tr.outgoingInterface, icon: 'fa-exchange', interfaces: true}},
                {id: 'source', type: 'picker', label: tr.source, picker: addressPicker},
                {id: 'source_not', type: 'switch', label: tr.negateSource, onLabel: tr.on, offLabel: tr.off, advanced: true},
                {id: 'destination', type: 'picker', label: tr.destination, picker: addressPicker,
                    visibleWhen: {field: 'internet_service_dst', empty: true}},
                {id: 'internet_service_dst', type: 'picker', label: tr.internetService, help: tr.internetServiceHelp,
                    picker: {title: tr.internetService, sources: [isdbSource]}},
                {id: 'destination_not', type: 'switch', label: tr.negateDestination, onLabel: tr.on, offLabel: tr.off, advanced: true,
                    visibleWhen: {field: 'internet_service_dst', empty: true}},
                {id: 'services', type: 'picker', label: tr.service, visibleWhen: {field: 'internet_service_dst', empty: true},
                    picker: {title: tr.service, sources: [P.services({label: tr.services, type: 'service'}), P.services({label: tr.groups, type: 'group'})],
                        emptyValue: [], labels: {}}},
                {id: 'schedule_on', type: 'switch', label: tr.schedule, local: true, onLabel: tr.on, offLabel: tr.off},
                {id: 'schedule', type: 'select', label: '', noLabel: true, visibleWhen: on('schedule_on'), labels: {'': tr.always}}
            ]},
            {id: 'then', title: tr.then, fields: [
                {id: 'apply_shaper', type: 'switch', label: tr.applyShaper, local: true, onLabel: tr.on, offLabel: tr.off},
                {id: 'traffic_shaper', type: 'select', label: tr.sharedShaper, help: tr.sharedShaperHelp, visibleWhen: on('apply_shaper'),
                    labels: {'': tr.none}},
                {id: 'traffic_shaper_reverse', type: 'select', label: tr.reverseShaper, help: tr.reverseShaperHelp,
                    visibleWhen: on('apply_shaper'), labels: {'': tr.none}},
                {id: 'per_ip_shaper', type: 'select', label: tr.perIpShaper, help: tr.perIpShaperHelp, visibleWhen: on('apply_shaper'),
                    labels: {'': tr.none}},
                {id: 'assign_class', type: 'switch', label: tr.assignClass, local: true, onLabel: tr.on, offLabel: tr.off},
                {id: 'class_id', type: 'select', label: tr.classId, help: tr.classIdHelp, visibleWhen: on('assign_class'),
                    options: () => [{value: '0', label: tr.profileDefault}].concat(ctx.classes)},
                {id: 'diffserv_forward', type: 'switch', label: tr.forwardDscp, onLabel: tr.on, offLabel: tr.off, advanced: true},
                {id: 'diffservcode_forward', type: 'text', label: '', noLabel: true, maxlength: 6, hint: tr.dscpHint,
                    visibleWhen: on('diffserv_forward'), advanced: true},
                {id: 'diffserv_reverse', type: 'switch', label: tr.reverseDscp, onLabel: tr.on, offLabel: tr.off, advanced: true},
                {id: 'diffservcode_rev', type: 'text', label: '', noLabel: true, maxlength: 6, hint: tr.dscpHint,
                    visibleWhen: on('diffserv_reverse'), advanced: true}
            ]}
        ];
    }

    /*
     * bandwidth inputs with their own unit (OSP bandwidth widget, kbps): the stored value is read in the shaper's
     * bandwidth_unit and saved in kbps (beforeSave sets the unit to kbps)
     */
    function bwField(id, props) {
        return Object.assign({id: id, type: 'bandwidth', max: 100000000,
            fromModel: (raw, record) => {
                const unit = record && OSP.model.isOptionMap(record.bandwidth_unit) ? OSP.model.selected(record.bandwidth_unit)[0]
                    : (record && record.bandwidth_unit) || 'kbps';
                const kbps = OSP.bandwidth.toKbps(raw === null || raw === undefined ? '' : String(raw), unit);
                return isNaN(kbps) ? String(raw ?? '') : String(kbps);
            }}, props);
    }

    function shaperSections() {
        const on = (field) => ({field: field, is: '1'});
        return [
            {id: 'main', title: '', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
            ]},
            {id: 'qos', title: tr.qos, fields: [
                {id: 'priority', type: 'toggle', label: tr.trafficPriority, labels: {high: tr.prio_high, medium: tr.prio_medium, low: tr.prio_low},
                    help: tr.priorityHelp},
                bwField('maximum_bandwidth', {label: tr.maxBandwidth, required: true, min: 1}),
                {id: 'guaranteed_on', type: 'switch', label: tr.guaranteedBandwidth, local: true, onLabel: tr.on, offLabel: tr.off,
                    help: tr.guaranteedHelp},
                bwField('guaranteed_bandwidth', {label: '', noLabel: true, min: 0, visibleWhen: on('guaranteed_on')}),
                {id: 'diffserv', type: 'switch', label: tr.dscp, onLabel: tr.on, offLabel: tr.off},
                {id: 'diffservcode', type: 'text', label: '', noLabel: true, maxlength: 6, hint: tr.dscpHint, visibleWhen: on('diffserv')},
                {id: 'per_policy', type: 'switch', label: tr.perPolicy, onLabel: tr.perPolicyOn, offLabel: tr.perPolicyOff,
                    help: tr.perPolicyHelp, advanced: true}
            ]}
        ];
    }

    function perIpSections() {
        const on = (field) => ({field: field, is: '1'});
        return [
            {id: 'main', title: '', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255}
            ]},
            {id: 'qos', title: tr.qos, fields: [
                bwField('max_bandwidth', {label: tr.maxBandwidth, required: true, min: 1, help: tr.perIpBandwidthHelp}),
                {id: 'max_concurrent_session', type: 'number', label: tr.maxSessions, help: tr.maxSessionsHelp},
                {id: 'diffserv_forward', type: 'switch', label: tr.forwardDscp, onLabel: tr.on, offLabel: tr.off},
                {id: 'diffservcode_forward', type: 'text', label: '', noLabel: true, maxlength: 6, hint: tr.dscpHint, visibleWhen: on('diffserv_forward')},
                {id: 'diffserv_reverse', type: 'switch', label: tr.reverseDscp, onLabel: tr.on, offLabel: tr.off},
                {id: 'diffservcode_rev', type: 'text', label: '', noLabel: true, maxlength: 6, hint: tr.dscpHint, visibleWhen: on('diffserv_reverse')}
            ]}
        ];
    }

    function classSections() {
        return [{id: 'main', title: '', fields: [
            {id: 'class_id', type: 'number', label: tr.classId, required: true, help: tr.classIdRange},
            {id: 'name', type: 'text', label: tr.className, required: true, maxlength: 35}
        ]}];
    }

    /* class entries of a profile: inline table (reference "Traffic Shaping Classes") + guaranteed usage bar */
    function profileSections(ctx) {
        let table = null;
        let bar = null;
        let fsRef = null;
        function entries() {
            try {
                const v = JSON.parse(fsRef.get('entries') || '[]');
                return Array.isArray(v) ? v : [];
            } catch (e) {
                return [];
            }
        }
        function store(list) {
            fsRef.set('entries', JSON.stringify(list));
            paint();
        }
        function paint() {
            if (!table) {
                return;
            }
            const list = entries();
            const def = String(fsRef.get('default_class') || '');
            table.textContent = '';
            const head = el('tr', {}, [tr.defaultCol, tr.classId, tr.guaranteedPct, tr.maximumPct, tr.priority, ''].map((h) => el('th', {text: h})));
            table.appendChild(el('thead', {}, [head]));
            const body = el('tbody');
            list.forEach(function (entry, idx) {
                const radio = el('input', {type: 'radio', name: 'tsh_default'});
                radio.checked = String(entry.class_id) === def;
                radio.addEventListener('change', () => { fsRef.set('default_class', String(entry.class_id)); paint(); });
                const cls = el('select', {'data-osp-dropdown': 'auto', class: 'form-control input-sm'});
                ctx.classes.forEach(function (c) {
                    const o = el('option', {value: c.value, text: c.label});
                    o.selected = String(entry.class_id) === c.value;
                    cls.appendChild(o);
                });
                cls.addEventListener('change', () => { list[idx].class_id = Number(cls.value); store(list); });
                const num = function (key, min) {
                    const input = el('input', {type: 'number', class: 'form-control input-sm', min: String(min), max: '100'});
                    input.value = String(entry[key]);
                    input.addEventListener('change', () => { list[idx][key] = Number(input.value); store(list); });
                    return input;
                };
                const prio = el('select', {'data-osp-dropdown': 'plain', class: 'form-control input-sm'});
                PRIORITIES.forEach(function (p) {
                    const o = el('option', {value: p, text: tr['prio_' + p] || p});
                    o.selected = entry.priority === p;
                    prio.appendChild(o);
                });
                prio.addEventListener('change', () => { list[idx].priority = prio.value; store(list); });
                const del = el('button', {type: 'button', class: 'btn btn-default btn-xs', title: tr.remove}, [icon('fa-trash')]);
                del.addEventListener('click', () => { list.splice(idx, 1); store(list); });
                body.appendChild(el('tr', {}, [el('td', {}, [radio]), el('td', {}, [cls]), el('td', {}, [num('guaranteed', 0)]),
                    el('td', {}, [num('maximum', 1)]), el('td', {}, [prio]), el('td', {}, [del])]));
            });
            table.appendChild(body);
            const sum = list.reduce((a, e) => a + Number(e.guaranteed || 0), 0);
            bar.textContent = '';
            bar.appendChild(el('div', {class: 'tsh-usage-label', text: OSP.fmt(tr.guaranteedUsage, sum)}));
            bar.appendChild(meterPct(sum));
        }
        function meterPct(sum) {
            return el('span', {class: 'tsh-meter tsh-meter--wide'}, [el('span', {class: 'tsh-meter-bar'}, [
                el('span', {class: 'tsh-meter-fill' + (sum > 100 ? ' is-full' : ''), style: {width: Math.min(100, sum) + '%'}})])]);
        }
        return [
            {id: 'main', title: '', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                {id: 'default_class', type: 'hidden'},
                {id: 'entries', type: 'hidden'}
            ]},
            {id: 'classes', title: tr.shapingClasses, fields: [
                {id: 'entries_editor', type: 'static', noLabel: true, render: function (fs) {
                    fsRef = fs;
                    table = el('table', {class: 'table table-condensed tsh-classes'});
                    bar = el('div', {class: 'tsh-usage'});
                    const add = el('button', {type: 'button', class: 'btn btn-default btn-sm'}, [icon('fa-plus'), ' ' + tr.addClass]);
                    add.addEventListener('click', function () {
                        const list = entries();
                        const used = list.map((e) => String(e.class_id));
                        const free = ctx.classes.find((c) => used.indexOf(c.value) === -1);
                        if (!free) {
                            window.location.href = PAGE + '#new-class';
                            return;
                        }
                        list.push({class_id: Number(free.value), priority: 'high', guaranteed: 0, maximum: 100});
                        if (!fs.get('default_class')) {
                            fs.set('default_class', free.value);
                        }
                        store(list);
                    });
                    ctx.paint = paint;
                    window.setTimeout(paint, 0);
                    return el('div', {}, [table, el('div', {class: 'tsh-classes-tools'}, [add,
                        el('a', {href: PAGE + '#new-class', class: 'tsh-newclass', text: ' ' + tr.newClassLink})]), bar,
                        el('p', {class: 'help-block', text: tr.profileHelp})]);
                }}
            ]}
        ];
    }
    EDITORS.profile.onLoaded = function (f, ctx) {
        if (!f.get('entries')) {
            f.set('entries', '[]');
        }
        if (ctx.paint) {
            ctx.paint();
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* monitor                                                                               */
    /* ------------------------------------------------------------------------------------ */


    /* ------------------------------------------------------------------------------------ */
    /* policy tester (read only)                                                            */
    /* ------------------------------------------------------------------------------------ */

    let testerInput = {source: '', destination: '', protocol: 'tcp', destination_port: '', srcintf: '', dstintf: '', mode: 'auto'};

    function tester() {
        const field = (id, label, node, help) => el('div', {class: 'tsh-test-field'}, [
            el('label', {for: 'tsh_test_' + id, text: label}), node, help ? el('div', {class: 'ospl-muted tsh-test-help', text: help}) : null]);
        const input = (id, placeholder) => el('input', {type: 'text', class: 'form-control', id: 'tsh_test_' + id, value: testerInput[id] || '', placeholder: placeholder || ''});
        const select = (id, options) => el('select', {'data-osp-dropdown': 'auto', class: 'form-control', id: 'tsh_test_' + id},
            options.map((o) => el('option', {value: o[0], text: o[1], selected: String(testerInput[id]) === o[0]})));
        const srcif = select('srcintf', [['', tr.testAuto]]);
        const dstif = select('dstintf', [['', tr.testRouteLookup]]);
        const form = el('form', {class: 'tsh-test-form'}, [
            field('source', tr.source, input('source', '192.0.2.10'), tr.testSourceHelp),
            field('destination', tr.destination, input('destination', 'example.com')),
            field('protocol', tr.testProtocol, select('protocol', [['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP']])),
            field('destination_port', tr.testPort, input('destination_port', '443')),
            field('srcintf', tr.testIncoming, srcif),
            field('dstintf', tr.testOutgoing, dstif),
            field('mode', tr.testMode, select('mode', [['auto', tr.testModeAuto], ['flow', tr.testModeFlow], ['proxy', tr.testModeProxy]])),
            el('div', {class: 'tsh-test-actions'}, el('button', {type: 'submit', class: 'btn btn-primary', text: tr.testRun}))
        ]);
        const out = el('div', {class: 'tsh-test-result'});
        const layer = OSP.Slideout.open({title: tr.testPolicies, subtitle: tr.testSubtitle, size: 'wide', body: [form, out]});
        getJson(API + 'policies/test', true).then(function (data) {
            ((data && data.interfaces) || []).forEach(function (i) {
                srcif.appendChild(el('option', {value: i.value, text: i.label, selected: testerInput.srcintf === i.value}));
                dstif.appendChild(el('option', {value: i.value, text: i.label, selected: testerInput.dstintf === i.value}));
            });
        });
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            Object.keys(testerInput).forEach((k) => { const n = form.querySelector('#tsh_test_' + k); testerInput[k] = n ? n.value.trim() : ''; });
            form.querySelectorAll('.has-error').forEach((n) => n.classList.remove('has-error'));
            out.replaceChildren(el('div', {class: 'ospl-muted', text: tr.testRunning}));
            L.api.post(API + 'policies/test', testerInput).then(function (res) {
                const data = res.data || {};
                if (data.status === 'failed') {
                    Object.keys(data.validations || {}).forEach(function (k) {
                        const n = form.querySelector('#tsh_test_' + k);
                        if (n) {
                            n.parentNode.classList.add('has-error');
                        }
                    });
                    out.replaceChildren(el('div', {class: 'alert alert-warning', text: Object.values(data.validations || {}).join(' ')}));
                    return;
                }
                out.replaceChildren(...testerResult(data));
            });
        });
        return layer;
    }

    function testerResult(d) {
        const p = d.packet || {};
        const nodes = [];
        const section = (title, children) => el('div', {class: 'tsh-test-section'}, [el('h4', {text: title})].concat(children));
        const kv = (k, v) => el('div', {class: 'tsh-test-kv'}, [el('span', {class: 'tsh-test-k', text: k}), el('span', {class: 'tsh-test-v'}, v)]);
        nodes.push(section(tr.testSession, [
            kv(tr.destination, (p.hostname ? p.hostname + ' → ' : '') + p.destination + (p.destination_port ? ':' + p.destination_port : '')),
            (d.isdb || []).length ? kv(tr.internetService, L.chipList(d.isdb.map((n) => L.chip(n, 'fa-cloud')))) : null,
            kv(tr.testFirewall, (d.firewall || {}).text || ''),
            d.outif_label ? kv(tr.interfaces, (d.srcintf_label || '?') + ' → ' + d.outif_label) : null,
            d.mode ? kv(tr.testMode, (d.mode === 'proxy' ? tr.testModeProxy : tr.testModeFlow) + (d.ips ? ' · IPS' : '')) : null
        ]));
        ((d.firewall || {}).steps || []).filter((s) => s.id === 'sdwan').forEach((s) => nodes.push(el('div', {class: 'ospl-muted tsh-test-note', text: s.title + ': ' + (s.lines || []).join(' · ')})));
        [['reverse', tr.download], ['forward', tr.upload]].forEach(function (pair) {
            const r = d[pair[0]];
            if (!r) {
                return;
            }
            const slot = r.slot;
            let what = tr.testNotShaped;
            if (slot) {
                what = ({shaper: tr.shared, perip: tr.perIp, 'class': tr.classId + ' ' + slot.class_id + (slot.class_name ? ' ' + slot.class_name : '')}[slot.kind]) +
                    ': ' + slot.name + ' (' + rate(slot.kbps) + (slot.kind === 'perip' ? ' ' + tr.testPerAddress : '') + ')';
            }
            const checks = el('table', {class: 'table table-condensed tsh-test-checks'}, el('tbody', {},
                (r.checks || []).map((c) => el('tr', {class: c.result === 'match' ? 'is-match' : ''}, [
                    el('td', {text: '#' + c.sequence + ' ' + c.name}),
                    el('td', {text: c.result === 'match' ? tr.testMatched : (c.result === 'skipped' ? tr.testSkipped + ': ' : '') + (c.reason_text || '')})
                ]))));
            nodes.push(section(pair[1], [
                kv(tr.testPolicy, r.name ? '#' + r.sequence + ' ' + r.name : tr.testNoPolicy),
                kv(tr.testShaping, what),
                slot && slot.queue ? kv(tr.dummynet, tr.dummynetQueue + ' ' + slot.queue + (slot.pipe ? ' / ' + tr.dummynetPipe + ' ' + slot.pipe : '') +
                    (slot.rate_kbps !== null && slot.rate_kbps !== undefined ? ' · ' + tr.testCurrent + ' ' + rate(slot.rate_kbps) : '')) : null,
                kv(tr.dscp, r.dscp ? r.dscp + ' (0x' + (parseInt(r.dscp, 2) << 2).toString(16).padStart(2, '0') + ')' : tr.testUnchanged),
                (r.checks || []).length ? checks : null
            ]));
        });
        if ((d.caveats || []).length) {
            nodes.push(section(tr.testCaveats, [el('ul', {}, d.caveats.map((c) => el('li', {text: c})))]));
        }
        return nodes;
    }

    /* "12.3 Mbps down / 4.5 Mbps up" and the dummynet objects behind a row (details tooltip) */
    function objectsTitle(r) {
        return (r.objects || []).map((o) => (o.dir === 'forward' ? tr.upload : tr.download) + ': ' + tr.dummynetQueue + ' ' + o.queue +
            (o.pipe ? ' / ' + tr.dummynetPipe + ' ' + o.pipe : '') + (o.class_id ? ' (' + tr.classId + ' ' + o.class_id + ')' : '') +
            (o.current ? '' : ' – ' + tr.draining)).join('\n');
    }

    /* live sessions of one monitor row */
    function sessionsPanel(row) {
        const body = el('div', {class: 'tsh-sessions'});
        const layer = OSP.Slideout.open({
            title: row.label, subtitle: tr.liveSessions, size: 'wide', body: body,
            footer: [row.uuid ? el('a', {class: 'btn btn-default', href: PAGE + '#edit-' + ({shaper: 'shaper', perip: 'perip', profile: 'profile'}[row.kind]) +
                '=' + encodeURIComponent(row.uuid), text: tr.editObject}) : null]
        });
        const draw = function () {
            return getJson(API + 'monitor/sessions?key=' + encodeURIComponent(row.key), true).then(function (data) {
                const rows = (data && data.rows) || [];
                const head = el('div', {class: 'tsh-sessions-summary', text: OSP.fmt(tr.sessionsSummary, rows.length) +
                    (row.draining ? ' · ' + OSP.fmt(tr.drainingNote, row.draining) : '')});
                const table = el('table', {class: 'table table-condensed tsh-sessions-table'}, [
                    el('thead', {}, el('tr', {}, [tr.source, tr.destination, tr.service, tr.interfaces, tr.download, tr.upload, tr.bytes]
                        .map((t) => el('th', {text: t})))),
                    el('tbody', {}, rows.length ? rows.map((s) => el('tr', {}, [
                        el('td', {text: s.source + (s.proxy ? ' (' + tr.proxyLeg + ')' : '')}),
                        el('td', {}, [el('div', {text: s.destination}), s.host ? el('div', {class: 'ospl-muted', text: s.host}) : null]),
                        el('td', {text: s.proto + (s.destination_port ? '/' + s.destination_port : '')}),
                        el('td', {text: (s.srcintf || '?') + ' → ' + s.dstintf}),
                        el('td', {text: s.direction === 'forward' ? '–' : (s.down_kbps === null ? tr.measuring : rate(s.down_kbps))}),
                        el('td', {text: s.direction === 'reverse' ? '–' : (s.up_kbps === null ? tr.measuring : rate(s.up_kbps))}),
                        el('td', {text: L.fmtBytes(s.down_bytes) + ' / ' + L.fmtBytes(s.up_bytes)})
                    ])) : [el('tr', {}, el('td', {colspan: 7, class: 'ospl-muted', text: tr.noSessions}))])
                ]);
                body.replaceChildren(head, table);
            });
        };
        draw();
        const timer = window.setInterval(() => { if (!document.hidden && document.contains(layer.panel)) { draw(); } }, 5000);
        const close = layer.close;
        layer.close = function () { window.clearInterval(timer); close(); };
        return layer;
    }
    S.sessionsPanel = sessionsPanel;

    /* ------------------------------------------------------------------------------------ */
    /* monitor gauges: dial with green / yellow / red zones, needle, peak of the last minutes */
    /* ------------------------------------------------------------------------------------ */

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const ZONE_WARN = 0.8;
    const ZONE_CRIT = 0.95;
    const PEAK_WINDOW = 5 * 60 * 1000;
    const PEAK_KEY = 'ospolicy.shaping.monitor.peaks';
    const MODE_KEY = 'ospolicy.shaping.monitor.mode';
    const REDUCED_MOTION = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    function svg(tag, attrs, children) {
        const node = document.createElementNS(SVG_NS, tag);
        Object.keys(attrs || {}).forEach((k) => {
            if (attrs[k] !== null && attrs[k] !== undefined) {
                node.setAttribute(k, String(attrs[k]));
            }
        });
        (children || []).forEach((c) => { if (c) { node.appendChild(c); } });
        return node;
    }

    /** display unit of a scale (kbit/s): divisor and label */
    function scaleUnit(maxKbps) {
        if (maxKbps >= 1000000) {
            return {div: 1000000, label: 'Gbps'};
        }
        return maxKbps >= 1000 ? {div: 1000, label: 'Mbps'} : {div: 1, label: 'kbps'};
    }

    /** template with several %s, filled in order */
    function fmtAll(template) {
        let i = 1;
        const args = arguments;
        return String(template).replace(/%s/g, () => (i < args.length ? String(args[i++]) : '%s'));
    }

    function trimNum(v) {
        const abs = Math.abs(v);
        return String(Number(v.toFixed(abs >= 100 ? 0 : (abs >= 10 ? 1 : 2))));
    }

    /** "42.3" in the unit of the scale */
    function inUnit(kbps, unit) {
        return trimNum(kbps / unit.div);
    }

    /** 1, 2, 2.5, 5 or 10 times a power of ten, the smallest not below x */
    function niceCeil(x) {
        if (!(x > 0)) {
            return 1;
        }
        const p = Math.pow(10, Math.floor(Math.log10(x)));
        return [1, 2, 2.5, 5, 10].map((m) => m * p).find((v) => v >= x - 1e-9 * p);
    }

    /* peaks seen in the browser (last 5 minutes, kept across page reloads and tabs) */
    const peaks = (function () {
        let data = {};
        try {
            data = JSON.parse(window.localStorage.getItem(PEAK_KEY) || '{}') || {};
        } catch (e) {
            data = {};
        }
        let dirty = false;
        return {
            add(id, kbps) {
                const now = Date.now();
                const list = (data[id] || []).filter((s) => now - s[0] <= PEAK_WINDOW);
                if (kbps !== null && kbps !== undefined && isFinite(kbps)) {
                    list.push([now, Number(kbps)]);
                }
                data[id] = list;
                dirty = true;
                return list.length ? Math.max.apply(null, list.map((s) => s[1])) : null;
            },
            save() {
                if (!dirty) {
                    return;
                }
                dirty = false;
                const now = Date.now();
                Object.keys(data).forEach((id) => {
                    data[id] = (data[id] || []).filter((s) => now - s[0] <= PEAK_WINDOW);
                    if (!data[id].length) {
                        delete data[id];
                    }
                });
                try {
                    window.localStorage.setItem(PEAK_KEY, JSON.stringify(data));
                } catch (e) {
                    /* storage full or disabled: peaks of this page view only */
                }
            }
        };
    })();

    /**
     * What a gauge shows for one direction of a monitor row:
     *   value (kbit/s or null while measuring), max (scale end), limit (configured, 0 = none, scale is automatic),
     *   used (direction carries traffic of the object), basis ('total' | 'address' | 'policy'), extra caption.
     */
    function gaugeState(r, dir) {
        const used = !!r[dir + '_used'];
        const total = r[dir + '_kbps'];
        let value = total;
        let basis = 'total';
        let limit = r.kind === 'profile' ? Number(r[dir + '_kbps_max'] || 0) : Number(r.kbps || 0);
        let extra = '';
        if (r.kind === 'perip' && total !== null && total !== undefined) {
            /* the limit applies to every address: the busiest one against it, the sum as text */
            if (r[dir + '_top_kbps'] !== null && r[dir + '_top_kbps'] !== undefined) {
                value = Number(r[dir + '_top_kbps']);
                basis = 'address';
                extra = fmtAll(tr.gaugePerIpExtra, r[dir + '_top_addr'] || '–', rate(total), L.fmtNumber(r[dir + '_active'] || 0));
            }
        } else if (r.kind === 'shaper' && (r.policies || []).length) {
            /* per policy: one pipe per policy, each with the whole bandwidth (cards show a dial pair per policy) */
            const list = r.policies.filter((p) => p[dir + '_used']);
            if (list.length && total !== null && total !== undefined) {
                value = Math.max.apply(null, list.map((p) => Number(p[dir + '_kbps'] || 0)));
                basis = 'policy';
                extra = fmtAll(tr.gaugePerPolicyExtra, rate(total), list.length);
            }
        }
        return {used: used, value: value === null || value === undefined ? null : Number(value), limit: limit,
            basis: basis, extra: extra, measuring: used && (total === null || total === undefined)};
    }

    /** semicircular (240°) dial, scale 0..max, needle animated between updates */
    class Gauge {
        constructor(label, compact) {
            this.label = label;
            this.compact = !!compact;
            this.angle = -120;
            this.anim = null;
            this.scaleKey = '';
            const cx = 100;
            const cy = 96;
            this.c = {cx: cx, cy: cy};
            this.title = svg('title');
            this.zones = svg('g', {class: 'tsh-g-zones'});
            this.ticks = svg('g', {class: 'tsh-g-ticks'});
            this.peak = svg('path', {class: 'tsh-g-peak', d: 'M0,-87 L-5,-96 L5,-96 Z', transform: 'translate(' + cx + ' ' + cy + ') rotate(-120)', visibility: 'hidden'},
                [svg('title')]);
            this.needle = svg('g', {class: 'tsh-g-needle', transform: 'rotate(-120 ' + cx + ' ' + cy + ')'}, [
                svg('path', {d: 'M' + (cx - 3.2) + ',' + cy + ' L' + cx + ',' + (cy - 74) + ' L' + (cx + 3.2) + ',' + cy + ' Z'})
            ]);
            this.hub = svg('g', {class: 'tsh-g-hub'}, [svg('circle', {cx: cx, cy: cy, r: 7}), svg('circle', {class: 'tsh-g-hub-in', cx: cx, cy: cy, r: 2.4})]);
            this.valueNum = svg('tspan', {class: 'tsh-g-num'});
            this.valueUnit = svg('tspan', {class: 'tsh-g-unit', dx: 3});
            this.value = svg('text', {class: 'tsh-g-value', x: cx, y: cy + 42, 'text-anchor': 'middle'}, [this.valueNum, this.valueUnit]);
            this.minLabel = svg('text', {class: 'tsh-g-end', x: 27, y: 160, 'text-anchor': 'middle'});
            this.maxLabel = svg('text', {class: 'tsh-g-end', x: 173, y: 160, 'text-anchor': 'middle'});
            this.svg = svg('svg', {class: 'tsh-gauge-svg', viewBox: '0 -2 200 168', role: 'meter', 'aria-label': label,
                'aria-valuemin': 0, 'aria-valuemax': 0, 'aria-valuenow': 0, focusable: 'false'},
            [this.title, this.zones, this.ticks, this.peak, this.needle, this.hub, this.value, this.minLabel, this.maxLabel]);
            this.caption = el('div', {class: 'tsh-gauge-caption'});
            this.peakText = el('div', {class: 'tsh-gauge-extra'});
            this.extra = el('div', {class: 'tsh-gauge-extra'});
            this.node = el('div', {class: 'tsh-gauge'}, [el('div', {class: 'tsh-gauge-label', text: label}), this.svg, this.caption, this.peakText, this.extra]);
        }

        pt(angle, r) {
            const a = angle * Math.PI / 180;
            return [this.c.cx + r * Math.sin(a), this.c.cy - r * Math.cos(a)];
        }

        arc(r, a0, a1) {
            const p0 = this.pt(a0, r);
            const p1 = this.pt(a1, r);
            return 'M' + p0[0].toFixed(2) + ',' + p0[1].toFixed(2) + ' A' + r + ',' + r + ' 0 ' + (a1 - a0 > 180 ? 1 : 0) + ' 1 ' +
                p1[0].toFixed(2) + ',' + p1[1].toFixed(2);
        }

        angleOf(v, max) {
            return -120 + 240 * Math.max(0, Math.min(1, max > 0 ? v / max : 0));
        }

        /* zones and ticks, redrawn only when the scale changes */
        drawScale(max, zones) {
            const key = max + '|' + zones;
            if (key === this.scaleKey) {
                return;
            }
            this.scaleKey = key;
            const unit = scaleUnit(max);
            this.zones.replaceChildren();
            this.ticks.replaceChildren();
            const band = (cls, f0, f1) => this.zones.appendChild(svg('path', {class: 'tsh-g-zone ' + cls,
                d: this.arc(82, -120 + 240 * f0, -120 + 240 * f1)}));
            if (zones) {
                /* a surface gap between the zones */
                band('is-good', 0, ZONE_WARN - 0.004);
                band('is-warn', ZONE_WARN + 0.004, ZONE_CRIT - 0.004);
                band('is-crit', ZONE_CRIT + 0.004, 1);
            } else {
                band('is-auto', 0, 1);
            }
            const step = niceCeil(max / 4);
            const minor = step / 5;
            for (let v = 0, i = 0; v <= max + 1e-6 && i < 200; v = ++i * minor) {
                const major = i % 5 === 0;
                const a = this.angleOf(v, max);
                const p0 = this.pt(a, major ? 68 : 72);
                const p1 = this.pt(a, 77);
                this.ticks.appendChild(svg('line', {class: major ? 'tsh-g-tick is-major' : 'tsh-g-tick',
                    x1: p0[0].toFixed(2), y1: p0[1].toFixed(2), x2: p1[0].toFixed(2), y2: p1[1].toFixed(2)}));
                /* inner labels: intermediate majors, not too close to the max (the ends carry min / max) */
                if (major && v > 0 && v < max * 0.9 && !this.compact) {
                    const lp = this.pt(a, 56);
                    this.ticks.appendChild(svg('text', {class: 'tsh-g-tlabel', x: lp[0].toFixed(2), y: (lp[1] + 3.5).toFixed(2),
                        'text-anchor': 'middle'})).textContent = inUnit(v, unit);
                }
            }
            const end = this.pt(120, 77);
            this.ticks.appendChild(svg('line', {class: 'tsh-g-tick is-major', x1: this.pt(120, 68)[0].toFixed(2), y1: this.pt(120, 68)[1].toFixed(2),
                x2: end[0].toFixed(2), y2: end[1].toFixed(2)}));
            this.minLabel.textContent = '0';
            this.maxLabel.textContent = inUnit(max, unit) + ' ' + unit.label;
        }

        rotate(target) {
            const from = this.angle;
            if (this.anim) {
                window.cancelAnimationFrame(this.anim);
                this.anim = null;
            }
            const set = (a) => {
                this.angle = a;
                this.needle.setAttribute('transform', 'rotate(' + a.toFixed(2) + ' ' + this.c.cx + ' ' + this.c.cy + ')');
            };
            if (REDUCED_MOTION || Math.abs(target - from) < 0.2 || document.hidden) {
                set(target);
                return;
            }
            const t0 = window.performance.now();
            const dur = 900;
            const step = (now) => {
                const t = Math.min(1, (now - t0) / dur);
                const e = 1 - Math.pow(1 - t, 3);
                set(from + (target - from) * e);
                this.anim = t < 1 ? window.requestAnimationFrame(step) : null;
            };
            this.anim = window.requestAnimationFrame(step);
        }

        /** s: gaugeState(), peak: highest value of the last minutes (kbit/s or null) */
        update(s, peak) {
            const auto = !(s.limit > 0);
            /* no limit (profile without estimated bandwidth): scale to what was seen, rounded up */
            const max = auto ? niceCeil(Math.max(1000, peak || 0, s.value || 0) * 1.1) : s.limit;
            this.drawScale(max, !auto);
            const unit = scaleUnit(max);
            const v = s.value || 0;
            this.node.classList.toggle('is-unused', !s.used);
            this.rotate(s.used ? this.angleOf(v, max) : -120);
            const pct = max > 0 ? Math.round(v * 100 / max) : 0;
            const valueText = !s.used ? tr.notInUse : (s.measuring ? tr.measuring : inUnit(v, unit) + ' ' + unit.label);
            this.valueNum.textContent = !s.used ? '–' : (s.measuring ? '…' : inUnit(v, unit));
            this.valueUnit.textContent = s.used && !s.measuring ? unit.label : '';
            this.svg.setAttribute('aria-valuemax', String(max));
            this.svg.setAttribute('aria-valuenow', String(Math.min(v, max)));
            this.svg.setAttribute('aria-valuetext', valueText);
            const basis = {address: tr.gaugeBusiestAddress, policy: tr.gaugeBusiestPolicy}[s.basis] || '';
            this.title.textContent = this.label + (basis ? ' (' + basis + ')' : '') + ': ' + valueText + ' / ' + rate(max) +
                (auto ? ' (' + tr.gaugeAutoScale + ')' : '') + (peak !== null && s.used ? '\n' + OSP.fmt(tr.gaugePeak, rate(peak)) : '');
            /* peak of the last minutes: a small mark outside the scale */
            if (peak !== null && peak > 0 && s.used) {
                this.peak.setAttribute('transform', 'translate(' + this.c.cx + ' ' + this.c.cy + ') rotate(' + this.angleOf(peak, max).toFixed(2) + ')');
                this.peak.setAttribute('visibility', 'visible');
                this.peak.firstChild.textContent = OSP.fmt(tr.gaugePeak, rate(peak));
            } else {
                this.peak.setAttribute('visibility', 'hidden');
            }
            if (this.compact) {
                return;
            }
            const level = pct >= ZONE_CRIT * 100 && !auto ? 'is-crit' : (pct >= ZONE_WARN * 100 && !auto ? 'is-warn' : '');
            const parts = [];
            if (s.used && !s.measuring) {
                parts.push(auto ? tr.gaugeAutoScale : fmtAll(tr.gaugeOfMax, pct, rate(max)));
            }
            if (basis && s.used) {
                parts.push(basis);
            }
            this.caption.className = 'tsh-gauge-caption ' + level;
            this.caption.replaceChildren(level ? icon(level === 'is-crit' ? 'fa-exclamation-triangle' : 'fa-exclamation-circle') : '',
                level === 'is-crit' ? tr.gaugeAtLimit + ' · ' : '', parts.join(' · '));
            this.peakText.textContent = peak !== null && s.used ? OSP.fmt(tr.gaugePeak, rate(peak)) : '';
            this.extra.textContent = s.used ? s.extra : '';
        }
    }

    /* table view: compact half dial + value text */
    function miniGauge(r, dir) {
        const s = gaugeState(r, dir);
        if (!s.used) {
            return el('span', {class: 'ospl-muted', text: r.unused ? tr.notInUse : '–'});
        }
        if (s.measuring) {
            return el('span', {class: 'ospl-muted', text: tr.measuring});
        }
        const max = s.limit > 0 ? s.limit : niceCeil(Math.max(1000, s.value || 0) * 1.1);
        const f = Math.max(0, Math.min(1, (s.value || 0) / max));
        const pt = (fr, rad) => [24 + rad * Math.cos(Math.PI * (1 - fr)), 24 - rad * Math.sin(Math.PI * (1 - fr))];
        const arc = (f0, f1, cls) => {
            const a = pt(f0, 19);
            const b = pt(f1, 19);
            return svg('path', {class: 'tsh-g-zone ' + cls, d: 'M' + a[0].toFixed(2) + ',' + a[1].toFixed(2) + ' A19,19 0 0 1 ' + b[0].toFixed(2) + ',' + b[1].toFixed(2)});
        };
        const tip = pt(f, 17);
        const zones = s.limit > 0 ? [arc(0, ZONE_WARN - 0.01, 'is-good'), arc(ZONE_WARN + 0.01, ZONE_CRIT - 0.01, 'is-warn'), arc(ZONE_CRIT + 0.01, 1, 'is-crit')] :
            [arc(0, 1, 'is-auto')];
        const pct = Math.round((s.value || 0) * 100 / max);
        const label = rate(s.value) + (s.limit > 0 ? ' (' + pct + '%)' : '');
        return el('span', {class: 'tsh-mini', title: label + ' / ' + rate(max) + (s.basis === 'address' ? ' · ' + tr.gaugeBusiestAddress : '') + (s.extra ? '\n' + s.extra : '')}, [
            svg('svg', {class: 'tsh-mini-svg', viewBox: '0 0 48 28', role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': max,
                'aria-valuenow': Math.min(s.value || 0, max), 'aria-valuetext': label}, zones.concat([
                svg('line', {class: 'tsh-mini-needle', x1: 24, y1: 24, x2: tip[0].toFixed(2), y2: tip[1].toFixed(2)}),
                svg('circle', {class: 'tsh-mini-hub', cx: 24, cy: 24, r: 2.6})
            ])),
            el('span', {class: 'tsh-meter-text', text: label})
        ]);
    }

    /* one card per monitor row: name, sessions, download and upload dials, bytes and drops */
    class MonitorCard {
        constructor(row, open) {
            this.key = row.key;
            this.row = row;
            this.down = new Gauge(tr.download);
            this.up = new Gauge(tr.upload);
            this.name = el('span', {class: 'tsh-card-name'});
            this.kind = el('span', {class: 'tsh-card-kind'});
            this.sessions = el('span', {class: 'tsh-card-sessions'});
            this.draining = el('div', {class: 'tsh-card-draining ospl-muted'});
            this.foot = el('div', {class: 'tsh-card-foot'});
            this.gauges = el('div', {class: 'tsh-card-gauges'}, [this.down.node, this.up.node]);
            this.total = el('div', {class: 'tsh-card-total'});
            this.polWrap = el('div', {class: 'tsh-card-policies'});
            this.pols = new Map();
            const btn = el('button', {type: 'button', class: 'btn btn-default btn-xs tsh-card-btn', title: tr.liveSessions,
                on: {click: (e) => { e.stopPropagation(); open(this.row); }}}, [icon('fa-list-ul'), ' ', tr.sessions]);
            this.node = el('div', {class: 'tsh-card', tabindex: 0, role: 'group',
                on: {
                    dblclick: () => open(this.row),
                    keydown: (e) => { if (e.key === 'Enter' && e.target === this.node) { open(this.row); } }
                }}, [
                el('div', {class: 'tsh-card-head'}, [el('div', {class: 'tsh-card-title'}, [this.name, this.kind]),
                    el('div', {class: 'tsh-card-meta'}, [this.sessions, btn])]),
                this.draining,
                this.gauges,
                this.total,
                this.polWrap,
                this.foot
            ]);
        }

        update(row, kindLabel) {
            this.row = row;
            this.name.textContent = row.label;
            this.name.title = objectsTitle(row);
            const pols = row.policies || [];
            this.kind.textContent = kindLabel(row) + (row.kind === 'perip' ? ' · ' + tr.gaugePerAddress : '') +
                (row.per_policy || pols.length ? ' · ' + tr.gaugePerPolicy : '');
            this.node.setAttribute('aria-label', row.label);
            this.sessions.replaceChildren(icon('fa-exchange'), ' ', OSP.fmt(tr.gaugeSessions, L.fmtNumber(row.sessions)));
            this.draining.textContent = row.draining ? OSP.fmt(tr.drainingNote, row.draining) : '';
            this.draining.hidden = !row.draining;
            const kv = (label, down, up, title) => el('span', {class: 'tsh-card-kv', title: title || ''}, [
                el('span', {class: 'tsh-card-k', text: label}), ' ',
                el('span', {class: 'tsh-card-v'}, [icon('fa-arrow-down'), down, ' ', icon('fa-arrow-up'), up])]);
            this.gauges.hidden = pols.length > 0;
            this.node.classList.toggle('is-wide', pols.length > 1);
            this.total.hidden = !pols.length;
            this.polWrap.hidden = !pols.length;
            if (!pols.length) {
                ['down', 'up'].forEach((dir) => {
                    const s = gaugeState(row, dir);
                    const peak = s.used ? peaks.add(row.key + '|' + dir, s.measuring ? null : s.value) : null;
                    this[dir].update(s, peak);
                });
            } else {
                /* per policy: a dial pair per policy, scaled to the shaper's bandwidth; the sum only as text */
                this.total.replaceChildren(icon('fa-info-circle'), ' ', fmtAll(tr.gaugePerPolicyTotal,
                    row.down_used ? rate(row.down_kbps) : '–', row.up_used ? rate(row.up_kbps) : '–', pols.length, rate(row.kbps)));
                const seen = new Set();
                let prev = null;
                pols.forEach((p) => {
                    let sub = this.pols.get(p.policy);
                    if (!sub) {
                        sub = {down: new Gauge(tr.download), up: new Gauge(tr.upload), name: el('span', {class: 'tsh-pol-name'}),
                            meta: el('span', {class: 'tsh-pol-meta'})};
                        sub.node = el('div', {class: 'tsh-pol'}, [el('div', {class: 'tsh-pol-head'}, [sub.name, sub.meta]),
                            el('div', {class: 'tsh-card-gauges'}, [sub.down.node, sub.up.node])]);
                        this.pols.set(p.policy, sub);
                    }
                    sub.name.textContent = OSP.fmt(tr.gaugePolicy, p.name) + (p.current ? '' : ' · ' + tr.draining);
                    sub.meta.replaceChildren(icon('fa-arrow-down'), L.fmtBytes(Number(p.down_bytes || 0)), ' ', icon('fa-arrow-up'),
                        L.fmtBytes(Number(p.up_bytes || 0)));
                    sub.meta.title = tr.droppedPackets + ': ' + L.fmtNumber(p.down_drops) + ' / ' + L.fmtNumber(p.up_drops);
                    const prow = Object.assign({kind: 'shaper', kbps: row.kbps, unused: false}, p);
                    ['down', 'up'].forEach((dir) => {
                        const s = gaugeState(prow, dir);
                        const peak = s.used ? peaks.add(row.key + '|' + p.policy + '|' + dir, s.measuring ? null : s.value) : null;
                        sub[dir].label = OSP.fmt(tr.gaugePolicy, p.name) + ' · ' + (dir === 'down' ? tr.download : tr.upload);
                        sub[dir].svg.setAttribute('aria-label', sub[dir].label);
                        sub[dir].update(s, peak);
                    });
                    const next = prev ? prev.nextSibling : this.polWrap.firstChild;
                    if (next !== sub.node) {
                        this.polWrap.insertBefore(sub.node, next);
                    }
                    prev = sub.node;
                    seen.add(p.policy);
                });
                this.pols.forEach((sub, id) => {
                    if (!seen.has(id)) {
                        sub.node.remove();
                        this.pols.delete(id);
                    }
                });
            }
            this.foot.replaceChildren(
                kv(tr.bytes, L.fmtBytes(Number(row.down_bytes || 0)), L.fmtBytes(Number(row.up_bytes || 0))),
                kv(tr.droppedPackets, L.fmtNumber(row.down_drops), L.fmtNumber(row.up_drops)));
        }
    }

    /* the shared list (search, filters, grouping, table) with a card grid of its filtered rows */
    class MonitorList extends O.List {
        constructor(target, opts) {
            super(target, opts);
            this.cards = new Map();
            this.groups = new Map();
            this.mode = 'cards';
            try {
                this.mode = window.localStorage.getItem(MODE_KEY) === 'table' ? 'table' : 'cards';
            } catch (e) {
                this.mode = 'cards';
            }
            this.grid = el('div', {class: 'tsh-cards', 'aria-live': 'off'});
            this.tableNode.parentNode.insertBefore(this.grid, this.tableNode);
            const btn = (mode, ic, label) => el('button', {type: 'button', class: 'btn btn-default', title: label, 'aria-pressed': 'false',
                dataset: {mode: mode}, on: {click: () => this.setMode(mode)}}, [icon(ic), ' ', label]);
            this.modeGroup = el('div', {class: 'btn-group tsh-modes', role: 'group', 'aria-label': tr.gaugeLayout},
                [btn('cards', 'fa-th-large', tr.gaugeCards), btn('table', 'fa-table', tr.gaugeTable)]);
            const right = this.toolbar.querySelector('.ospl-toolbar-right');
            if (right) {
                right.insertBefore(this.modeGroup, right.firstChild);
            }
            this._paintMode();
        }

        setMode(mode) {
            if (mode === this.mode) {
                return;
            }
            this.mode = mode;
            try {
                window.localStorage.setItem(MODE_KEY, mode);
            } catch (e) {
                /* not kept */
            }
            this._paintMode();
            if (mode === 'table' && this.table) {
                /* built while hidden: measure the columns again */
                this._createTable();
            } else {
                this._paintCards();
            }
        }

        _paintMode() {
            this.root.classList.toggle('tsh-mode-cards', this.mode === 'cards');
            if (this.columnsBtn) {
                this.columnsBtn.hidden = this.mode === 'cards';
            }
            this.modeGroup.querySelectorAll('button').forEach((b) => {
                const on = b.dataset.mode === this.mode;
                b.classList.toggle('active', on);
                b.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        }

        _createTable() {
            super._createTable();
            if (this.table) {
                this.table.on('tableBuilt', () => this._paintCards());
            }
        }

        _applyFilter() {
            super._applyFilter();
            this._paintCards();
        }

        /* rows passing search and filters, in the order of the table */
        _visibleRows() {
            if (!this.table) {
                return this.rows || [];
            }
            try {
                return this.table.getData('active').filter((r) => r && r.key && !r._pinned);
            } catch (e) {
                return this.rows || [];
            }
        }

        _paintCards() {
            if (this.mode !== 'cards' || !this.grid) {
                peaks.save();
                return;
            }
            const rows = this._visibleRows();
            const grouped = this.view && typeof this.view.groupBy === 'function';
            const seen = new Set();
            const seenGroups = new Set();
            let prev = null;
            const place = (node) => {
                const next = prev ? prev.nextSibling : this.grid.firstChild;
                if (next !== node) {
                    this.grid.insertBefore(node, next);
                }
                prev = node;
            };
            const order = grouped ? ['shaper', 'perip', 'profile'] : [null];
            order.forEach((kind) => {
                const part = grouped ? rows.filter((r) => r.kind === kind) : rows;
                if (!part.length) {
                    return;
                }
                if (grouped) {
                    let head = this.groups.get(kind);
                    if (!head) {
                        head = el('div', {class: 'tsh-cards-group'});
                        this.groups.set(kind, head);
                    }
                    head.replaceChildren(el('span', {text: this.view.groupLabel ? this.view.groupLabel(kind) : kind}),
                        el('span', {class: 'ospl-group-count ospl-group-count--badge', text: String(part.length)}));
                    seenGroups.add(kind);
                    place(head);
                }
                part.forEach((r) => {
                    let card = this.cards.get(r.key);
                    if (!card) {
                        card = new MonitorCard(r, (row) => this.actions.edit(row));
                        this.cards.set(r.key, card);
                    }
                    card.update(r, this.opts.kindLabel);
                    seen.add(r.key);
                    place(card.node);
                });
            });
            this.cards.forEach((card, key) => {
                if (!seen.has(key)) {
                    card.node.remove();
                    if (!(this.rows || []).some((r) => r.key === key)) {
                        this.cards.delete(key);
                    }
                }
            });
            this.groups.forEach((head, kind) => { if (!seenGroups.has(kind)) { head.remove(); } });
            peaks.save();
        }
    }

    S.monitor = function (target, src) {
        strings(src);
        let list = null;
        const kindLabel = (r) => ({shaper: tr.shared, perip: tr.perIp, profile: tr.profilePipe}[r.kind] || r.kind);
        const load = () => getJson(API + 'monitor/usage', true).then((data) => ((data && data.rows) || []).map((r) => Object.assign(r, {uuid: r.key, objectUuid: r.uuid})));
        const open = (row) => sessionsPanel(Object.assign({}, row, {uuid: row.objectUuid}));
        list = new MonitorList(target, {
            id: 'shaping_monitor',
            load: load,
            kindLabel: kindLabel,
            columns: [
                {id: 'label', title: tr.name, minWidth: 160, grow: 1.4, fixed: true,
                    render: (r) => el('span', {title: objectsTitle(r)}, [el('span', {text: r.label}),
                        r.draining ? el('span', {class: 'ospl-muted', text: ' · ' + tr.draining}) : null]), text: (r) => r.label},
                {id: 'kind', title: tr.type, minWidth: 90, grow: 0.6, priority: 2, text: kindLabel},
                {id: 'kbps', title: tr.maxBandwidth, minWidth: 90, grow: 0.6, priority: 1,
                    text: (r) => (r.kbps ? rate(r.kbps) + (r.kind === 'perip' ? ' ' + tr.gaugePerAddress : '') : '–')},
                {id: 'down', fit: false, title: tr.download, minWidth: 160, grow: 1.1, priority: 0,
                    render: (r) => miniGauge(r, 'down'), text: (r) => rate(r.down_kbps)},
                {id: 'up', fit: false, title: tr.upload, minWidth: 160, grow: 1.1, priority: 0,
                    render: (r) => miniGauge(r, 'up'), text: (r) => rate(r.up_kbps)},
                {id: 'sessions', fit: false, title: tr.sessions, minWidth: 70, grow: 0.5, priority: 1, text: (r) => L.fmtNumber(r.sessions)},
                {id: 'bytes', fit: false, title: tr.bytesDownUp, minWidth: 120, grow: 0.7, priority: 2,
                    text: (r) => L.fmtBytes(Number(r.down_bytes || 0)) + ' / ' + L.fmtBytes(Number(r.up_bytes || 0))},
                {id: 'drops', fit: false, title: tr.droppedPackets, minWidth: 80, grow: 0.5, priority: 1,
                    render: (r) => el('span', {title: tr.download + ': ' + L.fmtNumber(r.down_drops) + '\n' + tr.upload + ': ' + L.fmtNumber(r.up_drops),
                        text: L.fmtNumber(r.drops)}), text: (r) => L.fmtNumber(r.drops)},
                {id: 'number', title: tr.dummynet, minWidth: 80, grow: 0.5, priority: 4, visible: false,
                    text: (r) => (r.objects || []).filter((o) => o.current).map((o) => o.queue).join(', ')}
            ],
            views: [{id: 'kind', label: tr.byType, groupBy: (r) => r.kind,
                groupLabel: (k) => ({shaper: tr.shared, perip: tr.perIp, profile: tr.profiles}[k] || k)}],
            defaultView: 'kind',
            primaryColumn: 'label',
            selectionToolbar: false,
            label: (r) => r.label,
            tools: [{icon: 'fa-refresh', title: tr.refresh, onClick: () => list.reload()}],
            actions: {edit: open},
            empty: {text: tr.noShaping}
        });
        /* first call primes the rate measurement */
        getJson(API + 'monitor/usage', true).then(() => window.setTimeout(() => list.reload(), 2000));
        window.setInterval(function () {
            if (list && !document.hidden && !document.querySelector('.ospl-popup, .modal.in, .osp-slideout')) {
                list.reload();
            }
        }, 5000);
    };
})(window, jQuery);
