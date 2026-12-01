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
 * Network: Policy Routes (views/OPNsense/PolicyRoute/policy.volt) and the policy route panel of the Routing Monitor.
 *
 * Like the reference firewall: tabs IPv4 / IPv6, list in evaluation order (drag to reorder; Seq.#, Incoming Interface,
 * Outgoing Interface, Source, Destination, Hit Count), editor "If incoming traffic matches" / "Then" (#new, #edit=<uuid>,
 * #clone=<uuid>).
 *
 *   OSPolicy.PolicyRoutes.init(strings)              page
 *   OSPolicy.PolicyRoutes.monitor(target, strings)   routing monitor panel (read only)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_route/policy_routes/';
    const PAGE = '/ui/policy_route/policy';
    const FLASH = 'ospolicy.flash.policy_routes';
    const TAB_KEY = 'ospolicy.policy_routes.tab';
    const FAMILIES = ['inet', 'inet6'];
    const PROTOCOLS = {6: 'TCP', 17: 'UDP', 132: 'SCTP', 0: 'ANY'};
    let tr = {};
    let names = {};

    const PR = OSP.PolicyRoutes = {};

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

    function ifLabel(key) {
        return O.ifLabel(names, key, key);
    }

    function protocolText(r) {
        const proto = Number(r.protocol || 0);
        let text = PROTOCOLS[proto] || String(proto);
        if ([6, 17, 132].indexOf(proto) !== -1) {
            const range = (a, b) => (Number(a) <= 1 && Number(b) >= 65535 ? '' : (a === b ? String(a) : a + '-' + b));
            const dst = range(r.dst_port_start, r.dst_port_end);
            const src = range(r.src_port_start, r.src_port_end);
            text += (dst ? ' ' + dst : '') + (src ? ' (' + tr.sourcePortShort + ' ' + src + ')' : '');
        }
        if (r.tos_mask && r.tos_mask !== '0x00') {
            text += ' · ToS ' + r.tos + '/' + r.tos_mask;
        }
        return text;
    }

    function outgoingCell(r) {
        if (r.action === 'stop') {
            return el('span', {class: 'osr-target osr-stop', title: tr.stopHelp}, [icon('fa-step-forward'), el('span', {text: tr.stop})]);
        }
        const gw = r.gateway_address || '';
        return el('span', {class: 'osr-target'}, [
            icon('fa-ethernet'),
            el('span', {text: r.interface ? ifLabel(r.interface) : tr.byGateway}),
            gw ? el('span', {class: 'osr-badge', title: tr.gatewayAddress, text: gw}) : null
        ]);
    }

    function outgoingText(r) {
        if (r.action === 'stop') {
            return tr.stop;
        }
        return (r.interface ? ifLabel(r.interface) : tr.byGateway) + (r.gateway_address ? ' ' + r.gateway_address : '');
    }

    function destinationCell(r) {
        const isdb = L.splitList(r.internet_service);
        if (isdb.length) {
            return L.chipList(isdb.map((n) => L.chip(n, 'fa-cloud', {title: tr.internetService})));
        }
        return L.addressChips(r, 'destination');
    }

    function hitCell(r) {
        const node = L.counters({packets: r.hits, bytes: r.bytes, states: r.states, evaluations: r.hits},
            {packets: tr.packets, bytes: tr.bytes, states: tr.sessions, evaluations: tr.matches});
        if (r.enabled === '1' && !r.active) {
            return el('span', {class: 'osr-hit'}, [node, el('span', {class: 'osr-badge osr-badge--unresolved', title: tr.inactiveHelp, text: tr.inactive})]);
        }
        return node;
    }

    function columns(readOnly) {
        return [
            {id: 'sequence', title: tr.seq, minWidth: 56, grow: 0.3, priority: 3, text: (r) => String(r._pos || r.sequence || '')},
            {id: 'srcintf', title: tr.incomingInterface, minWidth: 130, grow: 1, fixed: true,
                render: (r) => L.interfaceChips(r, 'srcintf', tr.any), text: (r) => L.interfaceText(r, 'srcintf', tr.any)},
            {id: 'outgoing', title: tr.outgoingInterface, minWidth: 160, grow: 1.3, priority: 0, render: outgoingCell, text: outgoingText},
            {id: 'source', title: tr.source, minWidth: 110, grow: 1.1, priority: 1,
                render: (r) => L.addressChips(r, 'source'), text: (r) => L.addressText(r, 'source')},
            {id: 'destination', title: tr.destination, minWidth: 120, grow: 1.2, priority: 1, render: destinationCell,
                text: (r) => (L.splitList(r.internet_service).join(', ') || L.addressText(r, 'destination'))},
            {id: 'protocol', title: tr.protocol, minWidth: 80, grow: 0.7, priority: 2, text: protocolText},
            {id: 'hits', title: tr.hitCount, minWidth: 110, grow: 0.8, priority: 1, render: hitCell,
                text: (r) => L.countersText({packets: r.hits, bytes: r.bytes})},
            {id: 'enabled', title: tr.status, minWidth: 70, grow: 0.4, align: 'center', priority: 3, visible: !readOnly,
                render: (r) => L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled),
                text: (r) => (r.enabled === '1' ? tr.enabled : tr.disabled)},
            {id: 'comments', title: tr.comments, minWidth: 120, grow: 1, priority: 4, visible: false,
                text: (r) => L.plainText(r.comments || '')}
        ];
    }

    function numbered(rows) {
        (rows || []).forEach((r, i) => { r._pos = i + 1; });
        return rows || [];
    }

    /* ------------------------------------------------------------------------------------ */
    /* page                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    PR.init = function (src) {
        strings(src);
        O.page('#opr_page');
        const route = O.watchRoute(function (hash) {
            if (hash === 'ipv4' || hash === 'ipv6') {
                showTab(hash === 'ipv6' ? 'inet6' : 'inet');
            }
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('opr_editor').hidden = true;
                const tab = route.hash === 'ipv6' ? 'inet6' : (route.hash === 'ipv4' ? 'inet' : (sessionStorage.getItem(TAB_KEY) || 'inet'));
                buildList(FAMILIES.indexOf(tab) === -1 ? 'inet' : tab);
            } else {
                ['opr_tabs', 'opr_panels'].forEach((id) => { document.getElementById(id).hidden = true; });
                buildEditor(route);
            }
        });
    };

    const lists = {};
    let showTab = function () {};

    function buildList(tab) {
        showTab = function (family) {
            sessionStorage.setItem(TAB_KEY, family);
            document.querySelectorAll('#opr_tabs li').forEach((li) => {
                li.classList.toggle('active', li.querySelector('a').dataset.family === family);
            });
            FAMILIES.forEach((f) => { document.getElementById('opr_panel_' + f).hidden = f !== family; });
            if (!lists[family]) {
                lists[family] = makeList(family);
            } else {
                lists[family].redraw();
            }
        };
        document.querySelectorAll('#opr_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                history.replaceState(null, '', a.getAttribute('href'));
                showTab(a.dataset.family);
            });
        });
        showTab(tab);
    }

    function makeList(family) {
        let list = null;
        const target = '#opr_list_' + family;
        const autoApply = OSP.AutoApply.attach(target, {
            retryUrl: API + 'reconfigure',
            flashKey: FLASH,
            onApplied: () => list && list.reload()
        });
        const defer = OSP.AutoApply.defer;
        list = new O.List(target, {
            id: 'policy_routes_' + family,
            load: () => searchFull(API + 'search_route?family=' + family).then((data) => numbered((data && data.rows) || [])),
            columns: columns(false),
            views: [{id: 'sequence', label: tr.bySequence, movable: true}],
            defaultView: 'sequence',
            primaryColumn: 'srcintf',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => '#' + r._pos + ' ' + L.interfaceText(r, 'srcintf', tr.any) + ' → ' + outgoingText(r),
            tools: [{icon: 'fa-road', title: tr.routingMonitor, onClick: () => { window.location.href = '/ui/policy_route/monitor#policy'; }}],
            actions: {
                create: () => { sessionStorage.setItem(TAB_KEY, family); O.go('new'); },
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_route/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_route/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                move: (uuids, before) => autoApply.wrap(L.api.post(API + 'move_route_before/' + uuids.join(',') + '/' + encodeURIComponent(before))),
                moveEnd: (uuids) => autoApply.wrap(L.api.post(API + 'move_route_end/' + uuids.join(',')))
            },
            empty: {text: family === 'inet' ? tr.emptyV4 : tr.emptyV6, createLabel: tr.createNew}
        });
        list.reload();
        return list;
    }

    function buildEditor(rt) {
        O.formUi();
        const P = OSP.Picker.presets;
        const newFamily = sessionStorage.getItem(TAB_KEY) === 'inet6' ? 'inet6' : 'inet';
        let form = null;
        let ifRows = {inet: [], inet6: []};
        const family = () => (form && form.get('family')) || newFamily;
        const familyFilter = (row) => util.familyCompatible(row.family, family());
        const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
        const addressPicker = {
            sources: [
                P.addresses({label: tr.addresses, exclude: notManaged}),
                P.networks({label: tr.networks, endpoint: API + 'list_network_select_options'}),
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
        /* any interface, SD-WAN members included (a policy route may force traffic out of one member) */
        const interfaceSource = {
            id: 'interfaces', label: tr.interface, icon: 'fa-ethernet',
            rows: () => Promise.resolve((ifRows[family()] || []).map(function (r) {
                const gw = r.gateway ? r.gateway.address : '';
                return {
                    value: r.value, label: ifLabel(r.value), icon: 'fa-ethernet',
                    type: r.member_of ? OSP.fmt(tr.memberOf, r.member_of) : tr.interface,
                    description: gw ? OSP.fmt(tr.gatewayIs, gw) : tr.noGateway
                };
            }))
        };
        const protoKind = (v) => (['6', '17', '132', '0'].indexOf(String(v)) !== -1 ? String(v) : 'specify');
        const ports = (v) => ['6', '17', '132'].indexOf(String(v.protocol)) !== -1;
        const forward = {field: 'action', is: 'forward'};
        const sections = [
            {id: 'match', title: tr.ifMatches, fields: [
                {id: 'family', type: 'hidden'},
                {id: 'srcintf', type: 'picker', label: tr.incomingInterface, required: true,
                    picker: {title: tr.incomingInterface, icon: 'fa-exchange', interfaces: true}},
                {id: 'source', type: 'picker', label: tr.sourceAddress, picker: addressPicker},
                {id: 'source_not', type: 'switch', label: tr.negateSource, onLabel: tr.on, offLabel: tr.off, advanced: true},
                {id: 'destination', type: 'picker', label: tr.destinationAddress, picker: addressPicker,
                    visibleWhen: {field: 'internet_service', empty: true}},
                {id: 'internet_service', type: 'picker', label: tr.internetService, help: tr.internetServiceHelp,
                    picker: {title: tr.internetService, sources: [isdbSource], filter: familyFilter}},
                {id: 'destination_not', type: 'switch', label: tr.negateDestination, onLabel: tr.on, offLabel: tr.off, advanced: true,
                    visibleWhen: {field: 'internet_service', empty: true}},
                {id: 'proto_kind', type: 'toggle', label: tr.protocol, local: true,
                    options: () => [{value: '6', label: 'TCP'}, {value: '17', label: 'UDP'}, {value: '132', label: 'SCTP'},
                        {value: '0', label: 'ANY'}, {value: 'specify', label: tr.specify}]},
                {id: 'protocol', type: 'number', label: '', noLabel: true, readonly: false,
                    visibleWhen: (v) => v.proto_kind === 'specify'},
                {id: 'src_port_start', type: 'number', label: tr.sourcePorts, visibleWhen: ports},
                {id: 'src_port_end', type: 'number', label: '', noLabel: true, visibleWhen: ports},
                {id: 'dst_port_start', type: 'number', label: tr.destinationPorts, visibleWhen: ports},
                {id: 'dst_port_end', type: 'number', label: '', noLabel: true, visibleWhen: ports},
                {id: 'tos', type: 'text', label: tr.tos, help: tr.tosHelp, maxlength: 4},
                {id: 'tos_mask', type: 'text', label: tr.bitMask, maxlength: 4}
            ]},
            {id: 'then', title: tr.then, fields: [
                {id: 'action', type: 'toggle', label: tr.action, help: (fs) => (fs.get('action') === 'stop' ? tr.stopHelp : tr.forwardHelp),
                    labels: {forward: tr.forward, stop: tr.stop}},
                {id: 'out_if', type: 'switch', label: tr.outgoingInterface, local: true, onLabel: tr.on, offLabel: tr.off,
                    visibleWhen: forward},
                {id: 'interface', type: 'picker', label: '', noLabel: true, clearWhenHidden: true,
                    visibleWhen: [forward, {field: 'out_if', is: '1'}],
                    picker: {title: tr.outgoingInterface, multiple: false, sources: [interfaceSource]}},
                {id: 'gateway_mode', type: 'toggle', label: tr.gatewayAddress, visibleWhen: forward,
                    labels: {dynamic: tr.dynamic, specify: tr.specify},
                    /* dynamic (the interface's gateway) needs the outgoing interface */
                    options: (fs, opts) => opts.map((o) => (o.value === 'dynamic' && fs.get('out_if') !== '1'
                        ? Object.assign({}, o, {disabled: true}) : o))},
                {id: 'gateway', type: 'text', ip: 'host', label: '', noLabel: true, maxlength: 45,
                    visibleWhen: (v) => v.action === 'forward' && v.gateway_mode === 'specify'},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled}
            ]}
        ];
        const ifRow = (value) => (ifRows[family()] || []).find((r) => r.value === value);
        Promise.all([getJson(API + 'interface_options?family=inet', true), getJson(API + 'interface_options?family=inet6', true)])
            .then(function (res) {
                ifRows = {inet: (res[0] && res[0].rows) || [], inet6: (res[1] && res[1].rows) || []};
                form = new OSP.Form('#opr_editor', {
                    modelKey: 'policy_route',
                    getUrl: API + 'get_route/', addUrl: API + 'add_route', setUrl: API + 'set_route/',
                    uuid: rt.mode === 'edit' ? rt.uuid : '',
                    clone: rt.mode === 'clone' ? rt.uuid : '',
                    passthrough: ['sequence'],
                    returnUrl: PAGE + '#' + (newFamily === 'inet6' ? 'ipv6' : 'ipv4'),
                    title: (f) => (f.clone ? tr.cloneTitle : (f.isNew ? tr.newTitle : tr.editTitle)) + (family() === 'inet6' ? ' (IPv6)' : ''),
                    sections: sections,
                    aside: (frm, node) => {
                        O.infoAside(frm, node, {
                            apiUrl: (f) => (f.isNew ? API + 'add_route' : API + 'set_route/' + f.uuid),
                            blocks: [el('div', {class: 'osp-aside-block osr-aside-note'}, [
                                el('h4', {class: 'osp-aside-title', text: tr.evaluation}),
                                el('p', {text: tr.evaluationHelp}),
                                el('p', {text: tr.proxyHelp})
                            ])],
                            links: [
                                {href: '/ui/policy_route/monitor#policy', icon: 'fa-road', text: tr.routingMonitor},
                                {href: '/ui/policy_route', icon: 'fa-map-signs', text: tr.staticRoutes},
                                {href: '/ui/policy_sdwan', icon: 'fa-random', text: 'SD-WAN'}
                            ]
                        });
                        return true;
                    },
                    onSaved: function (data, f) {
                        OSP.AutoApply.flash(FLASH, data);
                        f.leave();
                    },
                    onLoaded: function (f) {
                        if (f.isNew && !f.clone) {
                            f.set('family', newFamily);
                        } else {
                            sessionStorage.setItem(TAB_KEY, family());
                        }
                        f.set('proto_kind', protoKind(f.get('protocol')));
                        f.set('out_if', f.get('interface') && [].concat(f.get('interface')).join('') !== '' ? '1' : '0');
                        f.initial = f.fieldset.snapshot();
                        f._paintDirty();
                        f._paintTitle();
                    },
                    onChange: function (id, value, f) {
                        if (id === 'proto_kind' && value !== 'specify') {
                            f.set('protocol', value);
                        }
                        if (id === 'interface') {
                            const row = ifRow([].concat(value || [])[0] || '');
                            if (row && row.gateway && f.get('gateway_mode') === 'specify' && !f.get('gateway')) {
                                f.set('gateway', row.gateway.address);
                            }
                        }
                        if (id === 'out_if' && value !== '1') {
                            f.set('gateway_mode', 'specify');
                        }
                        if (id === 'family') {
                            ['source', 'destination', 'internet_service'].forEach(function (field) {
                                const widget = f.fieldset.widgets[field];
                                if (widget && widget.refresh) {
                                    widget.refresh();
                                }
                            });
                        }
                    }
                });
                form.load();
            });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Routing Monitor panel                                                                */
    /* ------------------------------------------------------------------------------------ */

    PR.monitor = function (target, src) {
        strings(src);
        let list = null;
        const load = () => getJson('/api/policy_route/monitor/policy_routes').then(function (data) {
            return ((data && data.rows) || []).map(function (r) {
                r.family_label = r.family === 'inet6' ? 'IPv6' : 'IPv4';
                return r;
            });
        });
        const cols = columns(true);
        cols.splice(1, 0, {id: 'family', title: tr.ipVersion, minWidth: 60, grow: 0.3, priority: 3, text: (r) => r.family_label});
        O.interfaceNames().then(function (result) {
            names = result || {};
            list = new O.List(target, {
                id: 'policy_routes_monitor',
                load: load,
                columns: cols,
                views: [{id: 'family', label: tr.byFamily, groupBy: (r) => r.family, groupLabel: (k) => (k === 'inet6' ? 'IPv6' : 'IPv4')}],
                defaultView: 'family',
                primaryColumn: 'srcintf',
                selectionToolbar: false,
                isDisabled: (r) => r.enabled !== '1',
                label: (r) => '#' + r._pos,
                tools: [{icon: 'fa-refresh', title: tr.refresh, onClick: () => list.reload()}],
                actions: {edit: (row) => { window.location.href = PAGE + '#edit=' + encodeURIComponent(row.uuid); }},
                empty: {text: tr.noPolicyRoutes}
            });
            list.reload();
        });
        window.setInterval(function () {
            if (list && !document.hidden && !document.querySelector('.ospl-popup, .modal.in') && !document.querySelector(target).closest('[hidden]')) {
                list.reload();
            }
        }, 15000);
    };
})(window, jQuery);
