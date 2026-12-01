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
 * Network: Static Routes (views/OPNsense/PolicyRoute/index.volt) and Dashboard: Routing Monitor (monitor.volt).
 *
 * Static Routes: tabs IPv4 / IPv6 like the reference firewall, list (Destination, Gateway IP, Interface, Status,
 * Comments; Distance, Priority in the column chooser), full page editor (#new, #edit=<uuid>, #clone=<uuid>).
 * A change of the kernel default route is applied with a rollback timer: the page offers "Keep" while it runs,
 * without confirmation the previous routing comes back.
 *
 *   OSPolicy.Routes.init(strings)       static routes page
 *   OSPolicy.Routes.monitor(strings)    routing monitor
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_route/';
    const PAGE = '/ui/policy_route';
    const FLASH = 'ospolicy.flash.routes';
    const TAB_KEY = 'ospolicy.routes.tab';
    const FAMILIES = ['inet', 'inet6'];
    let tr = {};
    let names = {};

    const Routes = OSP.Routes = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    function getJson(url, quiet) {
        return L.api.get(url, {}, quiet).then((res) => (res.ok ? res.data : null));
    }

    function ifLabel(key) {
        return O.ifLabel(names, key, key);
    }

    /** interface / zone / blackhole cell */
    function targetCell(row) {
        if (row.blackhole) {
            return el('span', {class: 'osr-target'}, [icon('fa-ban'), el('span', {text: tr.blackhole})]);
        }
        if (row.zone !== null && row.zone !== undefined) {
            return el('span', {class: 'osr-target', title: row.member ? OSP.fmt(tr.zoneMember, ifLabel(row.member)) : ''}, [
                icon('fa-cloud osr-zone'), el('span', {text: row.zone})
            ]);
        }
        return el('span', {class: 'osr-target'}, [icon('fa-ethernet'), el('span', {text: ifLabel(row.interface)})]);
    }

    function targetText(row) {
        return row.blackhole ? tr.blackhole : (row.zone ? row.zone : ifLabel(row.interface));
    }

    function familyAny(family) {
        return family === 'inet6' ? '::' : '0.0.0.0';
    }

    function gatewayText(row) {
        if (row.blackhole) {
            return '';
        }
        if (row.zone) {
            return (row.zone_gateways || []).map(zoneGatewayText).join(' \u00b7 ') || row.gateway_address || '';
        }
        return row.gateway_mode === 'dynamic' ? (row.gateway_address || familyAny(row.family)) : row.gateway;
    }

    /** members' gateways of a zone route: health dot, address, member (marked: carries the firewall's own traffic) */
    function healthText(health) {
        return {alive: tr.alive, degraded: tr.degraded, dead: tr.dead}[health] || tr.healthUnknown;
    }

    function zoneGatewayText(g) {
        return g.address + ' (' + g.descr + (g.firewall ? ', ' + tr.firewallTraffic : '') + ')';
    }

    function zoneGatewayNode(g, arrow) {
        return el('span', {class: 'osr-zgw' + (g.firewall ? ' osr-zgw--fw' : '')}, [
            arrow ? el('span', {text: g.descr}) : null,
            arrow ? el('span', {class: 'osr-zone-gws-arrow', 'aria-hidden': 'true', text: '\u2192'}) : null,
            el('span', {class: 'osr-health osr-health--' + (g.health || 'unknown'), title: healthText(g.health), role: 'img',
                'aria-label': healthText(g.health)}),
            el('span', {class: 'osr-zgw-addr', text: g.address}),
            arrow ? (g.firewall ? el('span', {class: 'osr-zgw-if', text: '(' + tr.firewallTraffic + ')'}) : null)
                : el('span', {class: 'osr-zgw-if', text: '(' + g.descr + (g.firewall ? ', ' + tr.firewallTraffic : '') + ')'})
        ]);
    }

    function zoneGatewaysTitle(list) {
        return list.map((g) => healthText(g.health) + ': ' + zoneGatewayText(g)).join('\n') + '\n\n' + tr.zoneGatewaysHelp;
    }

    function stateCell(row) {
        const map = {
            active: ['osr-state--on', 'fa-check-circle', tr.enabled, ''],
            standby: ['osr-state--standby', 'fa-pause-circle', tr.enabled, tr.standbyHelp],
            unresolved: ['osr-state--warn', 'fa-exclamation-triangle', tr.enabled, row.error || tr.unresolvedHelp],
            disabled: ['osr-state--off', 'fa-minus-circle', tr.disabled, '']
        };
        const item = map[row.state] || map.disabled;
        const extra = row.state === 'standby' ? tr.standby : (row.state === 'unresolved' ? tr.unresolved : '');
        return el('span', {class: 'osr-state ' + item[0], title: item[3]}, [
            icon(item[1]), el('span', {text: item[2]}), extra ? el('span', {class: 'osr-badge', text: extra}) : null
        ]);
    }

    /* ------------------------------------------------------------------------------------ */
    /* default route change confirmation                                                    */
    /* ------------------------------------------------------------------------------------ */

    let confirmBar = null;
    let confirmTimer = null;

    function checkRollback(host) {
        return getJson(API + 'routes/rollback_status', true).then(function (st) {
            if (!st || !st.armed) {
                if (confirmBar) {
                    confirmBar.remove();
                    confirmBar = null;
                }
                return;
            }
            showConfirm(host, st);
        });
    }

    function showConfirm(host, st) {
        if (confirmBar) {
            confirmBar.remove();
        }
        let remaining = Number(st.remaining || 0);
        const changes = Object.keys(st.changed || {}).map(function (family) {
            const c = st.changed[family];
            return (family === 'inet' ? 'IPv4' : 'IPv6') + ': ' + (c.from || '–') + ' → ' + c.to;
        }).join(', ');
        const countdown = el('strong', {text: String(remaining)});
        const keep = el('button', {type: 'button', class: 'btn btn-primary btn-sm'}, [icon('fa-check'), el('span', {text: tr.keep})]);
        confirmBar = el('div', {class: 'osr-confirm', role: 'alert'}, [
            icon('fa-exclamation-triangle'),
            el('div', {class: 'osr-confirm-text'}, [
                el('div', {text: tr.confirmTitle + (changes ? ' (' + changes + ')' : '')}),
                el('div', {class: 'osr-confirm-sub'}, [el('span', {text: tr.confirmRevert + ' '}), countdown, el('span', {text: ' s'})])
            ]),
            keep
        ]);
        keep.addEventListener('click', function () {
            keep.disabled = true;
            L.api.post(API + 'routes/confirm', {token: st.token}).then(function (res) {
                if (res.ok && res.data && res.data.status === 'confirmed') {
                    OSP.AutoApply.toast(tr.confirmed);
                }
                checkRollback(host);
            });
        });
        host.insertBefore(confirmBar, host.firstChild);
        window.clearInterval(confirmTimer);
        confirmTimer = window.setInterval(function () {
            remaining = Math.max(0, remaining - 1);
            countdown.textContent = String(remaining);
            if (remaining === 0) {
                window.clearInterval(confirmTimer);
                window.setTimeout(() => window.location.reload(), 8000);
            }
        }, 1000);
    }

    /* ------------------------------------------------------------------------------------ */
    /* Static Routes page                                                                   */
    /* ------------------------------------------------------------------------------------ */

    Routes.init = function (src) {
        strings(src);
        O.page('#osr_page');
        const route = O.watchRoute(function (hash) {
            if (hash === 'ipv4' || hash === 'ipv6') {
                showTab(hash === 'ipv6' ? 'inet6' : 'inet');
            }
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('osr_editor').hidden = true;
                let tab = route.hash === 'ipv6' ? 'inet6' : (route.hash === 'ipv4' ? 'inet' : (sessionStorage.getItem(TAB_KEY) || 'inet'));
                buildList(FAMILIES.indexOf(tab) === -1 ? 'inet' : tab);
            } else {
                ['osr_tabs', 'osr_panels'].forEach((id) => { document.getElementById(id).hidden = true; });
                buildEditor(route);
            }
        });
    };

    const lists = {};
    let currentTab = 'inet';
    let showTab = function () {};

    function buildList(tab) {
        const page = document.getElementById('osr_page');
        showTab = function (family) {
            currentTab = family;
            sessionStorage.setItem(TAB_KEY, family);
            document.querySelectorAll('#osr_tabs li').forEach((li) => {
                li.classList.toggle('active', li.querySelector('a').dataset.family === family);
            });
            FAMILIES.forEach((f) => { document.getElementById('osr_panel_' + f).hidden = f !== family; });
            if (!lists[family]) {
                lists[family] = makeList(family);
            } else {
                lists[family].redraw();
            }
        };
        document.querySelectorAll('#osr_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                history.replaceState(null, '', a.getAttribute('href'));
                showTab(a.dataset.family);
            });
        });
        showTab(tab);
        checkRollback(document.getElementById('osr_panels'));
        window.setInterval(function () {
            if (!document.hidden && !document.querySelector('.ospl-popup, .modal.in')) {
                checkRollback(document.getElementById('osr_panels'));
            }
        }, 15000);
        return page;
    }

    function makeList(family) {
        let list = null;
        const target = '#osr_list_' + family;
        const autoApply = OSP.AutoApply.attach(target, {
            retryUrl: API + 'routes/reconfigure',
            flashKey: FLASH,
            onApplied: () => list && list.reload()
        });
        const defer = OSP.AutoApply.defer;
        const after = (p) => p.then((r) => { checkRollback(document.getElementById('osr_panels')); return r; });
        const columns = [
            {
                id: 'destination', title: tr.destination, minWidth: 170, grow: 1.4, fixed: true,
                render: (r) => el('span', {class: 'osr-dst', title: (r.networks || []).join('\n')}, [
                    r.dst_type === 'address' ? icon('fa-sitemap') : null,
                    el('span', {text: r.destination}),
                    r.default ? el('span', {class: 'osr-badge osr-badge--default', text: tr.defaultRoute}) : null
                ]),
                text: (r) => r.destination
            },
            {id: 'gateway', title: tr.gatewayIp, minWidth: 140, grow: 1.6, priority: 1,
                render: (r) => (r.zone && (r.zone_gateways || []).length ?
                    el('span', {class: 'osr-zgws', title: zoneGatewaysTitle(r.zone_gateways)}, r.zone_gateways.map((g) => zoneGatewayNode(g, false))) :
                    el('span', {title: r.gateway_name || '', text: gatewayText(r)})),
                text: gatewayText},
            {id: 'interface', title: tr.interface, minWidth: 150, grow: 1.2, priority: 0, render: targetCell, text: targetText},
            {id: 'status', title: tr.status, minWidth: 120, grow: 0.9, priority: 1, render: stateCell,
                text: (r) => (r.state === 'disabled' ? tr.disabled : tr.enabled)},
            {id: 'distance', title: tr.distanceShort, visible: false, minWidth: 80, grow: 0.5, priority: 2, align: 'right', text: (r) => String(r.distance)},
            {id: 'priority', title: tr.priority, visible: false, minWidth: 80, grow: 0.5, priority: 3, align: 'right', text: (r) => String(r.priority)},
            {id: 'comments', title: tr.comments, minWidth: 140, grow: 1.4, priority: 2, text: (r) => String(r.comments || '')}
        ];
        list = new O.List(target, {
            id: 'routes_' + family,
            load: () => getJson(API + 'routes/list?family=' + family).then((data) => (data && data.rows) || []),
            columns: columns,
            primaryColumn: 'destination',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.destination + ' → ' + targetText(r),
            actions: {
                create: () => { sessionStorage.setItem(TAB_KEY, family); O.go('new'); },
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => after(autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'routes/del_route/' + encodeURIComponent(row.uuid), d)))),
                toggle: (rows, enable) => after(autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'routes/toggle_route/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))))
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
        const ifRow = (value) => (ifRows[family()] || []).find((r) => r.value === value);
        const special = (values) => {
            const v = [].concat(values.interface || [])[0] || '';
            /* IPsec tunnel interface without remote tunnel IP: point-to-point, no gateway (reference behaviour) */
            const row = (ifRows[family()] || []).find((r) => r.value === v);
            return v === 'blackhole' || v.indexOf('sdwan:') === 0 || !!(row && row.kind === 'tunnel' && !row.tunnel_remote);
        };
        const interfaceSource = {
            id: 'interfaces', label: tr.interface, icon: 'fa-ethernet',
            rows: () => Promise.resolve((ifRows[family()] || []).map(function (r) {
                const gw = r.gateway ? r.gateway.address + (r.gateway.member ? ' (' + ifLabel(r.gateway.member) + ')' : '') : '';
                const tunnel = r.kind === 'tunnel';
                return {
                    value: r.value,
                    label: r.kind === 'interface' || tunnel ? ifLabel(r.value) : r.label,
                    icon: r.kind === 'zone' ? 'fa-cloud' : (r.kind === 'blackhole' ? 'fa-ban' : (tunnel ? 'fa-lock' : 'fa-ethernet')),
                    type: r.kind === 'zone' ? tr.sdwanZone : (r.kind === 'blackhole' ? '' : (tunnel ? (tr.tunnelInterface || 'Tunnel') : tr.interface)),
                    description: r.kind === 'blackhole' ? tr.blackholeHelp : (tunnel ? (r.tunnel_remote ? OSP.fmt(tr.gatewayIs, r.tunnel_remote)
                        : (tr.tunnelNoGateway || 'Point-to-point, no gateway needed')) : (gw ? OSP.fmt(tr.gatewayIs, gw) : tr.noGateway))
                };
            }))
        };
        const addressSource = P.endpoint ? P.endpoint({
            id: 'addresses', label: tr.namedAddress, icon: 'fa-sitemap',
            url: API + 'routes/address_options', method: 'GET', data: {},
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.filter((r) => r.family === family()) : [])
        }) : {id: 'addresses', label: tr.namedAddress, icon: 'fa-sitemap', url: API + 'routes/address_options'};
        const isZone = (values) => ([].concat(values.interface || [])[0] || '').indexOf('sdwan:') === 0;
        const zoneGateways = function (fs) {
            const row = ifRow([].concat(fs.values.interface || [])[0] || '');
            const list = (row && row.gateways) || [];
            return el('div', {class: 'osr-zone-gws', title: list.length ? tr.zoneGatewaysHelp : ''}, [
                el('span', {class: 'osr-zone-gws-head', text: tr.fromMembers})
            ].concat(list.length ? list.map((g) => zoneGatewayNode(g, true)) : [el('span', {class: 'osr-zgw-if', text: tr.noMemberGateway})])
                .concat([el('a', {href: '/ui/policy_sdwan#zones'}, [icon('fa-random'), el('span', {text: ' ' + tr.sdwanMembers})])]));
        };
        const hintGateway = function () {
            if (!form) {
                return;
            }
            const zoneWidget = form.fieldset.widgets.zone_gateways;
            if (zoneWidget && zoneWidget.refresh) {
                zoneWidget.refresh();
            }
            const row = ifRow([].concat(form.get('interface') || [])[0] || '');
            const widget = form.fieldset.widgets.gateway;
            if (widget && widget.focusNode) {
                widget.focusNode.placeholder = row && row.gateway ? row.gateway.address : familyAny(family());
            }
            const dyn = form.fieldset.rows.gateway_mode;
            const help = dyn ? dyn.querySelector('.osr-dyn-hint') : null;
            const text = row && row.gateway ? OSP.fmt(tr.dynamicIs, row.gateway.address + ' (' + row.gateway.name + ')') : tr.noGateway;
            if (dyn) {
                const node = help || dyn.querySelector('.osp-control').appendChild(el('div', {class: 'osr-dyn-hint osp-help-inline'}));
                node.textContent = form.get('gateway_mode') === 'dynamic' && !special(form.fieldset.values) ? text : '';
            }
        };
        const sections = [
            {id: 'route', title: '', fields: [
                {id: 'family', type: 'hidden'},
                {id: 'dst_type', type: 'toggle', label: tr.destination, help: tr.destinationHelp,
                    options: (fs, opts) => opts.concat([{value: 'isdb', label: tr.internetService, disabled: true, title: tr.isdbUnsupported}])},
                {id: 'destination', type: 'text', ip: 'cidr', label: '', noLabel: true, visibleWhen: {field: 'dst_type', is: 'subnet'},
                    hint: '0.0.0.0/0', maxlength: 64},
                {id: 'dst_address', type: 'picker', label: tr.namedAddress, visibleWhen: {field: 'dst_type', is: 'address'},
                    picker: {title: tr.namedAddress, multiple: false, sources: [addressSource]}},
                {id: 'gateway_mode', type: 'toggle', label: tr.gatewayAddress, visibleWhen: (v) => !special(v)},
                {id: 'gateway', type: 'text', ip: 'host', label: '', noLabel: true, maxlength: 45,
                    visibleWhen: (v) => !special(v) && v.gateway_mode === 'specify'},
                {id: 'interface', type: 'picker', label: tr.interface, required: true, help: tr.interfaceHelp,
                    picker: {title: tr.interface, multiple: false, sources: [interfaceSource]}},
                {id: 'zone_gateways', type: 'static', label: tr.gatewaysLabel, local: true, visibleWhen: isZone, render: zoneGateways},
                {id: 'distance', type: 'number', label: tr.distance, help: tr.distanceHelp},
                {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                {id: 'priority', type: 'number', label: tr.priority, help: tr.priorityHelp, advanced: true}
            ]}
        ];
        Promise.all([getJson(API + 'routes/interface_options?family=inet', true), getJson(API + 'routes/interface_options?family=inet6', true)])
            .then(function (res) {
                ifRows = {inet: (res[0] && res[0].rows) || [], inet6: (res[1] && res[1].rows) || []};
                form = new OSP.Form('#osr_editor', {
                    modelKey: 'route',
                    getUrl: API + 'routes/get_route/', addUrl: API + 'routes/add_route', setUrl: API + 'routes/set_route/',
                    uuid: rt.mode === 'edit' ? rt.uuid : '',
                    clone: rt.mode === 'clone' ? rt.uuid : '',
                    returnUrl: PAGE + '#' + (newFamily === 'inet6' ? 'ipv6' : 'ipv4'),
                    title: (f) => (f.clone ? tr.cloneTitle : (f.isNew ? tr.newTitle : tr.editTitle)) +
                        (family() === 'inet6' ? ' (IPv6)' : ''),
                    sections: sections,
                    aside: (frm, node) => {
                        O.infoAside(frm, node, {
                            apiUrl: (f) => (f.isNew ? API + 'routes/add_route' : API + 'routes/set_route/' + f.uuid),
                            blocks: [el('div', {class: 'osp-aside-block osr-aside-note'}, [
                                el('h4', {class: 'osp-aside-title', text: tr.defaultRoute}),
                                el('p', {text: tr.defaultHelp}),
                                el('p', {text: tr.sdwanHelp})
                            ])],
                            links: [
                                {href: '/ui/policy_route/monitor', icon: 'fa-road', text: tr.routingMonitor},
                                {href: '/ui/policy_sdwan', icon: 'fa-random', text: 'SD-WAN'},
                                {href: '/ui/routing/configuration', icon: 'fa-location-arrow', text: tr.gateways}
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
                            f.set('destination', newFamily === 'inet6' ? '::/0' : '0.0.0.0/0');
                            if (newFamily === 'inet6') {
                                f.set('priority', '1024');
                            }
                            f.initial = f.fieldset.snapshot();
                        } else if (rt.mode !== 'list') {
                            sessionStorage.setItem(TAB_KEY, family());
                        }
                        f._paintTitle();
                        hintGateway();
                    },
                    onChange: function (id, value, f) {
                        if (id === 'interface') {
                            const row = ifRow([].concat(value || [])[0] || '');
                            /* reference behaviour: the gateway follows the interface's gateway */
                            if (row && row.kind === 'interface' && row.gateway && f.get('gateway_mode') === 'specify') {
                                f.set('gateway', row.gateway.address);
                            }
                            /* tunnel: the interface (remote tunnel IP if any) is the next hop */
                            if (row && row.kind === 'tunnel') {
                                f.set('gateway_mode', 'dynamic');
                                f.set('gateway', '');
                            }
                        }
                        if (id === 'interface' || id === 'gateway_mode') {
                            hintGateway();
                        }
                    }
                });
                form.load();
            });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Routing Monitor                                                                      */
    /* ------------------------------------------------------------------------------------ */

    /** routing monitor interface: a member route of an SD-WAN zone shows the zone, "SD-WAN (WAN)" */
    function monitorIfText(r) {
        if (r.zone && r.zone_member) {
            return r.zone + ' (' + r.zone_member + ')';
        }
        return r.interface ? ifLabel(r.interface) : (r.device || r.zone || '');
    }

    Routes.monitor = function (src) {
        strings(src);
        O.page('#osr_monitor');
        const typeText = {connected: tr.connected, static: tr.static, sdwan: 'SD-WAN', blackhole: tr.blackhole, kernel: tr.kernel, local: tr.local};
        let showLocal = sessionStorage.getItem('ospolicy.routes.local') === '1';
        let rows = [];
        const summary = document.getElementById('osr_summary');

        function paintSummary(visible) {
            util.clear(summary);
            const group = function (title, counts, labelFor) {
                const keys = Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
                return el('div', {class: 'osr-sum'}, [
                    el('div', {class: 'osr-sum-title', text: title}),
                    el('div', {class: 'osr-sum-total'}, [el('strong', {text: String(visible.length)}), el('span', {text: ' ' + tr.total})]),
                    el('ul', {class: 'osr-sum-list'}, keys.map((k) => el('li', {}, [
                        el('span', {class: 'osr-sum-key osr-type--' + k.replace(/[^a-z0-9]/gi, ''), text: labelFor(k)}),
                        el('span', {class: 'osr-sum-count', text: String(counts[k])})
                    ])))
                ]);
            };
            const byType = {};
            const byIf = {};
            visible.forEach(function (r) {
                byType[r.type] = (byType[r.type] || 0) + 1;
                const key = r.interface || r.device || '–';
                byIf[key] = (byIf[key] || 0) + 1;
            });
            summary.appendChild(group(tr.type, byType, (k) => typeText[k] || k));
            summary.appendChild(group(tr.interfaces, byIf, (k) => ifLabel(k)));
        }

        const columns = [
            {id: 'network', title: tr.network, minWidth: 190, grow: 1.5, fixed: true,
                render: (r) => el('span', {text: r.network}), text: (r) => r.network},
            {id: 'gateway', title: tr.gatewayIp, minWidth: 150, grow: 1.2, priority: 1,
                render: (r) => el('span', {text: r.gateway || familyAny(r.family)}),
                text: (r) => r.gateway || familyAny(r.family)},
            {id: 'interface', title: tr.interfaces, minWidth: 150, grow: 1.1, priority: 0,
                render: (r) => (r.zone && r.zone_member ? el('span', {class: 'osr-target', title: r.interface ? OSP.fmt(tr.zoneMember, ifLabel(r.interface)) : ''},
                    [icon('fa-cloud osr-zone'), el('span', {text: monitorIfText(r)})])
                    : (r.interface ? el('span', {class: 'osr-target'}, [icon('fa-ethernet'), el('span', {text: ifLabel(r.interface)})])
                    : el('span', {text: r.device || (r.zone || '')}))),
                text: monitorIfText},
            {id: 'distance', title: tr.distance, minWidth: 80, grow: 0.5, priority: 2, align: 'right',
                text: (r) => (r.distance === null || r.distance === undefined ? '' : String(r.distance))},
            {id: 'type', title: tr.type, minWidth: 140, grow: 1, priority: 1,
                render: (r) => el('span', {class: 'osr-type'}, [
                    el('span', {class: 'osr-dot osr-type--' + r.type, 'aria-hidden': 'true'}),
                    el('span', {text: typeText[r.type] || r.type}),
                    r.zone ? el('span', {class: 'osr-badge', title: tr.sdwanZone, text: r.zone}) : null,
                    r.state !== 'installed' ? el('span', {class: 'osr-badge osr-badge--' + r.state, title: r.error || '',
                        text: r.state === 'standby' ? tr.standby : tr.unresolved}) : null
                ]),
                text: (r) => typeText[r.type] || r.type},
            {id: 'flags', title: tr.flags, visible: false, minWidth: 70, grow: 0.4, priority: 3, text: (r) => r.flags || ''}
        ];
        const list = new O.List('#osr_monitor_list', {
            id: 'routes_monitor',
            load: () => getJson(API + 'monitor/routes').then(function (data) {
                rows = (data && data.rows) || [];
                rows.forEach((r, i) => { r.uuid = 'r' + i; });
                const visible = rows.filter((r) => showLocal || r.type !== 'local');
                paintSummary(visible);
                return visible;
            }),
            columns: columns,
            views: [{id: 'family', label: tr.byFamily, groupBy: (r) => r.family, groupLabel: (k) => (k === 'inet6' ? 'IPv6' : 'IPv4')}],
            defaultView: 'family',
            primaryColumn: 'network',
            selectionToolbar: false,
            isDisabled: () => false,
            label: (r) => r.network,
            tools: [
                {icon: 'fa-refresh', title: tr.refresh, onClick: () => list.reload()},
                {icon: showLocal ? 'fa-eye' : 'fa-eye-slash', title: tr.showLocal, onClick: function () {
                    showLocal = !showLocal;
                    sessionStorage.setItem('ospolicy.routes.local', showLocal ? '1' : '0');
                    list.reload();
                }}
            ],
            actions: {
                edit: (row) => { if (row.route) { window.location.href = PAGE + '#edit=' + encodeURIComponent(row.route); } }
            },
            empty: {text: tr.noRoutes}
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            list.reload();
        });
        window.setInterval(function () {
            if (!document.hidden && !document.querySelector('.ospl-popup, .modal.in')) {
                list.reload();
            }
        }, 30000);
    };
})(window, jQuery);
