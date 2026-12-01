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
 * Policy & Objects: Internet Service Database page. Tabs: Internet Service (predefined, grouped by vendor),
 * Internet Service Group, Custom Internet Service, Sources; IP Address Lookup and the service details panel.
 * Full page editors for groups and custom services (#new-group, #edit-group=<uuid>, #new-custom, ...).
 *
 *   OSPolicyIsdb.init({tr: {...}, forms: {custom, group}})
 *
 * Load after ospolicy_form.js, ospolicy_picker.js, ospolicy_list.js, ospolicy_autoapply.js, ospolicy_objects.js.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_isdb/';
    const PAGE = '/ui/policy_isdb/database';
    const FLASH = 'ospolicy.flash.isdb';
    const TABS = ['services', 'groups', 'custom', 'sources'];
    let tr = {};

    /* ------------------------------------------------------------------------------------ */
    /* formatting                                                                           */
    /* ------------------------------------------------------------------------------------ */

    const num = (n) => Number(n || 0).toLocaleString();

    function date(ts) {
        if (!ts) {
            return '';
        }
        const d = new Date(Number(ts) * 1000);
        return d.toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: 'numeric'}) + ' ' +
            d.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit'});
    }

    function cadence(seconds) {
        const s = Number(seconds || 0);
        if (!s) {
            return '';
        }
        if (s % 604800 === 0) {
            return OSP.fmt(tr.everyWeeks, s / 604800);
        }
        if (s % 86400 === 0) {
            return OSP.fmt(tr.everyDays, s / 86400);
        }
        return OSP.fmt(tr.everyHours, Math.round(s / 3600));
    }

    const dirLabel = (d) => ({destination: tr.dirDestination, source: tr.dirSource, both: tr.dirBoth})[d] || d || '';

    function dirCell(d) {
        const icons = {destination: 'fa-long-arrow-right', source: 'fa-long-arrow-left', both: 'fa-arrows-h'};
        return el('span', {class: 'isdb-dir'}, [icon(icons[d] || 'fa-question'), el('span', {text: dirLabel(d)})]);
    }

    /** "vendor" / "curated" / "mixed" / "custom" marker */
    function badge(origin, title) {
        if (!origin) {
            return null;
        }
        return el('span', {class: 'isdb-badge isdb-badge--' + origin, title: title || tr['originHelp_' + origin] || '', text: tr['origin_' + origin] || origin});
    }

    /** "1,757 IPv4 · 2,363 IPv6" */
    function rangesCell(row) {
        if (!Number(row.v4) && !Number(row.v6)) {
            return el('span', {class: 'ospl-muted', text: '0'});
        }
        const parts = [];
        if (Number(row.v4)) {
            parts.push(el('span', {class: 'isdb-count'}, [el('span', {text: num(row.v4)}), el('small', {text: 'IPv4'})]));
        }
        if (Number(row.v6)) {
            parts.push(el('span', {class: 'isdb-count'}, [el('span', {text: num(row.v6)}), el('small', {text: 'IPv6'})]));
        }
        return el('span', {class: 'isdb-counts'}, parts);
    }

    const rangesText = (row) => num(Number(row.v4 || 0) + Number(row.v6 || 0));

    function protocolsCell(row, direction) {
        const list = row.protocols || [];
        if (!list.length) {
            return el('span', {class: 'ospl-muted', title: tr.policyServiceHelp, text: direction === 'source' ? tr.policyService : '-'});
        }
        return O.lines(list, 4);
    }

    function statusText(status) {
        return tr['status_' + status] || status || '';
    }

    function nameCell(row, iconCls) {
        const node = O.nameCell(String(row.name), iconCls, row.description || '');
        if (row.status && ['ok', 'partial'].indexOf(row.status) === -1) {
            node.appendChild(el('span', {class: 'isdb-state isdb-state--' + row.status, title: statusText(row.status)},
                icon(row.status === 'disabled' ? 'fa-ban' : 'fa-exclamation-triangle')));
        }
        return node;
    }

    /* ------------------------------------------------------------------------------------ */
    /* details panel                                                                        */
    /* ------------------------------------------------------------------------------------ */

    function facts(items) {
        return el('dl', {class: 'isdb-facts'}, items.filter(Boolean).reduce((acc, item) => acc.concat([
            el('dt', {text: item[0]}), el('dd', {}, item[1])
        ]), []));
    }

    const spaced = (ports) => String(ports || '').split(',').join(', ');

    /** one row per address set (table): its protocol / port pairs stacked */
    function tupleTable(tuples, withService) {
        const head = [tr.ipVersion, tr.protocolsPorts, tr.addresses];
        if (withService) {
            head.unshift(tr.service);
        }
        const table = el('table', {class: 'table table-condensed isdb-tuples'}, [
            el('thead', {}, el('tr', {}, head.map((h) => el('th', {text: h}))))
        ]);
        const body = el('tbody');
        const rows = [];
        const byKey = {};
        tuples.forEach(function (t) {
            const key = (withService ? t.service : '') + '|' + t.table;
            if (!byKey[key]) {
                byKey[key] = Object.assign({}, t, {pairs: []});
                rows.push(byKey[key]);
            }
            byKey[key].pairs.push(t);
        });
        rows.forEach(function (r) {
            const pairs = r.pairs.filter((t) => t.proto);
            const cells = [
                el('td', {class: 'isdb-nowrap', text: r.family === 'inet6' ? 'IPv6' : 'IPv4'}),
                el('td', {}, pairs.length
                    ? pairs.map((t) => el('div', {class: 'isdb-pair'}, [
                        el('span', {class: 'isdb-proto', text: t.proto === 'ipv6-icmp' ? 'ICMP' : t.proto.toUpperCase()}),
                        el('span', {class: 'isdb-ports', text: spaced(t.ports)}),
                        t.ports_origin ? badge(t.ports_origin, tr.portsFrom + ': ' + (tr['originHelp_' + t.ports_origin] || t.ports_origin)) : null
                    ]))
                    : el('span', {class: 'ospl-muted', title: tr.policyServiceHelp, text: tr.policyService})),
                el('td', {}, [
                    el('div', {class: 'isdb-nowrap'}, [
                        el('span', {text: num(r.count)}), ' ',
                        badge(r.origin, tr.addressesFrom + ': ' + (tr['originHelp_' + r.origin] || r.origin))
                    ]),
                    r.match ? el('div', {class: 'isdb-mono', text: r.match}) : null,
                    el('div', {class: 'isdb-mono isdb-table-name', title: tr.table, text: r.table})
                ])
            ];
            if (withService) {
                cells.unshift(el('td', {text: r.service}));
            }
            body.appendChild(el('tr', {}, cells));
        });
        if (!tuples.length) {
            body.appendChild(el('tr', {}, el('td', {colspan: String(head.length), class: 'ospl-muted', text: tr.noTuples})));
        }
        table.appendChild(body);
        return el('div', {class: 'isdb-table-wrap'}, table);
    }

    function sourcesBlock(data) {
        const items = (data.sources || []).filter((s) => s.id !== 'static');
        const node = el('div', {class: 'isdb-block'}, [el('h4', {text: tr.dataSources})]);
        if (items.length) {
            node.appendChild(el('p', {class: 'isdb-note'}, [icon('fa-download'), el('span', {text: tr.downloadedByFirewall})]));
        }
        const list = el('ul', {class: 'isdb-sources'});
        items.forEach(function (s) {
            list.appendChild(el('li', {}, [
                el('span', {class: 'isdb-src-name', text: s.name}),
                el('span', {class: 'isdb-src-state isdb-src-state--' + s.status, text: statusText(s.status)}),
                s.changed ? el('span', {class: 'ospl-muted', text: tr.lastChange + ' ' + date(s.changed)}) : null,
                s.error ? el('span', {class: 'isdb-error', text: s.error}) : null,
                s.terms ? el('a', {href: s.terms, target: '_blank', rel: 'noopener noreferrer'}, [el('span', {text: tr.terms}), icon('fa-external-link')]) : null
            ]));
        });
        (data.docs || []).forEach(function (doc) {
            list.appendChild(el('li', {}, [
                el('span', {class: 'isdb-src-name', text: tr.curatedFacts}),
                el('a', {href: doc, target: '_blank', rel: 'noopener noreferrer'}, [el('span', {text: tr.vendorDocs}), icon('fa-external-link')])
            ]));
        });
        if (!list.children.length) {
            list.appendChild(el('li', {class: 'ospl-muted', text: data.custom ? tr.customData : tr.noSources}));
        }
        node.appendChild(list);
        return node;
    }

    function showDetails(name) {
        const body = el('div', {class: 'isdb-details'}, el('p', {class: 'ospl-muted', text: tr.loading}));
        const layer = OSP.Slideout.open({
            title: name, subtitle: tr.internetService, size: 'wide', docked: false, body: body,
            footer: [el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.close}))]
        });
        L.api.get(API + 'catalog/get_service', {name: name}).then(function (res) {
            util.clear(body);
            const d = res.data || {};
            if (!res.ok || d.status !== 'ok') {
                body.appendChild(el('p', {class: 'text-danger', text: tr.notFound}));
                return;
            }
            layer.setTitle(d.name);
            if (d.description) {
                body.appendChild(el('p', {class: 'isdb-desc', text: d.description}));
            }
            body.appendChild(facts([
                d.vendor ? [tr.vendor, d.vendor] : null,
                [tr.direction, dirCell(d.direction)],
                [tr.state, el('span', {class: 'isdb-src-state isdb-src-state--' + d.state, text: statusText(d.state)})],
                d.group ? null : [tr.totalRanges, rangesCell(d)],
                d.updated ? [tr.lastUpdate, date(d.updated)] : null,
                d.group ? [tr.members, O.lines(d.members || [])] : null
            ]));
            if (d.direction === 'source') {
                body.appendChild(el('p', {class: 'isdb-note'}, [icon('fa-info-circle'), el('span', {text: tr.sourceHelp})]));
            }
            body.appendChild(el('div', {class: 'isdb-block'}, [el('h4', {text: tr.entries}), tupleTable(d.tuples || [], d.group)]));
            if (!d.group) {
                body.appendChild(sourcesBlock(d));
            }
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* IP address lookup                                                                    */
    /* ------------------------------------------------------------------------------------ */

    function openLookup() {
        const input = el('input', {type: 'text', class: 'form-control isdb-lookup-input', placeholder: tr.lookupHint, autocomplete: 'off', spellcheck: 'false'});
        const result = el('div', {class: 'isdb-lookup-result'});
        const go = el('button', {type: 'submit', class: 'btn btn-primary'}, [icon('fa-search'), el('span', {text: tr.lookup})]);
        input.id = util.uniqueId('isdb_lookup');
        const form = el('form', {class: 'isdb-lookup-form', on: {submit: (e) => { e.preventDefault(); run(); }}}, [
            el('label', {class: 'isdb-lookup-label', for: input.id, text: tr.ipQuery}), input, go
        ]);

        function run() {
            const value = input.value.trim();
            if (!value) {
                return;
            }
            go.disabled = true;
            util.clear(result);
            result.appendChild(el('p', {class: 'ospl-muted', text: tr.loading}));
            L.api.get(API + 'catalog/lookup', {address: value}).then(function (res) {
                go.disabled = false;
                util.clear(result);
                const d = res.data || {};
                if (!res.ok || d.status !== 'ok') {
                    result.appendChild(el('p', {class: 'text-danger', text: d.message || tr.lookupFailed}));
                    return;
                }
                result.appendChild(facts([
                    [tr.address, el('span', {class: 'isdb-mono', text: d.address})],
                    [tr.asn, d.asn
                        ? el('span', {}, [el('strong', {text: 'AS' + d.asn.number}), ' ', el('span', {text: d.asn.name || tr.unknownOwner}),
                            ' ', el('span', {class: 'ospl-muted isdb-mono', text: d.asn.prefix})])
                        : el('span', {class: 'ospl-muted', text: tr.noAsn})]
                ]));
                const services = d.services || [];
                if (!services.length) {
                    result.appendChild(el('p', {class: 'isdb-note'}, [icon('fa-info-circle'), el('span', {text: tr.lookupNone})]));
                    return;
                }
                const table = el('table', {class: 'table table-condensed isdb-tuples'}, [
                    el('thead', {}, el('tr', {}, [tr.name, tr.direction, tr.protocolsPorts, tr.matchedPrefix].map((h) => el('th', {text: h}))))
                ]);
                const tbody = el('tbody');
                services.forEach(function (s) {
                    const prefixes = Array.from(new Set((s.tuples || []).map((t) => t.match)));
                    tbody.appendChild(el('tr', {}, [
                        el('td', {}, el('a', {href: '#', on: {click: (e) => { e.preventDefault(); showDetails(s.name); }}}, [
                            icon(s.custom ? 'fa-cube' : 'fa-cloud'), ' ', el('span', {text: s.name})
                        ])),
                        el('td', {}, dirCell(s.direction)),
                        el('td', {}, s.protocols && s.protocols.length ? O.lines(s.protocols) : el('span', {class: 'ospl-muted', text: tr.policyService})),
                        el('td', {}, O.lines(prefixes))
                    ]));
                });
                table.appendChild(tbody);
                result.appendChild(el('div', {class: 'isdb-table-wrap'}, table));
            });
        }

        const layer = OSP.Slideout.open({
            title: tr.ipLookup, subtitle: tr.lookupHelp, size: 'wide', docked: false, initialFocus: input,
            body: [form, result],
            footer: [el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.close}))]
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* lists                                                                                */
    /* ------------------------------------------------------------------------------------ */

    function buildLists() {
        const lists = {};
        const byName = (rows) => (rows || []).sort((x, y) => String(x.name).localeCompare(String(y.name), undefined, {sensitivity: 'base'}));
        const autoApply = OSP.AutoApply.attach('#isdb_lists', {retryUrl: API + 'custom/apply', flashKey: FLASH});
        /* where used (shared index, keyed by name): count from the search rows, click opens the panel */
        const isdbRefs = OSP.Refs.tracker('isdb', (r) => String(r.name), (r) => String(r.name), (r) => (r.refs || []).length);
        const refColumn = isdbRefs.column({title: tr.ref});
        const dirColumn = {
            id: 'direction', title: tr.direction, minWidth: 110, grow: 0.8, priority: 1,
            render: (r) => dirCell(r.direction), text: (r) => dirLabel(r.direction)
        };
        const protoColumn = {
            id: 'protocols', title: tr.protocolsPorts, minWidth: 160, grow: 2, priority: 1,
            render: (r) => protocolsCell(r, r.direction), text: (r) => (r.protocols || []).join(' ')
        };
        const rangesColumn = {
            id: 'ranges', title: tr.totalRanges, minWidth: 120, grow: 1, priority: 2,
            render: rangesCell, text: rangesText
        };
        const commentColumn = {id: 'description', title: tr.comments, minWidth: 150, grow: 1.5, priority: 4, text: (r) => L.plainText(r.description || '')};
        const crud = (kind, url) => ({
            create: () => O.go('new', kind),
            edit: (row) => O.go('edit', kind, row.uuid),
            clone: (row) => O.go('clone', kind, row.uuid),
            remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSP.AutoApply.defer(API + url + encodeURIComponent(row.uuid), d)))
        });

        const builders = {
            services: () => new O.List('#isdb_service_list', {
                id: 'isdb_service',
                load: () => L.api.search(API + 'catalog/search_service').then((rows) => byName(rows).sort((x, y) =>
                    String(x.vendor).localeCompare(String(y.vendor), undefined, {sensitivity: 'base'}))),
                columns: [
                    {
                        id: 'name', title: tr.name, minWidth: 200, grow: 2, fixed: true,
                        render: (r) => nameCell(r, 'fa-cloud'), text: (r) => String(r.name)
                    },
                    dirColumn,
                    protoColumn,
                    rangesColumn,
                    {
                        id: 'origin', title: tr.source, minWidth: 100, grow: 0.7, priority: 3,
                        render: (r) => badge(r.origin), text: (r) => tr['origin_' + r.origin] || r.origin
                    },
                    {id: 'updated', title: tr.lastUpdate, minWidth: 140, grow: 1, priority: 4, text: (r) => (r.updated ? date(r.updated) : (r.origin === 'curated' ? tr.curatedShort : ''))},
                    {id: 'vendor', title: tr.vendor, minWidth: 110, grow: 1, priority: 5, visible: false, text: (r) => String(r.vendor || '')},
                    refColumn
                ],
                views: [
                    {id: 'vendor', label: tr.byVendor, groupBy: (r) => r.vendor || '', groupLabel: (key) => key || tr.other, hiddenColumns: ['vendor']},
                    {id: 'name', label: tr.byName}
                ],
                defaultView: 'vendor',
                isDisabled: (r) => r.status === 'disabled',
                leftTools: [{icon: 'fa-globe', label: tr.ipLookup, title: tr.lookupHelp, onClick: openLookup}],
                actions: {
                    create: () => O.go('new', 'custom'),
                    edit: (row) => showDetails(row.name)
                },
                empty: {text: tr.emptyServices}
            }),
            groups: () => new O.List('#isdb_group_list', {
                id: 'isdb_group',
                load: () => L.api.search(API + 'group/search_group').then(byName),
                columns: [
                    {id: 'name', title: tr.name, minWidth: 160, grow: 1.5, fixed: true, render: (r) => O.nameCell(String(r.name), 'fa-folder-o'), text: (r) => String(r.name)},
                    dirColumn,
                    {
                        id: 'members', title: tr.members, minWidth: 200, grow: 2.5, priority: 1,
                        render: (r) => O.lines(L.splitList(r.members), 6), text: (r) => L.splitList(r.members).join(', ')
                    },
                    protoColumn,
                    rangesColumn,
                    commentColumn,
                    refColumn
                ],
                isDisabled: () => false,
                removeBlocked: isdbRefs.removeBlocked,
                onRemoveBlocked: isdbRefs.onRemoveBlocked,
                leftTools: [{icon: 'fa-globe', label: tr.ipLookup, title: tr.lookupHelp, onClick: openLookup}],
                actions: Object.assign(crud('group', 'group/del_group/'), {}),
                empty: {text: tr.emptyGroups, createLabel: tr.createGroup}
            }),
            custom: () => new O.List('#isdb_custom_list', {
                id: 'isdb_custom',
                load: () => L.api.search(API + 'custom/search_service').then(byName),
                columns: [
                    {id: 'name', title: tr.name, minWidth: 160, grow: 1.5, fixed: true, render: (r) => O.nameCell(String(r.name), 'fa-cube'), text: (r) => String(r.name)},
                    dirColumn,
                    protoColumn,
                    rangesColumn,
                    commentColumn,
                    refColumn
                ],
                isDisabled: () => false,
                removeBlocked: isdbRefs.removeBlocked,
                onRemoveBlocked: isdbRefs.onRemoveBlocked,
                leftTools: [{icon: 'fa-globe', label: tr.ipLookup, title: tr.lookupHelp, onClick: openLookup}],
                actions: crud('custom', 'custom/del_service/'),
                empty: {text: tr.emptyCustom, createLabel: tr.createCustom}
            }),
            sources: () => buildSources()
        };

        function show(tab) {
            if (!lists[tab]) {
                lists[tab] = builders[tab]();
                lists[tab].reload();
            } else if (lists[tab].redraw) {
                lists[tab].redraw();
            }
        }

        $('#isdb_tabs a').on('shown.bs.tab', function (e) {
            const tab = e.target.hash.replace('#', '');
            history.replaceState(null, '', tab === 'services' ? PAGE : '#' + tab);
            show(tab);
        });
        const initial = TABS.indexOf(window.location.hash.replace('#', '')) !== -1 ? window.location.hash.replace('#', '') : 'services';
        if (initial !== 'services') {
            $('#isdb_tabs a[href="#' + initial + '"]').tab('show');
        } else {
            show('services');
        }
        O.watchRoute((hash) => {
            const tab = TABS.indexOf(hash) !== -1 ? hash : 'services';
            $('#isdb_tabs a[href="#' + tab + '"]').tab('show');
        });

        /* sources: state, terms, enable / disable, download now */
        function buildSources() {
            const summary = el('div', {class: 'isdb-summary'});
            const target = document.getElementById('isdb_source_list');
            target.parentNode.insertBefore(summary, target);
            let polling = null;
            let lastInfo = {};

            function paintSummary(info) {
                lastInfo = info;
                util.clear(summary);
                const auto = el('input', {type: 'checkbox', checked: info.automatic === '1', on: {change: () => saveSettings({enabled: auto.checked ? '1' : '0'})}});
                summary.appendChild(el('span', {class: 'isdb-summary-item'}, [icon('fa-download'), el('span', {text: tr.downloadedByFirewall})]));
                summary.appendChild(el('span', {class: 'isdb-summary-item'}, [icon('fa-table'), el('span', {
                    text: OSP.fmt(tr.tablesLoaded, num(info.loaded) + ' / ' + num(info.tables)) + ' · ' + OSP.fmt(tr.entriesTotal, num(info.entries))
                })]));
                if (info.built) {
                    summary.appendChild(el('span', {class: 'isdb-summary-item ospl-muted', text: tr.built + ' ' + date(info.built)}));
                }
                summary.appendChild(el('label', {class: 'isdb-summary-item isdb-switch', title: tr.automaticHelp}, [auto, el('span', {text: tr.automatic})]));
                if (info.running) {
                    summary.appendChild(el('span', {class: 'isdb-summary-item isdb-running'}, [icon('fa-spinner fa-pulse'), el('span', {text: tr.updating})]));
                }
            }

            function saveSettings(general) {
                return L.api.post(API + 'settings/set', {isdb: {general: general}}).then((res) => {
                    if (!res.ok || (res.data && res.data.result === 'failed')) {
                        OSP.AutoApply.toast(tr.saveFailed, 'danger');
                    } else {
                        OSP.AutoApply.toast(tr.saved);
                    }
                    list.reload();
                });
            }

            function poll() {
                if (polling) {
                    return;
                }
                polling = window.setInterval(function () {
                    L.api.get(API + 'catalog/status', {}, true).then(function (res) {
                        if (res.ok && res.data && !res.data.running) {
                            window.clearInterval(polling);
                            polling = null;
                            list.reload();
                            if (lists.services) {
                                lists.services.reload();
                            }
                            OSP.AutoApply.toast(tr.updated);
                        }
                    });
                }, 3000);
            }

            const list = new O.List('#isdb_source_list', {
                id: 'isdb_source',
                load: () => new Promise((resolve) => {
                    $.ajax({type: 'POST', url: API + 'catalog/sources', dataType: 'json', contentType: 'application/json', data: '{}'})
                        .done((answer) => {
                            const data = OSP.util.decodeResponse(answer || {});
                            paintSummary(data);
                            if (data && data.running) {
                                poll();
                            }
                            resolve((data && data.rows) || []);
                        })
                        .fail(() => resolve([]));
                }),
                columns: [
                    {
                        id: 'name', title: tr.name, minWidth: 220, grow: 2.2, fixed: true,
                        render: (r) => O.nameCell(String(r.name), 'fa-database', (r.urls || []).join('\n')), text: (r) => String(r.name)
                    },
                    {id: 'vendor', title: tr.vendor, minWidth: 100, grow: 0.8, priority: 3, text: (r) => String(r.vendor || '')},
                    {
                        id: 'state', title: tr.state, minWidth: 110, grow: 1, priority: 1,
                        render: (r) => el('span', {class: 'isdb-src-state isdb-src-state--' + r.status, title: r.error || ''}, [
                            el('span', {text: statusText(r.status)}),
                            r.error ? icon('fa-exclamation-circle') : null
                        ]),
                        text: (r) => statusText(r.status) + (r.error ? ' ' + r.error : '')
                    },
                    {id: 'interval', title: tr.cadence, minWidth: 110, grow: 0.8, priority: 4, text: (r) => (r.id === 'static' ? '' : cadence(r.interval))},
                    {id: 'changed', title: tr.lastChange, minWidth: 140, grow: 1, priority: 2, text: (r) => date(r.changed)},
                    {id: 'checked', title: tr.lastCheck, minWidth: 140, grow: 1, priority: 5, visible: false, text: (r) => date(r.checked)},
                    {id: 'records', title: tr.records, minWidth: 90, grow: 0.6, priority: 4, text: (r) => (r.records ? num(r.records) : '')},
                    {
                        id: 'services', title: tr.services, minWidth: 160, grow: 2, priority: 3,
                        render: (r) => O.lines(r.services || [], 3), text: (r) => (r.services || []).join(', ')
                    },
                    {
                        id: 'terms', title: tr.terms, minWidth: 90, grow: 0.6, priority: 2,
                        render: (r) => (r.terms ? el('a', {href: r.terms, target: '_blank', rel: 'noopener noreferrer', on: {click: (e) => e.stopPropagation()}},
                            [el('span', {text: tr.termsLink}), ' ', icon('fa-external-link')]) : el('span', {class: 'ospl-muted', text: tr.curatedShort})),
                        text: (r) => r.terms || ''
                    }
                ],
                isDisabled: (r) => r.enabled === '0',
                leftTools: [{icon: 'fa-refresh', label: tr.updateNow, title: tr.updateNowHelp, onClick: () => {
                    L.api.post(API + 'catalog/update', {force: '1'}).then(() => {
                        paintSummary(Object.assign({}, lastInfo, {running: true}));
                        OSP.AutoApply.toast(tr.updateStarted);
                        poll();
                    });
                }}],
                actions: {
                    toggle: (rows, enable) => {
                        const disabled = new Set(list.rows.filter((r) => r.enabled === '0').map((r) => r.id));
                        rows.forEach((r) => {
                            if (r.id === 'static') {
                                return;
                            }
                            if (enable) {
                                disabled.delete(r.id);
                            } else {
                                disabled.add(r.id);
                            }
                        });
                        return saveSettings({disabled_sources: Array.from(disabled).join(',')});
                    }
                },
                empty: {text: tr.noSources}
            });
            return list;
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* custom service entries widget: rows of protocol, ports, addresses                    */
    /* ------------------------------------------------------------------------------------ */

    OSP.widgets.isdbentries = function (field, fs) {
        const rowsNode = el('div', {class: 'isdb-entries-rows'});
        const addBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm isdb-entries-add'}, [icon('fa-plus'), el('span', {text: tr.addEntry})]);
        const node = el('div', {class: 'isdb-entries', id: fs.inputId(field)}, [
            el('div', {class: 'isdb-entries-head'}, [
                el('span', {text: tr.protocol}), el('span', {text: tr.ports}), el('span', {text: tr.addresses}), el('span')
            ]),
            rowsNode, addBtn
        ]);
        const protocols = [['tcp', 'TCP'], ['udp', 'UDP'], ['tcp/udp', 'TCP/UDP'], ['icmp', 'ICMP'], ['-', tr.policyService]];

        /* ports and addresses of a row: one value per line (shared multitext field), stored comma separated */
        function subList(label, hint, addLabel, validateItem, ip) {
            const id = util.uniqueId('isdbe');
            return OSP.widgets.multitext({id: field.id, label: label, hint: hint, addLabel: addLabel, validateItem: validateItem, separator: ',', ip: ip},
                {inputId: () => id, changed: () => fs.changed(field.id)});
        }

        function addRow(proto, ports, addresses) {
            const select = el('select', {'data-osp-dropdown': 'auto', class: 'form-control isdb-entry-proto', 'aria-label': tr.protocol, on: {change: () => { sync(); fs.changed(field.id); }}},
                protocols.map((p) => el('option', {value: p[0], text: p[1]})));
            select.value = proto || 'tcp';
            const portList = subList(tr.ports, '443', tr.addPort, (v) => (util.isPortRange(v) ? '' : tr.badPort));
            const addrList = subList(tr.addresses, '192.0.2.0/24', tr.addAddress, (v) => (util.addressFamily(v) ? '' : tr.badAddress), 'network');
            portList.set(ports ? String(ports).split(',') : []);
            addrList.set(addresses || []);
            portList.node.classList.add('isdb-entry-ports');
            addrList.node.classList.add('isdb-entry-addr');
            const remove = el('button', {type: 'button', class: 'btn btn-default btn-sm isdb-entry-remove', title: tr.remove, 'aria-label': tr.remove,
                on: {click: () => { row.remove(); fs.changed(field.id); }}}, icon('fa-trash-o'));
            const row = el('div', {class: 'isdb-entry'}, [select, portList.node, addrList.node, remove]);
            row._lists = {ports: portList, addresses: addrList, select: select};
            function sync() {
                const noPorts = select.value === 'icmp' || select.value === '-';
                if (noPorts) {
                    portList.set([]);
                }
                portList.setDisabled(noPorts);
            }
            row._sync = sync;
            sync();
            rowsNode.appendChild(row);
            return row;
        }

        addBtn.addEventListener('click', () => {
            const row = addRow('tcp', '', []);
            row._lists.ports.focusNode.focus();
            fs.changed(field.id);
        });

        return {
            node: node,
            focusNode: addBtn,
            get: () => Array.from(rowsNode.children).map(function (row) {
                const proto = row._lists.select.value;
                const ports = row._lists.ports.get().join(',');
                const addresses = row._lists.addresses.get();
                if (!ports && !addresses.length) {
                    return '';
                }
                return [proto, ports || '-', addresses.join(',') || '-'].join(' ');
            }).filter(Boolean).join('\n'),
            set: function (v) {
                util.clear(rowsNode);
                String(v || '').split(/\r?\n/).forEach(function (line) {
                    const parts = line.trim().split(/\s+/);
                    if (parts.length >= 3) {
                        addRow(parts[0], parts[1] === '-' ? '' : parts[1], parts.slice(2).join(',').split(',').filter(Boolean));
                    }
                });
                if (!rowsNode.children.length) {
                    addRow('tcp', '', []);
                }
            },
            /* first message of an invalid port or address row */
            validate: () => Array.from(rowsNode.children).map((row) => row._lists.ports.validate() || row._lists.addresses.validate())
                .find((m) => m !== '') || '',
            setDisabled: (b) => {
                Array.from(rowsNode.children).forEach((row) => {
                    row._lists.select.disabled = b;
                    row._lists.addresses.setDisabled(b);
                    if (b) {
                        row._lists.ports.setDisabled(true);
                    } else {
                        row._sync();
                    }
                });
                node.querySelectorAll('.isdb-entry-remove, .isdb-entries-add').forEach((n) => { n.disabled = b; });
            }
        };
    };

    /* ------------------------------------------------------------------------------------ */
    /* full page editors                                                                    */
    /* ------------------------------------------------------------------------------------ */

    function buildEditor(rt, forms) {
        O.formUi();
        const group = rt.kind === 'group';
        const sections = group ? [
            {
                id: 'group', title: '', fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 63, label: tr.name},
                    {id: 'direction', type: 'toggle', label: tr.direction},
                    {
                        id: 'members', type: 'picker', required: true, label: tr.members,
                        picker: {sources: [{
                            id: 'isdb', label: tr.internetServices, icon: 'fa-cloud', url: API + 'catalog/picker', method: 'GET',
                            transform: (resp) => ((resp && resp.rows) || []).filter((r) => r.kind !== 'group')
                                .map((r) => Object.assign({}, r, {icon: r.kind === 'custom' ? 'fa-cube' : 'fa-cloud'}))
                        }]}
                    },
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                ]
            }
        ] : [
            {
                id: 'custom', title: '', fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 63, label: tr.name},
                    {id: 'direction', type: 'toggle', label: tr.direction},
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                ]
            },
            {
                id: 'entries', title: tr.entries, fields: [
                    {id: 'entries', type: 'isdbentries', required: true, label: tr.entries}
                ]
            }
        ];
        const kind = group ? 'group' : 'custom';
        const urls = group
            ? {get: 'group/get_group/', add: 'group/add_group', set: 'group/set_group/'}
            : {get: 'custom/get_service/', add: 'custom/add_service', set: 'custom/set_service/'};

        const form = new OSP.Form('#isdb_editor', {
            modelKey: kind,
            getUrl: API + urls.get,
            addUrl: API + urls.add,
            setUrl: API + urls.set,
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            formXml: group ? forms.group : forms.custom,
            sections: sections,
            returnUrl: PAGE + (group ? '#groups' : '#custom'),
            onSaved: (data, f) => {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            },
            title: (f) => (group
                ? (f.clone ? tr.titleCloneGroup : (f.isNew ? tr.titleNewGroup : tr.titleEditGroup))
                : (f.clone ? tr.titleCloneCustom : (f.isNew ? tr.titleNewCustom : tr.titleEditCustom))),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: (f) => (f.isNew ? API + urls.add : API + urls.set + f.uuid),
                blocks: [group ? null : el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.entries}),
                    el('p', {class: 'isdb-aside-help', text: tr.entriesHelp})
                ]), frm.isNew || !frm.record || !frm.record.name ? null : OSP.Refs.block('isdb', String(frm.record.name))],
                links: [
                    {href: PAGE, icon: 'fa-cloud', text: tr.internetServices},
                    {href: '/ui/policy/policy', icon: 'fa-shield', text: tr.policies},
                    {href: '/ui/policy/address', icon: 'fa-list-alt', text: tr.addressesPage}
                ]
            }),
            onLoaded: (f) => O.compactHelp(f)
        });
        form.load();
    }

    /* ------------------------------------------------------------------------------------ */

    window.OSPolicyIsdb = {
        init: function (opts) {
            tr = opts.tr || {};
            O.page('#isdb_page');
            const rt = O.route();
            if (rt.mode === 'list' || ['group', 'custom'].indexOf(rt.kind) === -1) {
                document.getElementById('isdb_editor').hidden = true;
                buildLists();
            } else {
                O.watchRoute();
                document.getElementById('isdb_lists').hidden = true;
                buildEditor(rt, opts.forms || {});
            }
        },
        showDetails: showDetails,
        openLookup: openLookup
    };
})(window, jQuery);
