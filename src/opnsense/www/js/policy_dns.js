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
 * Security Profiles > DNS Filter (views/OPNsense/PolicyDns/profile.volt).
 * Consumer of the shared os-policy components (ospolicy_form / _picker / _list / _objects.js), adds the
 * "dnscategories" widget (shared category table, ospolicy_categories.js) through the public widget registry.
 * All data enters the DOM as text nodes (OSPolicy.util.el).
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;

    const API = '/api/policy_dns/profiles/';
    const PAGE = '/ui/policy_dns/profile';
    const PENDING = 'ospolicy.pending.policy_dns';  /* "unapplied changes" flag of earlier versions */
    const FLASH = 'ospolicy.flash.policy_dns';
    /*
     * resolver memory per listed domain: a profile lists each category domain once (one policy for all of
     * its client networks, IPv4 and IPv6), measured on the lab box: 189,600 domains = +160 MB Unbound RSS.
     * Every further profile with the same category adds a smaller per-domain entry.
     */
    const BYTES_PER_DOMAIN = 900;

    let tr = {};
    let catalog = {groups: [], categories: []};
    let byId = {};

    function getJson(url) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'GET', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : null)});
        });
    }

    function postJson(url, data) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'POST', dataType: 'json', contentType: 'application/json', global: false,
                data: JSON.stringify(data || {}),
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : null)});
        });
    }

    function fmt(template, values) {
        return String(template).replace(/%([a-z])/g, (m, key) => (values[key] !== undefined ? String(values[key]) : m));
    }

    function number(n) {
        return Number(n || 0).toLocaleString();
    }

    function licenceBadge(cat) {
        const ok = cat.commercial === 'yes';
        return el('span', {
            class: ['pdns-licence', ok ? 'pdns-licence--ok' : 'pdns-licence--nc'],
            title: (ok ? tr.commercialOk : tr.nonCommercial) + ' – ' + cat.licence
        }, [
            ok ? null : icon('fa-exclamation-triangle'),
            el('a', {href: cat.licence_url, target: '_blank', rel: 'noopener noreferrer', text: cat.licence.split(' (')[0].split(',')[0],
                on: {click: (e) => e.stopPropagation()}})
        ]);
    }

    function splitList(value) {
        return String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
    }

    /* ---------------------------------------------------------------------------------------- */
    /* category table widget                                                                     */
    /* ---------------------------------------------------------------------------------------- */

    /*
     * shared table of ospolicy_categories.js (same component as the Web Filter), plus the list source,
     * licence and size columns, a search box and the resolver memory estimate. Actions Allow / Monitor /
     * Block: blocked categories get the blocked response set for the whole profile under Options (NXDOMAIN,
     * 0.0.0.0 or block page), monitored ones are answered normally and their lookups are logged as
     * security events (Log & Report). value: [ids of blocked categories], the monitored ones are read and
     * written through getMonitor() / setMonitor() (field monitor_categories).
     */
    OSP.widgets.dnscategories = function (field, fs) {
        const table = OSP.Categories.create({
            id: fs.inputId(field),
            catalog: {
                groups: catalog.groups.map((g) => ({id: g.id, label: (tr.groups || {})[g.id] ? util.decodeEntities(String(tr.groups[g.id])) : String(g.name)})),
                categories: catalog.categories.map((c) => ({id: c.id, label: c.name, group: c.group, description: c.description, list: c}))
            },
            actions: ['allow', 'monitor', 'block'],
            labels: {
                name: tr.name, action: tr.action, selected: OSP.i18n.selected || '%s selected', allow: tr.allow,
                monitor: tr.monitor, block: tr.block,
                search: tr.searchCategories, noMatches: OSP.i18n.noMatches
            },
            columns: [
                {title: tr.source, className: 'pdns-col-source', render: (c) => el('span', {text: c.list.provider}), text: (c) => c.list.provider},
                {title: tr.licence, className: 'pdns-col-licence', render: (c) => licenceBadge(c.list), text: (c) => c.list.licence},
                {title: tr.domains, className: 'pdns-col-num', render: (c) => el('span', {text: number(c.list.entries)})}
            ],
            search: true,
            summary: true,
            className: 'pdns-cat',
            footer: function (value) {
                const domains = value.block.reduce((sum, id) => sum + ((byId[id] || {}).entries || 0), 0);
                return fmt(tr.totals, {
                    c: value.block.length, d: number(domains), m: Math.max(1, Math.round(domains * BYTES_PER_DOMAIN / 1048576))
                });
            },
            onChange: () => fs.changed(field.id)
        });
        return {
            node: table.node,
            focusNode: table.focusNode,
            get: () => table.get().block,
            set: (v) => table.set({block: (Array.isArray(v) ? v : splitList(v)).filter((id) => byId[id]),
                monitor: table.get().monitor || []}),
            getMonitor: () => table.get().monitor || [],
            setMonitor: (v) => table.set({block: table.get().block || [],
                monitor: (Array.isArray(v) ? v : splitList(v)).filter((id) => byId[id])}),
            setOptions: () => {},
            setDisabled: table.setDisabled,
            setLabels: table.setLabels
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* lists                                                                                     */
    /* ---------------------------------------------------------------------------------------- */

    function managedBy(key) {
        if (!key) {
            return tr.manual;
        }
        if (key.indexOf('dnsservice:') === 0) {
            return tr.dnsService;
        }
        return key.indexOf('policy:') === 0 ? tr.policy : tr.api;
    }

    /*
     * where an assignment comes from: the DNS service of an interface (its clients), a firewall policy (its
     * source addresses) or a manual / API entry (the listed clients). {kind, name, url} for the reference lists.
     */
    function usage(a) {
        const key = a.key || '';
        if (key.indexOf('dnsservice:') === 0) {
            return {kind: tr.dnsService, name: fmt(tr.usageInterface, {s: a.label}), url: '/ui/policy_net/dns_servers'};
        }
        if (key.indexOf('policy:') === 0) {
            return {kind: tr.policy, name: a.label + ' (' + splitList(a.sources).join(', ') + ')',
                url: '/ui/policy/policy_edit/' + encodeURIComponent(key.substring(7))};
        }
        return {kind: managedBy(key), name: a.label + ' (' + splitList(a.sources).join(', ') + ')',
            url: key ? null : PAGE + '#edit-assignment=' + encodeURIComponent(a.uuid)};
    }

    /* "Applied to" line of an assignment */
    function usageLine(a) {
        const key = a.key || '';
        if (key.indexOf('dnsservice:') === 0) {
            return fmt(tr.usageInterface, {s: a.label});
        }
        if (key.indexOf('policy:') === 0) {
            return fmt(tr.usagePolicy, {s: a.label}) + ': ' + splitList(a.sources).join(', ');
        }
        return splitList(a.sources).join(', ');
    }

    function buildLists(state) {
        const O = OSP.Objects;
        const L = OSP.List;
        const lists = {};
        /* changes are applied right after saving (blocklists regenerated), toast or a "Retry" banner */
        sessionStorage.removeItem(PENDING);
        const autoApply = OSP.AutoApply.attach('#pdns_notice', {
            retryUrl: API + 'apply',
            flashKey: FLASH,
            onApplied: () => refreshState()
        });
        const after = (promise) => autoApply.afterSave(promise).then((res) => { refreshState(); return res; });
        const applied = (state && state.applied && state.applied.profiles) || {};

        function refreshState() {
            getJson(API + 'state').then(paintNotice);
        }

        /* where used (shared index): count from the search rows, click opens the panel */
        const dnsRefs = OSP.Refs.tracker('dnsfilter', (r) => r.uuid, (r) => String(r.name), (r) => parseInt(r.ref, 10) || 0);
        const builders = {
            profile: () => new O.List('#pdns_profile_list', {
                id: 'policy_dns_profile',
                load: () => L.api.search(API + 'search_profile').then((rows) => (rows || []).sort((a, b) =>
                    String(a.name).localeCompare(String(b.name), undefined, {sensitivity: 'base'}))),
                columns: [
                    {
                        id: 'name', title: tr.name, minWidth: 160, grow: 1.4, fixed: true,
                        render: (r) => el('span', {class: 'pdns-name'}, [
                            el('span', {class: 'pdns-tag', text: 'DNS'}), el('span', {text: String(r.name)})
                        ]),
                        text: (r) => String(r.name)
                    },
                    {
                        id: 'categories', title: tr.categories, minWidth: 180, grow: 2, priority: 1,
                        render: (r) => O.lines(splitList(r.categories).map((id) => (byId[id] ? byId[id].name + ' (' + byId[id].provider + ')' : id)), 4),
                        text: (r) => splitList(r.categories).map((id) => (byId[id] ? byId[id].name : id)).join(', ')
                    },
                    {
                        id: 'safesearch', title: tr.safeSearch, minWidth: 110, grow: 0.5, priority: 3,
                        render: (r) => el('span', {class: r.safesearch === '1' ? 'pdns-on' : 'ospl-muted', text: r.safesearch === '1' ? tr.on : tr.off}),
                        text: (r) => (r.safesearch === '1' ? tr.on : tr.off)
                    },
                    {
                        id: 'assigned', title: tr.appliedTo, minWidth: 160, grow: 1.6, priority: 2,
                        render: function (r) {
                            const nets = (applied[r.uuid] && applied[r.uuid].networks) || [];
                            const lines = (r.assigned || []).filter((a) => a.enabled === '1').map(usageLine);
                            const node = O.lines(lines.length ? lines : [tr.none], 3);
                            if (lines.length && !nets.length && r.enabled === '1') {
                                node.appendChild(el('div', {class: 'ospo-line pdns-warn', text: tr.notApplied}));
                            }
                            return node;
                        },
                        text: (r) => (r.assigned || []).map(usageLine).join(' ')
                    },
                    {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')},
                    dnsRefs.column({title: tr.ref})
                ],
                isDisabled: (r) => r.enabled !== '1',
                label: (r) => String(r.name),
                removeBlocked: dnsRefs.removeBlocked,
                onRemoveBlocked: dnsRefs.onRemoveBlocked,
                actions: {
                    create: () => O.go('new', ''),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => after(L.api.sequential(rows, (row) => L.api.post(API + 'del_profile/' + encodeURIComponent(row.uuid)))),
                    toggle: (rows, enable) => after(L.api.sequential(rows, (row) =>
                        L.api.post(API + 'toggle_profile/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'))))
                },
                tools: [{icon: 'fa-flask', title: tr.test, onClick: openTest}],
                empty: {text: tr.emptyProfiles, createLabel: tr.createProfile}
            }),
            assignment: () => new O.List('#pdns_assignment_list', {
                id: 'policy_dns_assignment',
                load: () => Promise.all([L.api.search(API + 'search_assignment'), getJson(API + 'list')]).then(function (res) {
                    const names = {};
                    ((res[1] && res[1].rows) || []).forEach((p) => { names[p.uuid] = p.name; });
                    return (res[0] || []).map((r) => Object.assign(r, {profileName: names[r.profile] || r.profile}));
                }),
                columns: [
                    {
                        id: 'profile', title: tr.profile, minWidth: 150, grow: 1, fixed: true,
                        render: (r) => el('span', {class: 'pdns-name'}, [el('span', {class: 'pdns-tag', text: 'DNS'}), el('span', {text: r.profileName})]),
                        text: (r) => r.profileName
                    },
                    {
                        id: 'sources', title: tr.clients, minWidth: 200, grow: 2, priority: 1,
                        /* DNS service: the interface's clients (its connected networks), resolved when applied */
                        render: (r) => (String(r.key || '').indexOf('dnsservice:') === 0
                            ? O.lines([fmt(tr.usageInterface, {s: r.description || r.sources})], 1) : O.lines(splitList(r.sources), 5)),
                        text: (r) => r.sources
                    },
                    {id: 'key', title: tr.managedBy, minWidth: 120, grow: 1, priority: 2, text: (r) => managedBy(r.key) + (r.key ? ' (' + r.key + ')' : '')},
                    {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')}
                ],
                isDisabled: (r) => r.enabled !== '1',
                label: (r) => r.profileName + ' → ' + r.sources,
                actions: {
                    create: () => O.go('new', 'assignment'),
                    edit: (row) => O.go('edit', 'assignment', row.uuid),
                    remove: (rows) => after(L.api.sequential(rows, (row) => L.api.post(API + 'del_assignment/' + encodeURIComponent(row.uuid)))),
                    toggle: (rows, enable) => after(L.api.sequential(rows, (row) =>
                        L.api.post(API + 'toggle_assignment/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'))))
                },
                empty: {text: tr.emptyAssignments, createLabel: tr.createAssignment}
            }),
            blocked: () => buildBlocked()
        };

        function show(kind) {
            if (!lists[kind]) {
                lists[kind] = builders[kind]();
                lists[kind].reload();
            } else if (lists[kind].redraw) {
                lists[kind].redraw();
            }
        }

        const tabOf = (hash) => (hash === 'assignments' ? 'assignment' : (hash === 'blocked' ? 'blocked' : 'profile'));
        $('#pdns_tabs a').on('shown.bs.tab', function (e) {
            const hash = e.target.hash.replace('#', '');
            history.replaceState(null, '', hash === 'profiles' ? PAGE : '#' + hash);
            show(tabOf(hash));
        });
        const start = window.location.hash.replace('#', '');
        if (start === 'assignments' || start === 'blocked') {
            $('#pdns_tabs a[href="#' + start + '"]').tab('show');
        } else {
            show('profile');
        }
        if (state && state.pending) {
            /* saved before apply on save existed (or the last apply failed): offer "Retry" */
            autoApply.show(tr.pendingEarlier || 'Earlier changes are not applied yet.');
        }
        paintNotice(state);
    }

    /* applied state problems above the list: resolver down, overlaps, unresolved sources, failed downloads */
    function paintNotice(state) {
        const node = document.getElementById('pdns_notice');
        if (!node || !state) {
            return;
        }
        clear(node);
        const lines = [];
        const applied = state.applied || {};
        const profiles = applied.profiles || {};
        if (state.unbound_running === false) {
            lines.push(tr.unboundDown);
        }
        /* one line per pair of profiles */
        const pairs = {};
        (applied.overlaps || []).forEach(function (o) {
            const names = o.profiles.map((u) => (profiles[u] || {}).name || u).sort();
            (pairs[names.join(' / ')] = pairs[names.join(' / ')] || []).push(o.networks[0] + ' \u2229 ' + o.networks[1]);
        });
        /* information, not a problem: e.g. the profile of a DNS service and the profile of a policy */
        const infos = Object.keys(pairs).map((key) => tr.overlap.replace('%s',
            key + ' (' + pairs[key].slice(0, 2).join(', ') + (pairs[key].length > 2 ? ', \u2026' : '') + ')'));
        Object.keys(profiles).forEach(function (uuid) {
            if ((profiles[uuid].unresolved || []).length) {
                lines.push(profiles[uuid].name + ': ' + tr.unresolved.replace('%s', profiles[uuid].unresolved.join(', ')));
            }
        });
        const failed = Object.keys(applied.categories || {}).filter((id) => applied.categories[id].error);
        if (failed.length) {
            lines.push(tr.listErrors.replace('%s', failed.map((id) => (byId[id] || {}).name || id).join(', ')));
        }
        (applied.warnings || []).forEach((w) => lines.push(w));
        lines.forEach((text) => node.appendChild(el('div', {}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + text})])));
        infos.forEach((text) => node.appendChild(el('div', {class: 'pdns-notice-info'}, [icon('fa-info-circle'), el('span', {text: ' ' + text})])));
        node.hidden = lines.length === 0 && infos.length === 0;
    }

    /* display name of a blocking list id (category id, the profile's own blocked domains, a rating override) */
    function listLabel(id, withProvider) {
        const cat = byId[id];
        if (cat) {
            return withProvider ? cat.name + ' (' + cat.provider + ')' : cat.name;
        }
        if (id === 'custom') {
            return tr.ownList;
        }
        if (id === 'safesearch') {
            return tr.sectionSafeSearch;
        }
        if (typeof id === 'string' && id.indexOf('rating:') === 0) {
            return fmt(tr.ratingList, {c: id.slice(7)});
        }
        return id || '';
    }

    function buildBlocked() {
        const root = document.getElementById('pdns_blocked');
        const info = el('div', {class: 'pdns-notice', hidden: true});
        const tbody = el('tbody');
        const refresh = el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => load()}},
            [icon('fa-refresh'), el('span', {text: ' ' + tr.refresh})]);
        root.appendChild(el('div', {class: 'pdns-blocked'}, [
            el('div', {class: 'pdns-blocked-tools'}, refresh),
            info,
            el('table', {class: 'table table-condensed table-hover pdns-blocked-table'}, [
                el('thead', {}, el('tr', {}, [tr.time, tr.client, tr.domain, tr.type, tr.profile, tr.category].map((h) => el('th', {text: h})))),
                tbody
            ])
        ]));
        function load() {
            getJson(API + 'blocked?limit=500').then(function (data) {
                clear(tbody);
                const rows = (data && data.rows) || [];
                info.hidden = !(data && data.enabled === false);
                info.textContent = tr.reportingOff;
                if (!rows.length) {
                    tbody.appendChild(el('tr', {}, el('td', {colspan: 6, class: 'ospl-muted', text: tr.emptyBlocked})));
                }
                rows.forEach(function (r) {
                    tbody.appendChild(el('tr', {}, [
                        el('td', {text: new Date(r.time * 1000).toLocaleString()}),
                        el('td', {text: r.client}),
                        el('td', {text: r.domain}),
                        el('td', {text: r.type}),
                        el('td', {text: r.profile_name}),
                        el('td', {text: listLabel(r.category, true)})
                    ]));
                });
            });
        }
        load();
        return {reload: () => {}, redraw: () => load()};
    }

    /* "which answer does a client get" slide-out */
    function openTest() {
        const domain = el('input', {type: 'text', class: 'form-control', placeholder: 'example.com', spellcheck: 'false'});
        const client = el('input', {type: 'text', class: 'form-control', placeholder: tr.clientPlaceholder});
        const out = el('div', {class: 'pdns-test-result'});
        const run = function () {
            out.textContent = '…';
            postJson(API + 'test', {domain: domain.value.trim(), client: client.value.trim()}).then(function (res) {
                clear(out);
                if (!res || res.status !== 'ok') {
                    out.appendChild(el('div', {class: 'text-danger', text: (res && res.message) || tr.applyFailed}));
                    return;
                }
                let text = tr.testPass;
                let cls = 'pdns-test-pass';
                if (res.kind === 'safesearch') {
                    text = fmt(tr.testSafe, {a: res.answer, p: res.profile_name});
                } else if (res.blocked) {
                    text = fmt(tr.testBlocked, {p: res.profile_name, c: listLabel(res.category, false)});
                    cls = 'pdns-test-block';
                }
                out.appendChild(el('div', {class: cls}, [icon(cls === 'pdns-test-block' ? 'fa-ban' : 'fa-check'), el('span', {text: ' ' + text})]));
                out.appendChild(el('div', {class: 'ospl-muted', text: tr.testNotApplied}));
            });
        };
        const form = el('form', {class: 'pdns-test', on: {submit: (e) => { e.preventDefault(); run(); }}}, [
            el('label', {text: tr.domain}), domain,
            el('label', {text: tr.client}), client,
            el('button', {type: 'submit', class: 'btn btn-primary'}, [icon('fa-play'), el('span', {text: ' ' + tr.testRun})]),
            out
        ]);
        OSP.Slideout.open({title: tr.testTitle, body: form, size: 'narrow', initialFocus: domain});
    }

    /* ---------------------------------------------------------------------------------------- */
    /* editors                                                                                   */
    /* ---------------------------------------------------------------------------------------- */

    const lines = {
        fromModel: (raw) => splitList(raw).join('\n'),
        toModel: (value) => String(value || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean).join(',')
    };

    function buildProfileEditor(rt, cfg, state) {
        const O = OSP.Objects;
        const needsAck = (values) => (values.categories || []).some((id) => byId[id] && byId[id].commercial !== 'yes');
        const form = new OSP.Form('#pdns_editor', {
            modelKey: 'profile',
            getUrl: API + 'get_profile/',
            addUrl: API + 'add_profile',
            setUrl: API + 'set_profile/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            formXml: cfg.formProfile,
            returnUrl: PAGE,
            onSaved: (data, f) => OSP.AutoApply.run(API + 'apply').then((result) => {
                OSP.AutoApply.flash(FLASH, result);
                f.leave();
            }),
            title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            sections: [
                {id: 'general', title: '', fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 35},
                    {id: 'description', type: 'text', maxlength: 255},
                    {id: 'enabled', type: 'switch', default: '1', onLabel: tr.on, offLabel: tr.off}
                ]},
                {id: 'categories', title: tr.sectionCategories, description: tr.catHelp, fields: [
                    {id: 'categories', type: 'dnscategories', multiple: true, noLabel: true, className: 'ospc-row-wide'},
                    {
                        id: 'monitor_categories', type: 'hidden',
                        toModel: (v, fs) => ((fs.widgets || {}).categories ? fs.widgets.categories.getMonitor() : []).join(',')
                    },
                    {id: 'licence_ack', type: 'switch', visibleWhen: needsAck}
                ]},
                {id: 'static', title: tr.sectionStatic, fields: [
                    Object.assign({id: 'domain_block', type: 'textarea', rows: 5, hint: 'ads.example.com\n*.example.net'}, lines),
                    Object.assign({id: 'domain_allow', type: 'textarea', rows: 3}, lines)
                ]},
                {id: 'options', title: tr.sectionOptions, fields: [
                    {id: 'safesearch', type: 'switch', label: tr.safeSearchLabel, onLabel: tr.safeSearchEngines, offLabel: tr.safeSearchEngines},
                    {id: 'youtube', type: 'toggle'},
                    {id: 'action', type: 'toggle', variants: {nxdomain: 'deny', null: 'deny', redirect: 'neutral'}},
                    {id: 'redirect_address', type: 'text', ip: 'host', visibleWhen: {field: 'action', is: 'redirect'}, clearWhenHidden: true},
                    {id: 'log_blocked', type: 'switch', default: '1', onLabel: tr.on, offLabel: tr.off},
                    {id: 'log_all', type: 'switch', default: '0', onLabel: tr.on, offLabel: tr.off}
                ]}
            ],
            /* blocked rows read "Redirect" while the profile answers with the block page */
            onLoaded: function (f) {
                const table = f.fieldset.widgets.categories;
                const monitored = f.record ? f.record.monitor_categories : '';
                if (table && table.setMonitor && monitored) {
                    table.setMonitor(OSP.model.isOptionMap(monitored) ? OSP.model.selected(monitored) : monitored);
                }
                const relabel = () => table && table.setLabels && table.setLabels({block: f.get('action') === 'redirect'
                    ? {label: tr.redirect, icon: 'fa-share'} : {label: tr.block, icon: 'fa-ban'}});
                relabel();
                f.on('change', (id) => { if (id === 'action') { relabel(); } });
                /* logging switches: inline hint while the DNS query statistics are off (nothing is recorded) */
                if (window.OSPolicyDnsRecording) {
                    ['log_blocked', 'log_all'].forEach(function (id) {
                        const row = f.fieldset.rows && f.fieldset.rows[id];
                        const control = row ? row.querySelector('.osp-control') : null;
                        if (control) {
                            window.OSPolicyDnsRecording.hint(control);
                        }
                    });
                }
            },
            aside: function (f, node) {
                const refs = (f.record && !f.isNew) ? null : [];
                const block = el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.aboutTitle}),
                    el('p', {class: 'pdns-aside-text', text: tr.aboutText}),
                    el('p', {class: 'pdns-aside-text', text: tr.combineText}),
                    el('p', {class: 'pdns-aside-text ospl-muted', text: tr.attribution})
                ]);
                node.appendChild(block);
                if (refs === null) {
                    const uuid = f.uuid;
                    node.appendChild(OSP.Refs.block('dnsfilter', uuid));
                    const applied = state && state.applied && state.applied.profiles && state.applied.profiles[uuid];
                    if (applied && applied.networks && applied.networks.length) {
                        node.appendChild(el('div', {class: 'osp-aside-block'}, [
                            el('h4', {class: 'osp-aside-title', text: tr.appliedNets}),
                            O.lines(applied.networks, 8)
                        ]));
                    }
                }
                return true;
            },
        });
        form.load();
    }

    function buildAssignmentEditor(rt, cfg) {
        const O = OSP.Objects;
        const P = OSP.Picker.presets;
        const form = new OSP.Form('#pdns_editor', {
            modelKey: 'assignment',
            getUrl: API + 'get_assignment/',
            addUrl: API + 'add_assignment',
            setUrl: API + 'set_assignment/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            formXml: cfg.formAssignment,
            returnUrl: PAGE + '#assignments',
            onSaved: (data, f) => OSP.AutoApply.run(API + 'apply').then((result) => {
                OSP.AutoApply.flash(FLASH, result);
                f.leave();
            }),
            passthrough: ['key'],
            title: (f) => (f.isNew ? tr.titleNewAssignment : tr.titleEditAssignment),
            sections: [{id: 'assignment', title: '', fields: [
                {id: 'enabled', type: 'switch', default: '1'},
                {id: 'profile', type: 'select', required: true},
                {id: 'sources', type: 'picker', required: true, picker: {
                    sources: [
                        P.networks(),
                        P.addresses()
                    ],
                    /* client networks only: no firewall addresses */
                    filter: (row, source) => !(source && source.id === 'networks' && (row.value === '(self)' || /ip$/.test(row.value))),
                    exclusive: ['any'], labels: {any: OSP.i18n.all}
                }},
                {id: 'description', type: 'text', maxlength: 255}
            ]}],
            onLoaded: function (f) {
                const key = f.record && typeof f.record.key === 'string' ? f.record.key : '';
                if (key) {
                    f.showAlert(tr.managedReadonly.replace('%s', managedBy(key) + ' (' + key + ')'));
                }
            }
        });
        form.load();
    }

    /* ---------------------------------------------------------------------------------------- */

    window.PolicyDns = {
        init: function (cfg) {
            tr = Object.keys(cfg.tr).reduce(function (acc, key) {
                acc[key] = typeof cfg.tr[key] === 'string' ? util.decodeEntities(cfg.tr[key]) : cfg.tr[key];
                return acc;
            }, {});
            OSP.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
            const O = OSP.Objects;
            const rt = O.watchRoute((hash) => {
                const tab = hash === 'assignments' || hash === 'blocked' ? hash : 'profiles';
                $('#pdns_tabs a[href="#' + tab + '"]').tab('show');
            });
            O.page('#pdns_page');
            Promise.all([getJson(API + 'catalog'), getJson(API + 'state')]).then(function (res) {
                catalog = res[0] || catalog;
                /* getJson() decodes the API answer once (OSPolicy.util.decodeResponse), the DOM gets text nodes */
                catalog.groups = catalog.groups || [];
                catalog.categories = catalog.categories || [];
                byId = {};
                catalog.categories.forEach((c) => { byId[c.id] = c; });
                const state = res[1];
                if (rt.mode === 'list') {
                    document.getElementById('pdns_editor').hidden = true;
                    buildLists(state);
                } else {
                    document.getElementById('pdns_lists').hidden = true;
                    if (rt.kind === 'assignment') {
                        buildAssignmentEditor(rt, cfg);
                    } else {
                        buildProfileEditor(rt, cfg, state);
                    }
                }
            });
        }
    };
})(window, jQuery);
