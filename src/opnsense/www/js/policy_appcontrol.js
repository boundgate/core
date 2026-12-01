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
 * Security Profiles > Application Control (views/OPNsense/PolicyAppControl/profiles.volt) and
 * Security Profiles > Application Signatures (signatures.volt).
 * Consumer of the shared os-policy components (ospolicy_form / _list / _objects / _categories.js); adds the
 * widgets "appcategories" (category table), "appoverrides" (application overrides) and "appfilters" (filter
 * overrides by risk, popularity, technology, behavior, vendor).
 * All data enters the DOM as text nodes (OSPolicy.util.el).
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;

    const API = '/api/policy_appcontrol/';
    const FLASH = 'ospolicy.flash.policy_appcontrol';
    const ACTIONS = ['allow', 'monitor', 'block', 'reset'];
    const RISK_CLASS = {1: 'low', 2: 'medium', 3: 'elevated', 4: 'high', 5: 'critical'};

    let tr = {};
    let catalog = {categories: [], apps: [], technologies: {}, behaviors: {}};
    let appById = {};
    let catById = {};

    function getJson(url) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'GET', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? decodeTree(xhr.responseJSON) : null)});
        });
    }

    function decodeTree(obj) {
        Object.keys(obj).forEach(function (key) {
            if (typeof obj[key] === 'string') {
                obj[key] = util.decodeEntities(obj[key]);
            } else if (obj[key] && typeof obj[key] === 'object') {
                decodeTree(obj[key]);
            }
        });
        return obj;
    }

    function fmt(template, values) {
        return String(template).replace(/%([a-z])/g, (m, key) => (values[key] !== undefined ? String(values[key]) : m));
    }

    const number = (n) => Number(n || 0).toLocaleString();

    function parsePairs(raw) {
        const out = {};
        String(raw || '').split(',').forEach(function (item) {
            const p = item.split(':');
            if (p.length === 2 && p[0] && ACTIONS.indexOf(p[1]) !== -1) {
                out[p[0]] = p[1];
            }
        });
        return out;
    }

    const pairsToString = (obj) => Object.keys(obj).filter((k) => ACTIONS.indexOf(obj[k]) !== -1).map((k) => k + ':' + obj[k]).join(',');

    function parseFilters(raw) {
        let data = raw;
        if (!Array.isArray(data)) {
            try {
                data = JSON.parse(raw || '[]');
            } catch (e) {
                data = [];
            }
        }
        return (Array.isArray(data) ? data : []).filter((f) => f && ACTIONS.indexOf(f.action) !== -1).map((f) => ({
            risk: (f.risk || []).map(Number), popularity: (f.popularity || []).map(Number),
            technology: f.technology || [], behavior: f.behavior || [], vendor: f.vendor || [], action: f.action
        }));
    }

    function filterMatches(f, app) {
        if (f.risk.length && f.risk.indexOf(Number(app.risk)) === -1) {
            return false;
        }
        if (f.popularity.length && f.popularity.indexOf(Number(app.popularity)) === -1) {
            return false;
        }
        if (f.technology.length && !f.technology.some((t) => (app.technology || []).indexOf(t) !== -1)) {
            return false;
        }
        if (f.behavior.length && !f.behavior.some((b) => (app.behavior || []).indexOf(b) !== -1)) {
            return false;
        }
        return !(f.vendor.length && f.vendor.map((v) => v.toLowerCase()).indexOf(String(app.vendor || '').toLowerCase()) === -1);
    }

    /* the action of every application (same order as appctl.py resolve()) */
    function resolveActions(cats, overrides, filters) {
        const out = {};
        catalog.apps.forEach(function (app) {
            let action = overrides[app.id];
            if (!action) {
                const hit = filters.find((f) => filterMatches(f, app));
                action = hit ? hit.action : null;
            }
            out[app.id] = action || cats[app.category] || 'allow';
        });
        return out;
    }

    function actionBadge(action) {
        const map = {
            allow: ['fa-check', 'papp-act--allow', tr.allow],
            monitor: ['fa-eye', 'papp-act--monitor', tr.monitor],
            block: ['fa-ban', 'papp-act--block', tr.block],
            reset: ['fa-times-circle', 'papp-act--block', tr.reset]
        };
        const m = map[action] || map.allow;
        return el('span', {class: ['papp-act', m[1]]}, [icon(m[0]), el('span', {text: ' ' + m[2]})]);
    }

    function riskBar(risk) {
        const level = Number(risk) || 0;
        const cells = [];
        for (let i = 1; i <= 5; i++) {
            cells.push(el('span', {class: ['papp-risk-cell', i <= level ? 'is-on papp-risk--' + RISK_CLASS[level] : '']}));
        }
        return el('span', {class: 'papp-risk', title: (tr.risks || {})[level] || String(level)}, [
            el('span', {class: 'papp-risk-cells'}, cells),
            el('span', {class: 'papp-risk-label', text: (tr.risks || {})[level] || ''})
        ]);
    }

    function stars(pop) {
        const n = Number(pop) || 0;
        const out = [];
        for (let i = 1; i <= 5; i++) {
            out.push(icon(i <= n ? 'fa-star' : 'fa-star-o'));
        }
        return el('span', {class: 'papp-stars', title: fmt(tr.popularityN, {n: n})}, out);
    }

    function tag(text, kind) {
        return el('span', {class: ['papp-tag', kind ? 'papp-tag--' + kind : '']}, el('span', {text: text}));
    }

    const techLabel = (t) => (catalog.technologies || {})[t] || t;
    const behaviorLabel = (b) => (catalog.behaviors || {})[b] || b;
    const catName = (id) => (catById[id] ? catById[id].name : id);

    /* ---------------------------------------------------------------------------------------- */
    /* widget: categories                                                                        */
    /* ---------------------------------------------------------------------------------------- */

    OSP.widgets.appcategories = function (field, fs) {
        const counts = {};
        catalog.apps.forEach((a) => { counts[a.category] = (counts[a.category] || 0) + 1; });
        const table = OSP.Categories.create({
            id: fs.inputId(field),
            catalog: {
                groups: [{id: 'all', label: tr.allCategories}],
                categories: catalog.categories.map((c) => ({id: c.id, label: c.name, group: 'all', description: c.description}))
                    .sort((a, b) => a.label.localeCompare(b.label))
            },
            actions: ACTIONS,
            labels: {
                name: tr.category, action: tr.action, selected: OSP.i18n.selected || '%s selected', allow: tr.allow,
                monitor: tr.monitor, block: tr.block, reset: tr.reset, search: tr.searchCategories,
                noMatches: OSP.i18n.noMatches, groupMenu: tr.setAll, groupMenuShort: tr.action
            },
            columns: [{
                title: tr.applications, className: 'papp-col-num',
                render: (c) => el('a', {href: '/ui/policy_appcontrol/signatures#category=' + encodeURIComponent(c.id),
                    target: '_blank', rel: 'noopener', text: number(counts[c.id] || 0), title: tr.viewSignatures}),
                text: (c) => String(counts[c.id] || 0)
            }],
            search: true,
            summary: true,
            groupMenu: true,
            className: 'papp-cat',
            onChange: () => fs.changed(field.id)
        });
        table.setLabels({reset: {label: tr.reset, icon: 'fa-times-circle'}});
        return {
            node: table.node,
            focusNode: table.focusNode,
            get: function () {
                const v = table.get();
                const out = {};
                ['monitor', 'block', 'reset'].forEach((a) => (v[a] || []).forEach((id) => { out[id] = a; }));
                return pairsToString(out);
            },
            set: function (raw) {
                const pairs = parsePairs(raw);
                const v = {monitor: [], block: [], reset: []};
                Object.keys(pairs).forEach((id) => { if (v[pairs[id]] && catById[id]) { v[pairs[id]].push(id); } });
                table.set(v);
            },
            pairs: function () {
                return parsePairs(this.get());
            },
            setOptions: () => {},
            setDisabled: table.setDisabled
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* application picker                                                                        */
    /* ---------------------------------------------------------------------------------------- */

    function openAppPicker(current, onAdd) {
        const query = el('input', {type: 'search', class: 'form-control papp-search', placeholder: tr.searchApps, autocomplete: 'off'});
        const cat = el('select', {'data-osp-dropdown': 'search', class: 'form-control papp-select'}, [el('option', {value: '', text: tr.allCategories})].concat(
            catalog.categories.map((c) => el('option', {value: c.id, text: c.name}))));
        const body = el('tbody');
        const info = el('div', {class: 'papp-count'});
        const chosen = {};
        let action = 'block';
        const actSel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control papp-select', on: {change: function () { action = this.value; }}},
            ACTIONS.map((a) => el('option', {value: a, selected: a === action, text: tr[a]})));
        function run() {
            clear(body);
            const q = query.value.trim().toLowerCase();
            const rows = catalog.apps.filter((a) => (!cat.value || a.category === cat.value) &&
                (!q || (a.name + ' ' + a.id + ' ' + a.vendor + ' ' + (a.domains || []).join(' ')).toLowerCase().indexOf(q) !== -1));
            rows.slice(0, 300).forEach(function (a) {
                const box = el('input', {type: 'checkbox', checked: !!chosen[a.id], 'aria-label': a.name, on: {change: function () {
                    if (this.checked) {
                        chosen[a.id] = true;
                    } else {
                        delete chosen[a.id];
                    }
                    paintInfo();
                }}});
                body.appendChild(el('tr', {class: current[a.id] ? 'papp-has-override' : ''}, [
                    el('td', {class: 'papp-check'}, box),
                    el('td', {}, [el('div', {text: a.name}), el('div', {class: 'papp-sub', text: a.vendor})]),
                    el('td', {text: catName(a.category)}),
                    el('td', {}, riskBar(a.risk)),
                    el('td', {}, current[a.id] ? actionBadge(current[a.id]) : null)
                ]));
            });
            info.dataset.total = String(rows.length);
            paintInfo();
        }
        function paintInfo() {
            info.textContent = fmt(tr.appsFound, {n: number(info.dataset.total || 0), s: number(Object.keys(chosen).length)});
        }
        query.addEventListener('input', run);
        cat.addEventListener('change', run);
        const add = el('button', {type: 'button', class: 'btn btn-primary'}, el('span', {text: tr.addSelected}));
        const cancel = el('button', {type: 'button', class: 'btn btn-default'}, el('span', {text: OSP.i18n.cancel || 'Cancel'}));
        const layer = OSP.Slideout.open({
            title: tr.addApplications, body: el('div', {class: 'papp-pick'}, [
                el('div', {class: 'papp-tools'}, [query, cat]),
                el('div', {class: 'papp-scroll'}, el('table', {class: 'papp-table'}, [
                    el('thead', {}, el('tr', {}, [el('th'), el('th', {text: tr.name}), el('th', {text: tr.category}),
                        el('th', {text: tr.risk}), el('th', {text: tr.override})])),
                    body
                ])),
                info,
                el('div', {class: 'papp-pick-action'}, [el('label', {text: tr.action}), actSel])
            ]), size: 'wide', footer: [add, cancel], initialFocus: query
        });
        add.addEventListener('click', () => { layer.close(); onAdd(Object.keys(chosen), action); });
        cancel.addEventListener('click', () => layer.close());
        run();
    }

    /* ---------------------------------------------------------------------------------------- */
    /* widget: application overrides                                                             */
    /* ---------------------------------------------------------------------------------------- */

    OSP.widgets.appoverrides = function (field, fs) {
        let items = {};
        const body = el('tbody');
        const node = el('div', {class: 'papp-grid', id: fs.inputId(field)}, [
            el('div', {class: 'papp-grid-tools'}, [
                el('span', {class: 'papp-grid-title', text: tr.appOverrides}),
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => openAppPicker(items, function (ids, action) {
                    ids.forEach((id) => { items[id] = action; });
                    changed();
                })}}, [icon('fa-plus'), el('span', {text: ' ' + tr.addApplications})])
            ]),
            el('table', {class: 'papp-grid-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: tr.application}), el('th', {text: tr.category}), el('th', {text: tr.risk}),
                    el('th', {class: 'papp-col-action', text: tr.action}), el('th', {class: 'papp-col-del'})
                ])),
                body
            ])
        ]);
        function changed() {
            paint();
            fs.changed(field.id);
        }
        function paint() {
            clear(body);
            const ids = Object.keys(items).sort((a, b) => String((appById[a] || {}).name || a).localeCompare(String((appById[b] || {}).name || b)));
            if (!ids.length) {
                body.appendChild(el('tr', {}, el('td', {colspan: 5, class: 'ospl-muted papp-empty', text: tr.noOverrides})));
            }
            ids.forEach(function (id) {
                const app = appById[id] || {name: id, category: '', risk: 0};
                const sel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control input-sm papp-select', 'aria-label': tr.action, on: {change: function () {
                    items[id] = this.value;
                    changed();
                }}}, ACTIONS.map((a) => el('option', {value: a, selected: a === items[id], text: tr[a]})));
                body.appendChild(el('tr', {}, [
                    el('td', {}, [el('span', {text: app.name}), appById[id] ? null : el('span', {class: 'papp-sub', text: ' ' + tr.unknownApp})]),
                    el('td', {text: catName(app.category)}),
                    el('td', {}, riskBar(app.risk)),
                    el('td', {class: 'papp-col-action'}, sel),
                    el('td', {class: 'papp-col-del'}, el('button', {type: 'button', class: 'btn btn-default btn-xs', title: OSP.i18n.remove || 'Remove',
                        'aria-label': (OSP.i18n.remove || 'Remove') + ': ' + app.name, on: {click: () => { delete items[id]; changed(); }}}, icon('fa-times')))
                ]));
            });
        }
        paint();
        return {
            node: node,
            focusNode: node.querySelector('button'),
            get: () => pairsToString(items),
            set: (v) => { items = parsePairs(v); paint(); },
            pairs: () => items,
            setOptions: () => {},
            setDisabled: () => {}
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* widget: filter overrides                                                                  */
    /* ---------------------------------------------------------------------------------------- */

    function openFilterEditor(initial, onDone) {
        const value = initial ? JSON.parse(JSON.stringify(initial)) :
            {risk: [], popularity: [], technology: [], behavior: [], vendor: [], action: 'block'};
        const count = el('div', {class: 'papp-count'});
        function checks(key, options) {
            return el('div', {class: 'papp-checks'}, options.map((o) => el('label', {class: 'papp-check-item'}, [
                el('input', {type: 'checkbox', checked: value[key].indexOf(o.value) !== -1, on: {change: function () {
                    value[key] = value[key].filter((x) => x !== o.value);
                    if (this.checked) {
                        value[key].push(o.value);
                    }
                    paintCount();
                }}}),
                o.node || el('span', {text: o.label})
            ])));
        }
        const vendors = Array.from(new Set(catalog.apps.map((a) => a.vendor).filter(Boolean))).sort((a, b) => a.localeCompare(b));
        const vendorSel = el('select', {class: 'form-control papp-select', multiple: true, size: 6, on: {change: function () {
            value.vendor = Array.from(this.selectedOptions).map((o) => o.value);
            paintCount();
        }}}, vendors.map((v) => el('option', {value: v, text: v, selected: value.vendor.indexOf(v) !== -1})));
        const actSel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control papp-select', on: {change: function () { value.action = this.value; }}},
            ACTIONS.map((a) => el('option', {value: a, selected: a === value.action, text: tr[a]})));
        function paintCount() {
            const f = parseFilters([value])[0];
            const any = value.risk.length || value.popularity.length || value.technology.length || value.behavior.length || value.vendor.length;
            count.textContent = any ? fmt(tr.filterMatches, {n: number(catalog.apps.filter((a) => filterMatches(f, a)).length)}) : tr.filterEmpty;
            save.disabled = !any;
        }
        const save = el('button', {type: 'button', class: 'btn btn-primary'}, el('span', {text: OSP.i18n.save || 'OK'}));
        const cancel = el('button', {type: 'button', class: 'btn btn-default'}, el('span', {text: OSP.i18n.cancel || 'Cancel'}));
        const section = (title, content) => el('div', {class: 'papp-flt-section'}, [el('h4', {text: title}), content]);
        const layer = OSP.Slideout.open({
            title: initial ? tr.editFilter : tr.newFilter,
            body: el('div', {class: 'papp-flt'}, [
                section(tr.risk, checks('risk', [5, 4, 3, 2, 1].map((n) => ({value: n, node: riskBar(n)})))),
                section(tr.popularity, checks('popularity', [5, 4, 3, 2, 1].map((n) => ({value: n, node: stars(n)})))),
                section(tr.technology, checks('technology', Object.keys(catalog.technologies || {}).map((t) => ({value: t, label: techLabel(t)})))),
                section(tr.behavior, checks('behavior', Object.keys(catalog.behaviors || {}).map((b) => ({value: b, label: behaviorLabel(b)})))),
                section(tr.vendor, vendorSel),
                count,
                el('div', {class: 'papp-pick-action'}, [el('label', {text: tr.action}), actSel])
            ]),
            footer: [save, cancel]
        });
        save.addEventListener('click', () => { layer.close(); onDone(parseFilters([value])[0]); });
        cancel.addEventListener('click', () => layer.close());
        paintCount();
    }

    function filterSummary(f) {
        const parts = [];
        if (f.risk.length) {
            parts.push(tr.risk + ': ' + f.risk.map((n) => (tr.risks || {})[n] || n).join(', '));
        }
        if (f.popularity.length) {
            parts.push(tr.popularity + ': ' + f.popularity.join(', '));
        }
        if (f.technology.length) {
            parts.push(tr.technology + ': ' + f.technology.map(techLabel).join(', '));
        }
        if (f.behavior.length) {
            parts.push(tr.behavior + ': ' + f.behavior.map(behaviorLabel).join(', '));
        }
        if (f.vendor.length) {
            parts.push(tr.vendor + ': ' + f.vendor.join(', '));
        }
        return parts;
    }

    OSP.widgets.appfilters = function (field, fs) {
        let filters = [];
        const body = el('tbody');
        const node = el('div', {class: 'papp-grid', id: fs.inputId(field)}, [
            el('div', {class: 'papp-grid-tools'}, [
                el('span', {class: 'papp-grid-title', text: tr.filterOverrides}),
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => openFilterEditor(null, function (f) {
                    filters.push(f);
                    changed();
                })}}, [icon('fa-plus'), el('span', {text: ' ' + tr.addFilter})])
            ]),
            el('table', {class: 'papp-grid-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {class: 'papp-col-order', text: '#'}), el('th', {text: tr.details}),
                    el('th', {class: 'papp-col-num', text: tr.applications}),
                    el('th', {class: 'papp-col-action', text: tr.action}), el('th', {class: 'papp-col-del'})
                ])),
                body
            ])
        ]);
        function changed() {
            paint();
            fs.changed(field.id);
        }
        function paint() {
            clear(body);
            if (!filters.length) {
                body.appendChild(el('tr', {}, el('td', {colspan: 5, class: 'ospl-muted papp-empty', text: tr.noFilters})));
            }
            filters.forEach(function (f, idx) {
                const n = catalog.apps.filter((a) => filterMatches(f, a)).length;
                body.appendChild(el('tr', {class: 'papp-grid-row', tabIndex: 0, title: OSP.i18n.edit || 'Edit', on: {
                    dblclick: () => openFilterEditor(f, (nf) => { filters[idx] = nf; changed(); }),
                    keydown: (e) => {
                        if (e.key === 'Enter') {
                            e.preventDefault();
                            e.stopPropagation();
                            openFilterEditor(f, (nf) => { filters[idx] = nf; changed(); });
                        }
                    }
                }}, [
                    el('td', {class: 'papp-col-order', text: String(idx + 1)}),
                    el('td', {}, el('div', {class: 'papp-chips'}, filterSummary(f).map((p) => tag(p, 'flt')))),
                    el('td', {class: 'papp-col-num', text: number(n)}),
                    el('td', {class: 'papp-col-action'}, actionBadge(f.action)),
                    el('td', {class: 'papp-col-del'}, [
                        el('button', {type: 'button', class: 'btn btn-default btn-xs', title: OSP.i18n.edit || 'Edit',
                            on: {click: () => openFilterEditor(f, (nf) => { filters[idx] = nf; changed(); })}}, icon('fa-pencil')),
                        el('button', {type: 'button', class: 'btn btn-default btn-xs', title: OSP.i18n.remove || 'Remove',
                            on: {click: () => { filters.splice(idx, 1); changed(); }}}, icon('fa-times'))
                    ])
                ]));
            });
        }
        paint();
        return {
            node: node,
            focusNode: node.querySelector('button'),
            get: () => JSON.stringify(filters),
            set: (v) => { filters = parseFilters(v); paint(); },
            filters: () => filters,
            setOptions: () => {},
            setDisabled: () => {}
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* profile list and editor                                                                   */
    /* ---------------------------------------------------------------------------------------- */

    function stateBadge(state) {
        const map = {running: 'papp-state--ok', starting: 'papp-state--wait', stopped: 'papp-state--off'};
        return el('span', {class: ['papp-state', map[state] || 'papp-state--err'], text: (tr.states || {})[state] || state});
    }

    function instanceCell(list) {
        if (!list || !list.length) {
            return el('span', {class: 'ospl-muted', text: tr.notInUse});
        }
        return el('div', {class: 'ospo-lines'}, list.map((i) => el('div', {class: 'ospo-line'}, [
            stateBadge(i.state), el('span', {class: 'ospl-muted', text: ' ' + fmt(tr.port, {p: i.port})})
        ])));
    }

    function buildList() {
        const O = OSP.Objects;
        const L = OSP.List;
        const autoApply = OSP.AutoApply.attach('#papp_lists', {retryUrl: API + 'service/reconfigure', flashKey: FLASH});
        /* where used (shared index): count from the search rows, click opens the panel */
        const appRefs = OSP.Refs.tracker('appcontrol', (r) => r.uuid, (r) => String(r.name), (r) => (r.references || []).length);
        const list = new O.List('#papp_profile_list', {
            id: 'policy_appcontrol_profile',
            load: () => L.api.search(API + 'profiles/search_profile').then((rows) => (rows || []).sort((a, b) =>
                String(a.name).localeCompare(String(b.name), undefined, {sensitivity: 'base'}))),
            columns: [
                {
                    id: 'name', title: tr.name, minWidth: 170, grow: 1, fixed: true,
                    render: (r) => el('span', {class: 'papp-name'}, [tag('APP', 'app'), el('span', {text: String(r.name)})]),
                    text: (r) => String(r.name)
                },
                {
                    id: 'categories', title: tr.categories, minWidth: 200, grow: 1.4, priority: 1,
                    render: function (r) {
                        const s = r.category_summary || {};
                        const items = ['block', 'reset', 'monitor'].filter((a) => s[a]).map((a) => fmt(tr.nCategoriesAction, {n: s[a], a: tr[a]}));
                        if (Number(r.override_count)) {
                            items.push(fmt(tr.nOverrides, {n: r.override_count}));
                        }
                        if (Number(r.filter_count)) {
                            items.push(fmt(tr.nFilters, {n: r.filter_count}));
                        }
                        return O.lines(items.length ? items : [tr.allAllowed], 4);
                    },
                    text: (r) => JSON.stringify(r.category_summary || {})
                },
                {
                    id: 'options', title: tr.options, minWidth: 170, grow: 1, priority: 3,
                    render: (r) => O.lines([
                        r.quic === 'block' ? tr.quicBlocked : tr.quicAllowed,
                        String(r.default_ports) === '1' ? tr.portsEnforced : null
                    ].filter(Boolean), 3),
                    text: (r) => String(r.quic)
                },
                {
                    id: 'status', title: tr.status, minWidth: 150, grow: 0.8, priority: 2,
                    render: (r) => instanceCell(r.instances), text: (r) => (r.instances || []).map((i) => i.state).join(' ')
                },
                {id: 'description', title: tr.comments, minWidth: 160, grow: 1.6, priority: 3, text: (r) => L.plainText(r.description || '')},
                appRefs.column({title: tr.ref})
            ],
            isDisabled: () => false,
            label: (r) => String(r.name),
            removeBlocked: appRefs.removeBlocked,
            onRemoveBlocked: appRefs.onRemoveBlocked,
            actions: {
                create: () => O.go('new', ''),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.afterSave(L.api.sequential(rows, (row) => L.api.post(API + 'profiles/del_profile/' + encodeURIComponent(row.uuid))))
            },
            empty: {text: tr.emptyProfiles, createLabel: tr.createProfile}
        });
        list.reload();
    }

    function buildEditor(rt, cfg) {
        const O = OSP.Objects;
        const summary = el('div', {class: 'osp-aside-block'});
        function paintSummary(f) {
            clear(summary);
            const w = f.fieldset.widgets;
            if (!w.categories || !w.overrides || !w.filters) {
                return;
            }
            const actions = resolveActions(w.categories.pairs(), w.overrides.pairs(), w.filters.filters());
            const n = {allow: 0, monitor: 0, block: 0, reset: 0};
            Object.keys(actions).forEach((id) => { n[actions[id]] += 1; });
            summary.appendChild(el('h4', {class: 'osp-aside-title', text: tr.summary}));
            ['block', 'reset', 'monitor', 'allow'].forEach(function (a) {
                summary.appendChild(el('div', {class: 'papp-aside-row'}, [actionBadge(a), el('span', {class: 'papp-aside-num', text: number(n[a])})]));
            });
            summary.appendChild(el('p', {class: 'papp-aside-text ospl-muted', text: fmt(tr.catalogueVersion, {v: catalog.version || '-', n: number(catalog.apps.length)})}));
        }
        const yesno = {fromModel: (v) => (String(v) === '1' ? '1' : '0')};
        const form = new OSP.Form('#papp_editor', {
            modelKey: 'profile',
            getUrl: API + 'profiles/get_profile/',
            addUrl: API + 'profiles/add_profile',
            setUrl: API + 'profiles/set_profile/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            formXml: cfg.formProfile,
            returnUrl: window.location.pathname,
            onSaved: (data, f) => OSP.AutoApply.run(API + 'service/reconfigure').then((result) => {
                OSP.AutoApply.flash(FLASH, result);
                f.leave();
            }),
            title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            sections: [
                {id: 'general', title: '', fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 35},
                    {id: 'description', type: 'text', maxlength: 255}
                ]},
                {id: 'cats', title: tr.sectionCategories, fields: [
                    {id: 'categories', type: 'appcategories', noLabel: true, className: 'ospc-row-wide'}
                ]},
                {id: 'overrides', title: tr.sectionOverrides, fields: [
                    {id: 'overrides', type: 'appoverrides', noLabel: true, className: 'ospc-row-wide'},
                    {id: 'filters', type: 'appfilters', noLabel: true, className: 'ospc-row-wide'}
                ]},
                {id: 'options', title: tr.sectionOptions, fields: [
                    Object.assign({id: 'default_ports', type: 'switch'}, yesno),
                    Object.assign({id: 'allow_dns', type: 'switch'}, yesno),
                    {id: 'quic', type: 'toggle', variants: {allow: 'neutral', block: 'deny'}},
                    {id: 'replacemsg', type: 'static', label: tr.replacemsg, text: tr.replacemsgText, _local: true},
                    Object.assign({id: 'log_allowed', type: 'switch'}, yesno)
                ]}
            ],
            onChange: (id, value, f) => paintSummary(f),
            onLoaded: function (f) {
                if (f.isNew && !f.clone) {
                    /* like the reference default profile: monitor everything, block the risky categories */
                    const w = f.fieldset.widgets.categories;
                    if (w && !w.get()) {
                        w.set('p2p:block,proxy:block');
                    }
                }
                paintSummary(f);
            },
            aside: function (f, node) {
                O.infoAside(f, node, {
                    apiUrl: (frm) => (frm.isNew ? API + 'profiles/add_profile' : API + 'profiles/set_profile/' + frm.uuid),
                    blocks: [
                        summary,
                        el('div', {class: 'osp-aside-block'}, [
                            el('h4', {class: 'osp-aside-title', text: tr.aboutHow}),
                            el('p', {class: 'papp-aside-text', text: tr.aboutText}),
                            el('p', {class: 'papp-aside-text ospl-muted', text: tr.aboutLimits}),
                            el('a', {href: '/ui/policy_appcontrol/signatures', target: '_blank', rel: 'noopener', text: tr.viewSignatures})
                        ]),
                        f.isNew ? null : OSP.Refs.block('appcontrol', f.uuid)
                    ]
                });
                return true;
            }
        });
        form.load();
    }

    /* ---------------------------------------------------------------------------------------- */
    /* Application Signatures                                                                    */
    /* ---------------------------------------------------------------------------------------- */

    function donut(title, rows, total, onPick) {
        const colors = ['#4c9a4c', '#f0a30a', '#a66bbe', '#e8615a', '#2d73b9', '#3aa6a0', '#c47c3a', '#7a8b99', '#d45d9b', '#8fb339'];
        const svgNS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(svgNS, 'svg');
        svg.setAttribute('viewBox', '0 0 120 120');
        svg.setAttribute('class', 'papp-donut-svg');
        svg.setAttribute('aria-hidden', 'true');
        let offset = 0;
        const r = 48;
        const c = 2 * Math.PI * r;
        rows.forEach(function (row, i) {
            const part = total ? row.n / total : 0;
            const circle = document.createElementNS(svgNS, 'circle');
            circle.setAttribute('cx', '60');
            circle.setAttribute('cy', '60');
            circle.setAttribute('r', String(r));
            circle.setAttribute('fill', 'none');
            circle.setAttribute('stroke', row.color || colors[i % colors.length]);
            circle.setAttribute('stroke-width', '18');
            circle.setAttribute('stroke-dasharray', (part * c) + ' ' + c);
            circle.setAttribute('stroke-dashoffset', String(-offset * c));
            circle.setAttribute('transform', 'rotate(-90 60 60)');
            svg.appendChild(circle);
            offset += part;
        });
        const center = el('div', {class: 'papp-donut-center'}, [el('strong', {text: number(total)}), el('span', {text: tr.total})]);
        const legend = el('ul', {class: 'papp-legend'}, rows.slice(0, 6).map((row, i) => el('li', {}, el('button', {
            type: 'button', class: 'papp-legend-item', on: {click: () => onPick(row.id)}
        }, [
            (function () {
                const dot = el('span', {class: 'papp-legend-dot'});
                dot.style.background = row.color || colors[i % colors.length];
                return dot;
            })(),
            el('span', {class: 'papp-legend-label', text: row.label}),
            el('span', {class: 'papp-legend-num', text: number(row.n)})
        ]))));
        return el('div', {class: 'papp-donut'}, [
            el('div', {class: 'papp-donut-chart'}, [svg, center]),
            el('div', {class: 'papp-donut-side'}, [el('h4', {text: title}), legend])
        ]);
    }

    function buildSignatures() {
        const root = document.getElementById('papp_signatures');
        const state = {q: '', category: '', technology: '', risk: '', sort: 'name', dir: 1};
        const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
        state.category = hash.get('category') || '';
        const query = el('input', {type: 'search', class: 'form-control papp-search', placeholder: tr.searchApps, autocomplete: 'off',
            'aria-label': tr.searchApps, on: {input: function () { state.q = this.value.trim().toLowerCase(); paint(); }}});
        const filterBar = el('div', {class: 'papp-filterbar'});
        const body = el('tbody');
        const countNode = el('div', {class: 'papp-total'});
        const charts = el('div', {class: 'papp-charts'});
        const cols = [
            {id: 'name', title: tr.name}, {id: 'category', title: tr.category}, {id: 'technology', title: tr.technology},
            {id: 'popularity', title: tr.popularity}, {id: 'risk', title: tr.risk}
        ];
        const head = el('tr', {}, cols.map((c) => el('th', {}, el('button', {type: 'button', class: 'papp-sort', on: {click: function () {
            state.dir = state.sort === c.id ? -state.dir : (c.id === 'popularity' || c.id === 'risk' ? -1 : 1);
            state.sort = c.id;
            paint();
        }}}, [el('span', {text: c.title}), icon('fa-sort')]))));
        const details = el('div', {class: 'papp-details', hidden: true});

        function pick(key, value) {
            state[key] = state[key] === value ? '' : value;
            paint();
        }

        function rows() {
            return catalog.apps.filter((a) => (!state.category || a.category === state.category) &&
                (!state.technology || (a.technology || []).indexOf(state.technology) !== -1) &&
                (!state.risk || String(a.risk) === String(state.risk)) &&
                (!state.q || (a.name + ' ' + a.vendor + ' ' + catName(a.category) + ' ' + (a.domains || []).join(' ')).toLowerCase().indexOf(state.q) !== -1));
        }

        function paintCharts(list) {
            clear(charts);
            const byCat = {};
            const byTech = {};
            const byRisk = {};
            list.forEach(function (a) {
                byCat[a.category] = (byCat[a.category] || 0) + 1;
                (a.technology || []).forEach((t) => { byTech[t] = (byTech[t] || 0) + 1; });
                byRisk[a.risk] = (byRisk[a.risk] || 0) + 1;
            });
            const sorted = (obj, label) => Object.keys(obj).map((k) => ({id: k, label: label(k), n: obj[k]})).sort((a, b) => b.n - a.n);
            const riskColors = {5: '#2d73b9', 4: '#e8615a', 3: '#4c9a4c', 2: '#f0a30a', 1: '#a66bbe'};
            charts.appendChild(donut(tr.category, sorted(byCat, catName), list.length, (id) => pick('category', id)));
            const tech = sorted(byTech, techLabel);
            charts.appendChild(donut(tr.technology, tech, tech.reduce((s, r) => s + r.n, 0), (id) => pick('technology', id)));
            charts.appendChild(donut(tr.risk, sorted(byRisk, (k) => (tr.risks || {})[k] || k).map((r) => Object.assign(r, {color: riskColors[r.id]})),
                list.length, (id) => pick('risk', id)));
        }

        function showDetails(a) {
            clear(details);
            details.hidden = false;
            const dl = el('dl', {class: 'papp-dl'});
            const add = (k, v) => { if (v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)) { dl.appendChild(el('dt', {text: k})); dl.appendChild(el('dd', {}, typeof v === 'string' ? el('span', {text: v}) : v)); } };
            add(tr.category, catName(a.category));
            add(tr.vendor, a.vendor);
            add(tr.technology, (a.technology || []).map(techLabel).join(', '));
            add(tr.behavior, (a.behavior || []).map(behaviorLabel).join(', '));
            add(tr.risk, riskBar(a.risk));
            add(tr.popularity, stars(a.popularity));
            add(tr.defaultPorts, (a.ports || []).join(', '));
            add(tr.serverNames, (a.domains || []).map((d) => d.charAt(0) === '=' ? d.slice(1) + ' ' + tr.exactOnly : d).join(', '));
            add(tr.protocols, (a.protocols || []).join(', '));
            add(tr.signatures, a.signatures ? number(a.signatures) : '');
            add(tr.addresses, (a.isdb || []).join(', '));
            add(tr.notes, a.description);
            details.appendChild(el('div', {class: 'papp-details-head'}, [
                el('h3', {text: a.name}),
                el('button', {type: 'button', class: 'btn btn-default btn-xs', 'aria-label': OSP.i18n.close || 'Close',
                    on: {click: () => { details.hidden = true; }}}, icon('fa-times'))
            ]));
            details.appendChild(dl);
        }

        function paint() {
            const list = rows();
            paintCharts(list);
            clear(filterBar);
            [['category', catName], ['technology', techLabel], ['risk', (k) => (tr.risks || {})[k] || k]].forEach(function (f) {
                if (state[f[0]]) {
                    filterBar.appendChild(el('button', {type: 'button', class: 'papp-filter-chip', on: {click: () => pick(f[0], state[f[0]])}},
                        [el('span', {text: tr[f[0]] + ': ' + f[1](state[f[0]])}), icon('fa-times')]));
                }
            });
            const key = {
                name: (a) => a.name.toLowerCase(), category: (a) => catName(a.category).toLowerCase(),
                technology: (a) => (a.technology || []).map(techLabel).join(','), popularity: (a) => Number(a.popularity),
                risk: (a) => Number(a.risk)
            }[state.sort];
            list.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : a.name.localeCompare(b.name)) * state.dir);
            clear(body);
            list.forEach(function (a) {
                body.appendChild(el('tr', {tabIndex: 0, on: {click: () => showDetails(a), keydown: (e) => { if (e.key === 'Enter') { showDetails(a); } }}}, [
                    el('td', {}, [el('div', {text: a.name}), el('div', {class: 'papp-sub', text: a.vendor})]),
                    el('td', {text: catName(a.category)}),
                    el('td', {text: (a.technology || []).map(techLabel).join(', ')}),
                    el('td', {}, stars(a.popularity)),
                    el('td', {}, riskBar(a.risk))
                ]));
            });
            countNode.textContent = fmt(tr.nApps, {n: number(list.length)});
        }

        root.appendChild(el('div', {class: 'papp-sig'}, [
            charts,
            el('div', {class: 'papp-sig-tools'}, [query, filterBar, countNode]),
            el('div', {class: 'papp-sig-main'}, [
                el('div', {class: 'papp-sig-scroll'}, el('table', {class: 'papp-sig-table'}, [el('thead', {}, head), body])),
                details
            ]),
            el('p', {class: 'papp-sources ospl-muted', text: fmt(tr.catalogueVersion, {v: catalog.version || '-', n: number(catalog.apps.length)}) +
                ' · ' + (catalog.origin === 'update' ? tr.originUpdate : tr.originBundled) + ' · ' + tr.sourcesText})
        ]));
        paint();
    }

    window.PolicyAppControl = {
        init: function (cfg) {
            tr = decodeTree(Object.assign({}, cfg.tr));
            OSP.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
            getJson(API + 'catalogue/get').then(function (data) {
                catalog = data || catalog;
                catalog.apps = catalog.apps || [];
                appById = {};
                catById = {};
                catalog.apps.forEach((a) => { appById[a.id] = a; });
                (catalog.categories || []).forEach((c) => { catById[c.id] = c; });
                if (cfg.page === 'signatures') {
                    buildSignatures();
                    return;
                }
                const O = OSP.Objects;
                const rt = O.watchRoute(() => {});
                O.page('#papp_page');
                const listNode = document.getElementById('papp_lists');
                const editorNode = document.getElementById('papp_editor');
                if (rt.mode === 'list') {
                    editorNode.hidden = true;
                    buildList();
                } else {
                    listNode.hidden = true;
                    buildEditor(rt, cfg);
                }
            });
        }
    };
})(window, jQuery);
