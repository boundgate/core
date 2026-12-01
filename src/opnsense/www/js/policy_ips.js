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
 * Security Profiles > Intrusion Prevention (views/OPNsense/PolicyIps/ips.volt) and
 * Security Profiles > Certificate Inspection (certificate.volt).
 * Consumer of the shared os-policy components (ospolicy_form / _picker / _list / _objects.js); adds the
 * "ipsfilters" and "ipssignatures" widgets (the reference firewall's "IPS Signatures and Filters") through the widget registry.
 * All data enters the DOM as text nodes (OSPolicy.util.el).
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;

    const API = '/api/policy_ips/';
    const PENDING = 'ospolicy.pending.policy_ips';  /* "unapplied changes" flag of earlier versions */
    const FLASH = 'ospolicy.flash.policy_ips';
    const SEVERITIES = ['critical', 'major', 'minor', 'informational', 'unknown'];
    const ACTIONS = ['default', 'monitor', 'block', 'reset', 'disable'];
    /* severity bar: filled segments (reference firewall style) */
    const SEV_LEVEL = {critical: 5, major: 4, minor: 3, informational: 1, unknown: 0};
    /*
     * memory of one inspection instance by number of signatures, measured on the lab box (low memory profile):
     * 980 signatures 85 MB, 9,360 220 MB, 36,502 410 MB -> about 85 MB * (n / 980) ^ 0.44
     */
    const memoryEstimate = (rules) => Math.round(85 * Math.pow(Math.max(rules, 980) / 980, 0.44));

    let tr = {};
    let catalog = {categories: [], severities: SEVERITIES, actions: ACTIONS};
    let byId = {};

    /* API output is HTML escaped, the DOM only gets text nodes: decode once here */
    function getJson(url) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'GET', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? decodeTree(xhr.responseJSON) : null)});
        });
    }

    function postJson(url, data) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'POST', dataType: 'json', contentType: 'application/json', global: false,
                data: JSON.stringify(data || {}),
                complete: (xhr, status) => resolve(status === 'success' ? xhr.responseJSON : null)});
        });
    }

    function fmt(template, values) {
        return String(template).replace(/%([a-z])/g, (m, key) => (values[key] !== undefined ? String(values[key]) : m));
    }

    const number = (n) => Number(n || 0).toLocaleString();
    const mb = (kb) => Math.round(Number(kb || 0) / 1024).toLocaleString() + ' MB';
    const splitList = (value) => String(value || '').split(',').map((s) => s.trim()).filter(Boolean);

    function parseFilters(raw) {
        if (Array.isArray(raw)) {
            return raw;
        }
        try {
            const data = JSON.parse(raw || '[]');
            return Array.isArray(data) ? data.map((f) => ({
                categories: Array.isArray(f.categories) ? f.categories : [],
                severities: Array.isArray(f.severities) ? f.severities : [],
                action: ACTIONS.indexOf(f.action) !== -1 ? f.action : 'default'
            })) : [];
        } catch (e) {
            return [];
        }
    }

    function parseOverrides(raw) {
        return splitList(raw).map((item) => item.split(':')).filter((p) => p.length === 2 && /^\d+$/.test(p[0]))
            .map((p) => ({sid: p[0], action: ACTIONS.indexOf(p[1]) !== -1 ? p[1] : 'default'}));
    }

    /* signatures (enabled by default) a filter list selects, first match wins, per category and severity */
    function countSelected(filters, botnet) {
        let total = 0;
        (catalog.categories || []).forEach(function (cat) {
            SEVERITIES.forEach(function (sev) {
                const n = (cat.rules || {})[sev] || 0;
                if (!n) {
                    return;
                }
                let action = null;
                if (botnet && botnet !== 'disable' && cat.group === 'Botnet' && cat.id !== 'abuse.ch.sslblacklist') {
                    action = botnet;
                } else {
                    const hit = filters.find((f) => (!f.categories.length || f.categories.indexOf(cat.id) !== -1) &&
                        (!f.severities.length || f.severities.indexOf(sev) !== -1));
                    action = hit ? hit.action : null;
                }
                if (action && action !== 'disable') {
                    total += n;
                }
            });
        });
        return total;
    }

    function actionBadge(action) {
        const map = {
            block: ['fa-ban', 'pips-act--block', tr.actBlock],
            reset: ['fa-times-circle', 'pips-act--block', tr.actReset],
            monitor: ['fa-eye', 'pips-act--monitor', tr.actMonitor],
            disable: ['fa-check', 'pips-act--allow', tr.actAllow],
            allow: ['fa-check', 'pips-act--allow', tr.actAllow],
            default: ['fa-cog', 'pips-act--default', tr.actDefault]
        };
        const m = map[action] || map.default;
        return el('span', {class: ['pips-act', m[1]]}, [icon(m[0]), el('span', {text: ' ' + m[2]})]);
    }

    function severityBar(sev) {
        const level = SEV_LEVEL[sev] || 0;
        const cells = [];
        for (let i = 1; i <= 5; i++) {
            cells.push(el('span', {class: ['pips-sev-cell', i <= level ? 'is-on pips-sev--' + sev : '']}));
        }
        return el('span', {class: 'pips-sev', title: (tr.sev || {})[sev] || sev}, [
            el('span', {class: 'pips-sev-label', text: ((tr.sev || {})[sev] || sev)}),
            el('span', {class: 'pips-sev-cells'}, cells)
        ]);
    }

    function categoryTitle(id) {
        return byId[id] ? byId[id].title : id;
    }

    function tag(text, kind) {
        return el('span', {class: ['pips-tag', kind ? 'pips-tag--' + kind : '']}, el('span', {text: text}));
    }

    /* ---------------------------------------------------------------------------------------- */
    /* widget: signature filters                                                                 */
    /* ---------------------------------------------------------------------------------------- */

    function openFilterEditor(initial, onDone) {
        const value = {
            categories: (initial && initial.categories || []).slice(),
            severities: (initial && initial.severities || []).slice(),
            action: (initial && initial.action) || 'block'
        };
        const search = el('input', {type: 'search', class: 'form-control pips-search', placeholder: tr.searchCategories, autocomplete: 'off',
            on: {input: () => paintCats()}});
        const allCats = el('input', {type: 'checkbox', checked: value.categories.length === 0,
            on: {change: () => { value.categories = []; paintCats(); }}});
        const catBody = el('tbody');
        const sevBox = el('div', {class: 'pips-sev-pick'});
        const actBox = el('div', {class: 'osp-toggle pips-act-pick', role: 'radiogroup'});
        const count = el('div', {class: 'pips-count'});

        function paintCount() {
            count.textContent = fmt(tr.filterCount, {n: number(countSelected([value], null))});
        }

        function paintCats() {
            clear(catBody);
            const q = search.value.trim().toLowerCase();
            allCats.checked = value.categories.length === 0;
            const groups = {};
            (catalog.categories || []).filter((c) => !q || (c.title + ' ' + c.id + ' ' + c.source).toLowerCase().indexOf(q) !== -1)
                .forEach((c) => { (groups[c.group] = groups[c.group] || []).push(c); });
            Object.keys(groups).sort().forEach(function (group) {
                catBody.appendChild(el('tr', {class: 'pips-cat-group'}, el('td', {colspan: 4, text: (tr.groups || {})[group] || group})));
                groups[group].forEach(function (cat) {
                    const on = value.categories.indexOf(cat.id) !== -1;
                    const box = el('input', {type: 'checkbox', checked: on, 'aria-label': cat.title, on: {
                        click: (e) => e.stopPropagation(),
                        change: () => toggleCat(cat.id)
                    }});
                    catBody.appendChild(el('tr', {class: ['pips-cat-row', on ? 'is-on' : ''], on: {click: () => toggleCat(cat.id)}}, [
                        el('td', {class: 'pips-cat-check'}, box),
                        el('td', {}, [el('div', {text: cat.title}), el('div', {class: 'pips-cat-id', text: cat.id}),
                            cat.opt_in ? el('div', {class: 'pips-cat-optin', text: fmt(tr.optIn, {l: cat.licence})}) : null]),
                        el('td', {class: 'pips-cat-src', title: cat.licence, text: cat.source}),
                        el('td', {class: 'pips-num', text: number((cat.rules || {}).enabled)})
                    ]));
                });
            });
            paintCount();
        }

        function toggleCat(id) {
            const idx = value.categories.indexOf(id);
            if (idx === -1) {
                value.categories.push(id);
            } else {
                value.categories.splice(idx, 1);
            }
            paintCats();
        }

        function paintSev() {
            clear(sevBox);
            SEVERITIES.forEach(function (sev) {
                const on = value.severities.length === 0 || value.severities.indexOf(sev) !== -1;
                sevBox.appendChild(el('label', {class: ['pips-sev-opt', on ? 'is-on' : '']}, [
                    el('input', {type: 'checkbox', checked: on, on: {change: function () {
                        let list = value.severities.length ? value.severities.slice() : SEVERITIES.slice();
                        list = this.checked ? list.concat([sev]) : list.filter((s) => s !== sev);
                        list = SEVERITIES.filter((s) => list.indexOf(s) !== -1);
                        value.severities = list.length === SEVERITIES.length ? [] : list;
                        paintSev();
                        paintCount();
                    }}}),
                    severityBar(sev)
                ]));
            });
        }

        function paintAct() {
            clear(actBox);
            ['default', 'monitor', 'block', 'reset', 'disable'].forEach(function (a) {
                const variant = a === 'block' || a === 'reset' ? 'deny' : (a === 'disable' ? 'accept' : 'neutral');
                actBox.appendChild(el('button', {
                    type: 'button', class: ['osp-toggle-btn', 'osp-toggle-btn--' + variant, value.action === a ? 'is-active' : ''],
                    role: 'radio', 'aria-checked': value.action === a ? 'true' : 'false', title: (tr.actHelp || {})[a] || '',
                    on: {click: () => { value.action = a; paintAct(); paintCount(); }}
                }, el('span', {text: a === 'disable' ? tr.actAllow : tr['act' + a.charAt(0).toUpperCase() + a.slice(1)]})));
            });
        }

        const save = el('button', {type: 'button', class: 'btn btn-primary'}, el('span', {text: tr.ok}));
        const cancel = el('button', {type: 'button', class: 'btn btn-default'}, el('span', {text: OSP.i18n.cancel || 'Cancel'}));
        const body = el('div', {class: 'pips-filter-edit'}, [
            el('h4', {class: 'pips-sub', text: tr.severity}),
            sevBox,
            el('h4', {class: 'pips-sub', text: tr.action}),
            actBox,
            el('div', {class: 'pips-help', text: (tr.actHelp || {})[value.action] ? '' : ''}),
            el('h4', {class: 'pips-sub', text: tr.categories}),
            el('div', {class: 'pips-cat-tools'}, [
                el('label', {class: 'pips-all'}, [allCats, el('span', {text: ' ' + tr.allCategories})]),
                search
            ]),
            el('div', {class: 'pips-cat-scroll'}, el('table', {class: 'pips-cat-table'}, [
                el('thead', {}, el('tr', {}, [el('th'), el('th', {text: tr.category}), el('th', {text: tr.source}),
                    el('th', {class: 'pips-num', text: tr.signatures})])),
                catBody
            ])),
            count
        ]);
        const layer = OSP.Slideout.open({
            title: initial ? tr.editFilter : tr.addFilter, subtitle: tr.filterSubtitle, body: body, size: 'wide',
            footer: [save, cancel], initialFocus: search
        });
        save.addEventListener('click', () => { layer.close(); onDone(value); });
        cancel.addEventListener('click', () => layer.close());
        paintSev();
        paintAct();
        paintCats();
    }

    OSP.widgets.ipsfilters = function (field, fs) {
        let filters = [];
        let selected = -1;
        const body = el('tbody');
        const btnEdit = el('button', {type: 'button', class: 'btn btn-default btn-sm', disabled: true, on: {click: () => edit(selected)}},
            [icon('fa-pencil'), el('span', {text: ' ' + (OSP.i18n.edit || 'Edit')})]);
        const btnDel = el('button', {type: 'button', class: 'btn btn-default btn-sm', disabled: true, on: {click: () => remove(selected)}},
            [icon('fa-trash'), el('span', {text: ' ' + (OSP.i18n.delete || 'Delete')})]);
        const btnUp = el('button', {type: 'button', class: 'btn btn-default btn-sm', disabled: true, title: tr.moveUp, on: {click: () => move(-1)}},
            icon('fa-arrow-up'));
        const btnDown = el('button', {type: 'button', class: 'btn btn-default btn-sm', disabled: true, title: tr.moveDown, on: {click: () => move(1)}},
            icon('fa-arrow-down'));
        const node = el('div', {class: 'pips-grid', id: fs.inputId(field)}, [
            el('div', {class: 'pips-grid-tools'}, [
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => edit(-1)}},
                    [icon('fa-plus'), el('span', {text: ' ' + tr.createNew})]),
                btnEdit, btnDel, btnUp, btnDown
            ]),
            el('table', {class: 'pips-grid-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {class: 'pips-col-order', text: '#'}),
                    el('th', {text: tr.details}),
                    el('th', {class: 'pips-col-action', text: tr.action}),
                    el('th', {class: 'pips-num', text: tr.signatures})
                ])),
                body
            ])
        ]);

        function changed() {
            paint();
            fs.changed(field.id);
        }

        function edit(idx) {
            openFilterEditor(idx >= 0 ? filters[idx] : null, function (value) {
                if (idx >= 0) {
                    filters[idx] = value;
                } else {
                    filters.push(value);
                    selected = filters.length - 1;
                }
                changed();
            });
        }

        function remove(idx) {
            if (idx >= 0) {
                filters.splice(idx, 1);
                selected = -1;
                changed();
            }
        }

        function move(delta) {
            const to = selected + delta;
            if (selected < 0 || to < 0 || to >= filters.length) {
                return;
            }
            const item = filters.splice(selected, 1)[0];
            filters.splice(to, 0, item);
            selected = to;
            changed();
        }

        function paint() {
            clear(body);
            if (!filters.length) {
                body.appendChild(el('tr', {}, el('td', {colspan: 4, class: 'ospl-muted pips-empty', text: tr.noFilters})));
            }
            filters.forEach(function (f, idx) {
                const cats = f.categories.length ? f.categories.map(categoryTitle) : [tr.allCategories];
                const sevs = f.severities.length ? f.severities : [];
                const details = el('div', {class: 'pips-details'}, [
                    el('div', {class: 'pips-chips'}, cats.slice(0, 6).map((c) => tag(c, 'cat'))
                        .concat(cats.length > 6 ? [el('span', {class: 'ospl-muted', text: '+' + (cats.length - 6)})] : [])),
                    el('div', {class: 'pips-chips'}, sevs.length ? sevs.map(severityBar) : [el('span', {class: 'ospl-muted', text: tr.allSeverities})])
                ]);
                body.appendChild(el('tr', {
                    class: ['pips-grid-row', idx === selected ? 'is-selected' : ''], tabIndex: 0,
                    on: {
                        click: () => { selected = idx; paint(); },
                        dblclick: () => edit(idx),
                        keydown: (e) => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); edit(idx); } }
                    }
                }, [
                    el('td', {class: 'pips-col-order', text: String(idx + 1)}),
                    el('td', {}, details),
                    el('td', {class: 'pips-col-action'}, actionBadge(f.action)),
                    el('td', {class: 'pips-num', text: f.action === 'disable' ? '–' : number(countSelected(filters.slice(0, idx + 1), null) -
                        countSelected(filters.slice(0, idx), null))})
                ]));
            });
            btnEdit.disabled = btnDel.disabled = selected < 0;
            btnUp.disabled = selected <= 0;
            btnDown.disabled = selected < 0 || selected >= filters.length - 1;
        }

        paint();
        return {
            node: node,
            focusNode: node.querySelector('button'),
            get: () => JSON.stringify(filters),
            set: (v) => { filters = parseFilters(v); selected = -1; paint(); },
            setOptions: () => {},
            setDisabled: () => {},
            filters: () => filters
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* widget: individual signatures (sid:action)                                                */
    /* ---------------------------------------------------------------------------------------- */

    const sigInfo = {};

    function lookupSignatures(sids) {
        const missing = sids.filter((sid) => !sigInfo[sid]);
        if (!missing.length) {
            return Promise.resolve();
        }
        return getJson(API + 'ips/signatures?limit=500&query=' + encodeURIComponent(missing.join(' '))).then(function (data) {
            ((data && data.rows) || []).forEach((r) => { sigInfo[String(r.sid)] = r; });
            missing.forEach((sid) => { sigInfo[sid] = sigInfo[sid] || {sid: sid, msg: tr.unknownSignature, missing: true}; });
        });
    }

    function openSignaturePicker(onAdd) {
        const query = el('input', {type: 'search', class: 'form-control pips-search', placeholder: tr.searchSignatures, autocomplete: 'off'});
        const cat = el('select', {'data-osp-dropdown': 'search', class: 'form-control pips-select'}, [el('option', {value: 'all', text: tr.allCategories})].concat(
            (catalog.categories || []).map((c) => el('option', {value: c.id, text: c.title}))));
        const body = el('tbody');
        const info = el('div', {class: 'pips-count'});
        const chosen = {};
        let action = 'block';
        const actSel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control pips-select', on: {change: function () { action = this.value; }}},
            ['block', 'reset', 'monitor', 'default', 'disable'].map((a) => el('option', {value: a, selected: a === action,
                text: a === 'disable' ? tr.actAllow : tr['act' + a.charAt(0).toUpperCase() + a.slice(1)]})));
        let timer = null;
        function run() {
            info.textContent = '…';
            getJson(API + 'ips/signatures?limit=200&category=' + encodeURIComponent(cat.value) + '&query=' +
                encodeURIComponent(query.value.trim())).then(function (data) {
                clear(body);
                const rows = (data && data.rows) || [];
                rows.forEach(function (r) {
                    sigInfo[String(r.sid)] = r;
                    const box = el('input', {type: 'checkbox', checked: !!chosen[r.sid], on: {change: function () {
                        if (this.checked) {
                            chosen[r.sid] = true;
                        } else {
                            delete chosen[r.sid];
                        }
                    }}});
                    body.appendChild(el('tr', {}, [
                        el('td', {class: 'pips-cat-check'}, box),
                        el('td', {class: 'pips-mono', text: String(r.sid)}),
                        el('td', {}, [el('div', {text: r.msg}), el('div', {class: 'pips-cat-id', text: categoryTitle(r.category) +
                            (r.enabled ? '' : ' · ' + tr.disabledByDefault)})]),
                        el('td', {}, severityBar(r.severity))
                    ]));
                });
                info.textContent = fmt(tr.sigFound, {n: number((data && data.total) || 0), s: number(rows.length)});
            });
        }
        query.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(run, 350); });
        cat.addEventListener('change', run);
        const add = el('button', {type: 'button', class: 'btn btn-primary'}, el('span', {text: tr.addSelected}));
        const cancel = el('button', {type: 'button', class: 'btn btn-default'}, el('span', {text: OSP.i18n.cancel || 'Cancel'}));
        const layer = OSP.Slideout.open({
            title: tr.addSignatures, body: el('div', {class: 'pips-sig-pick'}, [
                el('div', {class: 'pips-cat-tools'}, [query, cat]),
                el('div', {class: 'pips-cat-scroll'}, el('table', {class: 'pips-cat-table'}, [
                    el('thead', {}, el('tr', {}, [el('th'), el('th', {text: 'ID'}), el('th', {text: tr.signature}), el('th', {text: tr.severity})])),
                    body
                ])),
                info,
                el('div', {class: 'pips-sig-action'}, [el('label', {text: tr.action}), actSel])
            ]), size: 'wide', footer: [add, cancel], initialFocus: query
        });
        add.addEventListener('click', () => { layer.close(); onAdd(Object.keys(chosen), action); });
        cancel.addEventListener('click', () => layer.close());
        run();
    }

    OSP.widgets.ipssignatures = function (field, fs) {
        let items = [];
        const body = el('tbody');
        const node = el('div', {class: 'pips-grid', id: fs.inputId(field)}, [
            el('div', {class: 'pips-grid-tools'}, [
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => openSignaturePicker(function (sids, action) {
                    sids.forEach(function (sid) {
                        const existing = items.find((i) => i.sid === sid);
                        if (existing) {
                            existing.action = action;
                        } else {
                            items.push({sid: sid, action: action});
                        }
                    });
                    changed();
                })}}, [icon('fa-plus'), el('span', {text: ' ' + tr.addSignatures})])
            ]),
            el('table', {class: 'pips-grid-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {class: 'pips-col-sid', text: 'ID'}), el('th', {text: tr.signature}), el('th', {text: tr.severity}),
                    el('th', {class: 'pips-col-action', text: tr.action}), el('th', {class: 'pips-col-del'})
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
            if (!items.length) {
                body.appendChild(el('tr', {}, el('td', {colspan: 5, class: 'ospl-muted pips-empty', text: tr.noSignatures})));
                return;
            }
            items.forEach(function (item, idx) {
                const info = sigInfo[item.sid] || {msg: '…'};
                const sel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control pips-select input-sm', 'aria-label': tr.action, on: {change: function () {
                    item.action = this.value;
                    fs.changed(field.id);
                }}}, ['block', 'reset', 'monitor', 'default', 'disable'].map((a) => el('option', {value: a, selected: a === item.action,
                    text: a === 'disable' ? tr.actAllow : tr['act' + a.charAt(0).toUpperCase() + a.slice(1)]})));
                body.appendChild(el('tr', {}, [
                    el('td', {class: 'pips-mono', text: item.sid}),
                    el('td', {}, [el('div', {class: info.missing ? 'pips-warn' : '', text: info.msg || ''}),
                        info.category ? el('div', {class: 'pips-cat-id', text: categoryTitle(info.category)}) : null]),
                    el('td', {}, info.severity ? severityBar(info.severity) : null),
                    el('td', {class: 'pips-col-action'}, sel),
                    el('td', {class: 'pips-col-del'}, el('button', {type: 'button', class: 'btn btn-link btn-xs', title: OSP.i18n.remove || 'Remove',
                        'aria-label': OSP.i18n.remove || 'Remove', on: {click: () => { items.splice(idx, 1); changed(); }}}, icon('fa-times')))
                ]));
            });
        }

        paint();
        return {
            node: node,
            focusNode: node.querySelector('button'),
            get: () => items.map((i) => i.sid + ':' + i.action).join(','),
            set: (v) => {
                items = parseOverrides(v);
                paint();
                lookupSignatures(items.map((i) => i.sid)).then(paint);
            },
            setOptions: () => {},
            setDisabled: () => {},
            count: () => items.filter((i) => i.action !== 'disable').length
        };
    };

    /* ---------------------------------------------------------------------------------------- */
    /* IPS page: lists                                                                           */
    /* ---------------------------------------------------------------------------------------- */

    function stateBadge(state) {
        const map = {
            running: ['pips-state--ok', 'fa-play-circle', tr.stRunning],
            starting: ['pips-state--busy', 'fa-spinner fa-pulse', tr.stStarting],
            stopped: ['pips-state--off', 'fa-stop-circle', tr.stStopped],
            failed: ['pips-state--bad', 'fa-exclamation-circle', tr.stFailed],
            memory: ['pips-state--bad', 'fa-exclamation-triangle', tr.stMemory]
        };
        const m = map[state] || map.stopped;
        return el('span', {class: ['pips-state', m[0]]}, [icon(m[1]), el('span', {text: ' ' + m[2]})]);
    }

    function paintCards(status) {
        const node = document.getElementById('pips_cards');
        if (!node || !status) {
            return;
        }
        clear(node);
        const inst = status.instances || [];
        const running = inst.filter((i) => i.state === 'running').length;
        const used = inst.reduce((sum, i) => sum + (i.rss_kb || 0), 0);
        const sig = status.signatures || {};
        const update = el('button', {type: 'button', class: 'btn btn-default btn-xs pips-card-btn', on: {click: function () {
            this.disabled = true;
            postJson(API + 'service/update').then(() => { this.textContent = tr.updateStarted; });
        }}}, [icon('fa-refresh'), el('span', {text: ' ' + tr.updateNow})]);
        const cards = [
            [number(sig.rules), tr.cardSignatures, fmt(tr.cardSignaturesSub, {
                v: sig.version || '–', d: sig.updated ? new Date(sig.updated * 1000).toLocaleString() : tr.never
            }), update],
            [running + ' / ' + inst.length, tr.cardInstances, tr.cardInstancesSub],
            [mb(used), tr.cardMemory, fmt(tr.cardMemorySub, {f: mb((status.memory || {}).free_kb), t: mb((status.memory || {}).total_kb)})]
        ];
        cards.forEach(function (c) {
            node.appendChild(el('div', {class: 'ospo-card pips-card'}, [
                el('div', {class: 'ospo-card-value', text: c[0]}),
                el('div', {class: 'ospo-card-label', text: c[1]}),
                el('div', {class: 'pips-card-sub', text: c[2]}),
                c[3] || null
            ]));
        });
        const errors = sig.errors || [];
        const notice = document.getElementById('pips_notice');
        clear(notice);
        const lines = [];
        if (!(status.engine || {}).available) {
            lines.push(tr.engineMissing);
        }
        if (!sig.rules) {
            lines.push(tr.noSignaturesYet);
        }
        errors.forEach((e) => lines.push(tr.updateError + ' ' + e));
        inst.filter((i) => i.action === 'block').forEach(function (i) {
            lines.push(fmt(tr.instBlocking, {p: i.port, n: i.title}));
        });
        inst.filter((i) => i.state === 'memory' || i.state === 'failed').forEach(function (i) {
            lines.push(fmt(i.state === 'memory' ? tr.instMemory : tr.instFailed, {p: i.port, n: i.title,
                m: i.memory_needed_kb ? mb(i.memory_needed_kb) : '?'}));
        });
        lines.forEach((text) => notice.appendChild(el('div', {}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + text})])));
        notice.hidden = lines.length === 0;
    }

    /* what the policies using an instance do with their traffic right now */
    function trafficCell(i) {
        const action = i.action || (i.divert ? 'divert' : (i.fail_mode === 'closed' ? 'block' : 'pass'));
        if (action === 'divert') {
            return el('td', {text: tr.inspected});
        }
        if (action === 'block') {
            return el('td', {class: 'pips-blocking'}, [icon('fa-ban'), el('span', {text: ' ' + tr.blockedDown})]);
        }
        return el('td', {class: 'pips-warn-text', text: tr.passesUninspected});
    }

    function instanceCell(list) {
        if (!list || !list.length) {
            return el('span', {class: 'ospl-muted', text: tr.notInUse});
        }
        return el('div', {class: 'ospo-lines'}, list.map((i) => el('div', {class: 'ospo-line pips-inst-line'}, [
            stateBadge(i.state),
            el('span', {class: 'ospl-muted', text: ' ' + fmt(tr.portMem, {p: i.port, m: i.rss_kb ? mb(i.rss_kb) : '–'})})
        ])));
    }

    function buildIpsLists() {
        const O = OSP.Objects;
        const L = OSP.List;
        const lists = {};
        /* changes are applied right after saving (instances reconfigured), toast or a "Retry" banner */
        sessionStorage.removeItem(PENDING);
        const autoApply = OSP.AutoApply.attach('#pips_lists', {
            retryUrl: API + 'service/reconfigure',
            flashKey: FLASH,
            onApplied: () => setTimeout(refreshStatus, 1500)
        });

        function refreshStatus() {
            getJson(API + 'service/status').then(function (status) {
                paintCards(status);
                if (lists.instances) {
                    lists.instances.redraw();
                }
            });
        }

        /* where used (shared index): count from the search rows, click opens the panel */
        const ipsRefs = OSP.Refs.tracker('ips', (r) => r.uuid, (r) => String(r.name), (r) => (r.references || []).length);
        const builders = {
            profiles: () => new O.List('#pips_profile_list', {
                id: 'policy_ips_profile',
                load: () => L.api.search(API + 'ips/search_profile').then((rows) => (rows || []).sort((a, b) =>
                    String(a.name).localeCompare(String(b.name), undefined, {sensitivity: 'base'}))),
                columns: [
                    {
                        id: 'name', title: tr.name, minWidth: 170, grow: 1.2, fixed: true,
                        render: (r) => el('span', {class: 'pips-name'}, [tag('IPS', 'ips'), el('span', {text: String(r.name)})]),
                        text: (r) => String(r.name)
                    },
                    {
                        id: 'filters', title: tr.filtersCol, minWidth: 220, grow: 2, priority: 1,
                        render: function (r) {
                            const f = parseFilters(r.filters_parsed || r.filters);
                            const items = f.map((x) => (x.action === 'disable' ? tr.actAllow : tr['act' + x.action.charAt(0).toUpperCase() + x.action.slice(1)]) +
                                ': ' + (x.severities.length ? x.severities.map((s) => (tr.sev || {})[s] || s).join(', ') : tr.allSeverities) +
                                ' · ' + (x.categories.length ? fmt(tr.nCategories, {n: x.categories.length}) : tr.allCategories));
                            if (Number(r.override_count)) {
                                items.push(fmt(tr.nSignatures, {n: r.override_count}));
                            }
                            return O.lines(items.length ? items : [tr.none], 4);
                        },
                        text: (r) => String(r.filter_count || 0)
                    },
                    {
                        id: 'botnet', title: tr.botnet, minWidth: 110, grow: 0.5, priority: 3,
                        render: (r) => actionBadge(r.botnet === 'disable' ? 'disable' : r.botnet),
                        text: (r) => String(r['%botnet'] || r.botnet)
                    },
                    {
                        id: 'status', title: tr.status, minWidth: 170, grow: 1, priority: 2,
                        render: (r) => instanceCell(r.instances), text: (r) => (r.instances || []).map((i) => i.state).join(' ')
                    },
                    {
                        id: 'fail_mode', title: tr.failMode, minWidth: 110, grow: 0.5, priority: 4,
                        text: (r) => (r.fail_mode === 'closed' ? tr.failClosed : tr.failOpen)
                    },
                    {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')},
                    ipsRefs.column({title: tr.ref})
                ],
                isDisabled: () => false,
                label: (r) => String(r.name),
                removeBlocked: ipsRefs.removeBlocked,
                onRemoveBlocked: ipsRefs.onRemoveBlocked,
                actions: {
                    create: () => O.go('new', ''),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => autoApply.afterSave(L.api.sequential(rows, (row) => L.api.post(API + 'ips/del_profile/' + encodeURIComponent(row.uuid))))
                        .then((res) => { setTimeout(refreshStatus, 1500); return res; })
                },
                empty: {text: tr.emptyProfiles, createLabel: tr.createProfile}
            }),
            instances: () => buildInstances(refreshStatus),
            events: () => buildEvents()
        };

        function show(kind) {
            if (!lists[kind]) {
                lists[kind] = builders[kind]();
                lists[kind].reload();
            } else if (lists[kind].redraw) {
                lists[kind].redraw();
            }
        }
        $('#pips_tabs a').on('shown.bs.tab', function (e) {
            const hash = e.target.hash.replace('#', '');
            history.replaceState(null, '', hash === 'profiles' ? window.location.pathname : '#' + hash);
            show(hash);
        });
        const start = window.location.hash.replace('#', '');
        if (start === 'instances' || start === 'events') {
            $('#pips_tabs a[href="#' + start + '"]').tab('show');
        } else {
            show('profiles');
        }
        refreshStatus();
    }

    function buildInstances(refreshStatus) {
        const root = document.getElementById('pips_instances');
        const tbody = el('tbody');
        root.appendChild(el('div', {class: 'pips-panel'}, [
            el('div', {class: 'pips-panel-tools'}, [
                el('span', {class: 'pips-help', text: tr.instancesHelp}),
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => load()}}, [icon('fa-refresh'), el('span', {text: ' ' + tr.refresh})])
            ]),
            el('table', {class: 'table table-condensed table-hover pips-table'}, [
                el('thead', {}, el('tr', {}, [tr.port, tr.ipsProfile, tr.certProfile, tr.usedBy, tr.status, tr.memory, tr.signatures, tr.traffic, '']
                    .map((h) => el('th', {text: h})))),
                tbody
            ])
        ]));
        function load() {
            getJson(API + 'service/status').then(function (status) {
                paintCards(status);
                clear(tbody);
                const rows = (status && status.instances) || [];
                if (!rows.length) {
                    tbody.appendChild(el('tr', {}, el('td', {colspan: 9, class: 'ospl-muted', text: tr.noInstances})));
                }
                rows.forEach(function (i) {
                    const restart = el('button', {type: 'button', class: 'btn btn-default btn-xs', title: tr.restart, 'aria-label': tr.restart,
                        on: {click: function () {
                            this.disabled = true;
                            postJson(API + 'service/restart/' + i.port).then(() => setTimeout(load, 2000));
                        }}}, icon('fa-repeat'));
                    tbody.appendChild(el('tr', {}, [
                        el('td', {class: 'pips-mono', text: String(i.port)}),
                        el('td', {text: i.ips_name || '–'}),
                        el('td', {text: i.cert_name || '–'}),
                        el('td', {text: splitList(i.owner).map((o) => (o === 'policy' ? tr.policy : o)).join(', ')}),
                        el('td', {}, [stateBadge(i.state), i.error ? el('div', {class: 'pips-warn', text: i.error}) : null]),
                        el('td', {class: 'pips-num', text: i.rss_kb ? mb(i.rss_kb) : '–'}),
                        el('td', {class: 'pips-num', text: number(i.rules_loaded !== null && i.rules_loaded !== undefined ? i.rules_loaded : i.rules) +
                            (i.rules_failed ? ' (' + fmt(tr.nFailed, {n: i.rules_failed}) + ')' : '')}),
                        trafficCell(i),
                        el('td', {}, restart)
                    ]));
                });
            });
        }
        load();
        return {reload: () => {}, redraw: () => load()};
    }

    function buildEvents() {
        const root = document.getElementById('pips_events');
        const tbody = el('tbody');
        root.appendChild(el('div', {class: 'pips-panel'}, [
            el('div', {class: 'pips-panel-tools'}, [
                el('span', {class: 'pips-help', text: tr.eventsHelp}),
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => load()}}, [icon('fa-refresh'), el('span', {text: ' ' + tr.refresh})])
            ]),
            el('table', {class: 'table table-condensed table-hover pips-table'}, [
                el('thead', {}, el('tr', {}, [tr.time, tr.action, tr.signature, tr.severity, tr.source, tr.destination, tr.host, tr.port]
                    .map((h) => el('th', {text: h})))),
                tbody
            ])
        ]));
        function load() {
            getJson(API + 'service/events?limit=300').then(function (data) {
                clear(tbody);
                const rows = (data && data.rows) || [];
                if (!rows.length) {
                    tbody.appendChild(el('tr', {}, el('td', {colspan: 8, class: 'ospl-muted', text: tr.noEvents})));
                }
                rows.forEach(function (r) {
                    const blocked = r.action === 'blocked';
                    tbody.appendChild(el('tr', {}, [
                        el('td', {class: 'pips-nowrap', text: r.timestamp ? new Date(r.timestamp).toLocaleString() : ''}),
                        el('td', {}, actionBadge(blocked ? 'block' : 'monitor')),
                        el('td', {}, [el('div', {text: r.signature || ''}), el('div', {class: 'pips-cat-id', text: 'ID ' + r.sid + (r.category ? ' · ' + r.category : '')})]),
                        el('td', {}, r.severity ? severityBar(String(r.severity).toLowerCase()) : null),
                        el('td', {class: 'pips-mono', text: (r.src_ip || '') + (r.src_port ? ':' + r.src_port : '')}),
                        el('td', {class: 'pips-mono', text: (r.dest_ip || '') + (r.dest_port ? ':' + r.dest_port : '')}),
                        el('td', {text: r.hostname || ''}),
                        el('td', {class: 'pips-mono', text: String(r.port)})
                    ]));
                });
            });
        }
        load();
        return {reload: () => {}, redraw: () => load()};
    }

    /* ---------------------------------------------------------------------------------------- */
    /* IPS page: editor                                                                          */
    /* ---------------------------------------------------------------------------------------- */

    function buildIpsEditor(rt, cfg) {
        const O = OSP.Objects;
        const estimate = el('div', {class: 'osp-aside-block'});
        function paintEstimate(f) {
            clear(estimate);
            const fw = f.fieldset.widgets.filters;
            const sw = f.fieldset.widgets.overrides;
            const rules = countSelected(fw ? fw.filters() : [], f.get('botnet')) + (sw ? sw.count() : 0);
            estimate.appendChild(el('h4', {class: 'osp-aside-title', text: tr.resources}));
            estimate.appendChild(el('div', {class: 'pips-aside-num', text: number(rules)}));
            estimate.appendChild(el('div', {class: 'pips-aside-text', text: tr.estSignatures}));
            estimate.appendChild(el('div', {class: 'pips-aside-num', text: '≈ ' + memoryEstimate(rules) + ' MB'}));
            estimate.appendChild(el('div', {class: 'pips-aside-text', text: tr.estMemory}));
        }
        const form = new OSP.Form('#pips_editor', {
            modelKey: 'profile',
            getUrl: API + 'ips/get_profile/',
            addUrl: API + 'ips/add_profile',
            setUrl: API + 'ips/set_profile/',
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
                {id: 'filters', title: tr.sectionFilters, fields: [
                    {id: 'filters', type: 'ipsfilters', label: tr.filtersCol},
                    {id: 'overrides', type: 'ipssignatures', label: tr.individualSignatures}
                ]},
                {id: 'botnet', title: tr.sectionBotnet, fields: [
                    {id: 'botnet', type: 'toggle', variants: {block: 'deny', monitor: 'neutral', disable: 'neutral'}}
                ]},
                {id: 'advanced', title: tr.sectionAdvanced, fields: [
                    {id: 'fail_mode', type: 'toggle', variants: {open: 'accept', closed: 'deny'}}
                ]}
            ],
            onChange: (id, value, f) => paintEstimate(f),
            onLoaded: (f) => paintEstimate(f),
            aside: function (f, node) {
                O.infoAside(f, node, {
                    apiUrl: (frm) => (frm.isNew ? API + 'ips/add_profile' : API + 'ips/set_profile/' + frm.uuid),
                    blocks: [
                        estimate,
                        el('div', {class: 'osp-aside-block'}, [
                            el('h4', {class: 'osp-aside-title', text: tr.aboutTitle}),
                            el('p', {class: 'pips-aside-text', text: tr.aboutText}),
                            el('p', {class: 'pips-aside-text ospl-muted', text: tr.attribution})
                        ]),
                        f.isNew ? null : OSP.Refs.block('ips', f.uuid)
                    ]
                });
                return true;
            }
        });
        form.load();
    }

    /* ---------------------------------------------------------------------------------------- */
    /* Certificate Inspection page                                                               */
    /* ---------------------------------------------------------------------------------------- */

    const hostLines = {
        fromModel: (raw) => splitList(raw).join('\n'),
        toModel: (value) => String(value || '').split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean).join(',')
    };

    function buildCertList() {
        const O = OSP.Objects;
        const L = OSP.List;
        const checks = (r) => [['bad_cert', tr.chkBad], ['expired', tr.chkExpired], ['legacy_tls', tr.chkLegacy], ['no_sni', tr.chkNoSni]]
            .filter((c) => r[c[0]] && r[c[0]] !== 'allow').map((c) => c[1] + ': ' + (r[c[0]] === 'block' ? tr.actBlock : tr.actMonitor));
        /* changes are applied right after saving (instances reconfigured), toast or a "Retry" banner */
        sessionStorage.removeItem(PENDING);
        const certApply = OSP.AutoApply.attach('#pips_cert_list', {
            retryUrl: API + 'service/reconfigure',
            flashKey: FLASH
        });
        const certRefs = OSP.Refs.tracker('certinspect', (r) => r.uuid, (r) => String(r.name), (r) => (r.references || []).length);
        const list = new O.List('#pips_cert_list', {
            id: 'policy_ips_cert',
            load: () => L.api.search(API + 'certificate/search_profile').then((rows) => (rows || []).sort((a, b) =>
                String(a.name).localeCompare(String(b.name), undefined, {sensitivity: 'base'}))),
            columns: [
                {
                    id: 'name', title: tr.name, minWidth: 190, grow: 1.2, fixed: true,
                    render: (r) => el('span', {class: 'pips-name'}, [tag('SSL', 'ssl'), el('span', {text: String(r.name)})]),
                    text: (r) => String(r.name)
                },
                {
                    id: 'hosts', title: tr.serverNames, minWidth: 170, grow: 1, priority: 1,
                    render: (r) => O.lines([
                        fmt(tr.nBlocked, {n: r.sni_block_count || 0}), fmt(tr.nMonitored, {n: r.sni_monitor_count || 0}),
                        fmt(tr.nExempt, {n: r.sni_exempt_count || 0})
                    ].filter((x, i) => i === 0 || Number([r.sni_monitor_count, r.sni_exempt_count][i - 1])), 3),
                    text: (r) => String(r.sni_block_count || 0)
                },
                {
                    id: 'checks', title: tr.certChecks, minWidth: 200, grow: 1.5, priority: 2,
                    render: (r) => O.lines(checks(r).length ? checks(r) : [tr.none], 4), text: (r) => checks(r).join(', ')
                },
                {
                    id: 'status', title: tr.status, minWidth: 170, grow: 1, priority: 3,
                    render: (r) => instanceCell(r.instances), text: (r) => (r.instances || []).map((i) => i.state).join(' ')
                },
                {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')},
                certRefs.column({title: tr.ref})
            ],
            isDisabled: () => false,
            label: (r) => String(r.name),
            removeBlocked: certRefs.removeBlocked,
            onRemoveBlocked: certRefs.onRemoveBlocked,
            actions: {
                create: () => O.go('new', ''),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => certApply.afterSave(L.api.sequential(rows, (row) => L.api.post(API + 'certificate/del_profile/' + encodeURIComponent(row.uuid))))
            },
            empty: {text: tr.emptyProfiles, createLabel: tr.createProfile}
        });
        list.reload();
    }

    function buildCertEditor(rt, cfg) {
        const O = OSP.Objects;
        const cv = {allow: 'accept', monitor: 'neutral', block: 'deny'};
        const form = new OSP.Form('#pips_editor', {
            modelKey: 'profile',
            getUrl: API + 'certificate/get_profile/',
            addUrl: API + 'certificate/add_profile',
            setUrl: API + 'certificate/set_profile/',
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
                {id: 'options', title: tr.sectionCertOptions, fields: [
                    {id: 'method', type: 'static', label: tr.inspectionMethod, text: tr.methodCertificate, help: tr.methodHelp},
                    {id: 'bad_cert', type: 'toggle', variants: cv},
                    {id: 'expired', type: 'toggle', variants: cv},
                    {id: 'legacy_tls', type: 'toggle', variants: cv},
                    {id: 'no_sni', type: 'toggle', variants: cv},
                    {id: 'quic', type: 'toggle', variants: {allow: 'neutral', block: 'deny'}}
                ]},
                {id: 'names', title: tr.sectionServerNames, fields: [
                    Object.assign({id: 'sni_block', type: 'textarea', rows: 6, hint: 'example.com\n*.example.net'}, hostLines),
                    Object.assign({id: 'sni_monitor', type: 'textarea', rows: 3}, hostLines),
                    Object.assign({id: 'sni_exempt', type: 'textarea', rows: 3}, hostLines)
                ]},
                {id: 'advanced', title: tr.sectionAdvanced, fields: [
                    {id: 'fail_mode', type: 'toggle', variants: {open: 'accept', closed: 'deny'}}
                ]}
            ],
            aside: function (f, node) {
                O.infoAside(f, node, {
                    apiUrl: (frm) => (frm.isNew ? API + 'certificate/add_profile' : API + 'certificate/set_profile/' + frm.uuid),
                    blocks: [
                        el('div', {class: 'osp-aside-block'}, [
                            el('h4', {class: 'osp-aside-title', text: tr.aboutTitle}),
                            el('p', {class: 'pips-aside-text', text: tr.aboutText}),
                            el('p', {class: 'pips-aside-text ospl-muted', text: tr.attribution})
                        ]),
                        f.isNew ? null : OSP.Refs.block('certinspect', f.uuid)
                    ]
                });
                return true;
            }
        });
        form.load();
    }

    /* ---------------------------------------------------------------------------------------- */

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

    window.PolicyIps = {
        init: function (cfg) {
            tr = decodeTree(Object.assign({}, cfg.tr));
            OSP.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
            const O = OSP.Objects;
            const rt = O.watchRoute((hash) => {
                if (cfg.page === 'ips') {
                    const tab = hash === 'instances' || hash === 'events' ? hash : 'profiles';
                    $('#pips_tabs a[href="#' + tab + '"]').tab('show');
                }
            });
            O.page('#pips_page');
            const listNode = document.getElementById('pips_lists');
            const editorNode = document.getElementById('pips_editor');
            if (cfg.page === 'certificate') {
                if (rt.mode === 'list') {
                    editorNode.hidden = true;
                    buildCertList();
                } else {
                    listNode.hidden = true;
                    buildCertEditor(rt, cfg);
                }
                return;
            }
            getJson(API + 'ips/catalog').then(function (data) {
                catalog = data || catalog;
                catalog.categories = (catalog.categories || []).map((c) => decodeTree(c));
                byId = {};
                catalog.categories.forEach((c) => { byId[c.id] = c; });
                if (rt.mode === 'list') {
                    editorNode.hidden = true;
                    buildIpsLists();
                } else {
                    listNode.hidden = true;
                    buildIpsEditor(rt, cfg);
                }
            });
        }
    };
})(window, jQuery);
