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
 * Security Profiles pages of the proxy-based inspection (Web Filter, SSL/SSH Inspection, AntiVirus, File Filter;
 * AntiVirus, Web Filter and File Filter profiles also serve flow-based policies).
 * Consumer of the shared os-policy components (OSPolicy.Form, OSPolicy.Objects.List), adds two widgets:
 *   ospx_categories   category table (Allow / Monitor / Block / Warning / Authenticate per category), shared OSPolicy.Categories
 *   ospx_duration     warning interval as hours / minutes / seconds (stored as "1h30m")
 *   ospx_quota        category usage quota table (stored as "<category>=<minutes>,...")
 *   ospx_authgroups   groups allowed to sign in per Authenticate category (stored as "<category>=<group>|<group>,...")
 *   ospx_urls         static URL filter table (stored as "<action> <type> <pattern>" lines)
 *   ospx_ffrules      File Filter rules (JSON list, rule dialog)
 * All data enters the DOM through OSPolicy.util.el (text nodes / attributes).
 *
 *   PolicyProxy.init('webfilter' | 'ssl' | 'antivirus' | 'filefilter', translations)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const L = OSP.List;
    const O = OSP.Objects;
    const API = '/api/policy_proxy/';
    const IPS_APPLY = '/api/policy_ips/service/reconfigure';
    /* save result shown by the list page (see OSPolicy.AutoApply) */
    const PX_FLASH = 'ospolicy.flash.policy_proxy';
    const PX = window.PolicyProxy = {};
    let tr = {};

    const fmt = (text, values) => Object.keys(values).reduce((s, k) => s.split('%' + k).join(String(values[k])), String(text));
    const split = (v) => String(v || '').split(/[\s,]+/).filter(Boolean);
    const decodeAll = (obj) => {
        Object.keys(obj).forEach((k) => { obj[k] = util.decodeEntities(String(obj[k])); });
        return obj;
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: category table                                                            */
    /* -------------------------------------------------------------------------------- */

    /*
     * shared table of ospolicy_categories.js
     * field.catalog: {groups: [{id, label}], categories: [{id, label, group}]}
     * value: {block: [ids], monitor: [ids], warning: [ids], authenticate: [ids]}, everything else is allowed
     */
    OSP.widgets.ospx_categories = function (field, fs) {
        const table = OSP.Categories.create({
            id: fs.inputId(field),
            catalog: field.catalog,
            actions: ['allow', 'monitor', 'block', 'warning', 'authenticate'],
            groupMenu: true,
            summary: true,
            labels: {name: tr.name, action: tr.action, selected: tr.catSelected, allow: tr.allow, monitor: tr.monitor, block: tr.block,
                warning: tr.warning, authenticate: tr.authenticate, groupMenu: tr.groupMenu, groupMenuShort: tr.groupMenuShort},
            onChange: () => fs.changed(field.id)
        });
        return {
            node: table.node,
            focusNode: table.focusNode,
            get: table.get,
            set: table.set,
            setDisabled: table.setDisabled
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: warning interval (reference: hours / minutes / seconds)                    */
    /* -------------------------------------------------------------------------------- */

    OSP.widgets.ospx_duration = function (field, fs) {
        const units = [['h', tr.hours, 23], ['m', tr.minutes, 1439], ['s', tr.seconds, 59]];
        const inputs = {};
        const node = el('div', {class: 'ospx-dur', id: fs.inputId(field)}, units.map(function (u) {
            inputs[u[0]] = el('input', {type: 'number', min: '0', max: String(u[2]), step: '1', class: 'form-control input-sm ospx-num',
                'aria-label': u[1], on: {input: () => fs.changed(field.id)}});
            return el('label', {class: 'ospx-dur-part'}, [inputs[u[0]], el('span', {text: u[1]})]);
        }));
        return {
            node: node,
            focusNode: inputs.m,
            get: function () {
                const out = units.map((u) => {
                    const n = parseInt(inputs[u[0]].value, 10);
                    return n > 0 ? n + u[0] : '';
                }).join('');
                return out || '0s';
            },
            set: function (v) {
                const text = String(v || '');
                units.forEach((u) => {
                    const m = new RegExp('(\\d+)' + u[0]).exec(text);
                    inputs[u[0]].value = m ? String(parseInt(m[1], 10)) : '0';
                });
            },
            setDisabled: (b) => { Object.keys(inputs).forEach((k) => { inputs[k].disabled = b; }); }
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: category usage quota (daily time per category and client)                 */
    /* -------------------------------------------------------------------------------- */

    /* field.eligible(fs): category ids that may have a quota (Monitor, Warning, Authenticate) */
    OSP.widgets.ospx_quota = function (field, fs) {
        let rows = [];
        let disabled = false;
        const labels = {};
        (field.catalog.categories || []).forEach((c) => { labels[c.id] = c.label; });
        const tbody = el('tbody');
        const addBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => {
            const free = field.eligible(fs).filter((id) => !rows.some((r) => r.cat === id));
            rows.push({cat: free[0] || '', minutes: 60});
            paint();
            fs.changed(field.id);
        }}}, [icon('fa-plus'), el('span', {text: tr.addQuota})]);
        const node = el('div', {class: 'ospx-urls ospx-quota', id: fs.inputId(field)}, [
            el('div', {class: 'ospx-cat-toolbar'}, [addBtn]),
            el('table', {class: 'table table-condensed ospx-url-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: tr.category}), el('th', {text: tr.quotaType}), el('th', {text: tr.quotaMinutes}), el('th', {})
                ])),
                tbody
            ])
        ]);

        function paint() {
            util.clear(tbody);
            const eligible = field.eligible(fs);
            if (!rows.length) {
                tbody.appendChild(el('tr', {}, el('td', {colspan: '4', class: 'ospl-muted', text: tr.noQuota})));
            }
            rows.forEach(function (row, idx) {
                const ids = eligible.indexOf(row.cat) === -1 && row.cat ? [row.cat].concat(eligible) : eligible;
                const sel = el('select', {'data-osp-dropdown': 'auto', class: 'form-control input-sm', disabled: disabled, on: {change: (e) => {
                    row.cat = e.target.value;
                    fs.changed(field.id);
                }}}, ids.map((id) => el('option', {value: id, text: labels[id] || id})));
                sel.value = row.cat;
                tbody.appendChild(el('tr', {class: eligible.indexOf(row.cat) === -1 ? 'ospx-quota-bad' : ''}, [
                    el('td', {}, sel),
                    el('td', {class: 'ospl-muted', text: tr.quotaTime}),
                    el('td', {}, el('input', {type: 'number', min: '1', max: '1440', class: 'form-control input-sm ospx-num', value: String(row.minutes),
                        disabled: disabled, 'aria-label': tr.quotaMinutes, on: {input: (e) => { row.minutes = e.target.value; fs.changed(field.id); }}})),
                    el('td', {class: 'ospx-url-del'}, el('button', {type: 'button', class: 'btn btn-default btn-xs', title: tr.removeUrl,
                        disabled: disabled, 'aria-label': tr.removeUrl,
                        on: {click: () => { rows.splice(idx, 1); paint(); fs.changed(field.id); }}}, icon('fa-trash')))
                ]));
            });
            addBtn.disabled = disabled || !eligible.some((id) => !rows.some((r) => r.cat === id));
            addBtn.title = eligible.length ? '' : tr.quotaHint;
        }

        paint();
        return {
            node: node,
            focusNode: addBtn,
            refresh: paint,
            get: () => rows.filter((r) => r.cat).map((r) => r.cat + '=' + (parseInt(r.minutes, 10) || 0)).join(','),
            set: (v) => {
                rows = String(v || '').split(',').map((x) => x.trim()).filter(Boolean).map(function (item) {
                    const parts = item.split('=');
                    return {cat: parts[0], minutes: parseInt(parts[1], 10) || 0};
                });
                paint();
            },
            setDisabled: (b) => { disabled = b; paint(); }
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: groups per Authenticate category (reference: "Selected user groups")      */
    /* -------------------------------------------------------------------------------- */

    /* field.eligible(fs): Authenticate categories, field.groups: [{value, label}] local groups */
    OSP.widgets.ospx_authgroups = function (field, fs) {
        const chosen = {};
        let disabled = false;
        const labels = {};
        (field.catalog.categories || []).forEach((c) => { labels[c.id] = c.label; });
        const tbody = el('tbody');
        const node = el('div', {class: 'ospx-urls ospx-authgroups', id: fs.inputId(field)}, [
            el('table', {class: 'table table-condensed ospx-url-table'}, [
                el('thead', {}, el('tr', {}, [el('th', {text: tr.category}), el('th', {text: tr.authGroups})])),
                tbody
            ])
        ]);

        function paint() {
            util.clear(tbody);
            const cats = field.eligible(fs);
            if (!cats.length) {
                tbody.appendChild(el('tr', {}, el('td', {colspan: '2', class: 'ospl-muted', text: tr.authNoCats})));
            }
            cats.forEach(function (cat) {
                const current = chosen[cat] || [];
                const boxes = (field.groups || []).map(function (g) {
                    const box = el('input', {type: 'checkbox', value: g.value, disabled: disabled, on: {change: (e) => {
                        const list = (chosen[cat] || []).filter((x) => x !== g.value);
                        if (e.target.checked) {
                            list.push(g.value);
                        }
                        chosen[cat] = list;
                        row.className = list.length ? '' : 'ospx-quota-bad';
                        fs.changed(field.id);
                    }}});
                    box.checked = current.indexOf(g.value) !== -1;
                    return el('label', {class: 'ospx-authgroup', title: g.label}, [box, el('span', {text: ' ' + g.value})]);
                });
                current.filter((v) => !(field.groups || []).some((g) => g.value === v)).forEach(function (v) {
                    /* a group that no longer exists: shown so it can be removed */
                    const box = el('input', {type: 'checkbox', value: v, checked: true, disabled: disabled, on: {change: (e) => {
                        chosen[cat] = (chosen[cat] || []).filter((x) => x !== v || e.target.checked);
                        fs.changed(field.id);
                    }}});
                    boxes.push(el('label', {class: 'ospx-authgroup ospl-muted', title: tr.authGroupMissing}, [box, el('span', {text: ' ' + v + ' (' + tr.authGroupMissing + ')'})]));
                });
                const row = el('tr', {class: current.length ? '' : 'ospx-quota-bad'}, [
                    el('td', {text: labels[cat] || cat}),
                    el('td', {}, boxes.length ? boxes : el('span', {class: 'ospl-muted', text: tr.authNoGroups}))
                ]);
                tbody.appendChild(row);
            });
        }

        paint();
        return {
            node: node,
            focusNode: node,
            refresh: paint,
            get: () => field.eligible(fs).filter((c) => (chosen[c] || []).length).map((c) => c + '=' + chosen[c].join('|')).join(','),
            set: (v) => {
                Object.keys(chosen).forEach((k) => { delete chosen[k]; });
                String(v || '').split(',').map((x) => x.trim()).filter(Boolean).forEach(function (item) {
                    const parts = item.split('=');
                    chosen[parts[0]] = String(parts[1] || '').split('|').filter(Boolean);
                });
                paint();
            },
            setDisabled: (b) => { disabled = b; paint(); }
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: static URL filter                                                         */
    /* -------------------------------------------------------------------------------- */

    OSP.widgets.ospx_urls = function (field, fs) {
        let rows = [];
        let disabled = false;
        const tbody = el('tbody');
        const addBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => {
            rows.push({action: 'block', type: 'simple', pattern: ''});
            paint();
            fs.changed(field.id);
            const inputs = tbody.querySelectorAll('input');
            if (inputs.length) {
                inputs[inputs.length - 1].focus();
            }
        }}}, [icon('fa-plus'), el('span', {text: tr.addUrl})]);
        const node = el('div', {class: 'ospx-urls', id: fs.inputId(field)}, [
            el('div', {class: 'ospx-cat-toolbar'}, [addBtn]),
            el('table', {class: 'table table-condensed ospx-url-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: tr.url}), el('th', {text: tr.type}), el('th', {text: tr.action}), el('th', {})
                ])),
                tbody
            ])
        ]);

        function select(options, current, onChange) {
            const s = el('select', {'data-osp-dropdown': 'auto', class: 'form-control input-sm', disabled: disabled, on: {change: (e) => onChange(e.target.value)}},
                options.map((o) => el('option', {value: o[0], text: o[1]})));
            s.value = current;
            return s;
        }

        function paint() {
            util.clear(tbody);
            if (!rows.length) {
                tbody.appendChild(el('tr', {}, el('td', {colspan: '4', class: 'ospl-muted', text: tr.noUrls})));
            }
            rows.forEach(function (row, idx) {
                const update = (key) => (v) => { row[key] = v; fs.changed(field.id); };
                tbody.appendChild(el('tr', {}, [
                    el('td', {}, el('input', {type: 'text', class: 'form-control input-sm', value: row.pattern, disabled: disabled,
                        placeholder: tr.urlHint, spellcheck: 'false', on: {input: (e) => update('pattern')(e.target.value.trim())}})),
                    el('td', {}, select([['simple', tr.simple], ['wildcard', tr.wildcard], ['regex', tr.regex]], row.type, update('type'))),
                    el('td', {}, select([['block', tr.block], ['allow', tr.allow], ['monitor', tr.monitor]], row.action, update('action'))),
                    el('td', {class: 'ospx-url-del'}, el('button', {type: 'button', class: 'btn btn-default btn-xs', title: tr.removeUrl,
                        disabled: disabled, 'aria-label': tr.removeUrl,
                        on: {click: () => { rows.splice(idx, 1); paint(); fs.changed(field.id); }}}, icon('fa-trash')))
                ]));
            });
            addBtn.disabled = disabled;
        }

        paint();
        return {
            node: node,
            focusNode: addBtn,
            get: () => rows.filter((r) => r.pattern).map((r) => [r.action, r.type, r.pattern].join(' ')).join('\n'),
            set: (v) => {
                rows = String(v || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map(function (line) {
                    const parts = line.split(/\s+/);
                    return {action: parts[0], type: parts[1], pattern: parts.slice(2).join(' ')};
                });
                paint();
            },
            setDisabled: (b) => { disabled = b; paint(); }
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* widget: File Filter rules (stored as JSON list, first match wins)                 */
    /* -------------------------------------------------------------------------------- */

    /*
     * field.catalog: {groups: [{id, label}], types: [{id, label, group, password}], protocols: [...]}
     * value: [{name, direction, protocols, types, password, action}]; a rule is edited in a dialog
     */
    OSP.widgets.ospx_ffrules = function (field, fs) {
        let rules = [];
        let disabled = false;
        const cat = field.catalog || {groups: [], types: []};
        const typeLabel = {};
        (cat.types || []).forEach((t) => { typeLabel[t.id] = t.label; });
        const PROTO = {http: 'HTTP', ftp: 'FTP', smtp: 'SMTP', cifs: 'CIFS'};
        const DIR = {incoming: tr.ffIncoming, outgoing: tr.ffOutgoing, any: tr.ffAny};
        const tbody = el('tbody');
        const addBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => edit(-1)}},
            [icon('fa-plus'), el('span', {text: tr.addRule})]);
        const node = el('div', {class: 'ospx-urls ospx-ffrules', id: fs.inputId(field)}, [
            el('div', {class: 'ospx-cat-toolbar'}, [addBtn]),
            el('table', {class: 'table table-condensed ospx-url-table ospx-ff-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: tr.name}), el('th', {text: tr.ffTraffic}), el('th', {text: tr.ffProtocols}),
                    el('th', {text: tr.ffTypes}), el('th', {text: tr.ffPassword}), el('th', {text: tr.action}), el('th', {})
                ])),
                tbody
            ])
        ]);

        function changed() {
            paint();
            fs.changed(field.id);
        }

        function move(idx, delta) {
            const to = idx + delta;
            if (to < 0 || to >= rules.length) {
                return;
            }
            const item = rules.splice(idx, 1)[0];
            rules.splice(to, 0, item);
            changed();
        }

        function paint() {
            util.clear(tbody);
            if (!rules.length) {
                tbody.appendChild(el('tr', {}, el('td', {colspan: '7', class: 'ospl-muted', text: tr.noRules})));
            }
            rules.forEach(function (rule, idx) {
                const btn = (ic, title, fn, off) => el('button', {type: 'button', class: 'btn btn-default btn-xs', title: title,
                    'aria-label': title, disabled: disabled || !!off, on: {click: fn}}, icon(ic));
                tbody.appendChild(el('tr', {}, [
                    el('td', {}, el('a', {href: '#', text: rule.name, on: {click: (e) => { e.preventDefault(); if (!disabled) { edit(idx); } }}})),
                    el('td', {text: DIR[rule.direction] || rule.direction}),
                    el('td', {text: (rule.protocols || []).map((p) => PROTO[p] || p).join(', ')}),
                    el('td', {class: 'ospx-ff-types'}, (rule.types || []).map((t) => el('span', {class: 'ospx-ff-type', text: typeLabel[t] || t}))),
                    el('td', {text: rule.password ? tr.on : tr.off}),
                    el('td', {}, el('span', {class: ['ospx-pill', rule.action === 'block' ? 'ospx-pill--block' : 'ospx-pill--monitor'],
                        text: rule.action === 'block' ? tr.block : tr.monitor})),
                    el('td', {class: 'ospx-url-del ospx-ff-actions'}, [
                        btn('fa-arrow-up', tr.moveUp, () => move(idx, -1), idx === 0),
                        btn('fa-arrow-down', tr.moveDown, () => move(idx, 1), idx === rules.length - 1),
                        btn('fa-pencil', tr.edit, () => edit(idx)),
                        btn('fa-trash', tr.removeUrl, () => { rules.splice(idx, 1); changed(); })
                    ])
                ]));
            });
            addBtn.disabled = disabled;
        }

        /* rule dialog: name, traffic, protocols, file types (grouped), password protected only, action */
        function edit(idx) {
            const rule = idx >= 0 ? Object.assign({}, rules[idx]) : {name: '', direction: 'any', protocols: ['http', 'ftp', 'smtp', 'cifs'],
                types: [], password: false, action: 'monitor'};
            const name = el('input', {type: 'text', class: 'form-control input-sm', value: rule.name, maxlength: '35', spellcheck: 'false'});
            /* button groups like the reference rule dialog (Traffic, Action) */
            const choice = function (options, current) {
                const group = el('div', {class: 'btn-group ospx-ff-choice', role: 'group'});
                group.value = current;
                options.forEach(function (o) {
                    const b = el('button', {type: 'button', class: ['btn', 'btn-default', 'btn-sm', o[0] === current ? 'active' : ''],
                        'aria-pressed': o[0] === current ? 'true' : 'false', on: {click: () => {
                            group.value = o[0];
                            Array.prototype.forEach.call(group.children, (c) => {
                                c.classList.toggle('active', c === b);
                                c.setAttribute('aria-pressed', c === b ? 'true' : 'false');
                            });
                        }}}, [o[2] ? icon(o[2]) : null, el('span', {text: o[1]})]);
                    group.appendChild(b);
                });
                return group;
            };
            const dir = choice(Object.keys(DIR).map((k) => [k, DIR[k]]), rule.direction);
            const protos = Object.keys(PROTO).map((p) => el('label', {class: 'ospx-ff-check'}, [
                el('input', {type: 'checkbox', value: p, checked: (rule.protocols || []).indexOf(p) !== -1}), el('span', {text: PROTO[p]})
            ]));
            const typeBoxes = [];
            const groups = (cat.groups || []).map(function (g) {
                const items = (cat.types || []).filter((t) => t.group === g.id).map(function (t) {
                    const box = el('input', {type: 'checkbox', value: t.id, checked: (rule.types || []).indexOf(t.id) !== -1});
                    box.dataset.password = t.password ? '1' : '0';
                    typeBoxes.push(box);
                    return el('label', {class: 'ospx-ff-check'}, [box, el('span', {text: t.label})]);
                });
                return el('fieldset', {class: 'ospx-ff-group'}, [el('legend', {text: g.label})].concat(items));
            });
            const pw = el('input', {type: 'checkbox', checked: !!rule.password});
            const act = choice([['monitor', tr.monitor, 'fa-eye'], ['block', tr.block, 'fa-ban']], rule.action);
            const error = el('div', {class: 'text-danger', hidden: true});
            const row = (label, content, help) => el('div', {class: 'ospx-ff-row'}, [
                el('label', {class: 'ospx-ff-label', text: label}), el('div', {class: 'ospx-ff-field'}, [content].concat(help ? [el('div', {class: 'ospl-muted ospx-small', text: help})] : []))
            ]);
            const body = el('div', {class: 'ospx-ff-dialog'}, [
                row(tr.name, name),
                row(tr.ffTraffic, dir, tr.ffTrafficHelp),
                row(tr.ffProtocols, el('div', {class: 'ospx-ff-checks'}, protos), tr.ffProtocolsHelp),
                row(tr.ffTypes, el('div', {class: 'ospx-ff-groups'}, groups), tr.ffTypesHelp),
                row(tr.ffPassword, el('label', {class: 'ospx-ff-check'}, [pw, el('span', {text: tr.ffPasswordText})]), tr.ffPasswordHelp),
                row(tr.action, act),
                error
            ]);
            BootstrapDialog.show({
                title: idx >= 0 ? tr.editRule : tr.newRule,
                message: body,
                size: BootstrapDialog.SIZE_WIDE,
                buttons: [
                    {label: tr.cancel, action: (d) => d.close()},
                    {label: tr.save, cssClass: 'btn-primary', action: function (d) {
                        const result = {
                            name: name.value.trim(),
                            direction: dir.value,
                            protocols: protos.map((l) => l.firstChild).filter((b) => b.checked).map((b) => b.value),
                            types: typeBoxes.filter((b) => b.checked).map((b) => b.value),
                            password: pw.checked,
                            action: act.value
                        };
                        const clash = rules.some((r, i) => i !== idx && r.name.toLowerCase() === result.name.toLowerCase());
                        const msg = !/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,34}$/.test(result.name) ? tr.ruleNameInvalid
                            : (clash ? tr.ruleNameTaken : (!result.protocols.length ? tr.ruleNoProtocol : (!result.types.length ? tr.ruleNoType : '')));
                        if (msg) {
                            error.textContent = msg;
                            error.hidden = false;
                            return;
                        }
                        if (idx >= 0) {
                            rules[idx] = result;
                        } else {
                            rules.push(result);
                        }
                        d.close();
                        changed();
                    }}
                ],
                onshown: () => name.focus()
            });
        }

        paint();
        return {
            node: node,
            focusNode: addBtn,
            get: () => JSON.stringify(rules),
            set: (v) => {
                let data = [];
                try {
                    data = JSON.parse(String(v || '[]'));
                } catch (e) {
                    data = [];
                }
                rules = Array.isArray(data) ? data.filter((r) => r && typeof r === 'object').map((r) => ({
                    name: String(r.name || ''), direction: String(r.direction || 'any'),
                    protocols: Array.isArray(r.protocols) ? r.protocols.map(String) : [],
                    types: Array.isArray(r.types) ? r.types.map(String) : [], password: !!r.password,
                    action: r.action === 'monitor' ? 'monitor' : 'block'
                })) : [];
                paint();
            },
            setDisabled: (b) => { disabled = b; paint(); }
        };
    };

    /* -------------------------------------------------------------------------------- */
    /* page types                                                                         */
    /* -------------------------------------------------------------------------------- */

    const TYPES = {
        webfilter: {badge: 'WEB', badgeClass: 'ospx-badge--web', key: 'webfilter'},
        ssl: {badge: 'SSL', badgeClass: 'ospx-badge--ssl', key: 'ssl'},
        antivirus: {badge: 'AV', badgeClass: 'ospx-badge--av', key: 'antivirus'},
        filefilter: {badge: 'FILE', badgeClass: 'ospx-badge--file', key: 'filefilter'}
    };

    function nameCell(type, row) {
        return el('span', {class: 'ospx-name'}, [
            el('span', {class: ['ospx-type-badge', TYPES[type].badgeClass], text: TYPES[type].badge}),
            el('span', {text: String(row.name)}),
            row.readonly === '1' ? el('span', {class: 'ospx-lock', title: tr.readOnly}, icon('fa-lock')) : null
        ]);
    }

    function statusPill(on, text) {
        return el('span', {class: ['ospx-pill', on ? 'ospx-pill--on' : 'ospx-pill--off'], text: text});
    }

    function card(title, children, extraClass) {
        return el('div', {class: ['ospx-card', extraClass]}, [el('div', {class: 'ospx-card-title', text: title})].concat(children));
    }

    function kv(label, value) {
        return el('div', {class: 'ospx-kv'}, [el('span', {class: 'ospx-k', text: label}), el('span', {class: 'ospx-v'}, value)]);
    }

    function fmtDate(epochOrIso) {
        if (!epochOrIso) {
            return tr.never;
        }
        const d = typeof epochOrIso === 'number' ? new Date(epochOrIso * 1000) : new Date(epochOrIso);
        return isNaN(d.getTime()) ? String(epochOrIso) : d.toLocaleString();
    }

    function engineText(status) {
        if (!status.installed.proxy) {
            return statusPill(false, tr.notInstalled);
        }
        if (!status.listeners.length) {
            return statusPill(false, tr.idle);
        }
        return statusPill(status.engines.proxy, status.engines.proxy ? tr.running : tr.stopped);
    }

    /* status panels above the lists ---------------------------------------------------- */

    function paintStatus(type, status, catalog) {
        const node = document.getElementById('ospx_status');
        util.clear(node);
        const cards = [];
        if (type === 'webfilter') {
            const db = status.categories || {};
            const source = status.source || {};
            const update = el('button', {type: 'button', class: 'btn btn-default btn-xs', on: {click: function () {
                this.disabled = true;
                L.api.post(API + 'service/update_categories', {}).then(() => {
                    BootstrapDialog.show({type: BootstrapDialog.TYPE_INFO, title: tr.catDb, message: tr.catUpdating});
                });
            }}}, [icon('fa-refresh'), el('span', {text: tr.catUpdate})]);
            cards.push(card(tr.catDb, [
                db.installed ? el('div', {class: 'ospx-strong', text: fmt(tr.catEntries, {s: (db.domains || 0).toLocaleString(), u: (db.urls || 0).toLocaleString()})})
                    : el('div', {class: 'ospx-warn', text: tr.catNoDb}),
                kv(tr.catUpdated, el('span', {text: fmtDate(db.updated)})),
                db.error ? el('div', {class: 'ospx-warn', text: String(db.error)}) : null,
                el('div', {class: 'ospx-card-actions'}, [update])
            ]));
            cards.push(card(tr.catSource, [
                el('div', {text: source.name || ''}),
                kv(tr.catLicence, el('a', {href: source.licence_url, target: '_blank', rel: 'noopener noreferrer', text: source.licence || ''})),
                el('div', {class: 'ospl-muted ospx-small', text: source.attribution || ''})
            ]));
            cards.push(lookupCard(status));
        } else if (type === 'ssl') {
            const ca = status.ca;
            const actions = el('div', {class: 'ospx-card-actions'});
            if (ca) {
                actions.appendChild(el('a', {class: 'btn btn-default btn-xs', href: API + 'ssl/download_ca/' + encodeURIComponent(ca.refid)},
                    [icon('fa-download'), el('span', {text: tr.download})]));
            } else {
                actions.appendChild(el('button', {type: 'button', class: 'btn btn-primary btn-xs', on: {click: function () {
                    this.disabled = true;
                    L.api.post(API + 'ssl/generate_ca', {}).then((r) => {
                        if (r.ok && r.data.status === 'ok') {
                            BootstrapDialog.show({type: BootstrapDialog.TYPE_INFO, title: tr.caInfo, message: tr.generated});
                        }
                        refreshStatus(type, catalog);
                    });
                }}}, [icon('fa-certificate'), el('span', {text: tr.generate})]));
            }
            cards.push(card(tr.caInfo, ca ? [
                el('div', {class: 'ospx-strong', text: ca.descr}),
                kv(tr.validTo, el('span', {text: ca.valid_to})),
                kv(tr.fingerprint, el('code', {class: 'ospx-fp', text: ca.fingerprint})),
                actions
            ] : [el('div', {class: 'ospx-warn', text: tr.caMissing}), actions], 'ospx-card--wide'));
            cards.push(card(tr.engine, [kv(tr.engine, engineText(status)), el('div', {class: 'ospl-muted ospx-small', text: tr.proxyNote})]));
        } else if (type === 'filefilter') {
            cards.push(card(tr.engine, [
                kv(tr.ffFlow, statusPill(true, tr.ffFlowText)),
                kv(tr.ffProxy, status.installed.proxy ? statusPill(!!status.engines.filefilter,
                    status.engines.filefilter ? tr.running : tr.idle) : statusPill(false, tr.notInstalled)),
                el('div', {class: 'ospl-muted ospx-small', text: tr.ffEngineHelp})
            ], 'ospx-card--wide'));
            cards.push(serviceCard());
        } else {
            cards.push(avEngineCard(status, catalog));
            cards.push(hashCard(status));
            cards.push(card(tr.engine, [
                kv(tr.engine, engineText(status)),
                kv(tr.avEngine, status.installed.clamd
                    ? statusPill(status.engines.clamd && status.engines.icap, status.engines.clamd && status.engines.icap ? tr.running
                        : tr.stopped)
                    : statusPill(false, tr.notInstalled)),
                kv(tr.avSignatures, el('span', {text: status.signatures && status.signatures.daily ? fmtDate(status.signatures.daily) : tr.never})),
                kv(tr.avMemory, el('span', {text: fmt(tr.avMemoryText, {f: status.memory.free_mb, t: status.memory.total_mb})})),
                status.memory.total_mb < 6144 ? el('div', {class: 'ospx-warn', text: tr.avMemoryLow}) : null
            ]));
        }
        const warnings = (status.last_apply && status.last_apply.warnings) || [];
        const errors = (status.last_apply && status.last_apply.errors) || [];
        node.appendChild(el('div', {class: 'ospx-cards'}, cards));
        warnings.concat(errors).forEach((w) => node.appendChild(el('div', {class: 'alert alert-warning ospx-alert', text: String(w)})));
    }

    function lookupCard(status) {
        const input = el('input', {type: 'text', class: 'form-control input-sm', placeholder: 'www.example.com', spellcheck: 'false'});
        const out = el('div', {class: 'ospx-lookup-out'});
        const run = () => {
            const target = input.value.trim();
            if (!target) {
                return;
            }
            L.api.get(API + 'service/lookup', {target: target}).then(function (r) {
                util.clear(out);
                const cats = (r.data && r.data.categories) || [];
                const labels = {};
                (PX.catalog.categories || []).forEach((c) => { labels[c.id] = c.label; });
                out.appendChild(el('span', {text: cats.length ? cats.map((c) => labels[c] || c).join(', ') : tr.lookupNone}));
            });
        };
        input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); run(); } });
        return card(tr.lookup, [
            el('div', {class: 'ospx-lookup'}, [input, el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: run}}, el('span', {text: tr.lookupBtn}))]),
            out
        ]);
    }

    /* the AntiVirus engine is always on: only its behaviour while unavailable and the size limit are settings */
    function avEngineCard(status) {
        const failopen = el('select', {'data-osp-dropdown': 'plain', class: 'form-control input-sm'}, [
            el('option', {value: '1', text: tr.avFailOpenAllow}), el('option', {value: '0', text: tr.avFailOpenBlock})
        ]);
        const size = el('input', {type: 'number', min: '1', max: '200', class: 'form-control input-sm ospx-num'});
        /* the global "Inspection services" setting (File Filter page) wins when it blocks */
        const failNote = el('div', {class: 'ospl-muted ospx-small'});
        L.api.get(API + 'service/get_settings').then(function (r) {
            const s = (r.data && r.data.settings) || {};
            const closed = String(s.fail_closed) !== '0';
            failopen.value = closed || String(s.av_failopen) !== '1' ? '0' : '1';
            failopen.disabled = closed;
            size.value = s.av_max_size || '10';
            failNote.replaceChildren(el('span', {text: (closed ? tr.avFailGlobalBlock : tr.avFailGlobalPass) + ' '}),
                el('a', {href: '/ui/policy_proxy/filefilter', text: tr.avFailGlobalLink}));
        });
        const save = el('button', {type: 'button', class: 'btn btn-primary btn-xs', on: {click: function () {
            const btn = this;
            btn.disabled = true;
            const settings = {av_max_size: size.value};
            if (!failopen.disabled) {
                /* overridden while the global setting blocks: the stored choice is kept */
                settings.av_failopen = failopen.value;
            }
            L.api.post(API + 'service/set_av_settings', {settings: settings}).then(function (r) {
                btn.disabled = false;
                if (r.ok && r.data.result === 'saved') {
                    /* applied on save (no separate "Apply" step), the reloaded page shows the result */
                    OSP.AutoApply.run(API + 'service/apply').then(function (result) {
                        OSP.AutoApply.flash(PX_FLASH, result);
                        window.location.reload();
                    });
                } else {
                    BootstrapDialog.show({type: BootstrapDialog.TYPE_WARNING, title: tr.avEngine,
                        message: JSON.stringify((r.data && r.data.validations) || tr.failed)});
                }
            });
        }}}, el('span', {text: tr.saveSettings}));
        return card(tr.avEngine, [
            el('div', {class: 'ospl-muted ospx-small', text: tr.avEngineHelp}),
            kv(tr.avFailOpen, failopen),
            failNote,
            kv(tr.avMaxSize, size),
            el('div', {class: 'ospx-card-actions'}, [save])
        ], 'ospx-card--wide');
    }

    /* proxy-based content inspection services (File Filter, AntiVirus) down: block (default) or pass the transfers */
    function serviceCard() {
        const mode = el('select', {'data-osp-dropdown': 'plain', class: 'form-control input-sm', id: 'ospx_fail_closed'}, [
            el('option', {value: '1', text: tr.failBlock}), el('option', {value: '0', text: tr.failPass})
        ]);
        L.api.get(API + 'service/get_settings').then(function (r) {
            const s = (r.data && r.data.settings) || {};
            mode.value = String(s.fail_closed) === '0' ? '0' : '1';
        });
        const save = el('button', {type: 'button', class: 'btn btn-primary btn-xs', on: {click: function () {
            const btn = this;
            btn.disabled = true;
            L.api.post(API + 'service/set_service_settings', {settings: {fail_closed: mode.value}}).then(function (r) {
                btn.disabled = false;
                if (r.ok && r.data.result === 'saved') {
                    OSP.AutoApply.run(API + 'service/apply').then(function (result) {
                        OSP.AutoApply.flash(PX_FLASH, result);
                        window.location.reload();
                    });
                } else {
                    BootstrapDialog.show({type: BootstrapDialog.TYPE_WARNING, title: tr.failTitle,
                        message: JSON.stringify((r.data && r.data.validations) || tr.failed)});
                }
            });
        }}}, el('span', {text: tr.saveSettings}));
        return card(tr.failTitle, [
            el('label', {class: 'ospx-strong', for: 'ospx_fail_closed', text: tr.failLabel}),
            mode,
            el('div', {class: 'ospl-muted ospx-small', text: tr.failHelp}),
            el('div', {class: 'ospx-card-actions'}, [save])
        ], 'ospx-card--wide');
    }

    /* shared AntiVirus database (signatures + malware hash list): one line, configured in System > Firmware & Updates */
    function hashCard(status) {
        const h = status.hashes || {};
        const daily = status.signatures && status.signatures.daily;
        const text = fmt(daily ? tr.dbLine : (tr.dbLineNone || tr.dbLine), {
            s: daily ? fmtDate(daily) : '',
            b: h.builtin || 0,
            f: h.enabled ? (h.feed_entries || 0).toLocaleString() : tr.dbFeedOff,
            l: (h.learned_entries || 0).toLocaleString()
        });
        return card(tr.dbTitle, [
            el('div', {class: 'ospx-strong', text: text}),
            h.error ? el('div', {class: 'ospx-warn', text: String(h.error)}) : null,
            el('a', {href: '/ui/policy_updates#settings-av', text: tr.dbLink})
        ], 'ospx-card--wide');
    }

    function refreshStatus(type, catalog) {
        return L.api.get(API + 'service/status', {}, true).then(function (r) {
            if (r.ok) {
                paintStatus(type, r.data, catalog);
            }
            return r.data;
        });
    }

    /* list -------------------------------------------------------------------------------- */

    function buildList(type) {
        const cfg = TYPES[type];
        const columns = [
            {id: 'name', title: tr.name, minWidth: 200, grow: 2, fixed: true, render: (r) => nameCell(type, r), text: (r) => String(r.name)},
            {id: 'description', title: tr.comments, minWidth: 200, grow: 3, priority: 1, text: (r) => L.plainText(r.description || '')}
        ];
        if (type === 'webfilter') {
            columns.push({id: 'blocked', title: tr.blocked, minWidth: 120, grow: 0.6, priority: 2, text: (r) => String(r.blocked)});
            columns.push({id: 'url_rules', title: tr.urlRules, minWidth: 120, grow: 0.6, priority: 3, text: (r) => String(r.url_rules)});
        } else if (type === 'ssl') {
            const modes = {none: tr.modeNone, certificate: tr.modeCert, deep: tr.modeDeep};
            columns.push({id: 'mode', title: tr.method, minWidth: 170, grow: 1, priority: 2, text: (r) => modes[r.mode] || L.plainText(r['%mode'] || r.mode)});
        } else if (type === 'filefilter') {
            columns.push({id: 'rules_count', title: tr.ffRules, minWidth: 90, grow: 0.4, priority: 2, text: (r) => String(r.rules_count)});
            columns.push({id: 'blocked_types', title: tr.ffBlockedTypes, minWidth: 120, grow: 0.5, priority: 3, text: (r) => String(r.blocked_types)});
        } else {
            columns.push({id: 'protocols', title: tr.sectionProtocols, minWidth: 160, grow: 0.8, priority: 3, text: (r) => String(r.protocols || '')});
            columns.push({
                id: 'enabled', title: tr.avScan, minWidth: 140, grow: 0.5, priority: 2, align: 'center',
                render: (r) => L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled), text: (r) => (r.enabled === '1' ? tr.enabled : tr.disabled)
            });
        }
        /* where used (shared index): count from the search rows, click opens the panel */
        const pxRefs = OSP.Refs.tracker(type, (r) => r.uuid, (r) => String(r.name), (r) => parseInt(r.ref, 10) || 0);
        columns.push(pxRefs.column({title: tr.ref, priority: 1}));

        /* changes are applied right after saving (the engine's apply), toast or a "Retry" banner */
        sessionStorage.removeItem('ospolicy.pending.policy_proxy');
        const autoApply = OSP.AutoApply.attach('#ospx_list', {
            retryUrl: API + 'service/apply',
            flashKey: PX_FLASH,
            onApplied: () => refreshStatus(type, PX.catalog)
        });
        const list = new O.List('#ospx_list', {
            id: 'policy_proxy_' + type,
            /* L.api answers are decoded already (OSPolicy.util.decodeResponse): values as text only */
            load: () => L.api.search(API + type + '/search_item').then((rows) => (rows || []).map((r) => {
                Object.keys(r).forEach((k) => { r[k] = String(r[k]); });
                return r;
            })),
            columns: columns,
            views: [{id: 'name', label: tr.byName}],
            defaultView: 'name',
            isDisabled: () => false,
            label: (r) => String(r.name),
            removeBlocked: pxRefs.removeBlocked,
            onRemoveBlocked: pxRefs.onRemoveBlocked,
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.afterSave(L.api.sequential(rows, (row) => L.api.post(API + type + '/del_item/' + encodeURIComponent(row.uuid))))
                    .then((res) => { refreshStatus(type, PX.catalog); return res; })
            },
            empty: {text: tr[{webfilter: 'wfEmpty', ssl: 'sslEmpty', antivirus: 'avEmpty', filefilter: 'ffEmpty'}[type]],
                createLabel: tr[{webfilter: 'wfCreate', ssl: 'sslCreate', antivirus: 'avCreate', filefilter: 'ffCreate'}[type]]}
        });
        list.reload();
        void cfg;
    }

    /* editors ------------------------------------------------------------------------------ */

    function editorSections(type, catalog, caOptions, groups) {
        const head = [
            {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
            {id: 'description', type: 'textarea', label: tr.comments, rows: 2}
        ];
        if (type === 'webfilter') {
            const cats = (fs, action) => ((fs.get ? fs.get('block_categories') : fs.block_categories) || {})[action] || [];
            const uses = (action) => (values, fs) => cats(fs, action).length > 0;
            return [
                {id: 'general', title: '', fields: head},
                {id: 'categories', title: tr.sectionCategories, description: tr.catHelp, fields: [
                    {
                        id: 'block_categories', type: 'ospx_categories', noLabel: true, catalog: catalog, className: 'ospx-row-wide',
                        fromModel: (raw, record) => ({block: split(raw), monitor: split(record.monitor_categories),
                            warning: split(record.warning_categories), authenticate: split(record.auth_categories)}),
                        toModel: (v) => (v.block || []).join(','),
                        onChange: (v, fs) => {
                            ['quota', 'auth_category_groups'].forEach((id) => {
                                if (fs.widgets[id] && fs.widgets[id].refresh) {
                                    fs.widgets[id].refresh();
                                }
                            });
                        }
                    },
                    {
                        id: 'monitor_categories', type: 'hidden',
                        toModel: (v, fs) => cats(fs, 'monitor').join(',')
                    },
                    {
                        id: 'warning_categories', type: 'hidden',
                        toModel: (v, fs) => cats(fs, 'warning').join(',')
                    },
                    {
                        id: 'auth_categories', type: 'hidden',
                        toModel: (v, fs) => cats(fs, 'authenticate').join(',')
                    },
                    /* settings of Warning / Authenticate, only shown while a category uses them */
                    {id: 'warn_duration', type: 'ospx_duration', label: tr.warnInterval, help: tr.warnIntervalHelp,
                        visibleWhen: (values, fs) => cats(fs, 'warning').length > 0 || cats(fs, 'authenticate').length > 0},
                    {id: 'warning_prompt', type: 'toggle', label: tr.warnPrompt, help: tr.warnPromptHelp, visibleWhen: uses('warning'),
                        options: [{value: 'per-category', label: tr.perCategory}, {value: 'per-domain', label: tr.perDomain}]},
                    /* groups per Authenticate category; the profile-wide list of older versions is emptied on save */
                    {id: 'auth_category_groups', type: 'ospx_authgroups', label: tr.authGroups, help: tr.authGroupsHelp,
                        className: 'ospx-row-authgroups', catalog: catalog, groups: groups, visibleWhen: uses('authenticate'),
                        eligible: (fs) => cats(fs, 'authenticate')},
                    {id: 'auth_groups', type: 'hidden', toModel: () => ''}
                ]},
                {id: 'quotas', title: tr.sectionQuota, description: tr.quotaHelp, fields: [
                    {id: 'quota', type: 'ospx_quota', noLabel: true, className: 'ospx-row-wide', catalog: catalog,
                        eligible: (fs) => ['monitor', 'warning', 'authenticate'].reduce((acc, a) => acc.concat(cats(fs, a)), [])}
                ]},
                /* users may bypass blocked categories (override) */
                {id: 'override', title: tr.sectionOverride, description: tr.ovrHelp, fields: [
                    {id: 'override', type: 'switch', label: tr.ovrEnable, help: tr.ovrEnableHelp, onLabel: tr.on, offLabel: tr.off},
                    {id: 'override_auth', type: 'toggle', label: tr.ovrAuth, help: tr.ovrAuthHelp, visibleWhen: {field: 'override', is: '1'},
                        options: [{value: 'groups', label: tr.ovrAuthGroups}, {value: 'password', label: tr.ovrAuthPassword}]},
                    {id: 'override_groups', type: 'listbox', label: tr.ovrGroups, help: tr.ovrGroupsHelp, size: 5, multiple: true, separator: ',',
                        visibleWhen: [{field: 'override', is: '1'}, {field: 'override_auth', is: 'groups'}], options: groups},
                    {id: 'override_password', type: 'text', inputType: 'password', label: tr.ovrPassword, maxlength: 128,
                        hint: tr.ovrPasswordHint, help: tr.ovrPasswordHelp,
                        visibleWhen: [{field: 'override', is: '1'}, {field: 'override_auth', is: 'password'}]},
                    {id: 'override_scope', type: 'toggle', label: tr.ovrScope, help: tr.ovrScopeHelp,
                        visibleWhen: [{field: 'override', is: '1'}, {field: 'override_auth', is: 'groups'}],
                        options: [{value: 'ip', label: tr.ovrScopeIp}, {value: 'user', label: tr.ovrScopeUser}]},
                    {id: 'override_target', type: 'toggle', label: tr.ovrTarget, help: tr.ovrTargetHelp, visibleWhen: {field: 'override', is: '1'},
                        options: [{value: 'category', label: tr.ovrTargetCategory}, {value: 'domain', label: tr.ovrTargetDomain}]},
                    {id: 'override_duration', type: 'ospx_duration', label: tr.ovrDuration, help: tr.ovrDurationHelp,
                        visibleWhen: {field: 'override', is: '1'}}
                ]},
                {id: 'urls', title: tr.sectionUrls, description: tr.urlHelp, fields: [
                    {id: 'url_filter', type: 'ospx_urls', noLabel: true, className: 'ospx-row-wide'}
                ]},
                /* search engines: SafeSearch, YouTube Restricted Mode */
                {id: 'search', title: tr.sectionSearch, description: tr.searchHelp, fields: [
                    {id: 'safe_search', type: 'switch', label: tr.safeSearch, help: tr.safeSearchHelp, onLabel: tr.on, offLabel: tr.off},
                    {id: 'youtube_restrict', type: 'toggle', label: tr.youtube, help: tr.youtubeHelp,
                        options: [{value: 'off', label: tr.off}, {value: 'moderate', label: tr.youtubeModerate}, {value: 'strict', label: tr.youtubeStrict}]}
                ]},
                {id: 'logging', title: tr.sectionLogging, fields: [
                    {id: 'log_all', type: 'switch', label: tr.logAll, help: tr.logAllHelp, onLabel: tr.on, offLabel: tr.off}
                ]},
                /* the same profile in a flow-based policy runs in the policy's IPS instance: what changes there */
                {id: 'flow', title: tr.sectionFlow, fields: [
                    {id: 'flow_limits', type: 'static', noLabel: true, local: true, className: 'ospx-row-wide',
                        render: () => el('ul', {class: 'ospx-flow-limits'},
                            [1, 2, 3, 4, 5, 6].map((n) => el('li', {text: tr['flowLimit' + n]})))}
                ]}
            ];
        }
        if (type === 'ssl') {
            const groups = {};
            (catalog.groups || []).forEach((g) => { groups[g.id] = g.label; });
            /*
             * certificate checks ("cert_" fields): stored with the certificate inspection part of the profile
             * (SslCertChecks), certificate inspection only (flow-based policies run them)
             */
            const cv = {allow: 'accept', monitor: 'neutral', block: 'deny'};
            const checks = {field: 'mode', is: 'certificate'};
            const hostList = (id, label, help) => ({id: id, type: 'multitext', label: label, help: help, hint: 'example.com',
                visibleWhen: checks, fromModel: (raw) => split(raw), toModel: (v) => (Array.isArray(v) ? v : split(v)).join(',')});
            return [
                {id: 'general', title: '', fields: head},
                {id: 'ssl', title: tr.sectionSsl, fields: [
                    {id: 'mode', type: 'toggle', label: tr.method, help: tr.methodHelp,
                        options: [{value: 'certificate', label: tr.modeCert}, {value: 'deep', label: tr.modeDeep}, {value: 'none', label: tr.modeNone}]},
                    {id: 'ca', type: 'select', label: tr.caCert, help: tr.caHelp, visibleWhen: {field: 'mode', is: 'deep'},
                        options: [{value: '', label: tr.caDefault}].concat(caOptions)},
                    {id: 'ca_download', type: 'static', noLabel: true, local: true, visibleWhen: {field: 'mode', is: 'deep'},
                        render: (fs) => el('a', {class: 'btn btn-default btn-sm', href: API + 'ssl/download_ca/' + encodeURIComponent(fs.get('ca') || '')},
                            [icon('fa-download'), el('span', {text: tr.download})])},
                    {id: 'cert_bad_cert', type: 'toggle', label: tr.badCert, help: tr.badCertHelp, variants: cv, visibleWhen: checks},
                    {id: 'untrusted', type: 'toggle', label: tr.untrusted, help: tr.untrustedHelp, visibleWhen: {field: 'mode', is: 'deep'},
                        variants: {allow: 'neutral', block: 'neutral'}},
                    {id: 'cert_expired', type: 'toggle', label: tr.expired, help: tr.expiredHelp, variants: cv, visibleWhen: checks},
                    {id: 'cert_legacy_tls', type: 'toggle', label: tr.legacyTls, help: tr.legacyTlsHelp, variants: cv, visibleWhen: checks},
                    {id: 'cert_no_sni', type: 'toggle', label: tr.noSni, help: tr.noSniHelp, variants: cv, visibleWhen: checks},
                    {id: 'cert_quic', type: 'toggle', label: tr.quic, help: tr.quicHelp, variants: {allow: 'neutral', block: 'deny'},
                        visibleWhen: checks},
                    {id: 'checks_note', type: 'static', noLabel: true, local: true, text: tr.checksNote, visibleWhen: checks},
                    {id: 'ports', type: 'static', label: tr.inspectedPorts, local: true, text: tr.portsText, visibleWhen: {field: 'mode', not: 'none'}}
                ]},
                {id: 'names', title: tr.sectionServerNames, fields: [
                    hostList('cert_sni_block', tr.sniBlock, tr.sniBlockHelp),
                    hostList('cert_sni_monitor', tr.sniMonitor, tr.sniMonitorHelp)
                ]},
                {id: 'exempt', title: tr.sectionExempt, fields: [
                    {id: 'exempt_categories', type: 'listbox', label: tr.exemptCats, help: tr.exemptCatsHelp, size: 10, multiple: true,
                        visibleWhen: {field: 'mode', is: 'deep'},
                        options: (catalog.categories || []).map((c) => ({value: c.id, label: c.label, optgroup: groups[c.group]}))},
                    Object.assign(hostList('exempt_hosts', tr.exemptHosts, tr.exemptHostsHelp), {hint: '*.example.com',
                        visibleWhen: {field: 'mode', not: 'none'}, toModel: (v) => (Array.isArray(v) ? v : split(v)).join('\n')})
                ]},
                {id: 'failure', title: tr.sectionAdvanced, fields: [
                    {id: 'cert_fail_mode', type: 'toggle', label: tr.failMode, help: tr.failModeHelp, variants: {open: 'accept', closed: 'deny'},
                        visibleWhen: checks}
                ]}
            ];
        }
        if (type === 'filefilter') {
            return [
                {id: 'general', title: '', fields: head},
                {id: 'rules', title: tr.ffRules, description: tr.ffRulesHelp, fields: [
                    {id: 'rules', type: 'ospx_ffrules', noLabel: true, className: 'ospx-row-wide', catalog: fileTypes}
                ]},
                {id: 'logging', title: tr.sectionLogging, fields: [
                    {id: 'log_all', type: 'switch', label: tr.ffLogAll, help: tr.ffLogAllHelp, onLabel: tr.on, offLabel: tr.off}
                ]},
                {id: 'modes', title: tr.ffModes, fields: [
                    {id: 'mode_limits', type: 'static', noLabel: true, local: true, className: 'ospx-row-wide',
                        render: () => el('ul', {class: 'ospx-flow-limits'}, [1, 2, 3, 4].map((n) => el('li', {text: tr['ffLimit' + n]})))}
                ]}
            ];
        }
        const sw = (id, label, help) => ({id: id, type: 'switch', label: label, help: help, onLabel: tr.on, offLabel: tr.off});
        return [
            {id: 'general', title: '', fields: head.concat([
                {id: 'enabled', type: 'switch', label: tr.avScan, onLabel: tr.block, offLabel: tr.off}
            ])},
            {id: 'protocols', title: tr.sectionProtocols, description: tr.protocolsHelp, fields: [
                sw('http', tr.http, tr.httpHelp),
                sw('smtp', tr.smtp, tr.flowOnly),
                sw('ftp', tr.ftp, tr.flowOnly),
                sw('cifs', tr.cifs, tr.flowOnly),
                {id: 'other_note', type: 'static', noLabel: true, local: true, text: tr.otherProtocols},
                {id: 'https_note', type: 'static', noLabel: true, local: true, text: tr.httpsNote}
            ]},
            {id: 'options', title: tr.sectionAvOptions, fields: [
                sw('email_exe', tr.emailExe, tr.emailExeHelp),
                sw('mobile', tr.mobile, tr.mobileHelp)
            ]},
            {id: 'flow', title: tr.sectionFlow, fields: [
                sw('flow_scan', tr.flowScan, tr.flowScanHelp),
                Object.assign(sw('flow_hold', tr.flowHold, tr.flowHoldHelp), {visibleWhen: {field: 'flow_scan', is: '1'}}),
                {id: 'flow_hold_max', type: 'number', label: tr.flowHoldMax, help: tr.flowHoldMaxHelp, min: 1, max: 200,
                    visibleWhen: [{field: 'flow_scan', is: '1'}, {field: 'flow_hold', is: '1'}]},
                {id: 'av_flow_limits', type: 'static', noLabel: true, local: true, className: 'ospx-row-wide',
                    render: () => el('ul', {class: 'ospx-flow-limits'}, [1, 2, 3, 4].map((n) => el('li', {text: tr['avFlowLimit' + n]})))}
            ]}
        ];
    }

    let fileTypes = {groups: [], types: []};

    function buildEditor(type, route, catalog) {
        const titles = {
            webfilter: [tr.wfNew, tr.wfEdit, tr.wfClone],
            ssl: [tr.sslNew, tr.sslEdit, tr.sslClone],
            antivirus: [tr.avNew, tr.avEdit, tr.avClone],
            filefilter: [tr.ffNew, tr.ffEdit, tr.ffClone]
        }[type];
        const caPromise = type === 'ssl' ? L.api.get(API + 'ssl/ca').then((r) => (r.data && r.data.options) || []) : Promise.resolve([]);
        const groupPromise = type === 'webfilter' ? L.api.get(API + 'webfilter/auth_groups').then((r) => (r.data && r.data.options) || [])
            : Promise.resolve([]);
        const typePromise = type === 'filefilter' ? L.api.get(API + 'filefilter/types').then((r) => (r.data && r.data.types ? r.data : fileTypes))
            : Promise.resolve(fileTypes);
        Promise.all([caPromise, groupPromise, typePromise]).then(function (res) {
            const caOptions = res[0];
            const groupOptions = res[1];
            fileTypes = res[2];
            const form = new OSP.Form('#ospx_editor', {
                modelKey: type,
                getUrl: API + type + '/get_item/',
                addUrl: API + type + '/add_item',
                setUrl: API + type + '/set_item/',
                uuid: route.mode === 'edit' ? route.uuid : '',
                clone: route.mode === 'clone' ? route.uuid : '',
                sections: editorSections(type, catalog, caOptions, groupOptions),
                returnUrl: window.location.pathname,
                onSaved: (data, f) => OSP.AutoApply.run(API + 'service/apply').then((result) => (
                    /* SSL/SSH: the certificate checks run in the inspection instances of flow-based policies */
                    type === 'ssl' && result.applied ? OSP.AutoApply.run(IPS_APPLY) : result
                )).then((result) => {
                    OSP.AutoApply.flash(PX_FLASH, result);
                    f.leave();
                }),
                title: (f) => (f.clone ? titles[2] : (f.isNew ? titles[0] : (f.record && f.record.is_readonly === '1' && type === 'ssl' ? tr.sslView : titles[1]))),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                onLoaded: function (f) {
                    O.compactHelp(f);
                    if (f.record && f.record.is_readonly === '1') {
                        Object.keys(f.fieldset.widgets).forEach((id) => {
                            const w = f.fieldset.widgets[id];
                            if (w && typeof w.setDisabled === 'function') {
                                w.setDisabled(true);
                            }
                        });
                        f.saveBtn.hidden = true;
                        f.root.insertBefore(el('div', {class: 'alert alert-info ospx-alert'}, [icon('fa-lock'), el('span', {text: ' ' + tr.readOnly})]),
                            f.root.firstChild);
                    }
                }
            });
            form.load();
        });
    }

    /* entry ------------------------------------------------------------------------------- */

    PX.init = function (type, strings) {
        tr = decodeAll(Object.assign({}, strings));
        OSP.setUi({helpIcons: true, infoTabs: true});
        const route = O.watchRoute();
        O.page('#ospx_page');
        L.api.get(API + 'webfilter/categories', {}, true).then(function (r) {
            const catalog = r.ok ? r.data : {groups: [], categories: []};
            PX.catalog = catalog;
            if (route.mode === 'list') {
                document.getElementById('ospx_editor').hidden = true;
                refreshStatus(type, catalog);
                buildList(type);
            } else {
                document.getElementById('ospx_list').hidden = true;
                document.getElementById('ospx_status').hidden = true;
                buildEditor(type, route, catalog);
            }
        });
    };
})(window, jQuery);
