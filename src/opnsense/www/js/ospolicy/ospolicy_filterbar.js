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
 *
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Filter bar for client side lists, with the query syntax of the Log & Report pages:
 *   field:value  field:v1,v2 (OR)  !field:value / field!=value (NOT)  field~text (contains)  field^text (starts)
 *   field>N / field<N (numbers, or durations like 30s 15m 1h 2d for time fields)  ip:192.0.2.0/24 (subnet)
 *   wildcards * and ? in values, "quoted values", bare words search all text fields.
 * Filters show as chips (click: edit, x: remove), "+" lists the fields, values get suggestions from the rows.
 *
 *   const bar = new OSPolicy.FilterBar('#target', {
 *       fields: {interface: {label: 'Interface', type: 'text'|'ip'|'mac'|'time', get: (row) => value | [values],
 *                            values: [..] (fixed suggestions)}, ...},
 *       aliases: {host: 'device'}, storageKey: 'ospolicy.filter.page', onChange: (bar) => list.reload(),
 *       suggest: (field) => [rows]   (current rows for value suggestions), i18n: {...}
 *   });
 *   bar.match(row) => bool, bar.filters, bar.setQuery(text)
 *
 * Time fields: get() returns seconds relative to now (age for "last seen", remaining time for "expires"),
 * so last_seen<1h means seen within the last hour, expires<1h means expiring within the hour.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;

    const OPS = {':': 'eq', '=': 'eq', '!=': 'eq', '~': 'contains', '^': 'starts', '>': 'gt', '>=': 'gt', '<': 'lt', '<=': 'lt'};
    const SYMBOL = {eq: ':', contains: '~', starts: '^', gt: '>', lt: '<'};

    /* split outside double quotes, quotes removed (\" and \\ escapes), as the Log & Report parser */
    function splitQuoted(text, separator) {
        const result = [];
        let current = '';
        let quoted = false;
        let touched = false;
        for (let i = 0; i < text.length; i++) {
            const c = text[i];
            if (c === '\\' && quoted && i + 1 < text.length) {
                current += text[++i];
            } else if (c === '"') {
                quoted = !quoted;
                touched = true;
            } else if (!quoted && separator.test(c)) {
                if (current !== '' || touched) {
                    result.push(current);
                }
                current = '';
                touched = false;
            } else {
                current += c;
            }
        }
        if (current !== '' || touched) {
            result.push(current);
        }
        return result;
    }

    function tokenize(text) {
        const tokens = [];
        let current = '';
        let quoted = false;
        for (let i = 0; i < text.length; i++) {
            const c = text[i];
            if (c === '\\' && quoted && i + 1 < text.length) {
                current += c + text[++i];
                continue;
            }
            if (c === '"') {
                quoted = !quoted;
            }
            if (!quoted && /\s/.test(c)) {
                if (current) {
                    tokens.push(current);
                }
                current = '';
            } else {
                current += c;
            }
        }
        if (current) {
            tokens.push(current);
        }
        return tokens;
    }

    const quote = (v) => (v === '' || /[\s,"\\]/.test(v) ? '"' + v.replace(/(["\\])/g, '\\$1') + '"' : v);

    /* "1h" "30m" "2d" "45s" "90" => seconds */
    function duration(text) {
        const m = /^(\d+(?:\.\d+)?)\s*([smhdw]?)$/i.exec(String(text).trim());
        if (!m) {
            return null;
        }
        return parseFloat(m[1]) * ({'': 1, s: 1, m: 60, h: 3600, d: 86400, w: 604800})[m[2].toLowerCase()];
    }

    function wildcard(pattern) {
        return new RegExp('^' + String(pattern).toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
    }

    /* IPv4 / IPv6 address inside a prefix */
    function toBits(ip) {
        if (util.isIPv4(ip)) {
            return ip.split('.').map((o) => parseInt(o, 10).toString(2).padStart(8, '0')).join('');
        }
        if (!util.isIPv6(ip)) {
            return null;
        }
        const halves = ip.toLowerCase().split('::');
        const head = halves[0] ? halves[0].split(':') : [];
        const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
        const parts = head.concat(new Array(8 - head.length - tail.length).fill('0'), tail);
        return parts.map((h) => parseInt(h || '0', 16).toString(2).padStart(16, '0')).join('');
    }
    function inSubnet(ip, cidr) {
        const [net, len] = String(cidr).split('/');
        const a = toBits(String(ip));
        const b = toBits(net);
        const n = parseInt(len, 10);
        return !!a && !!b && a.length === b.length && n >= 0 && a.substring(0, n) === b.substring(0, n);
    }

    class FilterBar {
        constructor(target, opts) {
            this.root = typeof target === 'string' ? document.querySelector(target) : target;
            this.opts = Object.assign({fields: {}, aliases: {}}, opts || {});
            this.t = Object.assign({
                placeholder: 'Filter, e.g. interface:LAN status:leased ip:192.0.2.0/24',
                addFilter: 'Add filter', clear: 'Clear', fields: 'Fields', apply: 'Apply', cancel: 'Cancel', not: 'NOT',
                unknownField: 'Unknown field', suggestions: 'Suggestions', is: 'is', contains: 'contains', starts: 'starts with',
                gt: 'greater than', lt: 'less than', value: 'Value'
            }, this.opts.i18n || {});
            this.filters = [];
            this.errors = [];
            this._build();
            const saved = this.opts.storageKey ? sessionStorage.getItem(this.opts.storageKey) : null;
            if (saved) {
                this.setQuery(saved, true);
            }
        }

        _build() {
            this.chips = el('span', {class: 'ospf-chips'});
            this.input = el('input', {type: 'text', class: 'ospf-input', placeholder: this.t.placeholder, autocomplete: 'off',
                spellcheck: 'false', 'aria-label': this.t.placeholder, on: {keydown: (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        this.addText(this.input.value);
                    } else if (e.key === 'Backspace' && this.input.value === '' && this.filters.length) {
                        this.filters.pop();
                        this._changed();
                    }
                }}});
            this.errorNode = el('div', {class: 'ospf-error', hidden: true});
            const add = el('button', {type: 'button', class: 'ospf-add', title: this.t.addFilter, 'aria-label': this.t.addFilter,
                on: {click: () => this._fieldList(add)}}, icon('fa-plus-circle'));
            const clearBtn = el('button', {type: 'button', class: 'ospf-clear', title: this.t.clear, 'aria-label': this.t.clear,
                on: {click: () => { this.filters = []; this.input.value = ''; this._changed(); }}}, icon('fa-times'));
            this.node = el('div', {class: 'ospf-bar'}, [add, icon('fa-search ospf-icon'), this.chips, this.input, clearBtn]);
            clear(this.root);
            this.root.appendChild(this.node);
            this.root.appendChild(this.errorNode);
            document.addEventListener('mousedown', (e) => {
                if (this.pop && !this.pop.contains(e.target)) {
                    this._closePop();
                }
            });
        }

        _field(name) {
            const key = this.opts.aliases[name] || name;
            return this.opts.fields[key] ? key : null;
        }

        /** parse query text into filters (appended) */
        addText(text) {
            this.errors = [];
            const rest = [];
            tokenize(text).forEach((token) => {
                const bare = token.replace(/^!/, '');
                const ipLike = util.isIPv4(bare.split('/')[0]) || util.isIPv6(bare.split('/')[0]);
                const m = ipLike ? null : /^(!?)([A-Za-z_]+)(!=|>=|<=|:|=|~|\^|>|<)(.*)$/.exec(token);
                if (m) {
                    const field = this._field(m[2].toLowerCase());
                    if (!field) {
                        this.errors.push(this.t.unknownField + ': ' + m[2]);
                        rest.push(token);
                        return;
                    }
                    const values = splitQuoted(m[4], /,/).filter((v) => v !== '');
                    if (values.length) {
                        this.filters.push({field: field, op: OPS[m[3]], values: values, negate: m[1] === '!' || m[3] === '!='});
                    }
                } else {
                    const negate = token.startsWith('!');
                    const value = splitQuoted(bare, /\s/).join(' ');
                    if (ipLike && this._field('ip')) {
                        this.filters.push({field: 'ip', op: 'eq', values: [value], negate: negate});
                    } else {
                        this.filters.push({field: '*', op: 'contains', values: [value], negate: negate});
                    }
                }
            });
            this.input.value = rest.join(' ');
            this._changed();
        }

        setQuery(text, silent) {
            this.filters = [];
            this.input.value = '';
            this.addText(text || '');
            if (!silent) {
                this._changed();
            }
        }

        query() {
            return this.filters.map((f) => (f.negate ? '!' : '') + (f.field === '*' ? '' : f.field + SYMBOL[f.op]) +
                f.values.map(quote).join(',')).join(' ');
        }

        _changed() {
            this._paintChips();
            this.errorNode.textContent = this.errors.join(' · ');
            this.errorNode.hidden = !this.errors.length;
            if (this.opts.storageKey) {
                sessionStorage.setItem(this.opts.storageKey, this.query());
            }
            if (typeof this.opts.onChange === 'function') {
                this.opts.onChange(this);
            }
        }

        _label(f) {
            if (f.field === '*') {
                return (f.negate ? this.t.not + ' ' : '') + f.values.join(', ');
            }
            const spec = this.opts.fields[f.field];
            const op = {eq: f.negate ? '≠' : '=', contains: (f.negate ? '!' : '') + '~', starts: (f.negate ? '!' : '') + '^',
                gt: f.negate ? '≤' : '>', lt: f.negate ? '≥' : '<'}[f.op];
            return (spec.label || f.field) + ' ' + op + ' ' + f.values.join(', ');
        }

        _paintChips() {
            clear(this.chips);
            this.filters.forEach((f, idx) => {
                const chip = el('span', {class: ['ospf-chip', f.negate ? 'is-neg' : ''], title: this.query()}, [
                    el('span', {class: 'ospf-chip-text', text: this._label(f), on: {click: () => f.field !== '*' && this._editor(f.field, idx, chip)}}),
                    el('button', {type: 'button', class: 'ospf-chip-remove', 'aria-label': this.t.clear, on: {click: () => {
                        this.filters.splice(idx, 1);
                        this._changed();
                    }}}, icon('fa-times'))
                ]);
                this.chips.appendChild(chip);
            });
        }

        _closePop() {
            if (this.pop) {
                this.pop.remove();
                this.pop = null;
            }
        }

        _place(pop, anchor) {
            document.body.appendChild(pop);
            const rect = anchor.getBoundingClientRect();
            pop.style.top = (rect.bottom + window.scrollY + 4) + 'px';
            pop.style.left = Math.max(8, Math.min(rect.left + window.scrollX,
                window.scrollX + document.documentElement.clientWidth - pop.offsetWidth - 8)) + 'px';
            this.pop = pop;
        }

        _fieldList(anchor) {
            this._closePop();
            const pop = el('div', {class: 'ospf-pop', role: 'menu'}, [el('div', {class: 'ospf-pop-title', text: this.t.fields})]
                .concat(Object.keys(this.opts.fields).map((key) => el('button', {type: 'button', class: 'ospf-pop-item', on: {click: () => {
                    this._closePop();
                    this._editor(key, null, anchor);
                }}}, [el('span', {text: this.opts.fields[key].label || key}), el('code', {text: key})]))));
            this._place(pop, anchor);
        }

        /** value editor of one field: operator, NOT, values with suggestions from the current rows */
        _editor(field, idx, anchor) {
            this._closePop();
            const spec = this.opts.fields[field];
            const current = idx === null ? {field: field, op: spec.type === 'time' ? 'lt' : 'eq', values: [], negate: false}
                : JSON.parse(JSON.stringify(this.filters[idx]));
            const ops = spec.type === 'time' ? ['lt', 'gt'] : ['eq', 'contains', 'starts'];
            const seg = el('div', {class: 'btn-group ospf-ops'});
            const paintOps = () => {
                clear(seg);
                ops.forEach((op) => seg.appendChild(el('button', {type: 'button', class: ['btn btn-default btn-xs', op === current.op ? 'active' : ''],
                    text: this.t[op === 'eq' ? 'is' : op], on: {click: () => { current.op = op; paintOps(); }}})));
            };
            paintOps();
            const negate = el('input', {type: 'checkbox', checked: current.negate, on: {change: (e) => { current.negate = e.target.checked; }}});
            const valuesNode = el('div', {class: 'ospf-values'});
            const input = el('input', {type: 'text', class: 'form-control input-sm', placeholder: spec.hint || this.t.value, autocomplete: 'off'});
            const sugg = el('div', {class: 'ospf-sugg'});
            const paintValues = () => {
                clear(valuesNode);
                current.values.forEach((v, i) => valuesNode.appendChild(el('span', {class: 'ospf-chip'}, [el('span', {text: v}),
                    el('button', {type: 'button', class: 'ospf-chip-remove', on: {click: () => { current.values.splice(i, 1); paintValues(); paintSugg(); }}},
                        icon('fa-times'))])));
            };
            /* distinct values of the current rows, most frequent first */
            const counts = {};
            (spec.values || []).forEach((v) => { counts[v] = counts[v] || 0; });
            if (spec.type !== 'time' && typeof this.opts.suggest === 'function') {
                (this.opts.suggest(field) || []).forEach((row) => {
                    [].concat(spec.get(row)).filter((v) => v !== undefined && v !== null && v !== '').forEach((v) => {
                        counts[String(v)] = (counts[String(v)] || 0) + 1;
                    });
                });
            }
            const paintSugg = () => {
                clear(sugg);
                const needle = input.value.trim().toLowerCase();
                Object.keys(counts).filter((v) => !needle || v.toLowerCase().includes(needle))
                    .sort((a, b) => counts[b] - counts[a] || a.localeCompare(b)).slice(0, 12).forEach((v) => {
                        sugg.appendChild(el('button', {type: 'button', class: ['ospf-pop-item', current.values.indexOf(v) !== -1 ? 'is-on' : ''],
                            on: {click: () => {
                                const pos = current.values.indexOf(v);
                                if (pos === -1) {
                                    current.values.push(v);
                                } else {
                                    current.values.splice(pos, 1);
                                }
                                paintValues();
                                paintSugg();
                            }}}, [el('span', {text: v}), counts[v] ? el('span', {class: 'ospf-count', text: String(counts[v])}) : null]));
                    });
            };
            const addTyped = () => {
                splitQuoted(input.value, /,/).map((v) => v.trim()).filter((v) => v && current.values.indexOf(v) === -1)
                    .forEach((v) => current.values.push(v));
                input.value = '';
                paintValues();
            };
            const apply = () => {
                addTyped();
                if (current.values.length) {
                    if (idx === null) {
                        this.filters.push(current);
                    } else {
                        this.filters[idx] = current;
                    }
                } else if (idx !== null) {
                    this.filters.splice(idx, 1);
                }
                this._closePop();
                this._changed();
            };
            input.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    if (input.value.trim() === '') {
                        apply();
                    } else {
                        addTyped();
                    }
                } else if (e.key === 'Escape') {
                    this._closePop();
                }
            });
            input.addEventListener('input', paintSugg);
            const pop = el('div', {class: 'ospf-pop ospf-editor'}, [
                el('div', {class: 'ospf-pop-title', text: spec.label || field}),
                el('div', {class: 'ospf-oprow'}, [seg, el('label', {class: 'ospf-not'}, [negate, el('span', {text: ' ' + this.t.not})])]),
                valuesNode, input,
                spec.type === 'time' ? null : el('div', {class: 'ospf-sugg-title', text: this.t.suggestions}), sugg,
                el('div', {class: 'ospf-foot'}, [
                    el('button', {type: 'button', class: 'btn btn-primary btn-sm', text: this.t.apply, on: {click: apply}}),
                    el('button', {type: 'button', class: 'btn btn-default btn-sm', text: this.t.cancel, on: {click: () => this._closePop()}})
                ])
            ]);
            paintValues();
            paintSugg();
            this._place(pop, anchor);
            input.focus();
        }

        /** one value against one filter value */
        _test(spec, op, actual, wanted) {
            if (actual === undefined || actual === null || actual === '') {
                return false;
            }
            if (spec.type === 'time') {
                const secs = duration(wanted);
                return secs !== null && (op === 'gt' ? actual > secs : actual < secs);
            }
            const a = String(actual).toLowerCase();
            const w = String(wanted).toLowerCase();
            if (spec.type === 'ip' && op === 'eq' && w.includes('/')) {
                return inSubnet(a, w);
            }
            if (op === 'contains') {
                return a.includes(w);
            }
            if (op === 'starts') {
                return a.startsWith(w);
            }
            if (op === 'gt' || op === 'lt') {
                const x = parseFloat(a);
                const y = parseFloat(w);
                return !isNaN(x) && !isNaN(y) && (op === 'gt' ? x > y : x < y);
            }
            return /[*?]/.test(w) ? wildcard(w).test(a) : a === w;
        }

        /** does a row pass all filters (AND; values of one filter OR) */
        match(row) {
            return this.filters.every((f) => {
                let hit;
                if (f.field === '*') {
                    const text = Object.keys(this.opts.fields).filter((k) => this.opts.fields[k].type !== 'time')
                        .map((k) => [].concat(this.opts.fields[k].get(row)).join(' ')).join(' ').toLowerCase();
                    hit = f.values.some((v) => (/[*?]/.test(v) ? text.split(/\s+/).some((w) => wildcard(v).test(w)) : text.includes(v.toLowerCase())));
                } else {
                    const spec = this.opts.fields[f.field];
                    const actual = [].concat(spec.get(row));
                    hit = f.values.some((v) => actual.some((a) => this._test(spec, f.op, a, v)));
                }
                return f.negate ? !hit : hit;
            });
        }
    }

    OSP.FilterBar = FilterBar;
})(window);
