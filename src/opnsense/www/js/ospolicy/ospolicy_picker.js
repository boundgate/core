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
 * os-policy "Select Entries" picker: right hand slide-out with search, tabs per object type,
 * multi select, nested "+ Create" forms and a compatibility filter hook.
 *
 * Load after ospolicy_form.js. Registers the "picker" field type for OSPolicy.Form.
 *
 * Source spec, one tab each:
 *   {
 *     id, label, icon,
 *     url, method ('GET' | 'POST'), data      endpoint returning {rows: [{value, label, type, description}]}
 *     transform(response) => rows | Promise    adapter for endpoints with another shape
 *     rows: array | function(ctx) => rows | Promise   static / computed rows instead of url
 *     optional (default true)                  hide the tab when the endpoint fails (404, 403, ...)
 *     hideWhenEmpty                            hide the tab when it has no rows and no create / free entry
 *     freeEntry: {validate(text) => bool, describe(text) => {type, description, family}}
 *                                              offer the search text as a new entry when valid
 *     create: {title, fields, submit}          "+ Create" nested form, see OSPolicy.Picker.creators
 *     create: {editor: url, title, value}      "+ Create" opens the object's own editor in the panel (embedded page,
 *                                              see OSPolicy.Form embedded mode); the saved object is selected (by
 *                                              uuid, value 'name': by name)
 *     emptyText                                shown when the tab has no rows
 *   }
 * Rows: {value, label, type, description, family ('inet' | 'inet6' | 'both' | ''),
 *        badges: [{text, title, kind}] small tags after the label (e.g. IP version, origin, state),
 *        warn: text shown as a warning on the selected chip (e.g. "no data yet")}.
 * Picker field option partition(value) => key: values of different keys are never selected together (e.g.
 * addresses and internet services on one side of a policy), picking one drops the others.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    if (!OSP || !OSP.util) {
        throw new Error('ospolicy_picker.js requires ospolicy_form.js');
    }
    const el = OSP.util.el;
    const append = OSP.util.append;
    const icon = OSP.util.icon;
    const clear = OSP.util.clear;
    const i18n = OSP.i18n;

    /* defaults only, strings set by the page (OSPolicy.setI18n) win */
    const defaults = {
        newAddress: 'New Address',
        newCountries: 'New Country Address',
        newService: 'New Service',
        name: 'Name',
        type: 'Type',
        content: 'Content',
        description: 'Description',
        countries: 'Countries',
        protocol: 'Protocol',
        dstPorts: 'Destination ports',
        srcPorts: 'Source ports',
        icmpType: 'ICMP type',
        ipProto: 'IP protocol number',
        hosts: 'Host(s)',
        networks: 'Network(s)',
        kSubnet: 'Subnet',
        kRange: 'IP Range',
        kFqdn: 'FQDN',
        ipNetmask: 'IP/Netmask',
        ipRange: 'IP Range',
        subnetHelp: 'Addresses or networks in CIDR notation, IPv4 and IPv6, one per line.',
        rangeHelp: 'First and last address, e.g. 192.0.2.10-192.0.2.20, one range per line.',
        fqdnHelp: 'Hostnames are resolved periodically, e.g. www.example.com, one per line.',
        comments: 'Comments',
        aliasNameHelp: 'Letters, digits and underscores, up to 32 characters.',
        aliasContentHelp: 'One entry per line (or comma separated).',
        geoipHelp: 'Country addresses require the GeoIP source in Firewall: Aliases to be configured.',
        portsHelp: 'One port or range per row, e.g. 443 or 8000-8080. Empty matches any port.',
        addPort: 'Add port',
        badPort: 'Enter a port (1-65535) or a range, e.g. 8000-8080.',
        any: 'any',
        selectedHeading: 'Selected',
        category: 'Category',
        other: 'Other',
        /* address display names / families (os-policy Addresses) */
        addressNameHelp: 'Up to 79 letters, digits, spaces and - _ . characters.',
        blockedIncompatible: '%s not compatible with the current settings (greyed out)',
        onlyV4: 'IPv4 only, this policy matches IPv6',
        onlyV6: 'IPv6 only, this policy matches IPv4',
        ignoresV6: 'IPv6 entries ignored',
        ignoresV4: 'IPv4 entries ignored'
    };
    Object.keys(defaults).forEach((key) => {
        if (!(key in i18n)) {
            i18n[key] = defaults[key];
        }
    });

    /* ------------------------------------------------------------------------------------ */
    /* slide-out panels                                                                     */
    /* ------------------------------------------------------------------------------------ */

    const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), ' +
        'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

    let keysBound = false;
    function bindKeys() {
        if (keysBound) {
            return;
        }
        keysBound = true;
        /* capture phase: the top layer handles keys before the page form sees them */
        document.addEventListener('keydown', function (e) {
            const stack = OSP.layers.stack;
            const top = stack[stack.length - 1];
            if (!top) {
                return;
            }
            if (typeof top.onKey === 'function' && top.onKey(e) === true) {
                e.preventDefault();
                e.stopPropagation();
                return;
            }
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                top.close();
            } else if (e.key === 'Tab') {
                const nodes = Array.from(top.panel.querySelectorAll(FOCUSABLE)).filter((n) => n.offsetParent !== null);
                if (!nodes.length) {
                    return;
                }
                const first = nodes[0];
                const last = nodes[nodes.length - 1];
                if (!top.panel.contains(document.activeElement)) {
                    e.preventDefault();
                    first.focus();
                } else if (e.shiftKey && document.activeElement === first) {
                    e.preventDefault();
                    last.focus();
                } else if (!e.shiftKey && document.activeElement === last) {
                    e.preventDefault();
                    first.focus();
                }
            }
        }, true);
    }

    /* bottom edge of a fixed page header (if any), docked panels start below it */
    function dockTop() {
        const header = document.querySelector('.navbar-fixed-top, header.page-head');
        if (!header) {
            return 0;
        }
        const pos = window.getComputedStyle(header).position;
        const rect = header.getBoundingClientRect();
        return (pos === 'fixed' || pos === 'sticky') && rect.bottom > 0 && rect.bottom < window.innerHeight / 3
            ? Math.round(rect.bottom) : 0;
    }

    const Slideout = {
        /**
         * @param {object} opts {title, subtitle, body: Node|Node[], footer: Node[], size: 'wide'|'narrow',
         *                       onClose(), onKey(event) => true when handled, initialFocus: Node}
         * @return {object} {panel, body, close(), setTitle(text)}
         */
        open: function (opts) {
            bindKeys();
            OSP.applyTheme();
            const stack = OSP.layers.stack;
            const level = stack.length;
            const returnFocus = document.activeElement;
            const titleId = OSP.util.uniqueId('osp_so_title');
            const titleNode = el('h3', {class: 'osp-slideout-title', id: titleId, text: opts.title || ''});
            const body = el('div', {class: 'osp-slideout-body'}, opts.body);
            /* docked: below the page header, next to the form, without dimming the page */
            const docked = opts.docked === undefined ? !!(OSP.ui && OSP.ui.dockedPicker) : !!opts.docked;
            const backdrop = el('div', {
                class: ['osp-backdrop', docked ? 'osp-backdrop--clear' : ''],
                style: {zIndex: String(1060 + level * 2)}
            });
            const panel = el('div', {
                class: ['osp-slideout', 'osp-slideout--' + (opts.size || 'wide'), level ? 'osp-slideout--nested' : '',
                    docked ? 'osp-slideout--docked' : ''],
                role: 'dialog',
                'aria-modal': 'true',
                'aria-labelledby': titleId,
                tabIndex: -1,
                style: {zIndex: String(1061 + level * 2)}
            }, [
                el('div', {class: 'osp-slideout-head'}, [
                    el('div', {class: 'osp-slideout-titles'}, [
                        titleNode,
                        opts.subtitle ? el('div', {class: 'osp-slideout-subtitle', text: opts.subtitle}) : null
                    ]),
                    el('button', {
                        type: 'button',
                        class: 'osp-slideout-close',
                        'aria-label': i18n.close,
                        title: i18n.close,
                        on: {click: () => layer.close()}
                    }, icon('fa-times'))
                ]),
                body,
                opts.footer ? el('div', {class: 'osp-slideout-foot'}, opts.footer) : null
            ]);

            let closed = false;
            const layer = {
                panel: panel,
                body: body,
                onKey: opts.onKey,
                setTitle: (text) => { titleNode.textContent = text; },
                close: function () {
                    if (closed) {
                        return;
                    }
                    closed = true;
                    const idx = stack.indexOf(layer);
                    if (idx !== -1) {
                        stack.splice(idx, 1);
                    }
                    const below = stack[stack.length - 1];
                    if (below) {
                        below.panel.classList.remove('osp-slideout--behind');
                    } else {
                        document.body.classList.remove('osp-noscroll');
                    }
                    panel.classList.remove('is-open');
                    backdrop.classList.remove('is-open');
                    window.setTimeout(() => {
                        panel.remove();
                        backdrop.remove();
                    }, 240);
                    if (returnFocus && typeof returnFocus.focus === 'function' && document.contains(returnFocus)) {
                        returnFocus.focus({preventScroll: true});
                    }
                    if (typeof opts.onClose === 'function') {
                        opts.onClose();
                    }
                }
            };
            backdrop.addEventListener('click', () => {
                if (stack[stack.length - 1] === layer) {
                    layer.close();
                }
            });
            if (level > 0) {
                stack[level - 1].panel.classList.add('osp-slideout--behind');
            }
            if (docked) {
                panel.style.top = dockTop() + 'px';
            }
            stack.push(layer);
            document.body.classList.add('osp-noscroll');
            document.body.appendChild(backdrop);
            document.body.appendChild(panel);
            window.requestAnimationFrame(() => {
                backdrop.classList.add('is-open');
                panel.classList.add('is-open');
                const target = opts.initialFocus || panel.querySelector('input, select, textarea') || panel;
                target.focus({preventScroll: true});
            });
            return layer;
        }
    };

    OSP.Slideout = Slideout;

    /* ------------------------------------------------------------------------------------ */
    /* sources                                                                              */
    /* ------------------------------------------------------------------------------------ */

    /* ------------------------------------------------------------------------------------ */
    /* address objects: colour dot, family badge, IP version hints (OSPolicy.Addresses)     */
    /* ------------------------------------------------------------------------------------ */

    function addressDot(row) {
        return row && row.meta && row.meta.color && OSP.Addresses ? OSP.Addresses.dot(row.meta.color) : null;
    }

    /** IPv4 / IPv6 / IPv4/IPv6 badge of firewall alias rows */
    function familyBadge(row) {
        if (!row || !row.meta || !row.meta.aliasType || !OSP.Addresses) {
            return null;
        }
        const text = OSP.Addresses.familyText(row.family);
        return text ? el('span', {
            class: 'osp-pick-family',
            text: text,
            style: {fontSize: '0.8em', opacity: '0.75', whiteSpace: 'nowrap', marginLeft: '0.4em', flex: '0 0 auto'}
        }) : null;
    }

    /** IP version of the edited policy ('inet', 'inet6' or '' for both), from its "ipprotocol" field */
    function wantedFamily(ctx) {
        const fs = ctx && ctx.fieldset;
        if (!fs || typeof fs.field !== 'function' || !fs.field('ipprotocol')) {
            return '';
        }
        const value = String(fs.get('ipprotocol') || '');
        return value === 'inet' || value === 'inet6' ? value : '';
    }

    function incompatibleHint(row, ctx) {
        const wanted = wantedFamily(ctx);
        if (wanted === 'inet' && row.family === 'inet6') {
            return i18n.onlyV6;
        }
        if (wanted === 'inet6' && row.family === 'inet') {
            return i18n.onlyV4;
        }
        return i18n.incompatible;
    }

    /** "IPv6 entries ignored" for objects with both families on a single family policy */
    function mixedNote(row, ctx) {
        const wanted = wantedFamily(ctx);
        if (!wanted || !row || !row.meta || !row.meta.mixed) {
            return '';
        }
        return wanted === 'inet' ? i18n.ignoresV6 : i18n.ignoresV4;
    }

    /**
     * Interfaces of the side an address picker belongs to: incoming interfaces for "source", outgoing
     * for "destination" (Local-In: "interface"); null when "any" / unknown (everything is offered).
     */
    function sideInterfaces(ctx) {
        const fs = ctx && ctx.fieldset;
        const field = ctx && ctx.field;
        if (!fs || !field || typeof fs.field !== 'function') {
            return null;
        }
        const ids = {source: ['srcintf', 'interface'], destination: ['dstintf']}[field.id] || [];
        for (let i = 0; i < ids.length; i++) {
            if (fs.field(ids[i])) {
                const raw = fs.get(ids[i]);
                const list = Array.isArray(raw) ? raw : OSP.model.toList(raw);
                return list.length && list.indexOf('any') === -1 ? list : null;
            }
        }
        return null;
    }

    function normalizeRow(row, source) {
        const value = String(row.value);
        return {
            value: value,
            label: row.label !== undefined && row.label !== null && row.label !== '' ? String(row.label) : value,
            type: row.type ? String(row.type) : '',
            description: row.description ? String(row.description) : '',
            family: row.family || '',
            icon: row.icon || source.icon || '',
            sourceId: source.id,
            pinned: !!row.pinned,
            badges: Array.isArray(row.badges) ? row.badges.filter((b) => b && b.text) : [],
            warn: row.warn ? String(row.warn) : '',
            meta: row.meta
        };
    }

    /**
     * JSON request without the page's global ajaxError dialog: sources are optional, a missing
     * endpoint (404) or privilege (403) only hides the tab.
     */
    function request(url, method, data) {
        return new Promise(function (resolve, reject) {
            const post = String(method || 'GET').toUpperCase() === 'POST';
            $.ajax({
                url: url,
                type: post ? 'POST' : 'GET',
                dataType: 'json',
                contentType: 'application/json',
                global: false,
                data: post ? JSON.stringify(data || {}) : (data || {})
            }).done((resp) => resolve(OSP.util.decodeResponse(resp))).fail((xhr) => reject(xhr));
        });
    }

    /* raw responses per endpoint, shared by all sources (and tabs) using the same request */
    const cache = new Map();

    function cacheKey(source) {
        return [String(source.method || 'GET').toUpperCase(), source.url, JSON.stringify(source.data || {})].join('|');
    }

    function fetchRaw(source) {
        const key = cacheKey(source);
        if (!cache.has(key)) {
            const promise = request(source.url, source.method, source.data);
            /* failed requests are not cached, a later open retries */
            promise.catch(() => cache.delete(key));
            cache.set(key, promise);
        }
        return cache.get(key);
    }

    /**
     * Load one source.
     * @return {Promise<{ok: boolean, rows: Array}>}, never rejects
     */
    function loadSource(source, ctx) {
        let rows;
        if (source.url) {
            rows = fetchRaw(source).then((resp) => (typeof source.transform === 'function'
                ? source.transform(resp, ctx || {}) : (resp && resp.rows)));
        } else {
            rows = Promise.resolve(typeof source.rows === 'function' ? source.rows(ctx || {}) : (source.rows || []));
        }
        return rows.then(function (list) {
            if (!Array.isArray(list)) {
                return {ok: false, rows: []};
            }
            return {
                ok: true,
                rows: list.filter((r) => r && r.value !== undefined && r.value !== null && r.value !== '')
                    .map((r) => normalizeRow(r, source))
            };
        }).catch(() => ({ok: false, rows: []}));
    }

    function invalidate(source) {
        if (source && source.url) {
            cache.delete(cacheKey(source));
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* picker panel                                                                         */
    /* ------------------------------------------------------------------------------------ */

    /**
     * Open the "Select Entries" panel.
     * @param {object} opts
     *   title, sources [...], value [...] (selected values), multiple (default true),
     *   exclusive [...] values that can only be selected alone (e.g. ['any']),
     *   filter(row, source, ctx) => false hides incompatible entries,
     *   onChange(values, rowsByValue), onClose(values), ctx (passed to rows() / filter())
     * @return {object} {close(), select(value), values()}
     */
    function open(opts) {
        const multiple = opts.multiple !== false;
        const exclusive = opts.exclusive || [];
        const ctx = Object.assign({}, opts.ctx || {});
        let selected = (opts.value || []).slice();
        ctx.selected = selected;
        const rowsByValue = {};
        const state = {};      /* source id => {ok, rows, loading} */
        const tabNodes = {};
        let active = null;
        let search = '';
        let layer = null;

        const sources = opts.sources.filter(Boolean);
        const docked = !!(OSP.ui && OSP.ui.dockedPicker);

        const searchInput = el('input', {
            type: 'search',
            class: 'form-control osp-pick-search-input',
            placeholder: i18n.search,
            'aria-label': i18n.search,
            autocomplete: 'off',
            spellcheck: 'false',
            on: {
                input: (e) => { search = e.target.value.trim(); renderList(); },
                keydown: function (e) {
                    if (e.key === 'ArrowDown') {
                        e.preventDefault();
                        const first = list.querySelector('.osp-pick-item');
                        if (first) {
                            first.focus();
                        }
                    } else if (e.key === 'Enter') {
                        e.preventDefault();
                        const items = list.querySelectorAll('.osp-pick-item');
                        if (items.length === 1 || (items.length && items[0].classList.contains('osp-pick-item--free'))) {
                            items[0].click();
                        }
                    }
                }
            }
        });
        const tabs = el('div', {class: 'osp-tabs', role: 'tablist'});
        /* docked layout: categories as a dropdown instead of tabs */
        const categorySelect = el('select', {
            'data-osp-dropdown': 'auto',
            class: 'form-control osp-pick-category',
            'aria-label': i18n.category,
            on: {change: (e) => { active = e.target.value; renderTabs(); renderList(); }}
        });
        const countNode = el('span', {class: 'osp-pick-count'});
        const createBtn = docked ? el('button', {
            type: 'button',
            class: 'btn btn-default osp-pick-create osp-pick-create--icon',
            hidden: true,
            title: i18n.create,
            'aria-label': i18n.create,
            on: {click: () => openCreate(sourceById(active))}
        }, icon('fa-plus')) : el('button', {
            type: 'button',
            class: 'btn btn-default btn-xs osp-pick-create',
            hidden: true,
            on: {click: () => openCreate(sourceById(active))}
        }, [icon('fa-plus'), el('span', {text: i18n.create})]);
        const selectedStrip = el('div', {class: 'osp-chips osp-pick-selected'});
        const list = el('div', {
            class: 'osp-pick-list',
            role: 'listbox',
            'aria-multiselectable': multiple ? 'true' : 'false',
            on: {keydown: listKeys}
        });
        const note = el('div', {class: 'osp-pick-note', hidden: true});

        function sourceById(id) {
            return sources.find((s) => s.id === id);
        }

        function isSelected(value) {
            return selected.indexOf(value) !== -1;
        }

        function visible(row, source) {
            return typeof opts.filter !== 'function' || opts.filter(row, source, ctx) !== false;
        }

        function emit() {
            ctx.selected = selected;
            if (typeof opts.onChange === 'function') {
                opts.onChange(selected.slice(), rowsByValue);
            }
        }

        function toggle(row) {
            rowsByValue[row.value] = row;
            if (!multiple) {
                selected = [row.value];
                emit();
                layer.close();
                return;
            }
            if (isSelected(row.value)) {
                selected = selected.filter((v) => v !== row.value);
            } else if (exclusive.indexOf(row.value) !== -1) {
                selected = [row.value];
            } else {
                selected = selected.filter((v) => exclusive.indexOf(v) === -1);
                if (typeof opts.partition === 'function') {
                    const key = opts.partition(row.value);
                    selected = selected.filter((v) => opts.partition(v) === key);
                }
                selected = selected.concat([row.value]);
            }
            emit();
            renderList();
            renderSelected();
        }

        function listKeys(e) {
            if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') {
                return;
            }
            const items = Array.from(list.querySelectorAll('.osp-pick-item'));
            const idx = items.indexOf(document.activeElement);
            e.preventDefault();
            if (e.key === 'ArrowUp' && idx <= 0) {
                searchInput.focus();
            } else if (idx !== -1) {
                const next = items[idx + (e.key === 'ArrowDown' ? 1 : -1)];
                if (next) {
                    next.focus();
                }
            }
        }

        /* blockedHint: incompatible entry, shown greyed out with the reason instead of hidden (selected ones stay removable) */
        function itemNode(row, extraClass, blockedHint) {
            const on = isSelected(row.value);
            const blocked = !!blockedHint && !on;
            return el('button', {
                type: 'button',
                class: ['osp-pick-item', on ? 'is-selected' : '', extraClass, blocked ? 'is-incompatible' : ''],
                role: 'option',
                'aria-selected': on ? 'true' : 'false',
                'aria-disabled': blocked ? 'true' : undefined,
                style: blocked ? {opacity: '0.55', cursor: 'not-allowed'} : undefined,
                on: {click: () => { if (!blocked) { toggle(row); } }},
                title: blockedHint || (docked && row.description ? row.label + ' · ' + row.description : undefined)
            }, [
                docked ? null : el('span', {class: 'osp-pick-check', 'aria-hidden': 'true'}, icon(on ? 'fa-check-square' : 'fa-square-o')),
                row.icon ? el('span', {class: 'osp-pick-icon', 'aria-hidden': 'true'}, icon(row.icon)) : null,
                el('span', {class: 'osp-pick-main'}, [
                    /* address objects: colour dot (no text, the label text stays the display name) */
                    el('span', {class: 'osp-pick-label'}, [addressDot(row), row.label]),
                    row.description ? el('span', {class: 'osp-pick-desc', text: row.description}) : null,
                    blockedHint ? el('span', {class: 'osp-pick-desc osp-pick-hint', text: blockedHint}) : null
                ]),
                familyBadge(row),
                row.badges.length ? el('span', {class: 'osp-pick-badges'}, row.badges.map((b) => el('span', {
                    class: ['osp-pick-badge', b.kind ? 'osp-pick-badge--' + b.kind : ''],
                    title: b.title || undefined,
                    text: b.text
                }))) : null,
                row.type ? el('span', {class: 'osp-pick-type', text: row.type}) : null,
                docked ? el('span', {class: 'osp-pick-check', 'aria-hidden': 'true'}, on ? icon('fa-check') : null) : null
            ]);
        }

        function matches(row) {
            if (!search) {
                return true;
            }
            const needle = search.toLowerCase();
            return [row.label, row.value, row.description, row.type].some((s) => String(s || '').toLowerCase().indexOf(needle) !== -1);
        }

        function renderList() {
            clear(list);
            note.hidden = true;
            const source = sourceById(active);
            const st = state[active];
            countNode.textContent = OSP.fmt(i18n.selected, selected.length);
            createBtn.hidden = !source || !source.create || !st || !st.ok;
            if (!source || !st) {
                return;
            }
            if (st.loading) {
                list.appendChild(el('div', {class: 'osp-pick-empty'}, [icon('fa-spinner fa-pulse'), i18n.loading]));
                return;
            }
            let hidden = 0;
            let blockedCount = 0;
            const blocked = {};
            let rows = st.rows.filter(function (row) {
                if (!matches(row)) {
                    return false;
                }
                if (!visible(row, source)) {
                    blocked[row.value] = incompatibleHint(row, ctx);
                    blockedCount += 1;
                }
                return true;
            });
            /* offer the search text itself, e.g. an address or a hostname */
            /* freeEntry.normalize: the stored form of the typed text ("10.0.0.0 255.0.0.0" => "10.0.0.0/8") */
            const freeText = source.freeEntry && search && typeof source.freeEntry.normalize === 'function'
                ? source.freeEntry.normalize(search) : search;
            if (source.freeEntry && freeText && !st.rows.some((r) => r.value === freeText) && source.freeEntry.validate(freeText)) {
                const info = typeof source.freeEntry.describe === 'function' ? source.freeEntry.describe(freeText) : {};
                const free = normalizeRow(Object.assign({value: freeText, label: freeText}, info), source);
                if (visible(free, source)) {
                    const node = itemNode(free, 'osp-pick-item--free');
                    /* the row keeps the plain value as label, only the item text differs */
                    node.querySelector('.osp-pick-label').textContent = OSP.fmt(i18n.use, freeText);
                    list.appendChild(node);
                } else {
                    hidden += 1;
                }
            }
            /* special entries (e.g. "all") stay on top, outside the type groups */
            rows.filter((row) => row.pinned).forEach((row) => list.appendChild(itemNode(row, 'osp-pick-item--pinned', blocked[row.value])));
            /* docked layout: rows grouped by type ("Host(s)", "Network(s)", ...) when mixed */
            const types = [];
            rows = rows.filter((row) => !row.pinned);
            rows.forEach((row) => { if (types.indexOf(row.type) === -1) { types.push(row.type); } });
            const grouped = docked && source.group !== false && types.length > 1;
            list.classList.toggle('is-grouped', grouped);
            /* one type only: the type badge says nothing */
            list.classList.toggle('is-single-type', types.length < 2);
            if (grouped) {
                types.forEach(function (type) {
                    list.appendChild(el('div', {class: 'osp-pick-group', role: 'presentation', text: type || i18n.other}));
                    rows.filter((row) => row.type === type).forEach((row) => list.appendChild(itemNode(row, '', blocked[row.value])));
                });
            } else {
                rows.forEach((row) => list.appendChild(itemNode(row, '', blocked[row.value])));
            }
            if (!list.firstChild) {
                list.appendChild(el('div', {class: 'osp-pick-empty', text: search ? i18n.noMatches : (source.emptyText || i18n.noEntries)}));
            }
            if (hidden || blockedCount) {
                note.textContent = [hidden ? OSP.fmt(i18n.hiddenIncompatible, hidden) : '',
                    blockedCount ? OSP.fmt(i18n.blockedIncompatible, blockedCount) : ''].filter(Boolean).join(' · ');
                note.hidden = false;
            }
        }

        function labelOf(value) {
            const row = rowsByValue[value];
            return row ? row.label : (opts.labelFor ? opts.labelFor(value) : value);
        }

        function renderSelected() {
            clear(selectedStrip);
            selectedStrip.hidden = !multiple || selected.length === 0;
            selected.forEach(function (value) {
                selectedStrip.appendChild(el('span', {class: 'osp-chip osp-chip--sm'}, [
                    el('span', {class: 'osp-chip-label', text: labelOf(value)}),
                    el('button', {
                        type: 'button',
                        class: 'osp-chip-remove',
                        'aria-label': i18n.remove + ' ' + labelOf(value),
                        title: i18n.remove,
                        on: {click: () => {
                            selected = selected.filter((v) => v !== value);
                            emit();
                            renderList();
                            renderSelected();
                        }}
                    }, icon('fa-times'))
                ]));
            });
        }

        function renderTabs() {
            clear(tabs);
            const shown = sources.filter(function (source) {
                const st = state[source.id];
                if (!st || st.loading) {
                    return true;
                }
                if (!st.ok) {
                    return source.optional === false;
                }
                return !(source.hideWhenEmpty && st.rows.length === 0 && !source.create && !source.freeEntry);
            });
            if (!shown.some((s) => s.id === active)) {
                active = shown.length ? shown[0].id : null;
            }
            if (docked) {
                clear(categorySelect);
                shown.forEach(function (source) {
                    const st = state[source.id];
                    const count = st && !st.loading ? st.rows.filter((r) => isSelected(r.value)).length : 0;
                    categorySelect.appendChild(el('option', {
                        value: source.id,
                        selected: source.id === active,
                        text: count ? source.label + ' (' + count + ')' : source.label
                    }));
                });
                categorySelect.value = active || '';
                categorySelect.hidden = shown.length < 2;
                return;
            }
            shown.forEach(function (source) {
                const st = state[source.id];
                const count = st && !st.loading ? st.rows.filter((r) => isSelected(r.value)).length : 0;
                const tab = el('button', {
                    type: 'button',
                    class: ['osp-tab', source.id === active ? 'is-active' : ''],
                    role: 'tab',
                    'aria-selected': source.id === active ? 'true' : 'false',
                    on: {click: () => { active = source.id; renderTabs(); renderList(); }}
                }, [
                    source.icon ? icon(source.icon) : null,
                    el('span', {text: source.label}),
                    count ? el('span', {class: 'osp-tab-badge', text: String(count)}) : null
                ]);
                tabNodes[source.id] = tab;
                tabs.appendChild(tab);
            });
            tabs.hidden = shown.length < 2;
        }

        function load(source) {
            state[source.id] = {loading: true, ok: false, rows: []};
            return loadSource(source, ctx).then(function (result) {
                state[source.id] = {loading: false, ok: result.ok, rows: result.rows};
                result.rows.forEach((row) => { rowsByValue[row.value] = rowsByValue[row.value] || row; });
                renderTabs();
                renderList();
                renderSelected();
            });
        }

        /* created objects are selected right away */
        function created(source, row) {
            invalidate(source);
            const normalized = normalizeRow(row, source);
            load(source).then(function () {
                const st = state[source.id];
                if (!st.rows.some((r) => r.value === normalized.value)) {
                    st.rows.unshift(normalized);
                }
                active = source.id;
                search = '';
                searchInput.value = '';
                if (!isSelected(normalized.value)) {
                    toggle(normalized);
                } else {
                    renderList();
                }
                renderTabs();
                const item = Array.from(list.querySelectorAll('.osp-pick-item'))
                    .find((n) => n.querySelector('.osp-pick-label').textContent === normalized.label);
                if (item) {
                    item.classList.add('osp-flash');
                    item.scrollIntoView({block: 'nearest'});
                }
            });
        }

        function openCreate(source) {
            if (source && source.create && source.create.editor) {
                openCreateEditor(source.create, ctx, (row) => created(source, row));
            } else if (source && source.create) {
                openCreateForm(source.create, ctx, (row) => created(source, row));
            }
        }

        const body = docked ? [
            el('div', {class: 'osp-pick-searchrow'}, [
                el('div', {class: 'osp-pick-search'}, [icon('fa-search'), searchInput]),
                createBtn
            ]),
            el('div', {class: 'osp-pick-bar'}, [categorySelect, countNode]),
            selectedStrip,
            note,
            list
        ] : [
            el('div', {class: 'osp-pick-search'}, [icon('fa-search'), searchInput]),
            tabs,
            el('div', {class: 'osp-pick-bar'}, [countNode, createBtn]),
            selectedStrip,
            note,
            list
        ];
        layer = Slideout.open({
            title: opts.title || i18n.selectEntries,
            subtitle: opts.subtitle,
            size: 'wide',
            initialFocus: searchInput,
            body: body,
            footer: [
                docked
                    ? el('button', {type: 'button', class: 'btn btn-default osp-pick-close', on: {click: () => layer.close()}},
                        el('span', {text: i18n.close}))
                    : el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => layer.close()}},
                        el('span', {text: i18n.done}))
            ],
            onKey: function (e) {
                if (e.key === 'Escape' && e.target === searchInput && searchInput.value) {
                    searchInput.value = '';
                    search = '';
                    renderList();
                    return true;
                }
                return false;
            },
            onClose: () => {
                if (typeof opts.onClose === 'function') {
                    opts.onClose(selected.slice());
                }
            }
        });

        sources.forEach((source) => { state[source.id] = {loading: true, ok: false, rows: []}; });
        renderTabs();
        renderSelected();
        renderList();
        sources.forEach(load);

        return {
            close: () => layer.close(),
            values: () => selected.slice(),
            select: (value) => { if (!isSelected(value)) { toggle(normalizeRow({value: value}, {})); } }
        };
    }

    /* ------------------------------------------------------------------------------------ */
    /* create with the object's own editor (embedded page)                                  */
    /* ------------------------------------------------------------------------------------ */

    /**
     * creator: {editor: url or function(ctx) => url ("#new" route of a list page or an editor page), title}
     * The page is loaded with ?ospolicy_embed=1 in a slide-out; its OSPolicy.Form posts
     * {ospolicy: 'saved', uuid, name} (or 'cancel') to this window instead of navigating.
     */
    function openCreateEditor(creator, ctx, onCreated) {
        let url = typeof creator.editor === 'function' ? creator.editor(ctx) : String(creator.editor);
        const hash = url.indexOf('#') >= 0 ? url.slice(url.indexOf('#')) : '';
        url = url.slice(0, url.length - hash.length);
        url += (url.indexOf('?') >= 0 ? '&' : '?') + 'ospolicy_embed=1' + hash;
        const frame = el('iframe', {class: 'osp-pick-editor', src: url, title: creator.title || i18n.create});
        let layer = null;
        function onMessage(e) {
            const data = e.data || {};
            if (e.source !== frame.contentWindow || e.origin !== window.location.origin || !data.ospolicy) {
                return;
            }
            layer.close();
            if (data.ospolicy === 'saved' && data.uuid) {
                /* objects referenced by name (virtual IPs as policy destination): creator.value 'name' */
                const value = creator.value === 'name' && data.name ? data.name : data.uuid;
                onCreated({value: String(value), label: String(data.name || value)});
            }
        }
        window.addEventListener('message', onMessage);
        layer = Slideout.open({
            title: creator.title || i18n.create,
            size: 'wide',
            body: [frame],
            footer: [],
            onClose: () => window.removeEventListener('message', onMessage)
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* nested compact create form                                                           */
    /* ------------------------------------------------------------------------------------ */

    /**
     * creator: {title, fields: Array | function(ctx) => Array | {fields, record} | Promise,
     *           submit(values, ctx) => Promise<{row} | {validations, prefix} | {error}>}
     */
    function openCreateForm(creator, ctx, onCreated) {
        const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
        const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'}, el('div', {class: 'osp-loading'},
            [icon('fa-spinner fa-pulse'), i18n.loading]));
        const saveBtn = el('button', {type: 'button', class: 'btn btn-primary', disabled: true}, [icon('fa-check'), el('span', {text: i18n.save})]);
        const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
            el('span', {text: i18n.cancel}));
        let fieldset = null;
        let busy = false;

        function showAlert(title, items) {
            clear(alertNode);
            alertNode.hidden = !title;
            if (!title) {
                return;
            }
            alertNode.appendChild(el('strong', {text: title}));
            if (items && items.length) {
                const ul = el('ul', {class: 'osp-alert-list'});
                items.forEach((it) => ul.appendChild(el('li', {}, [el('strong', {text: it[0] + ': '}), it[1]])));
                alertNode.appendChild(ul);
            }
        }

        function submit() {
            if (!fieldset || busy) {
                return;
            }
            /* empty required fields: no request */
            const missing = fieldset.requiredErrors ? fieldset.requiredErrors() : {};
            if (Object.keys(missing).length) {
                fieldset.clearErrors();
                showAlert(i18n.validationFailed, fieldset.showErrors(missing));
                return;
            }
            busy = true;
            saveBtn.disabled = true;
            saveBtn.querySelector('i').className = 'fa fa-fw fa-spinner fa-pulse';
            fieldset.clearErrors();
            showAlert(null);
            Promise.resolve(creator.submit(fieldset.serialize(), ctx)).then(function (result) {
                busy = false;
                saveBtn.disabled = false;
                saveBtn.querySelector('i').className = 'fa fa-fw fa-check';
                result = result || {};
                if (result.row) {
                    layer.close();
                    onCreated(result.row);
                } else if (result.validations) {
                    showAlert(i18n.validationFailed, fieldset.showErrors(result.validations, result.prefix));
                } else {
                    showAlert(i18n.saveFailed, result.error ? [['', String(result.error)]] : []);
                }
            }, function () {
                busy = false;
                saveBtn.disabled = false;
                saveBtn.querySelector('i').className = 'fa fa-fw fa-check';
                showAlert(i18n.saveFailed);
            });
        }
        saveBtn.addEventListener('click', submit);

        const layer = Slideout.open({
            title: creator.title || i18n.create,
            size: 'narrow',
            body: [alertNode, el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {
                submit: (e) => {
                    e.preventDefault();
                    submit();
                },
                /* after the widget saw it: Enter in a search box / combobox never submits the form implicitly */
                keydown: (e) => {
                    if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' && !OSP.util.enterSubmits(e.target)) {
                        e.preventDefault();
                    }
                }
            }}, rowsNode)],
            footer: [saveBtn, cancelBtn],
            onKey: function (e) {
                /* Enter in a text field saves; in selects, search boxes and pickers it chooses an entry */
                if (e.key === 'Enter' && e.target && layer.panel.contains(e.target) && OSP.util.enterSubmits(e.target)) {
                    submit();
                    return true;
                }
                return false;
            }
        });

        Promise.resolve(typeof creator.fields === 'function' ? creator.fields(ctx) : creator.fields).then(function (spec) {
            const fields = Array.isArray(spec) ? spec : spec.fields;
            fieldset = new OSP.FieldSet(fields, {});
            fieldset.setRecord(Array.isArray(spec) ? {} : (spec.record || {}));
            clear(rowsNode);
            fields.forEach((f) => rowsNode.appendChild(fieldset.renderRow(fieldset.field(f.id))));
            fieldset.updateVisibility();
            saveBtn.disabled = false;
            fieldset.focusFirst();
        }, function () {
            clear(rowsNode);
            showAlert(i18n.loadFailed);
        });
        return layer;
    }

    /* ------------------------------------------------------------------------------------ */
    /* creators: compact forms for objects that can be made from the picker                 */
    /* ------------------------------------------------------------------------------------ */

    function post(url, payload) {
        return new Promise(function (resolve) {
            ajaxCall(url, payload, (data, status) => resolve({ok: status === 'success', data: OSP.util.decodeResponse(data || {})}));
        });
    }

    function get(url, params) {
        return new Promise(function (resolve) {
            ajaxGet(url, params || {}, (data, status) => resolve({ok: status === 'success', data: OSP.util.decodeResponse(data || {})}));
        });
    }

    function splitEntries(text) {
        return String(text || '').split(/[\s,]+/).map((s) => s.trim()).filter((s) => s !== '');
    }

    /**
     * save an address via /api/policy/address/add_item (alias + display name, the alias name is generated),
     * then reload the alias tables
     */
    function addAlias(record) {
        return post('/api/policy/address/add_item', {alias: record}).then(function (res) {
            if (res.ok && res.data.result === 'saved') {
                if (OSP.Addresses) {
                    OSP.Addresses.names(true);
                }
                const name = String(res.data.name || record.display_name);
                return post('/api/firewall/alias/reconfigure', {}).then(() => ({
                    row: {
                        value: name,
                        label: record.display_name || name,
                        type: record.type,
                        description: [record.display_name && record.display_name !== name ? name : '', record.description]
                            .filter(Boolean).join(' · '),
                        family: record.type === 'geoip' ? 'both' : OSP.util.listFamily(record.content.split('\n')),
                        meta: {aliasType: record.type}
                    }
                }));
            }
            if (res.data.validations) {
                return {validations: res.data.validations, prefix: 'alias'};
            }
            return {error: res.data.errorMessage || ''};
        });
    }

    const creators = {
        /**
         * new address, same types and labels as the Addresses page (Subnet / IP Range / FQDN)
         * @param {object} opts {kinds: ['subnet', 'range', 'fqdn'], title}
         */
        alias: function (opts) {
            opts = opts || {};
            const KINDS = {
                subnet: {label: i18n.kSubnet, content: i18n.ipNetmask, hint: '192.0.2.0/24', help: i18n.subnetHelp},
                range: {label: i18n.kRange, content: i18n.ipRange, hint: '192.0.2.10-192.0.2.20', help: i18n.rangeHelp},
                fqdn: {label: i18n.kFqdn, content: i18n.kFqdn, hint: 'www.example.com', help: i18n.fqdnHelp}
            };
            const kinds = (opts.kinds || Object.keys(KINDS)).filter((k) => KINDS[k]);
            const contentId = (kind) => 'content_' + kind;
            return {
                title: opts.title || i18n.newAddress,
                fields: () => [
                    {id: 'display_name', type: 'text', label: i18n.name, required: true, help: i18n.addressNameHelp, maxlength: 79},
                    {
                        id: 'kind', type: 'select', label: i18n.type, required: true, default: kinds[0],
                        options: kinds.map((k) => ({value: k, label: KINDS[k].label})),
                        visibleWhen: () => kinds.length > 1
                    }
                ].concat(kinds.map((k) => ({
                    id: contentId(k), type: 'textarea', label: KINDS[k].content, required: true, rows: 3,
                    hint: KINDS[k].hint, help: KINDS[k].help, visibleWhen: {field: 'kind', is: k}
                })), [
                    {id: 'description', type: 'text', label: i18n.comments}
                ]),
                submit: function (values) {
                    const kind = values.kind || kinds[0];
                    return addAlias({
                        enabled: '1',
                        display_name: values.display_name.trim(),
                        /* as the Addresses page: subnets are network aliases, ranges and FQDNs host aliases */
                        type: kind === 'subnet' ? 'network' : 'host',
                        content: splitEntries(values[contentId(kind)]).join('\n'),
                        description: values.description
                    }).then(function (result) {
                        /* content / type messages belong to the visible content field / the type select */
                        if (result && result.validations) {
                            const mapped = {};
                            Object.keys(result.validations).forEach(function (key) {
                                const target = key === 'alias.content' ? 'alias.' + contentId(kind) : (key === 'alias.type' ? 'alias.kind' : key);
                                mapped[target] = result.validations[key];
                            });
                            result.validations = mapped;
                        }
                        return result;
                    });
                }
            };
        },

        /** new GeoIP alias, countries from /api/firewall/alias/list_countries */
        geoip: function (opts) {
            opts = opts || {};
            return {
                title: opts.title || i18n.newCountries,
                fields: () => get('/api/firewall/alias/list_countries').then(function (res) {
                    const options = Object.keys(res.data || {}).map((code) => ({
                        value: code,
                        label: String((res.data[code] || {}).name || code) + ' (' + code + ')',
                        optgroup: (res.data[code] || {}).region || undefined
                    })).sort((a, b) => String(a.optgroup || '~').localeCompare(String(b.optgroup || '~')) || a.label.localeCompare(b.label));
                    return [
                        {id: 'display_name', type: 'text', label: i18n.name, required: true, help: i18n.addressNameHelp, maxlength: 79},
                        /* searchable flag list when ospolicy_country.js is loaded, the plain list box otherwise */
                        OSP.widgets.country
                            ? {id: 'content', type: 'country', multiple: true, label: i18n.countries, required: true, separator: '\n', help: i18n.geoipHelp}
                            : {id: 'content', type: 'listbox', label: i18n.countries, required: true, size: 10, separator: '\n',
                                options: options, help: i18n.geoipHelp},
                        {id: 'description', type: 'text', label: i18n.description}
                    ];
                }),
                submit: (values) => addAlias({
                    enabled: '1',
                    display_name: values.display_name.trim(),
                    type: 'geoip',
                    content: values.content,
                    description: values.description
                })
            };
        },

        /**
         * new policy service via /api/policy/service/add_service + apply
         * @param {object} opts {title, defaultProtocol(ctx)}
         */
        service: function (opts) {
            opts = opts || {};
            const PORTS = ['TCP', 'UDP', 'TCP/UDP', 'tcpudp'];
            const portItem = (v) => (OSP.util.isPortRange(v) ? '' : i18n.badPort);
            return {
                title: opts.title || i18n.newService,
                fields: (ctx) => get('/api/policy/service/get_service').then(function (res) {
                    const record = Object.assign({}, res.data.service || {});
                    if (!res.ok || !res.data.service) {
                        throw new Error('get_service failed');
                    }
                    const fields = [
                        {id: 'name', type: 'text', label: i18n.name, required: true, maxlength: 32},
                        {id: 'protocol', type: 'select', label: i18n.protocol,
                            default: typeof opts.defaultProtocol === 'function' ? opts.defaultProtocol(ctx) : undefined},
                        /* port lists one per row (shared multitext field), stored comma separated */
                        {id: 'dst_ports', type: 'multitext', label: i18n.dstPorts, hint: i18n.any, help: i18n.portsHelp,
                            addLabel: i18n.addPort, validateItem: portItem,
                            visibleWhen: {field: 'protocol', is: PORTS}, clearWhenHidden: true},
                        {id: 'src_ports', type: 'multitext', label: i18n.srcPorts, hint: i18n.any,
                            addLabel: i18n.addPort, validateItem: portItem,
                            visibleWhen: {field: 'protocol', is: PORTS}, clearWhenHidden: true},
                        {id: 'icmptype', type: 'select', label: i18n.icmpType,
                            visibleWhen: {field: 'protocol', is: ['ICMP', 'ICMPv6']}, clearWhenHidden: true},
                        {id: 'ipproto', type: 'number', label: i18n.ipProto, hint: i18n.any,
                            visibleWhen: {field: 'protocol', is: ['IP']}, clearWhenHidden: true},
                        {id: 'description', type: 'text', label: i18n.description}
                    ];
                    if (fields[1].default !== undefined) {
                        /* preselect, the option map still provides the choices */
                        const map = record.protocol;
                        if (OSP.model.isOptionMap(map) && map[fields[1].default]) {
                            Object.keys(map).forEach((k) => { map[k] = Object.assign({}, map[k], {selected: k === fields[1].default ? 1 : 0}); });
                        }
                        delete fields[1].default;
                    }
                    return {fields: fields, record: record};
                }),
                submit: function (values) {
                    return post('/api/policy/service/add_service', {service: values}).then(function (res) {
                        if (res.ok && res.data.result === 'saved') {
                            return post('/api/policy/service/apply', {}).then(() => ({
                                row: {
                                    value: res.data.uuid,
                                    label: values.name,
                                    type: 'service',
                                    description: [values.protocol, values.dst_ports].filter(Boolean).join(' '),
                                    family: values.protocol === 'ICMP' ? 'inet' : (values.protocol === 'ICMPv6' ? 'inet6' : '')
                                }
                            }));
                        }
                        if (res.data.validations) {
                            return {validations: res.data.validations, prefix: 'service'};
                        }
                        return {error: res.data.errorMessage || ''};
                    });
                }
            };
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* source presets for stock endpoints                                                   */
    /* ------------------------------------------------------------------------------------ */

    const ALL_ROWS = {current: 1, rowCount: -1, sort: {}, searchPhrase: ''};

    function aliasFamily(row) {
        const proto = String(row.proto || '');
        if (proto === 'IPv4') {
            return 'inet';
        } else if (proto === 'IPv6') {
            return 'inet6';
        }
        if (row.type === 'host' || row.type === 'network') {
            return OSP.util.listFamily(String(row.content || '').split(/[,\n]/));
        }
        return '';
    }

    /**
     * @param {object} names name map of OSPolicy.Addresses.names() (display name, colour, family, interface)
     * @param {object} ctx picker context: addresses bound to an interface are only offered when the
     *                     matching side of the policy uses that interface (selected ones stay)
     */
    function aliasRows(resp, wanted, exclude, names, ctx) {
        names = names || {};
        const sides = sideInterfaces(ctx);
        const selected = (ctx && ctx.selected) || [];
        return ((resp && resp.rows) || []).filter(function (row) {
            const meta = names[row.name];
            if (sides && meta && meta.interface && sides.indexOf(meta.interface) === -1 && selected.indexOf(row.name) === -1) {
                return false;
            }
            return wanted(String(row.type), row) && !(exclude && exclude(row));
        }).map(function (row) {
            const meta = names[row.name] || null;
            const label = meta && meta.name ? String(meta.name) : row.name;
            const family = meta && meta.family ? meta.family : aliasFamily(row);
            return {
                value: row.name,
                label: label,
                /* predefined objects (Private_IPv4_Ranges, Public_IPv4_Ranges) are listed under their own heading */
                type: meta && meta.predefined ? 'Predefined' : (row['%type'] || row.type),
                /* the internal name stays searchable and visible when it differs */
                description: [label !== row.name ? row.name : '', row.description || ''].filter(Boolean).join(' · '),
                family: family,
                meta: {
                    aliasType: row.type,
                    color: meta ? meta.color : '',
                    interface: meta ? meta.interface : '',
                    mixed: family === 'both' && ['networkgroup', 'host', 'network'].indexOf(String(row.type)) !== -1
                }
            };
        }).sort((a, b) => (b.type === 'Predefined') - (a.type === 'Predefined'));
    }

    /* interface details (device, addresses), optional: needs the interfaces overview privilege */
    let interfaceInfo = null;
    function loadInterfaceInfo() {
        if (interfaceInfo === null) {
            interfaceInfo = request('/api/interfaces/overview/interfaces_info', 'GET').then(function (resp) {
                const result = {};
                ((resp && resp.rows) || []).forEach(function (row) {
                    if (!row.identifier) {
                        return;
                    }
                    const addrs = [].concat(row.ipv4 || [], row.ipv6 || []).map((a) => a && a.ipaddr).filter(Boolean);
                    result[row.identifier] = [row.device, addrs.slice(0, 2).join(', '), row.status].filter(Boolean).join(' · ');
                });
                return result;
            }).catch(() => ({}));
        }
        return interfaceInfo;
    }

    /*
     * interface naming contract: /api/policy_net/interfaces/names returns
     * {"<ifkey>": {"name": "port1", "alias": "LAN", "device": "vtnet0"}}; shown as "port1 (LAN)".
     * Without the endpoint (404 / 403) the interface description stays the label.
     */
    let interfaceNames = null;
    function loadInterfaceNames() {
        if (interfaceNames === null) {
            interfaceNames = request('/api/policy_net/interfaces/names', 'GET').then(function (resp) {
                return resp && typeof resp === 'object' && !Array.isArray(resp) ? resp : {};
            }).catch(() => ({}));
        }
        return interfaceNames;
    }

    function interfaceLabel(entry, fallback) {
        const name = entry && entry.name ? String(entry.name) : '';
        const alias = entry && entry.alias ? String(entry.alias) : '';
        if (!name) {
            return alias || fallback;
        }
        return alias && alias !== name ? name + ' (' + alias + ')' : name;
    }

    /* services / groups with their protocols (for the ICMP / ICMPv6 filter) */
    let serviceProtocols = null;
    function loadServiceProtocols() {
        if (serviceProtocols === null) {
            serviceProtocols = Promise.all([
                request('/api/policy/service/search_service', 'POST', ALL_ROWS).catch(() => ({rows: []})),
                request('/api/policy/service/search_group', 'POST', ALL_ROWS).catch(() => ({rows: []}))
            ]).then(function (res) {
                const proto = {};
                (res[0].rows || []).forEach((row) => { proto[row.uuid] = [row.protocol]; });
                (res[1].rows || []).forEach(function (row) {
                    proto[row.uuid] = String(row.members || '').split(',').map((m) => (proto[m] || [])[0]).filter(Boolean);
                });
                return proto;
            });
        }
        return serviceProtocols;
    }

    function protocolFamily(protocols) {
        if (!protocols || !protocols.length) {
            return '';
        }
        const v4 = protocols.every((p) => p === 'ICMP');
        const v6 = protocols.every((p) => p === 'ICMPv6');
        return v4 ? 'inet' : (v6 ? 'inet6' : '');
    }

    const presets = {
        /** firewall aliases usable as addresses (no ports, countries or managed FQDN aliases) */
        addresses: function (opts) {
            opts = opts || {};
            const skip = ['port', 'geoip', 'external', 'authgroup', 'mac'];
            return Object.assign({
                id: 'addresses',
                label: 'Addresses',
                icon: 'fa-list-alt',
                url: '/api/firewall/alias/search_item',
                method: 'POST',
                data: ALL_ROWS,
                /* opts.special: entries listed first, outside the groups, e.g. [{value: 'any', label: 'all'}] */
                transform: (resp, ctx) => (OSP.Addresses ? OSP.Addresses.names() : Promise.resolve({})).then((names) =>
                    (opts.special || []).map((r) => Object.assign({pinned: true}, r))
                        /* external tables only as predefined objects (Public_IPv4_Ranges) */
                        .concat(aliasRows(resp, (t, row) => skip.indexOf(t) === -1 || t === 'mac' ||
                            (t === 'external' && !!(names[row.name] && names[row.name].predefined)),
                            /* MAC aliases only of DHCP reservations (every address of the reserved device) */
                            (row) => (String(row.type) === 'mac' && !/^\[policynet\] device /.test(String(row.description || ''))) ||
                                (opts.exclude ? opts.exclude(row) : false), names, ctx)
                            .map((r) => (/^\[policynet\] device /.test(String(r.description || ''))
                                ? Object.assign(r, {description: 'DHCP reservation (all addresses of the MAC)'}) : r)))),
                create: creators.alias(opts.creator),
                freeEntry: {
                    normalize: (text) => OSP.ip.normalize(text, 'network').trim(),
                    validate: (text) => OSP.util.addressFamily(text) !== '',
                    describe: (text) => ({type: 'address', family: OSP.util.addressFamily(text)})
                }
            }, opts);
        },
        /** "any", "This Firewall" and interface networks / addresses */
        networks: function (opts) {
            opts = opts || {};
            return Object.assign({
                id: 'networks',
                label: 'Networks',
                icon: 'fa-sitemap',
                url: opts.endpoint || '/api/firewall/filter/list_network_select_options',
                transform: function (resp) {
                    const items = (resp && resp.networks && resp.networks.items) || null;
                    if (!items) {
                        return null;
                    }
                    return Object.keys(items).map((key) => ({
                        value: key,
                        label: OSP.util.decodeEntities(String(items[key])),
                        type: 'network',
                        description: key
                    }));
                }
            }, opts);
        },
        /**
         * detected devices, one per MAC address (PolicyNet device detection: LAN role interfaces by default,
         * never WAN, the firewall's own and stale entries left out); the entry selects the preferred address
         */
        devices: function (opts) {
            return Object.assign({
                id: 'devices',
                label: 'Devices',
                icon: 'fa-laptop',
                url: '/api/policy_net/devices/discovered',
                method: 'GET',
                hideWhenEmpty: true,
                transform: function (resp) {
                    return ((resp && resp.rows) || []).filter((row) => row.address && OSP.util.addressFamily(row.address)).map((row) => ({
                        value: row.address,
                        label: (row.hostname || row.device || row.address) + (row.hostname || row.device ? ' (' + row.address + ')' : ''),
                        type: 'device',
                        description: [row.mac, row.vendor, row.if_descr,
                            row.addresses.length > 1 ? '+' + (row.addresses.length - 1) : ''].filter(Boolean).join(' · '),
                        family: OSP.util.addressFamily(row.address)
                    }));
                }
            }, opts || {});
        },
        /** free FQDN entry, lists the hostnames already selected */
        hostnames: function (opts) {
            return Object.assign({
                id: 'hostnames',
                label: 'Hostnames',
                icon: 'fa-globe',
                rows: (ctx) => (ctx.selected || []).filter(OSP.util.isFqdn).map((v) => ({value: v, label: v, type: 'hostname'})),
                emptyText: 'Type a hostname in the search box, e.g. example.com',
                freeEntry: {validate: OSP.util.isFqdn, describe: () => ({type: 'hostname'})}
            }, opts || {});
        },
        /** GeoIP aliases */
        countries: function (opts) {
            return Object.assign({
                id: 'countries',
                label: 'Countries',
                icon: 'fa-flag',
                url: '/api/firewall/alias/search_item',
                method: 'POST',
                data: ALL_ROWS,
                /* synchronous: pages wrap this transform (geography sets of the Threat Feeds module) */
                transform: (resp, ctx) => aliasRows(resp, (t) => t === 'geoip', null, OSP.Addresses ? OSP.Addresses.cached() : {}, ctx),
                create: creators.geoip()
            }, opts || {});
        },
        /** endpoint returning {rows: [{value, label, type, description}]}, hidden when missing */
        endpoint: function (opts) {
            return Object.assign({optional: true}, opts);
        },
        /** /api/policy/service/list_all, filtered by type ('service' | 'group') */
        services: function (opts) {
            opts = opts || {};
            const type = opts.type || 'service';
            return Object.assign({
                id: type === 'group' ? 'groups' : 'services',
                label: type === 'group' ? 'Groups' : 'Services',
                icon: type === 'group' ? 'fa-folder-o' : 'fa-plug',
                url: '/api/policy/service/list_all',
                transform: function (resp) {
                    if (!resp || !Array.isArray(resp.rows)) {
                        return null;
                    }
                    return loadServiceProtocols().then((protocols) => resp.rows.filter((row) => row.type === type).map((row) => ({
                        value: row.uuid,
                        label: row.name,
                        type: row.type,
                        description: [(protocols[row.uuid] || []).filter((p, i, a) => a.indexOf(p) === i).join('/'), row.description]
                            .filter(Boolean).join(' · '),
                        family: protocolFamily(protocols[row.uuid])
                    })));
                },
                create: type === 'service' ? creators.service() : undefined
            }, opts);
        },
        /** options of a list field in the get response (e.g. interfaces), ctx.modelOptions */
        modelOptions: function (opts) {
            opts = opts || {};
            return Object.assign({
                id: 'options',
                label: 'Entries',
                rows: function (ctx) {
                    const base = (ctx.modelOptions || []).filter((o) => o.value !== '').map((o) => ({
                        value: o.value,
                        label: o.label,
                        type: opts.typeLabel || '',
                        description: opts.showKey === false ? '' : o.value
                    }));
                    if (!opts.interfaces) {
                        return base;
                    }
                    return Promise.all([loadInterfaceInfo(), loadInterfaceNames()]).then(function (res) {
                        const info = res[0];
                        const names = res[1];
                        return base.map(function (row) {
                            const name = names[row.value];
                            return Object.assign(row, {
                                label: name ? interfaceLabel(name, row.label) : row.label,
                                description: [name ? '' : row.value, info[row.value] || (name && name.device) || ''].filter(Boolean).join(' · ')
                            });
                        });
                    });
                }
            }, opts);
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* "picker" field type for OSPolicy.Form / FieldSet                                     */
    /* ------------------------------------------------------------------------------------ */

    /*
     * field.picker: {
     *   ordered: true                   the selection is an ordered list (e.g. interface preference): numbered entries
 *                                   with drag handles and up / down buttons, new entries are appended at the end,
 *                                   the value keeps the shown order
 *   title, sources: [...] | function(fieldset) => [...], multiple (default true),
     *   exclusive: ['any'], emptyValue: ['any'] (value after removing the last chip),
     *   emptyLabel: 'all' (shown while empty), filter(row, source, ctx) => bool,
     *   labels: {value: label}
     * }
     * Without sources, the options of the field in the get response are offered (modelOptions preset).
     */
    OSP.widgets.picker = function (field, fs) {
        if (OSP.Addresses) {
            /* display names for the synchronous sources (countries) and the chips */
            OSP.Addresses.names();
        }
        const cfg = Object.assign({multiple: true, exclusive: []}, field.picker || {});
        const rowsByValue = {};
        let values = [];
        const chips = el('div', {class: ['osp-chips', cfg.ordered ? 'osp-chips--ordered' : '']});
        let dragFrom = -1;
        /* ordered mode: move an entry and keep the focus on the moved entry's button */
        function moveTo(from, to, focusSel) {
            if (to < 0 || to >= values.length || from === to) {
                return;
            }
            const item = values.splice(from, 1)[0];
            values.splice(to, 0, item);
            render();
            fs.changed(field.id);
            const btn = chips.children[to] ? chips.children[to].querySelector(focusSel) : null;
            if (btn && !btn.disabled) {
                btn.focus();
            }
        }
        const addBtn = el('button', {
            type: 'button',
            class: 'osp-chip-add',
            id: fs.inputId(field),
            title: cfg.title || i18n.selectEntries,
            'aria-haspopup': 'dialog',
            on: {click: (e) => { e.stopPropagation(); openPicker(); }}
        }, [icon('fa-plus'), el('span', {class: 'osp-chip-add-text', text: cfg.title || i18n.selectEntries})]);
        const node = el('div', {
            class: ['osp-chipfield', cfg.multiple ? '' : 'osp-chipfield--single'],
            on: {click: (e) => {
                if (e.target === node || e.target === chips) {
                    openPicker();
                }
            }}
        }, [chips, addBtn]);

        function ctx() {
            return {
                field: field,
                fieldset: fs,
                selected: values.slice(),
                modelOptions: field._modelOptions || []
            };
        }

        function sources() {
            const list = typeof cfg.sources === 'function' ? cfg.sources(fs) : cfg.sources;
            if (list && list.length) {
                return list;
            }
            return [presets.modelOptions({id: field.id + '_options', label: field.label, icon: cfg.icon, interfaces: cfg.interfaces})];
        }

        function labelFor(value) {
            if (cfg.labels && cfg.labels[value]) {
                return cfg.labels[value];
            }
            if (rowsByValue[value]) {
                return rowsByValue[value].label;
            }
            const opt = (field._modelOptions || []).find((o) => o.value === value);
            return opt ? opt.label : value;
        }

        function compatible(value) {
            const row = rowsByValue[value];
            if (!row || typeof cfg.filter !== 'function') {
                return true;
            }
            const source = sources().find((s) => s.id === row.sourceId) || {};
            return cfg.filter(row, source, ctx()) !== false;
        }

        function render() {
            clear(chips);
            if (!values.length) {
                chips.appendChild(el('span', {class: 'osp-chip-placeholder', text: cfg.emptyLabel || ''}));
            }
            values.forEach(function (value, index) {
                const row = rowsByValue[value];
                const warn = row && row.warn ? row.warn : '';
                const ok = compatible(value) && !warn;
                const label = labelFor(value);
                const note = mixedNote(row, ctx());
                const chip = el('span', {
                    class: ['osp-chip', ok ? '' : 'osp-chip--warn', cfg.ordered ? 'osp-chip--ordered' : ''],
                    title: warn ? [label, warn].join('\n') : (ok ? [row && row.description ? row.description : value, note].filter(Boolean).join('\n')
                        : incompatibleHint(row || {}, ctx()))
                }, [
                    cfg.ordered ? icon('fa-bars osp-chip-handle') : null,
                    cfg.ordered ? el('span', {class: 'osp-chip-order', text: String(index + 1)}) : null,
                    warn ? icon('fa-exclamation-triangle') : (row && row.icon ? icon(row.icon) : (ok ? null : icon('fa-exclamation-triangle'))),
                    addressDot(row),
                    el('span', {class: 'osp-chip-label', text: label}),
                    note ? el('span', {class: 'osp-chip-note', text: note, style: {fontSize: '0.85em', opacity: '0.7', marginLeft: '0.25em'}}) : null,
                    el('button', {
                        type: 'button',
                        class: 'osp-chip-remove',
                        title: i18n.remove,
                        'aria-label': i18n.remove + ' ' + label,
                        on: {click: (e) => {
                            e.stopPropagation();
                            values = values.filter((v) => v !== value);
                            if (!values.length && cfg.emptyValue) {
                                values = cfg.emptyValue.slice();
                            }
                            render();
                            fs.changed(field.id);
                        }}
                    }, icon('fa-times'))
                ]);
                if (cfg.ordered && values.length > 1) {
                    const move = (delta, cls, ic, text) => el('button', {
                        type: 'button', class: 'osp-chip-move ' + cls, title: text, 'aria-label': text + ' ' + label,
                        disabled: index + delta < 0 || index + delta >= values.length,
                        on: {click: (e) => { e.stopPropagation(); moveTo(index, index + delta, '.' + cls); }}
                    }, icon(ic));
                    chip.insertBefore(move(1, 'osp-chip-down', 'fa-arrow-down', i18n.moveDown || 'Move down'), chip.lastChild);
                    chip.insertBefore(move(-1, 'osp-chip-up', 'fa-arrow-up', i18n.moveUp || 'Move up'), chip.lastChild.previousSibling);
                    chip.draggable = true;
                    chip.addEventListener('dragstart', (e) => {
                        dragFrom = index;
                        e.dataTransfer.effectAllowed = 'move';
                        e.dataTransfer.setData('text/plain', String(index));
                    });
                    chip.addEventListener('dragover', (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; });
                    chip.addEventListener('drop', (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        if (dragFrom !== -1) {
                            moveTo(dragFrom, index, '.osp-chip-up');
                        }
                        dragFrom = -1;
                    });
                }
                chips.appendChild(chip);
            });
            addBtn.querySelector('.osp-chip-add-text').hidden = values.length > 0;
        }

        function openPicker() {
            node.classList.add('is-picking');
            open({
                title: cfg.title || i18n.selectEntries,
                subtitle: field.label,
                sources: sources(),
                value: values,
                multiple: cfg.multiple,
                exclusive: cfg.exclusive,
                partition: cfg.partition,
                filter: cfg.filter,
                labelFor: labelFor,
                ctx: ctx(),
                onChange: function (selected, rows) {
                    Object.assign(rowsByValue, rows);
                    if (cfg.ordered) {
                        /* keep the order of the entries already chosen, new ones at the end */
                        selected = values.filter((v) => selected.indexOf(v) !== -1).concat(selected.filter((v) => values.indexOf(v) === -1));
                    }
                    values = selected.length || !cfg.emptyValue ? selected : cfg.emptyValue.slice();
                    render();
                    fs.changed(field.id);
                },
                onClose: () => {
                    node.classList.remove('is-picking');
                    addBtn.focus({preventScroll: true});
                }
            });
        }

        /* labels and compatibility of the current values without opening the panel */
        function prefetch() {
            const c = ctx();
            /* after the address name map: synchronous sources read it from the cache */
            (OSP.Addresses ? OSP.Addresses.names() : Promise.resolve()).then(() => sources().forEach(function (source) {
                loadSource(source, c).then(function (result) {
                    result.rows.forEach((row) => { rowsByValue[row.value] = rowsByValue[row.value] || row; });
                    render();
                });
            }));
        }

        let prefetched = false;
        return {
            node: node,
            focusNode: addBtn,
            get: () => values.slice(),
            set: function (v) {
                /* an empty relation ("None" of a non-required field) is no selection */
                values = (Array.isArray(v) ? v.slice() : OSP.model.toList(v, field.separator))
                    .filter((x) => x !== '' && x !== null && x !== undefined);
                render();
                if (!prefetched && cfg.prefetch !== false) {
                    prefetched = true;
                    window.setTimeout(prefetch, 0);
                }
            },
            refresh: render,
            open: openPicker,
            isCompatible: () => values.every(compatible),
            setDisabled: (b) => { addBtn.disabled = b; }
        };
    };

    OSP.Picker = {
        open: open,
        interfaceNames: loadInterfaceNames,
        interfaceLabel: interfaceLabel,
        loadSource: loadSource,
        invalidate: invalidate,
        openCreateForm: openCreateForm,
        openCreateEditor: openCreateEditor,
        creators: creators,
        presets: presets
    };
})(window, jQuery);
