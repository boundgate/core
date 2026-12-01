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
 * os-policy dropdown: single choice list that replaces native / bootstrap-select dropdowns.
 *
 * Two styles with the same look (button-like trigger with a chevron, popup list attached below it):
 *   'search'  filter box at the top of the popup (matches highlighted, "No results")
 *   'plain'   no filter box, type-ahead on the trigger
 *   'auto'    (default) 'search' for more than OSPolicy.dropdown.SEARCH_MIN options or for list kinds that
 *             are looked up by name (interface, time zone, country, certificate, profile), else 'plain'
 *
 * A native <select> stays the source of truth (hidden next to the trigger): its value, options, disabled state and
 * change events keep working for page code and the read only module (ospolicy_readonly.js).
 *
 * API (window.OSPolicy.dropdown):
 *   create(opts)          new dropdown, returns an instance; opts:
 *                           select     existing <select> to use (default: a new one)
 *                           id         id of the trigger (labels point at it), name / className for the select
 *                           style      'auto' | 'search' | 'plain'
 *                           kind       'interface' | 'timezone' | 'country' | 'certificate' | 'profile' | ...
 *                                      ('interface' also adds port status dots)
 *                           options    [{value, label, disabled, optgroup, icon, color, status, sub, title}]
 *                           value      initial value
 *                           label      accessible name of the list (default: the field label)
 *                           placeholder text shown while nothing is selected
 *                           onChange   function (value, instance) after a user choice
 *   enhance(select, opts) turn an existing <select> (in the DOM) into a dropdown, returns the instance
 *   get(select)           instance of an enhanced select (or undefined)
 *   scan(root)            enhance every select[data-osp-dropdown] below root (also done automatically for
 *                         selects added to the page later: data-osp-dropdown="auto|search|plain",
 *                         data-osp-dropdown-kind="interface|...")
 *   interfaces()          Promise of {keys: {lan: {name, alias, device, link}}, devices: {vtnet0: {...}}}
 *   interfaceOptions(o)   Promise of options [{value: key, label: 'port1 (LAN)', status}] (o.any: label of a
 *                         leading '' option, o.loopback: keep lo0, o.filter(key, info))
 *   chooseStyle(options, opts)   the style 'auto' resolves to
 * Option metadata of native options: data-icon (fa class), data-color (css colour), data-status
 * (up | down | off), data-sub (secondary text).
 * Instance: {select, trigger, node, value (get / set), open(), close(), refresh(), setOptions(options),
 *            setStyle(style), setDisabled(bool), destroy()}
 *
 * Security: labels and values are inserted with textContent / DOM properties only.
 */

(function (window, document) {
    'use strict';

    const OSP = window.OSPolicy = window.OSPolicy || {};
    if (OSP.dropdown && OSP.dropdown.version) {
        return;
    }
    OSP.layers = OSP.layers || {
        stack: [],
        depth: function () {
            return this.stack.length;
        }
    };

    const SEARCH_KINDS = ['interface', 'timezone', 'country', 'certificate', 'ca', 'profile', 'user', 'group', 'gateway', 'zone'];
    const KIND_BY_ID = [
        [/(^|[._-])(interface|interfaces|intf|iface|ifname|if|outif|inif|srcintf|dstintf|parent_interface|bind_interface)$/i, 'interface'],
        [/(^|[._-])(timezone|tz|time_zone)$/i, 'timezone'],
        [/(^|[._-])(country|countries|cc)$/i, 'country'],
        [/(^|[._-])(cert|certificate|certref|ssl_cert|server_cert|ca|caref)$/i, 'certificate'],
        [/(^|[._-])\w*profile$/i, 'profile']
    ];
    const SEARCH_MIN = 8;
    const STATUS = ['up', 'down', 'off'];

    function t(key, fallback) {
        const i18n = OSP.i18n || {};
        return i18n[key] || fallback;
    }

    function el(tag, props, children) {
        const node = document.createElement(tag);
        Object.keys(props || {}).forEach(function (key) {
            const val = props[key];
            if (val === undefined || val === null || val === false) {
                return;
            }
            if (key === 'class') {
                node.className = Array.isArray(val) ? val.filter(Boolean).join(' ') : String(val);
            } else if (key === 'text') {
                node.textContent = String(val);
            } else if (key === 'on') {
                Object.keys(val).forEach((ev) => node.addEventListener(ev, val[ev]));
            } else if (['disabled', 'hidden', 'tabIndex', 'type', 'value'].indexOf(key) !== -1) {
                node[key] = val;
            } else {
                node.setAttribute(key, val === true ? '' : String(val));
            }
        });
        (Array.isArray(children) ? children : [children]).forEach(function (child) {
            if (child !== undefined && child !== null && child !== false) {
                node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
            }
        });
        return node;
    }

    function clear(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    let seq = 0;
    function uid(prefix) {
        seq += 1;
        return prefix + seq;
    }

    function norm(text) {
        return String(text || '').toLowerCase();
    }

    /** kind from an explicit option or the field / select id */
    function guessKind(id) {
        const hit = KIND_BY_ID.find((pair) => pair[0].test(String(id || '')));
        return hit ? hit[1] : '';
    }

    function chooseStyle(options, opts) {
        opts = opts || {};
        const style = opts.style || 'auto';
        if (style === 'search' || style === 'plain') {
            return style;
        }
        if (opts.kind && SEARCH_KINDS.indexOf(opts.kind) !== -1) {
            return 'search';
        }
        const count = (options || []).filter((o) => !o.disabled).length;
        return count > SEARCH_MIN ? 'search' : 'plain';
    }

    /* ------------------------------------------------------------------------------------ */
    /* interfaces: names + live link state                                                  */
    /* ------------------------------------------------------------------------------------ */

    let ifPromise = null;
    let ifStatusAt = 0;

    function getJson(url) {
        return window.fetch(url, {credentials: 'same-origin', headers: {Accept: 'application/json'}})
            .then((res) => (res.ok ? res.json() : {}))
            /* GUI API answers are HTML escaped: names and aliases as stored text */
            .then((data) => (OSP.util && OSP.util.decodeResponse ? OSP.util.decodeResponse(data) : data))
            .catch(() => ({}));
    }

    function loadInterfaces(fresh) {
        if (!ifPromise || fresh && Date.now() - ifStatusAt > 5000) {
            const names = ifPromise ? ifPromise.then((r) => r._names) : getJson('/api/policy_net/interfaces/names');
            ifStatusAt = Date.now();
            ifPromise = Promise.all([names, getJson('/api/policy_net/interfaces/status')]).then(function (res) {
                const raw = res[0] && typeof res[0] === 'object' ? res[0] : {};
                const devs = (res[1] && res[1].devices) || {};
                const result = {_names: raw, keys: {}, devices: {}, byName: {}};
                Object.keys(raw).forEach(function (key) {
                    const item = raw[key] || {};
                    const dev = devs[item.device];
                    const info = {
                        key: key,
                        name: String(item.name || key),
                        alias: String(item.alias || ''),
                        device: String(item.device || ''),
                        link: dev ? (dev.link === 'up' ? 'up' : 'down') : 'off',
                        speed: dev ? String(dev.speed || '') : ''
                    };
                    result.keys[key] = info;
                    if (info.device) {
                        result.devices[info.device] = info;
                    }
                    result.byName[info.name] = info;
                });
                /* devices without an assignment: not configured */
                Object.keys(devs).forEach(function (device) {
                    if (!result.devices[device]) {
                        result.devices[device] = {key: '', name: device, alias: '', device: device, link: 'off', speed: ''};
                    }
                });
                return result;
            });
        }
        return ifPromise;
    }

    function ifLabel(info) {
        return info.alias && info.alias !== info.name ? info.name + ' (' + info.alias + ')' : info.name;
    }

    function statusText(status) {
        return {up: t('ddUp', 'Up'), down: t('ddDown', 'Down'), off: t('ddNotConfigured', 'Not configured')}[status] || '';
    }

    /** options with port status (and "port1 (LAN)" labels for bare keys) */
    function decorateInterfaces(options, map) {
        return options.map(function (opt) {
            const info = map.keys[opt.value] || map.devices[opt.value] || map.byName[opt.value];
            if (!info || opt.status) {
                return opt;
            }
            const out = Object.assign({}, opt);
            out.status = info.key === '' ? 'off' : info.link;
            if (!opt.label || opt.label === opt.value || opt.label === info.key) {
                out.label = ifLabel(info);
            }
            out.title = opt.title || [ifLabel(info), info.device, statusText(out.status), info.speed].filter(Boolean).join(' · ');
            return out;
        });
    }

    /*
     * interface lists in port order: special entries ('' / any / none / automatic) first as given, then the physical
     * ports by number (port1, port2 ... port10), then everything else (VLANs, loopback, tunnels, zones), all with a
     * natural sort; lists with option groups keep their order
     */
    const collator = new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'});
    function sortInterfaces(options) {
        if (options.some((o) => o.optgroup)) {
            return options;
        }
        const special = (o) => o.value === '' || /^(any|none|auto)/i.test(String(o.value));
        const rank = (o) => (/^port\d+\b/i.test(String(o.label || o.value)) ? 0 : 1);
        const top = options.filter(special);
        const rest = options.filter((o) => !special(o)).sort((x, y) =>
            rank(x) - rank(y) || collator.compare(String(x.label || x.value), String(y.label || y.value)));
        return top.concat(rest);
    }

    function interfaceOptions(o) {
        o = o || {};
        return loadInterfaces().then(function (map) {
            const keys = Object.keys(map.keys).filter((k) => o.loopback || k !== 'lo0')
                .filter((k) => typeof o.filter !== 'function' || o.filter(k, map.keys[k]) !== false);
            const opts = sortInterfaces(keys.map((k) => ({value: k, label: ifLabel(map.keys[k]), status: map.keys[k].link})));
            return o.any !== undefined ? [{value: '', label: o.any}].concat(opts) : opts;
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* native select <-> options                                                            */
    /* ------------------------------------------------------------------------------------ */

    function readOptions(select) {
        const out = [];
        Array.from(select.options).forEach(function (o) {
            if (o.hidden || o.style.display === 'none') {
                return;
            }
            const group = o.parentNode && o.parentNode.tagName === 'OPTGROUP' ? o.parentNode : null;
            out.push({
                value: o.value,
                label: o.label || o.text,
                disabled: o.disabled || !!(group && group.disabled),
                optgroup: group ? group.label : '',
                icon: o.dataset.icon || '',
                color: o.dataset.color || '',
                status: o.dataset.status || '',
                sub: o.dataset.sub || o.dataset.subtext || '',
                title: o.title || ''
            });
        });
        return out;
    }

    function writeOptions(select, options) {
        clear(select);
        const groups = {};
        (options || []).forEach(function (opt) {
            const node = el('option', {value: opt.value === undefined || opt.value === null ? '' : String(opt.value),
                text: opt.label === undefined || opt.label === null ? String(opt.value) : String(opt.label),
                disabled: !!opt.disabled, title: opt.title || undefined});
            ['icon', 'color', 'status', 'sub'].forEach(function (key) {
                if (opt[key]) {
                    node.dataset[key] = String(opt[key]);
                }
            });
            if (opt.optgroup) {
                if (!groups[opt.optgroup]) {
                    groups[opt.optgroup] = el('optgroup', {label: opt.optgroup});
                    select.appendChild(groups[opt.optgroup]);
                }
                groups[opt.optgroup].appendChild(node);
            } else {
                select.appendChild(node);
            }
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* positioning helpers                                                                  */
    /* ------------------------------------------------------------------------------------ */

    /* a container that keeps the popup inside bootstrap's modal focus trap, never a transformed box */
    function hostFor(trigger) {
        return trigger.closest('.modal') || document.body;
    }

    function visibleIn(trigger) {
        const r = trigger.getBoundingClientRect();
        if (r.width === 0 && r.height === 0) {
            return false;
        }
        let node = trigger.parentElement;
        while (node && node !== document.body) {
            const s = window.getComputedStyle(node);
            if (/(auto|scroll|hidden)/.test(s.overflowY + s.overflowX)) {
                const p = node.getBoundingClientRect();
                if (r.bottom < p.top || r.top > p.bottom) {
                    return false;
                }
            }
            node = node.parentElement;
        }
        return r.bottom > 0 && r.top < window.innerHeight;
    }

    /* ------------------------------------------------------------------------------------ */
    /* the component                                                                        */
    /* ------------------------------------------------------------------------------------ */

    const instances = new WeakMap();
    let openInstance = null;

    class Dropdown {
        constructor(select, opts) {
            this.opts = opts = opts || {};
            this.select = select;
            this.kind = opts.kind || select.getAttribute('data-osp-dropdown-kind') || guessKind(opts.id || select.id || select.name);
            this.styleOpt = opts.style || select.getAttribute('data-osp-dropdown') || 'auto';
            this.options = [];
            this.visible = [];
            this.active = -1;
            this.isOpen = false;
            this.ifMap = null;
            this.typed = '';
            this.typedAt = 0;
            this.listId = uid('ospdd_list');

            this.label = el('span', {class: 'osp-dd-value'});
            this.trigger = el('button', {
                type: 'button',
                class: ['osp-dd-trigger', this._copyClasses(select)],
                id: opts.id || undefined,
                role: 'combobox',
                'aria-haspopup': 'listbox',
                'aria-expanded': 'false',
                'aria-controls': this.listId,
                title: select.getAttribute('title') || undefined
            }, [this.label, el('span', {class: 'osp-dd-chevron', 'aria-hidden': 'true'})]);
            if (select.getAttribute('aria-label') && !opts.id) {
                this.trigger.setAttribute('aria-label', select.getAttribute('aria-label'));
            }
            const width = select.style.width || select.getAttribute('data-width');
            if (width && width !== 'auto' && width !== 'fit') {
                this.trigger.style.width = width;
            }
            this.trigger.addEventListener('click', (e) => {
                e.preventDefault();
                if (this.isOpen) {
                    this.close(true);
                } else {
                    this.open();
                }
            });
            this.trigger.addEventListener('keydown', (e) => this._onKey(e));
            this.trigger.addEventListener('blur', () => {
                window.setTimeout(() => {
                    if (this.isOpen && this.pop && !this.pop.contains(document.activeElement) && document.activeElement !== this.trigger) {
                        this.close(false);
                    }
                }, 0);
            });

            select.classList.add('osp-dd-native');
            select.tabIndex = -1;
            select.setAttribute('aria-hidden', 'true');
            select.addEventListener('change', () => this.paint());
            Array.from(select.labels || []).forEach((label) => {
                if (!label.id) {
                    label.id = uid('ospdd_lbl');
                }
                if (!opts.id) {
                    this.trigger.setAttribute('aria-labelledby', label.id);
                }
                label.addEventListener('click', (e) => {
                    e.preventDefault();
                    this.trigger.focus();
                });
            });
            this._patchSelect();
            this._observer = new MutationObserver(() => this._schedule());
            this._observer.observe(select, {childList: true, subtree: true, attributes: true, characterData: true,
                attributeFilter: ['disabled', 'selected', 'label', 'hidden', 'class', 'style', 'data-status']});
            instances.set(select, this);

            if (opts.options) {
                writeOptions(select, opts.options);
            }
            if (opts.value !== undefined) {
                this.value = opts.value;
            }
            this.refresh();
        }

        _copyClasses(select) {
            return Array.from(select.classList).filter((c) => ['selectpicker', 'osp-dd-native', 'show-tick'].indexOf(c) === -1).join(' ') || 'form-control';
        }

        /* programmatic select.value / selectedIndex assignments repaint the trigger */
        _patchSelect() {
            const self = this;
            const proto = window.HTMLSelectElement.prototype;
            ['value', 'selectedIndex'].forEach(function (prop) {
                const desc = Object.getOwnPropertyDescriptor(proto, prop);
                Object.defineProperty(self.select, prop, {
                    configurable: true,
                    get: function () {
                        return desc.get.call(this);
                    },
                    set: function (v) {
                        desc.set.call(this, v);
                        self._schedule();
                    }
                });
            });
        }

        _schedule() {
            if (this._pending) {
                return;
            }
            this._pending = true;
            window.queueMicrotask(() => {
                this._pending = false;
                this.refresh();
            });
        }

        get value() {
            return this.select.value;
        }

        set value(v) {
            this.select.value = v === undefined || v === null ? '' : String(v);
        }

        /** re-read options, value and disabled state from the native select */
        refresh() {
            let options = readOptions(this.select);
            if (this.kind === 'interface') {
                if (this.ifMap) {
                    options = decorateInterfaces(options, this.ifMap);
                } else if (!this._ifLoading) {
                    this._ifLoading = true;
                    loadInterfaces().then((map) => {
                        this.ifMap = map;
                        this.refresh();
                    });
                }
                options = sortInterfaces(options);
            }
            this.options = options;
            this.style = chooseStyle(options, {style: this.styleOpt, kind: this.kind});
            this.trigger.classList.toggle('osp-dd-trigger--search', this.style === 'search');
            this.paint();
            if (this.isOpen) {
                this._renderList();
            }
        }

        setOptions(options) {
            const current = this.select.value;
            writeOptions(this.select, options);
            this.select.value = current;
            this.refresh();
        }

        setStyle(style) {
            this.styleOpt = style || 'auto';
            this.refresh();
        }

        setDisabled(disabled) {
            this.select.disabled = !!disabled;
            this.paint();
        }

        selectedOption() {
            const value = this.select.value;
            return this.select.selectedIndex === -1 ? null : this.options.find((o) => o.value === value) || null;
        }

        /** trigger text, decoration and disabled state */
        paint() {
            const opt = this.selectedOption();
            clear(this.label);
            if (opt) {
                const deco = this._deco(opt);
                if (deco) {
                    this.label.appendChild(deco);
                }
                this.label.appendChild(el('span', {class: 'osp-dd-text', text: opt.label}));
                if (opt.title || this.select.getAttribute('title')) {
                    this.trigger.title = opt.title || this.select.getAttribute('title');
                } else {
                    this.trigger.removeAttribute('title');
                }
            } else {
                this.label.appendChild(el('span', {class: 'osp-dd-text osp-dd-placeholder',
                    text: this.opts.placeholder || this.select.getAttribute('data-placeholder') ||
                        this.select.getAttribute('data-none-selected-text') || this.select.getAttribute('title') || '\u00a0'}));
                this.trigger.removeAttribute('title');
            }
            const locked = this.trigger.hasAttribute('data-osp-ro-locked');
            this.trigger.disabled = this.select.disabled || locked;
            this.trigger.hidden = this.select.hidden || this.select.style.display === 'none';
            this.trigger.classList.toggle('is-empty', !opt);
            if (this.isOpen && this.trigger.disabled) {
                this.close(false);
            }
        }

        _deco(opt) {
            if (opt.status && STATUS.indexOf(opt.status) !== -1) {
                return el('span', {class: 'osp-dd-status osp-dd-status--' + opt.status, title: statusText(opt.status),
                    'aria-label': statusText(opt.status), role: 'img'});
            }
            if (opt.color) {
                const dot = el('span', {class: 'osp-dd-dot', 'aria-hidden': 'true'});
                dot.style.background = opt.color;
                return dot;
            }
            if (opt.icon) {
                return el('i', {class: 'fa fa-fw osp-dd-icon ' + opt.icon, 'aria-hidden': 'true'});
            }
            return null;
        }

        /* ---------------------------------- popup ---------------------------------- */

        _build() {
            this.listbox = el('div', {
                class: 'osp-dd-list',
                id: this.listId,
                role: 'listbox',
                tabIndex: -1,
                'aria-label': this.opts.label || this._labelText()
            });
            this.listbox.addEventListener('mousedown', (e) => e.preventDefault());
            this.listbox.addEventListener('click', (e) => {
                const item = e.target.closest('.osp-dd-option');
                if (item && !item.classList.contains('is-disabled')) {
                    this._choose(Number(item.dataset.index));
                }
            });
            this.listbox.addEventListener('mousemove', (e) => {
                const item = e.target.closest('.osp-dd-option');
                if (item && Number(item.dataset.index) !== this.active && !item.classList.contains('is-disabled')) {
                    this._setActive(Number(item.dataset.index), false);
                }
            });
            this.empty = el('div', {class: 'osp-dd-empty', role: 'status', hidden: true, text: t('noResults', 'No results')});
            this.filter = null;
            const parts = [];
            if (this.style === 'search') {
                this.filter = el('input', {
                    type: 'text',
                    class: 'osp-dd-filter',
                    role: 'combobox',
                    'aria-autocomplete': 'list',
                    'aria-expanded': 'true',
                    'aria-controls': this.listId,
                    'aria-label': t('search', 'Search'),
                    placeholder: t('search', 'Search'),
                    autocomplete: 'off',
                    spellcheck: 'false',
                    'data-enter': 'none'
                });
                this.filter.addEventListener('input', () => {
                    this.clearBtn.hidden = this.filter.value === '';
                    this._renderList(true);
                });
                this.filter.addEventListener('keydown', (e) => this._onKey(e));
                this.clearBtn = el('button', {
                    type: 'button', class: 'osp-dd-clear', hidden: true, tabIndex: -1,
                    title: t('ddClear', 'Clear'), 'aria-label': t('ddClear', 'Clear')
                }, el('i', {class: 'fa fa-times', 'aria-hidden': 'true'}));
                this.clearBtn.addEventListener('mousedown', (e) => e.preventDefault());
                this.clearBtn.addEventListener('click', () => {
                    this.filter.value = '';
                    this.clearBtn.hidden = true;
                    this._renderList(true);
                    this.filter.focus();
                });
                parts.push(el('div', {class: 'osp-dd-search'}, [
                    el('i', {class: 'fa fa-search osp-dd-search-icon', 'aria-hidden': 'true'}), this.filter, this.clearBtn
                ]));
            }
            parts.push(this.listbox, this.empty);
            this.pop = el('div', {class: ['osp-dd-pop', 'osp-dd-pop--' + this.style]}, parts);
            this.pop.addEventListener('wheel', (e) => {
                /* scroll containment: the page behind never scrolls from the popup */
                const lb = this.listbox;
                const down = e.deltaY > 0;
                if (down && lb.scrollTop + lb.clientHeight >= lb.scrollHeight - 1 || !down && lb.scrollTop <= 0) {
                    e.preventDefault();
                }
            }, {passive: false});
        }

        _labelText() {
            const id = this.trigger.id;
            const lbl = id ? document.querySelector('label[for="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"]') : null;
            const by = this.trigger.getAttribute('aria-labelledby');
            const node = lbl || (by ? document.getElementById(by) : null);
            return (node ? node.textContent : this.trigger.getAttribute('aria-label') || '').replace(/\s*\*\s*$/, '').trim();
        }

        open(initialText) {
            if (this.isOpen || this.trigger.disabled) {
                return;
            }
            if (openInstance && openInstance !== this) {
                openInstance.close(false);
            }
            openInstance = this;
            this.refresh();
            this._build();
            this.isOpen = true;
            this.trigger.setAttribute('aria-expanded', 'true');
            this.trigger.classList.add('is-open');
            hostFor(this.trigger).appendChild(this.pop);
            if (this.filter && initialText) {
                this.filter.value = initialText;
                this.clearBtn.hidden = false;
            }
            this._renderList(!!initialText);
            this._position();
            if (this.filter) {
                this.filter.focus({preventScroll: true});
            }
            this._scrollToActive();

            /* top of the shared layer stack: Esc / Tab / Enter reach this popup first */
            this.layer = {
                panel: this.pop,
                close: () => this.close(true),
                onKey: (e) => this._onKey(e)
            };
            OSP.layers.stack.push(this.layer);

            this._outside = (e) => {
                if (!this.pop.contains(e.target) && !this.trigger.contains(e.target)) {
                    this.close(false);
                }
            };
            this._reflow = (e) => {
                if (e && e.type === 'scroll' && e.target && e.target.nodeType === 1 && this.pop.contains(e.target)) {
                    return;
                }
                if (!visibleIn(this.trigger)) {
                    this.close(false);
                    return;
                }
                this._position();
            };
            document.addEventListener('pointerdown', this._outside, true);
            window.addEventListener('scroll', this._reflow, true);
            window.addEventListener('resize', this._reflow);
            if (this.kind === 'interface') {
                /* fresh link state while the list is open */
                loadInterfaces(true).then((map) => {
                    this.ifMap = map;
                    if (this.isOpen) {
                        this.refresh();
                    }
                });
            }
        }

        close(focusTrigger) {
            if (!this.isOpen) {
                return;
            }
            this.isOpen = false;
            if (openInstance === this) {
                openInstance = null;
            }
            const stack = OSP.layers.stack;
            const idx = stack.indexOf(this.layer);
            if (idx !== -1) {
                stack.splice(idx, 1);
            }
            document.removeEventListener('pointerdown', this._outside, true);
            window.removeEventListener('scroll', this._reflow, true);
            window.removeEventListener('resize', this._reflow);
            this.trigger.setAttribute('aria-expanded', 'false');
            this.trigger.removeAttribute('aria-activedescendant');
            this.trigger.classList.remove('is-open', 'is-flipped');
            if (this.pop) {
                this.pop.remove();
            }
            this.pop = null;
            this.filter = null;
            if (focusTrigger) {
                this.trigger.focus({preventScroll: true});
            }
        }

        _position() {
            if (!this.pop) {
                return;
            }
            const r = this.trigger.getBoundingClientRect();
            const vw = document.documentElement.clientWidth;
            const vh = window.innerHeight;
            const pop = this.pop;
            const width = Math.min(Math.max(r.width, 180), vw - 16);
            pop.style.minWidth = width + 'px';
            pop.style.maxWidth = Math.max(width, Math.min(480, vw - 16)) + 'px';
            const searchH = this.filter ? this.filter.parentNode.offsetHeight + 8 : 0;
            const below = vh - r.bottom - 8;
            const above = r.top - 8;
            /* list height: natural, at most ~12 rows, within the room on the chosen side */
            this.listbox.style.maxHeight = '';
            const natural = this.listbox.scrollHeight + searchH + 4;
            const wanted = Math.min(natural, 340);
            const flip = below < Math.min(wanted, 180) && above > below;
            const room = flip ? above : below;
            this.listbox.style.maxHeight = Math.max(60, Math.min(340, room) - searchH - 4) + 'px';
            pop.classList.toggle('is-flipped', flip);
            this.trigger.classList.toggle('is-flipped', flip);
            let left = r.left;
            const popW = pop.offsetWidth;
            if (left + popW > vw - 8) {
                left = Math.max(8, vw - 8 - popW);
            }
            pop.style.left = Math.round(left) + 'px';
            if (flip) {
                pop.style.top = '';
                pop.style.bottom = Math.round(vh - r.top + 1) + 'px';
            } else {
                pop.style.bottom = '';
                pop.style.top = Math.round(r.bottom - 1) + 'px';
            }
        }

        _renderList(filtering) {
            if (!this.listbox) {
                return;
            }
            const query = this.filter ? norm(this.filter.value.trim()) : '';
            const current = this.select.value;
            clear(this.listbox);
            this.visible = [];
            let group = null;
            let groupName = null;
            let selectedIdx = -1;
            this.options.forEach((opt, i) => {
                const hay = norm(opt.label) + ' ' + norm(opt.sub) + ' ' + norm(opt.optgroup);
                if (query && hay.indexOf(query) === -1) {
                    return;
                }
                let parent = this.listbox;
                if (opt.optgroup) {
                    if (opt.optgroup !== groupName) {
                        groupName = opt.optgroup;
                        const head = el('div', {class: 'osp-dd-group-head', id: uid('ospdd_g'), text: opt.optgroup});
                        group = el('div', {class: 'osp-dd-group', role: 'group', 'aria-labelledby': head.id}, head);
                        this.listbox.appendChild(group);
                    }
                    parent = group;
                } else {
                    groupName = null;
                }
                const pos = this.visible.length;
                const selected = opt.value === current && this.select.selectedIndex !== -1;
                const item = el('div', {
                    class: ['osp-dd-option', selected ? 'is-selected' : '', opt.disabled ? 'is-disabled' : ''],
                    role: 'option',
                    id: this.listId + '_' + pos,
                    'aria-selected': selected ? 'true' : 'false',
                    'aria-disabled': opt.disabled ? 'true' : undefined,
                    title: opt.title || undefined
                });
                item.dataset.index = String(pos);
                const deco = this._deco(opt);
                item.appendChild(deco || el('span', {class: 'osp-dd-nodeco', 'aria-hidden': 'true'}));
                item.appendChild(this._highlight(opt.label, query, 'osp-dd-text'));
                if (opt.sub) {
                    item.appendChild(this._highlight(opt.sub, query, 'osp-dd-sub'));
                }
                if (opt.status) {
                    item.appendChild(el('span', {class: 'osp-sr-only', text: ' ' + statusText(opt.status)}));
                }
                item.appendChild(el('i', {class: 'fa fa-check osp-dd-check', 'aria-hidden': 'true'}));
                parent.appendChild(item);
                this.visible.push({opt: opt, node: item});
                if (selected) {
                    selectedIdx = pos;
                }
            });
            this.empty.hidden = this.visible.length > 0;
            this.listbox.classList.toggle('has-deco', this.options.some((o) => o.status || o.color || o.icon));
            const firstEnabled = this.visible.findIndex((v) => !v.opt.disabled);
            this._setActive(filtering && query ? firstEnabled : (selectedIdx !== -1 ? selectedIdx : firstEnabled), true);
            if (this.pop && filtering) {
                this._position();
            }
        }

        _highlight(text, query, cls) {
            const span = el('span', {class: cls});
            const str = String(text || '');
            if (!query) {
                span.textContent = str;
                return span;
            }
            const lower = str.toLowerCase();
            let from = 0;
            let at = lower.indexOf(query);
            while (at !== -1) {
                if (at > from) {
                    span.appendChild(document.createTextNode(str.slice(from, at)));
                }
                span.appendChild(el('mark', {class: 'osp-dd-hl', text: str.slice(at, at + query.length)}));
                from = at + query.length;
                at = lower.indexOf(query, from);
            }
            if (from < str.length) {
                span.appendChild(document.createTextNode(str.slice(from)));
            }
            return span;
        }

        _setActive(pos, scroll) {
            if (this.visible[this.active]) {
                this.visible[this.active].node.classList.remove('is-active');
            }
            this.active = pos;
            const focusOwner = this.filter || this.trigger;
            const item = this.visible[pos];
            if (item) {
                item.node.classList.add('is-active');
                focusOwner.setAttribute('aria-activedescendant', item.node.id);
                if (scroll) {
                    this._scrollToActive();
                }
            } else {
                focusOwner.removeAttribute('aria-activedescendant');
            }
        }

        _scrollToActive() {
            const item = this.visible[this.active];
            if (!item || !this.listbox) {
                return;
            }
            const lb = this.listbox;
            const top = item.node.offsetTop - (item.node.offsetParent === lb ? 0 : lb.offsetTop);
            if (top < lb.scrollTop) {
                lb.scrollTop = top;
            } else if (top + item.node.offsetHeight > lb.scrollTop + lb.clientHeight) {
                lb.scrollTop = top + item.node.offsetHeight - lb.clientHeight;
            }
        }

        _move(delta) {
            if (!this.visible.length) {
                return;
            }
            const n = this.visible.length;
            const dir = delta > 0 ? 1 : -1;
            const from = this.active === -1 ? (dir > 0 ? -1 : n) : this.active;
            const target = Math.max(0, Math.min(n - 1, from + delta));
            const enabled = (i) => i >= 0 && i < n && !this.visible[i].opt.disabled;
            let pos = target;
            while (pos >= 0 && pos < n && !enabled(pos)) {
                pos += dir;
            }
            if (!enabled(pos)) {
                /* nothing enabled further on: the nearest one back towards the current entry */
                pos = target;
                while (pos >= 0 && pos < n && !enabled(pos)) {
                    pos -= dir;
                }
            }
            if (enabled(pos)) {
                this._setActive(pos, true);
            }
        }

        _edge(last) {
            const list = this.visible.map((v, i) => (v.opt.disabled ? -1 : i)).filter((i) => i !== -1);
            if (list.length) {
                this._setActive(last ? list[list.length - 1] : list[0], true);
            }
        }

        _choose(pos) {
            const item = this.visible[pos];
            if (!item || item.opt.disabled) {
                return;
            }
            this._commit(item.opt.value);
            this.close(true);
        }

        /** user choice: native value + change event (bubbles to page handlers / the form) */
        _commit(value) {
            if (this.select.value === value && this.select.selectedIndex !== -1) {
                return;
            }
            this.select.value = value;
            this.paint();
            this.select.dispatchEvent(new Event('input', {bubbles: true}));
            this.select.dispatchEvent(new Event('change', {bubbles: true}));
            if (typeof this.opts.onChange === 'function') {
                this.opts.onChange(value, this);
            }
        }

        /* first option starting with the typed text (repeating one letter cycles) */
        _typeahead(ch) {
            const now = Date.now();
            this.typed = now - this.typedAt > 700 ? ch : this.typed + ch;
            this.typedAt = now;
            const list = this.isOpen ? this.visible.map((v) => v.opt) : this.options;
            const same = this.typed.split('').every((c) => c === this.typed[0]);
            const needle = norm(same ? this.typed[0] : this.typed);
            const curValue = this.isOpen ? (this.visible[this.active] || {opt: {}}).opt.value : this.select.value;
            const start = Math.max(0, list.findIndex((o) => o.value === curValue));
            const order = list.slice(start + (same ? 1 : 0)).concat(list.slice(0, start + (same ? 1 : 0)));
            const hit = order.find((o) => !o.disabled && norm(o.label).indexOf(needle) === 0);
            if (!hit) {
                return;
            }
            if (this.isOpen) {
                this._setActive(this.visible.findIndex((v) => v.opt === hit), true);
            } else {
                this._commit(hit.value);
            }
        }

        /**
         * keys of the trigger, the filter box and (via the layer stack) the document capture handler;
         * returns true when the key was used
         */
        _onKey(e) {
            if (e.__ospDd) {
                return e.__ospDdUsed === true;
            }
            e.__ospDd = true;
            const used = this._key(e);
            e.__ospDdUsed = used;
            if (used) {
                e.preventDefault();
                e.stopPropagation();
            }
            return used;
        }

        _key(e) {
            const key = e.key;
            const printable = key && key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey;
            if (!this.isOpen) {
                if (this.trigger.disabled) {
                    return false;
                }
                if (key === 'ArrowDown' || key === 'ArrowUp' || key === 'Enter' || key === ' ' || key === 'F4') {
                    this.open();
                    return true;
                }
                if (printable) {
                    if (this.style === 'search') {
                        this.open(key);
                    } else {
                        this._typeahead(key);
                    }
                    return true;
                }
                return false;
            }
            switch (key) {
            case 'ArrowDown':
                if (e.altKey) {
                    return true;
                }
                this._move(1);
                return true;
            case 'ArrowUp':
                if (e.altKey) {
                    this.close(true);
                    return true;
                }
                this._move(-1);
                return true;
            case 'PageDown':
                this._move(10);
                return true;
            case 'PageUp':
                this._move(-10);
                return true;
            case 'Home':
            case 'End':
                if (this.filter && e.target === this.filter) {
                    return false;
                }
                this._edge(key === 'End');
                return true;
            case 'Enter':
                this._choose(this.active);
                return true;
            case 'Escape':
                if (this.filter && this.filter.value) {
                    this.filter.value = '';
                    this.clearBtn.hidden = true;
                    this._renderList(true);
                    return true;
                }
                this.close(true);
                return true;
            case 'Tab':
                this.close(false);
                this.trigger.focus({preventScroll: true});
                return false;
            case ' ':
                if (this.filter) {
                    return false;
                }
                this._choose(this.active);
                return true;
            default:
                if (printable && !this.filter) {
                    this._typeahead(key);
                    return true;
                }
                return false;
            }
        }

        destroy() {
            this.close(false);
            if (this._observer) {
                this._observer.disconnect();
            }
            delete this.select.value;
            delete this.select.selectedIndex;
            this.select.classList.remove('osp-dd-native');
            this.select.removeAttribute('aria-hidden');
            this.select.removeAttribute('tabindex');
            this.trigger.remove();
            instances.delete(this.select);
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* public API                                                                           */
    /* ------------------------------------------------------------------------------------ */

    /*
     * width of the native select before it is hidden: full width selects stay fluid (null), others keep their
     * rendered width, hidden ones with an automatic width get one fitting the longest option
     */
    function measure(select) {
        const parent = select.parentElement;
        if (!parent) {
            return null;
        }
        if (select.offsetWidth > 0) {
            const ps = window.getComputedStyle(parent);
            const inner = parent.clientWidth - (parseFloat(ps.paddingLeft) || 0) - (parseFloat(ps.paddingRight) || 0);
            return Math.abs(select.offsetWidth - inner) <= 2 ? null : {width: select.offsetWidth + 'px'};
        }
        if (window.getComputedStyle(select).width === 'auto') {
            const longest = Array.from(select.options).reduce((n, o) => Math.max(n, (o.label || o.text).length), 4);
            return {width: 'auto', minWidth: Math.min(40, longest + 5) + 'ch'};
        }
        return null;
    }

    function enhance(select, opts) {
        if (!select || select.tagName !== 'SELECT' || select.multiple) {
            return undefined;
        }
        if (instances.has(select)) {
            return instances.get(select);
        }
        if (window.jQuery && origSelectpicker && window.jQuery(select).data('selectpicker')) {
            origSelectpicker.call(window.jQuery(select), 'destroy');
            select.classList.remove('selectpicker');
        }
        const size = measure(select);
        const dd = new Dropdown(select, opts);
        if (size && !dd.trigger.style.width) {
            dd.trigger.style.width = size.width;
            if (size.minWidth) {
                dd.trigger.style.minWidth = size.minWidth;
            }
        }
        if (dd.trigger.style.width) {
            dd.trigger.classList.add('osp-dd-inline');
        }
        select.insertAdjacentElement('afterend', dd.trigger);
        dd.node = dd.trigger;
        return dd;
    }

    function create(opts) {
        opts = opts || {};
        const select = opts.select || el('select', {class: opts.className || 'form-control', name: opts.name || undefined});
        const node = el('div', {class: ['osp-dd', opts.wrapClass]}, select);
        const dd = new Dropdown(select, opts);
        node.appendChild(dd.trigger);
        dd.node = node;
        return dd;
    }

    /*
     * selects to turn into dropdowns: marked ones (data-osp-dropdown) and the single choice bootstrap-select
     * fields of stock forms / dialogs on our pages (multi selects keep their widget)
     */
    const SELECTOR = 'select[data-osp-dropdown], select.selectpicker:not([multiple])';

    function scan(root) {
        (root || document).querySelectorAll(SELECTOR).forEach(function (select) {
            if (instances.has(select) || !select.parentNode || select.multiple || select.hasAttribute('data-osp-dropdown-off')) {
                return;
            }
            if (select.classList.contains('selectpicker')) {
                if (window.jQuery && window.jQuery.fn.selectpicker && window.jQuery(select).data('selectpicker')) {
                    origSelectpicker.call(window.jQuery(select), 'destroy');
                }
                select.classList.remove('selectpicker');
                if (!select.hasAttribute('data-osp-dropdown')) {
                    /* stock forms enable live search everywhere: our rule decides instead */
                    select.setAttribute('data-osp-dropdown', 'auto');
                }
                if (!select.classList.contains('form-control')) {
                    select.classList.add('form-control');
                }
            }
            enhance(select);
        });
    }

    /* page code calling .selectpicker('refresh' | 'val' ...) on an adopted select repaints the dropdown instead */
    let origSelectpicker = null;
    function hookSelectpicker() {
        const $ = window.jQuery;
        if (!$ || !$.fn || typeof $.fn.selectpicker !== 'function' || $.fn.selectpicker.__ospDd) {
            return;
        }
        origSelectpicker = $.fn.selectpicker;
        const wrapped = function (option) {
            const mine = this.filter(function () {
                return instances.has(this);
            });
            mine.each(function () {
                instances.get(this)._schedule();
            });
            const rest = this.not(mine);
            if (rest.length) {
                return origSelectpicker.apply(rest, arguments);
            }
            if (option === 'val' && arguments.length > 1) {
                mine.val(arguments[1]);
            }
            return this;
        };
        Object.keys(origSelectpicker).forEach((key) => {
            wrapped[key] = origSelectpicker[key];
        });
        wrapped.__ospDd = true;
        $.fn.selectpicker = wrapped;
    }

    /* jQuery's .val(x) sets option.selected (no attribute change): repaint enhanced selects afterwards */
    function hookJquery() {
        const $ = window.jQuery;
        if (!$ || !$.valHooks || !$.valHooks.select || $.valHooks.select.__ospDd) {
            return;
        }
        const orig = $.valHooks.select.set;
        $.valHooks.select.set = function (elem, value) {
            const result = orig ? orig.apply(this, arguments) : undefined;
            const dd = instances.get(elem);
            if (dd) {
                dd._schedule();
            }
            return result;
        };
        $.valHooks.select.__ospDd = true;
    }

    OSP.dropdown = {
        version: 1,
        SEARCH_MIN: SEARCH_MIN,
        create: create,
        enhance: enhance,
        get: (select) => instances.get(select),
        scan: scan,
        chooseStyle: chooseStyle,
        guessKind: guessKind,
        interfaces: () => loadInterfaces(),
        interfaceOptions: interfaceOptions,
        decorateInterfaces: decorateInterfaces,
        sortInterfaces: sortInterfaces,
        readOptions: readOptions,
        writeOptions: writeOptions
    };

    /* stylesheet next to the script (pages only load the js) */
    (function () {
        if (document.querySelector('link[data-osp-dropdown-css]')) {
            return;
        }
        const me = document.currentScript && document.currentScript.src || '';
        const href = me ? me.replace(/js\/ospolicy\/ospolicy_dropdown\.js/, 'css/ospolicy_dropdown.css') : '/ui/css/ospolicy_dropdown.css';
        if (document.readyState === 'loading' && document.head) {
            document.write('<link rel="stylesheet" data-osp-dropdown-css="1" href="' + href.replace(/["<>&]/g, '') + '">');
        } else {
            const link = el('link', {rel: 'stylesheet', href: href, 'data-osp-dropdown-css': '1'});
            document.head.appendChild(link);
        }
    })();

    hookJquery();
    hookSelectpicker();
    function boot() {
        hookJquery();
        hookSelectpicker();
        scan(document);
        new MutationObserver(function (records) {
            records.forEach(function (rec) {
                rec.addedNodes.forEach(function (node) {
                    if (node.nodeType !== 1) {
                        return;
                    }
                    if (node.tagName === 'SELECT' ? node.matches(SELECTOR) : node.querySelector(SELECTOR)) {
                        scan(node.tagName === 'SELECT' ? node.parentNode : node);
                    }
                });
            });
        }).observe(document.documentElement, {childList: true, subtree: true});
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
    /* widgets that were created before this file was loaded */
    (OSP._ddPending || []).splice(0).forEach((fn) => fn());
})(window, document);
