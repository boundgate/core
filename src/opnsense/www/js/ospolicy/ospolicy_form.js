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
 * os-policy full page object editor.
 *
 * Renders a full page create / edit form for one item of an ApiMutableModelControllerBase
 * model (get_x / add_x / set_x actions), from a JS field spec and/or a parsed OPNsense form
 * XML definition (ControllerBase::getForm()).
 *
 * Requires jQuery and opnsense.js (ajaxCall, ajaxGet). ospolicy_picker.js adds the "picker" field type.
 *
 * Security: every value coming from the server or the user is inserted with textContent,
 * attribute setters or DOM properties; this file never builds HTML from strings.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy = window.OSPolicy || {};

    /* ------------------------------------------------------------------------------------ */
    /* i18n, overridden by the page with translated strings (OSPolicy.setI18n({...}))      */
    /* ------------------------------------------------------------------------------------ */

    OSP.i18n = Object.assign({
        save: 'Save',
        saving: 'Saving...',
        cancel: 'Cancel',
        close: 'Close',
        done: 'Done',
        loading: 'Loading...',
        unsaved: 'Unsaved changes',
        discardTitle: 'Discard changes?',
        discardMessage: 'You have unsaved changes. Leave this page and discard them?',
        discard: 'Discard',
        keepEditing: 'Keep editing',
        validationFailed: 'Please correct the highlighted fields.',
        saveFailed: 'The item could not be saved.',
        loadFailed: 'The item could not be loaded.',
        notFound: 'The requested item does not exist (anymore).',
        showAdvanced: 'Show advanced options',
        hideAdvanced: 'Hide advanced options',
        advancedOptions: 'Advanced options',
        required: 'required',
        requiredField: 'This field is required.',
        shortcuts: 'Enter saves, Esc cancels',
        remove: 'Remove',
        addEntry: 'Add',
        selectEntries: 'Select Entries',
        search: 'Search',
        create: 'Create',
        noEntries: 'No entries',
        noMatches: 'No matching entries',
        hiddenIncompatible: '%s hidden: not compatible with the current settings',
        incompatible: 'Not compatible with the current settings',
        use: 'Use "%s"',
        selected: '%s selected',
        unavailable: 'Not available',
        moreInfo: 'More information',
        settingsTab: 'Settings',
        infoTab: 'Info',
        ipMaskContiguous: 'The netmask must be contiguous (e.g. 255.255.255.0).',
        ipPrefixRange: 'The prefix length must be between 0 and %s.',
        ipMaskForm: 'Enter a prefix length (/24) or a netmask (255.255.255.0).',
        ipPrefixForm6: 'Enter a prefix length between 0 and 128 (e.g. /64).',
        ipNoMask: 'Enter an address without a netmask or prefix length.',
        ipNeedMask: 'Add the prefix length (/24) or netmask (255.255.255.0).'
    }, OSP.i18n || {});

    /**
     * Merge translated strings. Volt's lang._() returns HTML escaped text (for markup use),
     * these strings are inserted as text nodes, so entities are decoded first.
     */
    OSP.setI18n = function (strings) {
        Object.keys(strings || {}).forEach(function (key) {
            OSP.i18n[key] = OSP.util.decodeEntities(String(strings[key]));
        });
    };

    /*
     * Optional presentation features, off by default so pages that only load ospolicy.css keep
     * the classic look. A page that also loads css/ospolicy_form.css turns them on with
     * OSPolicy.setUi({helpIcons: true, infoTabs: true, dockedPicker: true}):
     *   helpIcons     help text behind an (i) button next to the label instead of always shown
     *   infoTabs      Settings / Info tabs for the right hand panel when the page is narrow
     *   dockedPicker  "Select Entries" as a panel docked at the right of the page (no dimming),
     *                 category dropdown, "+" create next to the search, grouped single line rows
     */
    OSP.ui = Object.assign({helpIcons: false, infoTabs: false, dockedPicker: false}, OSP.ui || {});

    /*
     * Read only page: the administrator profile grants Read (not Read-Write) on the area of this page
     * (window.OSPolicyAccess, set by the layout). Lists only view, editors open with disabled fields and
     * only Close; the API refuses writes anyway.
     */
    OSP.isReadOnly = function () {
        return !!(window.OSPolicyAccess && window.OSPolicyAccess.readOnly);
    };
    /*
     * IP versions (System > Settings, window.OSPolicyIpVersions set by the layout): fields, sections and list columns
     * marked "family: 'inet' | 'inet6'" are hidden while that IP version is turned off; their stored values are kept.
     */
    OSP.ipFamilyOn = function (family) {
        const v = window.OSPolicyIpVersions;
        return !v || !family || v[family] !== false;
    };
    /* note shown instead of a hidden section ("IPv6 is turned off ...") */
    OSP.ipFamilyNote = function (family) {
        const v = window.OSPolicyIpVersions || {};
        const text = (v.notes && v.notes[family]) || ((family === 'inet6' ? 'IPv6' : 'IPv4') + ' is turned off (System > Settings).');
        const node = document.createElement('div');
        node.className = 'alert alert-info osp-family-note';
        const link = document.createElement('a');
        link.href = '/ui/policy/system_settings#operation';
        link.textContent = text;
        node.appendChild(link);
        return node;
    };
    /*
     * message of a refused request (403 of System: Administrators: read only profile, untrusted host), '' for
     * other answers; the layout's generic error dialog with the same text is closed, so a page dialog that shows
     * it (e.g. "Could not reserve") is the only one
     */
    OSP.deniedMessage = function (data) {
        if (!data || !data.errorMessage || String(data.status) !== '403') {
            return '';
        }
        const msg = String(data.errorMessage);
        const generic = window.BootstrapDialog && BootstrapDialog.dialogs ? BootstrapDialog.dialogs['opnsense-generic-error-dialog'] : null;
        if (generic && String(generic.getMessage()) === msg) {
            generic.close();
        }
        return msg;
    };
    OSP.setUi = function (flags) {
        Object.assign(OSP.ui, flags || {});
        const on = OSP.ui.helpIcons || OSP.ui.infoTabs || OSP.ui.dockedPicker;
        document.documentElement.classList.toggle('osp-ui2', !!on);
    };

    /*
     * OSPolicy.expander(opts): "+ Advanced options" row, a link style button that shows / hides a
     * block (reference style: per section, not one switch for the whole page).
     *   label       button text (default i18n.advancedOptions)
     *   target      element shown while open (its hidden attribute is set), optional
     *   also        more elements shown while open, left in place (class osp-adv-hidden while closed,
     *               their own hidden attribute stays free for other logic), optional
     *   open        initial state (default false)
     *   storageKey  sessionStorage key remembering the user's choice ('1' / '0'); a stored '1'
     *               opens it, a stored '0' only wins when opts.open is not true
     *   onToggle    function(open, expander), after a click, toggle() or set(open)
     *   className   extra class for the row
     * Returns {node (the row to insert), button, target, isOpen(), set(open, silent), toggle()}.
     * The markup is created with DOM calls only; classes: .osp-adv (row), .osp-adv-btn.
     */
    OSP.expander = function (opts) {
        opts = opts || {};
        const target = opts.target || null;
        if (target && !target.id) {
            target.id = uniqueId('osp_adv');
        }
        let stored = null;
        try {
            stored = opts.storageKey ? window.sessionStorage.getItem(opts.storageKey) : null;
        } catch (e) {
            stored = null;
        }
        let open = opts.open === true || stored === '1';
        const also = (opts.also || []).filter(Boolean);
        also.forEach((node) => {
            if (!node.id) {
                node.id = uniqueId('osp_adv');
            }
        });
        const controls = (target ? [target.id] : []).concat(also.map((node) => node.id)).join(' ');
        const iconNode = icon('fa-plus-square-o');
        const button = el('button', {
            type: 'button',
            class: 'osp-adv-btn',
            'aria-expanded': 'false',
            'aria-controls': controls || undefined
        }, [iconNode, el('span', {text: opts.label || OSP.i18n.advancedOptions})]);
        const node = el('div', {class: ['osp-adv', opts.className]}, button);
        const api = {
            node: node,
            button: button,
            target: target,
            isOpen: () => open,
            set: function (value, silent) {
                open = !!value;
                paint();
                if (!silent && typeof opts.onToggle === 'function') {
                    opts.onToggle(open, api);
                }
                return api;
            },
            toggle: function () {
                return api.set(!open);
            }
        };
        function paint() {
            iconNode.className = 'fa fa-fw ' + (open ? 'fa-minus-square-o' : 'fa-plus-square-o');
            button.setAttribute('aria-expanded', open ? 'true' : 'false');
            node.classList.toggle('is-open', open);
            if (target) {
                target.hidden = !open;
            }
            also.forEach((node) => node.classList.toggle('osp-adv-hidden', !open));
        }
        button.addEventListener('click', function () {
            api.set(!open);
            if (opts.storageKey) {
                try {
                    window.sessionStorage.setItem(opts.storageKey, open ? '1' : '0');
                } catch (e) {
                    /* private mode: not remembered */
                }
            }
        });
        paint();
        return api;
    };

    OSP.fmt = function (template, value) {
        return String(template).replace('%s', String(value));
    };

    /* ------------------------------------------------------------------------------------ */
    /* DOM helpers                                                                          */
    /* ------------------------------------------------------------------------------------ */

    /* assigned as DOM property instead of attribute */
    const DOM_PROPS = ['checked', 'disabled', 'value', 'multiple', 'selected', 'readOnly', 'type', 'tabIndex', 'hidden'];

    /**
     * Create an element. Data must only be passed via props.text, attribute values or children
     * strings (which become text nodes), never as markup.
     * @param {string} tag element name
     * @param {object} props class, text, on: {event: fn}, dataset, style, DOM props or attributes
     * @param {Array|Node|string} children nodes or strings
     * @return {HTMLElement}
     */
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
            } else if (key === 'dataset') {
                Object.keys(val).forEach((k) => { node.dataset[k] = String(val[k]); });
            } else if (key === 'style') {
                Object.assign(node.style, val);
            } else if (DOM_PROPS.indexOf(key) !== -1) {
                node[key] = val;
            } else {
                node.setAttribute(key, val === true ? '' : String(val));
            }
        });
        append(node, children);
        return node;
    }

    function append(node, children) {
        if (children === undefined || children === null || children === false) {
            return node;
        }
        (Array.isArray(children) ? children : [children]).forEach(function (child) {
            if (child === undefined || child === null || child === false) {
                return;
            }
            node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
        });
        return node;
    }

    function icon(cls) {
        return el('i', {class: 'fa fa-fw ' + cls, 'aria-hidden': 'true'});
    }

    function clear(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
        return node;
    }

    /**
     * Decode HTML entities of server strings that were htmlspecialchars()'d for legacy rendering
     * (e.g. interface descriptions in list_network_select_options). DOMParser documents are inert:
     * no scripts run and no resources load. The result must still be inserted as text.
     */
    function decodeEntities(value) {
        if (typeof value !== 'string' || value.indexOf('&') === -1) {
            return value;
        }
        const doc = new DOMParser().parseFromString('<!doctype html><body>' + value, 'text/html');
        return doc.body.textContent;
    }

    /**
     * Undo the framework's escaping of a GUI API answer, exactly once.
     *
     * For session (GUI) clients OPNsense\Mvc\Response::send() writes every array an API action returns as
     * htmlspecialchars(json_encode(...), ENT_NOQUOTES): "&", "<" and ">" in every string and key arrive as
     * &amp; &lt; &gt; (quotes are not touched). That holds for the stock getBase / searchBase / setBase
     * actions and for every custom action that returns an array alike; only actions returning a string or
     * a stream marked safe (API key clients always) are sent raw: pass those with {raw: true}.
     * Decoding with the exact inverse (not an HTML parser) keeps text that itself looks like an entity
     * ("&amp;" typed by the user arrives as "&amp;amp;" and comes back as "&amp;") and never touches
     * line endings. Values some model fields escape themselves on top (e.g. interface descriptions of
     * list_network_select_options) still need decodeEntities() for display.
     * The result is plain text: insert it as text, never as HTML.
     */
    function decodeResponse(value) {
        if (typeof value === 'string') {
            return value.indexOf('&') === -1 ? value
                : value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        }
        if (Array.isArray(value)) {
            return value.map(decodeResponse);
        }
        if (value && typeof value === 'object') {
            const out = {};
            Object.keys(value).forEach((key) => { out[decodeResponse(key)] = decodeResponse(value[key]); });
            return out;
        }
        return value;
    }

    let uniqueSeq = 0;
    /*
     * Enter in this element saves the form: plain text-like inputs only. Selects, checkboxes, search boxes,
     * comboboxes and the inputs of pickers / dropdown widgets keep Enter for themselves (choosing an entry
     * must never save the form).
     */
    function enterSubmits(target) {
        if (!target || target.tagName !== 'INPUT' || target.readOnly) {
            return false;
        }
        const type = String(target.type || 'text').toLowerCase();
        if (['text', 'number', 'email', 'url', 'tel', 'password'].indexOf(type) === -1) {
            return false;
        }
        if (target.getAttribute('role') === 'combobox' || target.hasAttribute('aria-autocomplete') || target.hasAttribute('list')) {
            return false;
        }
        return !target.closest('.osp-country, .osp-country-pop, .bootstrap-select, .dropdown-menu, [role="listbox"], [data-enter="none"]');
    }

    function uniqueId(prefix) {
        uniqueSeq += 1;
        return (prefix || 'osp') + '_' + uniqueSeq;
    }

    /* ------------------------------------------------------------------------------------ */
    /* address helpers (shared with the picker filter hooks)                               */
    /* ------------------------------------------------------------------------------------ */

    const RE_IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

    function isIPv4(value) {
        return RE_IPV4.test(String(value));
    }

    /* RFC 4291 text form: 8 groups, one "::" at most, optional trailing dotted IPv4 */
    function isIPv6(value) {
        value = String(value);
        if (value.indexOf(':') === -1 || !/^[0-9a-fA-F:.]+$/.test(value)) {
            return false;
        }
        const halves = value.split('::');
        if (halves.length > 2) {
            return false;
        }
        const groups = [];
        halves.forEach((half) => { groups.push(half === '' ? [] : half.split(':')); });
        const all = [].concat.apply([], groups);
        let count = all.length;
        for (let i = 0; i < all.length; i++) {
            const last = i === all.length - 1;
            if (last && all[i].indexOf('.') !== -1) {
                if (!isIPv4(all[i])) {
                    return false;
                }
                count += 1;
            } else if (!/^[0-9a-fA-F]{1,4}$/.test(all[i])) {
                return false;
            }
        }
        return halves.length === 2 ? count <= 7 : count === 8;
    }

    /** @return {string} 'inet', 'inet6' or '' for a host or CIDR network */
    function addressFamily(value) {
        const parts = String(value).trim().split('/');
        if (parts.length > 2) {
            return '';
        }
        const bits = parts.length === 2 ? parts[1] : null;
        if (bits !== null && !/^\d{1,3}$/.test(bits)) {
            return '';
        }
        if (isIPv4(parts[0]) && (bits === null || +bits <= 32)) {
            return 'inet';
        }
        if (isIPv6(parts[0]) && (bits === null || +bits <= 128)) {
            return 'inet6';
        }
        return '';
    }

    /** @return {string} 'inet', 'inet6', 'both' or '' (unknown) for a list of entries */
    function listFamily(entries) {
        const seen = {inet: false, inet6: false};
        (entries || []).forEach(function (entry) {
            const fam = addressFamily(entry);
            if (fam) {
                seen[fam] = true;
            }
        });
        if (seen.inet && seen.inet6) {
            return 'both';
        }
        return seen.inet ? 'inet' : (seen.inet6 ? 'inet6' : '');
    }

    /** mirrors Policy::isFqdn() closely enough for client side hints */
    function isFqdn(value) {
        value = String(value).trim().replace(/\.$/, '');
        if (value.length < 3 || value.length > 253 || value.indexOf('.') === -1 || addressFamily(value)) {
            return false;
        }
        return value.split('.').every((label) => /^[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$/.test(label)) &&
            /[a-zA-Z]/.test(value.split('.').pop());
    }

    /** a port (1-65535) or a range of ports "low-high", as the service port lists hold them */
    function isPortRange(value) {
        const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(String(value).trim());
        if (!m) {
            return false;
        }
        const low = +m[1];
        const high = m[2] === undefined ? low : +m[2];
        return low >= 1 && high <= 65535 && low <= high;
    }

    /**
     * A row of family `rowFamily` is compatible with the selected IP version `wanted`
     * ('inet', 'inet6', 'inet46' / '' = both). Unknown families are always compatible.
     */
    function familyCompatible(rowFamily, wanted) {
        if (!rowFamily || rowFamily === 'both' || !wanted || wanted === 'inet46') {
            return true;
        }
        return rowFamily === wanted;
    }

    /* ------------------------------------------------------------------------------------ */
    /* tolerant IP input (mirrors OPNsense\Policy\IpInput, keep both in step)                */
    /* ------------------------------------------------------------------------------------ */

    /*
     * Accepted: "a.b.c.d", "a.b.c.d/n", "a.b.c.d m.m.m.m", "a.b.c.d/m.m.m.m" (contiguous masks), IPv6 "x::y[/n]"
     * in any case / compressed or full, ranges "first-last". Kinds (field.ip):
     *   network  address or network, host bits of a network cleared (192.0.2.5/24 => 192.0.2.0/24)
     *   cidr     network, a plain address becomes /32 or /128
     *   prefix   address with prefix, host bits kept (interface address 192.0.2.1/24)
     *   address  address, range or network, host bits of a network kept (virtual IPs)
     *   host     plain address only, a mask is refused
     * normalizeIp() never refuses: names, hostnames and invalid text come back unchanged.
     */
    function v4Int(addr) {
        return addr.split('.').reduce((n, o) => n * 256 + parseInt(o, 10), 0);
    }

    /** @return {number|null} prefix length of a contiguous dotted netmask */
    function maskToPrefix(mask) {
        mask = String(mask).trim();
        if (!isIPv4(mask)) {
            return null;
        }
        const inverted = (~v4Int(mask)) >>> 0;
        if (((inverted & (inverted + 1)) >>> 0) !== 0) {
            return null;
        }
        return inverted === 0 ? 32 : 32 - inverted.toString(2).length;
    }

    /** @return {number[]|null} 8 groups of an IPv6 address */
    function v6Groups(addr) {
        if (!isIPv6(addr)) {
            return null;
        }
        let text = String(addr).toLowerCase();
        const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
        if (dotted) {
            const n = v4Int(dotted[1]);
            text = text.slice(0, -dotted[1].length) + Math.floor(n / 65536).toString(16) + ':' + (n % 65536).toString(16);
        }
        const halves = text.split('::');
        const head = halves[0] ? halves[0].split(':') : [];
        const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
        const fill = halves.length > 1 ? 8 - head.length - tail.length : 0;
        const groups = head.concat(new Array(Math.max(0, fill)).fill('0'), tail).map((g) => parseInt(g, 16));
        return groups.length === 8 ? groups : null;
    }

    /** RFC 5952 text of 8 groups (as inet_ntop() on the firewall) */
    function v6Text(groups) {
        let best = [-1, 0];
        for (let i = 0; i < 8;) {
            if (groups[i] !== 0) {
                i++;
                continue;
            }
            let j = i;
            while (j < 8 && groups[j] === 0) {
                j++;
            }
            if (j - i > best[1]) {
                best = [i, j - i];
            }
            i = j;
        }
        /* IPv4 mapped / compatible forms keep the dotted tail, like the BSD inet_ntop() */
        if (best[0] === 0 && (best[1] === 6 || (best[1] === 7 && groups[7] !== 1) || (best[1] === 5 && groups[5] === 0xffff))) {
            const v4 = [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join('.');
            return (best[1] === 5 ? '::ffff:' : '::') + v4;
        }
        const hex = groups.map((g) => g.toString(16));
        if (best[1] < 2) {
            return hex.join(':');
        }
        return hex.slice(0, best[0]).join(':') + '::' + hex.slice(best[0] + best[1]).join(':');
    }

    /** compressed lower case IPv6, IPv4 unchanged */
    function canonicalIp(addr) {
        const groups = v6Groups(addr);
        return groups ? v6Text(groups) : String(addr);
    }

    function maskAddress(addr, family, prefix) {
        if (family === 4) {
            const size = Math.pow(2, 32 - prefix);
            const n = v4Int(addr);
            const net = n - (n % size);
            return [24, 16, 8, 0].map((sh) => Math.floor(net / Math.pow(2, sh)) % 256).join('.');
        }
        const groups = v6Groups(addr);
        return v6Text(groups.map((g, i) => {
            const keep = Math.max(0, Math.min(16, prefix - i * 16));
            return keep === 0 ? 0 : g & ((0xffff << (16 - keep)) & 0xffff);
        }));
    }

    /**
     * @return {object|null} {family: 4|6, address, prefix (null: none), error ('' when fine)}, null when the text
     *   is no address at all
     */
    function parseIp(value) {
        const text = String(value === undefined || value === null ? '' : value).trim();
        if (text === '') {
            return null;
        }
        let addr = text;
        let mask = null;
        const m = /^([^\s/]+)\s*\/\s*(\S+)$/.exec(text) || /^(\S+)\s+(\S+)$/.exec(text);
        if (m) {
            addr = m[1];
            mask = m[2];
        } else if (/\s/.test(text)) {
            return null;
        }
        const family = isIPv4(addr) ? 4 : (isIPv6(addr) && addr.indexOf('%') === -1 ? 6 : 0);
        if (!family) {
            return null;
        }
        const result = {family: family, address: canonicalIp(addr), prefix: null, error: ''};
        if (mask === null) {
            return result;
        }
        const max = family === 4 ? 32 : 128;
        if (/^\d{1,3}$/.test(mask)) {
            if (+mask > max) {
                result.error = OSP.fmt(OSP.i18n.ipPrefixRange, max);
            } else {
                result.prefix = +mask;
            }
        } else if (family === 4 && isIPv4(mask)) {
            const len = maskToPrefix(mask);
            if (len === null && text.indexOf('/') !== -1) {
                /* "a.b.c.d/0.0.255.0" is a wildcard mask (network address objects), left to the field */
                return null;
            } else if (len === null) {
                result.error = OSP.i18n.ipMaskContiguous;
            } else {
                result.prefix = len;
            }
        } else if (family === 4 && text.indexOf('/') === -1 && !/^[0-9.]+$/.test(mask)) {
            return null;
        } else {
            result.error = family === 4 ? OSP.i18n.ipMaskForm : OSP.i18n.ipPrefixForm6;
        }
        return result;
    }

    /** "first-last" of one family with canonical ends, null when no range */
    function ipRange(value) {
        const m = /^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*$/.exec(String(value));
        if (!m || !((isIPv4(m[1]) && isIPv4(m[2])) || (isIPv6(m[1]) && isIPv6(m[2])))) {
            return null;
        }
        return canonicalIp(m[1]) + '-' + canonicalIp(m[2]);
    }

    /**
     * @param {string} value one entry
     * @param {string} kind network, cidr, prefix, address or host; anything else (generic): only "a.b.c.d m.m.m.m" and
     *   "a.b.c.d/m.m.m.m" become "a.b.c.d/n" (host bits kept), everything else is left as typed
     * @return {string} the stored form, or the input unchanged when it is no (valid) address entry
     */
    function normalizeIp(value, kind) {
        const raw = String(value === undefined || value === null ? '' : value);
        let text = raw.trim();
        let neg = '';
        if (text.charAt(0) === '!') {
            neg = '!';
            text = text.slice(1).trim();
        }
        const generic = ['network', 'cidr', 'prefix', 'address', 'host'].indexOf(kind) === -1;
        const range = ipRange(text);
        if (range !== null) {
            return generic ? raw : neg + range;
        }
        const p = parseIp(text);
        if (p === null || p.error) {
            return raw;
        }
        if (generic) {
            /* only the dotted mask forms, the field decides about everything else */
            return /^\S+(\s+|\/)\d+\.\d+\.\d+\.\d+$/.test(text) ? neg + p.address + '/' + p.prefix : raw;
        }
        if (p.prefix === null) {
            return neg + (kind === 'cidr' ? p.address + '/' + (p.family === 4 ? 32 : 128) : p.address);
        }
        if (kind === 'host') {
            /* left as typed, ipError() refuses it with a clear message */
            return raw;
        }
        if (kind === 'prefix' || kind === 'address') {
            return neg + p.address + '/' + p.prefix;
        }
        return neg + maskAddress(p.address, p.family, p.prefix) + '/' + p.prefix;
    }

    /** @return {string} message for an entry meant as an address but not acceptable for kind, '' otherwise */
    function ipError(value, kind) {
        let text = String(value === undefined || value === null ? '' : value).trim();
        if (text.charAt(0) === '!') {
            text = text.slice(1).trim();
        }
        if (ipRange(text) !== null) {
            return '';
        }
        const p = parseIp(text);
        if (p === null) {
            return '';
        }
        if (p.error) {
            return p.error;
        }
        if (kind === 'host' && p.prefix !== null) {
            return OSP.i18n.ipNoMask;
        }
        if (kind === 'prefix' && p.prefix === null) {
            return OSP.i18n.ipNeedMask;
        }
        return '';
    }

    /**
     * Split pasted / typed text into entries: newlines, commas and semicolons always separate, blanks only
     * where they do not join an address and its netmask ("10.0.0.0 255.0.0.0" stays one entry).
     */
    function splitIpList(text) {
        const out = [];
        String(text || '').split(/[\r\n,;]+/).forEach((piece) => {
            const tokens = piece.trim().split(/\s+/).filter((t) => t !== '');
            for (let i = 0; i < tokens.length; i++) {
                if (i + 1 < tokens.length && isIPv4(tokens[i]) && maskToPrefix(tokens[i + 1]) !== null &&
                    /^(255|254|252|248|240|224|192|128|0)\./.test(tokens[i + 1])) {
                    out.push(tokens[i] + ' ' + tokens[i + 1]);
                    i++;
                } else {
                    out.push(tokens[i]);
                }
            }
        });
        return out;
    }

    OSP.ip = {
        parse: parseIp,
        normalize: normalizeIp,
        error: ipError,
        range: ipRange,
        canonical: canonicalIp,
        maskToPrefix: maskToPrefix,
        maskAddress: maskAddress,
        split: splitIpList,
        /** prefix length typed in a separate prefix box: "24", "/24" or "255.255.255.0"; null when invalid */
        prefixLength: function (value, family) {
            const text = String(value === undefined || value === null ? '' : value).trim().replace(/^\//, '');
            if (/^\d{1,3}$/.test(text)) {
                return +text <= (family === 6 ? 128 : 32) ? +text : null;
            }
            return family === 6 ? null : maskToPrefix(text);
        }
    };

    OSP.util = {
        enterSubmits: enterSubmits,
        el: el,
        append: append,
        icon: icon,
        clear: clear,
        decodeEntities: decodeEntities,
        decodeResponse: decodeResponse,
        uniqueId: uniqueId,
        isIPv4: isIPv4,
        isIPv6: isIPv6,
        addressFamily: addressFamily,
        listFamily: listFamily,
        isFqdn: isFqdn,
        isPortRange: isPortRange,
        familyCompatible: familyCompatible
    };

    /**
     * Theme neutral colours: take the accent from the theme's primary button and the panel
     * background from its content boxes, the stylesheet only holds fallbacks.
     */
    OSP.applyTheme = function () {
        if (OSP._themed || !document.body) {
            return;
        }
        OSP._themed = true;
        const transparent = (c) => !c || c === 'transparent' || c === 'rgba(0, 0, 0, 0)';
        const rootStyle = document.documentElement.style;
        const probe = el('button', {class: 'btn btn-primary', style: {position: 'absolute', left: '-9999px', visibility: 'hidden'}});
        document.body.appendChild(probe);
        const accent = window.getComputedStyle(probe).backgroundColor;
        probe.remove();
        if (!transparent(accent)) {
            rootStyle.setProperty('--osp-accent', accent);
        }
        // read surface and text colour from the main content area only: the sidebar menu is
        // also a .panel and may be dark (e.g. slate), it must never be picked up here
        const main = document.querySelector('.page-content-main') || document.body;
        const box = main.querySelector('.content-box, .tab-content, .panel') || main;
        let surface = window.getComputedStyle(box).backgroundColor;
        if (transparent(surface)) {
            surface = window.getComputedStyle(main).backgroundColor;
        }
        if (!transparent(surface)) {
            rootStyle.setProperty('--osp-surface', surface);
            rootStyle.setProperty('--osp-text', window.getComputedStyle(box).color);
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* model value helpers                                                                  */
    /* ------------------------------------------------------------------------------------ */

    /*
     * Embedded mode (?ospolicy_embed=1 inside a frame of the same origin, see OSPolicy.Picker openCreateEditor()):
     * the page shows only its content, a saved form reports {ospolicy: 'saved', uuid, name} to the parent instead of
     * navigating, cancel reports {ospolicy: 'cancel'}.
     */
    OSP.embedded = window.parent !== window && /[?&]ospolicy_embed=1(&|$)/.test(window.location.search);
    if (OSP.embedded) {
        document.documentElement.classList.add('osp-embedded');
        const style = document.createElement('style');
        style.textContent = '.osp-embedded .page-head, .osp-embedded #navigation, .osp-embedded .page-foot,' +
            ' .osp-embedded .page-content-head { display: none !important; }' +
            ' .osp-embedded body { padding-top: 0 !important; }' +
            ' .osp-embedded main.page-content { width: 100% !important; left: 0 !important; right: auto !important;' +
            ' margin: 0 !important; padding-top: 0 !important; }';
        document.head.appendChild(style);
    }
    OSP.notifyParent = function (message) {
        if (OSP.embedded) {
            window.parent.postMessage(Object.assign({ospolicy: 'saved'}, message), window.location.origin);
        }
    };

    OSP.model = {
        /** option maps as produced by BaseListField::getNodeData(): {key: {value, selected}} */
        isOptionMap: function (raw) {
            return raw !== null && typeof raw === 'object' && !Array.isArray(raw);
        },
        options: function (raw) {
            return Object.keys(raw).map(function (key) {
                const item = raw[key];
                const isObj = item !== null && typeof item === 'object';
                return {
                    value: key,
                    label: String(isObj ? (item.value ?? key) : item),
                    selected: isObj && (item.selected === true || String(item.selected) === '1'),
                    optgroup: isObj ? item.optgroup : undefined
                };
            });
        },
        selected: function (raw) {
            return OSP.model.options(raw).filter((opt) => opt.selected).map((opt) => opt.value);
        },
        toList: function (raw, separator) {
            if (raw === undefined || raw === null || raw === '') {
                return [];
            }
            return String(raw).split(separator || ',').map((s) => s.trim()).filter((s) => s !== '');
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* layer stack, shared with the picker slide-outs, so Enter / Esc reach the top layer   */
    /* ------------------------------------------------------------------------------------ */

    OSP.layers = OSP.layers || {
        stack: [],
        depth: function () {
            return this.stack.length;
        }
    };

    function foreignModalOpen() {
        return $('.modal.in:visible, .bootstrap-dialog:visible').length > 0;
    }

    /* ------------------------------------------------------------------------------------ */
    /* widgets                                                                              */
    /* ------------------------------------------------------------------------------------ */

    /*
     * Each widget factory receives (field, fieldset) and returns
     * {node, focusNode, get(), set(value), setOptions(options)?, setDisabled(bool)?}.
     * Widgets call fieldset.changed(field.id) on user input.
     */
    OSP.widgets = OSP.widgets || {};

    /*
     * IP text input (text, textarea, multitext rows): field.ip = 'network' | 'cidr' | 'prefix' | 'address' | 'host' normalises
     * the entry (OSP.ip) and shows the stored form after blur ("10.0.0.0 255.0.0.0" => "10.0.0.0/8"); without
     * field.ip only the unambiguous dotted mask forms are converted. field.ipList (textarea): one entry per line.
     */
    function ipValue(field, text) {
        if (field.ip === false || field.inputType === 'password' || field.inputType === 'number') {
            return text;
        }
        if (field.ipList) {
            return String(text).split('\n').map((line) => (line.trim() === '' ? line : normalizeIp(line, field.ip).trim())).join('\n');
        }
        const norm = normalizeIp(text, field.ip);
        return norm === text ? text : norm.trim();
    }

    function ipMessage(field, text) {
        if (!field.ip) {
            return '';
        }
        const items = field.ipList ? String(text).split('\n') : [text];
        for (let i = 0; i < items.length; i++) {
            const msg = items[i].trim() !== '' ? ipError(items[i], field.ip) : '';
            if (msg) {
                return items.length > 1 ? items[i].trim() + ': ' + msg : msg;
            }
        }
        return '';
    }

    /** blur: show what will be stored */
    function ipBlur(field, fs, input) {
        const norm = ipValue(field, input.value);
        if (norm !== input.value) {
            input.value = norm;
            fs.changed(field.id);
        }
    }

    OSP.widgets.text = function (field, fs) {
        const input = el('input', {
            type: field.inputType || 'text',
            class: 'form-control osp-input',
            id: fs.inputId(field),
            placeholder: field.hint || '',
            maxlength: field.maxlength,
            autocomplete: 'off',
            spellcheck: 'false',
            readOnly: !!field.readonly,
            on: {input: () => fs.changed(field.id), blur: () => { if (!input.readOnly) { ipBlur(field, fs, input); } }}
        });
        return {
            node: input,
            focusNode: input,
            get: () => (input.readOnly ? input.value : ipValue(field, input.value)),
            set: (v) => { input.value = v === undefined || v === null ? '' : String(v); },
            validate: () => (input.readOnly || input.disabled ? '' : ipMessage(field, input.value)),
            setDisabled: (b) => { input.disabled = b; }
        };
    };

    OSP.widgets.number = function (field, fs) {
        return OSP.widgets.text(Object.assign({}, field, {inputType: 'number'}), fs);
    };

    /*
     * Bandwidth: number + unit (kbps / Mbps / Gbps). The value is stored in kbps (whole numbers), shown in the
     * largest unit that gives a whole number (100000 => 100 Mbps); decimals are accepted (1.5 Gbps => 1500000).
     *   field.min / field.max   range in kbps (client check; the model keeps its own)
     *   field.defaultUnit       unit of an empty field ('mbps' default)
     * OSP.bandwidth: helpers for pages (toKbps(value, unit), split(kbps), format(kbps) => "1.5 Gbps").
     */
    OSP.bandwidth = OSP.bandwidth || (function () {
        const UNITS = [{value: 'kbps', label: 'kbps', factor: 1}, {value: 'mbps', label: 'Mbps', factor: 1000},
            {value: 'gbps', label: 'Gbps', factor: 1000000}];
        const factor = (unit) => (UNITS.find((u) => u.value === String(unit || '').toLowerCase()) || UNITS[0]).factor;
        const trim = (n) => String(Number(n.toFixed(6)));
        return {
            UNITS: UNITS,
            /** kbps from a number in a unit, NaN when not a number (fractions of a kbps stay, see whole()) */
            toKbps: (value, unit) => {
                const text = String(value ?? '').trim().replace(',', '.');
                return /^\d+(\.\d+)?$|^\.\d+$/.test(text) ? Number((Number(text) * factor(unit)).toFixed(6)) : NaN;
            },
            /** {value, unit}: the largest unit with a whole number */
            split: (kbps) => {
                const n = Number(kbps);
                if (String(kbps ?? '').trim() === '' || !isFinite(n)) {
                    return {value: '', unit: ''};
                }
                const unit = UNITS.slice().reverse().find((u) => n !== 0 && n % u.factor === 0) || UNITS[0];
                return {value: String(n / unit.factor), unit: unit.value};
            },
            /** "1.5 Gbps", "800 kbps" (largest unit of at least 1) */
            format: (kbps) => {
                const n = Number(kbps);
                if (String(kbps ?? '').trim() === '' || !isFinite(n)) {
                    return '';
                }
                const unit = UNITS.slice().reverse().find((u) => Math.abs(n) >= u.factor) || UNITS[0];
                return trim(n / unit.factor) + ' ' + unit.label;
            }
        };
    })();

    OSP.widgets.bandwidth = function (field, fs) {
        const B = OSP.bandwidth;
        const id = fs.inputId(field);
        const input = el('input', {
            type: 'text', inputMode: 'decimal', class: 'form-control osp-input osp-bw-value', id: id,
            placeholder: field.hint || '', autocomplete: 'off', spellcheck: 'false',
            on: {input: () => fs.changed(field.id)}
        });
        const select = el('select', {class: 'form-control osp-input osp-bw-unit', on: {change: () => fs.changed(field.id)}});
        fillSelect(select, B.UNITS.map((u) => ({value: u.value, label: u.label})));
        select.value = field.defaultUnit || 'mbps';
        const unitBox = el('div', {class: 'osp-dd osp-bw-unit-box'}, select);
        const node = el('div', {class: 'osp-bw'}, [input, unitBox]);
        /* layout inline: the widget works on every page, whatever stylesheets it loads */
        node.style.cssText = 'display:flex;gap:0.5em;align-items:center;max-width:22em';
        input.style.cssText = 'flex:1 1 auto;min-width:5em';
        unitBox.style.cssText = 'flex:0 0 7em';
        const dropdown = dropdownFor(select, {style: 'plain', label: OSP.i18n.bwUnit || 'Unit'});
        const text = () => input.value.trim();
        const range = (kbps) => {
            const min = field.min !== undefined ? Number(field.min) : 0;
            const max = field.max !== undefined ? Number(field.max) : Infinity;
            if (kbps >= min && kbps <= max) {
                return '';
            }
            return isFinite(max) ? OSP.fmt(OSP.fmt(OSP.i18n.bwRange || 'Enter a bandwidth from %s to %s.', B.format(min)), B.format(max))
                : OSP.fmt(OSP.i18n.bwMin || 'Enter a bandwidth of at least %s.', B.format(min));
        };
        return {
            node: node,
            get focusNode() {
                return input;
            },
            /* kbps as text; what was typed when it is not a number (validate() reports it) */
            get: () => {
                if (text() === '') {
                    return '';
                }
                const kbps = B.toKbps(text(), select.value);
                return isNaN(kbps) ? text() : String(kbps);
            },
            set: (v) => {
                const parts = B.split(v);
                input.value = parts.value;
                select.value = parts.unit || select.value || field.defaultUnit || 'mbps';
                if (dropdown()) {
                    dropdown().value = select.value;
                }
            },
            validate: () => {
                if (input.disabled || text() === '') {
                    return '';
                }
                const kbps = B.toKbps(text(), select.value);
                if (isNaN(kbps)) {
                    return OSP.i18n.bwNumber || 'Enter a number, e.g. 100 or 1.5.';
                }
                /* stored in whole kbps: 1.5 Mbps is fine, 1.5 kbps is not */
                return kbps % 1 !== 0 ? (OSP.i18n.bwWhole || 'The bandwidth is stored in whole kbps: use fewer decimals or a smaller unit.')
                    : range(kbps);
            },
            setDisabled: (b) => { input.disabled = b; select.disabled = b; }
        };
    };

    OSP.widgets.textarea = function (field, fs) {
        /* only fields that declare addresses (field.ip, one per line) are normalised, free text stays as typed */
        const ipField = field.ip ? Object.assign({}, field, {ipList: true}) : null;
        const input = el('textarea', {
            class: 'form-control osp-input',
            id: fs.inputId(field),
            rows: field.rows || 3,
            placeholder: field.hint || '',
            spellcheck: 'false',
            on: {input: () => fs.changed(field.id), blur: () => { if (ipField) { ipBlur(ipField, fs, input); } }}
        });
        return {
            node: input,
            focusNode: input,
            get: () => (ipField ? ipValue(ipField, input.value) : input.value),
            set: (v) => { input.value = v === undefined || v === null ? '' : String(v); },
            validate: () => (ipField && !input.disabled ? ipMessage(ipField, input.value) : ''),
            setDisabled: (b) => { input.disabled = b; }
        };
    };

    /*
     * Single choice dropdowns are OSPolicy.dropdown widgets (ospolicy_dropdown.js, loaded right after this file):
     *   field.dropdown      'auto' (default) | 'search' | 'plain' | 'native' (keep the browser's select)
     *                       auto: a filter box for more than 8 options and for interface / time zone / country /
     *                       certificate / profile lists, none for short fixed lists
     *   field.dropdownKind  list kind ('interface' adds port status dots), guessed from the field id otherwise
     *   options may carry icon (fa class), color (dot), status ('up' | 'down' | 'off'), sub (secondary text), title
     */
    (function loadDropdown() {
        if (OSP.dropdown || OSP._ddLoading) {
            return;
        }
        OSP._ddLoading = true;
        const me = document.currentScript && document.currentScript.src;
        const src = me && me.indexOf('ospolicy_form.js') !== -1 ? me.replace('ospolicy_form.js', 'ospolicy_dropdown.js')
            : '/ui/js/ospolicy/ospolicy_dropdown.js';
        if (document.readyState === 'loading') {
            /* parser inserted: runs before the next script of the page, so forms built later get the widget */
            document.write('<script src="' + src.replace(/["<>&]/g, '') + '"></scr' + 'ipt>');
        } else {
            document.head.appendChild(el('script', {src: src}));
        }
    })();

    /* native select upgraded to an OSPolicy.dropdown now, or as soon as ospolicy_dropdown.js has loaded */
    function dropdownFor(select, opts, onReady) {
        let dd = null;
        const upgrade = function () {
            if (!dd && OSP.dropdown && select.parentNode) {
                if (opts.id && select.id === opts.id) {
                    /* the trigger takes the id the label points at */
                    select.id = opts.id + '_native';
                }
                dd = OSP.dropdown.enhance(select, opts);
                if (dd && typeof onReady === 'function') {
                    onReady(dd);
                }
            }
            return dd;
        };
        if (opts.style !== 'native') {
            if (OSP.dropdown) {
                upgrade();
            } else {
                (OSP._ddPending = OSP._ddPending || []).push(upgrade);
            }
        }
        return () => dd;
    }

    function fillSelect(select, options) {
        clear(select);
        const groups = {};
        options.forEach(function (opt) {
            const option = el('option', {value: opt.value, text: opt.label, disabled: !!opt.disabled, title: opt.title || undefined});
            ['icon', 'color', 'status', 'sub'].forEach((key) => {
                if (opt[key]) {
                    option.dataset[key] = String(opt[key]);
                }
            });
            if (opt.optgroup) {
                if (!groups[opt.optgroup]) {
                    groups[opt.optgroup] = el('optgroup', {label: opt.optgroup});
                    select.appendChild(groups[opt.optgroup]);
                }
                groups[opt.optgroup].appendChild(option);
            } else {
                select.appendChild(option);
            }
        });
    }

    OSP.widgets.select = function (field, fs) {
        const id = fs.inputId(field);
        const select = el('select', {
            class: 'form-control osp-input',
            id: id,
            on: {change: () => fs.changed(field.id)}
        });
        const node = el('div', {class: 'osp-dd'}, select);
        const dropdown = dropdownFor(select, {
            id: id,
            style: field.dropdown || 'auto',
            kind: field.dropdownKind || (field.interfaces ? 'interface' : undefined),
            label: field.label,
            placeholder: field.placeholder
        });
        return {
            node: node,
            get focusNode() {
                return dropdown() ? dropdown().trigger : select;
            },
            get dropdown() {
                return dropdown();
            },
            get: () => select.value,
            set: (v) => { select.value = v === undefined || v === null ? '' : String(v); },
            setOptions: (opts) => {
                const current = select.value;
                fillSelect(select, opts);
                select.value = current;
            },
            setDisabled: (b) => { select.disabled = b; }
        };
    };

    /* native multi select, used by compact forms (e.g. countries) */
    OSP.widgets.listbox = function (field, fs) {
        const select = el('select', {
            class: 'form-control osp-input osp-listbox',
            id: fs.inputId(field),
            multiple: true,
            size: field.size || 8,
            on: {change: () => fs.changed(field.id)}
        });
        return {
            node: select,
            focusNode: select,
            get: () => Array.from(select.selectedOptions).map((o) => o.value),
            set: (v) => {
                const wanted = Array.isArray(v) ? v : OSP.model.toList(v, field.separator);
                Array.from(select.options).forEach((o) => { o.selected = wanted.indexOf(o.value) !== -1; });
            },
            setOptions: (opts) => {
                const current = Array.from(select.selectedOptions).map((o) => o.value);
                fillSelect(select, opts);
                Array.from(select.options).forEach((o) => { o.selected = current.indexOf(o.value) !== -1; });
            },
            setDisabled: (b) => { select.disabled = b; }
        };
    };

    /*
     * Segmented toggle buttons for enums. Options: [{value, label, icon, variant, disabled, title}],
     * variant one of 'accept' (green), 'deny' (red), 'neutral' (accent, default).
     */
    OSP.widgets.toggle = function (field, fs) {
        const group = el('div', {
            class: 'osp-toggle',
            role: 'radiogroup',
            id: fs.inputId(field),
            'aria-label': field.label || field.id
        });
        let value = '';
        let buttons = [];

        /* when the buttons do not fit on one line the same choice is offered as a dropdown */
        const select = el('select', {
            class: 'form-control osp-toggle-select',
            'aria-label': field.label || field.id,
            on: {change: () => {
                const btn = buttons.find((b) => b.dataset.value === select.value);
                if (btn) {
                    choose(btn);
                }
            }}
        });
        const wrap = el('div', {class: 'osp-toggle-wrap'}, [group, select]);
        const compactDropdown = dropdownFor(select, {style: 'plain', label: field.label || field.id});

        let fitWidth = -1;
        function fit(force) {
            if (!wrap.isConnected || wrap.clientWidth === 0) {
                return;
            }
            /* only a width change can change the answer (height changes would loop the observer) */
            if (force !== true && wrap.clientWidth === fitWidth) {
                return;
            }
            fitWidth = wrap.clientWidth;
            wrap.classList.remove('is-compact');
            const overflow = group.scrollWidth > group.clientWidth + 1;
            wrap.classList.toggle('is-compact', overflow);
        }
        if (typeof window.ResizeObserver === 'function') {
            new window.ResizeObserver(() => window.requestAnimationFrame(fit)).observe(wrap);
        }

        function paint() {
            buttons.forEach(function (btn) {
                const on = btn.dataset.value === value;
                btn.classList.toggle('is-active', on);
                btn.setAttribute('aria-checked', on ? 'true' : 'false');
                btn.tabIndex = on || (!value && btn === buttons[0]) ? 0 : -1;
            });
            select.value = value;
            if (select.value !== value) {
                select.selectedIndex = -1;
            }
        }

        function choose(btn) {
            if (btn.disabled || btn.dataset.value === value) {
                return;
            }
            value = btn.dataset.value;
            paint();
            fs.changed(field.id);
        }

        function build(opts) {
            clear(group);
            buttons = opts.map(function (opt) {
                const variant = opt.variant || (field.variants || {})[opt.value] || 'neutral';
                const btn = el('button', {
                    type: 'button',
                    class: 'osp-toggle-btn osp-toggle-btn--' + variant,
                    role: 'radio',
                    title: opt.title,
                    disabled: !!opt.disabled,
                    dataset: {value: opt.value},
                    on: {
                        click: (e) => { e.preventDefault(); choose(e.currentTarget); },
                        keydown: function (e) {
                            if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') {
                                return;
                            }
                            e.preventDefault();
                            const enabled = buttons.filter((b) => !b.disabled);
                            const idx = enabled.indexOf(e.currentTarget);
                            const next = enabled[(idx + (e.key === 'ArrowRight' ? 1 : enabled.length - 1)) % enabled.length];
                            if (next) {
                                next.focus();
                                choose(next);
                            }
                        }
                    }
                }, [
                    (opt.icon || (field.icons || {})[opt.value]) ? icon(opt.icon || field.icons[opt.value]) : null,
                    el('span', {text: opt.label})
                ]);
                group.appendChild(btn);
                return btn;
            });
            clear(select);
            opts.forEach(function (opt) {
                select.appendChild(el('option', {value: opt.value, text: opt.label, disabled: !!opt.disabled}));
            });
            paint();
            window.requestAnimationFrame(() => fit(true));
        }

        return {
            node: wrap,
            get focusNode() {
                if (wrap.classList.contains('is-compact')) {
                    return compactDropdown() ? compactDropdown().trigger : select;
                }
                return buttons.find((b) => b.tabIndex === 0) || buttons[0];
            },
            get: () => value,
            set: (v) => { value = v === undefined || v === null ? '' : String(v); paint(); },
            setOptions: build,
            setDisabled: (b) => { buttons.forEach((btn) => { btn.disabled = b; }); select.disabled = b; }
        };
    };

    /* on / off switch for BooleanField, value '1' / '0' */
    OSP.widgets.switch = function (field, fs) {
        const input = el('input', {
            type: 'checkbox',
            class: 'osp-switch-input',
            id: fs.inputId(field),
            role: 'switch',
            on: {change: () => { paintText(); fs.changed(field.id); }}
        });
        const text = el('span', {class: 'osp-switch-text'});
        function paintText() {
            text.textContent = input.checked ? (field.onLabel || '') : (field.offLabel || '');
        }
        const node = el('label', {class: 'osp-switch', for: input.id}, [
            input,
            el('span', {class: 'osp-switch-track', 'aria-hidden': 'true'}, el('span', {class: 'osp-switch-thumb'})),
            text
        ]);
        return {
            node: node,
            focusNode: input,
            get: () => (input.checked ? '1' : '0'),
            set: (v) => { input.checked = String(v) === '1' || v === true; paintText(); },
            setDisabled: (b) => { input.disabled = b; }
        };
    };

    /*
     * Security profile selection ("Security Profiles" row): on / off switch, profile dropdown and
     * an edit / create link to the profile page. The value is the profile uuid, '' when off.
     * field.state(fieldset) returns the current offer (re-read on refresh()):
     *   {options: [{value, label, disabled, title}] without "none", disabled (engine missing), hint,
     *    page (profile page url), noSwitch (dropdown only, first option = none), noneLabel}
     * field.linkLabel / field.createLabel: link texts.
     * field.badge: profile type tag shown before the dropdown while a profile is selected (e.g. "DNS").
     * field.pageFor(value): link target for the selected profile (default state.page).
     */
    OSP.widgets.secprofile = function (field, fs) {
        const id = fs.inputId(field);
        const toggle = el('input', {
            type: 'checkbox', class: 'osp-switch-input', id: id + '_on', role: 'switch',
            'aria-label': field.label || field.id,
            on: {change: () => { onSwitch(); fs.changed(field.id); }}
        });
        const switchNode = el('label', {class: 'osp-switch osp-secp-switch', for: toggle.id}, [
            toggle,
            el('span', {class: 'osp-switch-track', 'aria-hidden': 'true'}, el('span', {class: 'osp-switch-thumb'}))
        ]);
        const select = el('select', {
            class: 'form-control osp-input osp-secp-select', id: id,
            on: {change: () => { paintLink(); fs.changed(field.id); }}
        });
        const link = el('a', {class: 'osp-secp-link', target: '_blank', rel: 'noopener'});
        let profileDropdown = () => null;
        const hint = el('div', {class: 'osp-help osp-secp-hint', hidden: true});
        const badge = field.badge ? el('span', {class: 'osp-secp-badge', text: field.badge, 'aria-hidden': 'true'}) : null;
        const node = el('div', {class: 'osp-secp'}, [
            el('div', {class: 'osp-secp-line'}, [switchNode, badge, select, link]),
            hint
        ]);
        let value = '';
        let state = {options: []};
        profileDropdown = dropdownFor(select, {id: id, style: field.dropdown || 'auto', kind: 'profile', label: field.label || field.id});

        function selectable() {
            return (state.options || []).filter((o) => !o.disabled);
        }
        function onSwitch() {
            if (toggle.checked && !select.value) {
                const first = selectable()[0];
                select.value = first ? first.value : '';
            }
            paint();
        }
        function paintLink() {
            const page = state.page || '';
            const current0 = state.noSwitch || toggle.checked ? select.value : '';
            /* "Edit" for the selected profile, "Create" when there is nothing to select yet */
            link.hidden = !page || (!current0 && selectable().length > 0 && !state.noSwitch);
            if (page) {
                const current = select.value;
                link.href = current && typeof field.pageFor === 'function' ? field.pageFor(current) : page;
                clear(link);
                append(link, [icon(current ? 'fa-pencil' : 'fa-plus'),
                    el('span', {text: current ? (field.linkLabel || 'Edit') : (field.createLabel || 'Create')})]);
                link.title = current ? (field.linkLabel || 'Edit') : (field.createLabel || 'Create');
            }
        }
        function paint() {
            const disabled = !!state.disabled;
            node.classList.toggle('is-disabled', disabled);
            toggle.disabled = disabled || (!toggle.checked && selectable().length === 0 && !state.noSwitch);
            switchNode.hidden = !!state.noSwitch;
            select.disabled = disabled;
            select.hidden = !state.noSwitch && !toggle.checked;
            if (badge) {
                badge.hidden = select.hidden;
            }
            hint.textContent = state.hint || '';
            hint.hidden = !state.hint;
            paintLink();
        }
        function build() {
            clear(select);
            const opts = (state.noSwitch ? [{value: '', label: state.noneLabel || ''}] : []).concat(state.options || []);
            let found = value === '';
            opts.forEach((o) => {
                found = found || o.value === value;
                select.appendChild(el('option', {value: o.value, text: o.label, disabled: !!o.disabled, title: o.title || ''}));
            });
            if (!found) {
                /* stored, but not offered (deleted, other mode): keep it visible so the server can reject it */
                select.appendChild(el('option', {value: value, text: value, disabled: true}));
            }
            select.value = value;
            toggle.checked = value !== '';
            paint();
        }
        return {
            node: node,
            get focusNode() {
                return state.noSwitch ? (profileDropdown() ? profileDropdown().trigger : select) : toggle;
            },
            get: () => (state.noSwitch || toggle.checked ? select.value : ''),
            set: (v) => { value = v === undefined || v === null ? '' : String(v); build(); },
            refresh: () => {
                value = state.noSwitch || toggle.checked ? select.value : '';
                state = (typeof field.state === 'function' ? field.state(fs) : null) || {options: []};
                build();
            },
            setDisabled: (b) => { toggle.disabled = b; select.disabled = b; }
        };
    };

    /* read only content: field.render(fieldset) returns a node, or field.text is shown */
    OSP.widgets.static = function (field, fs) {
        const node = el('div', {class: 'osp-static'});
        const paint = function () {
            clear(node);
            append(node, typeof field.render === 'function' ? field.render(fs) : (field.text || ''));
        };
        paint();
        return {node: node, get: () => undefined, set: () => {}, refresh: paint};
    };

    /*
     * List of free text values, one input per row in the box of the picker fields (rows with an x, "+" at the
     * bottom), e.g. NTP or DNS servers. The value is a list (sent like the picker's, comma separated for
     * CSV fields). Options:
     *   field.hint                   placeholder of every row
     *   field.min / field.max        rows always shown / most rows (the "+" hides at max)
     *   field.validateItem(value)    message for an invalid entry (shown on the row, blocks saving), or ''
     *   field.addLabel               text of the "+" row (screen readers)
     * Empty rows are dropped from the value; Enter in a row adds the next one. A pasted list (comma, space or
     * newline separated) fills one row per value, up to max.
     */
    OSP.widgets.multitext = function (field, fs) {
        const min = Math.max(1, Number(field.min || 1));
        const max = Number(field.max || 0);
        const list = el('div', {class: 'osp-chips osp-mt-rows'});
        let inputs = [];
        let disabled = false;
        const addBtn = el('button', {
            type: 'button',
            class: 'osp-chip-add',
            title: field.addLabel || OSP.i18n.addEntry || 'Add',
            on: {click: (e) => { e.stopPropagation(); addRow('', true); }}
        }, [icon('fa-plus'), el('span', {class: 'osp-chip-add-text', text: field.addLabel || OSP.i18n.addEntry || 'Add'})]);
        const node = el('div', {class: 'osp-chipfield osp-multitext', id: fs.inputId(field) + '_box'}, [list, addBtn]);

        function check(input) {
            const value = ipValue(field, input.value.trim());
            const msg = value === '' ? '' : (ipMessage(field, value) ||
                (typeof field.validateItem === 'function' ? (field.validateItem(value) || '') : ''));
            input.parentNode.classList.toggle('osp-chip--warn', msg !== '');
            input.title = msg;
            input.setAttribute('aria-invalid', msg !== '' ? 'true' : 'false');
            return msg;
        }

        function paint() {
            inputs.forEach((input) => {
                const btn = input.parentNode.querySelector('.osp-chip-remove');
                btn.disabled = disabled || inputs.length <= min && input.value.trim() === '';
                input.disabled = disabled;
            });
            addBtn.hidden = disabled || max > 0 && inputs.length >= max;
            addBtn.disabled = disabled;
        }

        function addRow(value, focus) {
            const input = el('input', {
                type: 'text',
                class: 'osp-mt-input',
                placeholder: field.hint || '',
                autocomplete: 'off',
                spellcheck: 'false',
                id: inputs.length === 0 ? fs.inputId(field) : undefined,
                'aria-label': field.label || field.id,
                on: {
                    input: () => { check(input); paint(); fs.changed(field.id); },
                    blur: () => {
                        const norm = ipValue(field, input.value.trim());
                        if (norm !== input.value.trim()) {
                            input.value = norm;
                            check(input);
                            fs.changed(field.id);
                        }
                    },
                    paste: (e) => {
                        const text = e.clipboardData ? e.clipboardData.getData('text') : '';
                        const parts = splitIpList(text);
                        if (parts.length < 2) {
                            return;
                        }
                        e.preventDefault();
                        input.value = (input.value.slice(0, input.selectionStart) + parts[0] + input.value.slice(input.selectionEnd)).trim();
                        check(input);
                        let after = input;
                        parts.slice(1).forEach((value) => {
                            if (max > 0 && inputs.length >= max) {
                                return;
                            }
                            addRow(value, false);
                            /* keep the pasted order right after the row pasted into */
                            const added = inputs.pop();
                            inputs.splice(inputs.indexOf(after) + 1, 0, added);
                            after.parentNode.after(added.parentNode);
                            after = added;
                        });
                        paint();
                        after.focus();
                        fs.changed(field.id);
                    },
                    keydown: (e) => {
                        if (e.key === 'Enter') {
                            e.preventDefault();
                            if (input.value.trim() !== '' && !(max > 0 && inputs.length >= max)) {
                                addRow('', true);
                            }
                        }
                    }
                }
            });
            input.value = value;
            const row = el('div', {class: 'osp-chip osp-mt-row'}, [
                input,
                el('button', {
                    type: 'button',
                    class: 'osp-chip-remove',
                    title: OSP.i18n.remove,
                    'aria-label': OSP.i18n.remove,
                    on: {click: (e) => {
                        e.stopPropagation();
                        if (inputs.length > min) {
                            inputs = inputs.filter((i) => i !== input);
                            row.remove();
                        } else {
                            input.value = '';
                            check(input);
                        }
                        paint();
                        fs.changed(field.id);
                    }}
                }, icon('fa-times'))
            ]);
            list.appendChild(row);
            inputs.push(input);
            check(input);
            paint();
            if (focus) {
                input.focus();
            }
        }

        function set(v) {
            clear(list);
            inputs = [];
            const values = Array.isArray(v) ? v : OSP.model.toList(v, field.separator);
            values.forEach((value) => addRow(String(value), false));
            while (inputs.length < min) {
                addRow('', false);
            }
            paint();
        }

        return {
            node: node,
            get focusNode() {
                return inputs[0] || addBtn;
            },
            get: () => inputs.map((i) => ipValue(field, i.value.trim())).filter((v) => v !== ''),
            set: set,
            /* first message of an invalid row, '' when all rows are fine */
            validate: () => inputs.map(check).find((m) => m !== '') || '',
            /* also the x of every row, and rows added by a later set() */
            setDisabled: (b) => { disabled = !!b; paint(); }
        };
    };

    /* types that hold a list of values */
    const LIST_TYPES = ['picker', 'listbox', 'multitext'];

    /* OPNsense form XML type => widget type */
    const XML_TYPES = {
        text: 'text',
        password: 'text',
        textbox: 'textarea',
        checkbox: 'switch',
        dropdown: 'select',
        select_multiple: 'picker',
        info: 'static',
        hidden: 'hidden'
    };

    /* ------------------------------------------------------------------------------------ */
    /* FieldSet: fields, values, visibility and validation, used by Form and compact forms  */
    /* ------------------------------------------------------------------------------------ */

    class FieldSet {
        /**
         * @param {Array} fields field specs
         * @param {object} opts {idPrefix, onChange(id, value, fieldset), context}
         */
        constructor(fields, opts) {
            this.opts = opts || {};
            this.idPrefix = this.opts.idPrefix || uniqueId('ospf');
            this.fields = fields.map((f) => Object.assign({type: 'text', separator: ','}, f));
            this.byId = {};
            this.fields.forEach((f) => { this.byId[f.id] = f; });
            this.widgets = {};
            this.rows = {};
            this.errors = {};
            this.values = {};
            this.record = {};
            this.context = this.opts.context || {};
            this._silent = 0;
        }

        field(id) {
            return this.byId[id];
        }

        inputId(field) {
            return this.idPrefix + '_' + String(field.id).replace(/[^A-Za-z0-9_-]/g, '_');
        }

        isList(field) {
            return field.multiple === true || LIST_TYPES.indexOf(field.type) !== -1 && field.multiple !== false;
        }

        /** fields rendered and submitted for this record */
        isActive(field) {
            return !field._absent;
        }

        /**
         * Initialise values from a model record (get action result below the model key).
         * Fields flagged optional are dropped when the record lacks them, unless localFallback.
         */
        setRecord(record) {
            this.record = record || {};
            this.fields.forEach((field) => {
                const present = Object.prototype.hasOwnProperty.call(this.record, field.id);
                field._absent = false;
                field._local = !!field.local;
                if (field.optional && !present) {
                    if (field.localFallback) {
                        field._local = true;
                    } else {
                        field._absent = true;
                        return;
                    }
                }
                const raw = present && !field.local ? this.record[field.id] : undefined;
                this.values[field.id] = this.readModel(field, raw);
            });
        }

        /**
         * Values a record would give, without changing the field set (e.g. the model defaults, to tell
         * which values were changed). Fields missing from the record get their spec default.
         */
        valuesFrom(record) {
            const saved = this.record;
            const result = {};
            this.record = record || {};
            this.fields.forEach((field) => {
                const options = field._modelOptions;
                const raw = Object.prototype.hasOwnProperty.call(this.record, field.id) && !field.local ? this.record[field.id] : undefined;
                try {
                    result[field.id] = this.readModel(field, raw);
                } catch (e) {
                    result[field.id] = undefined;
                }
                field._modelOptions = options;
            });
            this.record = saved;
            return result;
        }

        readModel(field, raw) {
            if (raw === undefined) {
                const def = typeof field.default === 'function' ? field.default(this) : field.default;
                if (def !== undefined) {
                    return this.isList(field) && !Array.isArray(def) ? OSP.model.toList(def, field.separator) : def;
                }
                return this.isList(field) ? [] : (field.type === 'switch' ? '0' : '');
            }
            if (OSP.model.isOptionMap(raw)) {
                /* the record is decoded already (Form._decode); some fields escape their option labels
                   themselves on top (interface descriptions), labels are display text only */
                field._modelOptions = OSP.model.options(raw).map((o) => Object.assign(o, {label: decodeEntities(o.label)}));
            }
            if (typeof field.fromModel === 'function') {
                return field.fromModel(raw, this.record, this);
            }
            if (OSP.model.isOptionMap(raw)) {
                const sel = OSP.model.selected(raw);
                return this.isList(field) ? sel : (sel.length ? sel[0] : '');
            }
            if (this.isList(field)) {
                return OSP.model.toList(raw, field.separator);
            }
            if (field.type === 'switch') {
                return String(raw) === '1' ? '1' : '0';
            }
            return raw === null ? '' : String(raw);
        }

        writeModel(field, value) {
            if (typeof field.toModel === 'function') {
                return field.toModel(value, this);
            }
            if (Array.isArray(value)) {
                return value.join(field.separator);
            }
            return value === undefined || value === null ? '' : String(value);
        }

        optionsFor(field) {
            let opts = typeof field.options === 'function' ? field.options(this, field._modelOptions || []) : field.options;
            if (!opts) {
                opts = field._modelOptions || [];
            }
            return opts.map((o) => Object.assign({}, o, {
                label: (field.labels && field.labels[o.value]) || o.label
            }));
        }

        get(id) {
            const value = this.values[id];
            return Array.isArray(value) ? value.slice() : value;
        }

        /** set a value programmatically, updates the widget and visibility */
        set(id, value, silent) {
            const field = this.byId[id];
            if (!field) {
                return;
            }
            this.values[id] = this.isList(field) && !Array.isArray(value) ? OSP.model.toList(value, field.separator) : value;
            if (this.widgets[id]) {
                this.widgets[id].set(this.get(id));
            }
            if (!silent) {
                this._notify(id);
            }
        }

        /** called by widgets on user input */
        changed(id) {
            if (this._silent) {
                return;
            }
            const widget = this.widgets[id];
            if (widget && typeof widget.get === 'function' && widget.get() !== undefined) {
                this.values[id] = widget.get();
            }
            this.clearErrors(id);
            this._notify(id);
        }

        _notify(id) {
            const field = this.byId[id];
            if (field && typeof field.onChange === 'function') {
                field.onChange(this.get(id), this);
            }
            this.updateVisibility();
            if (typeof this.opts.onChange === 'function') {
                this.opts.onChange(id, this.get(id), this);
            }
        }

        isVisible(field) {
            if (!this.isActive(field) || field.type === 'hidden') {
                return false;
            }
            if (field.family && !OSP.ipFamilyOn(field.family)) {
                return false;
            }
            const rule = field.visibleWhen;
            if (!rule) {
                return true;
            }
            if (typeof rule === 'function') {
                return !!rule(this.values, this);
            }
            const rules = Array.isArray(rule) ? rule : [rule];
            return rules.every((r) => {
                const current = this.values[r.field];
                const list = Array.isArray(current) ? current : [current];
                if (r.is !== undefined) {
                    const wanted = Array.isArray(r.is) ? r.is : [r.is];
                    return list.some((v) => wanted.indexOf(v) !== -1);
                }
                if (r.not !== undefined) {
                    const unwanted = Array.isArray(r.not) ? r.not : [r.not];
                    return !list.some((v) => unwanted.indexOf(v) !== -1);
                }
                if (r.empty !== undefined) {
                    const empty = list.filter((v) => v !== '' && v !== undefined).length === 0;
                    return r.empty ? empty : !empty;
                }
                return true;
            });
        }

        updateVisibility() {
            this.fields.forEach((field) => {
                const row = this.rows[field.id];
                if (!row) {
                    return;
                }
                const visible = this.isVisible(field);
                row.hidden = !visible;
                row.classList.toggle('osp-row--advanced', !!field.advanced);
            });
            if (typeof this.opts.onVisibility === 'function') {
                this.opts.onVisibility(this);
            }
        }

        /** model payload: active, non local fields, hidden ones reset when clearWhenHidden */
        serialize() {
            const result = {};
            this.fields.forEach((field) => {
                if (!this.isActive(field) || field._local || field.type === 'static' || field.readonly) {
                    return;
                }
                let value = this.values[field.id];
                if (field.clearWhenHidden && !this.isVisible(field)) {
                    value = field.emptyValue !== undefined ? field.emptyValue : (this.isList(field) ? [] : '');
                }
                result[field.id] = this.writeModel(field, value);
            });
            return result;
        }

        /** everything the user can change, including local fields, for dirty tracking */
        snapshot() {
            const result = {};
            this.fields.forEach((field) => {
                if (this.isActive(field) && field.type !== 'static') {
                    result[field.id] = this.values[field.id];
                }
            });
            return JSON.stringify(result);
        }

        /** render one row (label left, control right) */
        renderRow(field) {
            const factory = OSP.widgets[field.type] || OSP.widgets.text;
            const widget = factory(field, this);
            this.widgets[field.id] = widget;
            if (widget.setOptions) {
                widget.setOptions(this.optionsFor(field));
            }
            this._silent += 1;
            widget.set(this.get(field.id));
            this._silent -= 1;

            const labelFor = widget.focusNode && widget.focusNode.id ? widget.focusNode.id : undefined;
            const error = el('div', {class: 'osp-error', role: 'alert', hidden: true, id: this.inputId(field) + '_error'});
            /* help may depend on the loaded record, e.g. whether an optional field is local */
            const helpText = typeof field.help === 'function' ? field.help(this, field) : field.help;
            const help = helpText ? el('div', {class: 'osp-help', id: this.inputId(field) + '_help', text: helpText}) : null;
            /* optional: help behind an (i) button, opened inline below the control */
            let helpBtn = null;
            if (help && OSP.ui.helpIcons && !field.helpInline) {
                help.classList.add('osp-help--toggle');
                helpBtn = el('button', {
                    type: 'button',
                    class: 'osp-help-btn',
                    title: helpText,
                    'aria-label': OSP.i18n.moreInfo,
                    'aria-expanded': 'false',
                    'aria-controls': help.id,
                    on: {click: (e) => {
                        /* inside a <label>: do not forward the click to the control */
                        e.preventDefault();
                        const open = row.classList.toggle('osp-row--help-open');
                        helpBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
                    }}
                }, icon('fa-info-circle'));
            }
            const label = field.noLabel ? el('div', {class: 'osp-label'}) : el(labelFor && field.type !== 'toggle' ? 'label' : 'div', {
                class: 'osp-label',
                for: field.type !== 'toggle' ? labelFor : undefined
            }, [
                el('span', {text: field.label || field.id}),
                field.required ? el('span', {class: 'osp-required', title: OSP.i18n.required, text: '*'}) : null,
                helpBtn
            ]);
            const row = el('div', {
                class: ['osp-row', 'osp-row--' + field.type, field.compact ? 'osp-row--compact' : '', field.className],
                dataset: {field: field.id}
            }, [
                label,
                el('div', {class: 'osp-control'}, [widget.node, field.noLabel ? helpBtn : null, error, help])
            ]);
            if (widget.focusNode && widget.focusNode.setAttribute) {
                widget.focusNode.setAttribute('aria-describedby', error.id);
            }
            this.rows[field.id] = row;
            if ((this.opts.readOnly || OSP.isReadOnly()) && typeof widget.setDisabled === 'function') {
                widget.setDisabled(true);
            }
            return row;
        }

        refreshOptions(id) {
            const field = this.byId[id];
            const widget = this.widgets[id];
            if (field && widget && widget.setOptions) {
                widget.setOptions(this.optionsFor(field));
                widget.set(this.get(id));
            }
        }

        /**
         * Show validation messages ({validations: {...}} of add/set actions), keys with prefix.
         * @return {Array} [key, message] pairs that do not belong to a visible field
         */
        showErrors(validations, prefix) {
            const unmatched = [];
            let first = null;
            Object.keys(validations || {}).forEach((key) => {
                const id = prefix && key.indexOf(prefix + '.') === 0 ? key.substring(prefix.length + 1) : key;
                const messages = Array.isArray(validations[key]) ? validations[key] : [validations[key]];
                const field = this.byId[id];
                const row = this.rows[id];
                if (!field || !row || !this.isVisible(field)) {
                    messages.forEach((m) => unmatched.push([field ? (field.label || id) : id, m]));
                    return;
                }
                this.errors[id] = messages;
                const box = row.querySelector('.osp-error');
                clear(box);
                messages.forEach((m) => box.appendChild(el('div', {text: m})));
                box.hidden = false;
                row.classList.add('has-error', 'osp-row--error');
                row.classList.remove('osp-row--advanced-hidden');
                if (first === null) {
                    first = id;
                }
            });
            /* e.g. open the collapsed "Advanced options" holding a field with an error */
            if (typeof this.opts.onErrors === 'function') {
                this.opts.onErrors(this);
            }
            if (first !== null) {
                this.rows[first].scrollIntoView({block: 'center', behavior: 'smooth'});
                const widget = this.widgets[first];
                if (widget && widget.focusNode && widget.focusNode.focus) {
                    widget.focusNode.focus({preventScroll: true});
                }
            }
            return unmatched;
        }

        clearErrors(id) {
            (id ? [id] : Object.keys(this.rows)).forEach((key) => {
                const row = this.rows[key];
                if (!row) {
                    return;
                }
                delete this.errors[key];
                const box = row.querySelector('.osp-error');
                clear(box);
                box.hidden = true;
                row.classList.remove('has-error', 'osp-row--error');
            });
        }

        /**
         * Client side check of the required fields (visible ones, as the server would report them), before a
         * request is sent: {id: [message]} for showErrors(), empty when everything is filled in.
         */
        requiredErrors() {
            const result = {};
            this.fields.forEach((field) => {
                if (!field.required || field.readonly || field.type === 'static' || !this.rows[field.id] || !this.isVisible(field)) {
                    return;
                }
                const value = this.get(field.id);
                const empty = Array.isArray(value)
                    ? !value.some((v) => String(v ?? '').trim() !== '')
                    : String(value ?? '').trim() === '';
                if (empty) {
                    result[field.id] = [OSP.i18n.requiredField];
                }
            });
            /* widgets with their own checks (multitext rows) */
            this.fields.forEach((field) => {
                const widget = this.widgets[field.id];
                if (!result[field.id] && widget && typeof widget.validate === 'function' && this.rows[field.id] && this.isVisible(field)) {
                    const msg = widget.validate();
                    if (msg) {
                        result[field.id] = [msg];
                    }
                }
            });
            return result;
        }

        focusFirst() {
            const field = this.fields.find((f) => this.isVisible(f) && this.widgets[f.id] && this.widgets[f.id].focusNode &&
                ['text', 'textarea', 'number', 'select'].indexOf(f.type) !== -1 && !f.readonly);
            if (field) {
                this.widgets[field.id].focusNode.focus();
            }
        }
    }

    OSP.FieldSet = FieldSet;

    /* ------------------------------------------------------------------------------------ */
    /* form XML support                                                                     */
    /* ------------------------------------------------------------------------------------ */

    /**
     * Convert a parsed form XML definition (ControllerBase::getForm(), passed to the page as JSON)
     * into sections of field specs. Header fields start a new section.
     * @param {object} formXml getForm() result
     * @param {string} prefix model key to strip from ids, e.g. 'policy'
     * @return {Array} [{title, fields: [...]}]
     */
    function sectionsFromFormXml(formXml, prefix) {
        const sections = [];
        ((formXml && formXml.sections) || []).forEach(function (section) {
            const fields = [];
            (section.children || []).forEach(function (item) {
                if (!item.id) {
                    return;
                }
                const id = prefix && item.id.indexOf(prefix + '.') === 0 ? item.id.substring(prefix.length + 1) : item.id;
                fields.push({
                    id: id,
                    label: item.label || id,
                    type: XML_TYPES[item.type] || 'text',
                    help: item.help || undefined,
                    hint: item.hint || undefined,
                    advanced: item.advanced === 'true' || item.advanced === true,
                    readonly: item.readonly === 'true' || item.readonly === true
                });
            });
            if (fields.length) {
                sections.push({title: section.label || '', fields: fields});
            }
        });
        return sections;
    }

    /** @return {object} id => field spec, for merging labels and help texts into a JS spec */
    function fieldsFromFormXml(formXml, prefix) {
        const result = {};
        sectionsFromFormXml(formXml, prefix).forEach((s) => s.fields.forEach((f) => { result[f.id] = f; }));
        return result;
    }

    /* ------------------------------------------------------------------------------------ */
    /* Form: full page editor                                                               */
    /* ------------------------------------------------------------------------------------ */

    class Form {
        /**
         * @param {HTMLElement|string} target container (element or selector)
         * @param {object} opts
         *   modelKey     root key of get / add / set payloads, e.g. 'policy'
         *   getUrl       e.g. '/api/policy/policy/get_policy/' (uuid appended)
         *   addUrl       e.g. '/api/policy/policy/add_policy'
         *   setUrl       e.g. '/api/policy/policy/set_policy/' (uuid appended)
         *   uuid         item to edit, empty for new
         *   clone        item to copy (get with fetchmode=copy, saved with add)
         *   title        page title, string or function(form)
         *   sections     [{id, title, description, fields: [field spec, ...]}]
         *   formXml      parsed form XML; used for labels / help of spec fields, or for all
         *                sections when "sections" is omitted
         *   passthrough  record keys sent back unchanged (e.g. ['sequence'])
         *   returnUrl    navigated to after save / cancel
         *   pendingKey   sessionStorage key set after a successful save (list page shows "apply")
         *   aside        function(form, node) renders the right hand panel, return false to hide
         *                (with OSPolicy.ui.infoTabs it sits behind an "Info" tab on narrow pages)
         *   beforeSave   function(payloadRecord, form) => record | false
         *   onSaved      function(result, form), default navigates to returnUrl
         *   onCancel     function(form), default navigates to returnUrl
         *   onLoaded     function(form)
         *   onChange     function(id, value, form)
         *   advancedDefaults  false: do not fetch the model defaults (get action without uuid) when
         *                editing; without them (also on pages without addUrl, e.g. settings) "changed"
         *                means not empty / not 0 / not the spec default or hint
         *   raw          true: getUrl / addUrl / setUrl answer unescaped JSON (an action returning a
         *                string); by default the answers are decoded once (OSPolicy.util.decodeResponse)
         *
         * Fields with advanced: true are grouped at the end of their section behind a
         * "+ Advanced options" expander (OSPolicy.expander), opened automatically when one of
         * them differs from the model default or has a validation error, remembered per section
         * and page in sessionStorage. form.setAdvanced(sectionId, open), form.isAdvancedOpen(sectionId),
         * event 'advanced' (sectionId, open, form).
         */
        constructor(target, opts) {
            this.root = typeof target === 'string' ? document.querySelector(target) : (target.jquery ? target[0] : target);
            this.opts = Object.assign({passthrough: [], pendingKey: null}, opts || {});
            this.uuid = this.opts.uuid || '';
            this.clone = this.opts.clone || '';
            this.readOnly = this.opts.readOnly !== undefined ? !!this.opts.readOnly : OSP.isReadOnly();
            this.isNew = !this.uuid || !!this.clone;
            this.saving = false;
            this.leaving = false;
            this.loaded = false;
            this.listeners = {};
            this.advanced = {};
            this.advancedStoreKey = 'ospolicy.adv:' + window.location.pathname;
            this.defaultValues = null;

            const xmlDefs = this.opts.formXml ? fieldsFromFormXml(this.opts.formXml, this.opts.modelKey) : {};
            let sections = this.opts.sections;
            if (!sections && this.opts.formXml) {
                sections = sectionsFromFormXml(this.opts.formXml, this.opts.modelKey);
            }
            /* a section's IP version (family) applies to its fields (OSP.ipFamilyOn) */
            this.sections = (sections || []).map((section, idx) => Object.assign({id: 'section' + idx}, section, {
                fields: section.fields.map((f) => Object.assign({}, xmlDefs[f.id] || {}, section.family ? {family: section.family} : {}, f))
            }));
            const all = [];
            this.sections.forEach((s) => s.fields.forEach((f) => all.push(f)));
            this.fieldset = new FieldSet(all, {
                idPrefix: uniqueId('ospform'),
                context: {form: this},
                onChange: (id, value) => {
                    this._paintDirty();
                    this._emit('change', id, value);
                    if (typeof this.opts.onChange === 'function') {
                        this.opts.onChange(id, value, this);
                    }
                },
                readOnly: this.readOnly,
                onVisibility: () => this._paintSections(),
                onErrors: (fs) => this._openAdvancedWithErrors(fs)
            });
            OSP.applyTheme();
            this._buildChrome();
            this._bindKeys();
        }

        on(event, fn) {
            (this.listeners[event] = this.listeners[event] || []).push(fn);
            return this;
        }

        _emit(event) {
            const args = Array.prototype.slice.call(arguments, 1);
            (this.listeners[event] || []).forEach((fn) => fn.apply(this, args.concat([this])));
        }

        get(id) {
            return this.fieldset.get(id);
        }

        set(id, value, silent) {
            this.fieldset.set(id, value, silent);
        }

        /* page structure ------------------------------------------------------------------ */

        _buildChrome() {
            const i18n = OSP.i18n;
            clear(this.root);
            this.root.classList.add('osp-root');

            this.titleNode = el('h2', {class: 'osp-page-title'});
            this.subtitleNode = el('div', {class: 'osp-page-subtitle'});
            this.alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
            this.formNode = el('form', {class: 'osp-form', novalidate: true, autocomplete: 'off', on: {submit: (e) => {
                e.preventDefault();
                this.save();
            }}});
            this.asideNode = el('aside', {class: 'osp-aside', hidden: true});
            this.saveBtn = el('button', {type: 'button', class: 'btn btn-primary osp-save', on: {click: () => this.save()}}, [
                icon('fa-check'), el('span', {text: i18n.save})
            ]);
            this.cancelBtn = el('button', {type: 'button', class: 'btn btn-default osp-cancel', on: {click: () => this.cancel()}},
                el('span', {text: i18n.cancel}));
            this.dirtyNode = el('span', {class: 'osp-dirty', hidden: true}, [icon('fa-circle'), el('span', {text: i18n.unsaved})]);
            this.loadingNode = el('div', {class: 'osp-loading'}, [icon('fa-spinner fa-pulse'), el('span', {text: i18n.loading})]);

            /* narrow pages: the right hand panel moves behind an "Info" tab (CSS decides when) */
            let viewTabs = null;
            if (OSP.ui.infoTabs) {
                const tabBtn = (view, text) => el('button', {
                    type: 'button',
                    class: ['osp-viewtab', view === 'settings' ? 'is-active' : ''],
                    role: 'tab',
                    'aria-selected': view === 'settings' ? 'true' : 'false',
                    dataset: {view: view},
                    text: text,
                    on: {click: () => this.showView(view)}
                });
                viewTabs = el('div', {class: 'osp-viewtabs', role: 'tablist'}, [
                    tabBtn('settings', i18n.settingsTab),
                    tabBtn('info', i18n.infoTab)
                ]);
            }
            this.viewTabs = viewTabs;

            append(this.root, [
                el('div', {class: 'osp-page-head'}, [
                    el('div', {class: 'osp-page-titles'}, [this.titleNode, this.subtitleNode])
                ]),
                viewTabs,
                this.alertNode,
                el('div', {class: 'osp-layout'}, [
                    el('div', {class: 'osp-main'}, [this.loadingNode, this.formNode]),
                    this.asideNode
                ]),
                el('div', {class: 'osp-footer'}, [
                    this.saveBtn,
                    this.cancelBtn,
                    this.dirtyNode,
                    this.readOnly ? null : el('span', {class: 'osp-shortcuts', text: i18n.shortcuts})
                ])
            ]);
            this._paintTitle();
            this.saveBtn.disabled = true;
            if (this.readOnly) {
                this.root.classList.add('osp-readonly');
                this.saveBtn.hidden = true;
                this.cancelBtn.querySelector('span').textContent = i18n.close || 'Close';
            }
        }

        /** 'settings' or 'info' (only visible as tabs on narrow pages) */
        showView(view) {
            this.root.classList.toggle('osp-view-info', view === 'info');
            if (this.viewTabs) {
                this.viewTabs.querySelectorAll('.osp-viewtab').forEach((btn) => {
                    const on = btn.dataset.view === view;
                    btn.classList.toggle('is-active', on);
                    btn.setAttribute('aria-selected', on ? 'true' : 'false');
                });
            }
        }

        _paintTitle() {
            const title = typeof this.opts.title === 'function' ? this.opts.title(this) : (this.opts.title || '');
            this.titleNode.textContent = title;
            let sub = typeof this.opts.subtitle === 'function' ? this.opts.subtitle(this) : (this.opts.subtitle || '');
            if (this.readOnly) {
                sub = [sub, OSP.i18n.readOnlyNote || 'Read only: your administrator profile allows viewing, not changing.']
                    .filter(Boolean).join(' · ');
            }
            this.subtitleNode.textContent = sub;
            this.subtitleNode.hidden = !sub;
        }

        _renderSections() {
            clear(this.formNode);
            this.sectionNodes = {};
            this.advanced = {};
            const stored = this._advancedStored();
            this.sections.forEach((section) => {
                const fields = section.fields
                    .map((f) => this.fieldset.field(f.id))
                    .filter((f) => this.fieldset.isActive(f));
                if (!fields.length) {
                    return;
                }
                /*
                 * advanced fields move below the expander, except rows that belong to the row above
                 * (no label or compact, e.g. "Negate" under Source): those stay in place and are
                 * shown / hidden there by the same expander
                 */
                const attached = (f) => !!(f.noLabel || f.compact);
                const extra = fields.filter((f) => f.advanced);
                const moved = extra.filter((f) => !attached(f));
                const basic = fields.filter((f) => !f.advanced || attached(f));
                const basicRows = basic.map((f) => this.fieldset.renderRow(f));
                let expander = null;
                let extraNode = null;
                if (extra.length) {
                    extraNode = moved.length ? el('div', {class: 'osp-rows osp-adv-rows', id: uniqueId('osp_adv')},
                        moved.map((f) => this.fieldset.renderRow(f))) : null;
                    expander = OSP.expander({
                        target: extraNode,
                        also: extra.filter(attached).map((f) => this.fieldset.rows[f.id]),
                        open: stored[section.id] === true || this._advancedChanged(extra),
                        onToggle: (open) => {
                            this._paintSections();
                            this._emit('advanced', section.id, open);
                        }
                    });
                    /* the user's choice, per page and section */
                    expander.button.addEventListener('click', () => this._advancedStore(section.id, expander.isOpen()));
                    this.advanced[section.id] = {expander: expander, fields: extra, rows: extraNode};
                }
                const familyOff = section.family && !OSP.ipFamilyOn(section.family);
                const node = el('section', {class: 'osp-section', dataset: {section: section.id}}, [
                    section.title ? el('h3', {class: 'osp-section-title', text: section.title}) : null,
                    familyOff ? OSP.ipFamilyNote(section.family) : null,
                    section.description && !familyOff ? el('p', {class: 'osp-section-desc', text: section.description}) : null,
                    basicRows.length ? el('div', {class: 'osp-rows'}, basicRows) : null,
                    expander ? expander.node : null,
                    extraNode
                ]);
                this.sectionNodes[section.id] = node;
                this.formNode.appendChild(node);
            });
            /* hidden submit, so Enter in a text input submits in every browser */
            this.formNode.appendChild(el('button', {type: 'submit', hidden: true, tabIndex: -1, 'aria-hidden': 'true'}));
            this.fieldset.updateVisibility();
        }

        _paintSections() {
            Object.keys(this.sectionNodes || {}).forEach((id) => {
                const node = this.sectionNodes[id];
                const adv = this.advanced[id];
                if (adv) {
                    /* no expander when none of its fields applies to the current settings */
                    adv.expander.node.hidden = adv.fields.every((f) => {
                        const row = this.fieldset.rows[f.id];
                        return !row || row.hidden;
                    });
                }
                const rows = Array.from(node.querySelectorAll('.osp-row'));
                /* a section of a turned off IP version stays, with its note */
                node.hidden = !node.querySelector('.osp-family-note') && rows.every((row) => row.hidden) && (!adv || adv.expander.node.hidden);
            });
        }

        /** {sectionId: true|false} remembered for this page */
        _advancedStored() {
            try {
                const value = JSON.parse(window.sessionStorage.getItem(this.advancedStoreKey) || '{}');
                return value && typeof value === 'object' ? value : {};
            } catch (e) {
                return {};
            }
        }

        _advancedStore(sectionId, open) {
            const value = this._advancedStored();
            value[sectionId] = !!open;
            try {
                window.sessionStorage.setItem(this.advancedStoreKey, JSON.stringify(value));
            } catch (e) {
                /* private mode: not remembered */
            }
        }

        /** true when one of the fields differs from the model default (or, unknown, is set at all) */
        _advancedChanged(fields) {
            const norm = (v) => JSON.stringify(Array.isArray(v) ? v.slice().map(String).sort() : (v === undefined || v === null ? '' : String(v)));
            return fields.some((f) => {
                const value = this.fieldset.values[f.id];
                if (this.fieldset.errors[f.id]) {
                    return true;
                }
                if (this.defaultValues) {
                    return norm(value) !== norm(this.defaultValues[f.id]);
                }
                if (f.default !== undefined && typeof f.default !== 'function') {
                    return norm(value) !== norm(this.fieldset.readModel(f, undefined));
                }
                if (f.hint !== undefined && norm(value) === norm(f.hint)) {
                    return false;
                }
                return !(value === undefined || value === '' || value === '0' || (Array.isArray(value) && !value.length));
            });
        }

        _openAdvancedWithErrors(fs) {
            Object.keys(this.advanced || {}).forEach((id) => {
                const adv = this.advanced[id];
                if (!adv.expander.isOpen() && adv.fields.some((f) => fs.errors[f.id])) {
                    adv.expander.set(true);
                }
            });
        }

        /** open the advanced part of sections whose advanced values were changed after loading (never closes) */
        refreshAdvanced() {
            Object.keys(this.advanced || {}).forEach((id) => {
                const adv = this.advanced[id];
                if (!adv.expander.isOpen() && this._advancedChanged(adv.fields)) {
                    adv.expander.set(true);
                }
            });
            this._paintSections();
        }

        isAdvancedOpen(sectionId) {
            const adv = this.advanced[sectionId];
            return !!(adv && adv.expander.isOpen());
        }

        setAdvanced(sectionId, open) {
            const adv = this.advanced[sectionId];
            if (adv && adv.expander.isOpen() !== !!open) {
                adv.expander.set(open);
            }
        }

        /** kept for pages calling it after showErrors(): opens sections with errors, repaints */
        _paintAdvanced() {
            this._openAdvancedWithErrors(this.fieldset);
            this._paintSections();
        }

        /** all advanced parts open / closed (former page level switch) */
        _toggleAdvanced() {
            const ids = Object.keys(this.advanced || {});
            const open = !ids.some((id) => this.isAdvancedOpen(id));
            ids.forEach((id) => this.setAdvanced(id, open));
        }

        showAlert(title, items) {
            clear(this.alertNode);
            if (!title) {
                this.alertNode.hidden = true;
                return;
            }
            this.alertNode.appendChild(el('strong', {text: title}));
            if (items && items.length) {
                const list = el('ul', {class: 'osp-alert-list'});
                items.forEach((item) => {
                    list.appendChild(Array.isArray(item)
                        ? el('li', {}, [el('strong', {text: item[0] + ': '}), item[1]])
                        : el('li', {text: item}));
                });
                this.alertNode.appendChild(list);
            }
            this.alertNode.hidden = false;
        }

        /* data ---------------------------------------------------------------------------- */

        /** model defaults (get action without uuid), to open "Advanced options" holding changed values */
        _loadDefaults() {
            /* only item collections (with an add action) answer a get without uuid with the defaults */
            const wanted = this.opts.advancedDefaults !== false && !!this.opts.addUrl && this.fieldset.fields.some((f) => f.advanced);
            if (!wanted || (this.isNew && !this.clone)) {
                return Promise.resolve(null);
            }
            return new Promise((resolve) => {
                $.ajax({url: this.opts.getUrl, type: 'GET', dataType: 'json', global: false})
                    .done((data) => {
                        const record = this._decode(data)[this.opts.modelKey];
                        resolve(OSP.model.isOptionMap(record) && Object.keys(record).length ? record : null);
                    })
                    .fail(() => resolve(null));
            });
        }

        load() {
            const source = this.clone || this.uuid || '';
            const params = this.clone ? {fetchmode: 'copy'} : {};
            const defaults = this._loadDefaults();
            return new Promise((resolve) => {
                ajaxGet(this.opts.getUrl + encodeURIComponent(source), params, (answer, status) => defaults.then((defaultRecord) => {
                    this.loadingNode.hidden = true;
                    /* decoded once here: inputs, options and the passthrough values hold the stored text */
                    const data = this._decode(answer);
                    const record = data[this.opts.modelKey];
                    if (status !== 'success' || !OSP.model.isOptionMap(record) || Object.keys(record).length === 0) {
                        this.showAlert(status === 'success' ? OSP.i18n.notFound : OSP.i18n.loadFailed,
                            data && data.errorMessage ? [String(data.errorMessage)] : []);
                        resolve(false);
                        return;
                    }
                    this.record = record;
                    this.fieldset.setRecord(record);
                    /* a new item shows the defaults themselves */
                    this.defaultValues = defaultRecord ? this.fieldset.valuesFrom(defaultRecord)
                        : (this.isNew && !this.clone ? Object.assign({}, this.fieldset.values) : null);
                    this._renderSections();
                    this._paintTitle();
                    this.initial = this.fieldset.snapshot();
                    this.loaded = true;
                    this.saveBtn.disabled = false;
                    this._paintDirty();
                    this._renderAside();
                    if (typeof this.opts.onLoaded === 'function') {
                        this.opts.onLoaded(this);
                    }
                    this._emit('loaded');
                    /* values filled in by onLoaded: page defaults of a new item, derived values of an existing one */
                    if (this.isNew && !this.clone) {
                        this.defaultValues = Object.assign({}, this.fieldset.values);
                    }
                    this.refreshAdvanced();
                    this.fieldset.focusFirst();
                    resolve(true);
                }));
            });
        }

        /** the API answer as stored text (see OSPolicy.util.decodeResponse), {} when empty */
        _decode(data) {
            return this.opts.raw ? (data || {}) : decodeResponse(data || {});
        }

        _renderAside() {
            if (typeof this.opts.aside !== 'function') {
                return;
            }
            clear(this.asideNode);
            const shown = this.opts.aside(this, this.asideNode);
            this.asideNode.hidden = shown === false;
            this.root.classList.toggle('osp-has-aside', shown !== false);
        }

        payload() {
            const record = this.fieldset.serialize();
            this.opts.passthrough.forEach((key) => {
                const raw = (this.record || {})[key];
                if (raw !== undefined && !OSP.model.isOptionMap(raw)) {
                    record[key] = raw;
                }
            });
            return record;
        }

        isDirty() {
            return !this.readOnly && this.loaded && !this.leaving && this.fieldset.snapshot() !== this.initial;
        }

        _paintDirty() {
            this.dirtyNode.hidden = !this.isDirty();
        }

        save() {
            if (!this.loaded || this.saving || this.readOnly) {
                return Promise.resolve(false);
            }
            /* empty required fields: no request (e.g. an Enter in a half filled form) */
            const missing = this.fieldset.requiredErrors();
            if (Object.keys(missing).length) {
                this.fieldset.clearErrors();
                this.showView('settings');
                const unmatched = this.fieldset.showErrors(missing);
                this._paintAdvanced();
                this.showAlert(OSP.i18n.validationFailed, unmatched);
                return Promise.resolve(false);
            }
            let record = this.payload();
            if (typeof this.opts.beforeSave === 'function') {
                record = this.opts.beforeSave(record, this);
                if (record === false) {
                    return Promise.resolve(false);
                }
            }
            this.fieldset.clearErrors();
            this.showAlert(null);
            this._setSaving(true);
            const url = this.isNew ? this.opts.addUrl : this.opts.setUrl + encodeURIComponent(this.uuid);
            const payload = {};
            payload[this.opts.modelKey] = record;
            return new Promise((resolve) => {
                ajaxCall(url, payload, (answer, status) => {
                    const data = this._decode(answer);
                    this._setSaving(false);
                    if (status === 'success' && data && data.result === 'saved') {
                        this.initial = this.fieldset.snapshot();
                        this._paintDirty();
                        if (this.opts.pendingKey) {
                            sessionStorage.setItem(this.opts.pendingKey, '1');
                        }
                        this._emit('saved', data);
                        if (OSP.embedded) {
                            /* created from a picker: hand the object back, the parent selects it */
                            this.leaving = true;
                            OSP.notifyParent({uuid: data.uuid || this.uuid, name: String(record.name || '')});
                        } else if (typeof this.opts.onSaved === 'function') {
                            this.opts.onSaved(data, this);
                        } else {
                            this.leave();
                        }
                        resolve(true);
                        return;
                    }
                    if (data && data.validations) {
                        this.showView('settings');
                        const unmatched = this.fieldset.showErrors(data.validations, this.opts.modelKey);
                        this._paintAdvanced();
                        this.showAlert(OSP.i18n.validationFailed, unmatched);
                    } else {
                        this.showAlert(OSP.i18n.saveFailed, data && data.errorMessage ? [String(data.errorMessage)] : []);
                    }
                    resolve(false);
                });
            });
        }

        _setSaving(on) {
            this.saving = on;
            this.saveBtn.disabled = on;
            this.saveBtn.querySelector('i').className = 'fa fa-fw ' + (on ? 'fa-spinner fa-pulse' : 'fa-check');
            this.saveBtn.querySelector('span').textContent = on ? OSP.i18n.saving : OSP.i18n.save;
        }

        /** navigate away without dirty prompt */
        leave() {
            this.leaving = true;
            if (this.opts.returnUrl) {
                window.location.href = this.opts.returnUrl;
            } else {
                window.history.back();
            }
        }

        cancel() {
            const proceed = () => {
                if (OSP.embedded) {
                    this.leaving = true;
                    OSP.notifyParent({ospolicy: 'cancel'});
                } else if (typeof this.opts.onCancel === 'function') {
                    this.opts.onCancel(this);
                } else {
                    this.leave();
                }
            };
            if (!this.isDirty()) {
                proceed();
                return;
            }
            const message = el('div', {text: OSP.i18n.discardMessage});
            BootstrapDialog.confirm({
                title: OSP.i18n.discardTitle,
                message: $(message),
                type: BootstrapDialog.TYPE_WARNING,
                btnCancelLabel: OSP.i18n.keepEditing,
                btnOKLabel: OSP.i18n.discard,
                btnOKClass: 'btn-warning',
                callback: (result) => {
                    if (result) {
                        proceed();
                    }
                }
            });
        }

        _bindKeys() {
            document.addEventListener('keydown', (e) => {
                if (!this.loaded || OSP.layers.depth() > 0 || foreignModalOpen() || e.defaultPrevented) {
                    return;
                }
                if (e.key === 'Escape') {
                    e.preventDefault();
                    this.cancel();
                } else if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                    e.preventDefault();
                    this.save();
                } else if (e.key === 'Enter' && e.target && this.formNode.contains(e.target)) {
                    const tag = e.target.tagName;
                    /* buttons and textareas keep their own Enter behaviour, selects and widget inputs never save */
                    if (enterSubmits(e.target)) {
                        e.preventDefault();
                        this.save();
                    } else if (tag === 'INPUT' || tag === 'SELECT') {
                        /* no implicit submission of the form either */
                        e.preventDefault();
                    }
                }
            });
            window.addEventListener('beforeunload', (e) => {
                if (this.isDirty()) {
                    e.preventDefault();
                    e.returnValue = '';
                }
            });
        }
    }

    Form.sectionsFromFormXml = sectionsFromFormXml;
    Form.fieldsFromFormXml = fieldsFromFormXml;
    OSP.Form = Form;

    /* ------------------------------------------------------------------------------------ */
    /* address objects: display names, colours and families (os-policy Addresses page)      */
    /* ------------------------------------------------------------------------------------ */

    /*
     * OSPolicy.Addresses.names() resolves to the name map of /api/policy/address/names:
     *   {"<alias name>": {uuid, name (display name), color, interface, type, family, v4, v6}}
     * family: 'inet' | 'inet6' | 'both' | '' (unknown); v4 / v6: entries (or group members) per family.
     * Without the endpoint or privilege the map is empty and alias names are shown as before.
     */
    const ADDRESS_COLORS = {
        red: '#d64545', orange: '#ec7a2c', yellow: '#e0b000', lime: '#8bbf3a', green: '#2f9e5b', teal: '#16958c',
        cyan: '#1ea7d0', blue: '#3a72d8', indigo: '#5a5fc8', purple: '#8e57cc', pink: '#d4549a', brown: '#8d6748',
        grey: '#7f8a96'
    };
    let addressNames = null;
    let addressNamesLoaded = {};

    OSP.Addresses = {
        colors: ADDRESS_COLORS,

        /** last loaded name map (synchronous, {} until names() resolved once) */
        cached: function () {
            return addressNamesLoaded;
        },

        /** @return {Promise<object>} name map, cached per page; flush after saving an address */
        names: function (flush) {
            if (addressNames === null || flush) {
                addressNames = new Promise(function (resolve) {
                    $.ajax({url: '/api/policy/address/names', type: 'GET', dataType: 'json', global: false})
                        .done((resp) => {
                            addressNamesLoaded = resp && typeof resp === 'object' && !Array.isArray(resp) ? decodeResponse(resp) : {};
                            resolve(addressNamesLoaded);
                        })
                        .fail(() => resolve({}));
                });
            }
            return addressNames;
        },

        /** display name of an alias, the value itself when unknown */
        label: function (map, name) {
            const entry = map && map[name];
            return entry && entry.name ? String(entry.name) : String(name);
        },

        /** colour dot, null without colour */
        dot: function (color) {
            const hex = ADDRESS_COLORS[color];
            if (!hex) {
                return null;
            }
            return el('span', {
                class: 'osp-color-dot',
                'aria-hidden': 'true',
                style: {
                    display: 'inline-block', width: '0.7em', height: '0.7em', minWidth: '0.7em', borderRadius: '50%',
                    background: hex, marginRight: '0.35em', verticalAlign: 'baseline', flex: '0 0 auto'
                }
            });
        },

        /** "IPv4", "IPv6", "IPv4/IPv6" or "" */
        familyText: function (family) {
            return {inet: 'IPv4', inet6: 'IPv6', both: 'IPv4/IPv6'}[family] || '';
        },

        /** "IPv4 3 · IPv6 2" for groups, the family otherwise */
        familySummary: function (entry) {
            if (!entry) {
                return '';
            }
            if (entry.type === 'networkgroup') {
                return ['IPv4 ' + (entry.v4 || 0), 'IPv6 ' + (entry.v6 || 0)].join(' · ');
            }
            return OSP.Addresses.familyText(entry.family);
        }
    };
})(window, jQuery);
