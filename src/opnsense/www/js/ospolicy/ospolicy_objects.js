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
 * Policy & Objects object pages (Addresses, Services, Central SNAT, IP Pools): small extensions on top of
 * the shared os-policy components, without changing them.
 *
 *   OSPolicy.Objects.route()          '#new', '#edit=<uuid>', '#clone=<uuid>', '#new-group', '#edit-group=<uuid>'
 *   OSPolicy.Objects.go(hash)         switch between list and full page editor (reloads the page)
 *   OSPolicy.Objects.List             OSPolicy.List with the Firewall Policy list options (inline actions, filter
 *                                     builder, status bar, ...) and column priorities: `priority` 0 = always shown,
 *                                     higher numbers collapse first when the table gets narrow
 *   OSPolicy.Objects.interfaceNames() {ifkey: "port1 (LAN)"} from /api/policy_net/interfaces/names, or {}
 *   OSPolicy.Objects.references()     where-used index of aliases (by name) and services (by uuid)
 *   OSPolicy.Objects.refCell(list)    "Ref." cell: count, click lists the referencing objects
 *
 * Load after ospolicy_form.js, ospolicy_picker.js and ospolicy_list.js.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    if (!OSP || !OSP.List) {
        throw new Error('ospolicy_objects.js requires ospolicy_list.js');
    }
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const Obj = OSP.Objects = OSP.Objects || {};

    /* defaults only, merged in place: the list component keeps a reference to this object */
    const defaults = {
        refTitle: 'References of "%s"',
        refNone: 'Not used by any policy, rule or group.',
        refCount: 'Used by %s object(s), click for details',
        refPolicy: 'Firewall Policy',
        refSnat: 'Central SNAT',
        refLocalIn: 'Local-In Policy',
        refGroup: 'Address group',
        refServiceGroup: 'Service group',
        refUnavailable: 'References could not be determined.'
    };
    OSP.i18n = OSP.i18n || {};
    Object.keys(defaults).forEach(function (key) {
        if (!Object.prototype.hasOwnProperty.call(OSP.i18n, key)) {
            OSP.i18n[key] = defaults[key];
        }
    });
    const t = OSP.i18n;

    /* ------------------------------------------------------------------------------------ */
    /* routing between list and full page editor, the hash never reaches the server         */
    /* ------------------------------------------------------------------------------------ */

    const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

    /**
     * @return {object} {mode: 'list'|'new'|'edit'|'clone', kind: '' or e.g. 'group', uuid, hash}
     */
    Obj.route = function (hash) {
        const raw = String(hash === undefined ? window.location.hash : hash).replace(/^#/, '');
        const match = /^(new|edit|clone)(?:-([a-z_]+))?(?:=(.*))?$/.exec(raw);
        if (!match) {
            return {mode: 'list', kind: '', uuid: '', hash: raw};
        }
        let uuid = '';
        try {
            uuid = decodeURIComponent(match[3] || '');
        } catch (e) {
            uuid = '';
        }
        /* aliases have a few non uuid keys (e.g. "bogons"), they are only used as path element */
        if (uuid && !UUID.test(uuid) && !/^[A-Za-z0-9_]{1,64}$/.test(uuid)) {
            uuid = '';
        }
        if (match[1] !== 'new' && !uuid) {
            return {mode: 'list', kind: '', uuid: '', hash: raw};
        }
        return {mode: match[1], kind: match[2] || '', uuid: uuid, hash: raw};
    };

    Obj.hash = function (mode, kind, uuid) {
        return '#' + mode + (kind ? '-' + kind : '') + (uuid ? '=' + encodeURIComponent(uuid) : '');
    };

    Obj.go = function (mode, kind, uuid) {
        window.location.hash = Obj.hash(mode, kind, uuid);
    };

    /* the page renders either the list or one editor: rebuild when the route type changes */
    let initialRoute = null;
    Obj.watchRoute = function (onListHash) {
        initialRoute = Obj.route();
        window.addEventListener('hashchange', function () {
            const now = Obj.route();
            if (now.mode === 'list' && initialRoute.mode === 'list') {
                initialRoute = now;
                if (typeof onListHash === 'function') {
                    onListHash(now.hash);
                }
                return;
            }
            if (now.mode !== initialRoute.mode || now.kind !== initialRoute.kind || now.uuid !== initialRoute.uuid) {
                window.location.reload();
            }
        });
        return initialRoute;
    };

    /* ------------------------------------------------------------------------------------ */
    /* list with column priorities (responsive), base sizes come from ospolicy_objects.css  */
    /* ------------------------------------------------------------------------------------ */

    /* newer list components collapse columns by `priority` themselves (opts.responsive) */
    const NATIVE_RESPONSIVE = typeof OSP.List.prototype._collapsedList === 'function';

    class ObjectList extends OSP.List {
        /* same list behaviour as the Firewall Policy list (options of the shared component, ignored by older versions) */
        constructor(target, opts) {
            super(target, Object.assign({
                responsive: NATIVE_RESPONSIVE,
                groupCountBadge: true,
                selectionToolbar: false,
                inlineActions: true,
                viewSwitch: 'dropdown',
                exportFormats: ['csv', 'json'],
                filterBuilder: true,
                headerMenu: true,
                menuStyle: 'grouped',
                statusBar: true
            }, opts || {}));
            this.root.classList.add('ospo-list');
        }

        _tabulatorColumns() {
            if (NATIVE_RESPONSIVE) {
                return super._tabulatorColumns();
            }
            const byId = {};
            this.opts.columns.forEach((c) => { byId[c.id] = c; });
            return super._tabulatorColumns().map((col) => {
                const spec = byId[col.field];
                if (spec) {
                    col.responsive = spec.fixed ? 0 : (spec.priority === undefined ? 1 : spec.priority);
                    if (spec.headerAlign) {
                        col.headerHozAlign = spec.headerAlign;
                    }
                }
                return col;
            });
        }

        _createTable() {
            if (NATIVE_RESPONSIVE) {
                super._createTable();
                return;
            }
            /* responsiveLayout is a table option of the shared list, set only while this table is built */
            const defaults = window.Tabulator && window.Tabulator.defaultOptions;
            const had = defaults ? Object.prototype.hasOwnProperty.call(defaults, 'responsiveLayout') : false;
            const previous = defaults ? defaults.responsiveLayout : undefined;
            if (defaults) {
                defaults.responsiveLayout = 'hide';
            }
            try {
                super._createTable();
            } finally {
                if (defaults) {
                    if (had) {
                        defaults.responsiveLayout = previous;
                    } else {
                        delete defaults.responsiveLayout;
                    }
                }
            }
        }
    }
    Obj.List = ObjectList;

    /* ------------------------------------------------------------------------------------ */
    /* interface names: "port1 (LAN)"                                                       */
    /* ------------------------------------------------------------------------------------ */

    let namesPromise = null;
    Obj.interfaceNames = function () {
        if (!namesPromise) {
            namesPromise = new Promise(function (resolve) {
                $.ajax({
                    type: 'GET', url: '/api/policy_net/interfaces/names', dataType: 'json', global: false,
                    complete: function (xhr, status) {
                        const data = status === 'success' && xhr.responseJSON && typeof xhr.responseJSON === 'object'
                            ? util.decodeResponse(xhr.responseJSON) : {};
                        const result = {};
                        Object.keys(data).forEach(function (key) {
                            const item = data[key] || {};
                            if (!item.name) {
                                return;
                            }
                            result[key] = item.alias && item.alias !== item.name ? item.name + ' (' + item.alias + ')' : String(item.name);
                        });
                        resolve(result);
                    }
                });
            });
        }
        return namesPromise;
    };

    /** label of an interface key, names map or fallback description */
    Obj.ifLabel = function (names, key, fallback) {
        return (names && names[key]) || fallback || key;
    };

    /** interface cell: icon + "port1 (LAN)" per interface, text only */
    Obj.interfaceCell = function (names, row, field, anyLabel) {
        const items = OSP.List.pairs(row, field);
        if (!items.length) {
            return el('span', {class: 'ospo-obj ospo-obj--any'}, [icon('fa-asterisk'), el('span', {text: anyLabel || t.all})]);
        }
        return el('div', {class: 'ospo-objs'}, items.map((it) => el('span', {class: 'ospo-obj', title: it.value}, [
            icon('fa-exchange'), el('span', {text: Obj.ifLabel(names, it.value, it.label)})
        ])));
    };

    Obj.interfaceText = function (names, row, field, anyLabel) {
        const items = OSP.List.pairs(row, field);
        return items.length ? items.map((it) => Obj.ifLabel(names, it.value, it.label)).join(', ') : (anyLabel || t.all);
    };

    /* ------------------------------------------------------------------------------------ */
    /* where used: firewall policies, central SNAT rules, address groups, service groups    */
    /* ------------------------------------------------------------------------------------ */

    function addRef(index, key, ref) {
        if (!key) {
            return;
        }
        (index[key] = index[key] || []).push(ref);
    }

    /**
     * @return {Promise<{ok, aliases: {name: [{kind, name, url}]}, services: {uuid: [...]}}>}
     */
    Obj.references = function () {
        const search = (url) => OSP.List.api.search(url, true);
        return Promise.all([
            search('/api/policy/policy/search_policy'),
            search('/api/policy/central_snat/search_rule'),
            search('/api/firewall/alias/search_item'),
            search('/api/policy/service/search_group'),
            search('/api/policy/local_in/search_policy')
        ]).then(function (res) {
            const aliases = {};
            const services = {};
            const split = OSP.List.splitList;
            (res[0] || []).forEach(function (row) {
                const ref = {kind: t.refPolicy, name: String(row.name || row.sequence || ''), url: '/ui/policy/policy_edit/' + row.uuid};
                const names = {};
                split(row.source).concat(split(row.destination)).forEach((n) => { names[n] = true; });
                Object.keys(names).forEach((n) => addRef(aliases, n, ref));
                split(row.services).forEach((u) => addRef(services, u, ref));
            });
            (res[1] || []).forEach(function (row) {
                const ref = {kind: t.refSnat, name: String(row.name || row.sequence || ''), url: '/ui/policy/central_snat#edit=' + row.uuid};
                const names = {};
                split(row.source).concat(split(row.destination), split(row.target)).forEach((n) => { names[n] = true; });
                Object.keys(names).forEach((n) => addRef(aliases, n, ref));
                split(row.services).forEach((u) => addRef(services, u, ref));
            });
            (res[2] || []).forEach(function (row) {
                if (row.type !== 'networkgroup') {
                    return;
                }
                const ref = {kind: t.refGroup, name: String(row.name), url: '/ui/policy/address#edit=' + row.uuid};
                String(row.content || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean).forEach((n) => addRef(aliases, n, ref));
            });
            (res[3] || []).forEach(function (row) {
                const ref = {kind: t.refServiceGroup, name: String(row.name), url: '/ui/policy/service#edit-group=' + row.uuid};
                split(row.members).forEach((u) => addRef(services, u, ref));
            });
            /* Local-In policies (the delete check on the server counts them too) */
            (res[4] || []).forEach(function (row) {
                const ref = {kind: t.refLocalIn, name: '#' + String(row.sequence || '') + ' ' + String(row.name || ''),
                    url: '/ui/policy/local_in_edit/' + row.uuid};
                const names = {};
                split(row.source).concat(split(row.destination)).forEach((n) => { names[n] = true; });
                Object.keys(names).forEach((n) => addRef(aliases, n, ref));
                split(row.services).forEach((u) => addRef(services, u, ref));
            });
            return {ok: res[0] !== null || res[1] !== null, aliases: aliases, services: services};
        });
    };

    Obj.showReferences = function (title, refs) {
        const body = el('div', {class: 'ospo-refs'});
        if (!refs || !refs.length) {
            body.appendChild(el('p', {text: t.refNone}));
        } else {
            const table = el('table', {class: 'table table-condensed ospo-refs-table'});
            refs.forEach(function (ref) {
                table.appendChild(el('tr', {}, [
                    el('td', {class: 'ospo-refs-kind', text: ref.kind}),
                    el('td', {}, ref.url ? el('a', {href: ref.url, text: ref.name}) : ref.name)
                ]));
            });
            body.appendChild(table);
        }
        BootstrapDialog.show({
            title: OSP.fmt(t.refTitle, title),
            message: $(body),
            type: BootstrapDialog.TYPE_DEFAULT,
            buttons: [{label: t.close || 'Close', action: (dialog) => dialog.close()}]
        });
    };

    /** "Ref." cell: link styled count */
    Obj.refCell = function (refs, title) {
        const count = refs ? refs.length : 0;
        return el('button', {
            type: 'button',
            class: ['ospo-ref', count ? '' : 'ospo-ref--zero'],
            title: OSP.fmt(t.refCount, count),
            text: String(count),
            on: {
                click: (e) => { e.stopPropagation(); Obj.showReferences(title, refs || []); },
                dblclick: (e) => e.stopPropagation()
            }
        });
    };

    /** aside block of an editor: where this object is used */
    Obj.referencesBlock = function (heading, refsPromise) {
        const list = el('ul', {class: 'ospo-aside-refs'}, el('li', {class: 'ospl-muted', text: '…'}));
        refsPromise.then(function (refs) {
            util.clear(list);
            if (refs === null) {
                list.appendChild(el('li', {class: 'ospl-muted', text: t.refUnavailable}));
            } else if (!refs.length) {
                list.appendChild(el('li', {class: 'ospl-muted', text: t.refNone}));
            } else {
                refs.forEach((ref) => list.appendChild(el('li', {}, [
                    el('span', {class: 'ospo-refs-kind', text: ref.kind}),
                    ref.url ? el('a', {href: ref.url, text: ref.name}) : el('span', {text: ref.name})
                ])));
            }
        });
        return el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: heading}), list]);
    };

    /**
     * Editors: the same form layout as the Firewall Policy editor (ospolicy_form.css): help behind (i)
     * buttons, Settings / Info tabs when narrow, docked "Select Entries" panel. Call before new Form().
     */
    Obj.formUi = function () {
        if (typeof OSP.setUi === 'function') {
            OSP.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
        }
    };

    /**
     * "Additional Information" panel at the right of an editor, like the Firewall Policy editor.
     * @param {Form} frm
     * @param {HTMLElement} node aside node
     * @param {object} opts
     *   apiUrl      function(frm) => url the form posts to (adds an "API Preview" button)
     *   beforeSave  same transformation as the form's beforeSave, applied to the preview
     *   blocks      extra nodes (e.g. referencesBlock) shown below the first block
     *   links       [{href, icon, text, external}] related pages
     * @return {boolean} true (panel shown)
     */
    function pickI18n(keys) {
        const result = {};
        keys.forEach((key) => {
            if (Object.prototype.hasOwnProperty.call(t, key)) {
                result[key] = t[key];
            }
        });
        return result;
    }

    Obj.infoAside = function (frm, node, opts) {
        const o = opts || {};
        const s = Object.assign({
            additionalInfo: 'Additional Information', apiPreview: 'API Preview', apiPreviewHelp: 'Request sent when this form is saved.',
            copy: 'Copy', copied: 'Copied', related: 'Related pages'
        }, pickI18n(['additionalInfo', 'apiPreview', 'apiPreviewHelp', 'copy', 'copied', 'related']), o.i18n || {});
        const info = el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: s.additionalInfo})]);
        if (typeof o.apiUrl === 'function' && OSP.Slideout) {
            info.appendChild(el('button', {
                type: 'button', class: 'btn btn-default osp-aside-btn',
                on: {click: () => {
                    const url = o.apiUrl(frm);
                    let record = frm.payload();
                    if (typeof o.beforeSave === 'function') {
                        record = o.beforeSave(record, frm) || record;
                    }
                    const body = {};
                    body[frm.opts.modelKey] = record;
                    const text = JSON.stringify(body, null, 2);
                    const copyBtn = el('button', {type: 'button', class: 'btn btn-default'}, [icon('fa-clipboard'), el('span', {text: s.copy})]);
                    copyBtn.addEventListener('click', function () {
                        if (navigator.clipboard && navigator.clipboard.writeText) {
                            navigator.clipboard.writeText('POST ' + url + '\n' + text).then(function () {
                                copyBtn.querySelector('span').textContent = s.copied;
                            }, function () {});
                        }
                    });
                    const layer = OSP.Slideout.open({
                        title: s.apiPreview, subtitle: s.apiPreviewHelp, size: 'wide',
                        body: [
                            el('div', {class: 'osp-api-line'}, [el('span', {class: 'osp-api-method', text: 'POST'}), el('span', {class: 'osp-mono', text: url})]),
                            el('pre', {class: 'osp-api-body', tabIndex: 0, text: text})
                        ],
                        footer: [
                            copyBtn,
                            el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: t.close || 'Close'}))
                        ]
                    });
                }}
            }, [icon('fa-eye'), el('span', {text: s.apiPreview})]));
        }
        node.appendChild(info);
        (o.blocks || []).forEach((block) => { if (block) { node.appendChild(block); } });
        if (o.links && o.links.length) {
            node.appendChild(el('div', {class: 'osp-aside-block osp-aside-links'}, [el('h4', {class: 'osp-aside-title', text: s.related})].concat(
                o.links.map((link) => el('a', link.external ? {href: link.href, target: '_blank', rel: 'noopener noreferrer'} : {href: link.href}, [
                    icon(link.icon || 'fa-angle-right'), el('span', {text: link.text}),
                    link.external ? icon('fa-external-link osp-ext') : null
                ]))
            )));
        }
        return true;
    };

    /* ------------------------------------------------------------------------------------ */
    /* small cell helpers: icon + text without pills                                        */
    /* ------------------------------------------------------------------------------------ */

    Obj.nameCell = function (name, iconCls, title) {
        /* names never break, they are cut with an ellipsis: the tooltip carries the full name */
        return el('span', {class: 'ospo-name', title: [name, title].filter(Boolean).join('\n')}, [
            iconCls ? icon(iconCls + ' ospo-name-icon') : null,
            el('span', {class: 'ospo-name-text', text: name})
        ]);
    };

    /** one entry per line (the reference firewall stacks multi value cells) */
    Obj.lines = function (items, max) {
        const node = el('div', {class: 'ospo-lines'});
        const shown = max ? items.slice(0, max) : items;
        shown.forEach((text) => node.appendChild(el('div', {class: 'ospo-line', text: text})));
        if (max && items.length > max) {
            /* the hidden entries open in a popover (shared "+N" chip of the list component) */
            node.appendChild(OSP.moreChip
                ? el('div', {class: 'ospo-line'}, OSP.moreChip(items.length - max,
                    () => el('ul', {class: 'ospl-more-list'}, items.map((text) => el('li', {text: text})))))
                : el('div', {class: 'ospo-line ospl-muted', text: '+' + (items.length - max)}));
        }
        return node;
    };

    /**
     * Compact editor rows: the help text of each row becomes the tooltip of a "?" next to the label
     * (the CSS shows the full text only while the field has focus). Call from Form onLoaded.
     */
    Obj.compactHelp = function (form) {
        /* the second form layout has its own (i) help buttons */
        if (OSP.ui && OSP.ui.helpIcons) {
            return;
        }
        Object.keys(form.fieldset.rows).forEach(function (id) {
            const row = form.fieldset.rows[id];
            const help = row.querySelector('.osp-control > .osp-help');
            const label = row.querySelector('.osp-label');
            if (!help || !label || label.querySelector('.ospo-help-tip') || !help.textContent.trim()) {
                return;
            }
            label.appendChild(el('span', {class: 'ospo-help-tip', title: help.textContent, 'aria-hidden': 'true'}, icon('fa-question-circle')));
            const widget = form.fieldset.widgets[id];
            if (widget && widget.focusNode && widget.focusNode.setAttribute) {
                const ids = [widget.focusNode.getAttribute('aria-describedby'), help.id || (help.id = util.uniqueId('ospo_help'))];
                widget.focusNode.setAttribute('aria-describedby', ids.filter(Boolean).join(' '));
            }
        });
    };

    /** wrap a page container and pick list or editor */
    Obj.page = function (selector) {
        const node = document.querySelector(selector);
        if (node) {
            node.classList.add('ospo-page');
        }
        return node;
    };
})(window, jQuery);
