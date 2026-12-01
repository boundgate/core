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
 * Security Profiles > Web Category Overrides (views/OPNsense/PolicyRating/index.volt), like the reference firewall:
 * tabs Overrides (grouped by the new category; URL, Original Category, Status, Comments, Ref.) and Local Categories
 * (Name, Number of Override URLs, profile references, Status). Full page editors: #new (#new=<url> prefills the URL,
 * links from Diagnostics and Log & Report), #edit=<uuid>, #clone=<uuid>, #new-category, #edit-category=<uuid>.
 * A new override takes one or more URLs, one per row (one override each).
 *
 *   OSPolicy.Rating.init(strings)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_rating/overrides/';
    const PAGE = '/ui/policy_rating/overrides';
    const FLASH = 'ospolicy.flash.rating';
    const TAB_KEY = 'ospolicy.rating.tab';
    const TABS = ['overrides', 'categories'];
    let tr = {};
    let catalog = {groups: [], categories: []};

    const R = OSP.Rating = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    function searchFull(url) {
        return new Promise(function (resolve) {
            $.ajax({
                type: 'POST', url: url, dataType: 'json', contentType: 'application/json',
                data: JSON.stringify({current: 1, rowCount: -1, sort: {}, searchPhrase: ''}),
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : {rows: []})
            });
        });
    }

    function getJson(url, quiet) {
        return L.api.get(url, {}, quiet).then((res) => (res.ok ? res.data : null));
    }

    function loadCatalog() {
        return getJson(API + 'categories', true).then(function (data) {
            /* L.api answers are decoded already (OSPolicy.util.decodeResponse) */
            catalog = data || catalog;
            catalog.groups = (catalog.groups || []).map((g) => Object.assign({}, g, {label: String(g.label)}));
            catalog.categories = (catalog.categories || []).map((c) => Object.assign({}, c, {label: String(c.label)}));
            return catalog;
        });
    }

    function categoryById(id) {
        return catalog.categories.find((c) => c.id === id) || null;
    }

    function groupLabel(id) {
        const g = catalog.groups.find((x) => x.id === id);
        return g ? g.label : id;
    }

    /* "Web Filter: Office (block)" rows of the where-used panel */
    function usageRefs(usage) {
        return (usage || []).map((u) => ({
            kind: (u.type === 'dnsfilter' ? tr.dnsFilter : tr.webFilter) + ' · ' + (tr['act_' + u.action] || u.action),
            name: u.name, url: u.link
        }));
    }

    function autoApplyFor(target, getList) {
        return OSP.AutoApply.attach(target, {
            retryUrl: API + 'apply',
            flashKey: FLASH,
            onApplied: () => getList() && getList().reload()
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* page and tabs                                                                         */
    /* ------------------------------------------------------------------------------------ */

    R.init = function (src) {
        strings(src);
        O.page('#wro_page');
        const raw = window.location.hash.replace(/^#/, '');
        /* #new=<url>: a new override prefilled with the URL (Diagnostics, Log & Report) */
        let prefill = '';
        let route;
        if (/^new=/.test(raw)) {
            try {
                prefill = decodeURIComponent(raw.slice(4));
            } catch (e) {
                prefill = '';
            }
            route = {mode: 'new', kind: '', uuid: '', hash: raw};
            O.watchRoute(function () {});
        } else {
            route = O.watchRoute(function (hash) {
                if (TABS.indexOf(hash) !== -1) {
                    showTab(hash);
                }
            });
        }
        loadCatalog().then(function () {
            if (route.mode === 'list') {
                document.getElementById('wro_editor').hidden = true;
                const tab = TABS.indexOf(route.hash) !== -1 ? route.hash : (sessionStorage.getItem(TAB_KEY) || 'overrides');
                buildTabs(TABS.indexOf(tab) === -1 ? 'overrides' : tab);
            } else {
                ['wro_tabs', 'wro_panels'].forEach((id) => { document.getElementById(id).hidden = true; });
                if (route.kind === 'category') {
                    categoryEditor(route);
                } else {
                    overrideEditor(route, prefill);
                }
            }
        });
    };

    const built = {};
    let showTab = function () {};

    function buildTabs(tab) {
        showTab = function (name) {
            sessionStorage.setItem(TAB_KEY, name);
            document.querySelectorAll('#wro_tabs li').forEach((li) => {
                li.classList.toggle('active', li.querySelector('a').dataset.tab === name);
            });
            TABS.forEach((t) => { document.getElementById('wro_panel_' + t).hidden = t !== name; });
            if (!built[name]) {
                built[name] = {overrides: overrideList, categories: categoryList}[name]();
            } else {
                built[name].redraw();
            }
        };
        document.querySelectorAll('#wro_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                history.replaceState(null, '', a.getAttribute('href'));
                showTab(a.dataset.tab);
            });
        });
        showTab(tab);
    }

    /* ------------------------------------------------------------------------------------ */
    /* Overrides                                                                             */
    /* ------------------------------------------------------------------------------------ */

    function categoryCell(r) {
        return O.nameCell(r.category_label || r.category, r.local ? 'fa-tag' : 'fa-folder-o', r.category_group || '');
    }

    function originalCell(r) {
        if (r.original === null || r.original === undefined) {
            return el('span', {class: 'ospl-muted', text: '–'});
        }
        return el('span', {text: r.original.length ? r.original.join(', ') : tr.unrated, class: r.original.length ? '' : 'ospl-muted'});
    }

    function overrideList() {
        let list = null;
        const target = '#wro_list_overrides';
        const autoApply = autoApplyFor(target, () => list);
        const defer = OSP.AutoApply.defer;
        list = new O.List(target, {
            id: 'rating_overrides',
            load: () => searchFull(API + 'search_override').then((data) => ((data && data.rows) || [])),
            columns: [
                {id: 'url', title: tr.url, minWidth: 200, grow: 1.6, fixed: true,
                    render: (r) => O.nameCell(r.url, 'fa-globe'), text: (r) => r.url || ''},
                {id: 'category', title: tr.overrideTo, minWidth: 150, grow: 1, priority: 2, render: categoryCell,
                    text: (r) => r.category_label || r.category},
                {id: 'original', title: tr.originalCategory, minWidth: 150, grow: 1.1, priority: 1, render: originalCell,
                    text: (r) => (r.original ? (r.original.join(', ') || tr.unrated) : '')},
                {id: 'enabled', title: tr.status, minWidth: 90, grow: 0.5, priority: 2,
                    render: (r) => L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled),
                    text: (r) => (r.enabled === '1' ? tr.enabled : tr.disabled)},
                {id: 'comment', title: tr.comments, minWidth: 140, grow: 1.2, priority: 3, text: (r) => L.plainText(r.comment || '')},
                {id: 'refs', title: tr.ref, minWidth: 60, grow: 0.3, align: 'center', priority: 1,
                    render: (r) => O.refCell(usageRefs(r.usage), r.url), text: (r) => String(r.refs || 0)}
            ],
            views: [
                {id: 'category', label: tr.byCategory, groupBy: (r) => r.category,
                    groupLabel: (k, rows) => (rows[0] ? (rows[0].category_label || k) : k), hiddenColumns: ['category']},
                {id: 'url', label: tr.byUrl}
            ],
            defaultView: 'category',
            primaryColumn: 'url',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.url,
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_override/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_override/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: tr.emptyOverrides, createLabel: tr.createNew}
        });
        list.reload();
        return list;
    }

    /* category + sub-category selects of the editor (reference: "Override to") */
    function groupOptions() {
        return catalog.groups.filter((g) => catalog.categories.some((c) => c.group === g.id))
            .map((g) => ({value: g.id, label: g.label}));
    }

    function categoryOptions(group) {
        return catalog.categories.filter((c) => c.group === group)
            .map((c) => ({value: c.id, label: c.label + (c.local && c.enabled === false ? ' (' + tr.disabled + ')' : '')}));
    }

    function lookupBox(form, result) {
        const node = el('div', {class: 'wro-lookup'});
        const btn = el('button', {type: 'button', class: 'btn btn-default wro-lookup-btn'}, [icon('fa-search'), el('span', {text: ' ' + tr.lookUp})]);
        const out = el('div', {class: 'wro-lookup-result', 'aria-live': 'polite'});
        btn.addEventListener('click', function () {
            const urls = form.get('url');
            const url = (Array.isArray(urls) ? urls[0] : urls) || '';
            if (!String(url).trim()) {
                out.replaceChildren(el('span', {class: 'ospl-muted', text: tr.enterUrl}));
                return;
            }
            out.replaceChildren(el('span', {class: 'ospl-muted', text: tr.lookingUp}));
            getJson(API + 'lookup?url=' + encodeURIComponent(String(url).trim()), true).then(function (data) {
                result.data = data;
                if (!data || data.status !== 'ok') {
                    out.replaceChildren(el('span', {class: 'text-danger', text: (data && data.message) || tr.lookupFailed}));
                    return;
                }
                const original = (data.original || []).map((c) => c.label);
                const rows = [el('div', {class: 'wro-lookup-line'}, [
                    el('strong', {text: tr.currentRating + ': '}),
                    el('span', {text: (data.rating && data.rating.label) || tr.unrated}),
                    data.override ? el('span', {class: 'wro-badge', text: tr.ratedByOverride}) : null
                ])];
                if (data.override) {
                    rows.push(el('div', {class: 'wro-lookup-line ospl-muted', text: OSP.fmt(tr.overrideOf, data.override.url)}));
                }
                rows.push(el('div', {class: 'wro-lookup-line'}, [
                    el('strong', {text: tr.originalCategory + ': '}),
                    el('span', {text: original.length ? original.join(', ') : (data.database ? tr.unrated : tr.noDatabase)})
                ]));
                out.replaceChildren.apply(out, rows);
                /* reference: the lookup shows the current rating in the category selects */
                const current = data.override ? data.override.category : ((data.original || [])[0] || {}).id;
                const cat = current ? categoryById(current) : null;
                if (cat && !form.get('category')) {
                    form.set('group', cat.group);
                    form.set('category', cat.id);
                }
            });
        });
        node.appendChild(btn);
        node.appendChild(out);
        return node;
    }

    function overrideEditor(rt, prefill) {
        O.formUi();
        const result = {data: null};
        const isNew = rt.mode !== 'edit';
        const form = new OSP.Form('#wro_editor', {
            modelKey: 'override',
            getUrl: API + 'get_override/', addUrl: API + 'add_override', setUrl: API + 'set_override/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            returnUrl: PAGE + '#overrides',
            title: (f) => (f.clone ? tr.cloneOverride : (f.isNew ? tr.newOverride : tr.editOverride)),
            sections: [
                {id: 'main', fields: [
                    isNew ? {id: 'url', type: 'multitext', label: tr.url, required: true, separator: '\n', hint: tr.urlHint,
                        help: tr.urlHelpNew, addLabel: tr.addUrl,
                        validateItem: (v) => (/^(https?:\/\/)?[^\s/]+\.[^\s/]+(\/\S*)?$/i.test(v) || /^\[?[0-9a-f:.]+\]?$/i.test(v) ? '' : tr.urlInvalid)}
                        : {id: 'url', type: 'text', label: tr.url, required: true, hint: tr.urlHint, help: tr.urlHelp},
                    {id: 'lookup', type: 'static', label: '\u00a0', render: (fs) => lookupBox(fs.context.form, result)},
                    {id: 'comment', type: 'text', label: tr.comments, maxlength: 255, hint: tr.commentHint},
                    {id: 'enabled', type: 'switch', label: tr.status, help: tr.statusHelp}
                ]},
                {id: 'target', title: tr.overrideTo, fields: [
                    {id: 'group', type: 'select', label: tr.categoryGroup, local: true, options: () => groupOptions(), help: tr.groupHelp},
                    {id: 'category', type: 'select', label: tr.subCategory, required: true, help: tr.categoryHelp,
                        options: (fs) => [{value: '', label: tr.select}].concat(categoryOptions(fs.values.group))}
                ]}
            ],
            aside: (frm, node) => {
                O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'add_override' : API + 'set_override/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block wro-aside-note'}, [
                        el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                        el('p', {text: tr.helpOverride}),
                        el('p', {text: tr.helpPrecedence})
                    ])],
                    links: [
                        {href: '/ui/policy_proxy/webfilter', icon: 'fa-filter', text: tr.webFilter},
                        {href: '/ui/policy_dns/profile', icon: 'fa-globe', text: tr.dnsFilter},
                        {href: '/ui/policy_security/diagnostics', icon: 'fa-stethoscope', text: tr.diagnostics},
                        {href: PAGE + '#categories', icon: 'fa-tags', text: tr.localCategories}
                    ]
                });
                return true;
            },
            onSaved: function (data, f) {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            },
            onLoaded: function (f) {
                if (f.isNew && prefill) {
                    f.set('url', [prefill.replace(/^https?:\/\//i, '')]);
                }
                const cat = categoryById(f.get('category'));
                f.set('group', cat ? cat.group : (groupOptions()[0] || {}).value || '');
                f.fieldset.refreshOptions && f.fieldset.refreshOptions('category');
                f.initial = f.fieldset.snapshot();
                f._paintDirty();
                if (f.isNew && prefill) {
                    /* coming from a log entry or Diagnostics: show the current rating at once */
                    const btn = document.querySelector('#wro_editor .wro-lookup-btn');
                    if (btn) {
                        btn.click();
                    }
                }
            },
            onChange: function (id, value, f) {
                if (id === 'group') {
                    f.fieldset.refreshOptions && f.fieldset.refreshOptions('category');
                    const cat = categoryById(f.get('category'));
                    if (!cat || cat.group !== value) {
                        f.set('category', '');
                    }
                }
            }
        });
        form.load();
    }

    /* ------------------------------------------------------------------------------------ */
    /* Local categories                                                                      */
    /* ------------------------------------------------------------------------------------ */

    function categoryList() {
        let list = null;
        const target = '#wro_list_categories';
        const autoApply = autoApplyFor(target, () => list);
        const defer = OSP.AutoApply.defer;
        list = new O.List(target, {
            id: 'rating_categories',
            load: () => searchFull(API + 'search_category').then((data) => ((data && data.rows) || [])),
            columns: [
                {id: 'name', title: tr.name, minWidth: 180, grow: 1.4, fixed: true,
                    render: (r) => O.nameCell(r.name, 'fa-tag', r.id), text: (r) => r.name || ''},
                {id: 'overrides', title: tr.overrideUrls, minWidth: 120, grow: 0.8, priority: 1,
                    text: (r) => String(r.overrides || 0)},
                {id: 'refs', title: tr.profileRefs, minWidth: 120, grow: 0.8, priority: 1,
                    render: (r) => O.refCell(usageRefs(r.usage), r.name), text: (r) => String(r.refs || 0)},
                {id: 'enabled', title: tr.status, minWidth: 90, grow: 0.5, priority: 2,
                    render: (r) => L.boolIcon(r.enabled === '1', tr.enabled, tr.disabled),
                    text: (r) => (r.enabled === '1' ? tr.enabled : tr.disabled)},
                {id: 'comment', title: tr.comments, minWidth: 140, grow: 1.2, priority: 3, visible: false,
                    text: (r) => L.plainText(r.comment || '')}
            ],
            views: [{id: 'name', label: tr.byName}],
            defaultView: 'name',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', 'category'),
                edit: (row) => O.go('edit', 'category', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_category/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_category/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: tr.emptyCategories, createLabel: tr.createNew}
        });
        list.reload();
        return list;
    }

    function categoryEditor(rt) {
        O.formUi();
        const form = new OSP.Form('#wro_editor', {
            modelKey: 'category',
            getUrl: API + 'get_category/', addUrl: API + 'add_category', setUrl: API + 'set_category/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            returnUrl: PAGE + '#categories',
            title: (f) => (f.isNew ? tr.newCategory : tr.editCategory),
            sections: [{id: 'main', fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 63},
                {id: 'enabled', type: 'toggle', label: tr.status, help: tr.categoryStatusHelp,
                    options: [{value: '1', label: tr.enable, variant: 'accept'}, {value: '0', label: tr.disable}]},
                {id: 'comment', type: 'text', label: tr.comments, maxlength: 255, hint: tr.commentHint}
            ]}],
            aside: (frm, node) => {
                O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'add_category' : API + 'set_category/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block wro-aside-note'}, [
                        el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                        el('p', {text: tr.helpCategory})
                    ])],
                    links: [
                        {href: '/ui/policy_proxy/webfilter', icon: 'fa-filter', text: tr.webFilter},
                        {href: '/ui/policy_dns/profile', icon: 'fa-globe', text: tr.dnsFilter},
                        {href: PAGE + '#overrides', icon: 'fa-tags', text: tr.overrides}
                    ]
                });
                return true;
            },
            onSaved: function (data, f) {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            }
        });
        form.load();
    }
})(window, jQuery);
