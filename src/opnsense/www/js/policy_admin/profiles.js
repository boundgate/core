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

/**
 * System > Admin Profiles: list and the full page editor (#new, #edit=<uuid>, #clone=<uuid>) with
 * None / Read / Read-Write per area. API: /api/policy_admin/profiles/ (ProfilesController).
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_admin/profiles/';
    const PAGE = '/ui/policy_admin/profiles';
    let tr = {};

    const P = OSP.AdminProfiles = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    function superCaller() {
        return !(window.OSPolicyAccess && window.OSPolicyAccess.areas);
    }

    P.init = function (src) {
        strings(src);
        O.page('#prof_page');
        const route = O.watchRoute(function () {});
        if (route.mode === 'list') {
            document.getElementById('prof_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('prof_list').hidden = true;
            L.api.get(API + 'get/' + (route.uuid ? encodeURIComponent(route.uuid) : '')).then(function (res) {
                buildEditor(route, (res.ok && res.data.meta) || {areas: [], super: true}, (res.ok && res.data.profile) || {});
            });
        }
    };

    /* L.api answers are decoded already (OSPolicy.util.decodeResponse) */
    const dec = (v) => String(v === undefined || v === null ? '' : v);
    const decAreas = (list) => (list || []).map((a) => Object.assign({}, a, {
        label: dec(a.label), privileges: (a.privileges || []).map(dec)
    }));

    const LEVEL = {none: 'fa-ban', read: 'fa-eye', rw: 'fa-pencil'};

    function levelCell(level) {
        const label = {none: tr.none, read: tr.read, rw: tr.readWrite}[level] || level;
        return el('span', {class: 'prof-level prof-level--' + level, title: label}, [icon(LEVEL[level] || 'fa-question'), el('span', {text: ' ' + label})]);
    }

    function buildList() {
        const writable = superCaller();
        let areas = [];
        const lst = new O.List('#prof_list', {
            id: 'policy_admin_profiles',
            load: () => L.api.get(API + 'search').then((res) => {
                areas = decAreas(res.ok && res.data.areas);
                return (res.ok && res.data.rows) || [];
            }),
            columns: [
                {id: 'name', title: tr.profileName, minWidth: 150, grow: 1, fixed: true,
                    render: (r) => O.nameCell(r.name, r.super === '1' ? 'fa-star' : (r.builtin === '1' ? 'fa-lock' : 'fa-id-card-o'),
                        r.builtin === '1' ? tr.builtin : ''),
                    text: (r) => r.name},
                {id: 'comments', title: tr.comments, minWidth: 200, grow: 2, priority: 2, text: (r) => r.comments || ''},
                {id: 'summary', title: tr.access, minWidth: 220, grow: 2, priority: 1,
                    render: (r) => summary(r, areas), text: (r) => summaryText(r, areas)},
                {id: 'shell', title: tr.shell, minWidth: 90, grow: 0.4, priority: 2,
                    render: (r) => L.boolIcon(r.shell === '1', tr.permitted, tr.notPermitted), text: (r) => (r.shell === '1' ? tr.permitted : '')},
                {id: 'refs', title: tr.ref, minWidth: 60, grow: 0.3, align: 'center', priority: 1,
                    render: (r) => el('span', {title: (r.refs || []).join('\n'), text: String((r.refs || []).length)}),
                    text: (r) => String((r.refs || []).length)}
            ],
            primaryColumn: 'name',
            label: (r) => r.name,
            canRemove: (r) => r.builtin !== '1' && !(r.refs || []).length,
            actions: writable ? {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => rows.reduce((p, row) => p.then(() => L.api.post(API + 'del/' + encodeURIComponent(row.uuid))),
                    Promise.resolve())
            } : {edit: (row) => O.go('edit', '', row.uuid)},
            empty: {text: tr.empty, createLabel: tr.createNew}
        });
        lst.reload();
    }

    /* "Read/Write: Network, System · Read: Log & Report" */
    function groups(r, areas) {
        const out = {rw: [], read: []};
        areas.forEach((a) => {
            if (out[r[a.id]]) {
                out[r[a.id]].push(a.label);
            }
        });
        return out;
    }

    function summaryText(r, areas) {
        const g = groups(r, areas);
        if (g.rw.length === areas.length) {
            return tr.allRw;
        }
        if (g.read.length === areas.length) {
            return tr.allRead;
        }
        return [g.rw.length ? tr.readWrite + ': ' + g.rw.join(', ') : '', g.read.length ? tr.read + ': ' + g.read.join(', ') : '']
            .filter(Boolean).join(' · ') || tr.noAccess;
    }

    function summary(r, areas) {
        return el('span', {class: 'prof-summary', title: summaryText(r, areas), text: summaryText(r, areas)});
    }

    function buildEditor(rt, meta, record) {
        O.formUi();
        const areas = decAreas(meta.areas);
        const locked = record.super === '1';
        const levelOptions = [
            {value: 'none', label: tr.none, icon: 'fa-ban'},
            {value: 'read', label: tr.read, icon: 'fa-eye'},
            {value: 'rw', label: tr.readWrite, icon: 'fa-pencil', variant: 'accept'}
        ];
        const setAll = (fs) => el('div', {class: 'prof-setall'}, levelOptions.map((o) => el('button', {
            type: 'button', class: 'btn btn-default btn-sm', 'data-osp-write': '1',
            on: {click: () => areas.forEach((a) => fs.context.form.set(a.id, o.value))}
        }, [icon(o.icon), el('span', {text: ' ' + o.label})])));

        const form = new OSP.Form('#prof_editor', {
            modelKey: 'profile',
            getUrl: API + 'get/',
            addUrl: API + 'add',
            setUrl: API + 'set/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            returnUrl: PAGE,
            readOnly: locked || !meta.super || OSP.isReadOnly(),
            title: (f) => (f.clone ? tr.cloneProfile : (f.isNew ? tr.newProfile : tr.editProfile)),
            subtitle: () => (locked ? tr.superLocked : (record.builtin === '1' ? tr.builtinNote : '')),
            sections: [
                {id: 'main', fields: [
                    {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                    {id: 'comments', type: 'text', label: tr.comments, maxlength: 255, hint: tr.commentHint}
                ]},
                {id: 'perm', title: tr.accessPermissions, description: tr.permHelp, fields: [
                    {id: 'setall', type: 'static', label: tr.setAll, render: setAll}
                ].concat(areas.map((a) => ({
                    id: a.id, type: 'toggle', label: a.label, options: levelOptions,
                    help: a.privileges && a.privileges.length
                        ? tr.pagesOf + ' ' + a.privileges.slice(0, 12).join('; ') + (a.privileges.length > 12 ? '; …' : '')
                        : tr.noPages
                })))},
                {id: 'cli', title: tr.sshConsole, fields: [
                    {id: 'shell', type: 'switch', label: tr.permitShell, help: tr.shellHelp}
                ]}
            ],
            beforeSave: function (rec) {
                delete rec.setall;
                return rec;
            },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: (f) => (f.isNew ? API + 'add' : API + 'set/' + f.uuid),
                blocks: [el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                    el('p', {text: tr.helpNone}),
                    el('p', {text: tr.helpRead}),
                    el('p', {text: tr.helpRw}),
                    el('p', {text: tr.helpSuper})
                ])],
                links: [
                    {href: '/ui/policy_admin/admins', icon: 'fa-user-secret', text: tr.administrators}
                ]
            }),
            onLoaded: function (f) {
                if (f.clone) {
                    f.set('name', (f.get('name') || '') + '_copy');
                }
            }
        });
        form.load();
    }
})(window, jQuery);
