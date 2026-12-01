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
 * User & Authentication > Guest Management: accounts of the guest groups (User Groups, type Guest). Create New
 * generates one or more accounts; their passwords are shown once (copy / print), only hashes are stored.
 * API: /api/policy_user/guests/.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {O, L, el, icon} = UA;
    const API = '/api/policy_user/guests/';
    const PAGE = '/ui/policy_user/guests';
    const KEY = 'ospolicy.guestgroup';

    function when(ts) {
        return ts ? new Date(ts * 1000).toLocaleString() : '';
    }

    function noGroups() {
        document.getElementById('ua_list').appendChild(el('div', {class: 'ua-empty'}, [
            el('p', {class: 'ua-empty-title', text: 'No Guest Groups Configured'}),
            el('p', {class: 'ospl-muted', text: 'Create a user group of type Guest first: it defines how guest accounts are named, their password and their lifetime.'}),
            el('a', {class: 'btn btn-primary', href: '/ui/policy_user/groups#new', 'data-osp-write': '1'}, [icon('fa-plus'), el('span', {text: ' Create guest group'})])
        ]));
    }

    function list(groups) {
        let current = sessionStorage.getItem(KEY);
        if (!groups.some((g) => g.value === current)) {
            current = groups[0].value;
        }
        const sel = el('select', {'data-osp-dropdown': 'auto', class: 'form-control ua-guest-group', on: {change: (e) => {
            current = e.target.value;
            sessionStorage.setItem(KEY, current);
            lst.reload();
        }}}, groups.map((g) => el('option', {value: g.value, text: g.label})));
        sel.value = current;
        document.getElementById('ua_list').appendChild(el('div', {class: 'ua-guest-bar'}, [el('label', {text: 'Guest group '}), sel]));
        const holder = el('div');
        document.getElementById('ua_list').appendChild(holder);
        const lst = new O.List(holder, {
            id: 'policy_user_guests',
            load: () => L.api.get(API + 'search', {group: current}).then((res) => ((res.ok && res.data.rows) || [])),
            columns: [
                {id: 'name', title: 'User ID', minWidth: 140, grow: 1, fixed: true, render: (r) => O.nameCell(r.name, 'fa-id-badge', r.comments), text: (r) => r.name},
                {id: 'status', title: 'Status', minWidth: 90, grow: 0.5, priority: 1, render: UA.statusCell, text: UA.statusText},
                {id: 'expires', title: 'Expires', minWidth: 150, grow: 0.8, priority: 1, text: (r) => when(r.expires_at)},
                {id: 'created', title: 'Created', minWidth: 150, grow: 0.8, priority: 3, text: (r) => when(r.created)},
                {id: 'sponsor', title: 'Sponsor', minWidth: 100, grow: 0.6, priority: 2, text: (r) => r.sponsor},
                {id: 'company', title: 'Company', minWidth: 100, grow: 0.6, priority: 3, text: (r) => r.company},
                {id: 'email', title: 'E-mail', minWidth: 120, grow: 0.7, priority: 3, text: (r) => r.email}
            ],
            primaryColumn: 'name',
            isDisabled: (r) => r.expired === '1',
            label: (r) => r.name,
            leftTools: [{icon: 'fa-eraser', label: 'Purge expired', title: 'Delete the expired accounts', onClick: () => {
                L.api.post(API + 'purge_expired').then(() => lst.reload());
            }}],
            actions: {
                create: () => O.go('new', '', current),
                remove: (rows) => UA.removeAll(API + 'del/', rows)
            },
            empty: {text: 'No guest accounts in this group.', createLabel: 'Create New'}
        });
        lst.reload();
    }

    function printable(group, accounts) {
        const w = window.open('', '_blank');
        if (!w) {
            return;
        }
        const doc = w.document;
        doc.title = 'Guest accounts';
        const style = doc.createElement('style');
        style.textContent = 'body{font-family:sans-serif} .card{border:1px solid #888;padding:12px;margin:8px;display:inline-block;min-width:240px} .k{color:#666;font-size:12px}';
        doc.head.appendChild(style);
        accounts.forEach(function (a) {
            const card = doc.createElement('div');
            card.className = 'card';
            [['Guest group', group], ['User ID', a.name], ['Password', a.password], ['Expires', when(a.expires_at)]].forEach(function (kv) {
                const k = doc.createElement('div');
                k.className = 'k';
                k.textContent = kv[0];
                const v = doc.createElement('div');
                v.textContent = kv[1];
                card.appendChild(k);
                card.appendChild(v);
            });
            doc.body.appendChild(card);
        });
        w.print();
    }

    function showCredentials(group, accounts) {
        const text = accounts.map((a) => a.name + '\t' + a.password).join('\n');
        const table = el('table', {class: 'table table-condensed'}, [
            el('thead', {}, el('tr', {}, ['User ID', 'Password', 'Expires'].map((h) => el('th', {text: h})))),
            el('tbody', {}, accounts.map((a) => el('tr', {}, [el('td', {}, el('code', {text: a.name})), el('td', {}, el('code', {text: a.password})),
                el('td', {text: when(a.expires_at)})])))
        ]);
        return new Promise(function (resolve) {
            BootstrapDialog.show({
                title: 'Guest accounts created',
                message: $(el('div', {}, [UA.alert('alert-warning', 'fa-exclamation-triangle',
                    'The passwords are shown only now: copy or print them. The firewall stores only their hash.'), table,
                    el('div', {}, [UA.copyButton(() => text, 'Copy all'), ' ',
                        el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => printable(group, accounts)}},
                            [icon('fa-print'), el('span', {text: ' Print'})])])])),
                type: BootstrapDialog.TYPE_PRIMARY,
                closable: false,
                buttons: [{label: 'Done', cssClass: 'btn-primary', action: (d) => { d.close(); resolve(); }}]
            });
        });
    }

    function editor(rt, groups) {
        const byId = {};
        groups.forEach((g) => { byId[g.value] = g; });
        const settings = (v) => (byId[(v || {}).group] || groups[0]).settings;
        const form = new OSP.Form('#ua_editor', {
            modelKey: 'guest',
            getUrl: API + 'get?group=' + encodeURIComponent(rt.uuid || ''),
            addUrl: API + 'add',
            setUrl: API + 'add',
            uuid: '',
            returnUrl: PAGE,
            advancedDefaults: false,
            title: () => 'New Guest Account(s)',
            sections: [{id: 'main', fields: [
                {id: 'group', type: 'select', label: 'Guest group', required: true, options: () => groups.map((g) => ({value: g.value, label: g.label}))},
                {id: 'count', type: 'number', label: 'Number of accounts', visibleWhen: (v) => settings(v).user_id === 'auto',
                    help: 'Names are generated: <prefix>-<4 characters>.'},
                {id: 'names', type: 'textarea', label: 'User IDs', visibleWhen: (v) => settings(v).user_id !== 'auto',
                    help: 'One per row (e-mail addresses when the group uses e-mail as user ID).'},
                {id: 'password', type: 'text', inputType: 'password', label: 'Password', visibleWhen: (v) => settings(v).password === 'specify',
                    help: 'The same password for every account created now.'},
                {id: 'sponsor', type: 'text', label: 'Sponsor', maxlength: 64, visibleWhen: (v) => settings(v).sponsor !== 'disabled'},
                {id: 'company', type: 'text', label: 'Company', maxlength: 64},
                {id: 'email', type: 'text', label: 'E-mail', visibleWhen: (v) => settings(v).user_id !== 'email'},
                {id: 'comments', type: 'text', label: 'Comments', maxlength: 255}
            ]}],
            onSaved: function (data, f) {
                showCredentials(data.group, data.accounts || []).then(() => f.leave());
            },
            aside: (frm, node) => UA.aside(frm, node, () => API + 'add', [
                'Guest accounts are local firewall users of a guest group. They expire after the lifetime of the group and can sign in wherever the group is allowed (e.g. a web filter Authenticate category).'
            ], [{href: '/ui/policy_user/groups', icon: 'fa-users', text: 'User Groups'}])
        });
        form.load();
    }

    UA.pages.guests = function (rt) {
        L.api.get(API + 'groups').then(function (res) {
            const groups = (res.ok && res.data.rows) || [];
            if (!groups.length) {
                document.getElementById('ua_editor').hidden = true;
                document.getElementById('ua_list').hidden = false;
                noGroups();
            } else if (rt.mode === 'list') {
                list(groups);
            } else {
                editor(rt, groups);
            }
        });
    };
})(window, jQuery);
