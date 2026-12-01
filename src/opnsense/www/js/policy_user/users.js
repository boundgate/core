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
 * User & Authentication > User Definition: firewall users (local, remote LDAP, remote RADIUS). Create New starts
 * with the user type (reference wizard), then the full page editor (#new-<type>, #edit=<uuid>).
 * API: /api/policy_user/users/.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {O, L, el, icon} = UA;
    const API = '/api/policy_user/users/';
    const TYPES = [
        {value: 'local', label: 'Local User', icon: 'fa-user', help: 'Name and password stored on this firewall (hash only), optional two-factor code.'},
        {value: 'radius', label: 'Remote RADIUS User', icon: 'fa-server', help: 'A user of a RADIUS server: the password is checked on the server.'},
        {value: 'ldap', label: 'Remote LDAP User', icon: 'fa-sitemap', help: 'A user of an LDAP directory: the password is checked on the server.'}
    ];
    const TYPE_LABEL = {local: 'Local', ldap: 'LDAP', radius: 'RADIUS'};
    const EAP_MISSING = 'A user group of this user allows IPsec IKEv2 EAP, but the password was set before: the hash EAP-MSCHAPv2 needs is missing. ' +
        'Set the password again, or it is stored at the next sign-in with the password to another service of this firewall (for example the captive portal or OpenVPN).';

    function list() {
        const lst = new O.List('#ua_list', {
            id: 'policy_user_users',
            load: () => L.api.get(API + 'search').then((res) => {
                const rows = (res.ok && res.data.rows) || [];
                eapNotice(rows.filter((r) => r.eap_missing === '1'));
                return rows;
            }),
            columns: [
                {id: 'name', title: 'Name', minWidth: 150, grow: 1, fixed: true,
                    render: (r) => (r.eap_missing === '1'
                        ? el('span', {class: 'ua-name-flags'}, [O.nameCell(r.name, r.type === 'local' ? 'fa-user' : 'fa-user-o', r.comments || ''),
                            el('span', {class: 'ua-eap-flag', title: EAP_MISSING}, [icon('fa-exclamation-triangle'), el('span', {text: ' EAP password missing'})])])
                        : O.nameCell(r.name, r.type === 'local' ? 'fa-user' : 'fa-user-o', r.comments || '')),
                    text: (r) => r.name},
                {id: 'type', title: 'Type', minWidth: 110, grow: 0.6, priority: 1,
                    render: (r) => el('span', {}, [icon(r.type === 'local' ? 'fa-user' : 'fa-server'),
                        el('span', {text: ' ' + TYPE_LABEL[r.type] + (r.server ? ' (' + r.server + ')' : '')})]),
                    text: (r) => TYPE_LABEL[r.type] + (r.server ? ' ' + r.server : '')},
                {id: 'twofactor', title: 'Two-factor Authentication', minWidth: 120, grow: 0.7, priority: 2,
                    render: (r) => UA.boolCell(r.twofactor === '1'), text: (r) => (r.twofactor === '1' ? 'Enabled' : 'Disabled')},
                {id: 'status', title: 'Status', minWidth: 90, grow: 0.5, priority: 1, render: UA.statusCell, text: UA.statusText},
                {id: 'groups', title: 'User Groups', minWidth: 120, grow: 0.8, priority: 3,
                    render: (r) => (r.groups.length ? O.lines(r.groups, 3) : el('span', {class: 'ospl-muted', text: '–'})),
                    text: (r) => r.groups.join(', ')},
                {id: 'expires', title: 'Expiry', minWidth: 90, grow: 0.4, priority: 4, text: (r) => r.expires || ''},
                {id: 'email', title: 'E-mail', minWidth: 120, grow: 0.6, priority: 4, visible: false, text: (r) => r.email || ''},
                {id: 'comments', title: 'Comments', minWidth: 120, grow: 1, priority: 4, visible: false, text: (r) => r.comments || ''},
                UA.refColumn((r) => r.name)
            ],
            views: [
                {id: 'type', label: 'By type', groupBy: (r) => r.type, groupLabel: (k) => TYPE_LABEL[k] || k, hiddenColumns: []},
                {id: 'flat', label: 'List'}
            ],
            defaultView: 'flat',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled === '0' || r.expired === '1',
            label: (r) => r.name,
            canRemove: UA.canRemove,
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                remove: (rows) => UA.removeAll(API + 'del/', rows)
            },
            empty: {text: 'No users.', createLabel: 'Create New'}
        });
        /* members of a group allowing IPsec IKEv2 EAP whose password was set before: a message above the list */
        function eapNotice(missing) {
            if (!missing.length) {
                lst.setNotice(null);
                return;
            }
            const names = missing.map((r) => r.name);
            lst.setNotice([icon('fa-exclamation-triangle'), el('span', {text: ' ' + (missing.length === 1
                ? '1 user is in a user group that allows IPsec IKEv2 EAP but can not sign in with EAP yet: '
                : missing.length + ' users are in a user group that allows IPsec IKEv2 EAP but can not sign in with EAP yet: ') +
                names.join(', ') + '. Set their password again (Edit), or the hash EAP needs is stored at their next sign-in with the password to another service of this firewall.'})], 'warning');
        }
        lst.reload();
    }

    /* step 1 of Create New: the user type (reference wizard) */
    function typeChooser() {
        const root = document.getElementById('ua_editor');
        let chosen = 'local';
        const items = TYPES.map((t) => {
            const item = el('button', {type: 'button', class: ['ua-type', t.value === chosen ? 'is-active' : ''], 'data-type': t.value,
                on: {click: () => { chosen = t.value; items.forEach((i) => i.classList.toggle('is-active', i.dataset.type === chosen)); help.textContent = t.help; },
                    dblclick: () => O.go('new', chosen)}}, [icon(t.icon + ' fa-fw'), el('span', {text: ' ' + t.label})]);
            return item;
        });
        const help = el('p', {class: 'osp-help', text: TYPES[0].help});
        root.appendChild(el('div', {class: 'ua-wizard'}, [
            el('h2', {class: 'ua-wizard-title', text: 'Users/Groups Creation Wizard'}),
            el('ol', {class: 'ua-steps'}, ['User Type', 'Login Credentials', 'Contact Info', 'Extra Info'].map((s, i) =>
                el('li', {class: i === 0 ? 'is-current' : ''}, [el('span', {class: 'ua-step-no', text: String(i + 1)}), el('span', {text: s})]))),
            el('div', {class: 'ua-types'}, items),
            help,
            el('div', {class: 'ua-wizard-buttons'}, [
                el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => O.go('new', chosen)}},
                    [el('span', {text: 'Next '}), icon('fa-angle-right')]),
                el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { window.location.href = '/ui/policy_user/users'; }}},
                    el('span', {text: 'Cancel'}))
            ])
        ]));
    }

    function editor(rt) {
        const isNew = rt.mode !== 'edit';
        L.api.get(API + 'get/' + (isNew ? '' : encodeURIComponent(rt.uuid))).then(function (res) {
            const meta = Object.assign({servers: {ldap: [], radius: []}}, (res.ok && res.data.meta) || {});
            const rec = (res.ok && res.data.user) || {};
            const otp = {seed: rec.otp_seed || '', uri: rec.otp_uri || ''};

            function otpBox(fs) {
                const form = fs.context.form;
                const qr = el('div', {class: 'adm-qr'});
                const seed = el('code', {class: 'adm-seed'});
                const paint = function () {
                    seed.textContent = otp.seed;
                    $(qr).empty();
                    if (otp.uri && $.fn.qrcode) {
                        $(qr).qrcode({text: otp.uri, width: 160, height: 160});
                    }
                };
                const btn = el('button', {type: 'button', class: 'btn btn-default', 'data-osp-write': '1', on: {click: function () {
                    L.api.get(API + 'new_otp_seed', {name: form.get('name') || ''}).then(function (r) {
                        if (r.ok && r.data.seed) {
                            otp.seed = r.data.seed;
                            otp.uri = r.data.otp_uri;
                            paint();
                            form._paintDirty();
                        }
                    });
                }}}, [icon('fa-refresh'), el('span', {text: ' Generate new seed'})]);
                paint();
                return el('div', {class: 'adm-otp'}, [el('div', {class: 'adm-otp-row'}, [qr, el('div', {class: 'adm-otp-side'}, [
                    el('div', {class: 'ospl-muted', text: 'Seed (base32)'}), seed, el('div', {}, btn),
                    el('p', {class: 'osp-help', text: 'Scan the code with an authenticator app (TOTP). At sign-in the user enters the 6 digit code directly in front of the password.'})
                ])])]);
            }

            const local = {field: 'type', is: ['local']};
            const remote = {field: 'type', is: ['ldap', 'radius']};
            const form = new OSP.Form('#ua_editor', {
                modelKey: 'user',
                getUrl: API + 'get/',
                addUrl: API + 'add',
                setUrl: API + 'set/',
                uuid: isNew ? '' : rt.uuid,
                returnUrl: '/ui/policy_user/users',
                title: (f) => (f.isNew ? 'New User' : 'Edit User'),
                sections: [
                    {id: 'type_s', title: 'User Type', fields: [
                        {id: 'type', type: 'toggle', label: 'User Type', options: TYPES.map((t) => ({value: t.value, label: t.label, icon: t.icon})),
                            help: 'Firewall users sign in on the web filter authentication / override page (later also the captive login and VPN). They never log in to the GUI, SSH or the console: administrators are managed in System > Administrators.'}
                    ]},
                    {id: 'cred_s', title: 'Login Credentials', fields: [
                        {id: 'name', type: 'text', label: 'Username', required: true, maxlength: 64,
                            help: 'Letters, digits and . _ @ - (at most 64). Remote users: the name used on the firewall.'},
                        {id: 'server', type: 'select', label: 'Server', required: true, visibleWhen: remote,
                            options: (fs) => ((meta.servers[fs.get('type')] || []).map((n) => ({value: n, label: n}))),
                            help: 'The LDAP or RADIUS server that checks the password (User & Authentication > LDAP / RADIUS Servers).'},
                        {id: 'remote_name', type: 'text', label: 'Name on the server', visibleWhen: remote, maxlength: 128,
                            hint: 'same as the username', help: 'Only when the account is named differently on the server.'},
                        {id: 'password', type: 'text', inputType: 'password', label: 'Password', visibleWhen: local,
                            required: isNew || rec.has_password !== '1', hint: rec.has_password === '1' ? 'unchanged when empty' : ''},
                        {id: 'password_confirm', type: 'text', inputType: 'password', label: 'Confirm Password', visibleWhen: local,
                            required: isNew || rec.has_password !== '1'},
                        {id: 'eap_info', type: 'static', label: 'IPsec IKEv2 EAP', visibleWhen: (v) => v.type === 'local' && rec.eap_allowed === '1',
                            render: () => (rec.eap_hash === '1'
                                ? el('span', {class: 'ospl-muted', text: 'Ready: the password can be used for IPsec IKEv2 (EAP-MSCHAPv2).'})
                                : UA.alert('alert-warning', 'fa-exclamation-triangle',
                                    'Password needed for IPsec IKEv2 (EAP-MSCHAPv2): a user group of this user allows it, but the password was set before. ' +
                                    'Enter the password again here and save (the same password is fine), or the hash is stored at the next sign-in with the password to another service of this firewall (for example the captive portal or OpenVPN).'))}
                    ]},
                    {id: 'tfa_s', title: 'Two-factor Authentication', fields: [
                        {id: 'twofactor', type: 'switch', label: 'Two-factor Authentication', visibleWhen: local,
                            help: 'Time based one time password (TOTP, authenticator app).'},
                        {id: 'otp', type: 'static', label: 'Authenticator', render: otpBox,
                            visibleWhen: (v) => v.type === 'local' && v.twofactor === '1'},
                        {id: 'tfa_remote', type: 'static', label: ' ', visibleWhen: remote,
                            render: () => el('span', {class: 'ospl-muted', text: 'Remote users use the two-factor method of their server.'})}
                    ]},
                    {id: 'contact_s', title: 'Contact Info', fields: [
                        {id: 'email', type: 'text', label: 'E-mail', maxlength: 128, hint: 'user@example.com'}
                    ]},
                    {id: 'extra_s', title: 'Extra Info', fields: [
                        {id: 'enabled', type: 'toggle', label: 'User Account Status', options: [
                            {value: '1', label: 'Enabled', icon: 'fa-check', variant: 'accept'},
                            {value: '0', label: 'Disabled', icon: 'fa-ban', variant: 'deny'}
                        ]},
                        {id: 'expires', type: 'text', inputType: 'date', label: 'Expiry', help: 'Last day the account can sign in. Empty: never expires.'},
                        {id: 'comments', type: 'text', label: 'Comments', maxlength: 255, hint: 'Write a comment...'}
                    ]}
                ],
                beforeSave: function (record) {
                    record.otp_seed = record.twofactor === '1' ? otp.seed : '';
                    delete record.otp;
                    delete record.tfa_remote;
                    delete record.eap_info;
                    return record;
                },
                aside: (frm, node) => UA.aside(frm, node, (f) => (f.isNew ? API + 'add' : API + 'set/' + f.uuid), [
                    'Firewall users are separate from administrators: they authenticate where a security profile or policy asks for a user (web filter Authenticate and override today), never on the GUI, SSH or console.',
                    'Passwords are stored as hashes (Argon2id). Remote users are checked by their LDAP / RADIUS server; users of a server can also be admitted as a whole through a user group without a user here.'
                ], [
                    {href: '/ui/policy_user/groups', icon: 'fa-users', text: 'User Groups'},
                    {href: '/ui/policy_user/ldap', icon: 'fa-sitemap', text: 'LDAP Servers'},
                    {href: '/ui/policy_user/radius', icon: 'fa-server', text: 'RADIUS Servers'},
                    {href: '/ui/policy_user/monitor', icon: 'fa-eye', text: 'Firewall User Monitor'}
                ]),
                onLoaded: function (f) {
                    if (isNew && rt.kind && TYPES.some((t) => t.value === rt.kind)) {
                        f.set('type', rt.kind);
                    }
                    f.fieldset.refreshOptions('server');
                    f.initial = f.fieldset.snapshot();
                    f._paintDirty();
                },
                onChange: function (id, value, f) {
                    if (id === 'type') {
                        f.fieldset.refreshOptions('server');
                    }
                    if (id === 'twofactor' && value === '1' && !otp.seed) {
                        const btn = document.querySelector('#ua_editor .adm-otp button');
                        if (btn) {
                            btn.click();
                        }
                    }
                }
            });
            form.load();
        });
    }

    UA.pages.users = function (rt) {
        if (rt.mode === 'list') {
            list();
        } else if (rt.mode === 'new' && !rt.kind) {
            typeChooser();
        } else {
            editor(rt);
        }
    };
})(window);
