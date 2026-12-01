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
 * System > Administrators: list (grouped by profile like the reference "System Administrator" group) and the
 * full page editor (#new, #new-api, #edit=<uuid>). Create New offers Administrator | REST API Admin; a REST API
 * administrator only has API keys (key + secret, shown once in a dialog). API: /api/policy_admin/admins/.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_admin/admins/';
    const PAGE = '/ui/policy_admin/admins';
    let tr = {};

    const A = OSP.Admins = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    A.init = function (src) {
        strings(src);
        O.page('#adm_page');
        const route = O.watchRoute(function () {});
        if (route.mode === 'list') {
            document.getElementById('adm_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('adm_list').hidden = true;
            buildEditor(route);
        }
    };

    /* ------------------------------------------------------------------------------------ */
    /* list                                                                                  */
    /* ------------------------------------------------------------------------------------ */

    function when(v) {
        if (!v || !v.time) {
            return '';
        }
        const d = new Date(v.time);
        return (isNaN(d.getTime()) ? v.time : d.toLocaleString()) + (v.from ? ' (' + v.from + ')' : '');
    }

    /* most recent of GUI, SSH and API key use (times are ISO 8601 with offset, compared as dates) */
    function lastLogin(r) {
        const all = [['GUI', r.last_gui], ['SSH', r.last_ssh], ['API', r.last_api]]
            .filter((x) => x[1] && x[1].time)
            .map((x) => ({via: x[0], v: x[1], t: new Date(x[1].time).getTime() || 0}));
        if (!all.length) {
            return el('span', {class: 'ospl-muted', text: '–'});
        }
        const last = all.reduce((a, b) => (b.t > a.t ? b : a));
        return el('span', {
            title: all.map((x) => x.via + ': ' + when(x.v)).join('\n'),
            text: when(last.v) + ' · ' + last.via
        });
    }

    function typeText(r) {
        if (r.type === 'remote') {
            return (tr.remoteShort || 'Remote') + (r.remote_group ? ' (' + r.remote_group + ')' : '') + (r.via ? ' via ' + r.via : '');
        }
        if (r.type === 'wildcard') {
            return (tr.wildcardShort || 'Remote group, all users') + (r.remote_group ? ' (' + r.remote_group + ')' : '');
        }
        return r.type === 'api' ? tr.restApiAdmin : tr.local;
    }

    function statusCell(r) {
        if (r.missing === '1') {
            return el('span', {class: 'text-danger', text: tr.missing});
        }
        if (r.disabled === '1') {
            return el('span', {class: 'ospl-muted'}, [icon('fa-ban'), el('span', {text: ' ' + tr.disabled})]);
        }
        if (r.expired === '1') {
            return el('span', {class: 'text-warning'}, [icon('fa-clock-o'), el('span', {text: ' ' + tr.expired})]);
        }
        return el('span', {}, [icon('fa-check-circle text-success'), el('span', {text: ' ' + tr.enabled})]);
    }

    function nameCell(r) {
        const node = O.nameCell(r.username, r.root === '1' ? 'fa-user-secret' : (r.type === 'api' ? 'fa-code' : 'fa-user'), r.comments || '');
        if (r.self === '1') {
            node.appendChild(el('span', {class: 'ospl-muted adm-you', text: ' (' + tr.you + ')'}));
        }
        return node;
    }

    /* administrators with a restricted profile (not super_admin) only view this page */
    function superCaller() {
        return !(window.OSPolicyAccess && window.OSPolicyAccess.areas);
    }

    function buildList() {
        const writable = superCaller();
        const lst = new O.List('#adm_list', {
            id: 'policy_admins',
            load: () => L.api.get(API + 'search').then((res) => ((res.ok && res.data.rows) || [])),
            columns: [
                {id: 'username', title: tr.name, minWidth: 150, grow: 1, fixed: true, render: nameCell, text: (r) => r.username},
                {id: 'trusted_hosts', title: tr.trustedHosts, minWidth: 150, grow: 1, priority: 2,
                    render: (r) => (r.trusted_hosts.length ? O.lines(r.trusted_hosts, 3) : el('span', {class: 'ospl-muted', text: tr.anyHost})),
                    text: (r) => r.trusted_hosts.join(', ')},
                {id: 'profile', title: tr.profile, minWidth: 110, grow: 0.7, priority: 1, text: (r) => r.profile},
                {id: 'type', title: tr.type, minWidth: 110, grow: 0.5, priority: 3, text: typeText},
                {id: 'twofactor', title: tr.twoFactor, minWidth: 110, grow: 0.6, priority: 2,
                    render: (r) => el('span', {}, [
                        L.boolIcon(r.twofactor === '1', tr.enabled, tr.disabled, 'fa-check-circle', 'fa-times-circle'),
                        el('span', {text: ' ' + (r.twofactor === '1' ? tr.enabled : tr.disabled)})
                    ]),
                    text: (r) => (r.twofactor === '1' ? tr.enabled : tr.disabled)},
                {id: 'access', title: tr.access, minWidth: 130, grow: 0.7, priority: 2,
                    render: (r) => el('span', {class: 'adm-access'}, r.access.map((a) => el('span', {class: 'adm-chip', text: a}))),
                    text: (r) => r.access.join(', ')},
                {id: 'status', title: tr.status, minWidth: 90, grow: 0.5, priority: 2, render: statusCell,
                    text: (r) => (r.disabled === '1' ? tr.disabled : (r.expired === '1' ? tr.expired : tr.enabled))},
                {id: 'expires', title: tr.expiry, minWidth: 90, grow: 0.5, priority: 4, visible: true, text: (r) => r.expires || ''},
                {id: 'last', title: tr.lastLogin, minWidth: 170, grow: 0.9, priority: 3, render: lastLogin,
                    text: (r) => [r.last_gui, r.last_ssh, r.last_api].filter((v) => v && v.time).map(when).join(' / ')},
                {id: 'comments', title: tr.comments, minWidth: 120, grow: 1, priority: 4, visible: false, text: (r) => r.comments || ''}
            ],
            views: [
                {id: 'profile', label: tr.byProfile, groupBy: (r) => r.profile, groupLabel: (k) => k, hiddenColumns: ['profile']},
                {id: 'type', label: tr.byType, groupBy: (r) => r.type,
                    groupLabel: (k) => (k === 'api' ? tr.groupApi : tr.groupSystem), hiddenColumns: ['type']},
                {id: 'flat', label: tr.flat}
            ],
            defaultView: 'profile',
            primaryColumn: 'username',
            isDisabled: (r) => r.disabled === '1' || r.expired === '1',
            label: (r) => r.username,
            canRemove: (r) => r.root !== '1' && r.self !== '1',
            actions: writable ? {
                /* Create New: Administrator | REST API Admin */
                create: function () {
                    lst._menuPopup(lst.root.querySelector('.ospl-create'), [
                        {icon: 'fa-user', label: tr.administrator, onClick: () => O.go('new')},
                        {icon: 'fa-code', label: tr.restApiAdmin, onClick: () => O.go('new', 'api')}
                    ]);
                },
                edit: (row) => O.go('edit', '', row.uuid),
                remove: (rows) => rows.reduce((p, row) => p.then(() => L.api.post(API + 'del/' + encodeURIComponent(row.uuid))),
                    Promise.resolve())
            } : {edit: (row) => O.go('edit', '', row.uuid)},
            empty: {text: tr.empty, createLabel: tr.createNew}
        });
        const createBtn = lst.root && lst.root.querySelector('.ospl-create');
        if (createBtn) {
            createBtn.setAttribute('aria-haspopup', 'true');
            createBtn.appendChild(el('span', {class: 'caret adm-caret'}));
        }
        lst.reload();
        driftNote(writable, lst);
    }

    /* differences made on the stock System > Access pages (To Sort) or by plugins (Sync::drift) */
    function driftNote(writable, lst) {
        const box = document.getElementById('adm_drift');
        if (!box) {
            return;
        }
        L.api.get(API + 'drift').then(function (res) {
            const notes = (res.ok && res.data.notes) || [];
            box.textContent = '';
            box.hidden = notes.length === 0;
            if (!notes.length) {
                return;
            }
            const fixable = notes.some((n) => n.fix);
            const children = [
                el('div', {}, [icon('fa-exclamation-triangle'), el('strong', {text: ' ' + tr.driftTitle})]),
                el('ul', {class: 'adm-drift-list'}, notes.map((n) => el('li', {text: n.text + (n.fix ? '' : ' (' + tr.driftManual + ')')}))),
                el('div', {class: 'adm-drift-help', text: tr.driftHelp})
            ];
            if (writable && fixable) {
                const btn = el('button', {type: 'button', class: 'btn btn-default btn-sm adm-drift-btn', 'data-osp-write': '1'}, [icon('fa-refresh'), el('span', {text: ' ' + tr.driftResync})]);
                btn.addEventListener('click', function () {
                    btn.disabled = true;
                    L.api.post(API + 'sync_stock').then(function () {
                        lst.reload();
                        driftNote(writable, lst);
                    });
                });
                children.push(btn);
            }
            children.forEach((c) => box.appendChild(c));
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* editor                                                                                */
    /* ------------------------------------------------------------------------------------ */

    function validHost(v) {
        return /^[0-9.]+(\/\d{1,2})?$/.test(v) || /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(v) || /^[A-Za-z_][A-Za-z0-9_]{0,31}$/.test(v)
            ? '' : tr.hostInvalid;
    }

    function validKey(v) {
        return /^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+( .*)?$/.test(v) ? '' : tr.keyInvalid;
    }

    function buildEditor(rt) {
        O.formUi();
        /* the editor metadata (profiles, TOTP servers, SSH) comes with the get response */
        const isNew = rt.mode !== 'edit';
        L.api.get(API + 'get/' + (isNew ? '' : encodeURIComponent(rt.uuid)), isNew && rt.kind === 'api' ? {type: 'api'} : {}).then(function (res) {
            const meta = Object.assign({profiles: [], totp: {servers: [], gui: false}, ssh: {enabled: false, password: false}, super: true},
                (res.ok && res.data.meta) || {});
            const rec = (res.ok && res.data.admin) || {};
            if (isNew ? rt.kind === 'api' : rec.type === 'api') {
                apiEditor(rt, meta, rec);
            } else {
                editor(rt, meta);
            }
        });
    }

    function editor(rt, meta) {
        const otp = {seed: '', uri: ''};
        const isNew = rt.mode !== 'edit';

        const profileOf = (uuid) => meta.profiles.find((p) => p.value === uuid) || null;
        const isRoot = (f) => f.record && f.record.root === '1';
        const isSelf = (f) => f.record && f.record.self === '1';

        function otpBox(fs) {
            const form = fs.context.form;
            const qr = el('div', {class: 'adm-qr'});
            const seed = el('code', {class: 'adm-seed'});
            const paint = function () {
                seed.textContent = otp.seed || (form.record && form.record.twofactor === '1' ? tr.seedHidden : '');
                $(qr).empty();
                if (otp.uri && $.fn.qrcode) {
                    $(qr).qrcode({text: otp.uri, width: 160, height: 160});
                }
            };
            const btn = el('button', {type: 'button', class: 'btn btn-default', 'data-osp-write': '1', on: {click: function () {
                L.api.get(API + 'new_otp_seed', {name: form.get('username') || ''}).then(function (res) {
                    if (res.ok && res.data.seed) {
                        otp.seed = res.data.seed;
                        otp.uri = res.data.otp_uri;
                        paint();
                        form._paintDirty();
                    }
                });
            }}}, [icon('fa-refresh'), el('span', {text: ' ' + tr.newSeed})]);
            const note = meta.totp.gui ? null : el('div', {class: 'alert alert-warning adm-note'}, [
                icon('fa-exclamation-triangle'),
                el('span', {text: ' ' + (meta.totp.servers.length ? tr.totpNotGui : tr.totpNone)})
            ]);
            paint();
            return el('div', {class: 'adm-otp'}, [
                note,
                el('div', {class: 'adm-otp-row'}, [qr, el('div', {class: 'adm-otp-side'}, [
                    el('div', {class: 'ospl-muted', text: tr.seedLabel}), seed, el('div', {}, btn),
                    el('p', {class: 'osp-help', text: tr.otpHelp})
                ])])
            ]);
        }

        function shellInfo(fs) {
            const form = fs.context.form;
            const p = profileOf(form.get('profile'));
            if (isRoot(form)) {
                return el('span', {text: tr.rootShell});
            }
            if (!p || !p.shell) {
                return el('span', {class: 'ospl-muted', text: tr.shellNotPermitted});
            }
            return el('span', {class: 'ospl-muted', text: meta.ssh.enabled ? (p.super ? tr.shellSuper : tr.shellLimited) : tr.sshOff});
        }

        const form = new OSP.Form('#adm_editor', {
            modelKey: 'admin',
            getUrl: API + 'get/',
            addUrl: API + 'add',
            setUrl: API + 'set/',
            uuid: isNew ? '' : rt.uuid,
            returnUrl: PAGE,
            /* only super_admin changes administrators (the API checks it too) */
            readOnly: !meta.super || OSP.isReadOnly(),
            title: (f) => (f.isNew ? tr.newAdmin : tr.editAdmin),
            sections: [
                {id: 'main', fields: [
                    {id: 'username', type: 'text', label: tr.username, required: true, maxlength: 32,
                        readonly: false, help: tr.usernameHelp},
                    {id: 'type', type: 'toggle', label: tr.type, help: tr.typeHelp, options: [
                        {value: 'local', label: tr.localUser, icon: 'fa-user'},
                        {value: 'remote', label: tr.remoteGroup, icon: 'fa-user-o'},
                        {value: 'wildcard', label: tr.remoteAll || 'Match all users in a remote server group', icon: 'fa-users'},
                        {value: 'pki', label: tr.pkiGroup, icon: 'fa-certificate', disabled: true, title: tr.later}
                    ]},
                    {id: 'remote_group', type: 'select', label: tr.remoteServerGroup || 'Remote User Group', required: true,
                        visibleWhen: {field: 'type', is: ['remote', 'wildcard']},
                        options: () => [{value: '', label: '–'}].concat((meta.remoteGroups || []).map((g) => ({value: g.value, label: g.label + ' (' + g.servers + ')'}))),
                        help: tr.remoteGroupHelp || 'A user group of User & Authentication with LDAP / RADIUS servers (remote groups). The password is checked by those servers; the user must match the group. Local administrators are tried first and keep working when the servers are down.'},
                    {id: 'profile_attr', type: 'text', label: tr.profileAttr || 'Profile from server attribute', advanced: true,
                        visibleWhen: {field: 'type', is: ['wildcard']}, hint: 'e.g. Class',
                        help: tr.profileAttrHelp || 'Recorded for a later version: today every member gets the administrator profile below.'},
                    {id: 'password', type: 'text', inputType: 'password', label: tr.password, required: isNew,
                        visibleWhen: {field: 'type', is: ['local']}, hint: isNew ? '' : tr.passwordKeep},
                    {id: 'password_confirm', type: 'text', inputType: 'password', label: tr.passwordConfirm, required: isNew,
                        visibleWhen: {field: 'type', is: ['local']}},
                    {id: 'comments', type: 'text', label: tr.comments, maxlength: 255, hint: tr.commentHint},
                    {id: 'profile', type: 'select', label: tr.adminProfile, required: true,
                        options: () => meta.profiles.map((p) => ({value: p.value, label: p.label})), help: tr.profileHelp}
                ]},
                {id: 'twofactor_s', title: tr.twoFactor, fields: [
                    {id: 'twofactor', type: 'switch', label: tr.twoFactor, help: tr.twoFactorHelp, visibleWhen: {field: 'type', is: ['local']}},
                    {id: 'otp', type: 'static', label: tr.authenticator, render: otpBox, visibleWhen: {field: 'twofactor', is: ['1']}}
                ]},
                {id: 'trusted_s', title: tr.restrictTrusted, fields: [
                    {id: 'restrict', type: 'switch', label: tr.restrictTrusted, help: tr.restrictHelp},
                    {id: 'trusted_hosts', type: 'multitext', ip: 'network', label: tr.trustedHosts, hint: tr.hostHint, addLabel: tr.addHost,
                        validateItem: validHost, visibleWhen: {field: 'restrict', is: ['1']}, help: tr.trustedHelp}
                ]},
                {id: 'shell_s', title: tr.sshConsole, fields: [
                    {id: 'shell', type: 'switch', label: tr.shellAccess, help: tr.shellHelp, visibleWhen: {field: 'type', is: ['local']}},
                    {id: 'shellinfo', type: 'static', label: ' ', render: shellInfo, visibleWhen: {field: 'type', is: ['local']}},
                    {id: 'remoteinfo', type: 'static', label: ' ', visibleWhen: {field: 'type', is: ['remote', 'wildcard']},
                        render: () => el('span', {class: 'ospl-muted', text: tr.remoteNoShell || 'Remote administrators log in to the GUI only (no SSH / console, no local password).'})},
                    {id: 'authorizedkeys', type: 'multitext', label: tr.sshKeys, hint: 'ssh-ed25519 AAAA… user@host',
                        addLabel: tr.addKey, validateItem: validKey, separator: '\n', help: tr.keysHelp,
                        visibleWhen: {field: 'type', is: ['local']}}
                ]},
                {id: 'status_s', title: tr.status, fields: [
                    {id: 'disabled', type: 'toggle', label: tr.status, options: [
                        {value: '0', label: tr.enabled, icon: 'fa-check', variant: 'accept'},
                        {value: '1', label: tr.disabled, icon: 'fa-ban', variant: 'deny'}
                    ]},
                    {id: 'expires', type: 'text', inputType: 'date', label: tr.expiry, help: tr.expiryHelp}
                ]}
            ],
            beforeSave: function (record, f) {
                delete record.remoteinfo;
                record.otp_seed = otp.seed;
                if (record.twofactor !== '1') {
                    record.otp_seed = '';
                }
                return record;
            },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: (f) => (f.isNew ? API + 'add' : API + 'set/' + f.uuid),
                blocks: [el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                    el('p', {text: tr.helpAdmins}),
                    el('p', {text: tr.helpEnforcement})
                ])],
                links: [
                    {href: '/ui/policy_admin/profiles', icon: 'fa-id-card-o', text: tr.adminProfiles},
                    {href: '/ui/policy/system_settings', icon: 'fa-cogs', text: tr.settings},
                    {href: '/ui/policy_user/users', icon: 'fa-user', text: tr.userDefinition}
                ]
            }),
            onLoaded: function (f) {
                otp.seed = (f.record && f.record.otp_seed) || '';
                otp.uri = (f.record && f.record.otp_uri) || '';
                if (f.fieldset.widgets.otp) {
                    f.fieldset.widgets.otp.refresh();
                }
                /* root and the own account: fixed name, profile, status (server checks the same) */
                const lockSelf = isRoot(f) || isSelf(f);
                ['profile', 'disabled', 'expires'].forEach((id) => {
                    const w = f.fieldset.widgets[id];
                    if (w && w.setDisabled && lockSelf) {
                        w.setDisabled(true);
                    }
                });
                /* the type is chosen when the administrator is created */
                if (!isNew && f.fieldset.widgets.type && f.fieldset.widgets.type.setDisabled) {
                    f.fieldset.widgets.type.setDisabled(true);
                }
                if (isRoot(f)) {
                    ['username', 'restrict'].forEach((id) => {
                        const w = f.fieldset.widgets[id];
                        if (w && w.setDisabled) {
                            w.setDisabled(true);
                        }
                    });
                }
                f.initial = f.fieldset.snapshot();
                f._paintDirty();
            },
            onChange: function (id, value, f) {
                if (id === 'profile' && f.fieldset.widgets.shellinfo) {
                    f.fieldset.widgets.shellinfo.refresh();
                }
                if (id === 'twofactor' && value === '1' && !otp.seed && !(f.record && f.record.twofactor === '1')) {
                    const btn = document.querySelector('#adm_editor .adm-otp button');
                    if (btn) {
                        btn.click();
                    }
                }
            }
        });
        form.load();
    }

    /* ------------------------------------------------------------------------------------ */
    /* REST API administrator: editor, API keys, key dialog                                  */
    /* ------------------------------------------------------------------------------------ */

    function copyButton(getText) {
        const label = el('span', {text: ' ' + tr.copy});
        const btn = el('button', {type: 'button', class: 'btn btn-default btn-sm adm-copy', on: {click: function () {
            const text = getText();
            const done = () => { label.textContent = ' ' + tr.copied; setTimeout(() => { label.textContent = ' ' + tr.copy; }, 1500); };
            if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(done, function () {});
            } else {
                /* plain http or no clipboard API: select a hidden textarea and copy */
                const area = el('textarea', {class: 'adm-copy-area'});
                area.value = text;
                document.body.appendChild(area);
                area.select();
                try {
                    document.execCommand('copy');
                    done();
                } catch (e) { /* the text stays selectable in the dialog */ }
                document.body.removeChild(area);
            }
        }}}, [icon('fa-clipboard'), label]);
        return btn;
    }

    function secretRow(label, value, cls) {
        return el('div', {class: 'adm-key-row'}, [
            el('div', {class: 'adm-key-label', text: label}),
            el('div', {class: 'adm-key-value'}, [el('code', {class: ['adm-key-code', cls || ''], text: value}), copyButton(() => value)])
        ]);
    }

    /** the new key and its secret, once; resolves when the dialog is closed */
    function showKeyDialog(key) {
        const base = window.location.protocol + '//' + window.location.host;
        const curl = 'curl -k -u \'' + key.key + ':' + key.secret + '\' ' + base + '/api/core/menu/search';
        const header = 'Authorization: Basic ' + btoa(key.key + ':' + key.secret);
        const body = el('div', {class: 'adm-keydlg'}, [
            el('div', {class: 'alert alert-warning adm-note'}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.keyOnce})]),
            secretRow(tr.apiUser, key.username || ''),
            secretRow(tr.apiKey, key.key),
            secretRow(tr.apiSecret, key.secret),
            el('div', {class: 'adm-key-sub', text: tr.curlExample}),
            secretRow('curl', curl, 'adm-key-curl'),
            el('div', {class: 'adm-key-sub', text: tr.headerExample}),
            secretRow('HTTP', header, 'adm-key-curl'),
            el('p', {class: 'osp-help', text: tr.keyHelp})
        ]);
        return new Promise(function (resolve) {
            BootstrapDialog.show({
                title: tr.newApiKey,
                message: $(body),
                type: BootstrapDialog.TYPE_PRIMARY,
                size: BootstrapDialog.SIZE_WIDE,
                closable: false,
                buttons: [{label: tr.keyDone, cssClass: 'btn-primary', action: function (dlg) { dlg.close(); resolve(); }}]
            });
        });
    }

    function confirmDialog(title, text, okLabel) {
        return new Promise(function (resolve) {
            BootstrapDialog.confirm({
                title: title, message: text, type: BootstrapDialog.TYPE_WARNING,
                btnCancelLabel: tr.cancel, btnOKLabel: okLabel, btnOKClass: 'btn-warning',
                callback: (ok) => resolve(!!ok)
            });
        });
    }

    function apiEditor(rt, meta, rec) {
        const isNew = rt.mode !== 'edit';
        const superUuids = meta.profiles.filter((p) => p.super).map((p) => p.value);
        const writable = meta.super && !OSP.isReadOnly();
        let keys = (rec && rec.apikeys) || [];
        let form = null;

        function keysBox() {
            if (isNew) {
                return el('div', {class: 'adm-keys'}, [el('p', {class: 'ospl-muted', text: tr.keyOnCreate})]);
            }
            const rows = keys.map((k) => el('tr', {}, [
                el('td', {}, el('code', {text: k.prefix + '…'})),
                el('td', {text: k.created ? new Date(k.created).toLocaleString() : ''}),
                el('td', {text: k.last_used ? when(k.last_used) : '–'}),
                el('td', {class: 'adm-keys-actions'}, writable ? [
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', 'data-osp-write': '1', title: tr.regenerateHelp,
                        on: {click: () => regenerate(k)}}, [icon('fa-refresh'), el('span', {text: ' ' + tr.regenerate})]),
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', 'data-osp-write': '1',
                        on: {click: () => revoke(k)}}, [icon('fa-trash-o'), el('span', {text: ' ' + tr.revoke})])
                ] : [])
            ]));
            return el('div', {class: 'adm-keys'}, [
                keys.length ? el('table', {class: 'table table-condensed adm-keys-table'}, [
                    el('thead', {}, el('tr', {}, [tr.apiKey, tr.created, tr.lastUsed, ''].map((h) => el('th', {text: h})))),
                    el('tbody', {}, rows)
                ]) : el('p', {class: 'text-warning'}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.noKeys})]),
                writable ? el('button', {type: 'button', class: 'btn btn-default', 'data-osp-write': '1', on: {click: generate}},
                    [icon('fa-key'), el('span', {text: ' ' + tr.generateKey})]) : null
            ]);
        }

        function repaintKeys(list) {
            keys = list || keys;
            if (form && form.fieldset.widgets.keys) {
                form.fieldset.widgets.keys.refresh();
            }
        }

        function generate() {
            return L.api.post(API + 'generate_key/' + encodeURIComponent(rt.uuid)).then(function (res) {
                if (res.ok && res.data.apikey) {
                    repaintKeys(res.data.apikeys);
                    return showKeyDialog(res.data.apikey).then(() => true);
                }
                return false;
            });
        }

        function revoke(k) {
            return confirmDialog(tr.revokeTitle, OSP.fmt(tr.revokeText, k.prefix + '…'), tr.revoke).then(function (ok) {
                if (!ok) {
                    return false;
                }
                return L.api.post(API + 'revoke_key/' + encodeURIComponent(rt.uuid), {ref: k.ref}).then(function (res) {
                    if (res.ok) {
                        repaintKeys(res.data.apikeys);
                    }
                    return res.ok;
                });
            });
        }

        /* new key first, then the old one goes: clients can switch over */
        function regenerate(k) {
            confirmDialog(tr.regenerateTitle, OSP.fmt(tr.regenerateText, k.prefix + '…'), tr.regenerate).then(function (ok) {
                if (!ok) {
                    return;
                }
                L.api.post(API + 'generate_key/' + encodeURIComponent(rt.uuid)).then(function (res) {
                    if (!(res.ok && res.data.apikey)) {
                        return;
                    }
                    L.api.post(API + 'revoke_key/' + encodeURIComponent(rt.uuid), {ref: k.ref}).then(function (r2) {
                        repaintKeys(r2.ok ? r2.data.apikeys : res.data.apikeys);
                        showKeyDialog(res.data.apikey);
                    });
                });
            });
        }

        const warnBox = (text) => () => el('div', {class: 'alert alert-warning adm-note'}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + text})]);

        form = new OSP.Form('#adm_editor', {
            modelKey: 'admin',
            getUrl: API + 'get/',
            addUrl: API + 'add',
            setUrl: API + 'set/',
            uuid: isNew ? '' : rt.uuid,
            returnUrl: PAGE,
            readOnly: !writable,
            title: (f) => (f.isNew ? tr.newApiAdmin : tr.editApiAdmin),
            sections: [
                {id: 'main', fields: [
                    {id: 'username', type: 'text', label: tr.username, required: true, maxlength: 32, help: tr.apiUsernameHelp},
                    {id: 'comments', type: 'text', label: tr.comments, maxlength: 255, hint: tr.commentHint},
                    {id: 'profile', type: 'select', label: tr.adminProfile, required: true,
                        options: () => meta.profiles.map((p) => ({value: p.value, label: p.label})), help: tr.apiProfileHelp},
                    {id: 'superwarn', type: 'static', label: ' ', render: warnBox(tr.apiSuperWarn),
                        visibleWhen: {field: 'profile', is: superUuids}}
                ]},
                {id: 'trusted_s', title: tr.restrictTrusted, fields: [
                    {id: 'restrict', type: 'switch', label: tr.restrictTrusted, help: tr.apiRestrictHelp},
                    {id: 'trustwarn', type: 'static', label: ' ', render: warnBox(tr.apiNoTrusted), visibleWhen: {field: 'restrict', is: ['0']}},
                    {id: 'trusted_hosts', type: 'multitext', ip: 'network', label: tr.trustedHosts, hint: tr.hostHint, addLabel: tr.addHost,
                        validateItem: validHost, visibleWhen: {field: 'restrict', is: ['1']}, help: tr.trustedHelp}
                ]},
                {id: 'keys_s', title: tr.apiKeys, fields: [
                    {id: 'keys', type: 'static', label: tr.apiKeys, render: keysBox}
                ]},
                {id: 'status_s', title: tr.status, fields: [
                    {id: 'disabled', type: 'toggle', label: tr.status, options: [
                        {value: '0', label: tr.enabled, icon: 'fa-check', variant: 'accept'},
                        {value: '1', label: tr.disabled, icon: 'fa-ban', variant: 'deny'}
                    ]},
                    {id: 'expires', type: 'text', inputType: 'date', label: tr.expiry, help: tr.apiExpiryHelp}
                ]}
            ],
            beforeSave: function (record) {
                record.type = 'api';
                return record;
            },
            onSaved: function (data, f) {
                if (data && data.apikey) {
                    showKeyDialog(data.apikey).then(() => f.leave());
                } else {
                    f.leave();
                }
            },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: (f) => (f.isNew ? API + 'add' : API + 'set/' + f.uuid),
                beforeSave: (record) => Object.assign(record, {type: 'api'}),
                blocks: [el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.howItWorks}),
                    el('p', {text: tr.helpApi}),
                    el('p', {text: tr.helpApiKeys}),
                    el('p', {text: tr.helpApiCors})
                ])],
                links: [
                    {href: '/ui/policy_admin/profiles', icon: 'fa-id-card-o', text: tr.adminProfiles}
                ]
            }),
            onLoaded: function (f) {
                if (isNew) {
                    /* REST API defaults (get?type=api): read_only profile, trusted hosts on */
                    f.set('profile', rec.profile || f.get('profile'));
                    f.set('restrict', '1');
                }
                f.initial = f.fieldset.snapshot();
                f._paintDirty();
            }
        });
        form.load();
    }
})(window, jQuery);
