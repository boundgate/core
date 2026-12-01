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
 * User & Authentication > LDAP Servers / RADIUS Servers: the stock authentication servers (System: Access:
 * Servers records), shared by administrator login, firewall users, VPN and captive portal. Test Connectivity /
 * Test User Credentials use the values of the editor (saved secrets are used when the field is empty).
 * Windows Active Directory servers have a "Logged-on user detection" section: the firewall reads the logon events of
 * the domain controllers (WinRM, Kerberos or NTLM) and maps users to their addresses; the server resolves their groups.
 * API: /api/policy_user/servers/?type=ldap|radius.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {O, L, el, icon, util} = UA;
    const API = '/api/policy_user/servers/';
    const SECURE = {off: 'Off', starttls: 'STARTTLS', ldaps: 'LDAPS'};
    /* LDAP server type presets: fill the attribute fields (still editable afterwards) */
    const PRESETS = {
        ad: {bind: 'regular', ldap_attr_user: 'sAMAccountName', ldap_attr_memberof: 'memberOf',
            ldap_extended_query: '&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))'},
        generic: {ldap_attr_user: 'uid', ldap_attr_memberof: 'memberOf', ldap_extended_query: ''}
    };
    const PORTS = {off: '389', starttls: '389', ldaps: '636'};
    /* logged-on user detection: state of a domain controller */
    const DC_STATE = {
        connected: ['fa-check-circle text-success', 'Connected'],
        error: ['fa-times-circle text-danger', 'Error'],
        connecting: ['fa-spinner fa-pulse', 'Connecting'],
        pending: ['fa-clock-o', 'Starting'],
        shared: ['fa-link', 'Read by another LDAP server'],
        disabled: ['fa-ban ospl-muted', 'Off']
    };
    const ago = (t) => (t ? UA.duration(Date.now() / 1000 - t) + ' ago' : '–');
    const AUTH = {kerberos: 'Kerberos', ntlm: 'NTLM', 'ntlm-fallback': 'NTLM (fallback)'};
    const isAddress = (v) => /^[0-9.]+$/.test(v) || v.indexOf(':') !== -1;

    /** list column "User detection": Off / On with the domain controllers read */
    function logonCell(r) {
        const st = r.logon || {};
        if (r.preset !== 'ad') {
            return el('span', {class: 'ospl-muted', text: '–'});
        }
        if (st.enabled !== '1') {
            return el('span', {class: 'ospl-muted', text: 'Off'});
        }
        const bad = st.errors > 0;
        return el('span', {title: st.error || ''}, [
            icon(bad ? 'fa-exclamation-triangle text-danger' : (st.ok === st.total ? 'fa-check-circle text-success' : 'fa-clock-o')),
            el('span', {text: ' On (' + st.ok + '/' + st.total + ' domain controllers read)'})
        ]);
    }

    function logonText(r) {
        const st = r.logon || {};
        return r.preset !== 'ad' ? '' : (st.enabled !== '1' ? 'Off' : 'On ' + st.ok + '/' + st.total);
    }

    function list(type) {
        const page = '/ui/policy_user/' + type;
        const common = [
            {id: 'name', title: 'Name', minWidth: 140, grow: 1, fixed: true,
                render: (r) => O.nameCell(r.name, type === 'ldap' ? 'fa-sitemap' : 'fa-server', ''), text: (r) => r.name},
            {id: 'host', title: 'Server', minWidth: 140, grow: 1, priority: 1, text: (r) => r.host + (r.port ? ':' + r.port : '')}
        ];
        const specific = type === 'ldap' ? [
            {id: 'cn', title: 'Common Name Identifier', minWidth: 110, grow: 0.6, priority: 2, text: (r) => r.cn},
            {id: 'dn', title: 'Distinguished Name', minWidth: 160, grow: 1.2, priority: 2, text: (r) => r.dn},
            {id: 'bind', title: 'Bind Type', minWidth: 90, grow: 0.5, priority: 3, text: (r) => (r.bind === 'regular' ? 'Regular' : 'Anonymous')},
            {id: 'secure', title: 'Secure Connection', minWidth: 100, grow: 0.5, priority: 3, text: (r) => SECURE[r.secure]},
            {id: 'logon', title: 'User detection', minWidth: 120, grow: 0.7, priority: 2, render: logonCell, text: logonText}
        ] : [
            {id: 'method', title: 'Authentication method', minWidth: 110, grow: 0.6, priority: 2, text: (r) => r.method},
            {id: 'acct', title: 'Accounting', minWidth: 90, grow: 0.5, priority: 3, render: (r) => UA.boolCell(r.acct === '1'),
                text: (r) => (r.acct === '1' ? 'Enabled' : 'Disabled')},
            {id: 'nas_ip', title: 'NAS IP', minWidth: 90, grow: 0.5, priority: 4, text: (r) => r.nas_ip || ''}
        ];
        const lst = new O.List('#ua_list', {
            id: 'policy_user_' + type,
            load: () => L.api.get(API + 'search', {type: type}).then((res) => ((res.ok && res.data.rows) || [])),
            columns: common.concat(specific, [
                {id: 'admin_login', title: 'Administrator login', minWidth: 90, grow: 0.5, priority: 3,
                    render: (r) => (r.admin_login === '1' ? el('span', {}, [icon('fa-user-secret'), el('span', {text: ' Used'})]) : el('span', {class: 'ospl-muted', text: '–'})),
                    text: (r) => (r.admin_login === '1' ? 'Used' : '')},
                UA.refColumn((r) => r.name)
            ]),
            primaryColumn: 'name',
            label: (r) => r.name,
            canRemove: UA.canRemove,
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                remove: (rows) => rows.reduce((p, row) => p.then(() => L.api.post(API + 'del/' + encodeURIComponent(row.uuid))), Promise.resolve())
            },
            empty: {text: type === 'ldap' ? 'No LDAP servers.' : 'No RADIUS servers.', createLabel: 'Create New'}
        });
        lst.reload();
        return page;
    }

    function testBox(type, isNew, rtUuid) {
        return function (fs) {
            const form = fs.context.form;
            const out = el('div', {class: 'ua-test-result'});
            const user = el('input', {type: 'text', class: 'form-control input-sm', placeholder: 'Username'});
            const pass = el('input', {type: 'password', class: 'form-control input-sm', placeholder: 'Password'});
            const show = function (res, extra) {
                util.clear(out);
                const ok = res.ok && res.data.result === 'ok';
                out.appendChild(UA.alert(ok ? 'alert-success' : 'alert-danger', ok ? 'fa-check-circle' : 'fa-times-circle',
                    (res.data && res.data.message) || 'No answer.'));
                if (extra) {
                    out.appendChild(extra);
                }
            };
            const url = (action) => API + action + (isNew ? '' : '/' + encodeURIComponent(rtUuid)) + '?type=' + type;
            const connect = el('button', {type: 'button', class: 'btn btn-default', on: {click: function () {
                util.clear(out);
                out.appendChild(el('span', {class: 'ospl-muted'}, [icon('fa-spinner fa-pulse'), el('span', {text: ' Testing...'})]));
                L.api.post(url('test_connect'), {server: form.payload()}).then(function (res) {
                    const ous = (res.data && res.data.containers) || [];
                    let extra = null;
                    if (ous.length && type === 'ldap') {
                        /* Browse: pick the distinguished name from the containers of the directory */
                        extra = el('div', {class: 'ua-browse'}, [el('div', {class: 'ospl-muted', text: 'Containers (click to use as distinguished name):'}),
                            el('ul', {}, ous.map((dn) => el('li', {}, el('a', {href: '#', text: dn, on: {click: (e) => {
                                e.preventDefault();
                                form.set('ldap_basedn', dn);
                            }}}))))]);
                    }
                    show(res, extra);
                });
            }}}, [icon('fa-plug'), el('span', {text: ' Test Connectivity'})]);
            const cred = el('button', {type: 'button', class: 'btn btn-default', on: {click: function () {
                util.clear(out);
                out.appendChild(el('span', {class: 'ospl-muted'}, [icon('fa-spinner fa-pulse'), el('span', {text: ' Testing...'})]));
                L.api.post(url('test_user'), {server: form.payload(), username: user.value, password: pass.value}).then(function (res) {
                    const groups = (res.data && res.data.groups) || [];
                    show(res, res.data && res.data.result === 'ok' ? el('div', {}, [
                        el('div', {class: 'ospl-muted', text: groups.length ? (type === 'ldap' ? 'Groups (memberOf):' : 'Groups (Class):') : 'The server returned no groups.'}),
                        groups.length ? el('ul', {}, groups.map((g) => el('li', {text: g}))) : null
                    ]) : null);
                });
            }}}, [icon('fa-user'), el('span', {text: ' Test User Credentials'})]);
            return el('div', {class: 'ua-tests'}, [
                el('div', {class: 'ua-test-row'}, [connect]),
                el('div', {class: 'ua-test-row'}, [user, pass, cred]),
                out
            ]);
        };
    }

    /** per domain controller: state, last event, events/min, last error (refreshed while the editor is open) */
    function logonStatusBox(isNew, rtUuid) {
        return function () {
            const box = el('div', {class: 'ua-logon-status'});
            if (isNew) {
                box.appendChild(el('span', {class: 'ospl-muted', text: 'Shown after saving.'}));
                return box;
            }
            const paint = function (rows, checks) {
                util.clear(box);
                if (!rows.length) {
                    box.appendChild(el('span', {class: 'ospl-muted', text: 'Not read yet: save with detection on.'}));
                    return;
                }
                /* the last error gets its own full-width row under its domain controller (a narrow column would
                   wrap it word by word) */
                box.appendChild(el('table', {class: 'table table-condensed ua-logon-table'}, [
                    el('thead', {}, el('tr', {}, ['Server', 'Connection', 'Status', 'Last event', 'Events/min']
                        .map((t) => el('th', {text: t})))),
                    el('tbody', {}, [].concat.apply([], rows.map(function (r) {
                        const st = DC_STATE[r.state] || DC_STATE.pending;
                        /* HTTP with NTLM: encrypted, but the domain controller is not authenticated */
                        const weak = r.protocol === 'http' && r.auth !== 'kerberos';
                        const tr = [el('tr', {class: r.error ? 'ua-logon-haserror' : ''}, [
                            el('td', {}, [el('span', {text: r.host}), r.kind === 'member' ? el('span', {class: 'ospl-muted', text: ' (member server)'}) : null]),
                            el('td', {title: weak ? 'Encrypted by NTLM; the domain controller is not verified' : ''},
                                [el('span', {text: (r.protocol === 'http' ? 'HTTP ' : 'HTTPS ') + r.port + ' · ' + (AUTH[r.auth] || 'NTLM')}),
                                    weak ? ' ' : null, weak ? icon('fa-info-circle ospl-muted') : null]),
                            el('td', {}, [icon(st[0]), el('span', {text: ' ' + (r.state === 'shared' && r.read_by ? 'Read by ' + r.read_by : st[1])})]),
                            el('td', {text: ago(r.last_event)}),
                            el('td', {text: String(r.events_per_min || 0)})
                        ])];
                        if (r.error) {
                            tr.push(el('tr', {class: 'ua-logon-error'}, el('td', {colspan: 5}, el('span', {
                                class: r.state === 'error' ? 'text-danger' : 'ospl-muted',
                                text: 'Last error (' + ago(r.error_time) + '): ' + r.error}))));
                        }
                        return tr;
                    })))
                ]));
                /* workstation check: counters since the collector started, the last host that could not be asked */
                if (checks) {
                    const parts = ['Workstation check: ' + (checks.checks || 0) + ' checks', (checks.verified || 0) + ' verified',
                        (checks.unverified || 0) + ' unverified', (checks.corrected || 0) + ' corrected', (checks.removed || 0) + ' removed'];
                    box.appendChild(el('div', {class: 'ospl-muted', text: parts.join(', ') + (checks.last_check ? ' (last ' + ago(checks.last_check) + ')' : '')}));
                    if (checks.error) {
                        box.appendChild(el('div', {class: 'text-warning', text: 'Last host not verified (' + ago(checks.error_time) + '): ' + checks.error}));
                    }
                }
            };
            const load = () => L.api.get(API + 'logon_status/' + encodeURIComponent(rtUuid)).then((res) => paint((res.ok && res.data.servers) || [], res.ok ? res.data.checks : null));
            load();
            const timer = window.setInterval(function () {
                if (!document.body.contains(box)) {
                    window.clearInterval(timer);
                } else if (!document.hidden) {
                    load();
                }
            }, 15000);
            return box;
        };
    }

    /** Test: WinRM logon and Security log read of every domain controller, with the values of the editor */
    function logonTestBox(isNew, rtUuid) {
        return function (fs) {
            const form = fs.context.form;
            const out = el('div', {class: 'ua-test-result'});
            const btn = el('button', {type: 'button', class: 'btn btn-default', on: {click: function () {
                util.clear(out);
                out.appendChild(el('span', {class: 'ospl-muted'}, [icon('fa-spinner fa-pulse'), el('span', {text: ' Testing...'})]));
                L.api.post(API + 'test_logon' + (isNew ? '' : '/' + encodeURIComponent(rtUuid)), {server: form.payload()}).then(function (res) {
                    util.clear(out);
                    const ok = res.ok && res.data.result === 'ok';
                    out.appendChild(UA.alert(ok ? 'alert-success' : 'alert-danger', ok ? 'fa-check-circle' : 'fa-times-circle',
                        (res.data && res.data.message) || 'No answer.'));
                    ((res.data && res.data.servers) || []).forEach(function (dc) {
                        out.appendChild(el('div', {class: dc.result === 'ok' ? '' : 'text-danger'}, [
                            icon(dc.result === 'ok' ? 'fa-check text-success' : 'fa-times'),
                            el('span', {text: ' ' + dc.host + ': ' + dc.message})
                        ]));
                        if ((dc.sample || []).length) {
                            out.appendChild(el('div', {class: 'ospl-muted', text: dc.kind === 'member' ? 'Recent sessions (before the ignore lists):' : 'Recent logon events (before the ignore lists):'}));
                            out.appendChild(el('ul', {}, dc.sample.map((x) => el('li', {text: x.time.replace('T', ' ').slice(0, 19) + '  ' + x.event + '  ' + x.user + '  ' + x.ip}))));
                        }
                    });
                });
            }}}, [icon('fa-plug'), el('span', {text: ' Test domain controllers and member servers'})]);
            return el('div', {class: 'ua-tests'}, [el('div', {class: 'ua-test-row'}, [btn]), out]);
        };
    }

    /** section "Logged-on user detection" of Windows Active Directory servers */
    function logonFields(rec, meta, isNew, rtUuid) {
        const ad = {field: 'preset', is: ['ad']};
        const on = [ad, {field: 'logon_enabled', is: ['1']}];
        const separate = on.concat([{field: 'logon_credentials', is: ['separate']}]);
        const https = on.concat([{field: 'logon_protocol', is: ['https']}]);
        const kerberos = on.concat([{field: 'logon_auth', is: ['kerberos']}]);
        const listOf = (v) => (Array.isArray(v) ? v : String(v || '').split('\n')).map((x) => x.trim()).filter((x) => x !== '');
        /* Kerberos and a domain controller given by address (or none: the Server IP/Name of the LDAP server) */
        const kerberosByAddress = function (values) {
            if (values.preset !== 'ad' || values.logon_enabled !== '1' || values.logon_auth !== 'kerberos') {
                return false;
            }
            const dcs = listOf(values.logon_dcs);
            return (dcs.length ? dcs : listOf(values.host)).some(isAddress);
        };
        const portHint = (proto) => (proto === 'http' ? '5985' : '5986');
        const fields = [
            {id: 'logon_enabled', type: 'switch', label: 'Detect logged-on users', visibleWhen: ad,
                help: 'Identifies users from the Windows logon events on the domain controllers, so policies with users or user groups match their computers without a sign-in. No software is needed on Windows: the firewall reads the events over WinRM. A user signed in on a domain controller itself (console, remote desktop to the DC) is mapped to that domain controller\'s own addresses.'},
            {id: 'logon_dcs', type: 'multitext', separator: '\n', label: 'Domain controllers to read', visibleWhen: on,
                hint: rec.host || 'dc1.example.com', addLabel: 'Add domain controller',
                help: 'Every domain controller that authenticates users, one per row: each one logs only the logons it handled. Empty: this server (Server IP/Name). With certificate verification use the names in their certificates (FQDN).',
                validateItem: (v) => (/^[A-Za-z0-9._:-]{1,253}$/.test(v) ? '' : 'Enter a host name or address.')},
            {id: 'logon_credentials', type: 'toggle', label: 'Account for reading events', visibleWhen: on, options: [
                {value: 'separate', label: 'Separate account'}, {value: 'bind', label: 'Use the bind account'}
            ], help: 'Recommended: a separate account that is only a member of "Event Log Readers" and "Remote Management Users". The bind account also works if it has these memberships.'},
            {id: 'logon_username', type: 'text', label: 'Username', visibleWhen: separate, hint: 'EXAMPLE\\svc-fw-events',
                help: 'DOMAIN\\name or name@domain. No administrator rights needed.'},
            {id: 'logon_password', type: 'text', inputType: 'password', label: 'Password', visibleWhen: separate,
                hint: rec.logon_has_password === '1' ? 'unchanged when empty' : ''},
            {id: 'logon_auth', type: 'toggle', label: 'Authentication', visibleWhen: on, options: [
                {value: 'kerberos', label: 'Kerberos'}, {value: 'ntlm', label: 'NTLM'}
            ], help: 'Kerberos (recommended): the account gets a ticket from the domain controllers with its password and both sides prove their identity, also over HTTP. ' +
                'Needs the domain controllers by name (FQDN), TCP/UDP 88 to them and clocks within 5 minutes (use NTP). The firewall does not join the domain and needs no keytab. ' +
                'NTLM works with addresses too, but does not authenticate the domain controller.'},
            {id: 'logon_ipwarn', type: 'static', label: ' ', visibleWhen: kerberosByAddress,
                render: () => UA.alert('alert-warning', 'fa-exclamation-triangle',
                    'Kerberos needs the domain controllers\' names (FQDN, e.g. dc1.example.com): an IP address has no service principal and the logon fails.')},
            {id: 'logon_ntlm_fallback', type: 'switch', label: 'Fall back to NTLM', visibleWhen: kerberos,
                help: 'Use NTLM when no Kerberos logon is possible (KDC unreachable, clock skew, no service principal). Off: such errors are shown instead. A wrong password never falls back.'},
            {id: 'logon_protocol', type: 'toggle', label: 'Protocol', visibleWhen: on, options: [
                {value: 'https', label: 'HTTPS'}, {value: 'http', label: 'HTTP'}
            ], help: 'WinRM over HTTPS (recommended) encrypts the connection and verifies the domain controller by its certificate. ' +
                'WinRM over HTTP needs no certificate: every message (logon and events) is still encrypted by Kerberos or NTLM. ' +
                'With Kerberos the domain controller proves its identity; with NTLM nothing proves that the answering host is the real domain controller.',
            onChange: function (value, fs) {
                const port = fs.widgets.logon_port;
                if (port && port.node) {
                    port.node.placeholder = portHint(value);
                }
            }},
            {id: 'logon_httpwarn', type: 'static', label: ' ', visibleWhen: on.concat([{field: 'logon_protocol', is: ['http']}, {field: 'logon_auth', is: ['ntlm']}]),
                render: () => UA.alert('alert-warning', 'fa-exclamation-triangle',
                    'HTTP with NTLM does not verify the domain controller\'s identity. The messages are encrypted by NTLM, but prefer Kerberos or HTTPS.')},
            {id: 'logon_port', type: 'number', label: 'Port', visibleWhen: on, hint: portHint(rec.logon_protocol),
                help: 'WinRM port of the domain controllers. Empty: 5986 for HTTPS, 5985 for HTTP.'},
            {id: 'logon_verify', type: 'switch', label: 'Verify HTTPS certificate', visibleWhen: https,
                help: 'The WinRM certificate of every domain controller must be signed by the trusted CA and name the host.'},
            {id: 'logon_verifywarn', type: 'static', label: ' ', visibleWhen: https.concat([{field: 'logon_verify', is: ['0']}]),
                render: () => UA.alert('alert-warning', 'fa-exclamation-triangle',
                    'The certificates are not verified: anybody between the firewall and a domain controller can impersonate it. Use only for tests.')},
            {id: 'logon_caref', type: 'select', label: 'Certificate', advanced: true, visibleWhen: https.concat([{field: 'logon_verify', is: ['1']}]),
                options: () => [{value: '', label: 'Same as the LDAP connection'}].concat(meta.cas || []),
                help: 'CA that signed the domain controllers\' WinRM certificates (System > Trust > Authorities). Default: the certificate of the LDAP connection, else the system trust store.'},
            {id: 'logon_poll_interval', type: 'number', label: 'Poll interval (seconds)', visibleWhen: on,
                help: 'Time between two reads of a domain controller.'},
            {id: 'logon_idle_timeout', type: 'number', label: 'Idle timeout (minutes)', visibleWhen: on,
                help: 'A user stays mapped to an address until no logon activity was seen for this long (480: 8 hours). A logon of another user on the address replaces the mapping earlier.'},
            {id: 'logon_logon_history', type: 'number', label: 'Logon history (hours)', advanced: true, visibleWhen: on,
                help: 'Hours of past events read when a domain controller is read for the first time (0: only new logons).'},
            {id: 'logon_ignore_users', type: 'multitext', separator: '\n', label: 'Ignored accounts', visibleWhen: on,
                hint: 'svc-.*', addLabel: 'Add pattern',
                help: 'Accounts never mapped: one regular expression per row, the whole name must match (case insensitive). Default: computer accounts (…$), anonymous and system logons, svc-* service accounts. The reading account itself is always ignored.',
                validateItem: function (v) {
                    try {
                        new RegExp('^(?:' + v + ')$', 'i');
                        return '';
                    } catch (e) {
                        return 'Not a valid regular expression.';
                    }
                }},
            {id: 'logon_ignore_addresses', type: 'multitext', separator: '\n', ip: 'network', label: 'Ignored addresses', visibleWhen: on,
                hint: '10.0.5.0/24', addLabel: 'Add network',
                help: 'Source addresses never mapped, besides the firewall\'s own addresses.'},
            {id: 'logon_multiuser_hosts', type: 'multitext', separator: '\n', label: 'Multi-user hosts', visibleWhen: on,
                hint: '10.0.6.20 or an address object', addLabel: 'Add host',
                help: 'Terminal servers and other hosts where several users are logged on at once, one network or address object per row: never mapped to one user (shown as "(multiple users)"), so policies with users do not match them.'},
            {id: 'logon_member_servers', type: 'multitext', separator: '\n', label: 'Member servers', visibleWhen: on,
                hint: 'ts1.example.com, 10.0.6.20 or an address object', addLabel: 'Add server',
                help: 'Servers people sign in to with remote desktop or at the console (terminal servers, jump hosts), one host name, address or address object per row. The firewall reads their own Security log like a domain controller\'s (the account needs the same two group memberships there): one user signed in maps that user to the server\'s addresses, several users at once "(multiple users)", nobody removes the mapping. Their remote desktop logons are not in the domain controllers\' logs.',
                validateItem: (v) => (/^[A-Za-z0-9._:-]{1,253}$/.test(v) ? '' : 'Enter a host name, address or address object.')},
            {id: 'logon_workstation_check', type: 'switch', label: 'Workstation check', visibleWhen: on,
                help: 'Before a user is mapped to a computer\'s address from the domain controllers\' events, the firewall asks that computer who is signed in (it reads the computer\'s own Security log over WinRM, same account and connection settings), and again every check interval. ' +
                    'A user who only typed credentials there (e.g. into a remote desktop prompt) is not mapped: the address keeps the user signed in at the computer. Needs WinRM on the computers and the account in "Event Log Readers" and "Remote Management Users" there (e.g. by group policy).'},
            {id: 'logon_check_interval', type: 'number', label: 'Check interval (minutes)', visibleWhen: on.concat([{field: 'logon_workstation_check', is: ['1']}]),
                help: 'How often a mapped computer is asked again (1 to 120 minutes).'},
            {id: 'logon_unverified', type: 'toggle', label: 'Unverified mappings', visibleWhen: on.concat([{field: 'logon_workstation_check', is: ['1']}]), options: [
                {value: 'keep', label: 'Keep'}, {value: 'drop', label: 'Drop'}
            ], help: 'Computers that cannot be asked (no WinRM, missing rights, not Windows): Keep maps the user as before, marked "unverified" in the Firewall User Monitor with the reason; Drop does not map them.'},
            {id: 'logon_status', type: 'static', label: 'Server status', visibleWhen: on, render: logonStatusBox(isNew, rtUuid)}
        ];
        if (!OSP.isReadOnly()) {
            fields.push({id: 'logon_test', type: 'static', label: ' ', visibleWhen: on, render: logonTestBox(isNew, rtUuid)});
        }
        return fields;
    }

    function editor(type, rt) {
        const isNew = rt.mode !== 'edit';
        const page = '/ui/policy_user/' + type;
        L.api.get(API + 'get_' + type + '/' + (isNew ? '' : encodeURIComponent(rt.uuid))).then(function (res) {
            const rec = (res.ok && res.data.server) || {};
            const meta = (res.ok && res.data.meta) || {super: true};
            const adminWarn = rec.admin_login === '1' ? {id: 'adminwarn', type: 'static', label: ' ', render: () => UA.alert('alert-warning', 'fa-user-secret',
                meta.super ? 'This server is used for the administrator login (System > Settings): changes affect GUI / SSH logins.'
                    : 'This server is used for the administrator login: only super_admin can change it.')} : null;
            const ldapFields = [
                {id: 'name', type: 'text', label: 'Name', required: true, maxlength: 64},
                adminWarn,
                {id: 'preset', type: 'toggle', label: 'Server type', options: [
                    {value: 'ad', label: 'Windows Active Directory'}, {value: 'generic', label: 'Generic LDAP'}
                ], help: 'Fills the attribute fields with the usual values of the directory (sAMAccountName / memberOf for Active Directory, uid / memberOf for OpenLDAP); they stay editable.',
                onChange: (v, fs) => Object.entries(PRESETS[v] || {}).forEach(([k, val]) => fs.set(k, val))},
                {id: 'host', type: 'text', label: 'Server IP/Name', required: true,
                    help: 'With certificate verification use the name in the server certificate (e.g. the DC\'s FQDN), not its IP address.'},
                {id: 'ldap_port', type: 'text', label: 'Server Port', hint: '389'},
                {id: 'ldap_attr_user', type: 'text', label: 'Common Name Identifier', hint: 'cn',
                    help: 'Attribute holding the login name: cn, uid (OpenLDAP) or sAMAccountName (Active Directory).'},
                {id: 'ldap_basedn', type: 'text', label: 'Distinguished Name', required: true, hint: 'dc=example,dc=com',
                    help: 'Base of the user search. Test Connectivity lists the containers of the directory to pick from (Browse).'},
                {id: 'bind', type: 'toggle', label: 'Bind Type', options: [
                    {value: 'anonymous', label: 'Anonymous'}, {value: 'regular', label: 'Regular'}
                ], help: 'Regular: search the user with a bind account (required by Active Directory), then bind as the user.'},
                {id: 'ldap_binddn', type: 'text', label: 'Username (bind DN)', visibleWhen: {field: 'bind', is: ['regular']},
                    hint: 'cn=reader,dc=example,dc=com'},
                {id: 'ldap_bindpw', type: 'text', inputType: 'password', label: 'Password', visibleWhen: {field: 'bind', is: ['regular']},
                    hint: rec.has_bindpw === '1' ? 'unchanged when empty' : ''},
                {id: 'secure', type: 'toggle', label: 'Secure Connection', options: [
                    {value: 'off', label: 'Off'}, {value: 'starttls', label: 'STARTTLS'}, {value: 'ldaps', label: 'LDAPS'}
                ], help: 'STARTTLS (port 389) or LDAPS (port 636). Active Directory requires LDAP signing or TLS for binds.',
                onChange: function (v, fs) {
                    const port = fs.get('ldap_port');
                    if (!port || Object.values(PORTS).includes(port)) {
                        fs.set('ldap_port', PORTS[v] || '389');
                    }
                }},
                {id: 'ldap_tls_verify', type: 'switch', label: 'Verify server certificate', visibleWhen: {field: 'secure', is: ['starttls', 'ldaps']},
                    help: 'Server identity check: the certificate must be signed by the trusted CA and name the server. Off: encrypted, but without validation.'},
                {id: 'tlsverifywarn', type: 'static', label: ' ', visibleWhen: [{field: 'secure', is: ['starttls', 'ldaps']}, {field: 'ldap_tls_verify', is: ['0']}],
                    render: () => UA.alert('alert-warning', 'fa-exclamation-triangle',
                        'The server certificate is not verified: anybody between the firewall and the server can impersonate it and read the bind and user passwords. Use only for tests.')},
                {id: 'ldap_caref', type: 'select', label: 'Certificate', visibleWhen: [{field: 'secure', is: ['starttls', 'ldaps']}, {field: 'ldap_tls_verify', is: ['1']}],
                    options: () => [{value: '', label: 'System trust store (all trusted CAs)'}].concat(meta.cas || []),
                    help: 'CA trusted for this server (System > Trust > Authorities). Default: the system trust store.'},
                {id: 'ldap_scope', type: 'toggle', label: 'Search scope', advanced: true, options: [
                    {value: 'subtree', label: 'Entire subtree'}, {value: 'one', label: 'One level'}
                ]},
                {id: 'ldap_authcn', type: 'text', label: 'Search containers', advanced: true,
                    help: 'Containers searched for users, separated by ; (empty: the distinguished name).'},
                {id: 'ldap_extended_query', type: 'text', label: 'Extended query', advanced: true, hint: '&(objectClass=person)'},
                {id: 'ldap_attr_memberof', type: 'text', label: 'Group membership attribute', advanced: true, hint: 'memberOf'},
                {id: 'tests', type: 'static', label: ' ', render: testBox('ldap', isNew, rt.uuid)}
            ];
            const radiusFields = [
                {id: 'name', type: 'text', label: 'Name', required: true, maxlength: 64},
                adminWarn,
                {id: 'method', type: 'toggle', label: 'Authentication method', options: [
                    {value: 'default', label: 'Default'}, {value: 'specify', label: 'Specify'}
                ], help: 'Default: PAP. MS-CHAPv2 works with servers that only accept it.'},
                {id: 'radius_protocol', type: 'toggle', label: 'Protocol', visibleWhen: {field: 'method', is: ['specify']}, options: [
                    {value: 'PAP', label: 'PAP'}, {value: 'MSCHAPv2', label: 'MS-CHAPv2'}
                ]},
                {id: 'radius_nasipaddress', type: 'text', label: 'NAS IP', hint: 'source address of the requests (optional)'},
                {id: 'radius_timeout', type: 'number', label: 'Timeout (seconds)', advanced: true},
                {id: 'accounting', type: 'switch', label: 'Accounting', advanced: true,
                    help: 'Send accounting requests (used by stock services such as the captive portal).'},
                {id: 'radius_acct_port', type: 'text', label: 'Accounting port', advanced: true, visibleWhen: {field: 'accounting', is: ['1']}}
            ];
            const radiusServer = [
                {id: 'host', type: 'text', label: 'IP/Name', required: true},
                {id: 'radius_secret', type: 'text', inputType: 'password', label: 'Secret', required: rec.has_secret !== '1',
                    hint: rec.has_secret === '1' ? 'unchanged when empty' : ''},
                {id: 'radius_auth_port', type: 'text', label: 'Port', hint: '1812'},
                {id: 'tests', type: 'static', label: ' ', render: testBox('radius', isNew, rt.uuid)}
            ];
            /* the GUI API answers are HTML escaped by the framework: OSP.Form decodes the record once on load
               (OSPolicy.util.decodeResponse), the fields get the stored text */
            const sections = type === 'ldap'
                ? [{id: 'main', fields: ldapFields.filter(Boolean)},
                    {id: 'logon', title: 'Logged-on user detection', fields: logonFields(rec, meta, isNew, rt.uuid)}]
                : [{id: 'main', fields: radiusFields.filter(Boolean)}, {id: 'primary', title: 'Primary Server', fields: radiusServer}];
            const form = new OSP.Form('#ua_editor', {
                modelKey: 'server',
                getUrl: API + 'get_' + type + '/',
                addUrl: API + 'add_' + type,
                setUrl: API + 'set/',
                uuid: isNew ? '' : rt.uuid,
                returnUrl: page,
                readOnly: (rec.admin_login === '1' && !meta.super) || OSP.isReadOnly(),
                advancedDefaults: false,
                title: (f) => (f.isNew ? 'New ' : 'Edit ') + (type === 'ldap' ? 'LDAP Server' : 'RADIUS Server'),
                sections: sections,
                beforeSave: function (record) {
                    ['tests', 'adminwarn', 'tlsverifywarn', 'logon_status', 'logon_test', 'logon_verifywarn', 'logon_httpwarn', 'logon_ipwarn'].forEach((k) => { delete record[k]; });
                    if (record.preset !== 'ad') {
                        /* detection is for Windows Active Directory only: other servers keep no settings */
                        Object.keys(record).filter((k) => k.indexOf('logon_') === 0).forEach((k) => { delete record[k]; });
                    }
                    return record;
                },
                aside: (frm, node) => UA.aside(frm, node, (f) => (f.isNew ? API + 'add_' + type : API + 'set/' + f.uuid),
                    type === 'ldap' ? [
                        'An LDAP server is defined once and used wherever users are checked: firewall user groups (remote groups), remote users, the administrator login (System > Settings), VPN and captive portal.',
                        'Group membership comes from the memberOf attribute of the user (group DN). A user group admits the server as a whole or only members of named groups.',
                        'Windows Active Directory: "Detect logged-on users" reads the logon events of the domain controllers and identifies users on their computers, nothing is installed on Windows. Their groups come from this server.'
                    ] : [
                        'A RADIUS server is defined once and used wherever users are checked: firewall user groups (remote groups), remote users, the administrator login (System > Settings), VPN and captive portal.',
                        'Group membership comes from the Class attribute of the Access-Accept. Test Connectivity sends a request for an unknown user: an answer proves that the server is reachable and the secret matches.'
                    ], [
                        {href: '/ui/policy_user/groups', icon: 'fa-users', text: 'User Groups'},
                        {href: '/ui/policy_user/monitor', icon: 'fa-eye', text: 'Firewall User Monitor'},
                        {href: '/ui/policy/system_settings', icon: 'fa-cogs', text: 'System > Settings (administrator login)'}
                    ])
            });
            form.load();
        });
    }

    UA.pages.ldap = (rt) => (rt.mode === 'list' ? list('ldap') : editor('ldap', rt));
    UA.pages.radius = (rt) => (rt.mode === 'list' ? list('radius') : editor('radius', rt));
})(window);
