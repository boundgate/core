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
 * VPN > OpenVPN (views/OPNsense/PolicyOvpn/page.volt): tabs Instances / Client Overrides (#instances, #overrides; like
 * VPN > WireGuard), full page editors (#new-instance, #edit-instance=<uuid>, #new-override, #edit-override=<uuid>);
 * Dashboard > OpenVPN Monitor (/ui/policy_ovpn/monitor, same view without tabs). Engine: stock OpenVPN, one managed
 * stock instance and one assigned interface per instance (library PolicyOvpn\Apply).
 * APIs: /api/policy_ovpn/instances|overrides|monitor/.
 *
 *   OSPolicy.Ovpn.start(tabs, standalone)    tabs the administrator may use (['instances', 'overrides']);
 *                                            standalone 'monitor' for the Dashboard page
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_ovpn/';
    const PAGE = '/ui/policy_ovpn';

    const V = OSP.Ovpn = {pages: {}};
    let tabs = [];
    const built = {};
    let options = null;

    const ROLE = {server: 'Server', client: 'Client'};
    const TYPE = {remote_access: 'Remote access', site_to_site: 'Site to site', provider: 'VPN provider (WAN)'};
    const DEVICE = {tun: 'TUN', tap: 'TAP'};

    function loadOptions() {
        if (!options) {
            options = L.api.get(API + 'instances/options').then((res) => (res.ok && res.data) || {});
        }
        return options;
    }

    V.start = function (allowed, standalone) {
        O.page('#ovpn_page');
        if (standalone === 'monitor') {
            document.getElementById('ovpn_monitor').hidden = false;
            V.pages.monitor();
            return;
        }
        if (window.location.hash === '#monitor') {
            window.location.replace(PAGE + '/monitor');
            return;
        }
        tabs = Array.isArray(allowed) && allowed.length ? allowed : ['instances'];
        const route = O.watchRoute((hash) => showTab(hash));
        if (route.mode === 'list') {
            showTab(route.hash);
        } else {
            document.getElementById('ovpn_tabs').hidden = true;
            document.getElementById('ovpn_editor').hidden = false;
            O.formUi();
            (route.kind === 'override' ? overrideEditor : instanceEditor)(route);
        }
    };

    function showTab(hash) {
        const legacy = {settings: 'instances'};
        hash = legacy[hash] || hash;
        if (String(hash || '') === 'monitor') {
            window.location.replace(PAGE + '/monitor');
            return;
        }
        const tab = tabs.indexOf(String(hash || '')) !== -1 ? String(hash) : tabs[0];
        ['instances', 'overrides'].forEach((k) => {
            document.getElementById('ovpn_' + k).hidden = k !== tab;
        });
        document.querySelectorAll('#ovpn_tabs li').forEach((li) => {
            const a = li.querySelector('a');
            li.classList.toggle('active', !!a && a.getAttribute('data-ovpn-tab') === tab);
        });
        if (!built[tab]) {
            built[tab] = V.pages[tab]() || {};
        } else if (built[tab].reload) {
            built[tab].reload();
        }
    }

    function aside(frm, node, apiUrl, help, links) {
        return O.infoAside(frm, node, {
            apiUrl: apiUrl,
            blocks: [el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: 'How it works'})]
                .concat(help.map((p) => (typeof p === 'string' ? el('p', {text: p}) : p))))],
            links: links || []
        });
    }

    function duration(s) {
        s = Math.max(0, Math.floor(s || 0));
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        if (d) {
            return d + 'd ' + h + 'h';
        }
        if (h) {
            return h + 'h ' + String(m).padStart(2, '0') + 'm';
        }
        return m + 'm ' + String(s % 60).padStart(2, '0') + 's';
    }

    function bytes(n) {
        n = Number(n || 0);
        const units = ['B', 'kB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1000 && i < units.length - 1) {
            n /= 1000;
            i++;
        }
        return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
    }

    function toast(text, kind) {
        if (OSP.AutoApply && OSP.AutoApply.toast) {
            OSP.AutoApply.toast(text, kind);
        }
    }

    /* client configuration (.ovpn) of a remote access server */
    function download(uuid) {
        L.api.get(API + 'instances/download/' + encodeURIComponent(uuid)).then(function (res) {
            const data = res.ok ? res.data : null;
            if (!data || data.result !== 'ok') {
                BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: 'Client configuration',
                    message: (data && data.message) || 'The client configuration could not be created.'});
                return;
            }
            const raw = window.atob(data.content);
            const buf = new Uint8Array(raw.length);
            for (let i = 0; i < raw.length; i++) {
                buf[i] = raw.charCodeAt(i);
            }
            const link = el('a', {href: URL.createObjectURL(new Blob([buf], {type: 'application/x-openvpn-profile'})),
                download: data.filename});
            document.body.appendChild(link);
            link.click();
            window.setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
            if (data.notes) {
                BootstrapDialog.alert({type: BootstrapDialog.TYPE_INFO, title: 'Client configuration', message: data.notes});
            }
        });
    }

    function kindText(r) {
        return ROLE[r.role] + ' · ' + (TYPE[r.type] || r.type) + (r.auth_method === 'sso' && r.type === 'remote_access' ? ' (SSO)' : '') + ' · ' + DEVICE[r.device];
    }

    function networksPicker(P, extra) {
        return Object.assign({type: 'picker', picker: {
            sources: [P.addresses({exclude: (row) => ['host', 'network'].indexOf(String(row.type)) === -1})]
        }}, extra);
    }

    /* ------------------------------------------------------------------------------------ */
    /* Instances                                                                            */
    /* ------------------------------------------------------------------------------------ */

    /* import of a VPN provider's .ovpn: creates a disabled "VPN provider (WAN)" client instance, then its editor */
    function importProfile() {
        loadOptions().then(function (opt) {
            const name = el('input', {type: 'text', class: 'form-control', maxlength: 16, placeholder: 'provider1'});
            const ifSel = el('select', {class: 'form-control'}, (opt.interfaces || []).map((r) => el('option', {value: r.value, text: r.label})));
            ifSel.value = (opt.interfaces || []).some((r) => r.value === 'wan') ? 'wan' : ((opt.interfaces || [])[0] || {}).value || '';
            const text = el('textarea', {class: 'form-control', rows: 8, placeholder: 'client\ndev tun\nremote vpn.example.com 1194 udp\n<ca>...</ca>', style: {fontFamily: 'monospace'}});
            const file = el('input', {type: 'file', accept: '.ovpn,.conf,text/plain', on: {change: function () {
                const f = file.files && file.files[0];
                if (f) {
                    f.text().then((t) => { text.value = t; });
                    if (!name.value) {
                        name.value = f.name.replace(/\.[^.]*$/, '').replace(/[^A-Za-z0-9_-]/g, '_').replace(/^[^A-Za-z]+/, '').slice(0, 16);
                    }
                }
            }}});
            const msg = el('div', {class: 'text-danger', style: {marginTop: '0.5em'}});
            const body = el('div', {}, [
                el('p', {text: 'The profile of your VPN provider (.ovpn with the certificates inline). The firewall connects to the provider and uses the tunnel like a WAN: routes and redirect-gateway pushed by the provider are ignored, management and the default route stay where they are. Enter the account\'s user name and password in the instance afterwards, then enable it.'}),
                el('label', {text: 'Name'}), name,
                el('label', {text: 'Outgoing interface', style: {marginTop: '0.5em'}}), ifSel,
                el('label', {text: 'Profile', style: {marginTop: '0.5em'}}), file, text, msg
            ]);
            BootstrapDialog.show({
                title: 'Import VPN provider profile',
                message: () => $(body),
                buttons: [
                    {label: 'Cancel', action: (d) => d.close()},
                    {label: 'Import', cssClass: 'btn-primary', action: function (d) {
                        L.api.post(API + 'instances/import', {name: name.value.trim(), profile: text.value, interface: ifSel.value}).then(function (res) {
                            const data = res.ok ? res.data : null;
                            if (data && data.result === 'ok') {
                                d.close();
                                if ((data.warnings || []).length) {
                                    sessionStorage.setItem('ospolicy.ovpn.importwarn', data.warnings.join(' '));
                                }
                                O.go('edit', 'instance', data.uuid);
                            } else {
                                msg.textContent = (data && data.message) || 'The profile could not be imported.';
                            }
                        });
                    }}
                ]
            });
        });
    }

    V.pages.instances = function () {
        let names = {};
        const lst = new O.List('#ovpn_instances', {
            id: 'policy_ovpn_instances',
            load: () => Promise.all([O.interfaceNames(), L.api.get(API + 'instances/search_instance')]).then(function (res) {
                names = res[0] || {};
                return (res[1].ok && res[1].data.rows) || [];
            }),
            columns: [
                {id: 'name', title: 'Name', minWidth: 140, grow: 0.8, fixed: true, text: (r) => r.name,
                    render: (r) => el('span', {class: r.enabled === '1' ? '' : 'ospl-muted'},
                        [O.nameCell(r.name, r.role === 'client' ? 'fa-plug' : 'fa-shield', r.description || ''),
                            r.enabled === '1' ? null : el('span', {text: ' (disabled)'}),
                            r.policies === 0 ? el('span', {class: 'text-warning', title: 'No firewall policy uses this interface yet: every user is refused.'},
                                [el('span', {text: ' '}), icon('fa-exclamation-triangle')]) : null])},
                {id: 'kind', title: 'Role / Type', minWidth: 190, grow: 1, priority: 1, text: kindText},
                {id: 'listen', title: 'Listen on / Server', minWidth: 170, grow: 1, priority: 1,
                    text: (r) => (r.role === 'server' ? r.interfaces.map((k) => O.ifLabel(names, k, k)).join(', ') + ' · ' +
                        r.protocol.toUpperCase() + ' ' + r.port : r.remote)},
                {id: 'tunnel', title: 'Tunnel Network', minWidth: 150, grow: 1, priority: 2,
                    render: (r) => O.lines([r.device === 'tap' ? (r.tap_address || 'bridged') : r.pool4, r.device === 'tap' ? '' : r.pool6]
                        .filter(Boolean)),
                    text: (r) => [r.pool4, r.pool6, r.tap_address].filter(Boolean).join(', ')},
                {id: 'iface', title: 'Interface', minWidth: 130, grow: 0.7, priority: 2,
                    text: (r) => (r.device_name ? r.name + ' (' + r.device_name + ')' : '–')},
                {id: 'description', title: 'Description', minWidth: 120, grow: 1, priority: 4, visible: false, text: (r) => r.description || ''}
            ],
            views: [
                {id: 'flat', label: 'List'},
                {id: 'role', label: 'By role', groupBy: (r) => r.role, groupLabel: (k) => ROLE[k] || k}
            ],
            defaultView: 'flat',
            primaryColumn: 'name',
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', 'instance'),
                edit: (row) => O.go('edit', 'instance', row.uuid),
                remove: (rows) => rows.reduce((p, row) => p.then(() => L.api.post(API + 'instances/del_instance/' + encodeURIComponent(row.uuid))
                    .then(function (res) {
                        if (res.ok && res.data && res.data.result === 'failed') {
                            BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: 'OpenVPN', message: res.data.message || 'Not deleted.'});
                        }
                    })), Promise.resolve())
            },
            leftTools: [
                {icon: 'fa-upload', label: 'Import Provider Profile', title: 'Import the .ovpn profile of a VPN provider', write: true, area: 'vpn', onClick: importProfile}
            ],
            empty: {text: 'No OpenVPN instances.', createLabel: 'Create New'}
        });
        lst.reload();
        return lst;
    };

    function instanceEditor(rt) {
        const isNew = rt.mode !== 'edit';
        loadOptions().then(function (opt) {
            const P = OSP.Picker.presets;
            const server = (v) => v.role === 'server';
            const ra = (v) => v.role === 'server' && v.type === 'remote_access';
            const client = (v) => v.role === 'client';
            const provider = (v) => v.role === 'client' && v.client_type === 'provider';
            const sso = (v) => ra(v) && v.auth_method === 'sso' && v.device === 'tun';
            const s2s = (v) => (v.role === 'client' && v.client_type !== 'provider') || (v.role === 'server' && v.type === 'site_to_site');
            const rows = (list, type) => (list || []).map((r) => Object.assign({type: type}, r));
            /* default server address: dynamic DNS name or address of the first listen interface that has one */
            const defaultAddress = function (v) {
                const ifs = Array.isArray(v.interfaces) ? v.interfaces : String(v.interfaces || '').split(',');
                const addrs = opt.server_addresses || {};
                const key = ifs.concat(['wan']).find((k) => k && addrs[k]);
                return key ? addrs[key] : '';
            };
            const addressHint = function (f) {
                const w = f.fieldset.widgets.server_address;
                if (w && w.node) {
                    const d = defaultAddress(f.fieldset.values);
                    w.node.placeholder = d ? d + ' (default)' : 'vpn.example.com';
                }
            };
            const form = new OSP.Form('#ovpn_editor', {
                modelKey: 'instance',
                getUrl: API + 'instances/get_instance/',
                addUrl: API + 'instances/add_instance',
                setUrl: API + 'instances/set_instance/',
                uuid: isNew ? '' : rt.uuid,
                clone: rt.mode === 'clone' ? rt.uuid : '',
                returnUrl: PAGE + '#instances',
                title: (f) => (f.isNew ? 'New OpenVPN Instance' : 'Edit OpenVPN Instance'),
                onChange: function (id, value, f) {
                    if (id === 'interfaces') {
                        addressHint(f);
                    }
                    /* new instance: UDP 443 for remote access, else 1194 or the next free port */
                    if (f.isNew && ['role', 'type'].indexOf(id) !== -1 && opt.ports) {
                        const v = f.fieldset.values;
                        const want = v.role === 'server' && v.type === 'remote_access' ? opt.ports.remote_access : opt.ports.other;
                        if ([String(opt.ports.remote_access), String(opt.ports.other)].indexOf(String(v.port)) !== -1) {
                            f.fieldset.set('port', String(want));
                        }
                    }
                },
                beforeSave: function (rec, f) {
                    if (rec.role === 'client') {
                        rec.type = f.fieldset.values.client_type === 'provider' ? 'provider' : 'site_to_site';
                    } else if (rec.type === 'provider') {
                        rec.type = 'remote_access';
                    }
                    return rec;
                },
                onLoaded: function (f) {
                    const warn = sessionStorage.getItem('ospolicy.ovpn.importwarn');
                    if (warn) {
                        sessionStorage.removeItem('ospolicy.ovpn.importwarn');
                        BootstrapDialog.alert({type: BootstrapDialog.TYPE_WARNING, title: 'Profile imported with notes', message: warn});
                    }
                    const v = f.fieldset.values;
                    f.fieldset.set('client_type', v.type === 'provider' ? 'provider' : 'site_to_site', true);
                    if (f.record && f.record.password_set === '1' && f.fieldset.widgets.password && f.fieldset.widgets.password.node) {
                        f.fieldset.widgets.password.node.placeholder = 'Stored, leave empty to keep';
                    }
                    addressHint(f);
                    f.fieldset.updateVisibility();
                    f.initial = f.fieldset.snapshot();
                    f._paintDirty();
                },
                sections: [
                    {id: 'general', fields: [
                        {id: 'enabled', type: 'switch', label: 'Enabled'},
                        {id: 'name', type: 'text', label: 'Name', required: true, maxlength: 16,
                            help: 'Also the name of the instance\'s interface (policies, routes, Network > Interfaces).'},
                        {id: 'role', type: 'toggle', label: 'Role', options: [
                            {value: 'server', label: 'Server', icon: 'fa-shield'}, {value: 'client', label: 'Client', icon: 'fa-plug'}
                        ], help: 'Server: users or peers connect to this firewall. Client: this firewall connects to another OpenVPN server.'},
                        {id: 'type', type: 'toggle', label: 'Type', visibleWhen: server, options: [
                            {value: 'remote_access', label: 'Remote access'}, {value: 'site_to_site', label: 'Site to site'}
                        ], help: 'Remote access: users sign in with user name and password. Site to site: other firewalls / routers connect with a certificate and their networks are routed here.'},
                        {id: 'client_type', type: 'toggle', label: 'Type', local: true, visibleWhen: client, options: [
                            {value: 'site_to_site', label: 'Site to site'}, {value: 'provider', label: 'VPN provider (WAN)'}
                        ], help: 'Site to site: networks behind the server are routed here. VPN provider: the tunnel is used like a WAN: nothing the provider pushes changes the routing table; route traffic into it with policy routes, SD-WAN or static routes (gateway <NAME>_VPNV4) and translate it with the NAT setting of the accepting policy (in Central SNAT mode: a Central SNAT rule). Management and the default route stay where they are.'},
                        {id: 'device', type: 'toggle', label: 'Device', options: [
                            {value: 'tun', label: 'TUN (routed)'}, {value: 'tap', label: 'TAP (layer 2)'}
                        ], help: 'TUN routes IP traffic (recommended). TAP carries Ethernet frames: it can be bridged into a network (Network > Interfaces > Bridge); then clients get their addresses from that network (its DHCP) and no routes are pushed. Only some clients support TAP (not iOS / Android).'},
                        {id: 'description', type: 'text', label: 'Description', maxlength: 255}
                    ]},
                    {id: 'conn', title: 'Connection', fields: [
                        {id: 'interfaces', type: 'picker', label: 'Listen on Interface(s)', picker: {
                            sources: [{id: 'ifs', label: 'Interfaces', icon: 'fa-sitemap', rows: rows(opt.interfaces, 'interface')}]
                        }, help: 'Server: connections are accepted on these interfaces only (Local-In policy rows, answers leave through the same interface). Client: the interface the connection normally leaves through (the routing table decides). The instance\'s interface is listed below the first one in Network > Interfaces.'},
                        {id: 'protocol', type: 'toggle', label: 'Protocol', options: [{value: 'udp', label: 'UDP'}, {value: 'tcp', label: 'TCP'}],
                            help: 'UDP is faster. TCP passes networks that allow only web traffic (e.g. TCP 443 on a WAN).'},
                        {id: 'port', type: 'number', label: 'Port', help: 'Server: port to listen on. Client: port of the server when the entries below have none.'},
                        {id: 'server_address', type: 'text', label: 'Server address', hint: 'vpn.example.com', visibleWhen: server, maxlength: 253,
                            help: 'Host name or IP address the clients connect to: written into the client configuration and the single sign-on redirect URI. Optional; empty: the dynamic DNS name or the address of the first listen interface (else of the WAN).'},
                        {id: 'remote', type: 'multitext', label: 'Remote server', hint: 'vpn.example.com:1194', visibleWhen: (v) => !server(v),
                            help: 'Server to connect to, host or host:port; more rows are tried in order.'},

                        {id: 'server_cert', type: 'select', label: 'Server Certificate', visibleWhen: server,
                            options: () => [{value: '', label: '(select a certificate)'}].concat(opt.certificates || []),
                            help: 'Certificate the server presents (System > Certificates). Site to site peers need a certificate of the same certificate authority.'},
                        {id: 'client_cert', type: 'select', label: 'Client Certificate', visibleWhen: (v) => !server(v),
                            options: () => [{value: '', label: provider(form.fieldset.values) ? '(none: user name and password)' : '(select a certificate)'}].concat(opt.certificates || []),
                            help: 'Certificate this firewall presents to the server; the server\'s certificate must be signed by the same certificate authority.'},
                        {id: 'ca', type: 'select', label: 'Server CA', visibleWhen: client,
                            options: () => [{value: '', label: '(the CA of the client certificate)'}].concat(opt.cas || []),
                            help: 'Certificate authority that signed the server\'s certificate (imported with a provider profile).'},
                        {id: 'username', type: 'text', label: 'User name', visibleWhen: provider, maxlength: 128},
                        {id: 'password', type: 'text', inputType: 'password', label: 'Password', visibleWhen: provider, maxlength: 256,
                            help: 'Of the provider account. Never shown again; empty keeps the stored password.'},
                        {id: 'pull_routes', type: 'switch', label: 'Accept routes from the provider', visibleWhen: provider, advanced: true,
                            help: 'Off (recommended): routes and redirect-gateway pushed by the provider are ignored (route-nopull).'},
                        {id: 'idle_timeout', type: 'number', label: 'Idle logout (seconds)', visibleWhen: ra,
                            help: 'The client ends the tunnel after this time without traffic. 0: never.'},
                        {id: 'require_client_cert', type: 'switch', label: 'Require Client Certificate', visibleWhen: ra, advanced: true,
                            help: 'Users also need a certificate of the server\'s certificate authority.'},
                        {id: 'auth_timeout', type: 'number', label: 'Authentication timeout (seconds)', visibleWhen: ra, advanced: true,
                            help: 'After this time the user has to sign in again (default 28800 = 8 hours).'},
                        {id: 'login_attempt_limit', type: 'number', label: 'Login attempt limit', visibleWhen: ra, advanced: true,
                            help: 'Failed sign-ins in a row from one address before it is blocked. 0: no limit.'},
                        {id: 'login_block_time', type: 'number', label: 'Block duration (seconds)', visibleWhen: ra, advanced: true},
                        {id: 'one_session', type: 'switch', label: 'Limit users to one connection at a time', visibleWhen: ra, advanced: true}
                    ]},
                    {id: 'auth', title: 'Authentication', fields: [
                        {id: 'auth_method', type: 'toggle', label: 'Authentication method', visibleWhen: (v) => ra(v) && v.device === 'tun', options: [
                            {value: 'password', label: 'User name and password'}, {value: 'sso', label: 'Single sign-on (OIDC)'}
                        ], help: 'Single sign-on: the client opens the identity provider\'s sign-in page (Entra ID, Google, Keycloak, Authentik, any OIDC provider). Supported by openvpn-gui 2.6+, Tunnelblick, Viscosity and openvpn3; OpenVPN Connect only partly.'},
                        {id: 'sso_issuer', type: 'text', label: 'Issuer URL', hint: 'https://login.example.com/realms/corp', visibleWhen: sso,
                            help: 'OIDC issuer of the identity provider (its /.well-known/openid-configuration must be reachable from this firewall).'},
                        {id: 'sso_client_id', type: 'text', label: 'Client ID', visibleWhen: sso},
                        {id: 'sso_client_secret', type: 'text', inputType: 'password', label: 'Client secret', visibleWhen: sso,
                            help: 'Never shown again; empty keeps the stored secret.'},
                        {id: 'sso_scopes', type: 'multitext', label: 'Scopes', hint: 'openid', visibleWhen: sso, help: 'One scope per row (default openid, profile, email; add the one that releases the groups claim if your provider needs it).'},
                        {id: 'sso_groups_claim', type: 'text', label: 'Group claim', hint: 'groups', visibleWhen: sso,
                            help: 'Claim of the ID token that lists the user\'s groups. The user must be in the group named like the User Group below.'},
                        {id: 'sso_port', type: 'number', label: 'Sign-in port (HTTPS)', visibleWhen: sso,
                            help: 'Port of the sign-in callback on the listen interfaces (Local-In). Register the redirect URI shown in the info panel at the identity provider.'},
                        {id: 'user_group', type: 'select', label: 'User Group', visibleWhen: ra,
                            options: () => [{value: '', label: '(select a user group)'}].concat(opt.groups || []),
                            help: 'Users who may connect: its local members (their password), and users of the LDAP / Active Directory and RADIUS servers in its remote entries (checked in order; a remote entry with a group admits only that group). Edit the group in User & Authentication > User Groups.'}
                    ]},
                    {id: 'tunnel', title: 'Tunnel', visibleWhen: server, fields: [
                        {id: 'pool4', type: 'text', label: 'IPv4 tunnel network', hint: '198.51.100.0/24', visibleWhen: (v) => server(v) && v.device === 'tun',
                            help: 'Clients get their tunnel address from it (the firewall takes the first address). Must not overlap a local network.'},
                        {id: 'pool6', type: 'text', label: 'IPv6 tunnel network', hint: '2001:db8:8::/64', visibleWhen: (v) => server(v) && v.device === 'tun',
                            help: '/64 to /124. Empty: no IPv6 in the tunnel.'},
                        {id: 'tap_address', type: 'text', label: 'Firewall address', hint: '198.51.100.1/24', visibleWhen: (v) => server(v) && v.device === 'tap',
                            help: 'Address of the firewall on the TAP network; clients get addresses from the range below. Empty: the interface is bridged into another network (Network > Interfaces > Bridge) and clients use its DHCP.'},
                        {id: 'tap_pool', type: 'text', label: 'Client address range', hint: '198.51.100.100-198.51.100.150', visibleWhen: (v) => server(v) && v.device === 'tap'}
                    ]},
                    {id: 'nets', title: 'Networks', fields: [
                        {id: 'tunnel_mode', type: 'toggle', label: 'Client traffic', visibleWhen: (v) => ra(v) && v.device === 'tun', options: [
                            {value: 'split', label: 'Split tunnel'}, {value: 'full', label: 'Full tunnel'}
                        ], help: 'Full tunnel: all client traffic through the tunnel (internet access needs a policy from this interface to the WAN with NAT). Split tunnel: only the networks below.'},
                        networksPicker(P, {id: 'networks', label: 'Networks', visibleWhen: (v) => server(v) && (v.tunnel_mode !== 'full' || !ra(v)),
                            help: 'Routes pushed to the clients: address objects (host / network) or networks; FQDN entries are left out. Site to site: the local networks the peers reach. Client overrides add networks per user, group or peer.'}),
                        networksPicker(P, {id: 'remote_networks', label: 'Remote networks', visibleWhen: s2s,
                            help: 'Networks behind the peer, routed here through the tunnel (like IPsec and WireGuard site to site). Server with several peers: add one client override per peer certificate name.'}),
                        {id: 'peer_cn', type: 'text', label: 'Peer certificate name', visibleWhen: (v) => server(v) && v.type === 'site_to_site',
                            help: 'Common name of the peer\'s certificate: the remote networks above are reached through this peer.'}
                    ]},
                    {id: 'dns', title: 'DNS', visibleWhen: ra, fields: [
                        {id: 'dns_mode', type: 'toggle', label: 'DNS server', visibleWhen: ra, options: [
                            {value: 'firewall', label: 'This firewall'}, {value: 'specify', label: 'Specify'}, {value: 'none', label: 'None'}
                        ], help: 'DNS servers pushed to the clients. This firewall: its tunnel address. None: clients keep their own DNS.'},
                        {id: 'dns_servers', type: 'multitext', label: 'DNS servers', hint: '192.0.2.1', visibleWhen: (v) => ra(v) && v.dns_mode === 'specify',
                            clearWhenHidden: true, help: 'One address per row (up to 4).'},
                        {id: 'dns_suffix', type: 'multitext', label: 'DNS suffix', hint: 'example.com', visibleWhen: (v) => ra(v) && v.dns_mode !== 'none',
                            help: 'One domain per row.'}
                    ]}
                ],
                aside: (frm, node) => {
                    const help = [
                        'Every instance has its own interface named after it: policies, routes and Local-In use that interface. Saving applies at once.',
                        'Remote access users are identified in the Firewall User Monitor (source OpenVPN): policies with users or user groups as source match them.'
                    ];
                    const res = O.infoAside(frm, node, {
                        apiUrl: (f) => (f.isNew ? API + 'instances/add_instance' : API + 'instances/set_instance/' + f.uuid),
                        blocks: [el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: 'How it works'})]
                            .concat(help.map((p) => el('p', {text: p}))))],
                        links: [
                            {href: PAGE + '#overrides', icon: 'fa-user-plus', text: 'Client Overrides'},
                            {href: PAGE + '/monitor', icon: 'fa-desktop', text: 'OpenVPN Monitor'},
                            {href: '/ui/policy/policy', icon: 'fa-list', text: 'Firewall Policy'}
                        ]
                    });
                    const v = frm.fieldset.values;
                    if (!frm.isNew && v.role === 'server' && v.type === 'remote_access') {
                        const warn = el('div', {class: 'osp-aside-block', hidden: true}, [
                            el('div', {class: 'alert alert-warning', style: {margin: 0}}, [icon('fa-exclamation-triangle'),
                                el('span', {text: ' No firewall policy uses this instance\'s interface as incoming interface yet: every user is refused at sign-in. Create a policy from this interface with the users or user groups as source.'})])
                        ]);
                        node.insertBefore(warn, node.firstChild);
                        L.api.get(API + 'instances/search_instance', {}, true).then(function (res) {
                            const row = ((res.ok && res.data.rows) || []).find((r) => r.uuid === frm.uuid);
                            warn.hidden = !row || row.policies !== 0;
                        });
                        if (v.auth_method === 'sso') {
                            let host = String(v.server_address || '').trim() || defaultAddress(v) || '<server address>';
                            if (host.indexOf(':') !== -1) {
                                host = '[' + host + ']';
                            }
                            node.insertBefore(el('div', {class: 'osp-aside-block'}, [
                                el('h4', {class: 'osp-aside-title', text: 'Single sign-on'}),
                                el('p', {text: 'Redirect URI to register at the identity provider:'}),
                                el('code', {text: 'https://' + host + ':' + (v.sso_port || '9443') + '/oauth2/callback'})
                            ]), node.firstChild);
                        }
                        const dl = el('div', {class: 'osp-aside-block'}, [
                            el('h4', {class: 'osp-aside-title', text: 'Client configuration'}),
                            el('button', {type: 'button', class: 'btn btn-default osp-aside-btn', on: {click: () => download(frm.uuid)}},
                                [icon('fa-download'), el('span', {text: ' Download client configuration'})]),
                            el('p', {class: 'ospl-muted', text: 'Remote access servers: one file for every user (user name and password, server certificate authority inline, no secrets). OpenVPN Connect, openvpn-gui, Tunnelblick, openvpn on Linux.'})
                        ]);
                        node.insertBefore(dl, node.firstChild);
                    }
                    return res;
                }
            });
            form.load();
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Client Overrides                                                                     */
    /* ------------------------------------------------------------------------------------ */

    const TARGET = {user: 'User', group: 'User group', cn: 'Certificate name'};

    V.pages.overrides = function () {
        const lst = new O.List('#ovpn_overrides', {
            id: 'policy_ovpn_overrides',
            load: () => L.api.get(API + 'overrides/search_override').then((res) => ((res.ok && res.data.rows) || [])),
            columns: [
                {id: 'target', title: 'User / Group / Peer', minWidth: 160, grow: 1, fixed: true, text: (r) => r.target,
                    render: (r) => el('span', {class: r.enabled === '1' ? '' : 'ospl-muted'}, [O.nameCell(r.target,
                        r.target_type === 'group' ? 'fa-users' : (r.target_type === 'user' ? 'fa-user' : 'fa-certificate'), r.description || ''),
                    r.enabled === '1' ? null : el('span', {text: ' (disabled)'})])},
                {id: 'type', title: 'Applies to', minWidth: 110, grow: 0.5, priority: 1, text: (r) => TARGET[r.target_type] || r.target_type},
                {id: 'servers', title: 'Instances', minWidth: 110, grow: 0.6, priority: 2, text: (r) => (r.servers.length ? r.servers.join(', ') : 'All servers')},
                {id: 'networks', title: 'Networks', minWidth: 150, grow: 1, priority: 1,
                    render: (r) => (r.block === '1' ? el('span', {class: 'text-danger'}, [icon('fa-ban'), el('span', {text: ' Blocked'})])
                        : (r.networks.length || r.remote_networks.length ? O.lines(r.networks.concat(r.remote_networks.map((n) => n + ' (behind peer)')), 4)
                            : el('span', {class: 'ospl-muted', text: '–'}))),
                    text: (r) => (r.block === '1' ? 'Blocked' : r.networks.concat(r.remote_networks).join(', '))},
                {id: 'dns', title: 'DNS', minWidth: 110, grow: 0.6, priority: 2,
                    text: (r) => (r.dns_mode === 'specify' ? r.dns_servers.join(', ') : 'Same as server')},
                {id: 'address', title: 'Fixed Tunnel IP', minWidth: 120, grow: 0.6, priority: 3,
                    text: (r) => [r.address4, r.address6].filter(Boolean).join(', ')},
                {id: 'description', title: 'Description', minWidth: 120, grow: 1, priority: 4, visible: false, text: (r) => r.description || ''}
            ],
            views: [
                {id: 'flat', label: 'List'},
                {id: 'type', label: 'By type', groupBy: (r) => r.target_type, groupLabel: (k) => TARGET[k] || k, hiddenColumns: ['type']}
            ],
            defaultView: 'flat',
            primaryColumn: 'target',
            label: (r) => r.target,
            actions: {
                create: () => O.go('new', 'override'),
                edit: (row) => O.go('edit', 'override', row.uuid),
                remove: (rows) => rows.reduce((p, row) => p.then(() => L.api.post(API + 'overrides/del_override/' + encodeURIComponent(row.uuid))), Promise.resolve())
            },
            empty: {text: 'No client overrides: every user gets the settings of its instance.', createLabel: 'Create New'}
        });
        lst.reload();
        return lst;
    };

    function overrideEditor(rt) {
        const isNew = rt.mode !== 'edit';
        loadOptions().then(function (opt) {
            const P = OSP.Picker.presets;
            const notBlocked = (v) => v.block !== '1';
            const form = new OSP.Form('#ovpn_editor', {
                modelKey: 'override',
                getUrl: API + 'overrides/get_override/',
                addUrl: API + 'overrides/add_override',
                setUrl: API + 'overrides/set_override/',
                uuid: isNew ? '' : rt.uuid,
                clone: rt.mode === 'clone' ? rt.uuid : '',
                returnUrl: PAGE + '#overrides',
                title: (f) => (f.isNew ? 'New Client Override' : 'Edit Client Override'),
                sections: [
                    {id: 'who', fields: [
                        {id: 'enabled', type: 'switch', label: 'Enabled'},
                        {id: 'target_type', type: 'toggle', label: 'Applies to', options: [
                            {value: 'group', label: 'User group', icon: 'fa-users'}, {value: 'user', label: 'User', icon: 'fa-user'},
                            {value: 'cn', label: 'Certificate name', icon: 'fa-certificate'}
                        ], help: 'User / user group: users of remote access instances. Certificate name: a peer of a site to site server (common name of its certificate).'},
                        {id: 'target', type: 'select', label: 'User group', visibleWhen: {field: 'target_type', is: ['group']},
                            options: () => [{value: '', label: '(select a user group)'}].concat(opt.groups || [])},
                        {id: 'target_user', type: 'select', label: 'User', local: true, visibleWhen: {field: 'target_type', is: ['user']},
                            options: () => [{value: '', label: '(select a user)'}].concat(opt.users || [])},
                        {id: 'target_cn', type: 'text', label: 'Certificate name', local: true, visibleWhen: {field: 'target_type', is: ['cn']}},
                        {id: 'servers', type: 'picker', label: 'Instances', picker: {
                            sources: [{id: 'srv', label: 'Server instances', icon: 'fa-shield', rows: opt.servers || []}]
                        }, help: 'Server instances it applies to. Empty: every server instance.'},
                        {id: 'description', type: 'text', label: 'Description', maxlength: 255}
                    ]},
                    {id: 'what', title: 'Settings', fields: [
                        {id: 'block', type: 'switch', label: 'Block', help: 'Refuse the connection.'},
                        networksPicker(P, {id: 'networks', label: 'Additional networks', visibleWhen: notBlocked,
                            help: 'Routes pushed in addition to the instance\'s networks (both apply).'}),
                        networksPicker(P, {id: 'remote_networks', label: 'Networks behind the peer', visibleWhen: (v) => notBlocked(v) && v.target_type === 'cn',
                            help: 'Site to site: networks reached through this peer (routed here).'}),
                        {id: 'dns_mode', type: 'toggle', label: 'DNS server', visibleWhen: (v) => notBlocked(v) && v.target_type !== 'cn', options: [
                            {value: 'server', label: 'Same as server'}, {value: 'specify', label: 'Specify'}
                        ]},
                        {id: 'dns_servers', type: 'multitext', label: 'DNS servers', hint: '192.0.2.1', clearWhenHidden: true,
                            visibleWhen: (v) => notBlocked(v) && v.target_type !== 'cn' && v.dns_mode === 'specify', help: 'One address per row (up to 4).'},
                        {id: 'address4', type: 'text', label: 'Fixed IPv4 tunnel address', hint: '198.51.100.50', clearWhenHidden: true,
                            visibleWhen: (v) => notBlocked(v) && v.target_type !== 'group', help: 'An address of the instance\'s tunnel network that is not handed out otherwise.'},
                        {id: 'address6', type: 'text', label: 'Fixed IPv6 tunnel address', clearWhenHidden: true,
                            visibleWhen: (v) => notBlocked(v) && v.target_type === 'user'}
                    ]}
                ],
                onLoaded: function (f) {
                    /* one stored target, three inputs by type */
                    const t = f.fieldset.values.target_type;
                    const value = f.fieldset.values.target;
                    if (t === 'user') {
                        f.fieldset.set('target_user', value, true);
                    } else if (t === 'cn') {
                        f.fieldset.set('target_cn', value, true);
                    }
                    f.fieldset.updateVisibility();
                    f.initial = f.fieldset.snapshot();
                    f._paintDirty();
                },
                beforeSave: function (rec, f) {
                    const v = f.fieldset.values;
                    rec.target = v.target_type === 'user' ? v.target_user : (v.target_type === 'cn' ? v.target_cn : v.target);
                    return rec;
                },
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'overrides/add_override' : API + 'overrides/set_override/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: 'How it works'}),
                        el('p', {text: 'Users and groups: applied at every sign-in of a remote access user (all matching overrides; networks add up, the first DNS setting wins). A change reaches a user at the next connection.'}),
                        el('p', {text: 'Certificate names: client specific overrides for site to site peers, applied when saved.'})])],
                    links: [{href: PAGE + '#instances', icon: 'fa-shield', text: 'Instances'}]
                })
            });
            form.load();
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Dashboard > OpenVPN Monitor                                                          */
    /* ------------------------------------------------------------------------------------ */

    const STATE = {up: 'Connected', listening: 'Listening', connecting: 'Connecting', down: 'Down', disabled: 'Disabled'};

    V.pages.monitor = function () {
        let lst = null;
        const disconnect = function (rows) {
            rows = rows.filter((r) => r.id !== '');
            if (!rows.length) {
                return;
            }
            BootstrapDialog.confirm({
                title: 'End Session',
                message: 'Disconnect ' + rows.map((r) => r.user + ' (' + r.instance + ')').join(', ') + '?',
                type: BootstrapDialog.TYPE_WARNING,
                btnOKLabel: 'End Session',
                btnOKClass: 'btn-warning',
                callback: (ok) => {
                    if (ok) {
                        rows.reduce((p, r) => p.then(() => L.api.post(API + 'monitor/disconnect', {instance: r.stock, id: r.id})), Promise.resolve())
                            .then(() => window.setTimeout(() => lst.reload(), 500));
                    }
                }
            });
        };
        const userLogs = (user) => '/ui/policy_report/forward#' + new URLSearchParams({
            q: 'user:' + (/[\s,"\\]/.test(user) ? '"' + user.replace(/(["\\])/g, '\\$1') + '"' : user), t: '24h'}).toString();
        const METHOD = {local: 'Local', ldap: 'LDAP', radius: 'RADIUS'};
        /* one row per connected user / peer of a server, one row per client instance; servers without clients
           show as one "Listening" row */
        const flatten = function (data) {
            const rows = [];
            (data.instances || []).forEach(function (inst) {
                const base = {instance: inst.name, stock: inst.stock, role: inst.role, type: inst.type, device: inst.device};
                if (inst.role === 'client' || !(inst.clients || []).length) {
                    rows.push(Object.assign({}, base, {id: '', user: '', groups: [], real_address: inst.remote || '',
                        address: inst.address || '', address6: inst.address6 || '', state: inst.state,
                        bytes_received: inst.bytes_received || 0, bytes_sent: inst.bytes_sent || 0, duration: inst.duration || 0,
                        method: '', server: '', cipher: ''}));
                    return;
                }
                inst.clients.forEach((c) => rows.push(Object.assign({}, base, c, {state: 'up'})));
            });
            return rows;
        };
        lst = new O.List('#ovpn_monitor', {
            id: 'policy_ovpn_monitor',
            load: () => L.api.get(API + 'monitor/list').then((res) => flatten((res.ok && res.data) || {})),
            columns: [
                {id: 'instance', title: 'Instance', minWidth: 120, grow: 0.6, fixed: true, text: (r) => r.instance,
                    render: (r) => O.nameCell(r.instance, r.role === 'client' ? 'fa-plug' : 'fa-shield',
                        ROLE[r.role] + ' · ' + (TYPE[r.type] || r.type) + ' · ' + DEVICE[r.device])},
                {id: 'state', title: 'Status', minWidth: 100, grow: 0.4, priority: 1, text: (r) => STATE[r.state] || r.state,
                    render: (r) => el('span', {}, [icon(r.state === 'up' ? 'fa-arrow-circle-up text-success' :
                        (r.state === 'listening' ? 'fa-circle-o text-success' : 'fa-arrow-circle-down text-danger')),
                    el('span', {text: ' ' + (STATE[r.state] || r.state)})])},
                {id: 'user', title: 'User / Peer', minWidth: 120, grow: 0.8, priority: 1, text: (r) => r.user,
                    render: (r) => (!r.user ? el('span', {class: 'ospl-muted', text: '–'}) : (r.type === 'remote_access'
                        ? el('span', {title: r.groups.length ? 'User groups: ' + r.groups.join(', ') : '', style: {display: 'inline-flex', gap: '0.5em', alignItems: 'center'}},
                            [O.nameCell(r.user, 'fa-user', ''), el('a', {href: userLogs(r.user), title: 'Logs of ' + r.user + ' (Log & Report)',
                                on: {click: (e) => e.stopPropagation()}}, [icon('fa-list')])])
                        : O.nameCell(r.user, 'fa-certificate', '')))},
                {id: 'groups', title: 'User Groups', minWidth: 110, grow: 0.7, priority: 3, text: (r) => r.groups.join(', '),
                    render: (r) => (r.groups.length ? O.lines(r.groups, 3) : el('span', {class: 'ospl-muted', text: '–'}))},
                {id: 'real_address', title: 'Remote Host', minWidth: 140, grow: 0.8, priority: 1, text: (r) => r.real_address},
                {id: 'address', title: 'Tunnel IP', minWidth: 130, grow: 0.8, priority: 1,
                    text: (r) => [r.address, r.address6].filter(Boolean).join(', '),
                    render: (r) => O.lines([r.address, r.address6].filter(Boolean))},
                {id: 'method', title: 'Authentication', minWidth: 110, grow: 0.6, priority: 3,
                    text: (r) => (METHOD[r.method] || r.method || '') + (r.server ? ' (' + r.server + ')' : '')},
                {id: 'duration', title: 'Duration', minWidth: 90, grow: 0.5, priority: 2, text: (r) => (r.duration ? duration(r.duration) : '')},
                {id: 'bytes', title: 'Bytes In / Out', minWidth: 120, grow: 0.6, priority: 2,
                    text: (r) => bytes(r.bytes_received) + ' / ' + bytes(r.bytes_sent)},
                {id: 'cipher', title: 'Cipher', minWidth: 110, grow: 0.5, priority: 4, visible: false, text: (r) => r.cipher || ''}
            ],
            views: [{id: 'flat', label: 'List'}, {id: 'instance', label: 'By instance', groupBy: (r) => r.instance, groupLabel: (k) => k}],
            defaultView: 'instance',
            primaryColumn: 'instance',
            label: (r) => (r.user ? r.user + ' (' + r.instance + ')' : r.instance),
            checkboxes: true,
            leftTools: [
                {icon: 'fa-sign-out', label: 'End Session', title: 'Disconnect the selected users / peers', write: true, area: 'vpn', onClick: () => disconnect(lst.selected())},
                {icon: 'fa-refresh', label: 'Refresh', title: 'Refresh', onClick: () => lst.reload()},
                {icon: 'fa-shield', label: 'OpenVPN', title: 'VPN > OpenVPN', onClick: () => { window.location.href = PAGE; }}
            ],
            actions: {},
            empty: {text: 'No OpenVPN instance.'}
        });
        lst.reload();
        window.setInterval(() => {
            if (!document.hidden) {
                lst.reload();
            }
        }, 10000);
        return lst;
    };
})(window);
