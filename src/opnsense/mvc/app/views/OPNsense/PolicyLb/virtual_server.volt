{#
 # Copyright (c) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

{#
 # Policy & Objects: Virtual Servers (server load balancing, model OPNsense.PolicyLb). A firewall policy with the
 # virtual server as destination admits the clients; the load balancer (HAProxy, generated objects) spreads their
 # connections over the real servers. One URL for the list and the full page editor (#new, #edit=<uuid>, #clone=<uuid>).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_lb.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_lb/lb.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy_lb/virtual_server/';
        const pageUrl = '/ui/policy_lb/virtual_server';
        const flashKey = 'ospolicy.flash.vserver';
        const ENGINE = {{ engineInstalled ? 'true' : 'false' }};
        const NAT_MODE = "{{ natMode }}";
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const TLS = ['https', 'imaps', 'pop3s', 'smtps', 'ssl'];
        const HTTP = ['http', 'https'];

        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any policy.') }}",
            refCount: "{{ lang._('Used by %s object(s), click for details') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested virtual server does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            addEntry: "{{ lang._('Add') }}"
        });
        OSPolicy.Lb.setI18n({
            addServer: "{{ lang._('Add real server') }}",
            noServers: "{{ lang._('No real servers yet.') }}",
            ip: "{{ lang._('IPv4/IPv6 address') }}",
            port: "{{ lang._('Port') }}",
            samePort: "{{ lang._('same') }}",
            weight: "{{ lang._('Weight') }}",
            maxConnections: "{{ lang._('Max conn.') }}",
            mode: "{{ lang._('Mode') }}",
            healthCheck: "{{ lang._('Health check') }}",
            holddown: "{{ lang._('Hold down (s)') }}",
            httpHost: "{{ lang._('HTTP host') }}",
            remove: "{{ lang._('Remove') }}",
            badAddress: "{{ lang._('Enter an IPv4 or IPv6 address.') }}",
            opt_active: "{{ lang._('Active') }}",
            opt_standby: "{{ lang._('Standby') }}",
            opt_disable: "{{ lang._('Disabled') }}",
            opt_vip: "{{ lang._('Inherit') }}",
            opt_enable: "{{ lang._('Enable') }}"
        });
        const tr = {
            name: "{{ lang._('Name') }}",
            comments: "{{ lang._('Comments') }}",
            status: "{{ lang._('Status') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            type: "{{ lang._('Virtual server type') }}",
            typeCol: "{{ lang._('Type') }}",
            notSupported: "{{ lang._('not supported') }}",
            iface: "{{ lang._('Interface') }}",
            ifaceHelp: "{{ lang._('Interface of the virtual server addresses, any to find it from the address. New addresses are added to this interface (the firewall answers ARP / neighbour discovery for them).') }}",
            addresses: "{{ lang._('Virtual server IP') }}",
            addressesHelp: "{{ lang._('One or more addresses the clients connect to (IPv4 and/or IPv6): an address of the firewall, e.g. of a WAN, or a free address of a connected network, e.g. a LAN address for internal clients. One address per row.') }}",
            badAddress: "{{ lang._('Enter an IPv4 or IPv6 address.') }}",
            port: "{{ lang._('Virtual server port') }}",
            method: "{{ lang._('Load balancing method') }}",
            methodHelp: "{{ lang._('Static: by the client address (a client keeps its server). Round Robin: in turn. Weighted: in turn by weight. Least Session: fewest open sessions. First Alive: always the first server that is up (failover). HTTP Host: by the Host header (HTTP host of the real server), others in turn.') }}",
            persistence: "{{ lang._('Persistence') }}",
            persistenceHelp: "{{ lang._('Keeps a client on its server: an HTTP cookie (HTTP / HTTPS), the TLS session ID (SSL offloading types) or the client address.') }}",
            cookieName: "{{ lang._('Cookie name') }}",
            persistenceTimeout: "{{ lang._('Persistence timeout (minutes)') }}",
            multiplex: "{{ lang._('HTTP multiplexing') }}",
            multiplexHelp: "{{ lang._('Reuse server connections for requests of several clients.') }}",
            preserve: "{{ lang._('Preserve client IP') }}",
            preserveHelp: "{{ lang._('The real servers see the firewall as client; this adds the client address in an X-Forwarded-For header.') }}",
            headerName: "{{ lang._('Header name') }}",
            headerNameHelp: "{{ lang._('Empty: X-Forwarded-For.') }}",
            proxyProtocol: "{{ lang._('Preserve client IP (PROXY protocol)') }}",
            proxyProtocolHelp: "{{ lang._('Sends the client address to the real servers in a PROXY protocol header; the servers have to expect it.') }}",
            redirect: "{{ lang._('HTTP to HTTPS redirect') }}",
            redirectHelp: "{{ lang._('Also listen on port 80 of the same addresses and redirect the clients to HTTPS.') }}",
            log: "{{ lang._('Log health checks and sessions') }}",
            sectionNetwork: "{{ lang._('Network') }}",
            sectionMonitor: "{{ lang._('Health Check') }}",
            monitor: "{{ lang._('Health check') }}",
            monitorHelp: "{{ lang._('Real servers failing the check get no new sessions until they pass again (after their hold down time). None: the servers are always considered up.') }}",
            sectionSsl: "{{ lang._('SSL Offloading') }}",
            sslMode: "{{ lang._('Mode') }}",
            sslModeHelp: "{{ lang._('Client <-> firewall: TLS ends on the firewall, the real servers get plain connections. Full: also TLS between the firewall and the real servers (not verified).') }}",
            certificate: "{{ lang._('Certificate') }}",
            certificateHelp: "{{ lang._('Server certificate offered to the clients (System > Certificates).') }}",
            minVersion: "{{ lang._('Minimum TLS version') }}",
            sectionServers: "{{ lang._('Real Servers') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            any: "{{ lang._('any') }}",
            none: "{{ lang._('None') }}",
            vsCol: "{{ lang._('Virtual Server') }}",
            methodCol: "{{ lang._('Load Balancing') }}",
            monitorCol: "{{ lang._('Health Check') }}",
            serversCol: "{{ lang._('Real Servers') }}",
            ref: "{{ lang._('Ref.') }}",
            empty: "{{ lang._('No virtual servers yet.') }}",
            createFirst: "{{ lang._('Create New Virtual Server') }}",
            titleNew: "{{ lang._('New Virtual Server') }}",
            titleEdit: "{{ lang._('Edit Virtual Server') }}",
            titleClone: "{{ lang._('Clone Virtual Server') }}",
            deleteRefused: "{{ lang._('Not deleted') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            healthChecks: "{{ lang._('Health Check') }}",
            monitorPage: "{{ lang._('Load Balance Monitor') }}",
            certificates: "{{ lang._('Certificates') }}",
            howPolicy: "{{ lang._('Policy-based NAT: a firewall policy with this virtual server as destination admits the clients (incoming interface = where the clients are, outgoing interface = the side of the real servers, service = the virtual server port or ALL).') }}",
            howCentral: "{{ lang._('Central NAT: the virtual server applies on its own (like a virtual IP). A firewall policy admits the clients with the real server addresses as destination: incoming interface = the interface of the virtual server, outgoing interface = the side of the real servers, service = the virtual server or real server port (or ALL).') }}",
            howCommon: "{{ lang._('Internal clients can use a free address of their own network, external ones an address of a WAN. The real servers see the firewall as source (use Preserve client IP).') }}",
            engineMissing: "{{ lang._('The load balancing engine (os-haproxy) is not installed: virtual servers are stored but not served.') }}",
            serversSummary: "{{ lang._('%s active, %s standby, %s disabled') }}",
            method_static: "{{ lang._('Static') }}",
            'method_round-robin': "{{ lang._('Round Robin') }}",
            method_weighted: "{{ lang._('Weighted') }}",
            'method_least-session': "{{ lang._('Least Session') }}",
            'method_first-alive': "{{ lang._('First Alive') }}",
            'method_http-host': "{{ lang._('HTTP Host') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const route = O.watchRoute();
        O.page('#vs_page');
        if (!ENGINE) {
            document.getElementById('vs_notice').hidden = false;
        }

        O.interfaceNames().then(function(names) {
            if (route.mode === 'list') {
                document.getElementById('vs_editor').hidden = true;
                buildList(names || {});
            } else {
                document.getElementById('vs_list').hidden = true;
                buildEditor(route, names || {});
            }
        });

        const typeText = (r) => String(r.type || '');
        const serversText = function(r) {
            const list = r.realserver_list || [];
            const count = (s) => list.filter((x) => x.status === s).length;
            return util.decodeEntities(tr.serversSummary).replace('%s', count('active')).replace('%s', count('standby')).replace('%s', count('disable'));
        };

        function buildList(names) {
            const autoApply = OSPolicy.AutoApply.attach('#vs_list', {
                retryUrl: endpoint + 'apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey
            });
            const refsT = OSPolicy.Refs.tracker('vserver', (r) => r.uuid, (r) => r.name);
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 2, fixed: true, render: (r) => O.nameCell(r.name, 'fa-server', r.comments), text: (r) => r.name},
                {id: 'type', title: tr.typeCol, minWidth: 80, grow: 0.5, priority: 2, text: (r) => typeText(r).toUpperCase()},
                {id: 'vs', title: tr.vsCol, minWidth: 160, grow: 2, priority: 1, text: (r) => OSPolicy.Lb.endpointText(r.address_list, r.port)},
                {id: 'interface', title: tr.iface, minWidth: 100, grow: 1, priority: 3,
                    text: (r) => (r.interface && r.interface !== 'any' ? O.ifLabel(names, r.interface, r['%interface'] || r.interface) : tr.any)},
                {id: 'ldb_method', title: tr.methodCol, minWidth: 110, grow: 1, priority: 2, text: (r) => tr['method_' + r.ldb_method] || String(r.ldb_method || '')},
                {id: 'monitor', title: tr.monitorCol, minWidth: 110, grow: 1, priority: 3, text: (r) => r.monitor_name || tr.none},
                {id: 'servers', title: tr.serversCol, minWidth: 150, grow: 1.5, priority: 2, text: serversText},
                refsT.column({title: tr.ref})
            ];
            const list = new O.List('#vs_list', {
                id: 'vserver',
                load: () => refsT.load(L.api.search(endpoint + 'search_vserver')),
                columns: columns,
                views: [{id: 'name', label: tr.name}],
                defaultView: 'name',
                isDisabled: (r) => String(r.enabled) !== '1',
                label: (r) => r.name,
                /* only policies naming the virtual server block a delete (row.refs); central NAT admissions are implicit */
                removeBlocked: (rows) => (rows.some((r) => (r.refs || []).length) ? refsT.removeBlocked(rows.filter((r) => (r.refs || []).length)) : null),
                onRemoveBlocked: refsT.onRemoveBlocked,
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    toggle: (rows, enable) => autoApply.batch(rows,
                        (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'toggle_vserver/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_vserver/' + encodeURIComponent(row.uuid), d)))
                        .then(function(results) {
                            const msgs = (results || []).filter((r) => r && r.ok && r.data && r.data.result === 'failed').map((r) => String(r.data.message || ''));
                            if (msgs.length) {
                                BootstrapDialog.alert({title: tr.deleteRefused, type: BootstrapDialog.TYPE_WARNING, message: $(el('ul', {}, msgs.map((m) => el('li', {text: m}))))});
                            }
                            return results;
                        })
                },
                empty: {text: tr.empty, createLabel: tr.createFirst}
            });
            list.reload();
        }

        function buildEditor(rt, names) {
            O.formUi();
            const isType = (list) => (v) => list.indexOf(v.type) !== -1;
            const sections = [
                {
                    id: 'general', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 40},
                        {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                        {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled}
                    ]
                },
                {
                    id: 'network', title: tr.sectionNetwork, fields: [
                        {
                            id: 'type', type: 'select', label: tr.type,
                            /* the reference types no proxy can serve are listed, not selectable */
                            options: (fs, modelOptions) => modelOptions.concat([
                                {value: 'udp', label: 'UDP (' + tr.notSupported + ')', disabled: true},
                                {value: 'ip', label: 'IP (' + tr.notSupported + ')', disabled: true}
                            ])
                        },
                        {
                            id: 'interface', type: 'select', label: tr.iface, help: tr.ifaceHelp,
                            options: (fs, modelOptions) => modelOptions.map((o) => Object.assign({}, o, {label: o.value === 'any' ? tr.any : O.ifLabel(names, o.value, o.label)}))
                        },
                        {
                            id: 'addresses', type: 'multitext', ip: 'host', label: tr.addresses, required: true, help: tr.addressesHelp,
                            hint: '192.0.2.50', max: 32, addLabel: tr.addresses,
                            validateItem: (v) => (OSPolicy.Lb.isAddress(v) ? '' : tr.badAddress)
                        },
                        {id: 'port', type: 'number', label: tr.port, required: true, hint: '443'},
                        {id: 'ldb_method', type: 'select', label: tr.method, help: tr.methodHelp,
                            onChange: (v, fs) => { if (fs.widgets.realservers) { fs.widgets.realservers.refresh(); } }},
                        {id: 'persistence', type: 'select', label: tr.persistence, help: tr.persistenceHelp},
                        {id: 'cookie_name', type: 'text', label: tr.cookieName, hint: 'LBSERVER', advanced: true,
                            visibleWhen: {field: 'persistence', is: 'http-cookie'}},
                        {id: 'persistence_timeout', type: 'number', label: tr.persistenceTimeout, advanced: true,
                            visibleWhen: {field: 'persistence', is: ['ssl-session-id', 'source-ip']}},
                        {id: 'http_multiplex', type: 'switch', label: tr.multiplex, help: tr.multiplexHelp, onLabel: tr.on, offLabel: tr.off,
                            visibleWhen: isType(HTTP)},
                        {id: 'http_ip_header', type: 'switch', label: tr.preserve, help: tr.preserveHelp, onLabel: tr.on, offLabel: tr.off,
                            visibleWhen: isType(HTTP)},
                        {id: 'http_ip_header_name', type: 'text', label: tr.headerName, help: tr.headerNameHelp, hint: 'X-Forwarded-For', advanced: true,
                            visibleWhen: (v) => HTTP.indexOf(v.type) !== -1 && v.http_ip_header === '1'},
                        {id: 'proxy_protocol', type: 'select', label: tr.proxyProtocol, help: tr.proxyProtocolHelp,
                            visibleWhen: (v) => HTTP.indexOf(v.type) === -1},
                        {id: 'http_redirect', type: 'switch', label: tr.redirect, help: tr.redirectHelp, onLabel: tr.on, offLabel: tr.off,
                            visibleWhen: {field: 'type', is: 'https'}},
                        {id: 'log', type: 'switch', label: tr.log, onLabel: tr.on, offLabel: tr.off, advanced: true}
                    ]
                },
                {
                    id: 'monitor', title: tr.sectionMonitor, fields: [
                        {id: 'monitor', type: 'select', label: tr.monitor, help: tr.monitorHelp,
                            options: (fs, modelOptions) => modelOptions.map((o) => (o.value === '' ? Object.assign({}, o, {label: tr.none}) : o))}
                    ]
                },
                {
                    id: 'ssl', title: tr.sectionSsl, visibleWhen: isType(TLS), fields: [
                        {id: 'ssl_mode', type: 'toggle', label: tr.sslMode, help: tr.sslModeHelp, visibleWhen: isType(TLS)},
                        {id: 'ssl_certificate', type: 'select', label: tr.certificate, help: tr.certificateHelp, visibleWhen: isType(TLS)},
                        {id: 'ssl_min_version', type: 'select', label: tr.minVersion, advanced: true, visibleWhen: isType(TLS)}
                    ]
                },
                {
                    id: 'servers', title: tr.sectionServers, fields: [
                        {id: 'realservers', type: 'lb_realservers', label: tr.sectionServers, noLabel: true, className: 'lbrs-fieldrow', method: (fs) => fs.get('ldb_method')}
                    ]
                }
            ];
            const form = new OSPolicy.Form('#vs_editor', {
                modelKey: 'vserver',
                getUrl: endpoint + 'get_vserver/',
                addUrl: endpoint + 'add_vserver',
                setUrl: endpoint + 'set_vserver/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_vserver' : endpoint + 'set_vserver/' + f.uuid),
                    blocks: [
                        el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: NAT_MODE === 'policy' ? tr.howPolicy : tr.howCentral}),
                            el('p', {class: 'ospl-muted', text: tr.howCommon})]),
                        frm.isNew ? null : OSPolicy.Refs.block('vserver', frm.uuid)
                    ],
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.policies},
                        {href: '/ui/policy_lb/health_check', icon: 'fa-heartbeat', text: tr.healthChecks},
                        {href: '/ui/policy_lb/monitor', icon: 'fa-server', text: tr.monitorPage},
                        {href: '/ui/policy_cert', icon: 'fa-certificate', text: tr.certificates}
                    ]
                }),
                onLoaded: (f) => O.compactHelp(f)
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="vs_page">
    <div class="alert alert-warning" id="vs_notice" hidden>{{ lang._('The load balancing engine (os-haproxy) is not installed: virtual servers are stored but not served.') }}</div>
    <div id="vs_list"></div>
    <div id="vs_editor"></div>
</div>
