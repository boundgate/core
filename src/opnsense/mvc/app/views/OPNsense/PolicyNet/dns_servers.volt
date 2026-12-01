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
 # Network: DNS Servers. "DNS Service on Interface" (where the firewall answers DNS, how, and with which zones) and
 # the "DNS Database" (local zones and records; split DNS when a zone is not authoritative). Names registered by
 # DHCP and the device list are shown read only. Zones open in a full page editor (#new-zone, #edit-zone=<uuid>).
 # Every change is applied right away.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_dns.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const apiSvc = '/api/policy_net/dns/';
        const apiDb = '/api/policy_net/dns_database/';
        const pageUrl = '/ui/policy_net/dns_servers';
        const flashKey = 'ospolicy.flash.dns_servers';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;

        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested DNS zone does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            save: "{{ lang._('OK') }}"
        });
        const tr = {};
        Object.entries({
            svcTitle: "{{ lang._('DNS Service on Interface') }}",
            dbTitle: "{{ lang._('DNS Database') }}",
            iface: "{{ lang._('Interface') }}",
            mode: "{{ lang._('Mode') }}",
            view: "{{ lang._('View') }}",
            protocols: "{{ lang._('Protocols') }}",
            dnsFilter: "{{ lang._('DNS Filter') }}",
            recursive: "{{ lang._('Recursive') }}",
            nonrecursive: "{{ lang._('Non-Recursive') }}",
            forward: "{{ lang._('Forward to System DNS') }}",
            modeHelp: "{{ lang._('Recursive: answer from the DNS database first, everything else through the upstream DNS servers (Network > DNS). Non-Recursive: answer only from the DNS database, other queries are refused. Forward to System DNS: always ask the upstream servers, the DNS database is not used.') }}",
            shadow: "{{ lang._('Shadow') }}",
            public: "{{ lang._('Public') }}",
            viewHelp: "{{ lang._('Which zones of the DNS database clients of this interface see. Shadow: internal zones (and the names of devices and DHCP clients). Public: only the public zones, for interfaces that face external clients.') }}",
            dnsProto: "{{ lang._('DNS (UDP/TCP 53)') }}",
            dotProto: "{{ lang._('DNS over TLS (TCP/853)') }}",
            dohProto: "{{ lang._('DNS over HTTPS (TCP/%s)') }}",
            dohHelp: "{{ lang._('Path /dns-query. The port and the server certificate are set on Network > DNS.') }}",
            tlsHelp: "{{ lang._('Encrypted DNS for clients that support it. Uses the server certificate selected on Network > DNS.') }}",
            noCert: "{{ lang._('No server certificate is selected on Network > DNS yet: DNS over TLS / HTTPS need one.') }}",
            filterPolicy: "{{ lang._('+ firewall policies (%s)') }}",
            filterPolicyHelp: "{{ lang._('Firewall policies with a DNS filter profile filter their clients as well, on every DNS interface.') }}",
            filterHelp: "{{ lang._('Filters the queries of the clients of this interface (its connected IPv4 and IPv6 networks). Clients of a firewall policy with a DNS filter get both profiles: a name blocked by either is blocked.') }}",
            filterEdit: "{{ lang._('Edit') }}",
            filterCreate: "{{ lang._('Create') }}",
            filterProfileOff: "{{ lang._('This profile is disabled.') }}",
            filterMissing: "{{ lang._('The DNS filter module is not installed.') }}",
            filterUnknown: "{{ lang._('Unknown profile') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            newSvc: "{{ lang._('New DNS Service') }}",
            editSvc: "{{ lang._('Edit DNS Service') }}",
            svcEmpty: "{{ lang._('The firewall answers DNS on no interface. Add the interfaces whose clients use this firewall as DNS server.') }}",
            svcCreate: "{{ lang._('Create New DNS Service') }}",
            zone: "{{ lang._('DNS Zone') }}",
            domain: "{{ lang._('Domain Name') }}",
            type: "{{ lang._('Type') }}",
            primary: "{{ lang._('Primary') }}",
            secondary: "{{ lang._('Secondary') }}",
            secondaryNo: "{{ lang._('Secondary zones (zone transfer from another server) are not available.') }}",
            dynamic: "{{ lang._('Dynamic') }}",
            ttl: "{{ lang._('TTL (seconds)') }}",
            entries: "{{ lang._('# of Entries') }}",
            authoritative: "{{ lang._('Authoritative') }}",
            splitDns: "{{ lang._('Split DNS') }}",
            resolution: "{{ lang._('Unlisted names') }}",
            nxdomain: "{{ lang._('Do not exist') }}",
            resolved: "{{ lang._('Resolved normally') }}",
            zoneEmpty: "{{ lang._('No DNS zones yet. Create a zone to answer names of a local domain, or a non-authoritative zone to override single names of a public domain (split DNS).') }}",
            zoneCreate: "{{ lang._('Create New DNS Zone') }}",
            dynZone: "{{ lang._('Registered automatically') }}",
            dynHelp: "{{ lang._('Names of the firewall, the devices and the DHCP clients. Read only: change them on Network > Devices and DHCP.') }}",
            dynView: "{{ lang._('View entries') }}",
            newZone: "{{ lang._('New DNS Zone') }}",
            editZone: "{{ lang._('Edit DNS Zone') }}",
            cloneZone: "{{ lang._('Clone DNS Zone') }}",
            viewZoneHelp: "{{ lang._('Shadow: answered to the interfaces with the shadow view (internal clients) and the firewall itself. Public: answered only to the interfaces with the public view.') }}",
            zoneName: "{{ lang._('Name of the zone in this list, e.g. lab or example-split.') }}",
            domainHelp: "{{ lang._('The domain this zone answers for, e.g. lab.example or example.com.') }}",
            primaryName: "{{ lang._('Hostname of Primary DNS') }}",
            primaryNameHelp: "{{ lang._('Name server of the zone (SOA and NS record), relative to the domain (dns) or fully qualified.') }}",
            contact: "{{ lang._('Contact Email Address') }}",
            contactHelp: "{{ lang._('Mailbox of the zone administrator (SOA record): a name in the domain (host) or an email address.') }}",
            authHelp: "{{ lang._('On: this firewall owns the domain, names not listed here do not exist (NXDOMAIN). Off (split DNS): only the names listed here are answered locally, every other name of the domain is resolved normally, e.g. to override www.example.com for internal clients.') }}",
            authOn: "{{ lang._('Authoritative: unlisted names do not exist') }}",
            authOff: "{{ lang._('Split DNS: unlisted names are resolved normally') }}",
            forwarder: "{{ lang._('DNS Forwarder') }}",
            addServer: "{{ lang._('Add server') }}",
            badServer: "{{ lang._('Enter an IPv4 or IPv6 address.') }}",
            forwarderHelp: "{{ lang._('Optional: resolve the unlisted names of this domain with these servers instead of the upstream DNS servers, e.g. the internal DNS server of a partner network.') }}",
            localZone: "{{ lang._('This is the local domain: it also holds the names of devices and DHCP clients, so it is never authoritative.') }}",
            description: "{{ lang._('Comments') }}",
            status: "{{ lang._('Status') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            entriesTitle: "{{ lang._('DNS Entries') }}",
            details: "{{ lang._('Details') }}",
            newEntry: "{{ lang._('New DNS Entry') }}",
            editEntry: "{{ lang._('Edit DNS Entry') }}",
            entriesEmpty: "{{ lang._('No entries yet.') }}",
            entryCreate: "{{ lang._('Create New DNS Entry') }}",
            hostname: "{{ lang._('Hostname') }}",
            hostnameHelp: "{{ lang._('Name relative to the domain, e.g. www. Empty or @ for the domain itself. Services use _service._proto, e.g. _sip._tcp.') }}",
            fqdn: "{{ lang._('Fully Qualified Domain Name (FQDN)') }}",
            ip: "{{ lang._('IP Address') }}",
            ipv6: "{{ lang._('IPv6 Address') }}",
            canonical: "{{ lang._('Canonical Name') }}",
            canonicalHelp: "{{ lang._('Name this alias points to: a host of this zone (www) or a fully qualified name (www.example.org).') }}",
            mailServer: "{{ lang._('Mail Server') }}",
            nameServer: "{{ lang._('Name Server') }}",
            targetHost: "{{ lang._('Target') }}",
            preference: "{{ lang._('Preference') }}",
            priority: "{{ lang._('Priority') }}",
            weight: "{{ lang._('Weight') }}",
            port: "{{ lang._('Port') }}",
            text: "{{ lang._('Text') }}",
            ptrHelp: "{{ lang._('The reverse lookup of this address answers with the hostname.') }}",
            reverse: "{{ lang._('Reverse lookup (PTR)') }}",
            ttlMode: "{{ lang._('TTL') }}",
            zoneTtl: "{{ lang._('Use Zone TTL') }}",
            specify: "{{ lang._('Specify') }}",
            seconds: "{{ lang._('Seconds') }}",
            ok: "{{ lang._('OK') }}",
            cancel: "{{ lang._('Cancel') }}",
            required: "{{ lang._('This field is required.') }}",
            source: "{{ lang._('Source') }}",
            srcFirewall: "{{ lang._('Firewall') }}",
            srcDevice: "{{ lang._('Device') }}",
            srcLease: "{{ lang._('DHCP lease') }}",
            value: "{{ lang._('Value') }}",
            close: "{{ lang._('Close') }}",
            dnsPage: "{{ lang._('DNS settings') }}",
            devicesPage: "{{ lang._('Devices') }}",
            leasesPage: "{{ lang._('Leases') }}",
            localInPage: "{{ lang._('Local-In Policy') }}",
            documentation: "{{ lang._('Documentation') }}",
            dohConflict: "{{ lang._('Port conflict') }}",
            dohBlocked: "{{ lang._('DNS over HTTPS is not available on this interface') }}",
            dohPortLink: "{{ lang._('Change the DNS over HTTPS port') }}",
            adminAccessLink: "{{ lang._('Administrative access of the interface') }}"
        }).forEach(([k, v]) => { tr[k] = util.decodeEntities(v); });

        const TYPE_LABELS = {
            A: "{{ lang._('Address (A)') }}", AAAA: "{{ lang._('IPv6 Address (AAAA)') }}",
            CNAME: "{{ lang._('Canonical Name (CNAME)') }}", MX: "{{ lang._('Mail Exchange (MX)') }}",
            NS: "{{ lang._('Name Server (NS)') }}", PTR: "{{ lang._('Pointer (PTR)') }}",
            TXT: "{{ lang._('Text (TXT)') }}", SRV: "{{ lang._('Service (SRV)') }}"
        };
        Object.keys(TYPE_LABELS).forEach((k) => { TYPE_LABELS[k] = util.decodeEntities(TYPE_LABELS[k]); });
        const MODE_LABELS = {recursive: tr.recursive, nonrecursive: tr.nonrecursive, forward: tr.forward};
        const VIEW_LABELS = {shadow: tr.shadow, public: tr.public};

        const route = O.watchRoute();
        O.page('#srv_page');
        let info = {};
        const infoReady = L.api.get(apiSvc + 'info').then((res) => { info = res.ok ? res.data : {}; return info; });

        O.interfaceNames().then(function(names) {
            names = names || {};
            if (route.kind === 'zone' && route.mode !== 'list') {
                document.getElementById('srv_lists').hidden = true;
                buildZoneEditor(route, names);
            } else {
                document.getElementById('zone_editor').hidden = true;
                buildLists(names);
            }
        });

        /* ---------- small helpers ---------- */

        function fqdn(hostname, domain) {
            const host = String(hostname || '').trim();
            const dom = String(domain || '').replace(/\.$/, '');
            return host === '' || host === '@' ? dom : host + (dom ? '.' + dom : '');
        }

        function targetName(target, domain) {
            const t = String(target || '').trim();
            if (t === '' || /\.$/.test(t) || t.indexOf('.') !== -1) {
                return t.replace(/\.$/, '');
            }
            return t + '.' + String(domain || '').replace(/\.$/, '');
        }

        function entryDetails(e, domain) {
            const name = fqdn(e.hostname, domain);
            switch (e.type) {
                case 'A':
                case 'AAAA':
                    return name + ' -> ' + e.ip;
                case 'PTR':
                    return e.ip + ' -> ' + name;
                case 'CNAME':
                    return name + ' -> ' + targetName(e.target, domain);
                case 'MX':
                    return name + ' -> ' + targetName(e.target, domain) + ' (' + (e.preference || '10') + ')';
                case 'NS':
                    return name + ' -> ' + targetName(e.target, domain);
                case 'TXT':
                    return name + ' "' + (e.text || '') + '"';
                case 'SRV':
                    return name + ' -> ' + targetName(e.target, domain) + ':' + (e.port || '') +
                        ' (' + (e.preference || '0') + ' ' + (e.weight || '0') + ')';
            }
            return name;
        }

        function statusCell(enabled) {
            return el('span', {class: 'ospd-status' + (enabled ? ' is-on' : '')}, [
                util.icon(enabled ? 'fa-check-circle' : 'fa-minus-circle'), el('span', {text: enabled ? tr.enabled : tr.disabled})
            ]);
        }

        function badges(items) {
            return el('span', {class: 'ospd-badges'}, items.map((t) => el('span', {class: 'ospd-badge', text: t})));
        }

        /** compact form in a slide-out: fields, record, save(values) => Promise<{ok, data}> */
        function dialog(opts) {
            const fs = new OSPolicy.FieldSet(opts.fields, {onChange: opts.onChange});
            const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
            const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [util.icon('fa-check'), el('span', {text: tr.ok})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.cancel}));
            const submit = function() {
                okBtn.disabled = true;
                fs.clearErrors();
                alertNode.hidden = true;
                Promise.resolve(opts.save(fs)).then(function(res) {
                    okBtn.disabled = false;
                    if (res === true || (res && res.ok && res.data && res.data.result === 'saved')) {
                        layer.close();
                        if (typeof opts.onSaved === 'function') {
                            opts.onSaved(res);
                        }
                        return;
                    }
                    const validations = res && res.data && res.data.validations ? res.data.validations : (res && res.validations) || null;
                    const unmatched = validations ? fs.showErrors(validations, opts.prefix) : [];
                    util.clear(alertNode);
                    alertNode.appendChild(el('strong', {text: OSPolicy.i18n.saveFailed}));
                    unmatched.forEach((u) => alertNode.appendChild(el('div', {text: u[0] + ': ' + u[1]})));
                    alertNode.hidden = false;
                });
            };
            okBtn.addEventListener('click', submit);
            const layer = OSPolicy.Slideout.open({
                title: opts.title,
                size: 'narrow',
                body: [alertNode, el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (e) => {
                    e.preventDefault();
                    submit();
                }}}, rowsNode)],
                footer: [okBtn, cancelBtn],
                onKey: function(e) {
                    if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox' && layer.panel.contains(e.target)) {
                        submit();
                        return true;
                    }
                    return false;
                }
            });
            fs.setRecord(opts.record || {});
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            fs.focusFirst();
            return {fs: fs, layer: layer};
        }

        /* ---------------------------------------------------------------------------- */
        /* lists                                                                         */
        /* ---------------------------------------------------------------------------- */

        function buildLists(names) {
            const autoApply = OSPolicy.AutoApply.attach('#srv_lists', {
                retryUrl: apiSvc + 'apply',
                flashKey: flashKey,
                onApplied: () => { svcList.reload(); zoneList.reload(); }
            });

            /* ---------- DNS service on interface ---------- */

            /* DNS filter: the interface's profile (DNS badge, link to it), plus a note when policies filter too */
            function filterText(r) {
                const count = Number(info.dnsfilter_assignments || 0);
                return [r.dnsfilter_profile ? (r.dnsfilter_name || r.dnsfilter_profile) : tr.off,
                    count ? OSPolicy.fmt(tr.filterPolicy, count) : ''].filter(Boolean).join(' ');
            }
            function filterCell(r) {
                const count = Number(info.dnsfilter_assignments || 0);
                const node = el('div', {class: 'ospd-filter'});
                if (r.dnsfilter_profile) {
                    const off = r.dnsfilter_enabled !== '1';
                    node.appendChild(el('a', {
                        href: '/ui/policy_dns/profile#edit=' + encodeURIComponent(r.dnsfilter_profile),
                        class: ['ospd-filter-profile', off ? 'is-off' : ''],
                        title: off ? tr.filterProfileOff : '',
                        on: {click: (e) => e.stopPropagation(), dblclick: (e) => e.stopPropagation()}
                    }, [el('span', {class: 'ospd-dns-tag', text: 'DNS'}), el('span', {text: r.dnsfilter_name || tr.filterUnknown})]));
                } else {
                    node.appendChild(el('span', {class: 'ospl-muted', text: tr.off}));
                }
                if (count) {
                    node.appendChild(el('a', {
                        href: '/ui/policy_dns/profile#assignments', class: 'ospd-link ospd-filter-policies',
                        title: tr.filterPolicyHelp, text: OSPolicy.fmt(tr.filterPolicy, count),
                        on: {click: (e) => e.stopPropagation(), dblclick: (e) => e.stopPropagation()}
                    }));
                }
                return node;
            }

            /* profile choices of the DNS filter switch (secprofile widget), from the info call */
            function filterState() {
                if (!info.dnsfilter_installed) {
                    return {options: [], disabled: true, hint: tr.filterMissing, page: ''};
                }
                return {
                    options: (info.dnsfilter_profiles || []).map((p) => ({
                        value: p.uuid, label: p.name, disabled: !p.enabled, title: p.enabled ? p.description || '' : tr.filterProfileOff
                    })),
                    page: '/ui/policy_dns/profile#new'
                };
            }

            const protoList = (r) => [r.dns === '1' ? 'DNS' : null, r.dot === '1' ? 'DoT' : null, r.doh === '1' ? 'DoH' : null].filter(Boolean);
            const svcList = new L('#svc_list', {
                id: 'dns_service',
                responsive: true,
                load: () => Promise.all([L.api.search(apiSvc + 'search_service'), infoReady]).then((res) => res[0] || []),
                columns: [
                    {
                        id: 'interface', title: tr.iface, minWidth: 140, grow: 1, fixed: true,
                        render: (r) => O.nameCell(O.ifLabel(names, r.interface, r['%interface'] || r.interface), 'fa-ethernet'),
                        text: (r) => O.ifLabel(names, r.interface, r['%interface'] || r.interface)
                    },
                    {id: 'mode', title: tr.mode, minWidth: 120, grow: 1, priority: 0, text: (r) => MODE_LABELS[r.mode] || r.mode},
                    {id: 'view', title: tr.view, minWidth: 90, grow: 0.6, priority: 2, text: (r) => (r.mode === 'forward' ? '-' : VIEW_LABELS[r.view] || r.view)},
                    {
                        id: 'protocols', title: tr.protocols, minWidth: 120, grow: 1, priority: 1,
                        render: (r) => {
                            const doh = dohState(r.interface);
                            const node = badges(protoList(r).filter((p) => p !== 'DoH' || doh.doh_available));
                            if (!doh.doh_available) {
                                /* web GUI on the DoH port of this interface: greyed, the reason on hover */
                                node.appendChild(el('span', {class: 'ospd-badge ospd-badge--off', text: 'DoH', title: doh.reason}));
                            }
                            if (info.conflicts && info.conflicts[r.interface]) {
                                node.appendChild(el('span', {class: 'ospd-warn', title: info.conflicts[r.interface]}, [util.icon('fa-exclamation-triangle'), tr.dohConflict]));
                            }
                            return node;
                        },
                        text: (r) => protoList(r).join(', ')
                    },
                    {id: 'filter', title: tr.dnsFilter, minWidth: 150, grow: 1, priority: 3, render: (r) => filterCell(r), text: (r) => filterText(r)}
                ],
                isDisabled: () => false,
                label: (r) => O.ifLabel(names, r.interface, r.interface),
                actions: {
                    create: () => openService(null),
                    edit: (row) => openService(row),
                    remove: (rows) => autoApply.batch(rows, (row, defer) =>
                        L.api.post(OSPolicy.AutoApply.defer(apiSvc + 'del_service/' + encodeURIComponent(row.uuid), defer))
                    ).then(() => svcList.reload())
                },
                empty: {text: tr.svcEmpty, createLabel: tr.svcCreate}
            });

            /* DoH to clients per interface (server side check: web GUI ports of the interface) */
            function dohState(ifkey) {
                return (info.doh_clients && info.doh_clients[ifkey]) || {doh_available: true, reason: ''};
            }

            /* DoH switch: disabled with the reason while the web GUI listens on the DoH port there */
            function paintDoh(fs) {
                const widget = fs.widgets.doh;
                const row = fs.rows.doh;
                if (!widget || !row) {
                    return;
                }
                const state = dohState(fs.get('interface'));
                const blocked = !state.doh_available && fs.get('doh') !== '1';
                widget.setDisabled(blocked);
                row.classList.toggle('osp-row--disabled', blocked);
                row.title = blocked ? state.reason : '';
                if (fs.widgets.dohnote) {
                    fs.widgets.dohnote.refresh();
                }
            }

            function openService(row) {
                L.api.get(apiSvc + 'get_service/' + (row ? encodeURIComponent(row.uuid) : '')).then(function(res) {
                    const record = res.ok && res.data.service ? res.data.service : null;
                    if (!record) {
                        return;
                    }
                    const dohPort = String(info.doh_port || '443');
                    const dlg = dialog({
                        title: row ? tr.editSvc : tr.newSvc,
                        prefix: 'service',
                        record: record,
                        onChange: (id, value, fs) => {
                            if (id === 'interface' || id === 'doh') {
                                paintDoh(fs);
                            }
                        },
                        fields: [
                            {
                                id: 'interface', type: 'select', label: tr.iface, required: true,
                                options: (fs, opts) => opts.filter((o) => o.value !== '').map((o) => Object.assign({}, o, {label: O.ifLabel(names, o.value, o.label)}))
                            },
                            {id: 'mode', type: 'toggle', label: tr.mode, help: tr.modeHelp},
                            {id: 'view', type: 'toggle', label: tr.view, help: tr.viewHelp, visibleWhen: {field: 'mode', not: 'forward'}},
                            {
                                /* like the reference dialog: switch + profile, below the mode */
                                id: 'dnsfilter_profile', type: 'secprofile', label: tr.dnsFilter, help: tr.filterHelp,
                                badge: 'DNS', linkLabel: tr.filterEdit, createLabel: tr.filterCreate,
                                pageFor: (uuid) => '/ui/policy_dns/profile#edit=' + encodeURIComponent(uuid),
                                state: () => filterState()
                            },
                            {id: 'dns', type: 'switch', label: tr.dnsProto, onLabel: tr.on, offLabel: tr.off},
                            {id: 'dot', type: 'switch', label: tr.dotProto, help: tr.tlsHelp, onLabel: tr.on, offLabel: tr.off},
                            {id: 'doh', type: 'switch', label: OSPolicy.fmt(tr.dohProto, dohPort), help: tr.dohHelp, onLabel: tr.on, offLabel: tr.off},
                            {
                                id: 'dohnote', type: 'static', local: true, label: '', noLabel: true,
                                visibleWhen: (v) => !dohState(v.interface).doh_available,
                                render: (fs) => el('div', {class: 'alert alert-warning ospd-inline-alert ospd-doh-blocked'}, [
                                    el('div', {text: dohState(fs.get('interface')).reason}),
                                    el('div', {}, [
                                        el('a', {href: '/ui/policy_net/dns', text: tr.dohPortLink}),
                                        el('span', {text: ' \u00b7 '}),
                                        el('a', {href: '/ui/policy_net/interfaces/edit/' + encodeURIComponent(fs.get('interface') || ''), text: tr.adminAccessLink})
                                    ])
                                ])
                            },
                            {
                                id: 'certnote', type: 'static', local: true, label: '', noLabel: true,
                                visibleWhen: (v) => (v.dot === '1' || v.doh === '1') && !info.has_cert,
                                render: () => el('div', {class: 'alert alert-warning ospd-inline-alert'}, [
                                    tr.noCert + ' ', el('a', {href: '/ui/policy_net/dns', text: tr.dnsPage})
                                ])
                            },
                        ],
                        save: (fs) => L.api.post(row ? apiSvc + 'set_service/' + encodeURIComponent(row.uuid) : apiSvc + 'add_service',
                            {service: fs.serialize()}),
                        onSaved: (res) => { autoApply.handle(res); svcList.reload(); }
                    });
                    paintDoh(dlg.fs);
                    const filterWidget = dlg.fs.widgets.dnsfilter_profile;
                    if (filterWidget && filterWidget.refresh) {
                        infoReady.then(() => { filterWidget.refresh(); dlg.fs.values.dnsfilter_profile = filterWidget.get(); });
                    }
                });
            }

            /* ---------- DNS database ---------- */

            let dynamicRows = [];
            function loadZones() {
                return Promise.all([L.api.search(apiDb + 'search_zone'), L.api.get(apiDb + 'dynamic'), infoReady]).then(function(res) {
                    const byDomain = {};
                    ((res[1].ok && res[1].data.rows) || []).forEach((r) => { (byDomain[r.domain] = byDomain[r.domain] || []).push(r); });
                    dynamicRows = Object.keys(byDomain).sort().map((domain) => ({
                        uuid: 'dyn:' + domain, _dynamic: true, name: domain, domain: domain, view: 'shadow',
                        authoritative: '0', ttl: '', entries: byDomain[domain].length, _rows: byDomain[domain], enabled: '1'
                    }));
                    return (res[0] || []).map((r) => Object.assign(r, {entries: Number(r.entries || 0)}));
                });
            }

            const zoneList = new L('#zone_list', {
                id: 'dns_zone',
                responsive: true,
                load: loadZones,
                columns: [
                    {
                        id: 'name', title: tr.zone, minWidth: 140, grow: 1.2, fixed: true,
                        render: (r) => (r._dynamic ? el('a', {href: '#', class: 'ospd-link', title: tr.dynHelp, on: {click: (e) => { e.preventDefault(); showDynamic(r); }}},
                            [util.icon('fa-bolt'), el('span', {text: ' ' + r.name})]) : O.nameCell(r.name, 'fa-book', r.description)),
                        text: (r) => r.name
                    },
                    {id: 'domain', title: tr.domain, minWidth: 140, grow: 1.2, priority: 0, text: (r) => r.domain},
                    {id: 'type', title: tr.type, minWidth: 90, grow: 0.6, priority: 5, text: (r) => (r._dynamic ? tr.dynamic : tr.primary)},
                    {id: 'view', title: tr.view, minWidth: 80, grow: 0.5, priority: 3, text: (r) => VIEW_LABELS[r.view] || r.view},
                    {
                        id: 'authoritative', title: tr.resolution, minWidth: 150, grow: 1, priority: 1,
                        render: (r) => (r.authoritative === '1' && r.local !== '1' && !r._dynamic ? el('span', {title: tr.authOn, text: tr.nxdomain}) :
                            el('span', {class: 'ospd-split', title: tr.authOff}, [util.icon('fa-random'), el('span', {text: ' ' + tr.resolved})])),
                        text: (r) => (r.authoritative === '1' && r.local !== '1' && !r._dynamic ? tr.nxdomain : tr.resolved)
                    },
                    {id: 'ttl', title: tr.ttl, minWidth: 130, grow: 0.5, priority: 4, text: (r) => (r.ttl ? Number(r.ttl).toLocaleString() : '')},
                    {id: 'entries', title: tr.entries, minWidth: 90, grow: 0.5, priority: 2, text: (r) => String(r.entries)}
                ],
                pinned: () => dynamicRows,
                pinnedGroupLabel: () => tr.dynZone,
                isDisabled: (r) => r.enabled !== '1',
                primaryColumn: 'name',
                label: (r) => r.name,
                actions: {
                    create: () => O.go('new', 'zone'),
                    edit: (row) => (row._dynamic ? showDynamic(row) : O.go('edit', 'zone', row.uuid)),
                    clone: (row) => (row._dynamic ? null : O.go('clone', 'zone', row.uuid)),
                    toggle: (rows, enable) => autoApply.batch(rows.filter((r) => !r._dynamic), (row, defer) =>
                        L.api.post(OSPolicy.AutoApply.defer(apiDb + 'toggle_zone/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), defer))
                    ).then(() => zoneList.reload()),
                    remove: (rows) => autoApply.batch(rows.filter((r) => !r._dynamic), (row, defer) =>
                        L.api.post(OSPolicy.AutoApply.defer(apiDb + 'del_zone/' + encodeURIComponent(row.uuid), defer))
                    ).then(() => zoneList.reload())
                },
                empty: {text: tr.zoneEmpty, createLabel: tr.zoneCreate}
            });

            function showDynamic(row) {
                const SRC = {firewall: tr.srcFirewall, device: tr.srcDevice, lease: tr.srcLease};
                const table = el('table', {class: 'table table-condensed ospd-dyn'}, [
                    el('thead', {}, el('tr', {}, [tr.hostname, tr.type, tr.value, tr.source].map((h) => el('th', {text: h})))),
                    el('tbody', {}, row._rows.map((r) => el('tr', {}, [
                        el('td', {text: fqdn(r.hostname, r.domain)}), el('td', {text: r.type}),
                        el('td', {class: 'osp-mono', text: r.value}), el('td', {text: SRC[r.source] || r.source})
                    ])))
                ]);
                const layer = OSPolicy.Slideout.open({
                    title: row.domain, subtitle: tr.dynHelp, size: 'wide',
                    body: [table, el('div', {class: 'ospd-dyn-links'}, [
                        el('a', {href: '/ui/policy_net/devices', text: tr.devicesPage}), ' · ',
                        el('a', {href: '/ui/policy_net/leases', text: tr.leasesPage})
                    ])],
                    footer: [el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.close}))]
                });
            }

            svcList.reload();
            zoneList.reload();
        }

        /* ---------------------------------------------------------------------------- */
        /* zone editor (full page) with its entries                                      */
        /* ---------------------------------------------------------------------------- */

        function buildZoneEditor(rt, names) {
            O.formUi();
            let entries = [];
            let rev = 0;
            let entryTypes = [];
            let counter = 0;
            const keyOf = (e) => e.uuid || e._key || (e._key = 'new-' + (++counter));

            const sections = [
                {
                    id: 'zone', title: '', fields: [
                        {
                            id: 'ztype', type: 'toggle', local: true, label: tr.type, default: 'primary',
                            options: [{value: 'primary', label: tr.primary}, {value: 'secondary', label: tr.secondary, disabled: true, title: tr.secondaryNo}]
                        },
                        {id: 'view', type: 'toggle', label: tr.view, help: tr.viewZoneHelp},
                        {id: 'name', type: 'text', label: tr.zone, help: tr.zoneName, required: true, maxlength: 35},
                        {id: 'domain', type: 'text', label: tr.domain, help: tr.domainHelp, required: true, hint: 'lab.example'},
                        {id: 'primary_name', type: 'text', label: tr.primaryName, help: tr.primaryNameHelp, hint: 'dns'},
                        {id: 'contact', type: 'text', label: tr.contact, help: tr.contactHelp, hint: 'host'},
                        {id: 'ttl', type: 'number', label: tr.ttl, hint: '86400'},
                        {
                            id: 'localnote', type: 'static', local: true, label: '', noLabel: true,
                            visibleWhen: (v) => (info.dynamic_domains || []).indexOf(String(v.domain || '').toLowerCase().replace(/\.$/, '')) !== -1,
                            render: () => el('div', {class: 'alert alert-info ospd-inline-alert', text: tr.localZone})
                        },
                        {id: 'authoritative', type: 'switch', label: tr.authoritative, help: tr.authHelp, onLabel: tr.authOn, offLabel: tr.authOff, helpInline: true},
                        {
                            /* one server per row (shared multitext field), stored comma separated */
                            id: 'forwarder', type: 'multitext', ip: 'host', label: tr.forwarder, help: tr.forwarderHelp, hint: '192.0.2.53', visibleWhen: {field: 'authoritative', is: '0'},
                            addLabel: tr.addServer, validateItem: (v) => (OSPolicy.util.isIPv4(v) || OSPolicy.util.isIPv6(v) ? '' : tr.badServer),
                            fromModel: (raw) => (OSPolicy.model.isOptionMap(raw) ? OSPolicy.model.selected(raw) : OSPolicy.model.toList(raw || '')).filter(Boolean)
                        },
                        {id: 'description', type: 'text', label: tr.description, maxlength: 255},
                        {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled},
                        {id: 'entries', type: 'hidden', local: true, label: tr.entriesTitle, default: '0'}
                    ]
                }
            ];

            function renderAside(frm, node) {
                return O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? apiDb + 'add_zone' : apiDb + 'set_zone/' + f.uuid),
                    beforeSave: beforeSave,
                    links: [
                        {href: pageUrl, icon: 'fa-server', text: tr.dbTitle},
                        {href: '/ui/policy_net/dns', icon: 'fa-tags', text: tr.dnsPage},
                        {href: '/ui/policy_net/devices', icon: 'fa-laptop', text: tr.devicesPage}
                    ]
                });
            }

            function beforeSave(record) {
                record.entries = entries.map(function(e) {
                    const out = {};
                    ['enabled', 'type', 'hostname', 'ip', 'target', 'preference', 'weight', 'port', 'text', 'ttl', 'ptr', 'description']
                        .forEach((k) => { out[k] = e[k] === undefined || e[k] === null ? '' : String(e[k]); });
                    if (e.uuid) {
                        out.uuid = e.uuid;
                    }
                    return out;
                });
                return record;
            }

            const form = new OSPolicy.Form('#zone_editor', {
                modelKey: 'zone',
                getUrl: apiDb + 'get_zone/',
                addUrl: apiDb + 'add_zone',
                setUrl: apiDb + 'set_zone/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                beforeSave: beforeSave,
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (f.clone ? tr.cloneZone : (f.isNew ? tr.newZone : tr.editZone)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: renderAside,
                onLoaded: (f) => {
                    entries = (Array.isArray(f.record.entries) ? f.record.entries : []).map((e) => Object.assign({}, e));
                    buildEntries(f);
                }
            });

            /* entry types offered by the model, in model order */
            const origLoad = form.load.bind(form);
            form.load = function() {
                return infoReady.then(() => origLoad());
            };

            function markChanged() {
                rev += 1;
                form.set('entries', String(rev));
                form._paintDirty();
            }

            function buildEntries(f) {
                const section = el('section', {class: 'osp-section ospd-entries'}, [
                    el('h3', {class: 'osp-section-title', text: tr.entriesTitle}),
                    el('div', {id: 'zone_entries'})
                ]);
                f.formNode.parentNode.insertBefore(section, f.formNode.nextSibling);
                $.get(apiDb + 'get_zone/').done((d) => { entryTypes = (d && d.entry_types) || []; });
                const domain = () => String(f.get('domain') || '');
                const list = new L('#zone_entries', {
                    id: 'dns_entries',
                    responsive: true,
                    load: () => Promise.resolve(entries.map((e) => Object.assign(e, {uuid: keyOf(e)}))),
                    columns: [
                        {id: 'type', title: tr.type, minWidth: 150, grow: 1, fixed: true, text: (r) => TYPE_LABELS[r.type] || r.type},
                        {id: 'details', title: tr.details, minWidth: 220, grow: 2.5, priority: 0, text: (r) => entryDetails(r, domain())},
                        {id: 'ttl', title: tr.ttlMode, minWidth: 80, grow: 0.5, priority: 2, text: (r) => (r.ttl === '' || r.ttl === undefined ? '' : String(r.ttl))},
                        {id: 'status', title: tr.status, minWidth: 100, grow: 0.6, priority: 1, render: (r) => statusCell(r.enabled !== '0'), text: (r) => (r.enabled !== '0' ? tr.enabled : tr.disabled)}
                    ],
                    isDisabled: (r) => r.enabled === '0',
                    primaryColumn: 'type',
                    label: (r) => entryDetails(r, domain()),
                    actions: {
                        create: () => openEntry(null),
                        edit: (row) => openEntry(row),
                        clone: (row) => openEntry(Object.assign({}, row, {uuid: '', _key: ''}), true),
                        toggle: (rows, enable) => {
                            rows.forEach((r) => { r.enabled = enable ? '1' : '0'; });
                            markChanged();
                            return list.reload();
                        },
                        remove: (rows) => {
                            const keys = rows.map((r) => r.uuid);
                            entries = entries.filter((e) => keys.indexOf(keyOf(e)) === -1);
                            markChanged();
                            return list.reload();
                        }
                    },
                    empty: {text: tr.entriesEmpty, createLabel: tr.entryCreate}
                });
                list.reload();

                function openEntry(row, isClone) {
                    const isNew = !row || isClone;
                    const record = Object.assign({
                        enabled: '1', type: 'A', hostname: '', ip: '', target: '', preference: '10', weight: '0', port: '',
                        text: '', ttl: '', ptr: '1', description: ''
                    }, row || {});
                    const types = (entryTypes.length ? entryTypes : Object.keys(TYPE_LABELS).map((k) => ({value: k})))
                        .map((t) => ({value: t.value, label: TYPE_LABELS[t.value] || t.label || t.value}));
                    const is = (list) => ({field: 'type', is: list});
                    let dlg = null;
                    dlg = dialog({
                        title: isNew ? tr.newEntry : tr.editEntry,
                        record: Object.assign({}, record, {ttlmode: record.ttl === '' ? 'zone' : 'specify'}),
                        fields: [
                            {id: 'type', type: 'select', label: tr.type, options: types},
                            {id: 'hostname', type: 'text', label: tr.hostname, help: tr.hostnameHelp, hint: 'www'},
                            {id: 'fqdn', type: 'static', local: true, label: tr.fqdn, render: (fs) => el('span', {class: 'osp-mono', text: fqdn(fs.get('hostname'), domain())})},
                            {id: 'ip', type: 'text', ip: 'host', label: tr.ip, hint: '192.0.2.10', visibleWhen: is(['A', 'PTR'])},
                            {id: 'ip6', type: 'text', local: true, label: tr.ipv6, hint: '2001:db8::10', visibleWhen: is(['AAAA']), default: () => record.ip},
                            {id: 'target', type: 'text', label: tr.canonical, help: tr.canonicalHelp, visibleWhen: is(['CNAME'])},
                            {id: 'mx', type: 'text', local: true, label: tr.mailServer, hint: 'mail', visibleWhen: is(['MX']), default: () => record.target},
                            {id: 'ns', type: 'text', local: true, label: tr.nameServer, hint: 'ns1', visibleWhen: is(['NS']), default: () => record.target},
                            {id: 'srv', type: 'text', local: true, label: tr.targetHost, hint: 'sip', visibleWhen: is(['SRV']), default: () => record.target},
                            {id: 'preference', type: 'number', label: tr.preference, visibleWhen: is(['MX', 'SRV'])},
                            {id: 'weight', type: 'number', label: tr.weight, visibleWhen: is(['SRV'])},
                            {id: 'port', type: 'number', label: tr.port, visibleWhen: is(['SRV'])},
                            {id: 'text', type: 'textarea', label: tr.text, rows: 2, visibleWhen: is(['TXT'])},
                            {
                                id: 'ttlmode', type: 'toggle', local: true, label: tr.ttlMode,
                                options: [{value: 'zone', label: tr.zoneTtl}, {value: 'specify', label: tr.specify}]
                            },
                            {id: 'ttl', type: 'number', label: tr.seconds, visibleWhen: {field: 'ttlmode', is: 'specify'}},
                            {id: 'ptr', type: 'switch', label: tr.reverse, help: tr.ptrHelp, onLabel: tr.on, offLabel: tr.off, visibleWhen: is(['A', 'AAAA'])},
                            {id: 'enabled', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled}
                        ],
                        onChange: (id, value, fs) => {
                            if ((id === 'hostname' || id === 'type') && fs.widgets.fqdn) {
                                fs.widgets.fqdn.refresh();
                            }
                        },
                        save: (fs) => {
                            const v = fs.values;
                            const type = v.type;
                            const out = Object.assign({}, record, fs.serialize());
                            out.ip = type === 'AAAA' ? String(v.ip6 || '').trim() : (['A', 'PTR'].indexOf(type) !== -1 ? String(v.ip || '').trim() : '');
                            out.target = {CNAME: v.target, MX: v.mx, NS: v.ns, SRV: v.srv}[type] || '';
                            out.target = String(out.target || '').trim();
                            if (v.ttlmode !== 'specify') {
                                out.ttl = '';
                            }
                            out.hostname = String(out.hostname || '').trim();
                            /* client side checks for the fields the server checks per type */
                            const errors = {};
                            const need = (field, ok) => { if (!ok) { errors['entry.' + field] = tr.required; } };
                            if (type === 'A' || type === 'PTR') {
                                need('ip', out.ip !== '');
                            }
                            if (type === 'AAAA') {
                                need('ip6', out.ip !== '');
                            }
                            const targetField = {CNAME: 'target', MX: 'mx', NS: 'ns', SRV: 'srv'}[type];
                            if (targetField) {
                                need(targetField, out.target !== '');
                            }
                            if (type === 'TXT') {
                                need('text', String(out.text || '') !== '');
                            }
                            if (type === 'SRV') {
                                need('port', String(out.port || '') !== '');
                            }
                            if (type === 'CNAME' || type === 'PTR') {
                                need('hostname', out.hostname !== '' && out.hostname !== '@');
                            }
                            if (Object.keys(errors).length) {
                                return {validations: errors};
                            }
                            delete out.ttlmode;
                            if (isNew) {
                                delete out.uuid;
                                delete out._key;
                                entries.push(out);
                            } else {
                                const idx = entries.findIndex((e) => keyOf(e) === keyOf(row));
                                Object.assign(entries[idx], out);
                            }
                            markChanged();
                            list.reload();
                            return true;
                        },
                        prefix: 'entry'
                    });
                }
            }

            form.load();
        }
    });
</script>

<div class="content-box ospl-page ospd-page" id="srv_page">
    <div id="srv_lists">
        <section class="ospd-block">
            <h3 class="ospd-block-title">{{ lang._('DNS Service on Interface') }}</h3>
            <div id="svc_list" class="ospd-list ospd-list--narrow"></div>
        </section>
        <section class="ospd-block">
            <h3 class="ospd-block-title">{{ lang._('DNS Database') }}</h3>
            <div id="zone_list" class="ospd-list"></div>
        </section>
    </div>
    <div id="zone_editor"></div>
</div>
