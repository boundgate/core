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
 # Policy & Objects: DNAT & Virtual IPs (central NAT) / Virtual IPs (policy-based NAT), static destination NAT
 # objects (model OPNsense.Policy.Vip). Central NAT: every enabled virtual IP applies on its own, policies match the
 # mapped address. Policy-based NAT: a virtual IP applies through the policies naming it as destination, there is
 # no status. Tabs Virtual IP / IPv6 Virtual IP. A second mapping to the other IP version (VIP46 / VIP64) serves NAT46 /
 # NAT64 policies, a network maps prefix to prefix. One URL for the list and the full page editor
 # (#new, #edit=<uuid>, #clone=<uuid>).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/vip/';
        const pageUrl = '/ui/policy/vip';
        const flashKey = 'ospolicy.flash.vip';
        const NAT_MODE = "{{ natMode }}";
        const central = NAT_MODE !== 'policy';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;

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
            notFound: "{{ lang._('The requested virtual IP does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}"
        });
        const tr = {
            name: "{{ lang._('Name') }}",
            comments: "{{ lang._('Comments') }}",
            status: "{{ lang._('Status') }}",
            iface: "{{ lang._('Interface') }}",
            mappedFrom: "{{ lang._('Mapped From') }}",
            mappedTo: "{{ lang._('Mapped To') }}",
            ref: "{{ lang._('Ref.') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            tabV4: "{{ lang._('Virtual IP') }}",
            tabV6: "{{ lang._('IPv6 Virtual IP') }}",
            titleNewCentral: "{{ lang._('New DNAT & Virtual IP') }}",
            titleNew: "{{ lang._('New Virtual IP') }}",
            titleEdit: "{{ lang._('Edit Virtual IP') }}",
            titleClone: "{{ lang._('Clone Virtual IP') }}",
            sectionNetwork: "{{ lang._('Network') }}",
            sectionFilters: "{{ lang._('Optional filters') }}",
            sectionPorts: "{{ lang._('Port Forwarding') }}",
            extip: "{{ lang._('External IP address/range') }}",
            extipHelp: "{{ lang._('Address (or first-last range) the clients connect to, e.g. an address of the external interface. A network (address/length) maps to a network of the same length, keeping the host bits, e.g. 2001:db8:100:6a01::/64 to 2001:db8:0:5000::/64 (the inbound side of an NPTv6 pool).') }}",
            mappedip4: "{{ lang._('Map to IPv4 address/range') }}",
            mappedip6: "{{ lang._('Map to IPv6 address/range') }}",
            mappedipHelp: "{{ lang._('Real address of the server. A range must have the size of the external range, a network the length of the external network.') }}",
            mappedAltHelp46: "{{ lang._('IPv6 address of the server for NAT46 policies (IPv4 clients reach an IPv6 server). Used only by firewall policies with NAT46 that name this virtual IP as destination.') }}",
            mappedAltHelp64: "{{ lang._('IPv4 address of the server for NAT64 policies (IPv6 clients reach an IPv4 server). Used only by firewall policies with NAT64 that name this virtual IP as destination.') }}",
            nat46: "{{ lang._('NAT46') }}",
            nat64: "{{ lang._('NAT64') }}",
            ifaceHelp: "{{ lang._('Interface the traffic arrives on, any for all interfaces.') }}",
            srcFilter: "{{ lang._('Source addresses') }}",
            srcFilterHelp: "{{ lang._('Only these sources are translated, empty for all.') }}",
            arp: "{{ lang._('ARP Reply') }}",
            arpHelp: "{{ lang._('Answer ARP requests for the external address when it is not an address of this firewall (IPv4, connected networks).') }}",
            portforward: "{{ lang._('Port Forwarding') }}",
            protocol: "{{ lang._('Protocol') }}",
            extport: "{{ lang._('External service port') }}",
            mappedport: "{{ lang._('Map to port') }}",
            mappedportHelp: "{{ lang._('Empty: same as the external port.') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            any: "{{ lang._('any') }}",
            all: "{{ lang._('all') }}",
            addresses: "{{ lang._('Addresses') }}",
            empty: "{{ lang._('No virtual IPs yet.') }}",
            createFirst: "{{ lang._('Create New Virtual IP') }}",
            whereUsed: "{{ lang._('Firewall policies') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            refPolicy: "{{ lang._('Firewall Policy') }}",
            centralNote: "{{ lang._('Central NAT: enabled virtual IPs apply on their own. Firewall policies match the mapped (real) address.') }}",
            policyNote: "{{ lang._('Policy-based NAT: a virtual IP is applied by the firewall policies that use it as destination.') }}",
            settings: "{{ lang._('Settings') }}",
            deleteRefused: "{{ lang._('Not deleted') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const route = O.watchRoute();
        O.page('#vip_page');
        const famKey = 'ospolicy.vip.family';
        let family = sessionStorage.getItem(famKey) === 'inet6' ? 'inet6' : 'inet';
        /* IP versions (System > Settings): the tab of a turned off version is hidden, show the other one */
        if (window.OSPolicyIpVersions && window.OSPolicyIpVersions[family] === false) {
            family = family === 'inet6' ? 'inet' : 'inet6';
        }

        O.interfaceNames().then(function(names) {
            if (route.mode === 'list') {
                document.getElementById('vip_editor').hidden = true;
                buildList(names || {});
            } else {
                document.getElementById('vip_tabs').hidden = true;
                document.getElementById('vip_list').hidden = true;
                /* edit / clone: the family of the virtual IP itself (labels, hints), new: the selected tab */
                const uuid = route.mode === 'edit' || route.mode === 'clone' ? route.uuid : '';
                (uuid ? L.api.get(endpoint + 'get_vip/' + encodeURIComponent(uuid), {}, true) : Promise.resolve(null)).then(function(res) {
                    const ext = res && res.ok && res.data && res.data.vip ? String(res.data.vip.extip || '') : '';
                    if (ext !== '') {
                        family = ext.indexOf(':') !== -1 ? 'inet6' : 'inet';
                    }
                    buildEditor(route, names || {});
                });
            }
        });

        const refsOf = (row) => (row.refs || []).map((r) => ({kind: tr.refPolicy, name: r.name + ' (' + r.sequence + ')', url: '/ui/policy/policy_edit/' + r.uuid}));
        const ports = (row, field) => (String(row.portforward) === '1' && row[field] ? ':' + row[field] : '');
        /* both mappings: same IP version, then the other one (NAT46 / NAT64) */
        const mappedText = function(r) {
            const port = String(r.portforward) === '1' ? ':' + (r.mappedport || r.extport || '') : '';
            const parts = [];
            if (r.mappedip) {
                parts.push(String(r.mappedip) + port);
            }
            if (r.mappedip_alt) {
                parts.push(String(r.mappedip_alt) + port + ' (' + ((r.family || 'inet') === 'inet6' ? tr.nat64 : tr.nat46) + ')');
            }
            return parts.join(', ');
        };
        const ifText = (names, row) => (row.interface && row.interface !== 'any' ? O.ifLabel(names, row.interface, row['%interface'] || row.interface) : tr.any);

        function buildList(names) {
            const tabs = document.getElementById('vip_tabs');
            tabs.querySelectorAll('a').forEach(function(a) {
                a.parentNode.classList.toggle('active', a.dataset.family === family);
                a.addEventListener('click', function(e) {
                    e.preventDefault();
                    family = a.dataset.family;
                    sessionStorage.setItem(famKey, family);
                    tabs.querySelectorAll('li').forEach((li) => li.classList.toggle('active', li === a.parentNode));
                    list.reload();
                });
            });
            const autoApply = OSPolicy.AutoApply.attach('#vip_list', {
                retryUrl: '/api/policy/policy/apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey
            });
            const refsT = OSPolicy.Refs.tracker('vip', (r) => r.uuid, (r) => r.name);
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 2, fixed: true, render: (r) => O.nameCell(r.name, 'fa-random', r.comments), text: (r) => r.name},
                {id: 'interface', title: tr.iface, minWidth: 110, grow: 1, priority: 2, text: (r) => ifText(names, r)},
                {id: 'extip', title: tr.mappedFrom, minWidth: 140, grow: 2, priority: 1, text: (r) => String(r.extip || '') + ports(r, 'extport')},
                {id: 'mappedip', title: tr.mappedTo, minWidth: 140, grow: 2, priority: 1, text: mappedText},
                central ? {
                    id: 'status', title: tr.status, minWidth: 90, grow: 0.5, priority: 3,
                    render: (r) => L.boolIcon(String(r.status) === '1', tr.enabled, tr.disabled),
                    text: (r) => (String(r.status) === '1' ? tr.enabled : tr.disabled)
                } : null,
                refsT.column({title: tr.ref})
            ].filter(Boolean);
            const list = new O.List('#vip_list', {
                id: 'vip',
                load: () => refsT.load(L.api.search(endpoint + 'search_vip').then((rows) => (rows || []).filter((r) => (r.family || 'inet') === family))),
                columns: columns,
                views: [{id: 'name', label: tr.name}],
                defaultView: 'name',
                isDisabled: (r) => central && String(r.status) !== '1',
                label: (r) => r.name,
                removeBlocked: refsT.removeBlocked,
                onRemoveBlocked: refsT.onRemoveBlocked,
                notice: null,
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    toggle: central ? (rows, enable) => autoApply.batch(rows,
                        (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'toggle_vip/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))) : undefined,
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_vip/' + encodeURIComponent(row.uuid), d)))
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
            const P = OSPolicy.Picker.presets;
            const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
            const sections = [
                {
                    id: 'general', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 63},
                        {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                        central ? {id: 'status', type: 'switch', label: tr.status, onLabel: tr.enabled, offLabel: tr.disabled} : null
                    ].filter(Boolean)
                },
                {
                    id: 'network', title: tr.sectionNetwork, fields: [
                        {
                            id: 'interface', type: 'select', label: tr.iface, help: tr.ifaceHelp,
                            options: (fs, modelOptions) => modelOptions.map((o) => Object.assign({}, o, {label: o.value === 'any' ? tr.any : O.ifLabel(names, o.value, o.label)}))
                        },
                        {id: 'extip', type: 'text', ip: 'address', label: tr.extip, required: true, hint: family === 'inet6' ? '2001:db8::10' : '203.0.113.10', help: tr.extipHelp},
                        {id: 'mappedip', type: 'text', ip: 'address', label: family === 'inet6' ? tr.mappedip6 : tr.mappedip4, hint: family === 'inet6' ? '2001:db8:1::10' : '192.0.2.10', help: tr.mappedipHelp},
                        {
                            id: 'mappedip_alt', type: 'text', ip: 'host', label: family === 'inet6' ? tr.mappedip4 : tr.mappedip6, optional: true,
                            hint: family === 'inet6' ? '192.0.2.10' : '2001:db8:0:5000::80', help: family === 'inet6' ? tr.mappedAltHelp64 : tr.mappedAltHelp46
                        },
                        family === 'inet6' ? null : {id: 'arp_reply', type: 'switch', label: tr.arp, help: tr.arpHelp, onLabel: tr.on, offLabel: tr.off, advanced: true}
                    ].filter(Boolean)
                },
                {
                    id: 'filters', title: tr.sectionFilters, fields: [
                        {
                            id: 'src_filter', type: 'picker', label: tr.srcFilter, help: tr.srcFilterHelp, advanced: true,
                            picker: {sources: [P.addresses({label: tr.addresses, exclude: notManaged})]}
                        }
                    ]
                },
                {
                    id: 'ports', title: tr.sectionPorts, fields: [
                        {id: 'portforward', type: 'switch', label: tr.portforward, onLabel: tr.on, offLabel: tr.off},
                        {id: 'protocol', type: 'toggle', label: tr.protocol, visibleWhen: {field: 'portforward', is: '1'}},
                        {id: 'extport', type: 'text', label: tr.extport, hint: '8080', required: true, visibleWhen: {field: 'portforward', is: '1'}, clearWhenHidden: true},
                        {id: 'mappedport', type: 'text', label: tr.mappedport, hint: '80', help: tr.mappedportHelp, visibleWhen: {field: 'portforward', is: '1'}, clearWhenHidden: true}
                    ]
                }
            ];
            const form = new OSPolicy.Form('#vip_editor', {
                modelKey: 'vip',
                getUrl: endpoint + 'get_vip/',
                addUrl: endpoint + 'add_vip',
                setUrl: endpoint + 'set_vip/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? (central ? tr.titleNewCentral : tr.titleNew) : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_vip' : endpoint + 'set_vip/' + f.uuid),
                    blocks: [
                        el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: central ? tr.centralNote : tr.policyNote})]),
                        frm.isNew ? null : OSPolicy.Refs.block('vip', frm.uuid)
                    ],
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.policies},
                        {href: '/ui/policy/system_settings', icon: 'fa-sliders', text: tr.settings}
                    ]
                }),
                onLoaded: (f) => O.compactHelp(f)
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="vip_page">
    <ul class="ospl-pagetabs" id="vip_tabs" aria-label="{{ lang._('Virtual IP type') }}">
        <li class="active osp-inet"><a href="#" data-family="inet">{{ lang._('Virtual IP') }}</a></li>
        <li class="osp-inet6"><a href="#" data-family="inet6">{{ lang._('IPv6 Virtual IP') }}</a></li>
    </ul>
    <div id="vip_list"></div>
    <div id="vip_editor"></div>
</div>
