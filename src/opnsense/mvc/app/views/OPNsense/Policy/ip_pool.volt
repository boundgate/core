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
 # Policy & Objects: IP Pools, source NAT address pools of the firewall policies in policy-based NAT mode (model
 # OPNsense.Policy.IpPool, see boundgate/docs-internal/nat-modes.md). Tabs IP Pool / IPv6 IP Pool, cards, types Overload,
 # One-to-One, Fixed Port Range (Port Block Allocation is shown but not supported by pf), IPv6: Overload, One-to-One,
 # One-to-One (1:1, stored as nptv6: address, range or network mapped by position). Associated interface, NAT64 (IPv4) / NAT46 (IPv6) sources. One URL for the list and
 # the full page editor (#new, #edit=<uuid>, #clone=<uuid>).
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
        const endpoint = '/api/policy/ip_pool/';
        const pageUrl = '/ui/policy/ip_pool';
        const flashKey = 'ospolicy.flash.ip_pool';
        const NAT_MODE = "{{ natMode }}";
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
            notFound: "{{ lang._('The requested IP pool does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}"
        });
        const tr = {
            name: "{{ lang._('Name') }}",
            comments: "{{ lang._('Comments') }}",
            range: "{{ lang._('External IP Range') }}",
            type: "{{ lang._('Type') }}",
            arp: "{{ lang._('ARP Reply') }}",
            ref: "{{ lang._('Ref.') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            cardPools: "{{ lang._('IP Pools') }}",
            cardAddresses: "{{ lang._('External addresses') }}",
            cardUsed: "{{ lang._('Used by policies') }}",
            titleNew: "{{ lang._('New Dynamic IP Pool') }}",
            titleEdit: "{{ lang._('Edit Dynamic IP Pool') }}",
            titleClone: "{{ lang._('Clone Dynamic IP Pool') }}",
            startip: "{{ lang._('External IP Range: first') }}",
            endip: "{{ lang._('External IP Range: last') }}",
            rangeHelp: "{{ lang._('The addresses the sources are translated to. Addresses that are no address of this firewall must be routed to it, or answered with ARP Reply.') }}",
            sourceStart: "{{ lang._('Internal IP Range: first') }}",
            sourceEnd: "{{ lang._('Internal IP Range: last') }}",
            sourceHelp: "{{ lang._('Each internal address gets its own external address and port block (at most 256 internal addresses).') }}",
            startport: "{{ lang._('Port range: first') }}",
            endport: "{{ lang._('Port range: last') }}",
            blockSize: "{{ lang._('Block Size') }}",
            blocks: "{{ lang._('Blocks Per User') }}",
            pbaNa: "{{ lang._('Not supported: the packet filter can not allocate port blocks on demand') }}",
            typeHelp: "{{ lang._('Overload: many sources share the pool, ports are translated. One-to-One: one external address per source, no port translation. Fixed Port Range: every internal address gets a fixed external address and port block.') }}",
            typeHelp6: "{{ lang._('Overload: many sources share the pool, ports are translated. One-to-One (1:1): every internal address gets its own external address, mapped by position (also known as NPTv6).') }}",
            internalPrefix: "{{ lang._('Internal address/range') }}",
            externalPrefix: "{{ lang._('External address/range') }}",
            nptHelp: "{{ lang._('An address, a range (first-last) or a network, mapped by position onto an external side of the same size: 2001:db8:5000::1 to 2001:db8:6a01::1, ::178 to ::178; 2001:db8:5000::10-2001:db8:5000::20 to 2001:db8:6a01::110-2001:db8:6a01::120; 2001:db8:5000::/64 to 2001:db8:6a01::/64 (host bits kept). Unlike stateless NPTv6 (RFC 6296) the translation is stateful, without port translation: only sessions started from the inside are translated; inbound sessions need a virtual IP (address, range or network) and a policy.') }}",
            nptLabel: "{{ lang._('One-to-One (1:1)') }}",
            iface: "{{ lang._('Associated interface') }}",
            ifaceHelp: "{{ lang._('The pool translates only towards this outgoing interface (e.g. one pool per SD-WAN member, with the addresses of that member). Empty: every outgoing interface.') }}",
            ifaceAny: "{{ lang._('Any outgoing interface') }}",
            nat64: "{{ lang._('NAT64') }}",
            nat64Help: "{{ lang._('Source addresses of NAT64 policies: IPv6 clients are translated to these IPv4 addresses.') }}",
            nat46: "{{ lang._('NAT46') }}",
            nat46Help: "{{ lang._('Source addresses of NAT46 policies: IPv4 clients are translated to these IPv6 addresses. A /96 range embeds the IPv4 address of the client.') }}",
            arpHelp: "{{ lang._('Answer ARP requests for the pool addresses that are no address of this firewall (IPv4, connected networks).') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            tabV4: "{{ lang._('IP Pool') }}",
            tabV6: "{{ lang._('IPv6 IP Pool') }}",
            empty: "{{ lang._('No IP pools yet. Policies translate to the outgoing interface address unless a pool is selected.') }}",
            createFirst: "{{ lang._('Create New IP Pool') }}",
            refPolicy: "{{ lang._('Firewall Policy') }}",
            whereUsed: "{{ lang._('Firewall policies') }}",
            mapping: "{{ lang._('Port mapping') }}",
            internal: "{{ lang._('Internal') }}",
            external: "{{ lang._('External') }}",
            ports: "{{ lang._('Ports') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            vips: "{{ lang._('Virtual IPs') }}",
            settings: "{{ lang._('Settings') }}",
            centralNote: "{{ lang._('Central NAT is active: IP pools are used by firewall policies in policy-based NAT mode (System: Settings, Central SNAT off). Central SNAT rules translate to addresses or networks.') }}",
            deleteRefused: "{{ lang._('Not deleted') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const route = O.watchRoute();
        O.page('#pool_page');
        const famKey = 'ospolicy.ippool.family';
        const query = new URLSearchParams(window.location.search);
        /* ?family= (create from a picker): the IP version of the new pool */
        let family = query.get('family') === 'inet6' || query.get('family') === 'inet' ? query.get('family')
            : (sessionStorage.getItem(famKey) === 'inet6' ? 'inet6' : 'inet');
        /* IP versions (System > Settings): the tab of a turned off version is hidden, show the other one */
        if (window.OSPolicyIpVersions && window.OSPolicyIpVersions[family] === false) {
            family = family === 'inet6' ? 'inet' : 'inet6';
        }
        const refsOf = (row) => (row.refs || []).map((r) => ({kind: tr.refPolicy, name: r.name + ' (' + r.sequence + ')', url: '/ui/policy/policy_edit/' + r.uuid}));
        const rangeText = (r) => (r.type === 'nptv6' ? String(r.internal_prefix || '') + ' -> ' + String(r.external_prefix || '')
            : (r.startip === r.endip ? String(r.startip) : r.startip + ' - ' + r.endip));
        let names = {};

        O.interfaceNames().then(function(result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('pool_editor').hidden = true;
                buildList();
            } else {
                ['pool_tabs', 'pool_list', 'pool_cards', 'pool_notice'].forEach((id) => { document.getElementById(id).hidden = true; });
                /* edit / clone: the family of the pool itself (labels, types), new: the selected tab */
                const uuid = route.mode === 'edit' || route.mode === 'clone' ? route.uuid : '';
                (uuid ? L.api.get(endpoint + 'get_pool/' + encodeURIComponent(uuid), {}, true) : Promise.resolve(null)).then(function(res) {
                    const rec = res && res.ok && res.data ? res.data.pool : null;
                    if (rec) {
                        const sel = OSPolicy.model.isOptionMap(rec.type) ? (OSPolicy.model.selected(rec.type)[0] || '') : String(rec.type || '');
                        const addr = sel === 'nptv6' ? String(rec.external_prefix || '') : String(rec.startip || '');
                        if (sel === 'nptv6' || addr.indexOf(':') !== -1) {
                            family = 'inet6';
                        } else if (addr !== '') {
                            family = 'inet';
                        }
                    }
                    buildEditor(route);
                });
            }
        });

        function buildList() {
            const notice = document.getElementById('pool_notice');
            if (NAT_MODE !== 'policy') {
                notice.appendChild(el('div', {class: 'alert alert-info ospl-inline-alert'}, [util.icon('fa-info-circle'), ' ', tr.centralNote]));
            } else {
                notice.hidden = true;
            }
            const cards = document.getElementById('pool_cards');
            const tabs = document.getElementById('pool_tabs');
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
            function paintCards(rows) {
                util.clear(cards);
                const count = (r) => {
                    if (r.type === 'nptv6') {
                        /* a whole prefix: counted as one pool, not by addresses */
                        return 0;
                    }
                    const a = String(r.startip || '');
                    const b = String(r.endip || '');
                    if (a.indexOf(':') !== -1) {
                        return a === b ? 1 : 0;
                    }
                    const n = (ip) => ip.split('.').reduce((acc, o) => acc * 256 + Number(o), 0);
                    return Math.max(0, n(b) - n(a) + 1);
                };
                const used = rows.filter((r) => (r.refs || []).length > 0).length;
                [[rows.length, tr.cardPools], [rows.reduce((s, r) => s + count(r), 0), tr.cardAddresses], [used, tr.cardUsed]].forEach(function(item) {
                    cards.appendChild(el('div', {class: 'ospo-card'}, [
                        el('div', {class: 'ospo-card-value', text: String(item[0])}),
                        el('div', {class: 'ospo-card-label', text: item[1]})
                    ]));
                });
            }
            const autoApply = OSPolicy.AutoApply.attach('#pool_list', {
                retryUrl: '/api/policy/policy/apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey
            });
            const refsT = OSPolicy.Refs.tracker('ippool', (r) => r.uuid, (r) => r.name);
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 2, fixed: true, render: (r) => O.nameCell(r.name, 'fa-tint', r.comments), text: (r) => r.name},
                {id: 'range', title: tr.range, minWidth: 160, grow: 2, priority: 1, text: rangeText},
                refsT.column({title: tr.ref}),
                {id: 'type', title: tr.type, minWidth: 120, grow: 1, priority: 2, text: (r) => L.plainText(r['%type'] || r.type)},
                {id: 'interface', title: tr.iface, minWidth: 110, grow: 1, priority: 4,
                    text: (r) => (r.interface ? O.ifLabel(names, r.interface, r['%interface'] || r.interface) : '')},
                {
                    id: 'arp', title: tr.arp, minWidth: 100, grow: 0.5, priority: 3,
                    render: (r) => L.boolIcon(String(r.arp_reply) === '1', tr.enabled, tr.disabled),
                    text: (r) => (String(r.arp_reply) === '1' ? tr.enabled : tr.disabled)
                }
            ];
            const list = new O.List('#pool_list', {
                id: 'ip_pool2',
                load: () => refsT.load(L.api.search(endpoint + 'search_pool').then(function(rows) {
                    const result = (rows || []).filter((r) => (r.family || 'inet') === family);
                    paintCards(result);
                    return result;
                })),
                columns: columns,
                views: [{id: 'name', label: tr.name}],
                defaultView: 'name',
                isDisabled: () => false,
                label: (r) => r.name,
                removeBlocked: refsT.removeBlocked,
                onRemoveBlocked: refsT.onRemoveBlocked,
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_pool/' + encodeURIComponent(row.uuid), d)))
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

        function buildEditor(rt) {
            O.formUi();
            const typeIs = (types) => ({field: 'type', is: types});
            const v6 = family === 'inet6';
            const notNpt = {field: 'type', not: 'nptv6'};
            /* types of the pool's IP version (IPv6 like the reference: Overload, One-to-One (1:1) = nptv6) */
            const typeOptions = (fs, modelOptions) => modelOptions.filter(function(o) {
                if (o.value === '') {
                    return false;
                }
                return v6 ? ['overload', 'nptv6'].indexOf(o.value) !== -1 : o.value !== 'nptv6';
            }).map((o) => (o.value === 'port-block-allocation'
                ? Object.assign({}, o, {disabled: true, label: o.label + ' (' + tr.pbaNa + ')'})
                : (o.value === 'nptv6' ? Object.assign({}, o, {label: tr.nptLabel}) : o)));
            const sections = [
                {
                    id: 'pool', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 63},
                        {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                        {id: 'type', type: 'select', label: tr.type, help: v6 ? tr.typeHelp6 : tr.typeHelp, options: typeOptions},
                        {id: 'startip', type: 'text', ip: 'host', label: tr.startip, required: true, hint: v6 ? '2001:db8::10' : '203.0.113.10', help: tr.rangeHelp,
                            visibleWhen: notNpt},
                        {id: 'endip', type: 'text', ip: 'host', label: tr.endip, required: true, hint: v6 ? '2001:db8::1f' : '203.0.113.20', visibleWhen: notNpt},
                        {id: 'internal_prefix', type: 'text', ip: 'network', label: tr.internalPrefix, required: true, hint: '2001:db8:0:5000::178', help: tr.nptHelp,
                            optional: true, visibleWhen: typeIs('nptv6'), clearWhenHidden: true},
                        {id: 'external_prefix', type: 'text', ip: 'network', label: tr.externalPrefix, required: true, hint: '2001:db8:100:6a01::178',
                            optional: true, visibleWhen: typeIs('nptv6'), clearWhenHidden: true},
                        {id: 'source_startip', type: 'text', ip: 'host', label: tr.sourceStart, required: true, hint: '192.0.2.10', help: tr.sourceHelp,
                            visibleWhen: typeIs('fixed-port-range'), clearWhenHidden: true},
                        {id: 'source_endip', type: 'text', ip: 'host', label: tr.sourceEnd, required: true, hint: '192.0.2.50',
                            visibleWhen: typeIs('fixed-port-range'), clearWhenHidden: true},
                        {id: 'startport', type: 'number', label: tr.startport, visibleWhen: typeIs(['fixed-port-range', 'port-block-allocation'])},
                        {id: 'endport', type: 'number', label: tr.endport, visibleWhen: typeIs(['fixed-port-range', 'port-block-allocation'])},
                        {id: 'block_size', type: 'number', label: tr.blockSize, visibleWhen: typeIs('port-block-allocation')},
                        {id: 'blocks_per_user', type: 'number', label: tr.blocks, visibleWhen: typeIs('port-block-allocation')},
                        {
                            id: 'interface', type: 'select', label: tr.iface, help: tr.ifaceHelp, optional: true,
                            options: (fs, modelOptions) => [{value: '', label: tr.ifaceAny}].concat(modelOptions.filter((o) => o.value !== '')
                                .map((o) => Object.assign({}, o, {label: O.ifLabel(names, o.value, o.label)})))
                        },
                        v6 ? null : {id: 'nat64', type: 'switch', label: tr.nat64, help: tr.nat64Help, onLabel: tr.on, offLabel: tr.off, optional: true,
                            visibleWhen: typeIs(['overload', 'one-to-one']), clearWhenHidden: true, emptyValue: '0'},
                        v6 ? {id: 'nat46', type: 'switch', label: tr.nat46, help: tr.nat46Help, onLabel: tr.on, offLabel: tr.off, optional: true,
                            visibleWhen: typeIs(['overload', 'one-to-one']), clearWhenHidden: true, emptyValue: '0'} : null,
                        /* ARP: IPv4 only (IPv6 neighbour discovery proxying is not done) */
                        v6 ? null : {id: 'arp_reply', type: 'switch', label: tr.arp, help: tr.arpHelp, onLabel: tr.on, offLabel: tr.off}
                    ].filter(Boolean)
                }
            ];
            function mappingBlock(frm) {
                if (frm.isNew || frm.get('type') !== 'fixed-port-range') {
                    return null;
                }
                const box = el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: tr.mapping})]);
                L.api.get(endpoint + 'fixed_ports/' + encodeURIComponent(frm.uuid), {}, true).then(function(res) {
                    const rows = res.ok && res.data && Array.isArray(res.data.rows) ? res.data.rows : [];
                    const table = el('table', {class: 'table table-condensed ospo-refs-table'}, [
                        el('tr', {}, [el('th', {text: tr.internal}), el('th', {text: tr.external}), el('th', {text: tr.ports})])
                    ].concat(rows.slice(0, 64).map((r) => el('tr', {}, [el('td', {text: r.internal}), el('td', {text: r.external}), el('td', {text: r.ports})]))));
                    box.appendChild(table);
                });
                return box;
            }
            const form = new OSPolicy.Form('#pool_editor', {
                modelKey: 'pool',
                getUrl: endpoint + 'get_pool/',
                addUrl: endpoint + 'add_pool',
                setUrl: endpoint + 'set_pool/',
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
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_pool' : endpoint + 'set_pool/' + f.uuid),
                    blocks: [
                        frm.isNew ? null : OSPolicy.Refs.block('ippool', frm.uuid),
                        mappingBlock(frm)
                    ],
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.policies},
                        {href: '/ui/policy/vip', icon: 'fa-random', text: tr.vips},
                        {href: '/ui/policy/system_settings', icon: 'fa-sliders', text: tr.settings}
                    ]
                }),
                onLoaded: function(f) {
                    O.compactHelp(f);
                    /* created from a NAT46 / NAT64 central SNAT rule: the flag the rule needs */
                    ['nat64', 'nat46'].forEach(function(flag) {
                        if (f.isNew && query.get(flag) === '1' && f.fieldset.field(flag)) {
                            f.set(flag, '1');
                        }
                    });
                }
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="pool_page">
    <ul class="ospl-pagetabs" id="pool_tabs" aria-label="{{ lang._('IP pool type') }}">
        <li class="active osp-inet"><a href="#" data-family="inet">{{ lang._('IP Pool') }}</a></li>
        <li class="osp-inet6"><a href="#" data-family="inet6">{{ lang._('IPv6 IP Pool') }}</a></li>
    </ul>
    <div id="pool_notice"></div>
    <div id="pool_cards" class="ospo-cards"></div>
    <div id="pool_list"></div>
    <div id="pool_editor"></div>
</div>
