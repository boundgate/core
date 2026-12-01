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
 # Central SNAT: one URL for the list and the full page editor (#new, #edit=<uuid>, #clone=<uuid>).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
{{ partial('OPNsense/PolicyReport/hovercard') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/central_snat/';
        const pageUrl = '/ui/policy/central_snat';
        /* changes are applied on save (AutoApplyTrait), the list page shows the result of the editor's save */
        const flashKey = 'ospolicy.flash.central_snat';
        sessionStorage.removeItem('ospolicy.pending.central_snat');
        const formXml = {{ formDialogRule|json_encode }};
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const decode = (obj) => { Object.keys(obj).forEach((k) => { obj[k] = util.decodeEntities(String(obj[k])); }); return obj; };

        /* editor layout of the Firewall Policy editor: strings of the (i) help, Info tab, docked picker and info panel */
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}"
        });

        OSPolicy.setI18n({
            groupCount: "%s",
            refEdit: "{{ lang._('Edit') }}",
            refShow: "{{ lang._('Show in list') }}",
            refOpen: "{{ lang._('Open page') }}",
            refAddress: "{{ lang._('Address') }}",
            refService: "{{ lang._('Service') }}",
            refServiceGroup: "{{ lang._('Service group') }}",
            refInterface: "{{ lang._('Interface') }}",
            refThreatFeed: "{{ lang._('Threat feed') }}",
            refCountry: "{{ lang._('Country') }}",
            refAny: "{{ lang._('any') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested rule does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            hiddenIncompatible: "{{ lang._('%s hidden: not compatible with the selected IP version') }}",
            incompatible: "{{ lang._('Not compatible with the selected IP version') }}",
            use: "{{ lang._('Use %s') }}",
            newAddress: "{{ lang._('New Address') }}",
            newCountries: "{{ lang._('New Country Address') }}",
            newService: "{{ lang._('New Service') }}"
        });

        const tr = decode({
            id: "{{ lang._('ID') }}",
            name: "{{ lang._('Name') }}",
            from: "{{ lang._('From') }}",
            to: "{{ lang._('To') }}",
            source: "{{ lang._('Source Address') }}",
            destination: "{{ lang._('Destination Address') }}",
            service: "{{ lang._('Service') }}",
            translation: "{{ lang._('Translated Address') }}",
            staticPort: "{{ lang._('Static port') }}",
            log: "{{ lang._('Log') }}",
            comments: "{{ lang._('Comments') }}",
            versionView: "{{ lang._('By IP Version') }}",
            pairView: "{{ lang._('Grouped by Interface Pair') }}",
            sequenceView: "{{ lang._('By Sequence') }}",
            all: "{{ lang._('all') }}",
            any: "{{ lang._('any') }}",
            ipPool: "{{ lang._('IP pool') }}",
            allServices: "{{ lang._('ALL') }}",
            noNat: "{{ lang._('No NAT') }}",
            outgoing: "{{ lang._('Outgoing interface address') }}",
            yes: "{{ lang._('Yes') }}",
            no: "{{ lang._('No') }}",
            logOn: "{{ lang._('Logged') }}",
            logOff: "{{ lang._('Not logged') }}",
            policyOff: "{{ lang._('The policy engine is disabled. Central SNAT rules are only applied while the policy engine is enabled in Firewall Policy.') }}",
            modeOff: "{{ lang._('Central SNAT is off: policy-based NAT is active, every firewall policy has its own NAT settings. The rules below are kept but not applied. The NAT mode is set with the Central SNAT switch in') }}",
            modeSettings: "{{ lang._('System > Settings') }}",
            helpTitle: "{{ lang._('About Central SNAT') }}",
            help: "{{ lang._('Central SNAT rules are evaluated first match and translate the traffic accepted by the firewall policies; policies always match the original addresses. Traffic accepted by a policy is never translated by the rules on Firewall: NAT: Source NAT, without a matching rule here it leaves untranslated. Rules match on the incoming interface of a firewall policy, the interface must be used as incoming interface in an enabled policy.') }}",
            emptyText: "{{ lang._('No central SNAT rules yet. Traffic accepted by a policy leaves untranslated.') }}",
            createFirst: "{{ lang._('Create New Rule') }}",
            titleNew: "{{ lang._('Create New Central SNAT Rule') }}",
            titleEdit: "{{ lang._('Edit Central SNAT Rule') }}",
            titleClone: "{{ lang._('Clone Central SNAT Rule') }}",
            sectionMatch: "{{ lang._('Match') }}",
            sectionNat: "{{ lang._('NAT') }}",
            sectionOptions: "{{ lang._('Options') }}",
            incoming: "{{ lang._('Incoming Interface') }}",
            outgoingIf: "{{ lang._('Outgoing Interface') }}",
            selectInterfaces: "{{ lang._('Select interfaces') }}",
            ipVersion: "{{ lang._('IP version') }}",
            nat: "{{ lang._('NAT') }}",
            natOn: "{{ lang._('Translate the source address') }}",
            natOff: "{{ lang._('No NAT: leave matching traffic untranslated') }}",
            poolConfig: "{{ lang._('IP Pool Configuration') }}",
            useOutgoing: "{{ lang._('Outgoing Interface') }}",
            useIp: "{{ lang._('IP Address') }}",
            usePool: "{{ lang._('Network / Alias') }}",
            useIpPool: "{{ lang._('Dynamic IP Pool') }}",
            ippoolField: "{{ lang._('IP pool') }}",
            ippoolHelp: "{{ lang._('An IP pool object of the translated IP version (Policy & Objects: IP Pools). A pool with an associated interface applies only towards that outgoing interface, other members of an SD-WAN zone use the next matching rule.') }}",
            ippoolHelpAf: "{{ lang._('NAT64: an IPv4 pool with NAT64 enabled. NAT46: an IPv6 pool with NAT46 enabled.') }}",
            afTranslate: "{{ lang._('NAT46 / NAT64') }}",
            afHelp: "{{ lang._('Translate the IP version: with IPv4 this is a NAT46 rule (IPv4 clients get an IPv6 source), with IPv6 a NAT64 rule (IPv6 clients get an IPv4 source). Such a rule does not translate ordinary traffic, it gives the source address of the firewall policies with NAT46 / NAT64 on these interfaces, in table order.') }}",
            afOn: "{{ lang._('Translate the IP version') }}",
            afOff: "{{ lang._('Off') }}",
            nat46: "{{ lang._('NAT46') }}",
            nat64: "{{ lang._('NAT64') }}",
            target: "{{ lang._('Translated address') }}",
            targetIpHelp: "{{ lang._('A single address, e.g. an IP pool (virtual IP) of the outgoing interface.') }}",
            targetPoolHelp: "{{ lang._('A network or address used as pool, e.g. 203.0.113.0/29. Pool type Prefix maps a network to one of the same length keeping the host bits, e.g. 2001:db8:100:6a01::/64 (NPTv6 style).') }}",
            poolType: "{{ lang._('Pool type') }}",
            srcPort: "{{ lang._('Source port') }}",
            srcPortOn: "{{ lang._('Keep the original port (static)') }}",
            srcPortOff: "{{ lang._('Translate when needed') }}",
            logging: "{{ lang._('Log translated traffic') }}",
            enable: "{{ lang._('Enable this rule') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            addresses: "{{ lang._('Addresses') }}",
            networks: "{{ lang._('Networks') }}",
            countries: "{{ lang._('Countries') }}",
            services: "{{ lang._('Services') }}",
            groups: "{{ lang._('Groups') }}",
            ipPools: "{{ lang._('IP Pools') }}",
            rule: "{{ lang._('Rule') }}",
            uuid: "{{ lang._('UUID') }}",
            sequence: "{{ lang._('Sequence') }}",
            ipPoolsLink: "{{ lang._('Manage IP Pools') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            documentation: "{{ lang._('Documentation') }}"
        });

        const route = O.watchRoute();
        O.page('#snat_page');
        let names = {};

        /* outbound pools: interface virtual IPs (IP Pools page), the tab hides itself without access */
        const poolSource = {
            id: 'ip_pools', label: tr.ipPools, icon: 'fa-tint', optional: true,
            url: '/api/interfaces/vip_settings/search_item',
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => {
                const addr = String(row.address || row.network || '').split('/')[0];
                return {
                    value: addr,
                    label: addr,
                    type: 'pool',
                    description: [row.descr, O.ifLabel(names, row.interface, row['%interface'] || row.interface), row['%mode'] || row.mode]
                        .filter(Boolean).join(' · '),
                    family: util.addressFamily(addr)
                };
            }).filter((row) => row.value) : null)
        };

        O.interfaceNames().then(function(result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('snat_editor').hidden = true;
                buildList();
            } else {
                document.getElementById('snat_list').hidden = true;
                buildEditor(route);
            }
        });

        /* ---------------------------------------------------------------------------- */
        /* list                                                                          */
        /* ---------------------------------------------------------------------------- */

        function buildList() {
            /* interfaces: "port1 (LAN)" linked to the interface (hover card, click edits), "any" stands for all */
            const ifItems = (row, field) => L.pairs(row, field);
            const ifCell = function(row, field) {
                const items = ifItems(row, field);
                if (!items.length || items.some((it) => it.value === 'any')) {
                    return L.chipList([L.chip(items.length ? tr.any : tr.all, 'fa-asterisk', {cls: 'ospl-chip--any'})]);
                }
                return L.chipList(items.map((it) => L.chip(O.ifLabel(names, it.value, it.label), 'fa-exchange',
                    {ref: L.refInterface(it.value), card: ['intf', it.value]})));
            };
            const ifText = function(row, field) {
                const items = ifItems(row, field);
                if (!items.length || items.some((it) => it.value === 'any')) {
                    return items.length ? tr.any : tr.all;
                }
                return items.map((it) => O.ifLabel(names, it.value, it.label)).join(', ');
            };
            /* NAT46 / NAT64 rule: marked next to its translation */
            const afMark = (row) => (String(row.af_translate) === '1' ? ((row.ipprotocol || 'inet') === 'inet6' ? tr.nat64 : tr.nat46) : '');
            const poolName = (row) => L.plainText(row['%ippool'] || row.ippool || '');
            function translation(row) {
                const node = translationNode(row);
                const mark = afMark(row);
                return mark ? el('span', {}, [L.chip(mark, 'fa-exchange', {cls: 'ospl-chip--any'}), ' ', node]) : node;
            }
            function translationNode(row) {
                switch (row.mode) {
                    case 'ippool':
                        return L.chipList([L.chip(poolName(row), 'fa-tint', {ref: {kind: tr.ipPool, list: L.listUrl('/ui/policy/ip_pool', poolName(row))},
                            title: tr.ipPool + ': ' + poolName(row)})]);
                    case 'none':
                        return el('span', {class: 'ospl-muted', text: tr.noNat});
                    case 'ip':
                    case 'pool': {
                        /* the target addresses are IP pools (interface virtual IPs): linked to the IP Pools list */
                        const targets = Array.isArray(row.alias_meta_target) && row.alias_meta_target.length ? row.alias_meta_target
                            : L.splitList(row.target).map((v) => ({value: v, '%value': v}));
                        const chips = L.chipList(targets.map(function(item) {
                            const value = String(item.value || '');
                            if (item.isAlias) {
                                return L.addressChip(item);
                            }
                            const addr = value.split('/')[0];
                            return L.chip(value, 'fa-tint', {ref: {kind: tr.ipPool, list: L.listUrl('/ui/policy/ip_pool', addr)},
                                card: util.addressFamily(addr) ? ['ip', addr] : null, title: tr.ipPool + ': ' + value});
                        }));
                        if (row.mode === 'pool') {
                            chips.appendChild(el('span', {class: 'ospl-muted ospl-sub', text: L.plainText(row['%poolopts'] || row.poolopts)}));
                        }
                        return chips;
                    }
                    default:
                        return el('span', {class: 'ospo-obj'}, [util.icon('fa-sign-out'), el('span', {text: tr.outgoing})]);
                }
            }

            function translationText(row) {
                const mark = afMark(row);
                return (mark ? mark + ' ' : '') + translationPlain(row);
            }
            function translationPlain(row) {
                switch (row.mode) {
                    case 'ippool':
                        return poolName(row);
                    case 'none':
                        return tr.noNat;
                    case 'ip':
                        return L.addressText(row, 'target');
                    case 'pool':
                        return L.addressText(row, 'target') + ' ' + L.plainText(row['%poolopts'] || row.poolopts);
                    default:
                        return tr.outgoing;
                }
            }

            const columns = [
                {id: 'sequence', title: tr.id, minWidth: 52, grow: 0.3, priority: 3, text: (r) => String(r.sequence)},
                {
                    id: 'name', title: tr.name, minWidth: 140, grow: 2, fixed: true,
                    render: (r) => O.nameCell(String(r.name || ''), null, L.plainText(r.description || '')), text: (r) => String(r.name || '')
                },
                {id: 'srcintf', title: tr.from, minWidth: 130, grow: 1, priority: 1, render: (r) => ifCell(r, 'srcintf'), text: (r) => ifText(r, 'srcintf')},
                {id: 'dstintf', title: tr.to, minWidth: 130, grow: 1, priority: 1, render: (r) => ifCell(r, 'dstintf'), text: (r) => ifText(r, 'dstintf')},
                {id: 'source', title: tr.source, minWidth: 130, grow: 2, priority: 2, render: (r) => L.addressChips(r, 'source'), text: (r) => L.addressText(r, 'source')},
                {id: 'destination', title: tr.destination, minWidth: 130, grow: 2, priority: 2, render: (r) => L.addressChips(r, 'destination'), text: (r) => L.addressText(r, 'destination')},
                {id: 'translation', title: tr.translation, minWidth: 170, grow: 2, priority: 1, render: translation, text: translationText},
                {id: 'services', title: tr.service, minWidth: 100, grow: 1, priority: 3, render: (r) => L.serviceChips(r, 'services', tr.allServices), text: (r) => L.serviceText(r, 'services', tr.allServices)},
                {
                    id: 'static_port', title: tr.staticPort, visible: false, minWidth: 90, grow: 0.3, align: 'center', priority: 4,
                    render: (r) => L.boolIcon(r.static_port === '1', tr.yes, tr.no), text: (r) => (r.static_port === '1' ? tr.yes : tr.no)
                },
                {
                    id: 'log', title: tr.log, minWidth: 52, grow: 0.3, align: 'center', priority: 4,
                    render: (r) => L.boolIcon(r.log === '1', tr.logOn, tr.logOff, 'fa-file-text-o', 'fa-minus'), text: (r) => (r.log === '1' ? tr.log : '')
                },
                {id: 'description', title: tr.comments, visible: false, minWidth: 120, priority: 4, text: (r) => L.plainText(r.description || '')}
            ];

            const pairKey = (row) => L.splitList(row.srcintf).join(',') + '→' + L.splitList(row.dstintf).join(',');
            const pairLabel = (row) => ifText(row, 'srcintf') + '  →  ' + ifText(row, 'dstintf');

            function showHelp() {
                BootstrapDialog.show({
                    title: tr.helpTitle, message: $(el('p', {text: tr.help})), type: BootstrapDialog.TYPE_INFO,
                    buttons: [{label: OSPolicy.i18n.close, action: (d) => d.close()}]
                });
            }

            const autoApply = OSPolicy.AutoApply.attach('#snat_list', {
                retryUrl: endpoint + 'apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey,
                onApplied: () => list.reload()
            });
            const defer = OSPolicy.AutoApply.defer;
            const list = new O.List('#snat_list', {
                id: 'central_snat',
                load: () => L.api.search(endpoint + 'search_rule').then((rows) => rows || []),
                columns: columns,
                views: [
                    {id: 'version', label: tr.versionView, groupBy: (r) => r.ipprotocol || 'inet', groupLabel: (key) => (key === 'inet6' ? 'IPv6' : 'IPv4'), movable: true},
                    {id: 'pair', label: tr.pairView, groupBy: pairKey, groupLabel: (key, rows) => (rows.length ? pairLabel(rows[0]) : key), movable: true},
                    {id: 'sequence', label: tr.sequenceView, movable: true}
                ],
                defaultView: 'version',
                label: (row) => row.sequence + ' ' + row.name,
                tools: [{icon: 'fa-question-circle', title: tr.helpTitle, onClick: showHelp}],
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(endpoint + 'del_rule/' + encodeURIComponent(row.uuid), d))),
                    toggle: (rows, enable) => autoApply.batch(rows,
                        (row, d) => L.api.post(defer(endpoint + 'toggle_rule/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                    move: (uuids, before) => autoApply.wrap(L.api.post(endpoint + 'move_rule_before/' + uuids.join(',') + '/' + encodeURIComponent(before))),
                    moveEnd: (uuids) => autoApply.wrap(L.api.post(endpoint + 'move_rule_end/' + uuids.join(',')))
                },
                empty: {text: tr.emptyText, createLabel: tr.createFirst}
            });
            list.reload();

            ajaxGet(endpoint + 'status', [], function(data) {
                if (data && data.nat_mode === 'policy') {
                    list.setNotice([
                        util.icon('fa-info-circle'),
                        el('span', {}, [' ' + tr.modeOff + ' ', el('a', {href: '/ui/policy/system_settings', text: tr.modeSettings}), '.'])
                    ], 'info');
                } else if (data && !data.policy_enabled) {
                    list.setNotice([util.icon('fa-exclamation-triangle'), tr.policyOff], 'warning');
                }
            });
        }

        /* ---------------------------------------------------------------------------- */
        /* full page editor                                                              */
        /* ---------------------------------------------------------------------------- */

        function buildEditor(rt) {
            O.formUi();
            const P = OSPolicy.Picker.presets;
            let form = null;
            const familyFilter = (row) => util.familyCompatible(row.family, form ? form.get('ipprotocol') : '');
            const isAf = () => !!form && form.get('af_translate') === '1';
            /* family of the translated (source) address: the other one for NAT46 / NAT64 */
            const natFamily = () => {
                const fam = form ? form.get('ipprotocol') : '';
                return isAf() ? (fam === 'inet6' ? 'inet' : 'inet6') : fam;
            };
            const targetFilter = (row) => util.familyCompatible(row.family, natFamily());
            const ippoolFilter = function(row) {
                if (!row.family || row.family !== natFamily()) {
                    return false;
                }
                if (isAf()) {
                    return String(form.get('ipprotocol') === 'inet6' ? row.nat64 : row.nat46) === '1';
                }
                return row.type_ !== 'port-block-allocation';
            };
            const ippoolSource = {
                id: 'ip_pool_objects', label: tr.ipPools, icon: 'fa-tint', url: '/api/policy/ip_pool/search_pool',
                /* "+ Create": the IP pool editor of the translated IP version (NAT64 / NAT46 flag preset) */
                create: {
                    title: tr.ipPools,
                    editor: () => '/ui/policy/ip_pool?family=' + (natFamily() === 'inet6' ? 'inet6' : 'inet') +
                        (isAf() ? '&' + (natFamily() === 'inet' ? 'nat64' : 'nat46') + '=1' : '') + '#new'
                },
                transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                    value: row.uuid, label: row.name, type: 'pool', family: row.family || null, nat64: row.nat64, nat46: row.nat46, type_: row.type,
                    description: [row.type === 'nptv6' ? row.internal_prefix + ' -> ' + row.external_prefix
                        : (row.startip === row.endip ? row.startip : row.startip + ' - ' + row.endip), row['%type'] || row.type].join(' · ')
                })) : null)
            };
            const ifLabels = {};
            Object.keys(names).forEach((key) => { ifLabels[key] = names[key]; });
            ifLabels.any = tr.any;
            /* "any" (every interface) stands alone, the model refuses it combined with others */
            const interfacePicker = {title: tr.selectInterfaces, icon: 'fa-exchange', interfaces: true, exclusive: ['any'], labels: ifLabels};
            const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
            const addressPicker = {
                sources: [
                    P.addresses({label: tr.addresses, exclude: notManaged}),
                    P.networks({label: tr.networks, endpoint: endpoint + 'list_network_select_options'}),
                    P.countries({label: tr.countries})
                ],
                exclusive: ['any'], emptyValue: ['any'], labels: {any: tr.all}, filter: familyFilter
            };
            const recordMode = (fs) => {
                const raw = fs.record.mode;
                return OSPolicy.model.isOptionMap(raw) ? (OSPolicy.model.selected(raw)[0] || 'interface_address') : String(raw || 'interface_address');
            };

            const sections = [
                {
                    id: 'match', title: '', fields: [
                        {id: 'name', type: 'text', required: true, maxlength: 64, label: tr.name},
                        {id: 'srcintf', type: 'picker', required: true, label: tr.incoming, picker: interfacePicker},
                        {id: 'dstintf', type: 'picker', required: true, label: tr.outgoingIf, picker: interfacePicker},
                        {id: 'ipprotocol', type: 'toggle', label: tr.ipVersion, advanced: false},
                        {id: 'af_translate', type: 'switch', label: tr.afTranslate, help: tr.afHelp, onLabel: tr.afOn, offLabel: tr.afOff, optional: true},
                        {id: 'source', type: 'picker', required: true, label: tr.source, picker: addressPicker},
                        {id: 'destination', type: 'picker', required: true, label: tr.destination, picker: addressPicker},
                        {
                            id: 'services', type: 'picker', label: tr.service,
                            picker: {
                                sources: [P.services({label: tr.services, type: 'service'}), P.services({label: tr.groups, type: 'group'})],
                                emptyLabel: tr.allServices, filter: familyFilter
                            }
                        }
                    ]
                },
                {
                    id: 'nat', title: tr.sectionNat, fields: [
                        {
                            /* NAT46 / NAT64 always translates: no "No NAT" */
                            id: 'nat', type: 'switch', label: tr.nat, local: true, onLabel: tr.natOn, offLabel: tr.natOff,
                            default: (fs) => (recordMode(fs) === 'none' ? '0' : '1'),
                            visibleWhen: {field: 'af_translate', not: '1'}
                        },
                        {
                            id: 'mode', type: 'toggle', label: tr.poolConfig,
                            visibleWhen: (values) => values.nat === '1' || values.af_translate === '1',
                            fromModel: (raw) => {
                                const sel = OSPolicy.model.isOptionMap(raw) ? (OSPolicy.model.selected(raw)[0] || '') : String(raw || '');
                                return sel === 'none' || sel === '' ? 'interface_address' : sel;
                            },
                            options: [
                                {value: 'interface_address', label: tr.useOutgoing},
                                {value: 'ip', label: tr.useIp},
                                {value: 'pool', label: tr.usePool},
                                {value: 'ippool', label: tr.useIpPool}
                            ]
                        },
                        {
                            id: 'ippool', type: 'picker', label: tr.ippoolField, required: true, clearWhenHidden: true, optional: true,
                            help: (fs) => (fs.get('af_translate') === '1' ? tr.ippoolHelpAf : tr.ippoolHelp),
                            visibleWhen: (values) => (values.nat === '1' || values.af_translate === '1') && values.mode === 'ippool',
                            picker: {multiple: false, sources: [ippoolSource], filter: ippoolFilter}
                        },
                        {
                            id: 'target', type: 'picker', label: tr.target, required: true, clearWhenHidden: true,
                            help: (fs) => (fs.get('mode') === 'pool' ? tr.targetPoolHelp : tr.targetIpHelp),
                            visibleWhen: (values) => (values.nat === '1' || values.af_translate === '1') && ['ip', 'pool'].indexOf(values.mode) !== -1,
                            picker: {
                                multiple: false,
                                sources: [poolSource, P.addresses({label: tr.addresses, exclude: notManaged})],
                                filter: targetFilter
                            }
                        },
                        {
                            id: 'poolopts', type: 'toggle', label: tr.poolType,
                            visibleWhen: (values) => (values.nat === '1' || values.af_translate === '1') && values.mode === 'pool'
                        },
                        {
                            id: 'static_port', type: 'switch', label: tr.srcPort, onLabel: tr.srcPortOn, offLabel: tr.srcPortOff,
                            /* pf af-to and prefix translation keep / choose the ports themselves */
                            visibleWhen: (values) => values.nat === '1' && values.af_translate !== '1' &&
                                !(values.mode === 'pool' && values.poolopts === 'bitmask'),
                            clearWhenHidden: true, emptyValue: '0'
                        }
                    ]
                },
                {
                    id: 'options', title: tr.sectionOptions, fields: [
                        {id: 'log', type: 'switch', label: tr.logging, onLabel: tr.logOn, offLabel: tr.logOff},
                        {id: 'description', type: 'text', label: tr.comments, maxlength: 255},
                        {id: 'enabled', type: 'switch', label: tr.enable, onLabel: tr.enabled, offLabel: tr.disabled},
                        {id: 'sequence', type: 'text', label: tr.sequence, advanced: true}
                    ]
                }
            ];

            function snatBeforeSave(record, f) {
                if (f.get('nat') !== '1' && f.get('af_translate') !== '1') {
                    record.mode = 'none';
                }
                return record;
            }

            function renderAside(frm, node) {
                return O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_rule' : endpoint + 'set_rule/' + f.uuid),
                    beforeSave: snatBeforeSave,
                    blocks: [frm.isNew ? null : el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: tr.rule}),
                        el('dl', {class: 'osp-kv osp-kv--table'}, [
                            el('dt', {text: tr.id}), el('dd', {text: String(frm.record.sequence || '')}),
                            el('dt', {text: tr.uuid}), el('dd', {class: 'osp-mono', text: frm.uuid})
                        ])
                    ])],
                    links: [
                        {href: '/ui/policy/ip_pool', icon: 'fa-tint', text: tr.ipPools},
                        {href: '/ui/policy/address', icon: 'fa-list-alt', text: tr.addresses},
                        {href: '/ui/policy/service', icon: 'fa-plug', text: tr.services},
                        {href: '/ui/policy/policy', icon: 'fa-shield', text: tr.policies},
                        {href: 'https://docs.boundgate.org/guides/central-snat/', icon: 'fa-book', text: tr.documentation, external: true}
                    ]
                });
            }

            form = new OSPolicy.Form('#snat_editor', {
                modelKey: 'rule',
                getUrl: endpoint + 'get_rule/',
                addUrl: endpoint + 'add_rule',
                setUrl: endpoint + 'set_rule/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                formXml: formXml,
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: renderAside,
                onLoaded: (f) => O.compactHelp(f),
                beforeSave: snatBeforeSave,
                onChange: function(id) {
                    if (id === 'ipprotocol' || id === 'af_translate') {
                        ['source', 'destination', 'services', 'target', 'ippool'].forEach(function(field) {
                            const widget = form.fieldset.widgets[field];
                            if (widget && widget.refresh) {
                                widget.refresh();
                            }
                        });
                    }
                    if (id === 'mode') {
                        /* help text of the translated address depends on the mode */
                        const row = form.fieldset.rows.target;
                        const help = row ? row.querySelector('.osp-help') : null;
                        if (help) {
                            help.textContent = form.get('mode') === 'pool' ? tr.targetPoolHelp : tr.targetIpHelp;
                        }
                    }
                }
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="snat_page">
    <div id="snat_list"></div>
    <div id="snat_editor"></div>
</div>
