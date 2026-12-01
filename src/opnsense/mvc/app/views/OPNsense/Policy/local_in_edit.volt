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

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/localin_confirm.js') }}"></script>
<style>
    /* Local-In rollback timer banner / rollback notice (localin_confirm.js) */
    .lic-banner .alert { margin-bottom: 10px; }
    .lic-banner .lic-buttons { margin-left: 10px; display: inline-flex; gap: 6px; }
    .lic-banner .lic-msg { margin-top: 4px; }
    .lic-banner .lic-restored { margin: 4px 0 6px 18px; padding: 0; }
</style>

<style>
    .lip-back {
        display: flex;
        align-items: center;
        gap: .6em;
        padding: 10px 16px 0;
        font-size: 14px;
    }
    .lip-back a {
        display: inline-flex;
        align-items: center;
        gap: .3em;
    }
    .lip-back .lip-back-sep {
        opacity: .5;
    }
</style>

<script>
    $(document).ready(function() {
        /* uuids are validated (hex and dashes only) by LocalInEditController */
        const itemUuid = '{{ itemUuid }}';
        const cloneUuid = '{{ cloneUuid }}';
        const endpoint = '/api/policy/local_in/';
        const listUrl = '/ui/policy/local_in';
        const formXml = {{ formJson }};
        const util = OSPolicy.util;
        const presets = OSPolicy.Picker.presets;

        OSPolicy.setI18n({
            save: "{{ lang._('Save') }}",
            saving: "{{ lang._('Saving...') }}",
            cancel: "{{ lang._('Cancel') }}",
            close: "{{ lang._('Close') }}",
            done: "{{ lang._('Done') }}",
            loading: "{{ lang._('Loading...') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            validationFailed: "{{ lang._('Please correct the highlighted fields.') }}",
            saveFailed: "{{ lang._('The Local-In policy could not be saved.') }}",
            loadFailed: "{{ lang._('The Local-In policy could not be loaded.') }}",
            notFound: "{{ lang._('The requested Local-In policy does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            required: "{{ lang._('required') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            search: "{{ lang._('Search') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            hiddenIncompatible: "{{ lang._('%s hidden: not compatible with the selected IP version') }}",
            incompatible: "{{ lang._('Not compatible with the selected IP version') }}",
            use: "{{ lang._('Use %s') }}",
            selected: "{{ lang._('%s selected') }}",
            newAddress: "{{ lang._('New Address') }}",
            newCountries: "{{ lang._('New Country Address') }}",
            newService: "{{ lang._('New Service') }}",
            name: "{{ lang._('Name') }}",
            type: "{{ lang._('Type') }}",
            content: "{{ lang._('Content') }}",
            description: "{{ lang._('Description') }}",
            countries: "{{ lang._('Countries') }}",
            protocol: "{{ lang._('Protocol') }}",
            dstPorts: "{{ lang._('Destination ports') }}",
            srcPorts: "{{ lang._('Source ports') }}",
            icmpType: "{{ lang._('ICMP type') }}",
            ipProto: "{{ lang._('IP protocol number') }}",
            hosts: "{{ lang._('Host(s)') }}",
            networks: "{{ lang._('Network(s)') }}",
            kSubnet: "{{ lang._('Subnet') }}",
            kRange: "{{ lang._('IP Range') }}",
            kFqdn: "{{ lang._('FQDN') }}",
            ipNetmask: "{{ lang._('IP/Netmask') }}",
            ipRange: "{{ lang._('IP Range') }}",
            subnetHelp: "{{ lang._('Addresses or networks in CIDR notation, IPv4 and IPv6, one per line.') }}",
            rangeHelp: "{{ lang._('First and last address, e.g. 192.0.2.10-192.0.2.20, one range per line.') }}",
            fqdnHelp: "{{ lang._('Hostnames are resolved periodically, e.g. www.example.com, one per line.') }}",
            comments: "{{ lang._('Comments') }}",
            aliasNameHelp: "{{ lang._('Letters, digits and underscores, up to 32 characters.') }}",
            aliasContentHelp: "{{ lang._('One address or network per line (or comma separated).') }}",
            geoipHelp: "{{ lang._('Country addresses require a GeoIP source (System > Firmware & Updates > Update Settings).') }}",
            portsHelp: "{{ lang._('One port or range per row, e.g. 443 or 8000-8080. Empty matches any port.') }}",
            addPort: "{{ lang._('Add port') }}",
            badPort: "{{ lang._('Enter a port (1-65535) or a range, e.g. 8000-8080.') }}",
            any: "{{ lang._('any') }}",
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}",
            unavailable: "{{ lang._('Not available') }}"
        });
        OSPolicy.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
        const t = OSPolicy.i18n;
        const tr = {
            all: "{{ lang._('all') }}",
            any: "{{ lang._('any') }}",
            always: "{{ lang._('always') }}",
            geoBlocking: "{{ lang._('Geo Blocking') }}",
            geoOff: "{{ lang._('Off') }}",
            allServices: "{{ lang._('ALL') }}",
            titleNew: "{{ lang._('Create New Local-In Policy') }}",
            titleClone: "{{ lang._('Clone Local-In Policy') }}",
            titleEdit: "{{ lang._('Edit Local-In Policy') }}",
            localIn: "{{ lang._('Local-In Policy') }}",
            firewallPolicy: "{{ lang._('Firewall Policy') }}",
            options: "{{ lang._('Options') }}",
            thisFirewall: "{{ lang._('This Firewall') }}",
            destination: "{{ lang._('Destination') }}",
            specific: "{{ lang._('Specific addresses') }}",
            destinationHelp: "{{ lang._('This Firewall matches every address of the firewall (and the broadcasts and multicasts it receives). Choose specific addresses to limit the policy to e.g. the WAN address.') }}",
            firewallAddresses: "{{ lang._('Firewall addresses') }}",
            firewallAddressesEmpty: "{{ lang._('Type an IP address of this firewall in the search box') }}",
            ipVersion: "{{ lang._('IP version') }}",
            logging: "{{ lang._('Log traffic') }}",
            logOn: "{{ lang._('All sessions') }}",
            logOff: "{{ lang._('Off') }}",
            comments: "{{ lang._('Comments') }}",
            enable: "{{ lang._('Enable this policy') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            negate: "{{ lang._('Negate') }}",
            negateSourceHelp: "{{ lang._('Match everything except the selected source.') }}",
            negateDestinationHelp: "{{ lang._('Match every firewall address except the selected one.') }}",
            selectInterfaces: "{{ lang._('Select interfaces') }}",
            addresses: "{{ lang._('Addresses') }}",
            networks: "{{ lang._('Networks') }}",
            devices: "{{ lang._('Devices') }}",
            threatFeeds: "{{ lang._('Threat feeds') }}",
            countries: "{{ lang._('Countries') }}",
            services: "{{ lang._('Services') }}",
            groups: "{{ lang._('Groups') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            policyId: "{{ lang._('ID') }}",
            statistics: "{{ lang._('Statistics') }}",
            hits: "{{ lang._('Hits (packets)') }}",
            bytes: "{{ lang._('Bytes') }}",
            states: "{{ lang._('Active sessions') }}",
            evaluations: "{{ lang._('Evaluations') }}",
            countersNote: "{{ lang._('Counters since the last filter reload or counter reset.') }}",
            related: "{{ lang._('Related pages') }}",
            howApplied: "{{ lang._('How it is applied') }}",
            applyNote: "{{ lang._('Saved Local-In policies are applied when the list opens again, with a 60 second rollback timer that this browser confirms automatically: if it can no longer reach the firewall, the previous configuration comes back.') }}",
            orderNote: "{{ lang._('Administrative Access of the interfaces opens the management services; Local-In policies only restrict them (first match). Custom policies are evaluated before the implicit ones.') }}",
            insertHint: "{{ lang._('Inserted at the position chosen in the Local-In list') }}",
            backTo: "{{ lang._('Back to Local-In Policy') }}"
        };
        Object.keys(tr).forEach((key) => { tr[key] = util.decodeEntities(tr[key]); });

        let form = null;
        const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

        /* "Insert above / below" on the list: /ui/policy/local_in_edit?before=<uuid>, moved there after the add */
        const insertBefore = (function() {
            const value = new URLSearchParams(window.location.search).get('before') || '';
            return !itemUuid && !cloneUuid && uuidRe.test(value) ? value : '';
        })();

        function familyFilter(row) {
            return util.familyCompatible(row.family, form ? form.get('ipprotocol') : '');
        }

        /* threat feeds and geography sets (Threat Feeds module), the alias name is the stored value */
        const threatObjectsUrl = '/api/policy_threat/objects/list';
        function threatRows(resp, type) {
            if (!resp || !Array.isArray(resp.rows)) {
                return null;
            }
            return resp.rows.filter((row) => row.type === type).map((row) => ({
                value: row.name,
                label: row.label || row.name,
                type: type === 'feed' ? 'feed' : 'country',
                description: [row.description, row.enabled === '0' ? tr.disabled : ''].filter(Boolean).join(' · '),
                family: ''
            }));
        }
        const countriesBase = presets.countries({label: tr.countries});
        const countriesTab = Object.assign({}, countriesBase, {
            transform: function(resp, ctx) {
                const aliases = countriesBase.transform(resp, ctx) || [];
                return new Promise(function(resolve) {
                    $.ajax({
                        type: 'GET', url: threatObjectsUrl, dataType: 'json', global: false,
                        complete: function(xhr, status) {
                            const geo = status === 'success' ? (threatRows(xhr.responseJSON, 'geo') || []) : [];
                            const seen = {};
                            geo.forEach((row) => { seen[row.value] = true; });
                            resolve(geo.concat(aliases.filter((row) => !seen[row.value])));
                        }
                    });
                });
            }
        });

        const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
        const sourceTabs = [
            presets.addresses({label: tr.addresses, exclude: notManaged, special: [{value: 'any', label: tr.all, icon: 'fa-sitemap'}]}),
            presets.networks({label: tr.networks, endpoint: endpoint + 'list_network_select_options'}),
            presets.devices({label: tr.devices}),
            presets.endpoint({
                id: 'threat_feeds', label: tr.threatFeeds, icon: 'fa-shield', url: threatObjectsUrl,
                transform: (resp) => threatRows(resp, 'feed')
            }),
            countriesTab
        ];

        /* destination: "This Firewall" or the firewall's own addresses (<if>ip) and literal addresses */
        const networksBase = presets.networks({endpoint: endpoint + 'list_network_select_options'});
        const firewallAddressTab = Object.assign({}, networksBase, {
            id: 'firewall_addresses',
            label: tr.firewallAddresses,
            icon: 'fa-dot-circle-o',
            emptyText: tr.firewallAddressesEmpty,
            transform: function(resp, ctx) {
                const rows = networksBase.transform(resp, ctx);
                if (!rows) {
                    return null;
                }
                return rows.filter((row) => row.value === '(self)' || /ip$/.test(row.value)).map((row) => Object.assign(row, {
                    type: 'address',
                    label: row.value === '(self)' ? tr.thisFirewall : row.label
                }));
            },
            freeEntry: {
                normalize: (text) => OSPolicy.ip.normalize(text, 'host').trim(),
                validate: (text) => text.indexOf('/') === -1 && util.addressFamily(text) !== '',
                describe: (text) => ({type: 'address', family: util.addressFamily(text)})
            }
        });

        const serviceTabs = [
            presets.services({label: tr.services, type: 'service'}),
            presets.services({label: tr.groups, type: 'group'})
        ];
        const singleEntry = (id, skip) => (values) => (values[id] || []).length === 1 && values[id][0] !== skip;
        const specificDestination = (values) => values.dest_mode === 'specific';

        const sections = [
            {
                id: 'general',
                fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 64},
                    /* no interface selection: Local-In policies always apply to all interfaces */
                    {
                        id: 'source', type: 'picker', required: true,
                        picker: {sources: sourceTabs, exclusive: ['any'], emptyValue: ['any'], labels: {any: tr.all}, filter: familyFilter}
                    },
                    {
                        id: 'source_not', type: 'switch', label: '', noLabel: true, compact: true,
                        onLabel: tr.negate, offLabel: tr.negate, help: tr.negateSourceHelp,
                        visibleWhen: singleEntry('source', 'any'), clearWhenHidden: true, emptyValue: '0'
                    },
                    {
                        /* not in the model: "(self)" or a list of firewall addresses in "destination" */
                        id: 'dest_mode', type: 'toggle', local: true, label: tr.destination, required: true,
                        help: tr.destinationHelp,
                        default: (fs) => (String(fs.record.destination || '(self)') === '(self)' && String(fs.record.destination_not) !== '1'
                            ? 'self' : 'specific'),
                        options: [
                            {value: 'self', label: tr.thisFirewall, icon: 'fa-dot-circle-o'},
                            {value: 'specific', label: tr.specific, icon: 'fa-list-ul'}
                        ],
                        onChange: function(value, fs) {
                            /* "(self)" is what the first option means, start the specific list empty */
                            if (value === 'specific') {
                                const current = fs.get('destination') || [];
                                if (current.length === 1 && current[0] === '(self)') {
                                    fs.set('destination', [], true);
                                }
                            }
                        }
                    },
                    {
                        /* the toggle above carries the label and help */
                        id: 'destination', type: 'picker', required: true, label: '', noLabel: true, help: '',
                        visibleWhen: specificDestination,
                        picker: {sources: [firewallAddressTab], labels: {'(self)': tr.thisFirewall}, filter: familyFilter}
                    },
                    {
                        id: 'destination_not', type: 'switch', label: '', noLabel: true, compact: true,
                        onLabel: tr.negate, offLabel: tr.negate, help: tr.negateDestinationHelp,
                        visibleWhen: (values) => specificDestination(values) && singleEntry('destination', '(self)')(values),
                        clearWhenHidden: true, emptyValue: '0'
                    },
                    {
                        id: 'services', type: 'picker',
                        picker: {sources: serviceTabs, emptyLabel: tr.allServices, filter: familyFilter}
                    },
                    {id: 'schedule', type: 'select', advanced: false, labels: {'': tr.always}},
                    {
                        id: 'action', type: 'toggle',
                        variants: {accept: 'accept', deny: 'deny'},
                        icons: {accept: 'fa-check', deny: 'fa-ban'}
                    },
                    {
                        /* Geo Blocking profile (Security Profiles): ACCEPT only, its traffic from blocked countries is dropped */
                        id: 'geoip_profile', type: 'select', label: tr.geoBlocking,
                        options: () => [{value: '', label: tr.geoOff}].concat(geoProfiles.map((p) => ({
                            value: p.uuid, label: p.name + (p.enabled ? '' : ' (' + tr.disabled + ')')}))),
                        visibleWhen: {field: 'action', is: 'accept'}, clearWhenHidden: true
                    },
                    {id: 'ipprotocol', type: 'toggle', label: tr.ipVersion}
                ]
            },
            {
                id: 'options',
                title: tr.options,
                fields: [
                    {id: 'log', type: 'switch', label: tr.logging, onLabel: tr.logOn, offLabel: tr.logOff},
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255},
                    {id: 'enabled', type: 'switch', label: tr.enable, onLabel: tr.enabled, offLabel: tr.disabled}
                ]
            }
        ];

        function statRow(label, value) {
            return [util.el('dt', {text: label}), util.el('dd', {text: value})];
        }

        /* right hand panel: statistics of existing policies, how changes are applied, related pages */
        function renderAside(frm, node) {
            const el = util.el;
            const blocks = [];
            if (!frm.isNew) {
                const idRows = () => statRow(tr.policyId, frm.record.sequence || '');
                const statsList = el('dl', {class: 'osp-kv osp-kv--table'}, [...idRows(), ...statRow(tr.hits, '…')]);
                blocks.push(el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.statistics}),
                    statsList,
                    el('div', {class: 'osp-help', text: tr.countersNote})
                ]));
                ajaxGet(endpoint + 'stats', {}, function(data, status) {
                    util.clear(statsList);
                    util.append(statsList, idRows());
                    if (status !== 'success' || !data || !data.stats) {
                        util.append(statsList, statRow(tr.hits, t.unavailable));
                        return;
                    }
                    const hit = data.stats[frm.uuid] || {};
                    const number = (value) => Number(value || 0).toLocaleString();
                    util.append(statsList, [
                        ...statRow(tr.hits, number(hit.packets)),
                        ...statRow(tr.bytes, byteFormat(hit.bytes || 0, 1)),
                        ...statRow(tr.states, number(hit.states)),
                        ...statRow(tr.evaluations, number(hit.evaluations))
                    ]);
                });
            }
            blocks.push(el('div', {class: 'osp-aside-block'}, [
                el('h4', {class: 'osp-aside-title', text: tr.howApplied}),
                el('p', {class: 'osp-help', text: tr.applyNote}),
                el('p', {class: 'osp-help', text: tr.orderNote})
            ]));
            const link = (href, iconCls, text) => el('a', {href: href}, [util.icon(iconCls), el('span', {text: text})]);
            blocks.push(el('div', {class: 'osp-aside-block osp-aside-links'}, [
                el('h4', {class: 'osp-aside-title', text: tr.related}),
                link(listUrl, 'fa-sign-in', tr.localIn),
                link('/ui/policy/policy', 'fa-list-ol', tr.firewallPolicy),
                link('/ui/policy/address', 'fa-list-alt', tr.addresses),
                link('/ui/policy/service', 'fa-plug', tr.services),
                link('/ui/policy_net/interfaces', 'fa-ethernet', tr.interfaces)
            ]));
            util.append(node, blocks);
            return true;
        }

        form = new OSPolicy.Form('#localin_edit', {
            modelKey: 'policy',
            getUrl: endpoint + 'get_policy/',
            addUrl: endpoint + 'add_policy',
            setUrl: endpoint + 'set_policy/',
            uuid: itemUuid,
            clone: cloneUuid,
            formXml: formXml,
            sections: sections,
            passthrough: ['sequence'],
            returnUrl: listUrl,
            title: (frm) => (frm.clone ? tr.titleClone : (frm.isNew ? tr.titleNew : tr.titleEdit)),
            subtitle: (frm) => (!frm.isNew && frm.record ? frm.record.name : (insertBefore ? tr.insertHint : '')),
            beforeSave: function(record, frm) {
                if (frm.get('dest_mode') !== 'specific') {
                    record.destination = '(self)';
                    record.destination_not = '0';
                }
                return record;
            },
            /* the list applies the saved change (rollback confirmation) when it opens */
            onSaved: function(data, frm) {
                if (!insertBefore || !data || !data.uuid) {
                    sessionStorage.setItem('ospolicy.flash.local_in', '1');
                    frm.leave();
                    return;
                }
                ajaxCall(endpoint + 'move_policy_before/' + encodeURIComponent(data.uuid) + '/' + insertBefore, {}, function() {
                    sessionStorage.setItem('ospolicy.flash.local_in', '1');
                    frm.leave();
                });
            },
            aside: renderAside,
            onChange: function(id) {
                if (id === 'ipprotocol') {
                    ['source', 'destination', 'services'].forEach(function(field) {
                        const widget = form.fieldset.widgets[field];
                        if (widget && widget.refresh) {
                            widget.refresh();
                        }
                    });
                }
            }
        });
        /* an apply waiting for its confirmation (started on the list): confirmed from the editor as well */
        OSPolicy.LocalInConfirm.mount(document.getElementById('localin_confirm'), {tr: {
            unconfirmed: "{{ lang._('Unconfirmed Local-In changes:') }}",
            confirmWithin: "{{ lang._('confirm within %s s or they are rolled back.') }}",
            confirm: "{{ lang._('Confirm') }}",
            revert: "{{ lang._('Revert') }}",
            checking: "{{ lang._('Checking that this browser still reaches the firewall...') }}",
            confirmed: "{{ lang._('Local-In changes confirmed.') }}",
            confirmFailed: "{{ lang._('The confirmation did not get through.') }}",
            autoFailed: "{{ lang._('Not confirmed automatically: confirm by hand, or the changes are rolled back when the timer ends.') }}",
            rolledBackAt: "{{ lang._('Local-In changes from %s were rolled back because they were not confirmed.') }}",
            revertedAt: "{{ lang._('Local-In changes from %s were reverted.') }}",
            rolledBackWhen: "{{ lang._('(rolled back at %s) Restored:') }}",
            nothingRestored: "{{ lang._('no difference to the restored configuration') }}",
            dismiss: "{{ lang._('Dismiss') }}"
        }});

        /* Geo Blocking profiles for the select, then the form */
        let geoProfiles = [];
        $.ajax({url: endpoint + 'geo', type: 'GET', dataType: 'json', global: false}).always(function(data) {
            geoProfiles = data && Array.isArray(data.profiles) ? data.profiles : [];
            form.load();
        });
    });
</script>

<div id="localin_confirm"></div>
<div class="content-box">
    <div class="lip-back">
        <a href="/ui/policy/local_in"><i class="fa fa-angle-left" aria-hidden="true"></i><span>{{ lang._('Local-In Policy') }}</span></a>
    </div>
    <div id="localin_edit"></div>
</div>
