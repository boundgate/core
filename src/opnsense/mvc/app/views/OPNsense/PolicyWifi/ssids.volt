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
 # WiFi Controller > SSIDs: list and full page editor (#new, #edit=<uuid>, #clone=<uuid>). Each SSID is bridged to a
 # firewall interface (the access points' network or a VLAN of it); saving pushes to the access points.
 #}
{{ partial('OPNsense/PolicyWifi/wifi_assets') }}

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy_wifi/ssids/';
        const pageUrl = '/ui/policy_wifi/ssids';
        const flashKey = 'ospolicy.flash.wifissid';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const W = OSPolicy.Wifi;
        const util = OSPolicy.util;
        const el = util.el;
        const tr = {
            name: "{{ lang._('Name') }}", ssid: "{{ lang._('SSID') }}", comments: "{{ lang._('Comments') }}",
            enabled: "{{ lang._('Status') }}", on: "{{ lang._('Enabled') }}", off: "{{ lang._('Disabled') }}",
            security: "{{ lang._('Security mode') }}", iface: "{{ lang._('Interface') }}", vlan: "{{ lang._('VLAN') }}",
            bands: "{{ lang._('Bands') }}", aps: "{{ lang._('Access points') }}", broadcast: "{{ lang._('Broadcast SSID') }}",
            trafficMode: "{{ lang._('Traffic mode') }}", bridge: "{{ lang._('Bridge') }}",
            trafficHelp: "{{ lang._('The access points bridge the SSID to the firewall interface below, untagged on their own network or tagged with the VLAN of a VLAN interface. Tunnel and mesh modes are not offered.') }}",
            ifaceHelp: "{{ lang._('Firewall interface of the wireless clients: the network the access points are connected to, or one of its VLANs. Its policies, zone, DHCP server, user identities and captive portal apply to the SSID.') }}",
            bandsHelp: "{{ lang._('Radios that broadcast the SSID. 6 GHz requires WPA3.') }}",
            passphrase: "{{ lang._('Passphrase') }}",
            passphraseHelp: "{{ lang._('8 to 63 characters. It is never shown again; leave empty to keep the current one.') }}",
            passphraseSet: "{{ lang._('(unchanged)') }}",
            pmf: "{{ lang._('Protected management frames') }}",
            pmfHelp: "{{ lang._('Automatic: optional for WPA2 and the mixed mode, required for WPA3.') }}",
            enterprise: "{{ lang._('WPA2/WPA3 Enterprise') }}", enterpriseShort: "{{ lang._('Enterprise') }}", open: "{{ lang._('Open') }}",
            securityHelp: "{{ lang._('WPA2, WPA2/WPA3 (mixed: older clients use WPA2, newer ones WPA3) and WPA3 are Personal modes with a passphrase. Enterprise (802.1X with the firewall as RADIUS server) follows in phase 3.') }}", enterpriseSoon: "{{ lang._('Comes with the RADIUS server integration (phase 3).') }}",
            isolate: "{{ lang._('Block intra-SSID traffic') }}",
            isolateHelp: "{{ lang._('Clients of this SSID on the same access point can not reach each other directly.') }}",
            maxClients: "{{ lang._('Client limit') }}", maxClientsHelp: "{{ lang._('Per radio, 0 = the AP profile setting.') }}",
            schedule: "{{ lang._('Schedule') }}", always: "{{ lang._('Always') }}",
            portal: "{{ lang._('Captive portal') }}",
            portalText: "{{ lang._('Set on the interface: Network > Interfaces > edit the interface > Security mode.') }}",
            ppsk: "{{ lang._('Personal keys (PPSK)') }}", later: "{{ lang._('Planned (phase 2).') }}",
            ft: "{{ lang._('Fast roaming (802.11r)') }}",
            ftHelp: "{{ lang._('Fast BSS transition between the access points of this SSID. A few older clients fail to connect with it.') }}",
            rrm: "{{ lang._('Neighbor reports (802.11k)') }}", btm: "{{ lang._('BSS transition (802.11v)') }}",
            secGeneral: "{{ lang._('SSID') }}", secNetwork: "{{ lang._('Network') }}", secSecurity: "{{ lang._('Security') }}",
            secOptions: "{{ lang._('WiFi settings') }}", secRoaming: "{{ lang._('Roaming') }}",
            untagged: "{{ lang._('untagged') }}",
            empty: "{{ lang._('No SSIDs yet.') }}", createFirst: "{{ lang._('Create New SSID') }}",
            titleNew: "{{ lang._('New SSID') }}", titleEdit: "{{ lang._('Edit SSID') }}", titleClone: "{{ lang._('Clone SSID') }}",
            deleteRefused: "{{ lang._('Not deleted') }}", byIface: "{{ lang._('By interface') }}", byName: "{{ lang._('List') }}",
            interfaces: "{{ lang._('Interfaces') }}", profiles: "{{ lang._('AP Profiles') }}", managedAps: "{{ lang._('Managed APs') }}",
            clients: "{{ lang._('WiFi Clients') }}",
            howItWorks: "{{ lang._('Saving sends the SSID to every access point that broadcasts it (all, or the ones that selected it under Managed APs).') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const route = O.watchRoute();
        O.page('#ws_page');
        if (route.mode === 'list') {
            document.getElementById('ws_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('ws_list').hidden = true;
            buildEditor(route);
        }

        function buildList() {
            const autoApply = OSPolicy.AutoApply.attach('#ws_list', {retryUrl: '/api/policy_wifi/aps/push', flashKey: flashKey});
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 1.5, fixed: true, render: (r) => O.nameCell(r.name, 'fa-wifi', r.description), text: (r) => r.name},
                {id: 'ssid', title: tr.ssid, minWidth: 120, grow: 1.2, priority: 0, text: (r) => r.ssid},
                {id: 'security', title: tr.security, minWidth: 150, grow: 1.3, priority: 1, text: (r) => r['%security'] || r.security},
                {id: 'interface', title: tr.iface, minWidth: 110, grow: 1, priority: 1,
                    render: (r) => L.chip(r['%interface'] || r.interface, 'fa-ethernet', {ref: {list: '/ui/policy_net/interfaces'}}),
                    text: (r) => r['%interface'] || r.interface},
                {id: 'vlan', title: tr.vlan, minWidth: 80, grow: 0.5, priority: 2, text: (r) => r.vlan},
                {id: 'bands', title: tr.bands, minWidth: 120, grow: 1, priority: 2,
                    render: (r) => L.chipList(String(r.bands || '').split(',').filter(Boolean).map((b) => L.chip(W.BANDS[b] || b, 'fa-signal'))),
                    text: (r) => r['%bands'] || r.bands},
                {id: 'broadcast', title: tr.broadcast, minWidth: 90, grow: 0.5, priority: 3, visible: false,
                    render: (r) => L.boolIcon(r.broadcast === '1'), text: (r) => (r.broadcast === '1' ? tr.on : tr.off)},
                {id: 'description', title: tr.comments, minWidth: 120, grow: 1.2, priority: 3, text: (r) => r.description || ''},
                {id: 'aps', title: OSPolicy.i18n.ref || 'Ref.', minWidth: 60, grow: 0.3, priority: 1,
                    render: (r) => el('a', {href: '/ui/policy_wifi/aps', title: tr.aps, text: String(r.aps || 0)}), text: (r) => String(r.aps || 0)}
            ];
            const list = new O.List('#ws_list', {
                id: 'wifissid',
                load: () => L.api.search(endpoint + 'search_ssid'),
                columns: columns,
                views: [
                    {id: 'name', label: tr.byName},
                    {id: 'iface', label: tr.byIface, groupBy: (r) => r['%interface'] || r.interface, groupLabel: (k) => k}
                ],
                defaultView: 'name',
                primaryColumn: 'name',
                isDisabled: (r) => r.enabled === '0',
                label: (r) => r.name,
                exportFormats: ['csv', 'json'],
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'toggle_ssid/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_ssid/' + encodeURIComponent(row.uuid), d)))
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
            let passphraseSet = false;
            const personal = {field: 'security', not: 'open'};
            const sections = [
                {id: 'general', title: tr.secGeneral, fields: [
                    {id: 'enabled', type: 'switch', label: tr.enabled, onLabel: tr.on, offLabel: tr.off},
                    {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                    {id: 'ssid', type: 'text', label: tr.ssid, required: true, maxlength: 32},
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                ]},
                {id: 'network', title: tr.secNetwork, fields: [
                    {id: '_mode', type: 'static', label: tr.trafficMode, _local: true, help: tr.trafficHelp,
                        render: () => el('div', {class: 'osp-toggle'}, el('span', {class: 'osp-toggle-btn osp-toggle-btn--neutral is-active'}, [OSPolicy.util.icon('fa-sitemap'), el('span', {text: ' ' + tr.bridge})]))},
                    {id: 'interface', type: 'select', label: tr.iface, help: tr.ifaceHelp, required: true, interfaces: true},
                    {id: 'bands', type: 'wifichips', multiple: true, label: tr.bands, help: tr.bandsHelp, required: true}
                ]},
                {id: 'security', title: tr.secSecurity, fields: [
                    {id: 'security', type: 'toggle', label: tr.security, help: tr.securityHelp,
                        labels: {wpa2: 'WPA2', wpa2wpa3: 'WPA2/WPA3', wpa3: 'WPA3', open: tr.open},
                        options: (fs, model) => model.concat([{value: '_enterprise', label: tr.enterpriseShort, disabled: true, title: tr.enterpriseSoon}])},
                    {id: 'passphrase', type: 'text', inputType: 'password', label: tr.passphrase, help: tr.passphraseHelp, maxlength: 64,
                        hint: '', visibleWhen: personal},
                    {id: 'pmf', type: 'toggle', label: tr.pmf, help: tr.pmfHelp, visibleWhen: personal}
                ]},
                {id: 'options', title: tr.secOptions, fields: [
                    {id: 'broadcast', type: 'switch', label: tr.broadcast},
                    {id: 'isolate', type: 'switch', label: tr.isolate, help: tr.isolateHelp},
                    {id: 'max_clients', type: 'number', label: tr.maxClients, help: tr.maxClientsHelp},
                    {id: '_schedule', type: 'static', label: tr.schedule, _local: true, text: tr.always},
                    {id: '_portal', type: 'static', label: tr.portal, _local: true,
                        render: () => el('a', {href: '/ui/policy_net/interfaces', text: tr.portalText})},
                    {id: '_ppsk', type: 'static', label: tr.ppsk, _local: true, text: tr.later}
                ]},
                {id: 'roaming', title: tr.secRoaming, fields: [
                    {id: 'fast_roaming', type: 'switch', label: tr.ft, help: tr.ftHelp},
                    {id: 'neighbor_report', type: 'switch', label: tr.rrm},
                    {id: 'bss_transition', type: 'switch', label: tr.btm}
                ]}
            ];
            const form = new OSPolicy.Form('#ws_editor', {
                modelKey: 'ssid',
                getUrl: endpoint + 'get_ssid/',
                addUrl: endpoint + 'add_ssid',
                setUrl: endpoint + 'set_ssid/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => { OSPolicy.AutoApply.flash(flashKey, data); f.leave(); },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_ssid' : endpoint + 'set_ssid/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.howItWorks})])],
                    links: [
                        {href: '/ui/policy_wifi/aps', icon: 'fa-wifi', text: tr.managedAps},
                        {href: '/ui/policy_wifi/profiles', icon: 'fa-sliders', text: tr.profiles},
                        {href: '/ui/policy_wifi/clients', icon: 'fa-mobile', text: tr.clients},
                        {href: '/ui/policy_net/interfaces', icon: 'fa-ethernet', text: tr.interfaces}
                    ]
                }),
                onLoaded: (f) => {
                    passphraseSet = !!(f.record && f.record.passphrase_set === '1') && !f.clone;
                    const input = f.fieldset.widgets.passphrase && f.fieldset.widgets.passphrase.focusNode;
                    if (input) {
                        input.placeholder = passphraseSet ? tr.passphraseSet : '';
                        input.autocomplete = 'new-password';
                    }
                }
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="ws_page">
    <div id="ws_list"></div>
    <div id="ws_editor"></div>
</div>
