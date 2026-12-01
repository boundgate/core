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
 # WiFi Controller > AP Profiles: radio settings shared by access points (reference: AP profiles). List and full page
 # editor (#new, #edit=<uuid>, #clone=<uuid>); saving pushes to the access points of the profile.
 #}
{{ partial('OPNsense/PolicyWifi/wifi_assets') }}

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy_wifi/profiles/';
        const pageUrl = '/ui/policy_wifi/profiles';
        const flashKey = 'ospolicy.flash.wifiprofile';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const W = OSPolicy.Wifi;
        const util = OSPolicy.util;
        const el = util.el;
        const tr = {
            name: "{{ lang._('Name') }}", comments: "{{ lang._('Comments') }}", country: "{{ lang._('Country / Region') }}",
            countryHelp: "{{ lang._('Two letter country code (ISO 3166-1) of the site, e.g. DE or US. It decides the allowed channels and transmit power of every radio.') }}",
            radio: "{{ lang._('Radio') }}", on: "{{ lang._('On') }}", off: "{{ lang._('Off') }}",
            channel: "{{ lang._('Channel') }}",
            width: "{{ lang._('Channel width') }}",
            widthHelp: "{{ lang._('Wider channels are faster but overlap more. The access point uses the widest mode its hardware supports up to this width.') }}",
            txpower: "{{ lang._('Transmit power') }}", txpowerHelp: "{{ lang._('Auto: the maximum allowed in the country.') }}",
            maxClients: "{{ lang._('Client limit') }}", maxClientsHelp: "{{ lang._('Clients per SSID on this radio, 0 = no limit.') }}",
            density: "{{ lang._('Minimum data rates') }}",
            densityHelp: "{{ lang._('Higher settings refuse slow (distant) clients and shrink the cell, so clients move to a closer access point sooner.') }}",
            radios: "{{ lang._('Radios') }}", aps: "{{ lang._('Access points') }}",
            empty: "{{ lang._('No AP profiles yet.') }}", createFirst: "{{ lang._('Create New AP Profile') }}",
            titleNew: "{{ lang._('New AP Profile') }}", titleEdit: "{{ lang._('Edit AP Profile') }}", titleClone: "{{ lang._('Clone AP Profile') }}",
            deleteRefused: "{{ lang._('Not deleted') }}", byName: "{{ lang._('List') }}", byCountry: "{{ lang._('By country') }}",
            general: "{{ lang._('AP Profile') }}", managedAps: "{{ lang._('Managed APs') }}", ssids: "{{ lang._('SSIDs') }}",
            planning: "{{ lang._('planned:') }}",
            channelsHelp: "{{ lang._('Channels the access points of this profile may use. One channel: fixed. Several: the channel planning (Managed APs) gives neighbouring access points different channels from the list. None: each access point picks a channel when it starts. Only channels the country allows are offered; DFS channels need radar detection.') }}",
            countryDefault: "{{ lang._('Default from the time zone of the firewall (System > Settings).') }}",
            howItWorks: "{{ lang._('Every managed access point uses one AP profile. Channel, transmit power and the radio state can be overridden per access point (Managed APs).') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });
        const BANDS = [['r2', '2g'], ['r5', '5g'], ['r6', '6g']];

        const route = O.watchRoute();
        O.page('#wp_page');
        if (route.mode === 'list') {
            document.getElementById('wp_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('wp_list').hidden = true;
            buildEditor(route);
        }

        function radioSummary(r) {
            return BANDS.map(([p, b]) => ({band: b, on: r[p + '_enabled'] === '1',
                channels: String(r[p + '_channels'] || '').split(',').filter(Boolean),
                width: String(r[p + '_width'] || '').replace(/^w/, '')}));
        }

        function chText(x) {
            if (!x.channels.length) {
                return OSPolicy.Wifi.i18n.auto;
            }
            const shown = x.channels.length > 6 ? x.channels.slice(0, 6).join(', ') + ' +' + (x.channels.length - 6) : x.channels.join(', ');
            return (x.channels.length > 1 ? tr.planning + ' ' : 'ch ') + shown;
        }

        function buildList() {
            const autoApply = OSPolicy.AutoApply.attach('#wp_list', {retryUrl: '/api/policy_wifi/aps/push', flashKey: flashKey});
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 1.5, fixed: true, render: (r) => O.nameCell(r.name, 'fa-sliders', r.description), text: (r) => r.name},
                {id: 'country', title: tr.country, minWidth: 90, grow: 0.5, priority: 1, text: (r) => r.country},
                {id: 'radios', title: tr.radios, minWidth: 260, grow: 2, priority: 0,
                    render: (r) => el('div', {class: 'wifi-radios'}, radioSummary(r).map((x) => el('div', {class: ['wifi-radio', x.on ? '' : 'is-off']}, [
                        el('span', {class: 'wifi-band', text: W.BANDS[x.band]}),
                        el('span', {text: x.on ? chText(x) + ' · ' + x.width + ' MHz' : tr.off})
                    ]))),
                    text: (r) => radioSummary(r).map((x) => W.BANDS[x.band] + ' ' + (x.on ? chText(x) + ' ' + x.width + ' MHz' : tr.off)).join(', ')},
                {id: 'description', title: tr.comments, minWidth: 120, grow: 1.2, priority: 3, text: (r) => r.description || ''},
                {id: 'aps', title: OSPolicy.i18n.ref || 'Ref.', minWidth: 60, grow: 0.3, priority: 1,
                    render: (r) => el('a', {href: '/ui/policy_wifi/aps', title: tr.aps, text: String(r.aps || 0)}), text: (r) => String(r.aps || 0)}
            ];
            const list = new O.List('#wp_list', {
                id: 'wifiprofile',
                load: () => L.api.search(endpoint + 'search_profile'),
                columns: columns,
                views: [{id: 'name', label: tr.byName}, {id: 'country', label: tr.byCountry, groupBy: (r) => r.country, groupLabel: (k) => k}],
                defaultView: 'name',
                label: (r) => r.name,
                canRemove: (r) => !Number(r.aps || 0),
                exportFormats: ['csv', 'json'],
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_profile/' + encodeURIComponent(row.uuid), d)))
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
            const sections = [{id: 'general', title: tr.general, fields: [
                {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                {id: 'country', type: 'select', label: tr.country, help: tr.countryHelp + ' ' + tr.countryDefault, required: true,
                    options: () => W.regdb.countries,
                    onChange: (v, fs) => BANDS.forEach(([p]) => { const w = fs.widgets[p + '_channels']; if (w && w.refresh) { w.refresh(); } })},
                {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
            ]}];
            BANDS.forEach(function ([p, band]) {
                const on = {field: p + '_enabled', is: '1'};
                sections.push({id: 'radio_' + band, title: tr.radio + ' ' + W.BANDS[band], fields: [
                    {id: p + '_enabled', type: 'switch', label: tr.radio, onLabel: tr.on, offLabel: tr.off},
                    {id: p + '_channels', type: 'wifichannels', multiple: true, band: band, label: tr.channel, help: tr.channelsHelp, visibleWhen: on,
                        country: (fs) => fs.get('country')},
                    {id: p + '_width', type: 'toggle', label: tr.width, help: tr.widthHelp, visibleWhen: on,
                        options: (fs, model) => model.filter((o) => band !== '2g' || ['w20', 'w40'].indexOf(o.value) !== -1)},
                    {id: p + '_txpower', type: 'wifipower', label: tr.txpower, help: tr.txpowerHelp, visibleWhen: on},
                    {id: p + '_max_clients', type: 'number', label: tr.maxClients, help: tr.maxClientsHelp, visibleWhen: on, advanced: true},
                    {id: p + '_density', type: 'toggle', label: tr.density, help: tr.densityHelp, visibleWhen: on, advanced: true}
                ]});
            });
            const form = new OSPolicy.Form('#wp_editor', {
                modelKey: 'profile',
                getUrl: endpoint + 'get_profile/',
                addUrl: endpoint + 'add_profile',
                setUrl: endpoint + 'set_profile/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => { OSPolicy.AutoApply.flash(flashKey, data); f.leave(); },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                beforeSave: (record) => { record.country = String(record.country || '').toUpperCase(); return record; },
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_profile' : endpoint + 'set_profile/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.howItWorks})])],
                    links: [
                        {href: '/ui/policy_wifi/aps', icon: 'fa-wifi', text: tr.managedAps},
                        {href: '/ui/policy_wifi/ssids', icon: 'fa-signal', text: tr.ssids}
                    ]
                }),
                onLoaded: (f) => {
                    const fs = f.fieldset;
                    if (f.isNew && !f.clone) {
                        /* new profile: country of the firewall's time zone, default channels of that country */
                        fs.set('country', fs.get('country') || W.regdb.default || '');
                        BANDS.forEach(([p, band]) => fs.set(p + '_channels', W.defaultChannels(fs.get('country'), band)));
                        f.initial = fs.snapshot();
                        if (typeof f._paintDirty === "function") { f._paintDirty(); }
                    }
                    BANDS.forEach(([p]) => { const w = fs.widgets[p + '_channels']; if (w && w.refresh) { w.refresh(); } });
                }
            });
            /* countries and channels first: the country dropdown and the channel chips need them */
            W.loadRegulatory().then(() => form.load());
        }
    });
</script>

<div class="content-box ospl-page" id="wp_page">
    <div id="wp_list"></div>
    <div id="wp_editor"></div>
</div>
