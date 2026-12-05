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
 # WiFi Controller > Managed APs: adopted OpenWrt access points with live status (refreshed every 30 s), "Create New"
 # opens the discover / adopt panel; full page editor (#edit=<uuid>) with the profile, SSIDs and per-radio overrides.
 #}
{{ partial('OPNsense/PolicyWifi/wifi_assets') }}
{{ partial('OPNsense/PolicyWifi/firmware_assets') }}

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy_wifi/aps/';
        const pageUrl = '/ui/policy_wifi/aps';
        const flashKey = 'ospolicy.flash.wifiap';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const W = OSPolicy.Wifi;
        const util = OSPolicy.util;
        const el = util.el;
        const icon = util.icon;
        const tr = {
            status: "{{ lang._('Status') }}", name: "{{ lang._('Name') }}", address: "{{ lang._('Address') }}", mac: "{{ lang._('MAC address') }}",
            model: "{{ lang._('Model') }}", firmware: "{{ lang._('Firmware') }}", radios: "{{ lang._('Radios') }}",
            clients: "{{ lang._('Clients') }}", profile: "{{ lang._('AP profile') }}", comments: "{{ lang._('Comments') }}",
            uptime: "{{ lang._('Uptime') }}", managed: "{{ lang._('Managed') }}", on: "{{ lang._('On') }}", off: "{{ lang._('Off') }}",
            ssidMode: "{{ lang._('SSIDs') }}", ssids: "{{ lang._('Selected SSIDs') }}",
            ssidModeHelp: "{{ lang._('All enabled SSIDs, or only the selected ones.') }}",
            radio: "{{ lang._('Radio') }}", channel: "{{ lang._('Channel') }}", txpower: "{{ lang._('Transmit power') }}",
            channelOverrideHelp: "{{ lang._('AP profile: the profile\'s channel list (with channel planning when it has several). Manual: this access point always uses the selected channel.') }}",
            overrideHelp: "{{ lang._('AP profile: the setting of the profile. Anything else overrides it for this access point only.') }}",
            secGeneral: "{{ lang._('Access point') }}", secInfo: "{{ lang._('Device') }}", secRadio: "{{ lang._('Radio %s') }}",
            uplink: "{{ lang._('Uplink port') }}", adopted: "{{ lang._('Adopted') }}", hostkey: "{{ lang._('SSH host key') }}",
            live: "{{ lang._('Live radios') }}", notReachable: "{{ lang._('Not reachable: %s') }}",
            byStatus: "{{ lang._('By status') }}", byProfile: "{{ lang._('By AP profile') }}", flat: "{{ lang._('List') }}",
            refresh: "{{ lang._('Refresh') }}", push: "{{ lang._('Push configuration') }}", pushed: "{{ lang._('Configuration sent to the access points.') }}",
            empty: "{{ lang._('No managed access points yet. Create New looks for OpenWrt access points on the networks of the firewall.') }}",
            createFirst: "{{ lang._('Add access point') }}", titleEdit: "{{ lang._('Edit Managed AP') }}",
            discoverTitle: "{{ lang._('Add access point') }}",
            discoverSub: "{{ lang._('OpenWrt access points on the networks of the firewall') }}",
            stepFind: "{{ lang._('1 Find') }}", stepTrust: "{{ lang._('2 Verify and adopt') }}",
            searching: "{{ lang._('Looking for access points...') }}",
            none: "{{ lang._('No unmanaged OpenWrt access point found. Enter its address to look it up directly.') }}",
            lookupHint: "{{ lang._('Address of an access point') }}", lookup: "{{ lang._('Look up') }}", rescan: "{{ lang._('Search again') }}",
            adopt: "{{ lang._('Adopt') }}", alreadyManaged: "{{ lang._('Managed') }}", noSsh: "{{ lang._('No SSH server (not OpenWrt?)') }}",
            back: "{{ lang._('Back') }}", cancel: "{{ lang._('Cancel') }}",
            discoverHelp: "{{ lang._('The firewall manages the access points over SSH with its own key and OpenWrt\'s configuration system. Their web interface is switched off at adoption.') }}",
            fpHelp: "{{ lang._('Compare it with the access point (console: dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key). From now on the firewall only talks to the access point with this key.') }}",
            password: "{{ lang._('Root password of the access point') }}",
            passwordHelp: "{{ lang._('Empty for a new OpenWrt installation. Used once: the firewall installs its key, sets a random root password and switches password logins off.') }}",
            adopting: "{{ lang._('Adopting the access point, this takes up to a minute...') }}",
            adoptFailed: "{{ lang._('The access point was not adopted.') }}", noProfile: "{{ lang._('Create an AP profile first (WiFi Controller > AP Profiles).') }}",
            noKey: "{{ lang._('No SSH host key received.') }}",
            optimise: "{{ lang._('Optimise channels') }}", planning: "{{ lang._('Channel planning') }}",
            firmwarePanel: "{{ lang._('Firmware') }}", upgradeTo: "{{ lang._('Upgrade to OpenWrt %s') }}",
            planningSub: "{{ lang._('Profiles with several channels per band') }}",
            planningHelp: "{{ lang._('The access points scan for other networks, then the firewall gives neighbouring access points different channels from their AP profile\'s list and pushes the change. Scanning takes a few seconds per radio; clients may notice a short pause.') }}",
            schedule: "{{ lang._('Schedule') }}", daily: "{{ lang._('Daily') }}", interval: "{{ lang._('Every few hours') }}",
            atTime: "{{ lang._('Time') }}", everyHours: "{{ lang._('Every (hours)') }}", save: "{{ lang._('Save') }}", saved: "{{ lang._('Saved') }}",
            lastRun: "{{ lang._('Last run: %s') }}", neverRun: "{{ lang._('Not run yet.') }}",
            trigger_manual: "{{ lang._('on demand') }}", trigger_schedule: "{{ lang._('scheduled') }}",
            planRunning: "{{ lang._('Channel planning started: the access points scan, this takes up to a minute.') }}",
            planChanged: "{{ lang._('Channel planning: new channels sent to %s.') }}",
            planUnchanged: "{{ lang._('Channel planning: %s radios checked, no change needed.') }}",
            planUnreachable: "{{ lang._('Not reachable: %s.') }}", planFailed: "{{ lang._('Channel planning failed.') }}",
            ssidsPage: "{{ lang._('SSIDs') }}", profilesPage: "{{ lang._('AP Profiles') }}", clientsPage: "{{ lang._('WiFi Clients') }}",
            howItWorks: "{{ lang._('Saving sends the configuration to the access point. Only the controller\'s own wireless sections are changed; the management network of the access point is never touched.') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });
        const BANDS = [['r2', '2g'], ['r5', '5g'], ['r6', '6g']];

        const route = O.watchRoute();
        O.page('#wa_page');
        if (route.mode === 'list') {
            document.getElementById('wa_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('wa_list').hidden = true;
            buildEditor(route);
        }

        function buildList() {
            const autoApply = OSPolicy.AutoApply.attach('#wa_list', {retryUrl: endpoint + 'push', flashKey: flashKey});
            const statusOrder = {up: 0, down: 1, unknown: 2, off: 3};
            const columns = [
                {id: 'status', title: tr.status, minWidth: 110, grow: 0.6, priority: 0,
                    render: (r) => { const st = W.apStatus(r); return W.statusChip(st.kind, st.text, st.title); },
                    text: (r) => W.apStatus(r).text},
                {id: 'name', title: tr.name, minWidth: 130, grow: 1.2, fixed: true, render: (r) => O.nameCell(r.name, 'fa-wifi', r.description), text: (r) => r.name},
                {id: 'address', title: tr.address, minWidth: 110, grow: 0.8, priority: 1, text: (r) => r.address},
                {id: 'radios', title: tr.radios, minWidth: 220, grow: 1.6, priority: 0, render: (r) => W.radioLines(r.radios), text: (r) => W.radioText(r.radios)},
                {id: 'clients', title: tr.clients, minWidth: 70, grow: 0.4, priority: 1,
                    render: (r) => (r.clients === '' ? '' : el('a', {href: '/ui/policy_wifi/clients#search=' + encodeURIComponent(r.name), text: String(r.clients)})),
                    text: (r) => String(r.clients)},
                {id: 'profile', title: tr.profile, minWidth: 110, grow: 0.9, priority: 1,
                    render: (r) => L.chip(r['%profile'] || '', 'fa-sliders', {ref: {edit: '/ui/policy_wifi/profiles#edit=' + encodeURIComponent(r.profile)}}),
                    text: (r) => r['%profile'] || ''},
                {id: 'firmware', title: tr.firmware, minWidth: 150, grow: 1, priority: 1, render: (r) => OSPolicyWifiFirmware.cell(r),
                    text: (r) => r.firmware + (r.fw_state === 'available' ? ' (' + r.fw_available + ')' : '')},
                {id: 'model', title: tr.model, minWidth: 130, grow: 1, priority: 2, text: (r) => r.model},
                {id: 'mac', title: tr.mac, minWidth: 130, grow: 0.8, priority: 3, visible: false, text: (r) => r.mac},
                {id: 'uptime', title: tr.uptime, minWidth: 80, grow: 0.5, priority: 3, visible: false, text: (r) => W.duration(r.uptime)},
                {id: 'description', title: tr.comments, minWidth: 120, grow: 1, priority: 3, visible: false, text: (r) => r.description || ''}
            ];
            const list = new O.List('#wa_list', {
                id: 'wifiap',
                load: () => L.api.search(endpoint + 'search_ap', true),
                columns: columns,
                views: [
                    {id: 'status', label: tr.byStatus, groupBy: (r) => String(statusOrder[W.apStatus(r).kind]), groupLabel: (k, rows) => (rows.length ? W.apStatus(rows[0]).text : k)},
                    {id: 'profile', label: tr.byProfile, groupBy: (r) => r['%profile'] || '', groupLabel: (k) => k},
                    {id: 'flat', label: tr.flat}
                ],
                defaultView: 'status',
                primaryColumn: 'name',
                isDisabled: (r) => r.enabled === '0',
                label: (r) => r.name,
                exportFormats: ['csv', 'json'],
                leftTools: [
                    {icon: 'fa-refresh', label: tr.refresh, onClick: (lst) => lst.reload()},
                    {icon: 'fa-magic', label: tr.optimise, write: true, area: 'network', onClick: (lst) => optimise(lst)},
                    {icon: 'fa-clock-o', label: tr.planning, onClick: (lst) => planningPanel(lst)},
                    {icon: 'fa-arrow-circle-up', label: tr.firmwarePanel, onClick: (lst) => OSPolicyWifiFirmware.openPanel(() => lst.reload())},
                    {icon: 'fa-upload', label: tr.push, write: true, area: 'network', onClick: (lst) => {
                        W.post(endpoint + 'push').then((data) => {
                            autoApply.handleData(data);
                            lst.reload();
                        });
                    }}
                ],
                menuExtra: (row) => (row.fw_state === 'available' && OSPolicy.mayWriteArea('network') && !OSPolicy.isReadOnly() ? [
                    {icon: 'fa-arrow-circle-up', label: W.fmt(tr.upgradeTo, row.fw_available), onClick: () => OSPolicyWifiFirmware.upgrade(row.uuid)}] : []),
                actions: {
                    create: () => discover(),
                    edit: (row) => O.go('edit', '', row.uuid),
                    toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'toggle_ap/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_ap/' + encodeURIComponent(row.uuid), d)))
                },
                empty: {text: tr.empty, createLabel: tr.createFirst}
            });
            list.reload();
            setInterval(() => { if (!document.hidden && !OSPolicy.layers.stack.length) { list.reload(); } }, 30000);
            window.OSPolicyWifiList = list;
        }

        /* ---------------- channel planning ---------------- */
        function planText(data) {
            if (!data || data.status === 'failed' && !data.planned) {
                return (data && data.message) || tr.planFailed;
            }
            const changed = (data.changed || []).length;
            return W.fmt(changed ? tr.planChanged : tr.planUnchanged, changed ? data.changed.join(', ') : String(data.planned || 0))
                + ((data.unreachable || []).length ? ' ' + W.fmt(tr.planUnreachable, data.unreachable.join(', ')) : '');
        }
        function optimise(lst) {
            OSPolicy.AutoApply.toast(tr.planRunning);
            W.post(endpoint + 'plan').then(function (data) {
                OSPolicy.AutoApply.toast(planText(data), data && data.status === 'ok' ? undefined : 'warning');
                if (lst) {
                    lst.reload();
                }
            });
        }
        function planningPanel(lst) {
            W.get(endpoint + 'planning').then(function (data) {
                const g = (data && data.general) || {};
                const fields = [
                    {id: 'plan_mode', type: 'toggle', label: tr.schedule, options: [
                        {value: 'off', label: tr.off}, {value: 'daily', label: tr.daily}, {value: 'interval', label: tr.interval}]},
                    {id: 'plan_time', type: 'text', label: tr.atTime, hint: '03:00', maxlength: 5, visibleWhen: {field: 'plan_mode', is: 'daily'}},
                    {id: 'plan_hours', type: 'number', label: tr.everyHours, visibleWhen: {field: 'plan_mode', is: 'interval'}}
                ];
                const fs = new OSPolicy.FieldSet(fields, {});
                fs.setRecord({plan_mode: g.plan_mode || 'daily', plan_time: g.plan_time || '03:00', plan_hours: g.plan_hours || '6'});
                const rowsNode = el('div', {class: 'osp-form osp-form--compact'});
                fields.forEach((f) => rowsNode.appendChild(fs.renderRow(fs.field(f.id))));
                fs.updateVisibility();
                const last = data && data.last;
                const lastText = last && last.time ? W.fmt(tr.lastRun, new Date(last.time * 1000).toLocaleString()) + ' (' + (tr['trigger_' + last.trigger] || last.trigger) + ')' : tr.neverRun;
                const alertNode = el('div', {hidden: true});
                const saveBtn = el('button', {type: 'button', class: 'btn btn-primary', on: {click: function () {
                    saveBtn.disabled = true;
                    W.post(endpoint + 'set_planning', {general: {plan_mode: fs.get('plan_mode'), plan_time: fs.get('plan_time'), plan_hours: fs.get('plan_hours')}}).then(function (res) {
                        saveBtn.disabled = false;
                        if (res && res.result === 'saved') {
                            layer.close();
                            OSPolicy.AutoApply.toast(tr.saved);
                            return;
                        }
                        fs.showErrors((res && res.validations) || {}, 'general');
                    });
                }}}, [icon('fa-check'), el('span', {text: ' ' + tr.save})]);
                const layer = OSPolicy.Slideout.open({title: tr.planning, subtitle: tr.planningSub, size: 'narrow', body: [el('div', {class: 'wifi-plan'}, [
                    el('p', {class: 'ospl-muted', text: tr.planningHelp}), rowsNode,
                    el('p', {class: 'ospl-muted', text: lastText}),
                    el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { layer.close(); optimise(lst); }}}, [icon('fa-magic'), el('span', {text: ' ' + tr.optimise})]),
                    alertNode
                ])], footer: [saveBtn, el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.cancel}))]});
            });
        }

        /* ---------------- discover / adopt panel (two steps) ---------------- */
        function discover() {
            const steps = el('div', {class: 'wifi-steps'});
            const content = el('div', {class: 'wifi-disc'});
            const foot = el('div', {class: 'wifi-foot'});
            const layer = OSPolicy.Slideout.open({title: tr.discoverTitle, subtitle: tr.discoverSub, size: 'wide',
                body: [steps, content], footer: [foot]});
            function setStep(n) {
                util.clear(steps);
                [tr.stepFind, tr.stepTrust].forEach((label, i) => {
                    if (i) { steps.appendChild(icon('fa-angle-right')); }
                    steps.appendChild(el('span', {class: i === n ? 'is-current' : '', text: label}));
                });
            }
            function findStep(address) {
                setStep(0);
                util.clear(content);
                util.clear(foot);
                foot.appendChild(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.cancel})));
                const input = el('input', {type: 'text', class: 'form-control osp-input', placeholder: tr.lookupHint, value: address || ''});
                const run = () => findStep(input.value.trim());
                input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); run(); } });
                content.appendChild(el('p', {class: 'ospl-muted', text: tr.discoverHelp}));
                content.appendChild(el('div', {class: 'wifi-disc-lookup'}, [input,
                    el('button', {type: 'button', class: 'btn btn-default', on: {click: run}}, [icon('fa-search'), el('span', {text: ' ' + (address ? tr.lookup : tr.lookup)})]),
                    el('button', {type: 'button', class: 'btn btn-default', title: tr.rescan, on: {click: () => findStep('')}}, icon('fa-refresh'))]));
                const listNode = el('div', {class: 'wifi-disc-list'}, el('p', {class: 'ospl-muted', text: tr.searching}));
                content.appendChild(listNode);
                W.get(endpoint + 'discover', address ? {address: address} : {}).then(function (data) {
                    util.clear(listNode);
                    const rows = (data && data.rows) || [];
                    if (data && data.message) {
                        listNode.appendChild(el('div', {class: 'alert alert-warning', text: data.message}));
                    }
                    if (!rows.length) {
                        listNode.appendChild(el('p', {class: 'ospl-muted', text: tr.none}));
                    }
                    rows.forEach(function (row) {
                        const action = row.managed ? el('span', {class: 'ospl-muted', text: tr.alreadyManaged})
                            : (!row.ssh ? el('span', {class: 'ospl-muted', text: tr.noSsh})
                                : el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => trustStep(row)}}, el('span', {text: tr.adopt})));
                        listNode.appendChild(el('div', {class: 'wifi-disc-item'}, [
                            el('div', {class: 'wifi-disc-main'}, [icon('fa-wifi'), el('span', {text: ' ' + row.address + (row.hostname ? '  ' + row.hostname : '')})]),
                            el('div', {class: 'wifi-disc-sub', text: [row.mac, row.interface, row.banner].filter(Boolean).join(' · ')}),
                            action
                        ]));
                    });
                });
            }
            function trustStep(row) {
                setStep(1);
                util.clear(content);
                util.clear(foot);
                const alertNode = el('div', {hidden: true});
                const fp = el('span', {class: 'wifi-fp', text: '...'});
                let hostkey = '';
                const fields = [
                    {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                    {id: 'profile', type: 'select', label: tr.profile, required: true},
                    {id: 'password', type: 'text', inputType: 'password', label: tr.password, help: tr.passwordHelp}
                ];
                const fs = new OSPolicy.FieldSet(fields, {});
                fs.setRecord({name: row.hostname && row.hostname !== 'OpenWrt' ? row.hostname : 'AP-' + String(row.address).split('.').pop(), profile: '', password: ''});
                const rowsNode = el('div', {class: 'osp-form osp-form--compact'});
                content.appendChild(el('dl', {class: 'wifi-kv'}, [
                    el('dt', {text: tr.address}), el('dd', {text: row.address}),
                    el('dt', {text: tr.mac}), el('dd', {text: row.mac || ''}),
                    el('dt', {text: tr.hostkey}), el('dd', {}, [fp, el('div', {class: 'osp-help', text: tr.fpHelp})])
                ]));
                content.appendChild(rowsNode);
                content.appendChild(alertNode);
                fields.forEach((f) => rowsNode.appendChild(fs.renderRow(fs.field(f.id))));
                fs.updateVisibility();
                const pw = fs.widgets.password.focusNode;
                pw.autocomplete = 'new-password';
                L.api.search('/api/policy_wifi/profiles/search_profile', true).then(function (profiles) {
                    const opts = (profiles || []).map((p) => ({value: p.uuid, label: p.name}));
                    fs.widgets.profile.setOptions(opts);
                    if (opts.length) {
                        fs.set('profile', opts[0].value);
                    } else {
                        showAlert('warning', tr.noProfile);
                    }
                });
                W.get(endpoint + 'hostkey', {address: row.address}).then(function (data) {
                    if (data && data.status === 'ok') {
                        hostkey = data.hostkey;
                        fp.textContent = data.fingerprint;
                    } else {
                        fp.textContent = (data && data.message) || tr.noKey;
                    }
                });
                function showAlert(kind, text) {
                    alertNode.hidden = !text;
                    alertNode.className = 'alert alert-' + kind;
                    alertNode.textContent = text || '';
                }
                const adoptBtn = el('button', {type: 'button', class: 'btn btn-primary', on: {click: function () {
                    adoptBtn.disabled = true;
                    showAlert('info', tr.adopting);
                    W.post(endpoint + 'adopt', {address: row.address, mac: row.mac, hostkey: hostkey, name: fs.get('name'),
                        profile: fs.get('profile'), password: pw.value}).then(function (data) {
                        adoptBtn.disabled = false;
                        if (data && data.status === 'ok') {
                            layer.close();
                            if (data.push) {
                                OSPolicy.AutoApply.flash(flashKey, data.push);
                            }
                            window.location.reload();
                            return;
                        }
                        const msgs = Object.values((data && data.validations) || {});
                        if (data && data.message) {
                            msgs.push(data.message);
                        }
                        showAlert('danger', tr.adoptFailed + ' ' + msgs.join(' '));
                    });
                }}}, [icon('fa-check'), el('span', {text: ' ' + tr.adopt})]);
                foot.appendChild(adoptBtn);
                foot.appendChild(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => findStep('')}}, el('span', {text: tr.back})));
            }
            findStep('');
        }

        /* ---------------- editor ---------------- */
        const profiles = {};
        function buildEditor(rt) {
            O.formUi();
            /* read only rows from the loaded record (live status of the access point, adoption data) */
            function deviceRows() {
                const rec = () => window.OSPolicyWifiRecord || {};
                const live = () => rec().live || null;
                const text = (v) => el('span', {text: v || ''});
                const rows = [
                    ['status', tr.status, () => (live() ? W.statusChip(live().online ? 'up' : 'down', live().online ? OSPolicy.Wifi.i18n.online : OSPolicy.Wifi.i18n.offline, live().message) : text(''))],
                    ['model', tr.model, () => text(live() ? live().model : '')],
                    ['firmware', tr.firmware, () => text(live() && live().release ? 'OpenWrt ' + live().release + (live().revision ? ' (' + live().revision + ')' : '') : '')],
                    ['uptime', tr.uptime, () => text(live() ? W.duration(live().uptime) : '')],
                    ['radios', tr.live, () => (live() ? W.radioLines(live().radios || []) : text(''))],
                    ['mac', tr.mac, () => text(rec().mac)],
                    ['uplink', tr.uplink, () => text(rec().uplink)],
                    ['adopted', tr.adopted, () => text(rec().adopted)],
                    ['hostkey', tr.hostkey, () => el('span', {class: 'wifi-fp', text: rec().fingerprint || ''})]
                ];
                return rows.map(([id, label, render]) => ({id: '_info_' + id, type: 'static', label: label, _local: true, render: render,
                    advanced: ['uplink', 'adopted', 'hostkey', 'mac'].indexOf(id) !== -1}));
            }
            const sections = [
                {id: 'general', title: tr.secGeneral, fields: [
                    {id: 'enabled', type: 'switch', label: tr.managed, onLabel: tr.on, offLabel: tr.off},
                    {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                    {id: 'address', type: 'text', label: tr.address, required: true},
                    {id: 'profile', type: 'select', label: tr.profile, required: true},
                    {id: 'ssid_mode', type: 'toggle', label: tr.ssidMode, help: tr.ssidModeHelp},
                    {id: 'ssids', type: 'wifichips', multiple: true, label: tr.ssids, visibleWhen: {field: 'ssid_mode', is: 'selected'}},
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                ]},
                {id: 'device', title: tr.secInfo, fields: deviceRows()}
            ];
            BANDS.forEach(function ([p, band]) {
                sections.push({id: 'radio_' + band, title: W.fmt(tr.secRadio, W.BANDS[band]), fields: [
                    {id: p + '_state', type: 'toggle', label: tr.radio, help: tr.overrideHelp, labels: {'': OSPolicy.Wifi.i18n.profile}},
                    {id: p + '_channel', type: 'wifichannel', band: band, label: tr.channel, help: tr.channelOverrideHelp, visibleWhen: {field: p + '_state', not: 'off'},
                        channels: (fs) => W.countryChannels((profiles[fs.get('profile')] || {}).country || '', band)},
                    {id: p + '_txpower', type: 'wifipower', inherit: true, label: tr.txpower, visibleWhen: {field: p + '_state', not: 'off'}}
                ]});
            });
            const form = new OSPolicy.Form('#wa_editor', {
                modelKey: 'ap',
                getUrl: endpoint + 'get_ap/',
                setUrl: endpoint + 'set_ap/',
                addUrl: endpoint + 'set_ap/',
                uuid: rt.uuid,
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => { OSPolicy.AutoApply.flash(flashKey, data); f.leave(); },
                title: () => tr.titleEdit,
                subtitle: (f) => (f.record ? String(f.record.name || '') : ''),
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => endpoint + 'set_ap/' + f.uuid,
                    blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.howItWorks})])],
                    links: [
                        {href: '/ui/policy_wifi/profiles', icon: 'fa-sliders', text: tr.profilesPage},
                        {href: '/ui/policy_wifi/ssids', icon: 'fa-signal', text: tr.ssidsPage},
                        {href: '/ui/policy_wifi/clients', icon: 'fa-mobile', text: tr.clientsPage}
                    ]
                }),
                onLoaded: (f) => {
                    window.OSPolicyWifiRecord = f.record || {};
                    Object.keys(f.fieldset.widgets).filter((k) => k.indexOf('_info_') === 0).forEach((k) => {
                        const w = f.fieldset.widgets[k];
                        if (w && w.refresh) { w.refresh(); }
                    });
                }
            });
            /* the manual channel chips follow the country of the access point's profile */
            Promise.all([W.loadRegulatory(), L.api.search('/api/policy_wifi/profiles/search_profile', true)]).then(function (res) {
                (res[1] || []).forEach((p) => { profiles[p.uuid] = p; });
                form.load();
            });
        }
    });
</script>

<div class="content-box ospl-page" id="wa_page">
    <div id="wa_list"></div>
    <div id="wa_editor"></div>
</div>
