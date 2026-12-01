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
 # Dashboard > WiFi Clients: clients of the managed access points (live, refreshed every 30 s) with the address,
 # host name and user of the device; Disconnect / Block (10 minutes) in the toolbar.
 #}
{{ partial('OPNsense/PolicyWifi/wifi_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_vpn_monitor.css') }}">

<script>
    $(document).ready(function() {
        const L = OSPolicy.List;
        const O = OSPolicy.Objects;
        const W = OSPolicy.Wifi;
        const util = OSPolicy.util;
        const el = util.el;
        const tr = {
            mac: "{{ lang._('MAC address') }}", device: "{{ lang._('Device') }}", address: "{{ lang._('IP address') }}",
            user: "{{ lang._('User') }}", ssid: "{{ lang._('SSID') }}", ap: "{{ lang._('Access point') }}",
            band: "{{ lang._('Band') }}", channel: "{{ lang._('Channel') }}", standard: "{{ lang._('Standard') }}",
            signal: "{{ lang._('Signal') }}", rate: "{{ lang._('Data rate') }}", traffic: "{{ lang._('Bandwidth (down / up)') }}",
            connected: "{{ lang._('Association time') }}", vendor: "{{ lang._('Vendor') }}", pmf: "{{ lang._('PMF') }}",
            refresh: "{{ lang._('Refresh') }}", disconnect: "{{ lang._('Disconnect') }}", block: "{{ lang._('Block for 10 minutes') }}",
            selectFirst: "{{ lang._('Select one or more clients first.') }}", failed: "{{ lang._('The access point did not answer.') }}",
            byAp: "{{ lang._('By access point') }}", bySsid: "{{ lang._('By SSID') }}", byBand: "{{ lang._('By band') }}", flat: "{{ lang._('List') }}",
            empty: "{{ lang._('No clients are connected to the managed access points.') }}",
            quality: "{{ lang._('Signal quality') }}", good: "{{ lang._('Good') }}", fair: "{{ lang._('Fair') }}", poor: "{{ lang._('Poor') }}",
            total: "{{ lang._('Total') }}", technology: "{{ lang._('Technology') }}", filterBy: "{{ lang._('Show only: %s') }}",
            disconnected: "{{ lang._('%s disconnected') }}", blocked: "{{ lang._('%s disconnected and blocked for 10 minutes') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const summary = document.getElementById('wc_summary');
        function donut(parts, total, label) {
            let acc = 0;
            const stops = parts.filter((p) => p.value > 0).map((p) => {
                const from = acc;
                acc += 100 * p.value / (total || 1);
                return p.color + ' ' + from.toFixed(2) + '% ' + acc.toFixed(2) + '%';
            });
            return el('div', {class: 'vpnm-donut', role: 'img', 'aria-label': label,
                style: {background: stops.length ? 'conic-gradient(' + stops.join(', ') + ')' : 'var(--vpnm-track)'}},
            el('div', {class: 'vpnm-donut-hole'}, [el('strong', {text: String(total)}), el('span', {text: tr.total})]));
        }
        function card(title, parts, total, column) {
            return el('div', {class: 'vpnm-card'}, [
                el('div', {class: 'vpnm-card-title', text: title}),
                el('div', {class: 'vpnm-card-body'}, [donut(parts, total, title),
                    el('ul', {class: 'vpnm-legend'}, parts.filter((p) => p.value > 0).map((p) => el('li', {}, el('button', {
                        type: 'button', class: 'vpnm-legend-item', title: W.fmt(tr.filterBy, p.label),
                        on: {click: () => list.addFilter(column, [p.label], true)}}, [
                        el('span', {class: 'vpnm-dot', style: {background: p.color}}),
                        el('span', {class: 'vpnm-legend-label', text: p.label}),
                        el('span', {class: 'vpnm-legend-n', text: String(p.value)})
                    ]))))])
            ]);
        }
        function paintSummary(rows) {
            const count = (fn) => (label) => rows.filter((r) => fn(r) === label).length;
            const sig = count(quality);
            const band = count((r) => W.BANDS[r.band] || r.band);
            const tech = count((r) => (r.standard ? '802.11' + r.standard : ''));
            const colors = ['var(--vpnm-c1)', 'var(--vpnm-c2)', 'var(--vpnm-c3)', 'var(--vpnm-c4)'];
            util.clear(summary);
            summary.appendChild(card(tr.signal, [
                {label: tr.good, color: 'var(--vpnm-good)'}, {label: tr.fair, color: 'var(--vpnm-warn)'}, {label: tr.poor, color: 'var(--vpnm-bad)'}
            ].map((p) => Object.assign(p, {value: sig(p.label)})), rows.length, 'quality'));
            summary.appendChild(card(tr.band, Object.values(W.BANDS).map((b, i) => ({label: b, color: colors[i], value: band(b)})), rows.length, 'band'));
            summary.appendChild(card(tr.technology, ['802.11n', '802.11ac', '802.11ax', '802.11be'].map((b, i) => ({label: b, color: colors[i], value: tech(b)})),
                rows.length, 'standard'));
        }

        function load() {
            return new Promise(function (resolve) {
                $.ajax({type: 'GET', url: '/api/policy_wifi/clients/search', dataType: 'json', global: false,
                    complete: function (xhr, status) {
                        const rows = status === 'success' && xhr.responseJSON ? (xhr.responseJSON.rows || []) : [];
                        rows.forEach((r) => { r.uuid = r.ap_uuid + '|' + r.mac; });
                        paintSummary(rows);
                        resolve(rows);
                    }});
            });
        }
        function signalCell(r) {
            if (r.signal === null || r.signal === undefined) {
                return '';
            }
            const cls = r.signal >= -65 ? 'good' : (r.signal >= -75 ? 'fair' : 'poor');
            return el('span', {class: 'wifi-signal--' + cls}, [util.icon('fa-signal'), el('span', {text: ' ' + r.signal + ' dBm'})]);
        }
        const quality = (r) => (r.signal === null || r.signal === undefined ? '' : (r.signal >= -65 ? tr.good : (r.signal >= -75 ? tr.fair : tr.poor)));
        const rate = (v) => (v ? (v / 1000).toFixed(v >= 100000 ? 0 : 1) + ' Mbps' : '');

        function kick(list, seconds) {
            const rows = list.selected();
            if (!rows.length) {
                BootstrapDialog.alert({type: BootstrapDialog.TYPE_INFO, message: tr.selectFirst});
                return;
            }
            Promise.all(rows.map((r) => W.post('/api/policy_wifi/clients/kick', {ap: r.ap_uuid, mac: r.mac, block: String(seconds)})))
                .then(function (answers) {
                    const ok = answers.filter((a) => a && a.status === 'ok').length;
                    if (ok) {
                        OSPolicy.AutoApply.toast(W.fmt(seconds ? tr.blocked : tr.disconnected, ok));
                    }
                    if (ok < answers.length) {
                        OSPolicy.AutoApply.toast(tr.failed, 'danger');
                    }
                    list.reload();
                });
        }

        const columns = [
            {id: 'address', title: tr.address, minWidth: 110, grow: 0.8, fixed: true, text: (r) => r.address || ''},
            {id: 'mac', title: tr.mac, minWidth: 140, grow: 0.9, priority: 0, render: (r) => O.nameCell(r.mac, 'fa-mobile', r.vendor), text: (r) => r.mac},
            {id: 'ap', title: tr.ap, minWidth: 100, grow: 0.8, priority: 1,
                render: (r) => L.chip(r.ap, 'fa-wifi', {ref: {edit: '/ui/policy_wifi/aps#edit=' + encodeURIComponent(r.ap_uuid)}}), text: (r) => r.ap},
            {id: 'ssid', title: tr.ssid, minWidth: 100, grow: 0.8, priority: 0,
                render: (r) => L.chip(r.ssid, 'fa-signal', {ref: {list: '/ui/policy_wifi/ssids'}}), text: (r) => r.ssid},
            {id: 'user', title: tr.user, minWidth: 90, grow: 0.7, priority: 1,
                render: (r) => (r.user ? L.chip(r.user, 'fa-user') : ''), text: (r) => r.user || ''},
            {id: 'device', title: tr.device, minWidth: 120, grow: 1, priority: 1, text: (r) => r.name || r.hostname || ''},
            {id: 'band', title: tr.band, minWidth: 80, grow: 0.5, priority: 1, text: (r) => W.BANDS[r.band] || r.band || ''},
            {id: 'channel', title: tr.channel, minWidth: 70, grow: 0.4, priority: 2, text: (r) => (r.channel ? String(r.channel) : '')},
            {id: 'traffic', title: tr.traffic, minWidth: 130, grow: 0.7, priority: 2,
                text: (r) => L.fmtBytes(r.tx_bytes) + ' / ' + L.fmtBytes(r.rx_bytes)},
            {id: 'signal', title: tr.signal, minWidth: 90, grow: 0.5, priority: 0, render: signalCell,
                text: (r) => (r.signal === null || r.signal === undefined ? '' : r.signal + ' dBm')},
            {id: 'quality', title: tr.quality, minWidth: 80, grow: 0.4, priority: 3, visible: false, text: (r) => quality(r)},
            {id: 'standard', title: tr.standard, minWidth: 80, grow: 0.4, priority: 3, text: (r) => (r.standard ? '802.11' + r.standard : '')},
            {id: 'rate', title: tr.rate, minWidth: 110, grow: 0.6, priority: 3, visible: false, text: (r) => [rate(r.tx_rate), rate(r.rx_rate)].filter(Boolean).join(' / ')},
            {id: 'connected', title: tr.connected, minWidth: 90, grow: 0.5, priority: 2, text: (r) => W.duration(r.connected)},
            {id: 'pmf', title: tr.pmf, minWidth: 60, grow: 0.3, priority: 4, visible: false, render: (r) => L.boolIcon(!!r.pmf), text: (r) => (r.pmf ? '1' : '0')}
        ];
        const list = new O.List('#wc_list', {
            id: 'wificlients',
            load: load,
            columns: columns,
            views: [
                {id: 'ap', label: tr.byAp, groupBy: (r) => r.ap, groupLabel: (k) => k},
                {id: 'ssid', label: tr.bySsid, groupBy: (r) => r.ssid, groupLabel: (k) => k},
                {id: 'band', label: tr.byBand, groupBy: (r) => W.BANDS[r.band] || r.band, groupLabel: (k) => k},
                {id: 'flat', label: tr.flat}
            ],
            defaultView: 'flat',
            label: (r) => r.name || r.hostname || r.mac,
            exportFormats: ['csv', 'json'],
            leftTools: [
                {icon: 'fa-refresh', label: tr.refresh, onClick: (lst) => lst.reload()},
                {icon: 'fa-sign-out', label: tr.disconnect, write: true, area: 'dashboard', onClick: (lst) => kick(lst, 0)},
                {icon: 'fa-ban', label: tr.block, write: true, area: 'dashboard', onClick: (lst) => kick(lst, 600)}
            ],
            actions: {},
            empty: {text: tr.empty}
        });
        list.reload();
        setInterval(() => { if (!document.hidden) { list.reload(); } }, 30000);
    });
</script>

<div class="content-box ospl-page" id="wc_page">
    <div id="wc_summary" class="vpnm-summary"></div>
    <div id="wc_list"></div>
</div>
