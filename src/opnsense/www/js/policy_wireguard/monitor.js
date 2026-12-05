/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
/**
 * Dashboard > WireGuard Monitor (views/OPNsense/PolicyWireguard/monitor.volt), same layout as Dashboard > IPsec Monitor:
 * summary cards (peer status, handshake age; a legend entry filters the list) and the peers grouped by WireGuard
 * interface (header: device, state, peers up). Selecting a row offers Bring Up / Bring Down of its interface
 * (administrators with VPN Read-Write only) and View WireGuard peer. Refreshed every 5 s while visible.
 *
 *   OSPolicy.WireguardMonitor.init(strings)
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_wireguard/monitor/';
    let tr = {};

    const M = OSP.WireguardMonitor = {};

    function t(key, fallback) {
        return tr[key] || fallback;
    }

    function bytes(n) {
        n = Number(n || 0);
        const units = ['B', 'kB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1000 && i < units.length - 1) {
            n /= 1000;
            i++;
        }
        return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
    }

    function ago(sec) {
        if (sec === null || sec === undefined) {
            return '';
        }
        sec = Math.max(0, Number(sec));
        const d = Math.floor(sec / 86400);
        const h = Math.floor((sec % 86400) / 3600);
        const m = Math.floor((sec % 3600) / 60);
        const s = Math.floor(sec % 60);
        if (d) {
            return d + 'd ' + h + 'h';
        }
        return h ? h + 'h ' + m + 'm' : (m ? m + 'm ' + s + 's' : s + 's');
    }

    const isV6 = (a) => String(a).indexOf(':') !== -1;
    const sortIps = (list) => (list || []).slice().sort((a, b) => (isV6(a) - isV6(b)));

    const STATE = {
        up: ['up', 'fa-arrow-circle-up'],
        idle: ['partial', 'fa-pause-circle'],
        never: ['down', 'fa-arrow-circle-down'],
        down: ['down', 'fa-arrow-circle-down'],
        disabled: ['off', 'fa-minus-circle'],
        suspended: ['partial', 'fa-ban']
    };

    function stateText(state, row) {
        if (state === 'suspended') {
            return t('suspended', 'Suspended') + (row && row.suspended ? ': ' + row.suspended : '');
        }
        return {up: t('up', 'Up'), idle: t('idle', 'Idle'), never: t('never', 'No handshake yet'), down: t('down', 'Down'),
            disabled: t('disabled', 'Disabled')}[state] || state;
    }

    function stateIcon(state, title) {
        const item = STATE[state] || STATE.down;
        return el('i', {class: 'fa ' + item[1] + ' vpnm-ico vpnm-ico--' + item[0], 'aria-hidden': 'true', title: title || stateText(state)});
    }

    function donut(parts, total, label) {
        let acc = 0;
        const stops = parts.filter((p) => p.value > 0).map((p) => {
            const from = acc;
            acc += 100 * p.value / (total || 1);
            return p.color + ' ' + from.toFixed(2) + '% ' + acc.toFixed(2) + '%';
        });
        return el('div', {class: 'vpnm-donut', role: 'img', 'aria-label': label,
            style: {background: stops.length ? 'conic-gradient(' + stops.join(', ') + ')' : 'var(--vpnm-track)'}},
        el('div', {class: 'vpnm-donut-hole'}, [el('strong', {text: String(total)}), el('span', {text: t('total', 'Total')})]));
    }

    /* handshake age buckets: WireGuard re-handshakes every 2 minutes while traffic flows, keys expire after 3 */
    const AGE = [
        {key: 'lt2m', max: 120, color: 'var(--vpnm-good)'},
        {key: 'lt3m', max: 180, color: 'var(--vpnm-c2)'},
        {key: 'gt3m', max: Infinity, color: 'var(--vpnm-warn)'}
    ];
    const STATUS_PARTS = [
        {key: 'up', color: 'var(--vpnm-good)'},
        {key: 'idle', color: 'var(--vpnm-warn)'},
        {key: 'suspended', color: 'var(--vpnm-warn2)'},
        {key: 'never', color: 'var(--vpnm-bad)'},
        {key: 'disabled', color: 'var(--vpnm-muted)'}
    ];

    function ageBucket(row) {
        if (row.handshake_age === null || row.handshake_age === undefined) {
            return 'none';
        }
        return AGE.find((b) => row.handshake_age < b.max).key;
    }

    function ageLabel(key) {
        return {lt2m: t('lt2m', 'Less than 2 minutes'), lt3m: t('lt3m', '2 to 3 minutes'), gt3m: t('gt3m', 'Older (stale)'),
            none: t('none', 'Never')}[key] || key;
    }

    function paintSummary(host, rows, list) {
        const card = (title, parts, total, onPick) => el('div', {class: 'vpnm-card'}, [
            el('div', {class: 'vpnm-card-title', text: title}),
            el('div', {class: 'vpnm-card-body'}, [
                donut(parts, total, title),
                el('ul', {class: 'vpnm-legend'}, parts.filter((p) => p.value > 0).map((p) => el('li', {}, [
                    el('button', {type: 'button', class: 'vpnm-legend-item', title: OSP.fmt(t('filterBy', 'Show only: %s'), p.label),
                        on: {click: () => onPick(p)}}, [
                        el('span', {class: 'vpnm-dot', style: {background: p.color}}),
                        el('span', {class: 'vpnm-legend-label', text: p.label}),
                        el('span', {class: 'vpnm-legend-n', text: String(p.value)})
                    ])
                ])))
            ])
        ]);
        const ageParts = AGE.concat([{key: 'none', color: 'var(--vpnm-muted)'}]).map((b) => ({key: b.key, label: ageLabel(b.key), color: b.color,
            value: rows.filter((r) => ageBucket(r) === b.key).length}));
        const statusParts = STATUS_PARTS.map((p) => ({key: p.key, label: stateText(p.key), color: p.color,
            value: rows.filter((r) => r.status === p.key).length}));
        util.clear(host);
        host.appendChild(card(t('handshakeAge', 'Handshake age'), ageParts, rows.length, (p) => list.addFilter('age', [p.label], true)));
        host.appendChild(card(t('peers', 'WireGuard peers'), statusParts, rows.length, (p) => list.addFilter('status', [p.label], true)));
    }

    M.init = function (src) {
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
        O.page('#vpnm_page');
        const mayWrite = !(OSP.isReadOnly && OSP.isReadOnly()) && (!OSP.mayWriteArea || OSP.mayWriteArea('vpn'));
        const summary = document.getElementById('vpnm_summary');
        let instances = [];
        let list = null;
        let loading = null;

        function refresh() {
            if (!loading) {
                loading = list.reload().catch(() => null).then(() => { loading = null; });
            }
            return loading;
        }

        function upDown(what, inst) {
            OSP.AutoApply.toast((what === 'up' ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down')) + ': ' + inst.name);
            return L.api.post(API + what, {instance: inst.uuid}).then(function (res) {
                if (!res.ok || !res.data || res.data.result !== 'ok') {
                    OSP.AutoApply.toast((res.data && (res.data.message || (OSP.deniedMessage && OSP.deniedMessage(res.data)))) ||
                        t('actionFailed', 'The action failed.'), 'danger');
                }
                window.setTimeout(refresh, 800);
            });
        }

        function instOf(rows) {
            const ids = Array.from(new Set(rows.map((r) => r.instance)));
            return ids.length === 1 ? instances.find((i) => i.uuid === ids[0]) : null;
        }

        function inlineTools(rows) {
            const inst = instOf(rows);
            if (!mayWrite || !inst || inst.link === 'disabled') {
                return [];
            }
            return inst.link === 'up'
                ? [{icon: 'fa-arrow-circle-down vpnm-ico--down', label: t('bringDown', 'Bring Down') + ' ' + inst.name, onClick: () => upDown('down', inst)}]
                : [{icon: 'fa-arrow-circle-up vpnm-ico--up', label: t('bringUp', 'Bring Up') + ' ' + inst.name, onClick: () => upDown('up', inst)}];
        }

        const KIND = {device: t('device', 'Remote access device'), site: t('site', 'Site to site')};
        const columns = [
            {id: 'name', title: t('peer', 'Peer'), minWidth: 160, grow: 1.1, fixed: true,
                render: (r) => el('span', {class: 'wg-name', title: [r.name, r.comments].filter(Boolean).join('\n')}, [
                    stateIcon(r.status, stateText(r.status, r)), el('span', {text: r.name}),
                    r.psk_set === '1' ? el('span', {class: 'wg-pq', text: 'PSK', title: t('pskInUse', 'Pre-shared key in use (post-quantum resistance)')}) : null]),
                text: (r) => r.name},
            {id: 'user', title: t('user', 'User'), minWidth: 100, grow: 0.7, priority: 1,
                render: (r) => (r.user ? el('span', {class: 'wg-user'}, [icon('fa-user'), el('span', {text: r.user})]) : ''), text: (r) => r.user || ''},
            {id: 'tunnel', title: t('tunnelAddress', 'Tunnel Address'), minWidth: 130, grow: 0.9, priority: 1,
                render: (r) => O.lines(sortIps(r.tunnel)), text: (r) => (r.tunnel || []).join(', ')},
            {id: 'current_endpoint', title: t('endpoint', 'Endpoint'), minWidth: 150, grow: 1, priority: 1, text: (r) => r.current_endpoint || ''},
            {id: 'handshake', title: t('lastHandshake', 'Last Handshake'), minWidth: 110, grow: 0.6, priority: 0,
                text: (r) => (r.handshake_age !== null ? ago(r.handshake_age) : t('none', 'Never'))},
            {id: 'rx', title: t('received', 'Received'), minWidth: 90, grow: 0.5, priority: 2, align: 'right', text: (r) => bytes(r.rx)},
            {id: 'tx', title: t('sent', 'Sent'), minWidth: 90, grow: 0.5, priority: 2, align: 'right', text: (r) => bytes(r.tx)},
            {id: 'status', title: t('status', 'Status'), minWidth: 110, grow: 0.6, priority: 0,
                render: (r) => el('span', {}, [el('span', {text: stateText(r.status, r)}), r.config_stale ? el('div', {class: 'text-warning',
                    title: 'The device configuration changed since it was last shown or downloaded (WireGuard can not push changes)'},
                [icon('fa-exclamation-triangle'), el('span', {text: ' Device config out of date: re-deploy'})]) : null]),
                text: (r) => stateText(r.status, r) + (r.config_stale ? ' (device config out of date)' : '')},
            {id: 'age', title: t('handshakeAge', 'Handshake age'), visible: false, minWidth: 120, grow: 0.6, priority: 3, text: (r) => ageLabel(ageBucket(r))},
            {id: 'networks', title: t('networks', 'Networks'), visible: false, minWidth: 130, grow: 0.9, priority: 3, text: (r) => (r.networks || []).join(', ')},
            {id: 'kind', title: t('type', 'Type'), visible: false, minWidth: 120, grow: 0.7, priority: 3, text: (r) => KIND[r.kind] || r.kind},
            {id: 'psk', title: t('psk', 'Pre-shared Key'), visible: false, minWidth: 120, grow: 0.6, priority: 3,
                text: (r) => (r.psk_set === '1' ? t('pskYes', 'In use (post-quantum resistance)') : t('pskNo', 'None'))},
            {id: 'comments', title: t('comments', 'Comments'), visible: false, minWidth: 140, grow: 1, priority: 3, text: (r) => r.comments || ''}
        ];
        list = new O.List('#wgm_list', {
            id: 'wg_monitor',
            load: () => L.api.get(API + 'list', {}, true).then((res) => {
                const data = res.ok ? res.data : {};
                instances = data.instances || [];
                const rows = data.rows || [];
                paintSummary(summary, rows, list);
                return rows;
            }),
            columns: columns,
            views: [
                {id: 'iface', label: t('byInterface', 'By Interface'), groupBy: (r) => r.instance_name || '-', groupLabel: (k) => {
                    const inst = instances.find((i) => i.name === k);
                    return inst ? k + '  (' + inst.device + ', ' + stateText(inst.link) + ', ' + inst.peers_up + ' / ' + inst.peers + ')' : k;
                }},
                {id: 'flat', label: t('flat', 'List')}
            ],
            defaultView: 'iface',
            primaryColumn: 'name',
            label: (r) => r.name,
            checkboxes: true,
            inlineTools: inlineTools,
            tools: [{icon: 'fa-refresh', title: t('refresh', 'Refresh'), onClick: () => refresh()}],
            actions: {edit: (row) => { window.location.href = '/ui/policy_wireguard#edit-peer=' + encodeURIComponent(row.uuid); }},
            empty: {text: t('empty', 'No WireGuard peers.')}
        });
        refresh();
        window.setInterval(() => {
            if (!document.hidden && !document.querySelector('.ospl-popup, .modal.in, .osp-slideout')) {
                refresh();
            }
        }, 5000);
    };
})(window);
