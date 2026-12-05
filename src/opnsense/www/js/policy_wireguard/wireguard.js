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
 * VPN: WireGuard (views/OPNsense/PolicyWireguard/index.volt), on top of the stock WireGuard records.
 *
 * Tabs Peers (default, grouped by interface) / Interfaces (the monitor is Dashboard > WireGuard Monitor, #monitor
 * redirects there); full page editors for peers (#new-peer,
 * #new-device = generate the device keys here, #edit-peer=<uuid>, #clone-peer=<uuid>) and interfaces (#new,
 * #edit=<uuid>, #clone=<uuid>). Device configuration as QR code + .conf (stock qrcode.js), import of .conf text,
 * QR pictures and the camera (bundled jsQR, or the browser's BarcodeDetector), pairing of two firewalls.
 *
 * Secrets: the API never returns keys except client_config (Read/Write only); the API Preview masks keys; nothing
 * is kept in the browser (no storage), downloads are Blob URLs revoked at once.
 *
 *   OSPolicy.Wireguard.init(strings)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_wireguard/wireguard/';
    const PAGE = '/ui/policy_wireguard';
    const FLASH = 'ospolicy.flash.wg';
    let tr = {};
    let names = {};
    let options = {ports: [], instances: [], users: [], groups: []};

    const W = OSP.Wireguard = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    function t(key, fallback) {
        return tr[key] || fallback;
    }

    const readOnly = () => !!(OSP.isReadOnly && OSP.isReadOnly());

    function getJson(url) {
        return L.api.get(url, {}, true).then((res) => (res.ok ? res.data : null));
    }

    function postJson(url, data) {
        return L.api.post(url, data || {}).then((res) => (res.ok ? res.data : (res.data || null)));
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
        if (sec < 60) {
            return sec + ' s';
        }
        if (sec < 3600) {
            return Math.floor(sec / 60) + ' min ' + (sec % 60) + ' s';
        }
        if (sec < 86400) {
            return Math.floor(sec / 3600) + ' h ' + Math.floor((sec % 3600) / 60) + ' min';
        }
        return Math.floor(sec / 86400) + ' d';
    }

    const lines = (v) => (Array.isArray(v) ? v : String(v || '').split(/[,\s]+/)).map((s) => String(s).trim()).filter(Boolean);
    const isV6 = (a) => String(a).indexOf(':') !== -1;
    const sortIps = (list) => list.slice().sort((a, b) => (isV6(a) - isV6(b)));

    /**
     * address picker of the WireGuard network lists: address objects of type subnet / range / host (groups only of
     * those; no host names, countries, feeds), plus typed networks / addresses. hosts: single addresses (DNS).
     */
    function addressPicker(hosts, title) {
        return {
            title: title,
            icon: hosts ? 'fa-server' : 'fa-sitemap',
            sources: [{
                id: 'wgaddr', label: 'Addresses', icon: 'fa-list-alt', method: 'GET',
                url: API + 'address_options' + (hosts ? '?hosts=1' : ''),
                transform: (resp) => ((resp && resp.rows) || []).map((r) => ({value: r.value, label: r.label, type: r.type,
                    description: r.description, family: r.family})),
                emptyText: hosts ? 'No address object of type host. Type an address in the search box.' : 'No address object of type subnet, range or host. Type a network in the search box.',
                freeEntry: {
                    normalize: (text) => (OSP.ip && OSP.ip.normalize ? OSP.ip.normalize(text, hosts ? 'host' : 'network').trim() : String(text).trim()),
                    validate: (text) => {
                        const fam = OSP.util.addressFamily(text);
                        return fam !== '' && (!hosts || String(text).indexOf('/') === -1);
                    },
                    describe: (text) => ({type: 'address', family: OSP.util.addressFamily(text)})
                }
            }]
        };
    }

    /** "This device gets: ..." resolved view of the device configuration (no secrets) */
    function previewNode(data) {
        if (!data || data.result !== 'ok') {
            return el('span', {class: 'text-muted', text: 'Shown after the peer is saved.'});
        }
        const rows = [];
        if (data.full) {
            rows.push(el('div', {}, [el('strong', {text: 'Full tunnel'}), el('span', {class: 'text-muted', text: ' (0.0.0.0/0, ::/0, from ' + data.full_from + ')'})]));
        } else {
            const seen = {};
            data.sources.forEach((src) => {
                const key = src.cidr + '|' + src.from;
                if (!seen[key]) {
                    seen[key] = true;
                    rows.push(el('div', {class: 'wg-res'}, [el('code', {text: src.cidr}), el('span', {class: 'text-muted', text: '  from ' + src.from})]));
                }
            });
            rows.push(el('div', {class: 'wg-res-sum text-muted', text: 'AllowedIPs (merged): ' + data.allowed.join(', ')}));
        }
        rows.push(el('div', {class: 'wg-res'}, [el('strong', {text: 'DNS: '}), el('span', {text: data.dns.length ? data.dns.join(', ') : 'none'}),
            el('span', {class: 'text-muted', text: data.dns_from ? '  (' + data.dns_from + ')' : ''})]));
        if (data.out_of_date) {
            rows.push(el('div', {class: 'text-warning'}, [icon('fa-exclamation-triangle'),
                el('span', {text: ' Device config out of date: show the QR code / download the file again and re-deploy it on the device.'})]));
        }
        return el('div', {class: 'wg-resolved'}, rows);
    }

    /* ------------------------------------------------------------------------------------ */
    /* init / tabs                                                                          */
    /* ------------------------------------------------------------------------------------ */

    W.init = function (src) {
        strings(src);
        if (window.location.hash === '#monitor') {
            window.location.replace('/ui/policy_wireguard/monitor');
            return;
        }
        O.page('#wg_page');
        const route = O.watchRoute((hash) => showTab(hash));
        Promise.all([O.interfaceNames(), getJson(API + 'options')]).then(function (res) {
            names = res[0] || {};
            options = res[1] || options;
            if (route.mode === 'list') {
                document.getElementById('wg_editor').hidden = true;
                showTab(route.hash);
                W.flashCheck();
            } else {
                ['wg_peers', 'wg_ifs'].forEach((id) => { document.getElementById(id).hidden = true; });
                const tabs = document.getElementById('wg_tabs');
                if (tabs) {
                    tabs.hidden = true;
                }
                if (route.kind === 'peer' || route.kind === 'device') {
                    peerEditor(route);
                } else if (route.kind === 'settings') {
                    settingsEditor();
                } else {
                    instanceEditor(route);
                }
            }
        });
    };

    W.flashCheck = function () {
        /* the autoapply flash of an editor save is shown by OSP.AutoApply.attach on the list */
    };

    const built = {};

    function showTab(hash) {
        if (String(hash || '') === 'monitor') {
            /* the monitor moved to Dashboard > WireGuard Monitor */
            window.location.replace('/ui/policy_wireguard/monitor');
            return;
        }
        const tab = String(hash || '') === 'interfaces' ? 'interfaces' : 'peers';
        const panels = {peers: 'wg_peers', interfaces: 'wg_ifs'};
        Object.keys(panels).forEach((k) => { document.getElementById(panels[k]).hidden = k !== tab; });
        document.querySelectorAll('#wg_tabs li').forEach((li) => {
            const a = li.querySelector('a');
            li.classList.toggle('active', a && a.getAttribute('data-wg-tab') === tab);
        });
        if (!built[tab]) {
            built[tab] = tab === 'peers' ? peerList() : instanceList();
        } else if (built[tab].reload) {
            built[tab].reload();
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* status                                                                               */
    /* ------------------------------------------------------------------------------------ */

    const STATE = {
        up: ['wg-state--up', 'fa-arrow-circle-up'],
        idle: ['wg-state--idle', 'fa-pause-circle'],
        never: ['wg-state--down', 'fa-arrow-circle-down'],
        down: ['wg-state--down', 'fa-arrow-circle-down'],
        disabled: ['wg-state--off', 'fa-minus-circle'],
        suspended: ['wg-state--warn', 'fa-ban']
    };

    function stateText(row) {
        const s = row.status || row.link;
        if (s === 'suspended') {
            return t('suspended', 'Suspended') + (row.suspended ? ': ' + row.suspended : '');
        }
        return {up: t('up', 'Up'), idle: t('idle', 'Idle'), never: t('never', 'No handshake yet'), down: t('down', 'Down'),
            disabled: t('disabled', 'Disabled')}[s] || s;
    }

    function stateCell(row, extra) {
        const s = row.status || row.link;
        const item = STATE[s] || STATE.down;
        return el('span', {class: 'wg-state ' + item[0], title: stateText(row)}, [icon(item[1]), el('span', {text: stateText(row)})].concat(extra || []));
    }

    /* ------------------------------------------------------------------------------------ */
    /* peers                                                                                */
    /* ------------------------------------------------------------------------------------ */

    function peerList() {
        let list = null;
        const autoApply = OSP.AutoApply.attach('#wg_peers', {
            retryUrl: API + 'reconfigure', flashKey: FLASH, onApplied: () => list && list.reload()
        });
        const defer = OSP.AutoApply.defer;
        const KIND = {device: t('device', 'Remote access device'), site: t('site', 'Site to site')};
        const columns = [
            {id: 'name', title: t('peer', 'Peer'), minWidth: 170, grow: 1.3, fixed: true,
                render: (r) => el('span', {class: 'wg-name', title: [r.name, r.endpoint, r.comments].filter(Boolean).join('\n')}, [
                    icon((r.kind === 'site' ? 'fa-building' : 'fa-mobile') + ' wg-name-icon'), el('span', {text: r.name}),
                    r.psk_set === '1' ? el('span', {class: 'wg-pq', text: 'PSK', title: t('pskInUse', 'Pre-shared key in use (post-quantum resistance)')}) : null,
                    r.endpoint ? el('span', {class: 'wg-sub', text: r.endpoint}) : null
                ]),
                text: (r) => r.name + ' ' + r.endpoint},
            {id: 'user', title: t('user', 'User'), minWidth: 110, grow: 0.8, priority: 1,
                render: (r) => (r.user ? el('span', {class: 'wg-user'}, [icon('fa-user'), el('span', {text: r.user})]) : el('span', {class: 'text-muted', text: '-'})),
                text: (r) => r.user || ''},
            {id: 'kind', title: t('type', 'Type'), minWidth: 120, grow: 0.8, priority: 3, visible: false, text: (r) => KIND[r.kind] || r.kind},
            {id: 'tunnel', title: t('tunnelAddress', 'Tunnel Address'), minWidth: 140, grow: 1, priority: 1,
                render: (r) => O.lines ? O.lines(sortIps(r.tunnel)) : sortIps(r.tunnel).join(', '), text: (r) => r.tunnel.join(', ')},
            {id: 'networks', title: t('networks', 'Networks'), minWidth: 130, grow: 1, priority: 2,
                render: (r) => (r.networks.length ? (O.lines ? O.lines(r.networks) : r.networks.join(', ')) : ''), text: (r) => r.networks.join(', ')},
            {id: 'status', title: t('status', 'Status'), minWidth: 130, grow: 0.9, priority: 0,
                render: (r) => el('span', {class: 'wg-status'}, [stateCell(r), r.config_stale ? el('span', {class: 'wg-stale text-warning',
                    title: 'The device configuration changed since it was last shown or downloaded: re-deploy it (WireGuard can not push changes).'},
                [icon('fa-exclamation-triangle'), el('span', {text: ' Device config out of date: re-deploy'})]) : null]),
                text: (r) => stateText(r) + (r.config_stale ? ' (device config out of date)' : '')},
            {id: 'handshake', title: t('lastHandshake', 'Last Handshake'), minWidth: 110, grow: 0.7, priority: 2,
                text: (r) => (r.handshake_age !== null ? ago(r.handshake_age) : '')},
            {id: 'comments', title: t('comments', 'Comments'), visible: false, minWidth: 140, grow: 1, priority: 3, text: (r) => r.comments || ''}
        ];
        list = new O.List('#wg_peers', {
            id: 'wg_peers',
            load: () => getJson(API + 'list_peers').then((data) => (data && data.rows) || []),
            columns: columns,
            views: [
                {id: 'iface', label: t('byInterface', 'By Interface'), groupBy: (r) => r.instance_name || '-', groupLabel: (k) => k},
                {id: 'flat', label: t('flat', 'List')}
            ],
            defaultView: 'iface',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.name,
            leftTools: [
                {icon: 'fa-qrcode', label: t('addDevice', 'Add device'), title: t('addDevice', 'Add device'), write: true,
                    onClick: () => O.go('new', 'device')},
                {icon: 'fa-upload', label: t('import', 'Import'), title: t('import', 'Import'), write: true, onClick: () => openImport(() => list.reload())},
                {icon: 'fa-handshake-o', label: t('pair', 'Pair a firewall'), title: t('pair', 'Pair a firewall'), write: true, onClick: () => openPairing()}
            ],
            inlineTools: (rows) => (rows.length === 1 && rows[0].privkey_set === '1' && !readOnly() ? [
                {icon: 'fa-qrcode', label: t('showQr', 'Show QR'), title: t('deviceConfig', 'Device configuration'),
                    onClick: () => showDeviceConfig(rows[0].uuid, rows[0].name)}
            ] : []),
            tools: [{icon: 'fa-refresh', title: t('refresh', 'Refresh'), onClick: () => list.reload()}],
            actions: {
                create: () => O.go('new', 'peer'),
                edit: (row) => O.go('edit', 'peer', row.uuid),
                clone: (row) => O.go('clone', 'peer', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_peer/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_peer/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: t('emptyPeers', 'No WireGuard peers.'), createLabel: t('createNew', 'Create New')}
        });
        list.reload();
        window.setInterval(() => {
            if (!document.hidden && !document.getElementById('wg_peers').hidden && !document.querySelector('.ospl-popup, .modal.in, .osp-slideout')) {
                list.reload();
            }
        }, 15000);
        return list;
    }

    /* ------------------------------------------------------------------------------------ */
    /* interfaces                                                                           */
    /* ------------------------------------------------------------------------------------ */

    function upDown(what, row, done) {
        OSP.AutoApply.toast((what === 'up' ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down')) + ': ' + row.name);
        return postJson(API + what, {instance: row.uuid}).then(function (data) {
            if (!data || data.result !== 'ok') {
                OSP.AutoApply.toast((data && data.message) || t('actionFailed', 'The action failed.'), 'danger');
            }
            window.setTimeout(done, 600);
        });
    }

    function instanceList() {
        let list = null;
        const autoApply = OSP.AutoApply.attach('#wg_ifs', {
            retryUrl: API + 'reconfigure', flashKey: FLASH, onApplied: () => list && list.reload()
        });
        const defer = OSP.AutoApply.defer;
        const linkBtn = (row) => {
            if (row.link === 'disabled' || readOnly()) {
                return null;
            }
            const up = row.link !== 'up';
            return el('button', {
                type: 'button', class: 'btn btn-default btn-xs wg-act', 'data-osp-write': '1',
                title: up ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down'),
                'aria-label': (up ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down')) + ' ' + row.name,
                on: {click: (e) => { e.stopPropagation(); upDown(up ? 'up' : 'down', row, () => list.reload()); }, dblclick: (e) => e.stopPropagation()}
            }, icon(up ? 'fa-arrow-up' : 'fa-arrow-down'));
        };
        const columns = [
            {id: 'name', title: t('name', 'Name'), minWidth: 150, grow: 1, fixed: true,
                render: (r) => el('span', {class: 'wg-name', title: [r.name, r.device, r.comments].filter(Boolean).join('\n')}, [
                    icon((r.role === 'upstream' ? 'fa-cloud-upload' : 'fa-shield') + ' wg-name-icon'), el('span', {text: r.name}),
                    el('span', {class: 'wg-sub', text: r.device + (r.role === 'upstream' ? ' · VPN provider, gateway ' +
                        [r.gateways && r.gateways.inet, r.gateways && r.gateways.inet6].filter(Boolean).join(', ') : '')})
                ]),
                text: (r) => r.name + ' ' + r.device},
            {id: 'interface', title: t('interfaceBinding', 'Interface Binding'), minWidth: 140, grow: 1, priority: 1,
                render: (r) => (r.interface ? el('span', {class: 'wg-if'}, [icon('fa-ethernet'), el('span', {text: O.ifLabel(names, r.interface, r.interface_descr)})]) : '-'),
                text: (r) => (r.interface ? O.ifLabel(names, r.interface, r.interface_descr) : '')},
            {id: 'port', title: t('listenPort', 'Listen Port'), minWidth: 90, grow: 0.5, priority: 2, text: (r) => r.port},
            {id: 'tunnel', title: t('tunnelAddress', 'Tunnel Address'), minWidth: 150, grow: 1, priority: 1,
                render: (r) => (O.lines ? O.lines(sortIps(r.tunnel)) : r.tunnel.join(', ')), text: (r) => r.tunnel.join(', ')},
            {id: 'peers', title: t('peers', 'Peers'), minWidth: 80, grow: 0.5, priority: 2, align: 'right',
                text: (r) => r.peers_up + ' / ' + r.peers},
            {id: 'status', title: t('status', 'Status'), minWidth: 120, grow: 0.8, priority: 0,
                render: (r) => stateCell({status: r.link}, [linkBtn(r)]), text: (r) => stateText({status: r.link})},
            {id: 'pubkey', title: t('publicKey', 'Public Key'), minWidth: 200, grow: 1.2, priority: 3, visible: false,
                render: (r) => el('span', {class: 'wg-key', text: r.pubkey}), text: (r) => r.pubkey},
            {id: 'refs', title: t('ref', 'Ref.'), minWidth: 60, grow: 0.3, priority: 2, align: 'right',
                render: (r) => O.refCell((r.refs || []).map((x) => ({kind: '', name: x.label, url: x.url})), r.name),
                text: (r) => String((r.refs || []).length)}
        ];
        list = new O.List('#wg_ifs', {
            id: 'wg_ifs',
            load: () => getJson(API + 'list_instances').then((data) => (data && data.rows) || []),
            columns: columns,
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            canRemove: (r) => !(r.refs || []).length,
            removeBlocked: (rows) => (rows.some((r) => (r.refs || []).length) ? t('inUse', 'The interface is still used: remove the references first.') : null),
            label: (r) => r.name,
            inlineTools: (rows) => (rows.length === 1 && !readOnly() ? [
                {icon: 'fa-handshake-o', label: t('pair', 'Pair a firewall'), title: t('pair', 'Pair a firewall'), onClick: () => openPairing(rows[0].uuid)}
            ] : []),
            leftTools: [{icon: 'fa-globe', label: 'Global Settings', title: 'Device networks and DNS of all remote access interfaces',
                onClick: () => O.go('new', 'settings')}],
            tools: [{icon: 'fa-refresh', title: t('refresh', 'Refresh'), onClick: () => list.reload()}],
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_instance/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_instance/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: t('emptyIfs', 'No WireGuard interfaces.'), createLabel: t('createNew', 'Create New')}
        });
        list.reload();
        return list;
    }

    /* ------------------------------------------------------------------------------------ */
    /* interface bring up / down (Interfaces tab)                                            */
    /* ------------------------------------------------------------------------------------ */

    /* ------------------------------------------------------------------------------------ */
    /* QR / device configuration                                                            */
    /* ------------------------------------------------------------------------------------ */

    function qrNode(text) {
        const box = el('div', {class: 'wg-qr', role: 'img', 'aria-label': 'QR code'});
        try {
            $(box).qrcode({data: text, cellSize: 4, errorCorrectionLevel: 'M'});
        } catch (e) {
            box.appendChild(el('div', {class: 'text-danger', text: String(e.message || e)}));
        }
        return box;
    }

    function download(name, text) {
        const blob = new Blob([text], {type: 'text/plain'});
        const url = URL.createObjectURL(blob);
        const a = el('a', {href: url, download: String(name || 'wireguard').replace(/[^A-Za-z0-9._-]/g, '_') + '.conf'});
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 0);
    }

    /** QR + text + download of a text (device configuration or pairing) in a slide-out */
    function configDialog(title, subtitle, name, text, notes) {
        const pre = el('pre', {class: 'wg-conf', hidden: true, tabIndex: 0, text: text});
        const toggle = el('button', {type: 'button', class: 'btn btn-default'}, [icon('fa-eye'), el('span', {text: ' ' + t('showText', 'Show text')})]);
        toggle.addEventListener('click', () => {
            pre.hidden = !pre.hidden;
            toggle.querySelector('span').textContent = ' ' + (pre.hidden ? t('showText', 'Show text') : t('hideText', 'Hide text'));
        });
        const layer = OSP.Slideout.open({
            title: title, subtitle: subtitle, size: 'wide', docked: false,
            body: [el('div', {class: 'wg-qr-wrap'}, [qrNode(text)])].concat(notes || [], [pre]),
            footer: [
                el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => download(name, text)}},
                    [icon('fa-download'), el('span', {text: ' ' + t('download', 'Download')})]),
                toggle,
                el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: t('close', 'Close')}))
            ],
            onClose: () => { pre.textContent = ''; }
        });
        layer.panel.classList.add('wg-dialog');
        return layer;
    }

    function showDeviceConfig(uuid, name, onClose) {
        return postJson(API + 'client_config/' + encodeURIComponent(uuid)).then(function (data) {
            if (!data || data.result !== 'ok') {
                OSP.AutoApply.toast((data && (data.message || data.errorMessage)) || t('actionFailed', 'The action failed.'), 'danger');
                if (onClose) {
                    onClose();
                }
                return;
            }
            const notes = [el('p', {class: 'wg-note', text: 'Scan the code with the WireGuard app of the device, or download the file. ' +
                'The configuration holds the device\'s private key: share it only with the device owner.'})];
            if (data.endpoint_missing) {
                notes.push(el('p', {class: 'text-warning', text: 'No endpoint: set the public endpoint of the interface, the device needs it to connect.'}));
            }
            const layer = configDialog(t('deviceConfig', 'Device configuration') + ': ' + (data.name || name), '', data.name || name, data.config, notes);
            if (onClose) {
                const close = layer.close;
                layer.close = function () {
                    close.call(layer);
                    onClose();
                };
            }
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* pairing                                                                              */
    /* ------------------------------------------------------------------------------------ */

    /** one-per-row inputs (networks), returns {node, get()} */
    function rowInputs(hint) {
        const box = el('div', {class: 'wg-rows'});
        const add = (value) => {
            const input = el('input', {type: 'text', class: 'form-control', value: value || '', placeholder: hint || ''});
            const del = el('button', {type: 'button', class: 'btn btn-default btn-xs', title: 'Remove', on: {click: () => row.remove()}}, icon('fa-times'));
            const row = el('div', {class: 'wg-row'}, [input, del]);
            box.insertBefore(row, plus);
            return input;
        };
        const plus = el('button', {type: 'button', class: 'btn btn-default btn-xs wg-row-add', on: {click: () => add('').focus()}}, [icon('fa-plus'), el('span', {text: ' Add'})]);
        box.appendChild(plus);
        add('');
        return {node: box, get: () => Array.from(box.querySelectorAll('input')).map((i) => i.value.trim()).filter(Boolean), add: add};
    }

    function instanceSelect(value) {
        const sel = el('select', {class: 'form-control'});
        options.instances.forEach((i) => sel.appendChild(el('option', {value: i.value, text: i.label + ' (' + i.device + ')'})));
        if (value) {
            sel.value = value;
        }
        return sel;
    }

    function openPairing(instance) {
        if (!options.instances.length) {
            OSP.AutoApply.toast('Create a WireGuard interface first.', 'danger');
            return;
        }
        const sel = instanceSelect(instance);
        const nets = rowInputs('192.0.2.0/24');
        const layer = OSP.Slideout.open({
            title: t('pair', 'Pair a firewall'),
            subtitle: 'The other firewall imports this code (Import), then shows its own code for this firewall. No private key leaves a firewall.',
            size: 'wide',
            body: [
                el('div', {class: 'wg-field'}, [el('label', {text: 'WireGuard interface'}), sel]),
                el('div', {class: 'wg-field'}, [el('label', {text: 'Networks behind this firewall (one per row)'}), nets.node])
            ],
            footer: [
                el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => {
                    const url = API + 'pairing/' + encodeURIComponent(sel.value) + '?networks=' + encodeURIComponent(nets.get().join(','));
                    getJson(url).then((data) => {
                        if (!data || data.result !== 'ok') {
                            OSP.AutoApply.toast(t('actionFailed', 'The action failed.'), 'danger');
                            return;
                        }
                        layer.close();
                        const inst = options.instances.find((i) => i.value === sel.value);
                        configDialog(t('pair', 'Pair a firewall') + ': ' + (inst ? inst.label : ''), 'Pairing code (public key, endpoint, tunnel addresses, networks)',
                            'pairing-' + (inst ? inst.label : 'wireguard'), data.config, []);
                    });
                }}}, [icon('fa-qrcode'), el('span', {text: ' Show pairing code'})]),
                el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: t('cancel', 'Cancel')}))
            ]
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* import: parse, decode, review                                                        */
    /* ------------------------------------------------------------------------------------ */

    /** wg-quick text -> {iface: {...}, peers: [...], meta: {pairing, name, tunnelNetwork}} */
    function parseConf(text) {
        const result = {iface: null, peers: [], meta: {pairing: false, name: '', tunnelNetwork: []}};
        let cur = null;
        String(text || '').split(/\r?\n/).forEach(function (raw) {
            const line = raw.trim();
            let m = /^#\s*WireGuard pairing v1/i.exec(line);
            if (m) {
                result.meta.pairing = true;
                return;
            }
            m = /^#\s*(Name|TunnelNetwork)\s*=\s*(.*)$/i.exec(line);
            if (m) {
                if (m[1].toLowerCase() === 'name') {
                    result.meta.name = m[2].trim();
                } else {
                    result.meta.tunnelNetwork = lines(m[2]);
                }
                return;
            }
            if (!line || line[0] === '#' || line[0] === ';') {
                return;
            }
            m = /^\[(Interface|Peer)\]$/i.exec(line);
            if (m) {
                cur = {};
                if (m[1].toLowerCase() === 'interface') {
                    result.iface = cur;
                } else {
                    result.peers.push(cur);
                }
                return;
            }
            m = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(line);
            if (m && cur) {
                const key = m[1].toLowerCase();
                const value = m[2].replace(/\s+#.*$/, '').trim();
                if (['address', 'dns', 'allowedips'].indexOf(key) !== -1) {
                    cur[key] = (cur[key] || []).concat(lines(value));
                } else {
                    cur[key] = value;
                }
            }
        });
        return result;
    }

    function splitEndpoint(ep) {
        const s = String(ep || '').trim();
        let m = /^\[([^\]]+)\]:(\d+)$/.exec(s);
        if (m) {
            return [m[1], m[2]];
        }
        m = /^([^:]+):(\d+)$/.exec(s);
        return m ? [m[1], m[2]] : [s, ''];
    }

    const isHost = (cidr) => {
        const parts = String(cidr).split('/');
        return parts.length === 1 || parts[1] === (isV6(parts[0]) ? '128' : '32');
    };

    /** import candidates (peer records for add_peer) from a parsed text */
    function candidates(parsed) {
        const result = [];
        const iface = parsed.iface;
        if (iface && iface.privatekey && parsed.peers.length >= 1) {
            /* a device configuration: the device becomes our peer */
            const server = parsed.peers[0];
            const allowed = server.allowedips || [];
            const full = allowed.indexOf('0.0.0.0/0') !== -1 || allowed.indexOf('::/0') !== -1;
            const ep = splitEndpoint(server.endpoint);
            result.push({
                _type: 'device-config', _serverKey: server.publickey || '', _privkey: iface.privatekey,
                _upstream: {addresses: (iface.address || []).join(','), dns: (iface.dns || []).filter((d) => /^[0-9a-fA-F:.]+$/.test(d)).join(','),
                    pubkey: server.publickey || '', psk: server.presharedkey || '', endpoint_host: ep[0], endpoint_port: ep[1],
                    allowed: allowed.join(','), keepalive: server.persistentkeepalive || ''},
                name: '', kind: 'device', user: '', enabled: '1', instance: '', comments: 'Imported device',
                privkey: iface.privatekey, pubkey: '', keygen: '0',
                psk_mode: server.presharedkey ? 'set' : 'none', psk: server.presharedkey || '',
                tunnel: (iface.address || []).map((a) => a.split('/')[0]).join(','), networks: '',
                endpoint_host: '', endpoint_port: '', keepalive: '',
                dns_mode: (iface.dns || []).length ? 'specify' : 'interface',
                client_dns: (iface.dns || []).filter((d) => /^[0-9a-fA-F:.]+$/.test(d)).join(','),
                client_allowed: full ? '' : allowed.join(','), client_endpoint: ep[0], _full: full
            });
            return result;
        }
        parsed.peers.forEach(function (p, idx) {
            const allowed = p.allowedips || [];
            const hosts = allowed.filter(isHost);
            const nets = allowed.filter((a) => !isHost(a));
            const ep = splitEndpoint(p.endpoint);
            result.push({
                _type: parsed.meta.pairing ? 'pairing' : 'peer', _tunnelNetwork: parsed.meta.tunnelNetwork,
                name: (parsed.meta.name || '').replace(/[^0-9a-zA-Z._-]/g, '-') || '', kind: nets.length || parsed.meta.pairing ? 'site' : 'device',
                user: '', enabled: '1', instance: '', comments: parsed.meta.pairing ? 'Paired firewall' : 'Imported peer ' + (idx + 1),
                privkey: '', pubkey: p.publickey || '', keygen: '0',
                psk_mode: p.presharedkey ? 'set' : 'none', psk: p.presharedkey || '',
                tunnel: hosts.map((a) => a.split('/')[0]).join(','), networks: nets.join(','),
                endpoint_host: ep[0], endpoint_port: ep[1], keepalive: p.persistentkeepalive || '',
                dns_mode: 'interface', client_dns: '', client_allowed: '', client_endpoint: ''
            });
        });
        return result;
    }

    /** text of a QR in an image source (canvas / video / image) or null */
    function decodeFrom(source, width, height) {
        if (!width || !height) {
            return Promise.resolve(null);
        }
        const scale = Math.min(1, 1280 / Math.max(width, height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.round(width * scale);
        canvas.height = Math.round(height * scale);
        const ctx = canvas.getContext('2d', {willReadFrequently: true});
        ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
        const viaJsQr = () => {
            if (typeof window.jsQR !== 'function') {
                return null;
            }
            const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = window.jsQR(img.data, img.width, img.height, {inversionAttempts: 'attemptBoth'});
            return code ? code.data : null;
        };
        if ('BarcodeDetector' in window) {
            try {
                const detector = new window.BarcodeDetector({formats: ['qr_code']});
                return detector.detect(canvas).then((codes) => (codes.length ? codes[0].rawValue : viaJsQr()), () => viaJsQr());
            } catch (e) {
                /* fall through */
            }
        }
        return Promise.resolve(viaJsQr());
    }

    function decodeFile(file) {
        return new Promise(function (resolve) {
            const url = URL.createObjectURL(file);
            const img = new Image();
            img.onload = () => {
                decodeFrom(img, img.naturalWidth, img.naturalHeight).then((text) => {
                    URL.revokeObjectURL(url);
                    resolve(text);
                });
            };
            img.onerror = () => {
                URL.revokeObjectURL(url);
                resolve(null);
            };
            img.src = url;
        });
    }

    function openImport(onDone) {
        const body = el('div', {class: 'wg-import'});
        const msg = el('div', {class: 'wg-import-msg', role: 'status'});
        let stream = null;
        let timer = null;
        const stopCamera = () => {
            if (timer) {
                window.clearInterval(timer);
                timer = null;
            }
            if (stream) {
                stream.getTracks().forEach((tr2) => tr2.stop());
                stream = null;
            }
        };
        const footer = el('div', {class: 'wg-import-foot'});
        const layer = OSP.Slideout.open({
            title: t('import', 'Import'),
            subtitle: 'WireGuard configuration (.conf), a picture of its QR code, or the camera. The content stays in this browser until you save.',
            size: 'wide', body: [body], footer: [footer],
            onClose: () => {
                stopCamera();
                util.clear(body);
            }
        });
        const setMsg = (text, cls) => {
            msg.className = 'wg-import-msg ' + (cls || '');
            msg.textContent = text || '';
        };
        const handle = (text) => {
            if (!text) {
                setMsg('No WireGuard configuration found.', 'text-danger');
                return;
            }
            const parsed = parseConf(text);
            const list = candidates(parsed);
            if (!list.length) {
                setMsg('No WireGuard configuration found.', 'text-danger');
                return;
            }
            stopCamera();
            review(list);
        };

        function sourceView() {
            util.clear(body);
            util.clear(footer);
            const text = el('textarea', {class: 'form-control wg-import-text', rows: 10, spellcheck: false, autocomplete: 'off',
                placeholder: '[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...'});
            const file = el('input', {type: 'file', accept: '.conf,text/plain'});
            file.addEventListener('change', () => {
                const f = file.files[0];
                if (f) {
                    f.text().then((s) => { text.value = s; });
                }
            });
            const pic = el('input', {type: 'file', accept: 'image/*'});
            pic.addEventListener('change', () => {
                const f = pic.files[0];
                if (f) {
                    setMsg('Reading the picture ...');
                    decodeFile(f).then((s) => (s ? handle(s) : setMsg('No QR code found in the picture.', 'text-danger')));
                }
            });
            const video = el('video', {class: 'wg-video', playsinline: true, muted: true, hidden: true});
            const camBtn = el('button', {type: 'button', class: 'btn btn-default'}, [icon('fa-camera'), el('span', {text: ' Scan with the camera'})]);
            camBtn.addEventListener('click', () => {
                if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
                    setMsg('This browser offers no camera here (HTTPS and a camera are needed).', 'text-danger');
                    return;
                }
                navigator.mediaDevices.getUserMedia({video: {facingMode: 'environment'}, audio: false}).then(function (s) {
                    stream = s;
                    video.srcObject = s;
                    video.hidden = false;
                    video.play();
                    setMsg('Hold the QR code in front of the camera ...');
                    let busy = false;
                    timer = window.setInterval(() => {
                        if (busy || !video.videoWidth) {
                            return;
                        }
                        busy = true;
                        decodeFrom(video, video.videoWidth, video.videoHeight).then((s2) => {
                            busy = false;
                            if (s2) {
                                handle(s2);
                            }
                        });
                    }, 350);
                }, (e) => setMsg('Camera not available: ' + (e && e.message ? e.message : e), 'text-danger'));
            });
            body.appendChild(el('div', {class: 'wg-field'}, [el('label', {text: 'Paste a configuration, or open a .conf file'}), text, file]));
            body.appendChild(el('div', {class: 'wg-field'}, [el('label', {text: 'Picture of a QR code'}), pic]));
            body.appendChild(el('div', {class: 'wg-field'}, [el('label', {text: 'Camera'}), camBtn, video]));
            body.appendChild(msg);
            footer.appendChild(el('button', {type: 'button', class: 'btn btn-primary', on: {click: () => handle(text.value)}},
                [icon('fa-arrow-right'), el('span', {text: ' Review'})]));
            footer.appendChild(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: t('cancel', 'Cancel')})));
        }

        function review(list) {
            util.clear(body);
            util.clear(footer);
            body.appendChild(el('p', {class: 'wg-note', text: 'Check every value before saving. Keys are shown as present, never in clear.'}));
            const rows = [];
            const privs = list.filter((c) => c.privkey).map((c) => c.privkey);
            const check = postJson(API + 'preview_import', {privkey: privs[0] || ''});
            check.then(function (info) {
                info = info || {instances_by_key: {}, peers_by_key: {}};
                if (privs.length && info.pubkey) {
                    list[0].pubkey = info.pubkey;
                }
                list.forEach(function (c, idx) {
                    const errors = [];
                    const notes = [];
                    if (c.privkey && !info.valid) {
                        errors.push('The private key is not valid.');
                    }
                    if (c.pubkey && info.peers_by_key[c.pubkey]) {
                        errors.push('This public key already belongs to peer ' + info.peers_by_key[c.pubkey].name + '.');
                    }
                    if (c.pubkey && info.instances_by_key[c.pubkey]) {
                        errors.push('This is the public key of this firewall\'s interface ' + info.instances_by_key[c.pubkey].name + '.');
                    }
                    let preset = '';
                    if (c._serverKey && info.instances_by_key[c._serverKey]) {
                        preset = info.instances_by_key[c._serverKey].uuid;
                        notes.push('The configuration connects to this firewall\'s interface ' + info.instances_by_key[c._serverKey].name + '.');
                    } else if (c._serverKey) {
                        notes.push('The configuration connects to another server (its public key is not one of this firewall\'s interfaces). The device keys are imported anyway.');
                    }
                    const name = el('input', {type: 'text', class: 'form-control', value: c.name, maxlength: 64, placeholder: 'device-name'});
                    const inst = instanceSelect(preset);
                    const kind = el('select', {class: 'form-control'}, [
                        el('option', {value: 'device', text: t('device', 'Remote access device')}), el('option', {value: 'site', text: t('site', 'Site to site')})]);
                    kind.value = c.kind;
                    const user = el('select', {class: 'form-control'}, [el('option', {value: '', text: '-'})].concat(
                        options.users.map((u) => el('option', {value: u.value, text: u.label + (u.type !== 'local' ? ' (' + u.type.toUpperCase() + (u.server ? ' ' + u.server : '') + ')' : '')}))));
                    const useAs = el('select', {class: 'form-control'}, [
                        el('option', {value: 'peer', text: 'A device / peer of this firewall'}),
                        el('option', {value: 'upstream', text: 'VPN provider: this firewall connects to it (used like a WAN)'})]);
                    const port = el('select', {class: 'form-control'}, (options.ports || []).map((pt) => el('option', {value: pt.value,
                        text: O.ifLabel(names, pt.value, pt.label) + (pt.address ? ' - ' + pt.address : '')})));
                    if ((options.ports || []).some((pt) => pt.value === 'wan')) {
                        port.value = 'wan';
                    }
                    const facts = [
                        ['Public key', c.pubkey ? c.pubkey.slice(0, 10) + '...' : '(derived on save)'],
                        ['Private key', c.privkey ? 'present: kept on this firewall (device configuration can be shown again)' : 'not included'],
                        ['Pre-shared key', c.psk ? 'present' : 'none'],
                        ['Tunnel addresses', lines(c.tunnel).join(', ') || '-'],
                        ['Networks behind the peer', lines(c.networks).join(', ') || '-'],
                        ['Endpoint', c.endpoint_host ? c.endpoint_host + (c.endpoint_port ? ':' + c.endpoint_port : '') : '-']
                    ];
                    if (c._type === 'device-config') {
                        facts.push(['Device DNS', lines(c.client_dns).join(', ') || '-']);
                        facts.push(['Device allowed IPs', c._full ? 'Full tunnel (set full tunnel on the interface or globally)' : lines(c.client_allowed).join(', ') + ' (kept as additional networks of this device)']);
                    }
                    const err = el('div', {class: 'wg-import-err text-danger'}, errors.map((e) => el('div', {text: e})));
                    const card = el('div', {class: 'wg-review'}, [
                        el('h4', {text: (c._type === 'device-config' ? 'Device' : (c._type === 'pairing' ? 'Paired firewall' : 'Peer')) + ' ' + (idx + 1)}),
                        c._type === 'device-config' ? el('div', {class: 'wg-field'}, [el('label', {text: 'Use as'}), useAs]) : null,
                        el('div', {class: 'wg-field'}, [el('label', {text: t('name', 'Name')}), name]),
                        el('div', {class: 'wg-field wg-peer-only'}, [el('label', {text: 'WireGuard interface'}), inst]),
                        el('div', {class: 'wg-field wg-peer-only'}, [el('label', {text: t('type', 'Type')}), kind]),
                        el('div', {class: 'wg-field wg-user-field'}, [el('label', {text: t('user', 'User')}), user]),
                        el('div', {class: 'wg-field wg-up-only'}, [el('label', {text: 'Outgoing interface'}), port]),
                        el('p', {class: 'wg-note wg-up-only', text: 'Creates a WireGuard interface with this configuration\'s key and addresses and the provider as its peer. ' +
                            'The provider\'s Allowed IPs install no routes: the interface becomes a WAN with a gateway; send traffic to it with static or policy routes, SD-WAN rules and source NAT. The DNS servers of the file are kept as information only.'}),
                        el('dl', {class: 'wg-facts'}, [].concat.apply([], facts.map((f) => [el('dt', {text: f[0]}), el('dd', {text: f[1]})])))
                    ].concat(notes.map((n) => el('p', {class: 'wg-note', text: n})), [err]));
                    const syncUser = () => {
                        const up = useAs.value === 'upstream';
                        card.querySelectorAll('.wg-peer-only').forEach((n) => { n.hidden = up; });
                        card.querySelectorAll('.wg-up-only').forEach((n) => { n.hidden = !up; });
                        card.querySelector('.wg-user-field').hidden = up || kind.value !== 'device';
                        name.placeholder = up ? 'vpn-provider (interface name, up to 15 characters)' : 'device-name';
                    };
                    kind.addEventListener('change', syncUser);
                    useAs.addEventListener('change', syncUser);
                    syncUser();
                    body.appendChild(card);
                    rows.push({c: c, name: name, inst: inst, kind: kind, user: user, useAs: useAs, port: port, err: err,
                        blocked: errors.length > 0 && c._type !== 'device-config'});
                });
                const save = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: ' ' + t('save', 'Save')})]);
                save.addEventListener('click', function () {
                    save.disabled = true;
                    let chain = Promise.resolve(true);
                    let saved = 0;
                    rows.forEach(function (r, i) {
                        if (r.blocked) {
                            return;
                        }
                        chain = chain.then(function (okSoFar) {
                            if (r.useAs && r.useAs.value === 'upstream') {
                                const up = Object.assign({}, r.c._upstream, {name: r.name.value.trim(), interface: r.port.value, privkey: r.c._privkey});
                                return L.api.post(API + 'import_upstream', {upstream: up}).then(function (res) {
                                    const data = res.data || {};
                                    util.clear(r.err);
                                    if (data.result === 'saved') {
                                        saved++;
                                        r.blocked = true;
                                        r.err.appendChild(el('div', {class: 'text-success', text: 'Saved: WireGuard interface ' + up.name + ' (VPN provider).'}));
                                        return okSoFar;
                                    }
                                    const v = data.validations || {};
                                    Object.keys(v).forEach((k) => r.err.appendChild(el('div', {text: k.replace(/^upstream\./, '') + ': ' + [].concat(v[k]).join(' ')})));
                                    if (data.errorMessage || data.message) {
                                        r.err.appendChild(el('div', {text: data.errorMessage || data.message}));
                                    }
                                    return false;
                                });
                            }
                            const rec = Object.assign({}, r.c, {name: r.name.value.trim(), instance: r.inst.value, kind: r.kind.value,
                                user: r.kind.value === 'device' ? r.user.value : ''});
                            Object.keys(rec).forEach((k) => { if (k[0] === '_') { delete rec[k]; } });
                            if (rec.privkey) {
                                rec.pubkey = '';
                            }
                            const last = i === rows.length - 1;
                            return L.api.post(OSP.AutoApply.defer(API + 'add_peer', !last), {peer: rec}).then(function (res) {
                                const data = res.data || {};
                                util.clear(r.err);
                                if (data.result === 'saved') {
                                    saved++;
                                    r.blocked = true;
                                    r.err.appendChild(el('div', {class: 'text-success', text: 'Saved.'}));
                                    return okSoFar;
                                }
                                const v = data.validations || {};
                                Object.keys(v).forEach((k) => r.err.appendChild(el('div', {text: k.replace(/^peer\./, '') + ': ' + [].concat(v[k]).join(' ')})));
                                if (data.errorMessage || data.message) {
                                    r.err.appendChild(el('div', {text: data.errorMessage || data.message}));
                                }
                                return false;
                            });
                        });
                    });
                    chain.then(function (ok) {
                        save.disabled = false;
                        if (saved && !ok) {
                            /* some saved with autoapply=0: apply now */
                            postJson(API + 'reconfigure');
                        }
                        if (ok) {
                            OSP.AutoApply.toast(saved + ' peer(s) imported.');
                            const pairing = rows.find((r) => r.c._type === 'pairing');
                            layer.close();
                            if (onDone) {
                                onDone();
                            }
                            if (pairing) {
                                openPairing(pairing.inst.value);
                            }
                        }
                    });
                });
                footer.appendChild(save);
                footer.appendChild(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => sourceView()}}, el('span', {text: 'Back'})));
            });
        }

        sourceView();
    }

    /* ------------------------------------------------------------------------------------ */
    /* peer editor                                                                          */
    /* ------------------------------------------------------------------------------------ */

    const maskSecrets = (record) => {
        const copy = Object.assign({}, record);
        ['privkey', 'psk'].forEach((k) => {
            if (copy[k]) {
                copy[k] = '(hidden)';
            }
        });
        return copy;
    };

    function peerEditor(rt) {
        O.formUi();
        const ro = readOnly();
        const deviceMode = rt.kind === 'device';
        let form = null;
        const instOptions = [{value: '', label: 'Select...'}].concat(options.instances.map((i) => ({value: i.value, label: i.label + ' (' + i.device + ')'})));
        const userOptions = [{value: '', label: '-'}].concat(options.users.map((u) => ({value: u.value,
            label: u.label + (u.type !== 'local' ? ' (' + String(u.type).toUpperCase() + (u.server ? ' ' + u.server : '') + ')' : '') + (u.enabled === '1' ? '' : ' - disabled')})));
        const isDevice = (v) => v.kind === 'device';
        let preview = null;
        /* LDAP / AD account search: results below the account field, a click picks the account */
        const results = el('ul', {class: 'wg-search-results', role: 'listbox'});
        const searchMsg = el('div', {class: 'text-muted wg-search-msg'});
        const searchBox = el('div', {class: 'wg-search'}, [searchMsg, results]);
        let searchTimer = null;
        let searchSeq = 0;
        const runSearch = function () {
            const q = String(form.get('user_name') || '').trim();
            const server = form.get('user_server');
            util.clear(results);
            if (form.get('user_source') !== 'ldap' || !server || q.length < 2) {
                searchMsg.textContent = server ? 'Type at least 2 characters to search ' + server + '.' : 'Select the LDAP / AD server first.';
                return;
            }
            const seq = ++searchSeq;
            searchMsg.textContent = 'Searching ...';
            getJson(API + 'directory_search?server=' + encodeURIComponent(server) + '&q=' + encodeURIComponent(q)).then((data) => {
                if (seq !== searchSeq) {
                    return;
                }
                const rows = (data && data.rows) || [];
                searchMsg.textContent = data && data.error ? data.error : (rows.length ? (data.truncated ? 'First ' + rows.length + ' matches:' : rows.length + ' match(es):') : 'No matching account.');
                rows.forEach((r) => results.appendChild(el('li', {}, el('button', {type: 'button', class: 'wg-search-item' + (r.disabled ? ' text-muted' : ''),
                    title: r.dn, on: {click: () => { form.set('user_name', r.name); util.clear(results); searchMsg.textContent = 'Selected: ' + r.name + (r.display ? ' (' + r.display + ')' : ''); }}},
                [icon('fa-user'), el('strong', {text: ' ' + r.name}), el('span', {text: (r.display ? '  ' + r.display : '') + (r.disabled ? '  (disabled)' : '')})]))));
            });
        };
        const fillNext = function (force) {
            const inst = form.get('instance');
            if (!inst || (!force && lines(form.get('tunnel')).length)) {
                return;
            }
            getJson(API + 'next_address/' + encodeURIComponent(inst)).then((data) => {
                if (data && data.addresses && data.addresses.length) {
                    form.set('tunnel', data.addresses);
                }
            });
        };
        const keyStatus = () => {
            if (!form) {
                return '';
            }
            const stored = form.get('privkey_set') === '1';
            if (form.get('keymode') === 'generate') {
                return el('span', {class: 'wg-stored', text: 'Generated when saved, kept on this firewall (QR code / .conf)'});
            }
            const parts = [el('span', {class: stored ? 'wg-stored' : 'text-muted', text: stored ? t('stored', 'Stored on this firewall') : t('notStored', 'Not stored (the device keeps it)')})];
            if (stored && !form.isNew && !ro) {
                parts.push(el('button', {type: 'button', class: 'btn btn-default btn-sm wg-inline-btn', 'data-osp-write': '1',
                    on: {click: () => showDeviceConfig(form.uuid, form.get('name'))}}, [icon('fa-qrcode'), el('span', {text: ' ' + t('showQr', 'Show QR')})]));
            }
            return el('span', {class: 'wg-keystatus'}, parts);
        };
        const sections = [
            {id: 'general', title: '', fields: [
                {id: 'name', required: true, maxlength: 64, label: t('name', 'Name'), help: 'Letters, digits, ".", "_" and "-". One device = one peer: name it after the device (e.g. anna-phone).'},
                {id: 'comments', type: 'textarea', label: t('comments', 'Comments'), maxlength: 255},
                {id: 'enabled', type: 'switch', label: t('status', 'Status'), onLabel: t('enabled', 'Enabled'), offLabel: t('disabled', 'Disabled')},
                {id: 'suspended_info', type: 'static', label: t('suspended', 'Suspended'), visibleWhen: (v) => !!v.suspended,
                    render: () => el('span', {class: 'text-warning', text: form ? form.get('suspended') + ' (enabled again automatically when this is over)' : ''})},
                {id: 'privkey_set', type: 'hidden'}, {id: 'suspended', type: 'hidden'}, {id: 'privkey', type: 'hidden'}, {id: 'keygen', type: 'hidden'}
            ]},
            {id: 'peer', title: t('peer', 'Peer'), fields: [
                {id: 'instance', type: 'select', label: 'WireGuard Interface', required: true, options: instOptions},
                {id: 'kind', type: 'toggle', label: t('type', 'Type'), options: [{value: 'device', label: t('device', 'Remote access device'), icon: 'fa-mobile'},
                    {value: 'site', label: t('site', 'Site to site'), icon: 'fa-building'}]},
                {id: 'user_source', type: 'toggle', label: 'User Source', visibleWhen: isDevice, options: [
                    {value: 'local', label: 'Local user', icon: 'fa-user'}, {value: 'ldap', label: 'LDAP / AD user', icon: 'fa-sitemap'},
                    {value: 'radius', label: 'RADIUS user', icon: 'fa-server'}],
                    help: 'Who owns this device. While the device has a recent handshake, its tunnel addresses are mapped to the user (User Monitor, policies by user and user group).'},
                {id: 'user', type: 'select', label: t('user', 'User'), options: userOptions, visibleWhen: (v) => isDevice(v) && v.user_source === 'local',
                    help: 'A local user record (User Definition). A disabled, expired or deleted user suspends the peer.'},
                {id: 'user_server', type: 'select', label: 'Authentication Server', visibleWhen: (v) => isDevice(v) && v.user_source !== 'local',
                    options: (fs) => [{value: '', label: 'Select...'}].concat((options.servers || []).filter((x) => x.type === ((fs && fs.values && fs.values.user_source) || 'ldap'))
                        .map((x) => ({value: x.name, label: x.name + (x.type === 'ldap' ? (x.ad ? ' (Active Directory)' : ' (LDAP)') : ' (RADIUS)')})))},
                {id: 'user_name', label: 'Account', maxlength: 128, visibleWhen: (v) => isDevice(v) && v.user_source !== 'local',
                    hint: 'e.g. jdoe', help: 'LDAP / AD: type to search the directory (account name, name or display name) and pick the account. RADIUS: the user name as the RADIUS server knows it (no directory to search).'},
                {id: 'user_search', type: 'static', noLabel: true, visibleWhen: (v) => isDevice(v) && v.user_source === 'ldap' && !ro,
                    render: () => searchBox},
                {id: 'owner_note', type: 'static', label: 'Owner State', visibleWhen: (v) => isDevice(v) && v.user_source !== 'local',
                    render: () => {
                        const src = form ? form.get('user_source') : 'local';
                        const note = form ? form.get('owner_note_text') : '';
                        if (src === 'radius' && !note) {
                            return el('span', {class: 'text-muted', text: 'RADIUS has no directory: the account state is not known without a login, so nothing is suspended automatically. Policies by user name match; for user groups, add the name as RADIUS user in User Definition and to the groups (or list the whole server in a group).'});
                        }
                        return el('span', {class: 'text-muted', text: note || (src === 'ldap' ? 'Read from the directory every 15 minutes and on apply: account disabled or deleted suspends the peer; groups (also nested) map to the firewall user groups like logged-on users. An unreachable server keeps the last known state.' : '')});
                    }},
                {id: 'owner_note_text', type: 'hidden', local: true}
            ]},
            {id: 'keys', title: 'Keys', fields: [
                {id: 'keymode', type: 'toggle', label: 'Key pair', local: true,
                    options: (rt.mode === 'edit' ? [{value: 'keep', label: 'Keep'}] : []).concat([
                        {value: 'generate', label: 'Generate on this firewall'}, {value: 'enter', label: 'Enter public key'}]),
                    help: 'Generate: the firewall creates the device\'s key pair and keeps the private key, so the configuration can be shown as QR code or downloaded later. Enter: the device made its own keys, enter its public key.'},
                {id: 'pubkey', label: t('publicKey', 'Public Key'), maxlength: 44, required: true, visibleWhen: {field: 'keymode', is: ['enter', 'keep']},
                    hint: 'base64, 44 characters'},
                {id: 'privkey_ui', type: 'static', label: 'Private Key', visibleWhen: (v) => v.keymode !== 'enter', render: keyStatus},
                {id: 'psk_mode', type: 'toggle', label: 'Pre-shared Key', options: [{value: 'none', label: 'None'}].concat(
                    rt.mode === 'edit' ? [{value: 'keep', label: 'Keep stored'}] : []).concat([
                    {value: 'generate', label: 'Generate'}, {value: 'set', label: 'Enter'}]),
                    help: 'A second secret per peer, mixed into every handshake: recorded traffic stays protected even if the key exchange (X25519) is broken later by a quantum computer. Remote access devices: generated by default and part of the device configuration (QR code / file). Site to site: the other side needs the same key; it is not shown again after saving, so choose Enter and type the same key on both sides. Never shown again.'},
                {id: 'psk', label: 'Pre-shared Key', inputType: 'password', maxlength: 44, visibleWhen: {field: 'psk_mode', is: 'set'}}
            ]},
            {id: 'addresses', title: 'Addresses', fields: [
                {id: 'tunnel', type: 'multitext', label: t('tunnelAddress', 'Tunnel Addresses'), ip: 'host', hint: '198.51.100.2',
                    help: 'The peer\'s own addresses inside the tunnel (IPv4 and/or IPv6, one per row, single addresses).'},
                {id: 'next_free', type: 'static', noLabel: true, visibleWhen: () => !ro,
                    render: () => el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => fillNext(true)}},
                        [icon('fa-magic'), el('span', {text: ' Next free addresses'})])},
                {id: 'networks', type: 'picker', label: 'Networks Behind the Peer', visibleWhen: (v) => !isDevice(v),
                    picker: addressPicker(false, 'Networks Behind the Peer'),
                    help: 'Networks reached through this peer (site to site): networks or address objects (subnet, range, host). With "Add route" on the interface they are routed to it; objects are resolved again on every apply.'},
                {id: 'endpoint_host', label: 'Endpoint', maxlength: 255, hint: 'vpn.example.com or address', visibleWhen: (v) => !isDevice(v) || !!v.endpoint_host,
                    help: 'Where to reach the peer. Empty: the peer connects to this firewall (devices).'},
                {id: 'endpoint_port', type: 'number', label: 'Endpoint Port', hint: '51820', visibleWhen: (v) => !!v.endpoint_host},
                {id: 'keepalive', type: 'number', label: 'Persistent Keepalive (s)', hint: '25', advanced: true}
            ]},
            {id: 'device', title: t('deviceConfig', 'Device configuration'),
                description: 'Allowed IPs of the device = Global + interface + this device (added up; full tunnel at any level wins). WireGuard can not push a changed configuration: after a change the device needs the new QR code / file. Recommended: full tunnel and firewall policies.', fields: [
                {id: 'client_allowed', type: 'picker', label: 'Additional Networks for This Device', visibleWhen: (v) => isDevice(v) && !(preview && preview.full),
                    picker: addressPicker(false, 'Additional Networks for This Device'),
                    help: 'Added on top of the global and interface device networks (split tunnel).'},
                {id: 'full_note', type: 'static', label: 'Additional Networks', visibleWhen: (v) => isDevice(v) && !!(preview && preview.full),
                    render: () => el('span', {class: 'text-muted', text: 'Not used: full tunnel is set ' + (preview && preview.full_from ? 'at ' + preview.full_from : '') + '.'})},
                {id: 'dns_mode', type: 'toggle', label: 'DNS Servers', visibleWhen: isDevice, options: [{value: 'interface', label: 'Same as interface'},
                    {value: 'global', label: 'Same as global'}, {value: 'specify', label: 'Specify'}]},
                {id: 'client_dns', type: 'picker', label: 'DNS Servers', visibleWhen: (v) => isDevice(v) && v.dns_mode === 'specify',
                    picker: addressPicker(true, 'DNS Servers')},
                {id: 'client_endpoint', label: 'Endpoint the Device Dials', maxlength: 255, hint: 'interface default', visibleWhen: isDevice},
                {id: 'device_preview', type: 'static', label: 'This Device Gets', visibleWhen: isDevice, render: () => previewNode(preview)},
                {id: 'device_na', type: 'static', noLabel: true, visibleWhen: (v) => !isDevice(v),
                    render: () => el('span', {class: 'text-muted', text: 'Only for remote access devices.'})}
            ]}
        ];
        const loadPreview = function () {
            if (!form || form.isNew) {
                return;
            }
            getJson(API + 'device_preview/' + encodeURIComponent(form.uuid)).then((data) => {
                preview = data;
                ['device_preview', 'full_note'].forEach((k) => {
                    const w = form.fieldset.widgets[k];
                    if (w && w.refresh) {
                        w.refresh();
                    }
                });
                form.fieldset.updateVisibility();
            });
        };
        form = new OSP.Form('#wg_editor', {
            modelKey: 'peer',
            getUrl: API + 'get_peer/', addUrl: API + 'add_peer', setUrl: API + 'set_peer/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            returnUrl: PAGE,
            title: (f) => (deviceMode ? t('addDevice', 'Add device') : (f.isNew ? 'New WireGuard Peer' : 'Edit WireGuard Peer')),
            sections: sections,
            aside: (frm, node) => {
                O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'add_peer' : API + 'set_peer/' + f.uuid),
                    beforeSave: (record) => maskSecrets(prepare(record)),
                    blocks: [el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: 'Peers first'}),
                        el('p', {text: 'Every peer is one WireGuard device or site with its own key and tunnel addresses. Link a remote access device to its user: policies by user and user group then match the device, and the User Monitor shows it.'})
                    ])],
                    links: [
                        {href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: 'Interfaces'},
                        {href: '/ui/policy/policy', icon: 'fa-shield', text: 'Firewall Policy'},
                        {href: '/ui/policy_user/monitor', icon: 'fa-users', text: 'Firewall User Monitor'}
                    ]
                });
                return true;
            },
            onLoaded: function (f) {
                f.set('keymode', f.isNew ? (deviceMode || f.get('kind') === 'device' ? 'generate' : 'enter') : 'keep');
                /* new remote access devices get a pre-shared key (post-quantum resistance; it travels in the QR / file) */
                if (f.isNew && !f.clone && (deviceMode || f.get('kind') === 'device') && f.get('psk_mode') === 'none') {
                    f.set('psk_mode', 'generate');
                }
                if (deviceMode && f.isNew) {
                    f.set('kind', 'device');
                    f.set('psk_mode', 'generate');
                    if (options.instances.length === 1) {
                        f.set('instance', options.instances[0].value);
                    }
                    fillNext(false);
                }
                f.set('owner_note_text', (f.fieldset.record || {}).owner_note || '');
                loadPreview();
                f.fieldset.refreshOptions('user_server');
                f.fieldset.widgets.owner_note && f.fieldset.widgets.owner_note.refresh && f.fieldset.widgets.owner_note.refresh();
                f.fieldset.widgets.privkey_ui && f.fieldset.widgets.privkey_ui.refresh && f.fieldset.widgets.privkey_ui.refresh();
                f.fieldset.widgets.suspended_info && f.fieldset.widgets.suspended_info.refresh && f.fieldset.widgets.suspended_info.refresh();
                f.initial = f.fieldset.snapshot();
                /* widgets that settle after the first paint (dropdowns, pickers, derived values): the loaded state is
                   clean until the administrator touches the form */
                let touched = false;
                const root = document.getElementById('wg_editor');
                ['keydown', 'mousedown', 'paste'].forEach((ev) => root.addEventListener(ev, () => { touched = true; }, {once: true, capture: true}));
                [300, 1200].forEach((ms) => window.setTimeout(() => {
                    if (!touched) {
                        f.initial = f.fieldset.snapshot();
                        if (typeof f._paintDirty === 'function') {
                            f._paintDirty();
                        }
                    }
                }, ms));
            },
            onChange: function (id, value, f) {
                if (id === 'instance') {
                    fillNext(false);
                }
                if (id === 'user_source') {
                    f.fieldset.refreshOptions('user_server');
                    const w = f.fieldset.widgets.owner_note;
                    if (w && w.refresh) {
                        w.refresh();
                    }
                }
                if (id === 'user_name' || id === 'user_server') {
                    window.clearTimeout(searchTimer);
                    searchTimer = window.setTimeout(runSearch, 350);
                }
                if (id === 'keymode') {
                    const w = f.fieldset.widgets.privkey_ui;
                    if (w && w.refresh) {
                        w.refresh();
                    }
                }
                if (id === 'kind' && f.isNew && f.get('keymode') !== 'keep') {
                    f.set('keymode', value === 'device' ? 'generate' : 'enter');
                }
                /* a generated key is only part of a device configuration: site peers need the key typed on both sides */
                if (id === 'kind' && f.isNew) {
                    if (value === 'device' && f.get('psk_mode') === 'none') {
                        f.set('psk_mode', 'generate');
                    } else if (value === 'site' && f.get('psk_mode') === 'generate') {
                        f.set('psk_mode', 'none');
                    }
                }
            },
            beforeSave: (record) => prepare(record),
            onSaved: function (data, f) {
                OSP.AutoApply.flash(FLASH, data);
                if (f._keygen && data && data.uuid && f.get('kind') === 'device' && !ro) {
                    showDeviceConfig(data.uuid, f.get('name'), () => f.leave());
                } else {
                    f.leave();
                }
            }
        });
        function prepare(record) {
            const mode = form.get('keymode');
            record.keygen = mode === 'generate' ? '1' : '0';
            form._keygen = record.keygen === '1';
            if (mode === 'generate') {
                record.pubkey = '';
            }
            if (record.psk_mode !== 'set') {
                record.psk = '';
            }
            if (!record.privkey) {
                delete record.privkey;
            }
            ['keymode', 'privkey_ui', 'next_free', 'suspended_info', 'privkey_set', 'suspended', 'device_na', 'user_search', 'owner_note', 'owner_note_text', 'device_preview', 'full_note'].forEach((k) => { delete record[k]; });
            return record;
        }
        form.load();
    }

    /* ------------------------------------------------------------------------------------ */
    /* global settings (level 1 of the device configuration)                                */
    /* ------------------------------------------------------------------------------------ */

    function settingsEditor() {
        O.formUi();
        const form = new OSP.Form('#wg_editor', {
            modelKey: 'settings',
            getUrl: API + 'get_settings', addUrl: API + 'set_settings', setUrl: API + 'set_settings',
            advancedDefaults: false,
            returnUrl: PAGE + '#interfaces',
            title: () => 'WireGuard Global Settings',
            sections: [
                {id: 'devices', title: 'Remote Access Devices (all interfaces)',
                    description: 'Level 1 of 3: Global + interface + device, networks added up, full tunnel at any level wins. WireGuard can not push a changed configuration: devices need their QR code / file again (the peer list marks them). Recommended: full tunnel and firewall policies.',
                    fields: [
                        {id: 'client_mode', type: 'toggle', label: 'Device Networks', options: [{value: 'split', label: 'Split tunnel (these networks)'}, {value: 'full', label: 'Full tunnel'}]},
                        {id: 'client_allowed', type: 'picker', label: 'Networks for All Devices', visibleWhen: {field: 'client_mode', is: 'split'},
                            picker: addressPicker(false, 'Networks for All Devices')},
                        {id: 'dns_mode', type: 'toggle', label: 'DNS Servers', options: [{value: 'firewall', label: 'This firewall'},
                            {value: 'specify', label: 'Specify'}, {value: 'none', label: 'None'}],
                            help: 'This firewall: the tunnel addresses of the device\'s WireGuard interface. Interfaces and devices may choose their own.'},
                        {id: 'client_dns', type: 'picker', label: 'DNS Servers', visibleWhen: {field: 'dns_mode', is: 'specify'}, picker: addressPicker(true, 'DNS Servers')}
                    ]}
            ],
            aside: (frm, node) => {
                O.infoAside(frm, node, {apiUrl: () => API + 'set_settings', links: [
                    {href: '/ui/policy_wireguard#interfaces', icon: 'fa-shield', text: 'WireGuard Interfaces'},
                    {href: '/ui/policy/address', icon: 'fa-list-alt', text: 'Addresses'}]});
                return true;
            },
            onSaved: function (data, f) {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            }
        });
        form.load();
    }

    /* ------------------------------------------------------------------------------------ */
    /* interface editor                                                                     */
    /* ------------------------------------------------------------------------------------ */

    function instanceEditor(rt) {
        O.formUi();
        const ro = readOnly();
        let form = null;
        const portOptions = [{value: '', label: 'Select...'}].concat(options.ports.map((p) => ({value: p.value,
            label: O.ifLabel(names, p.value, p.label) + (p.address ? ' - ' + p.address : '')})));
        const groupOptions = options.groups.map((g) => ({value: g.value, label: g.label}));
        const pubkeyView = () => {
            const key = form ? form.get('pubkey') : '';
            if (!key) {
                return el('span', {class: 'text-muted', text: 'Generated when the interface is saved.'});
            }
            const parts = [el('code', {class: 'wg-key', text: key}),
                el('button', {type: 'button', class: 'btn btn-default btn-xs wg-inline-btn', title: 'Copy', on: {click: () => {
                    if (navigator.clipboard) {
                        navigator.clipboard.writeText(key);
                    }
                }}}, icon('fa-clipboard'))];
            if (!ro && form && !form.isNew) {
                parts.push(el('button', {type: 'button', class: 'btn btn-default btn-xs wg-inline-btn', 'data-osp-write': '1', on: {click: () => {
                    BootstrapDialog.confirm({
                        title: 'Rotate keys', type: BootstrapDialog.TYPE_WARNING, btnOKLabel: 'Rotate', btnOKClass: 'btn-warning',
                        message: 'A new key pair is created now. Every peer of this interface needs the new public key (devices: show their QR again).',
                        callback: (ok) => {
                            if (ok) {
                                postJson(API + 'rotate_instance/' + encodeURIComponent(form.uuid)).then((d) => {
                                    if (d && d.pubkey) {
                                        form.set('pubkey', d.pubkey);
                                        form.fieldset.widgets.pubkey_ui && form.fieldset.widgets.pubkey_ui.refresh && form.fieldset.widgets.pubkey_ui.refresh();
                                    }
                                });
                            }
                        }
                    });
                }}}, [icon('fa-refresh'), el('span', {text: ' Rotate'})]));
            }
            return el('span', {class: 'wg-keystatus'}, parts);
        };
        const sections = [
            {id: 'general', title: '', fields: [
                {id: 'name', required: true, maxlength: 15, label: t('name', 'Name'), help: 'Up to 15 characters, also the name of the interface (Network > Interfaces, policies, routes).'},
                {id: 'comments', type: 'textarea', label: t('comments', 'Comments'), maxlength: 255},
                {id: 'enabled', type: 'switch', label: t('status', 'Status'), onLabel: t('enabled', 'Enabled'), offLabel: t('disabled', 'Disabled')},
                {id: 'pubkey', type: 'hidden'}, {id: 'privkey_set', type: 'hidden'}, {id: 'device', type: 'hidden'}
            ]},
            {id: 'network', title: 'Network', fields: [
                {id: 'role', type: 'toggle', label: 'Role', options: [{value: 'server', label: 'Server (peers connect here)', icon: 'fa-shield'},
                    {value: 'upstream', label: 'VPN provider (this firewall is the client)', icon: 'fa-cloud-upload'}],
                    help: 'VPN provider: the interface is used like a WAN: it gets the WAN role and a gateway, the provider\'s Allowed IPs install no routes. Send traffic to it with static or policy routes, SD-WAN rules and source NAT. Create one by importing the provider\'s configuration (Peers > Import).'},
                {id: 'interface', type: 'select', label: 'Interface', options: portOptions, required: true,
                    help: 'Outgoing interface: the peers reach the listen port here (Local-In), the WireGuard interface is shown below it in Network > Interfaces, and its address is the default endpoint for devices.'},
                {id: 'port', type: 'number', label: t('listenPort', 'Listen Port'), hint: '51820 (VPN provider: empty = random)'},
                {id: 'tunnel', type: 'multitext', label: 'Tunnel Addresses', ip: 'cidr', hint: '198.51.100.1/24',
                    help: 'This firewall\'s addresses inside the tunnel with prefix length (IPv4 and/or IPv6, one per row). Device addresses are taken from these subnets.'},
                {id: 'gateway4', label: 'IPv4 Gateway', maxlength: 45, hint: 'derived from the tunnel address', visibleWhen: {field: 'role', is: 'upstream'},
                    help: 'Next hop of the gateway object <NAME>_TUNNELV4 (any address inside the tunnel; routed to the interface itself).'},
                {id: 'gateway6', label: 'IPv6 Gateway', maxlength: 45, hint: 'derived from the tunnel address', visibleWhen: {field: 'role', is: 'upstream'}},
                {id: 'provider_dns', type: 'hidden'},
                {id: 'provider_dns_ui', type: 'static', label: 'Provider DNS', visibleWhen: {field: 'role', is: 'upstream'},
                    render: () => el('span', {class: 'text-muted', text: (form && form.get('provider_dns') ? form.get('provider_dns') + ' - ' : '') +
                        'information only: the firewall\'s DNS resolver is not changed.'})},
                {id: 'add_route', type: 'switch', label: 'Add Route', onLabel: t('enabled', 'Enabled'), offLabel: t('disabled', 'Disabled'),
                    visibleWhen: {field: 'role', not: 'upstream'},
                    help: 'Networks behind the peers are routed to this interface (no gateway needed).'},
                {id: 'mtu', type: 'number', label: 'MTU', hint: '1420', advanced: true}
            ]},
            {id: 'keys', title: 'Keys', fields: [
                {id: 'pubkey_ui', type: 'static', label: t('publicKey', 'Public Key'), render: pubkeyView},
                {id: 'privkey_ui', type: 'static', label: 'Private Key', render: () => el('span', {class: 'wg-stored', text: form && form.get('privkey_set') === '1' ? t('stored', 'Stored on this firewall') : 'Generated when the interface is saved.'})}
            ]},
            {id: 'access', title: 'Remote Access Devices', description: 'Device configuration (QR code / .conf) of this interface\'s devices: Global settings + these + the device\'s own networks.', fields: [
                {visibleWhen: {field: 'role', not: 'upstream'}, id: 'endpoint', label: 'Public Endpoint', maxlength: 255, hint: 'vpn.example.com',
                    help: 'Name or address the devices dial. Empty: the address of the interface.'},
                {visibleWhen: {field: 'role', not: 'upstream'}, id: 'client_mode', type: 'toggle', label: 'Device Networks', options: [{value: 'split', label: 'Split tunnel (add networks)'}, {value: 'full', label: 'Full tunnel'}],
                    help: 'Added on top of the global device networks; full tunnel here (or globally) wins. WireGuard can not push changes: devices need their QR code / file again. Recommended: full tunnel and firewall policies.'},
                {id: 'client_allowed', type: 'picker', label: 'Networks for This Interface\'s Devices', visibleWhen: [{field: 'client_mode', is: 'split'}, {field: 'role', not: 'upstream'}],
                    picker: addressPicker(false, 'Device Networks')},
                {visibleWhen: {field: 'role', not: 'upstream'}, id: 'dns_mode', type: 'toggle', label: 'DNS Servers', options: [{value: 'global', label: 'Same as global'},
                    {value: 'firewall', label: 'This firewall'}, {value: 'specify', label: 'Specify'}],
                    help: 'This firewall: the interface\'s tunnel addresses.'},
                {id: 'client_dns', type: 'picker', label: 'DNS Servers', visibleWhen: [{field: 'dns_mode', is: 'specify'}, {field: 'role', not: 'upstream'}], picker: addressPicker(true, 'DNS Servers')},
                {visibleWhen: {field: 'role', not: 'upstream'}, id: 'client_keepalive', type: 'number', label: 'Persistent Keepalive (s)', hint: '25',
                    help: 'Keeps the device\'s handshake fresh, so its user mapping does not lapse while idle.'},
                {visibleWhen: {field: 'role', not: 'upstream'}, id: 'allowed_groups', type: 'listbox', label: 'Allowed User Groups', options: groupOptions,
                    help: 'Only users in these groups may own an active device peer; peers of other users are suspended. Empty: any linked user.'}
            ]}
        ];
        form = new OSP.Form('#wg_editor', {
            modelKey: 'instance',
            getUrl: API + 'get_instance/', addUrl: API + 'add_instance', setUrl: API + 'set_instance/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            returnUrl: PAGE + '#interfaces',
            title: (f) => (f.isNew ? 'New WireGuard Interface' : 'Edit WireGuard Interface'),
            sections: sections,
            aside: (frm, node) => {
                O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? API + 'add_instance' : API + 'set_instance/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: 'WireGuard interface'}),
                        el('p', {text: 'The interface is assigned automatically and appears under its outgoing interface in Network > Interfaces. Allow traffic with firewall policies to or from it; the listen port is opened in Local-In on the outgoing interface.'})
                    ])],
                    links: [
                        {href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: 'Interfaces'},
                        {href: '/ui/policy/localin', icon: 'fa-sign-in', text: 'Local-In'},
                        {href: '/ui/policy/policy', icon: 'fa-shield', text: 'Firewall Policy'}
                    ]
                });
                return true;
            },
            onLoaded: function (f) {
                ['pubkey_ui', 'privkey_ui', 'provider_dns_ui'].forEach((k) => f.fieldset.widgets[k] && f.fieldset.widgets[k].refresh && f.fieldset.widgets[k].refresh());
                f.initial = f.fieldset.snapshot();
            },
            beforeSave: (record) => {
                ['pubkey_ui', 'privkey_ui', 'pubkey', 'privkey_set', 'device', 'provider_dns_ui'].forEach((k) => { delete record[k]; });
                return record;
            },
            onSaved: function (data, f) {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            }
        });
        form.load();
    }
})(window, jQuery);
