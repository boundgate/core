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
 * Dashboard > IPsec Monitor (views/OPNsense/PolicyVpn/monitor.volt), like the reference firewall's IPsec monitor
 * (Dashboard > Network, IPsec widget expanded): Uptime and VPN tunnel summaries, then one row per tunnel with
 * Name, Remote Gateway, Interface, Bytes, Phase 1 and Phase 2 Selector (more columns in the column chooser).
 * Selecting a row shows Bring Up / Bring Down (one phase 2 selector or all) and More (Show on VPN map, View
 * IPsec tunnel, Show matching logs); the caret in the name opens the phase 2 selectors as rows with their
 * counters. Bring Up / Down are left out for administrators without VPN Read-Write. No "Reset statistics": the
 * counters belong to the installed SAs, which neither strongSwan nor the kernel can reset.
 * Dial-up tunnels list their connected users below the tunnel (open by default): user, groups, sign-in, virtual and
 * remote address, counters, uptime; Disconnect ends one user's connection (also in Bring Down).
 *
 *   OSPolicy.VpnMonitor.init(strings)
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_vpn/monitor/';
    let tr = {};
    let names = {};

    const M = OSP.VpnMonitor = {};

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
    M.bytes = bytes;

    function duration(sec) {
        if (sec === null || sec === undefined) {
            return '';
        }
        sec = Number(sec);
        const d = Math.floor(sec / 86400);
        const h = Math.floor((sec % 86400) / 3600);
        const m = Math.floor((sec % 3600) / 60);
        const s = Math.floor(sec % 60);
        if (d) {
            return d + 'd ' + h + 'h ' + m + 'm';
        }
        return h ? h + 'h ' + m + 'm ' + s + 's' : (m ? m + 'm ' + s + 's' : s + 's');
    }
    M.duration = duration;

    /* state -> [css modifier, icon] (tunnel, phase 1 and selector states) */
    const STATE = {
        up: ['up', 'fa-arrow-circle-up'],
        partial: ['partial', 'fa-arrow-circle-up'],
        ike: ['partial', 'fa-arrow-circle-down'],
        connecting: ['partial', 'fa-circle-o-notch'],
        listening: ['listening', 'fa-circle-o'],
        down: ['down', 'fa-arrow-circle-down'],
        disabled: ['off', 'fa-minus-circle']
    };

    function stateText(state) {
        return {up: t('up', 'Up'), partial: t('partial', 'Partially up'), ike: t('ikeOnly', 'Phase 1 up'),
            connecting: t('connecting', 'Connecting'), listening: t('listening', 'Waiting for users'), down: t('down', 'Down'),
            disabled: t('disabled', 'Disabled')}[state] || state;
    }

    function stateIcon(state, title) {
        const item = STATE[state] || STATE.down;
        return el('i', {class: 'fa ' + item[1] + ' vpnm-ico vpnm-ico--' + item[0], 'aria-hidden': 'true', title: title || stateText(state)});
    }

    function since(epochAgo, now) {
        return epochAgo === null || epochAgo === undefined ? '' : new Date((now - epochAgo) * 1000).toLocaleString();
    }

    function selectorText(sel) {
        return [sel.local + ' ⇄ ' + sel.remote, sel.protocol ? sel.protocol : ''].filter(Boolean).join(' ');
    }

    /** donut like the reference's summary charts: segments [{key, label, value, color}] */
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

    /* uptime buckets of the established tunnels (phase 1) */
    const UPTIME = [
        {key: 'lt1h', max: 3600, color: 'var(--vpnm-c1)'},
        {key: 'lt1d', max: 86400, color: 'var(--vpnm-c2)'},
        {key: 'lt7d', max: 7 * 86400, color: 'var(--vpnm-c3)'},
        {key: 'gt7d', max: Infinity, color: 'var(--vpnm-c4)'}
    ];

    const STATUS_PARTS = [
        {key: 'up', color: 'var(--vpnm-good)'},
        {key: 'partial', color: 'var(--vpnm-warn)'},
        {key: 'ike', color: 'var(--vpnm-warn2)'},
        {key: 'connecting', color: 'var(--vpnm-c2)'},
        {key: 'listening', color: 'var(--vpnm-c3)'},
        {key: 'down', color: 'var(--vpnm-bad)'},
        {key: 'disabled', color: 'var(--vpnm-muted)'}
    ];

    function uptimeBucket(row) {
        if (row.established === null || row.established === undefined) {
            return null;
        }
        return UPTIME.find((b) => row.established < b.max).key;
    }

    function uptimeLabel(key) {
        return {lt1h: t('lt1h', 'Less than 1 hour'), lt1d: t('lt1d', '1 to 24 hours'), lt7d: t('lt7d', '1 to 7 days'),
            gt7d: t('gt7d', 'More than 7 days')}[key] || key;
    }

    /** summary cards above the list; clicking a legend entry filters the list */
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
        const up = rows.filter((r) => uptimeBucket(r) !== null);
        const uptimeParts = UPTIME.map((b) => ({key: b.key, label: uptimeLabel(b.key), color: b.color,
            value: up.filter((r) => uptimeBucket(r) === b.key).length}));
        const statusParts = STATUS_PARTS.map((p) => ({key: p.key, label: stateText(p.key), color: p.color,
            value: rows.filter((r) => r.status === p.key).length}));
        util.clear(host);
        host.appendChild(card(t('uptime', 'Uptime'), uptimeParts, up.length, (p) => list.addFilter('uptimeRange', [p.label], true)));
        host.appendChild(card(t('vpnTunnel', 'VPN tunnel'), statusParts, rows.length, (p) => list.addFilter('status', [p.label], true)));
    }

    M.init = function (src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
        O.page('#vpnm_page');
        const mayWrite = !(OSP.isReadOnly && OSP.isReadOnly()) && OSP.mayWriteArea('vpn');
        const expanded = new Set(JSON.parse(sessionStorage.getItem('ospolicy.vpnmonitor.expanded') || '[]'));
        /* dial-up tunnels show their users unless closed */
        const closed = new Set(JSON.parse(sessionStorage.getItem('ospolicy.vpnmonitor.closed') || '[]'));
        const isOpen = (r) => (r.dialup ? !closed.has(r.name) : expanded.has(r.name));
        const summary = document.getElementById('vpnm_summary');
        const notice = document.getElementById('vpnm_notice');
        let now = Date.now() / 1000;
        let list = null;
        let loading = null;
        let again = false;

        /* one reload at a time (timer, actions, expand): overlapping table rebuilds break Tabulator */
        function refresh() {
            if (loading) {
                again = true;
                return loading;
            }
            loading = list.reload().catch(() => null).then(() => {
                loading = null;
                if (again) {
                    again = false;
                    return refresh();
                }
                return null;
            });
            return loading;
        }

        function saveExpanded() {
            sessionStorage.setItem('ospolicy.vpnmonitor.expanded', JSON.stringify(Array.from(expanded)));
            sessionStorage.setItem('ospolicy.vpnmonitor.closed', JSON.stringify(Array.from(closed)));
        }

        function toggleExpanded(row) {
            if (row.dialup) {
                if (closed.has(row.name)) {
                    closed.delete(row.name);
                } else {
                    closed.add(row.name);
                }
            } else if (expanded.has(row.name)) {
                expanded.delete(row.name);
            } else {
                expanded.add(row.name);
            }
            saveExpanded();
            /* rows are rebuilt with the data (rowDetail); Tabulator's row reformat breaks grouped tables */
            refresh();
        }

        function upDown(what, rows, selector) {
            const label = what === 'up' ? t('bringingUp', 'Bringing up %s ...') : t('bringingDown', 'Bringing down %s ...');
            OSP.AutoApply.toast(OSP.fmt(label, rows.map((r) => r.name).join(', ') + (selector ? ' / ' + selector : '')));
            return L.api.sequential(rows, (row) => L.api.post(API + what, {tunnel: row.name, selector: selector || ''}).then(function (res) {
                if (!res.ok || !res.data || res.data.result !== 'ok') {
                    OSP.AutoApply.toast((res.data && (res.data.message || OSP.deniedMessage(res.data))) || t('actionFailed', 'The action failed.'), 'danger');
                }
            })).then(() => {
                refresh();
                window.setTimeout(refresh, 2500);
            });
        }

        /* dial-up: end one user's connection */
        function disconnect(row, client) {
            const who = client.user || client.remote;
            BootstrapDialog.confirm({
                title: t('disconnect', 'Disconnect'),
                message: OSP.fmt(t('disconnectAsk', 'Disconnect %s from %s? The client may connect again.'), who, row.name),
                type: BootstrapDialog.TYPE_WARNING,
                btnOKLabel: t('disconnect', 'Disconnect'),
                btnOKClass: 'btn-warning',
                callback: (ok) => {
                    if (!ok) {
                        return;
                    }
                    L.api.post(API + 'disconnect', {tunnel: row.name, id: client.id}).then(function (res) {
                        if (!res.ok || !res.data || res.data.result !== 'ok') {
                            OSP.AutoApply.toast((res.data && (res.data.message || OSP.deniedMessage(res.data))) || t('actionFailed', 'The action failed.'), 'danger');
                        } else {
                            OSP.AutoApply.toast(OSP.fmt(t('disconnected', '%s disconnected.'), who));
                        }
                        refresh();
                    });
                }
            });
        }

        /* menu items of Bring Up / Bring Down for the selected rows (one tunnel: each selector and all of them) */
        function upDownItems(what, rows) {
            const live = rows.filter((r) => r.enabled === '1');
            if (!live.length) {
                return [];
            }
            if (live.length === 1 && live[0].dialup) {
                /* dial-up: clients connect themselves; Bring Down disconnects one user or all */
                if (what === 'up') {
                    return [];
                }
                const items = (live[0].clients || []).map((c) => ({icon: 'fa-fw', label: OSP.fmt(t('disconnectUser', 'Disconnect %s'),
                    (c.user || c.remote) + (c.vips.length ? ' (' + c.vips.join(', ') + ')' : '')), onClick: () => disconnect(live[0], c)}));
                items.push({icon: 'fa-fw', label: t('allUsers', 'All users'), disabled: !(live[0].clients || []).length, onClick: () => upDown('down', live)});
                return items;
            }
            const want = what === 'up' ? (s) => s.state !== 'up' : (s) => s.state === 'up';
            if (live.length > 1) {
                return [{icon: 'fa-fw', label: what === 'up' ? t('allSelectors', 'All Phase 2 Selectors') : t('allTunnel', 'Phase 1 and all phase 2 selectors'),
                    onClick: () => upDown(what, live)}];
            }
            const row = live[0];
            const items = (row.selectors || []).map((s) => ({icon: 'fa-fw', disabled: !want(s),
                label: OSP.fmt(t('selectorItem', 'Phase 2 Selector: %s'), s.name), onClick: () => upDown(what, [row], s.name)}));
            if (what === 'down') {
                items.push({icon: 'fa-fw', label: t('allTunnel', 'Phase 1 and all phase 2 selectors'),
                    disabled: row.phase1 === 'down', onClick: () => upDown(what, [row])});
            } else if (items.length > 1 || !items.length) {
                items.push({icon: 'fa-fw', label: t('allSelectors', 'All Phase 2 Selectors'),
                    disabled: row.status === 'up', onClick: () => upDown(what, [row])});
            }
            return items;
        }

        function canUp(rows) {
            return rows.some((r) => r.enabled === '1' && r.status !== 'up' && !r.dialup);
        }

        function canDown(rows) {
            return rows.some((r) => r.enabled === '1' && (r.dialup ? (r.clients || []).length > 0 : (r.phase1 !== 'down' || r.selectors_up > 0)));
        }

        function inlineTools(rows) {
            if (!mayWrite) {
                return [];
            }
            const tools = [];
            const menu = (what) => (button) => list._menuPopup(button, upDownItems(what, rows), {align: 'left'});
            if (canUp(rows)) {
                tools.push({icon: 'fa-arrow-circle-up vpnm-ico--up', label: t('bringUp', 'Bring Up'), menu: true, onClick: menu('up')});
            }
            if (canDown(rows)) {
                tools.push({icon: 'fa-arrow-circle-down vpnm-ico--down', label: t('bringDown', 'Bring Down'), menu: true, onClick: menu('down')});
            }
            return tools;
        }

        function menuExtra(row, rows) {
            const sel = rows.length ? rows : [row];
            const single = sel.length === 1 ? sel[0] : null;
            const items = [];
            if (mayWrite && canUp(sel)) {
                items.push({icon: 'fa-arrow-circle-up', label: t('bringUp', 'Bring Up'), items: upDownItems('up', sel)});
            }
            if (mayWrite && canDown(sel)) {
                items.push({icon: 'fa-arrow-circle-down', label: t('bringDown', 'Bring Down'), items: upDownItems('down', sel)});
            }
            if (single) {
                items.push({separator: true});
                items.push({icon: 'fa-list', label: single.dialup ? (isOpen(single) ? t('hideUsers', 'Hide users') : t('showUsers', 'Show users'))
                    : (expanded.has(single.name) ? t('collapse', 'Hide phase 2 selectors') : t('expand', 'Show phase 2 selectors')),
                onClick: () => toggleExpanded(single)});
                items.push({icon: 'fa-globe', label: t('locate', 'Show on VPN map'),
                    onClick: () => { window.location.href = '/ui/policy_vpn/map#tunnel=' + encodeURIComponent(single.name); }});
                items.push({icon: 'fa-lock', label: t('viewTunnel', 'View IPsec tunnel'),
                    onClick: () => { window.location.href = '/ui/policy_vpn#edit=' + encodeURIComponent(single.uuid); }});
                items.push({icon: 'fa-search', label: t('showLogs', 'Show matching logs'), onClick: () => {
                    window.location.href = '/ui/policy_report/events#' + new URLSearchParams({q: 'user:' + single.name, t: '24h'}).toString();
                }});
            }
            return items;
        }

        /* dial-up: the connected users below the tunnel */
        function clientDetail(row) {
            const head = [t('user', 'User'), t('userGroups', 'User Groups'), t('signIn', 'Sign-in'), t('tunnelAddress', 'Tunnel Address'),
                t('remoteGateway', 'Remote Gateway'), t('incoming', 'Incoming Data'), t('outgoing', 'Outgoing Data'), t('uptime', 'Uptime'), ''];
            const body = row.clients.map((c) => el('tr', {}, [
                el('td', {}, [el('span', {class: 'vpnm-sel'}, [stateIcon(c.state), el('span', {text: c.user || c.remote_id || c.remote,
                    title: c.remote_id ? t('peerId', 'Peer ID') + ': ' + c.remote_id : ''})])]),
                el('td', {text: (c.groups || []).join(', ')}),
                el('td', {text: [c.method, c.server].filter(Boolean).join(' · ')}),
                el('td', {}, c.vips.map((v) => el('div', {text: v}))),
                el('td', {title: c.proposal}, [el('span', {text: c.remote + (c.nat ? ' (NAT)' : '') + ' '}), pqBadge(c.pq)]),
                el('td', {class: 'vpnm-num', text: bytes(c.bytes_in)}),
                el('td', {class: 'vpnm-num', text: bytes(c.bytes_out)}),
                el('td', {text: duration(c.established)}),
                el('td', {}, mayWrite ? el('button', {type: 'button', class: 'btn btn-default btn-xs vpnm-act', title: t('disconnect', 'Disconnect'),
                    'aria-label': t('disconnect', 'Disconnect') + ' ' + (c.user || c.remote), on: {click: () => disconnect(row, c)}},
                [icon('fa-sign-out'), el('span', {text: ' ' + t('disconnect', 'Disconnect')})]) : null)
            ]));
            return el('div', {class: 'vpnm-detail'}, el('table', {class: 'vpnm-detail-table'}, [
                el('thead', {}, el('tr', {}, head.map((h) => el('th', {text: h})))),
                el('tbody', {}, body)
            ]));
        }

        /* the phase 2 selectors as rows below the tunnel (caret in the name) */
        function rowDetail(row) {
            if (row.dialup) {
                return isOpen(row) && (row.clients || []).length ? clientDetail(row) : null;
            }
            if (!expanded.has(row.name) || !(row.selectors || []).length) {
                return null;
            }
            const head = [t('selector', 'Phase 2 Selector'), t('status', 'Status'), t('proxySrc', 'Local Address'), t('proxyDst', 'Remote Address'),
                t('incoming', 'Incoming Data'), t('outgoing', 'Outgoing Data'), t('packets', 'Packets (in / out)'), t('uptime', 'Uptime'),
                t('rekeyIn', 'Rekey in'), t('p2Proposal', 'Phase 2 Proposal')];
            const body = row.selectors.map((s) => {
                const negotiated = s.local_ts.length || s.remote_ts.length;
                const btn = mayWrite && row.enabled === '1' ? el('button', {type: 'button', class: 'btn btn-default btn-xs vpnm-act',
                    title: s.state === 'up' ? t('bringDown', 'Bring Down') : t('bringUp', 'Bring Up'),
                    'aria-label': (s.state === 'up' ? t('bringDown', 'Bring Down') : t('bringUp', 'Bring Up')) + ' ' + row.name + ' / ' + s.name,
                    on: {click: () => upDown(s.state === 'up' ? 'down' : 'up', [row], s.name)}},
                icon(s.state === 'up' ? 'fa-arrow-down' : 'fa-arrow-up')) : null;
                return el('tr', {}, [
                    el('td', {}, [el('span', {class: 'vpnm-sel'}, [stateIcon(s.state), el('span', {text: s.name}), pqBadge(s.pq)])]),
                    el('td', {}, [el('span', {text: stateText(s.state)}), btn]),
                    el('td', {}, [el('div', {text: s.local}), negotiated && s.local_ts.join(', ') !== s.local ? el('div', {class: 'vpnm-sub', text: s.local_ts.join(', ')}) : null]),
                    el('td', {}, [el('div', {text: s.remote}), negotiated && s.remote_ts.join(', ') !== s.remote ? el('div', {class: 'vpnm-sub', text: s.remote_ts.join(', ')}) : null]),
                    el('td', {class: 'vpnm-num', text: bytes(s.bytes_in)}),
                    el('td', {class: 'vpnm-num', text: bytes(s.bytes_out)}),
                    el('td', {class: 'vpnm-num', text: s.packets_in + ' / ' + s.packets_out}),
                    el('td', {text: duration(s.installed)}),
                    el('td', {text: duration(s.rekey)}),
                    el('td', {class: 'vpnm-sub', text: s.proposal})
                ]);
            });
            return el('div', {class: 'vpnm-detail'}, el('table', {class: 'vpnm-detail-table'}, [
                el('thead', {}, el('tr', {}, head.map((h) => el('th', {text: h})))),
                el('tbody', {}, body)
            ]));
        }

        function nameCell(r) {
            const open = isOpen(r);
            const has = r.dialup ? (r.clients || []).length : (r.selectors || []).length;
            const caret = has ? el('button', {type: 'button', class: 'vpnm-caret', 'aria-expanded': open ? 'true' : 'false',
                title: r.dialup ? (open ? t('hideUsers', 'Hide users') : t('showUsers', 'Show users'))
                    : (open ? t('collapse', 'Hide phase 2 selectors') : t('expand', 'Show phase 2 selectors')),
                on: {click: (e) => { e.stopPropagation(); toggleExpanded(r); }, dblclick: (e) => e.stopPropagation()}},
            icon(open ? 'fa-caret-down' : 'fa-caret-right')) : el('span', {class: 'vpnm-caret-gap'});
            return el('span', {class: 'vpnm-name', title: [stateText(r.status), r.comments].filter(Boolean).join('\n')},
                [caret, stateIcon(r.status), el('span', {text: r.name}),
                    r.dialup ? el('span', {class: 'vpnm-sub vpnm-users', text: OSP.fmt(t('usersN', '%s user(s)'), String((r.clients || []).length))}) : null]);
        }

        function selectorTitle(s) {
            return [
                t('selector', 'Phase 2 Selector') + ': ' + s.name + ' (' + stateText(s.state) + ')',
                t('proxyDst', 'Remote Address') + ': ' + (s.remote_ts.length ? s.remote_ts.join(', ') : s.remote),
                t('proxySrc', 'Local Address') + ': ' + (s.local_ts.length ? s.local_ts.join(', ') : s.local),
                t('p2Protocol', 'Phase 2 Protocol') + ': ' + (s.protocol || t('all', 'All')),
                t('proxyDstPort', 'Remote Port') + ': ' + (s.remote_port || t('all', 'All')),
                t('proxySrcPort', 'Local Port') + ': ' + (s.local_port || t('all', 'All')),
                s.state === 'up' ? t('incoming', 'Incoming Data') + ': ' + bytes(s.bytes_in) + ', ' + t('outgoing', 'Outgoing Data') + ': ' + bytes(s.bytes_out) : '',
                s.state === 'up' ? t('uptime', 'Uptime') + ': ' + duration(s.installed) : ''
            ].filter(Boolean).join('\n');
        }

        /* additional key exchanges (RFC 9370) as shown: ML_KEM_768 -> ML-KEM-768 */
        const pqText = (list) => (list || []).map((m) => String(m).replace(/_/g, '-')).join(', ');
        const pqBadge = (list) => ((list || []).length ? el('span', {class: 'vpnm-pq', text: 'PQ',
            title: t('pqTitle', 'Post-quantum hybrid key exchange') + ': ' + pqText(list)}) : null);
        const ifText = (r) => O.ifLabel(names, r.interface, r.interface_descr);
        const authText = (r) => ({psk: t('psk', 'Pre-shared Key'), signature: t('signature', 'Signature')}[r.auth_method] || r.auth_method);
        /* columns whose text changes with every refresh (counters, times) are not sized from their content: a new
           width would rebuild the table every 5 s */
        const columns = [
            {id: 'name', title: t('name', 'Name'), minWidth: 170, grow: 1.2, fixed: true, render: nameCell, text: (r) => r.name},
            {id: 'remote', title: t('remoteGateway', 'Remote Gateway'), minWidth: 140, grow: 1, priority: 1,
                render: (r) => el('span', {title: r.remote_host && r.remote_host !== r.remote_gateway ? r.remote_host : '',
                    text: r.remote_gateway + (r.remote_host && r.remote_host !== r.remote_gateway ? ' (' + r.remote_host + ')' : '')}),
                text: (r) => r.remote_gateway + (r.remote_host && r.remote_host !== r.remote_gateway ? ' ' + r.remote_host : '')},
            {id: 'interface', title: t('interface', 'Interface'), minWidth: 120, grow: 0.8, priority: 2,
                render: (r) => el('span', {class: 'vpnm-if'}, [icon('fa-ethernet'), el('span', {text: ifText(r)})]), text: ifText},
            {id: 'bytes', fit: false, title: t('bytes', 'Bytes'), minWidth: 170, grow: 0.8, priority: 1, align: 'right',
                render: (r) => el('span', {class: 'vpnm-bytes', title: t('incoming', 'Incoming Data') + ': ' + bytes(r.bytes_in) + '\n' +
                    t('outgoing', 'Outgoing Data') + ': ' + bytes(r.bytes_out)}, [
                    el('span', {}, [icon('fa-long-arrow-down vpnm-dir'), el('span', {text: bytes(r.bytes_in)})]),
                    el('span', {}, [icon('fa-long-arrow-up vpnm-dir'), el('span', {text: bytes(r.bytes_out)})])
                ]),
                text: (r) => bytes(r.bytes_in + r.bytes_out)},
            {id: 'phase1', title: t('phase1', 'Phase 1'), minWidth: 120, grow: 0.8, priority: 1,
                render: (r) => el('span', {class: 'vpnm-sel', title: [r.ike_proposal, r.established !== null ? t('uptime', 'Uptime') + ': ' + duration(r.established) : '']
                    .filter(Boolean).join('\n')}, [stateIcon(r.enabled === '1' ? r.phase1 : 'disabled'), el('span', {text: r.name}), pqBadge(r.ike_pq)]),
                text: (r) => r.name + ' ' + stateText(r.phase1)},
            {id: 'selectors', title: t('selector', 'Phase 2 Selector'), minWidth: 150, grow: 1, priority: 0,
                render: (r) => el('div', {class: 'vpnm-sels'}, (r.selectors || []).map((s) => el('span', {class: 'vpnm-sel', title: selectorTitle(s)},
                    [stateIcon(r.enabled === '1' ? s.state : 'disabled'), el('span', {text: s.name})]))),
                text: (r) => (r.selectors || []).map((s) => s.name).join(' ')},
            {id: 'users', title: t('users', 'Users'), visible: false, minWidth: 130, grow: 0.9, priority: 3,
                text: (r) => (r.dialup ? (r.clients || []).map((c) => c.user || c.remote).join(', ') : '')},
            {id: 'status', fit: false, title: t('status', 'Status'), visible: false, minWidth: 110, grow: 0.7, priority: 2,
                render: (r) => el('span', {class: 'vpnm-sel'}, [stateIcon(r.status), el('span', {text: stateText(r.status)})]), text: (r) => stateText(r.status)},
            {id: 'uptime', fit: false, title: t('uptime', 'Uptime'), visible: false, minWidth: 100, grow: 0.6, priority: 2, text: (r) => duration(r.established)},
            {id: 'uptimeRange', fit: false, title: t('uptimeRange', 'Uptime range'), visible: false, minWidth: 100, grow: 0.6, priority: 3,
                text: (r) => (uptimeBucket(r) ? uptimeLabel(uptimeBucket(r)) : '')},
            {id: 'created', fit: false, title: t('created', 'Created'), visible: false, minWidth: 150, grow: 0.9, priority: 3, text: (r) => since(r.established, now)},
            {id: 'incoming', fit: false, title: t('incoming', 'Incoming Data'), visible: false, minWidth: 100, grow: 0.6, priority: 2, align: 'right', text: (r) => bytes(r.bytes_in)},
            {id: 'outgoing', fit: false, title: t('outgoing', 'Outgoing Data'), visible: false, minWidth: 100, grow: 0.6, priority: 2, align: 'right', text: (r) => bytes(r.bytes_out)},
            {id: 'packets', fit: false, title: t('packets', 'Packets (in / out)'), visible: false, minWidth: 110, grow: 0.6, priority: 3, align: 'right',
                text: (r) => r.packets_in + ' / ' + r.packets_out},
            {id: 'peerid', title: t('peerId', 'Peer ID'), visible: false, minWidth: 130, grow: 0.9, priority: 3, text: (r) => r.peer_id},
            {id: 'localid', title: t('localId', 'Local ID'), visible: false, minWidth: 130, grow: 0.9, priority: 3, text: (r) => r.local_id},
            {id: 'proxysrc', title: t('proxySrc', 'Local Address'), visible: false, minWidth: 130, grow: 0.9, priority: 3,
                text: (r) => (r.selectors || []).map((s) => s.local).join(', ')},
            {id: 'proxydst', title: t('proxyDst', 'Remote Address'), visible: false, minWidth: 130, grow: 0.9, priority: 3,
                text: (r) => (r.selectors || []).map((s) => s.remote).join(', ')},
            {id: 'p2protocol', title: t('p2Protocol', 'Phase 2 Protocol'), visible: false, minWidth: 110, grow: 0.6, priority: 3,
                text: (r) => Array.from(new Set((r.selectors || []).map((s) => s.protocol || t('all', 'All')))).join(', ')},
            {id: 'tunnelif', title: t('tunnelInterface', 'Tunnel Interface'), visible: false, minWidth: 110, grow: 0.6, priority: 3, text: (r) => r.device},
            {id: 'ikeversion', title: t('ikeVersion', 'IKE Version'), visible: false, minWidth: 90, grow: 0.5, priority: 3, text: (r) => r.ike_version},
            {id: 'auth', title: t('authType', 'Authentication Type'), visible: false, minWidth: 120, grow: 0.7, priority: 3, text: authText},
            {id: 'p1proposal', title: t('p1Proposal', 'Phase 1 Proposal'), visible: false, minWidth: 160, grow: 1, priority: 3, text: (r) => r.ike_proposal},
            {id: 'pqke', title: t('pqKe', 'Post-quantum Key Exchange'), visible: false, minWidth: 140, grow: 0.8, priority: 3,
                text: (r) => (r.dialup ? pqText(Array.from(new Set([].concat.apply([], (r.clients || []).map((c) => c.pq || []))))) : pqText(r.ike_pq))
                    || (r.phase1 === 'up' || (r.clients || []).length ? t('pqNone', 'None (classical)') : '')},
            {id: 'comments', title: t('comments', 'Comments'), visible: false, minWidth: 140, grow: 1, priority: 3, text: (r) => r.comments}
        ];
        const TEMPLATE = {custom: t('custom', 'Custom'), 'site-to-site': t('siteToSite', 'Site to Site'), 'remote-access': t('remoteAccess', 'Remote Access'),
            dialup: t('dialup', 'Dial-up')};
        list = new O.List('#vpnm_list', {
            id: 'vpn_monitor',
            load: () => L.api.get(API + 'list', {}, true).then(function (res) {
                const data = res.ok ? res.data : null;
                const rows = (data && data.rows) || [];
                now = (data && data.now) || Date.now() / 1000;
                notice.hidden = !data || !!data.running || !rows.some((r) => r.enabled === '1');
                paintSummary(summary, rows, list);
                return rows;
            }),
            columns: columns,
            views: [
                {id: 'type', label: t('byType', 'By Type'), groupBy: (r) => (r.dialup && r.template === 'custom' ? 'dialup' : r.template), groupLabel: (k) => TEMPLATE[k] || k},
                {id: 'flat', label: t('flat', 'List')}
            ],
            defaultView: 'type',
            primaryColumn: 'name',
            selectionToolbar: false,
            checkboxes: true,
            inlineActions: true,
            inlineTools: inlineTools,
            rowDetail: rowDetail,
            menuStyle: 'grouped',
            menuExtra: menuExtra,
            filterBuilder: true,
            headerMenu: true,
            statusBar: true,
            groupCountBadge: true,
            exportFormats: ['csv', 'json'],
            isDisabled: (r) => r.enabled !== '1',
            label: (r) => r.name,
            tools: [{icon: 'fa-refresh', title: t('refresh', 'Refresh'), onClick: () => refresh()}],
            empty: {text: t('empty', 'No IPsec tunnels.')}
        });
        O.interfaceNames().then(function (result) {
            names = result || {};
            refresh();
        });
        /* every 5 s while visible, not while a menu or dialog is open */
        window.setInterval(function () {
            if (!document.hidden && !document.querySelector('.ospl-popup, .modal.in, .tabulator-menu')) {
                refresh();
            }
        }, 5000);
    };
})(window);
