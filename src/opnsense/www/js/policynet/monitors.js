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
 *
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Dashboard pages of the network services, like the reference firewall:
 *   DHCP Monitor           the DHCPv4 / DHCPv6 leases of dnsmasq (reserve, revoke)
 *   Detected Devices  every device found by device detection, one per MAC (reserve, address object), with the
 *                          passive OS / device type detection; the details drawer is asset_detail.js
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const PN = OSP.PolicyNet = OSP.PolicyNet || {};
    const api = () => OSP.List.api;
    const EDIT = '/ui/policy_net/interfaces/edit/';

    /*
     * tool.area: the action changes the configuration of another area (Reserve / Revoke / Delete: Network,
     * Address object: Policy & Objects), shown only when the administrator profile has Read-Write there (the API
     * refuses it otherwise, $ospWriteAlso)
     */
    function mayWrite(tool) {
        return OSP.mayWriteArea(tool.area);
    }
    PN.mayWrite = mayWrite;

    function notify(title, message, type) {
        BootstrapDialog.show({title: title, message: $(el('p', {text: message})), type: type || BootstrapDialog.TYPE_INFO,
            buttons: [{label: OSP.i18n.close || 'Close', action: (d) => d.close()}]});
    }

    /** create the reservation (a device), apply, then open the interface's assignment rules */
    function reserve(row, t) {
        return api().post('/api/policy_net/leases/reserve', {
            mac: row.mac, duid: row.duid || '', address: row.address, hostname: row.hostname || '',
            interface: row.interface || '', source: row.source || ''
        }).then((res) => {
            const data = res.data || {};
            if (data.status !== 'ok') {
                notify(t.reserveFailed, String(data.status_msg || OSP.deniedMessage(data) || ''), BootstrapDialog.TYPE_WARNING);
                return;
            }
            return api().post('/api/policy_net/devices/apply', {}).then(() => {
                window.location.href = row.interface ? EDIT + encodeURIComponent(row.interface) + '#dhcp' : '/ui/policy_net/devices';
            });
        });
    }

    /* filter bar above a list (Log & Report syntax), rows filtered client side */
    function filterBar(target, fields, t, storageKey, getRows, onChange) {
        const host = el('div', {class: 'pn-filterbar'});
        const node = typeof target === 'string' ? document.querySelector(target) : target;
        node.parentNode.insertBefore(host, node);
        return new OSP.FilterBar(host, {fields: fields, storageKey: storageKey, aliases: {host: 'device', hostname: 'device', address: 'ip'},
            suggest: () => getRows(), onChange: onChange, i18n: t.filter || {}});
    }

    function statusChip(text, cls) {
        return el('span', {class: 'pn-status pn-status--' + cls}, [el('span', {class: 'pn-status-dot'}), el('span', {text: ' ' + text})]);
    }

    /* -- DHCP Monitor pool usage: one card per interface with a DHCP pool, outer ring IPv4, inner ring IPv6 */

    const fmtN = (template, ...values) => values.reduce((text, v) => text.replace('%s', String(v)), String(template));

    /** exact decimal string -> readable: grouped digits up to a million, then 4.1 × 10¹⁸ */
    function poolSize(size) {
        const digits = String(size).replace(/^0+(?=\d)/, '');
        if (digits.length <= 6) {
            return Number(digits).toLocaleString();
        }
        const sup = '⁰¹²³⁴⁵⁶⁷⁸⁹';
        const exp = String(digits.length - 1).split('').map((d) => sup[d]).join('');
        return digits[0] + '.' + digits[1] + ' × 10' + exp;
    }

    function poolPercent(fam) {
        if (!fam.used) {
            return '0%';
        }
        return fam.percent < 1 ? '<1%' : Math.round(fam.percent) + '%';
    }

    /**
     * Pool cards above the filter bar of the DHCP Monitor. They follow the filter bar: interface filters choose
     * the cards, family filters the rings; clicking a card sets (or clears) the interface filter.
     */
    function poolStrip(bar, t) {
        const strip = el('div', {class: 'pn-pools', hidden: true});
        bar.root.parentNode.insertBefore(strip, bar.root);
        const cards = {};
        let pools = [];
        const COLORS = {v4: 'var(--pd-cat-1, #257de0)', v6: 'var(--pd-cat-3, #00a888)'};
        const NOPOOL = {off: t.poolOff, slaac: t.poolSlaac, stateless: t.poolStateless, relay: t.poolRelay};
        /* the filter bar's own matching, restricted to some fields */
        const matches = (fields, row) => {
            const sub = Object.create(bar);
            sub.filters = bar.filters.filter((f) => fields.includes(f.field));
            return sub.match(row);
        };
        const selected = (p) => {
            const f = bar.filters.filter((x) => x.field === 'interface');
            return f.length === 1 && !f[0].negate && f[0].op === 'eq' && f[0].values.length === 1 &&
                [p.alias, p.interface].some((v) => String(v).toLowerCase() === String(f[0].values[0]).toLowerCase());
        };
        const toggle = (p) => {
            const was = selected(p);
            bar.filters = bar.filters.filter((x) => x.field !== 'interface');
            if (!was) {
                bar.filters.push({field: 'interface', op: 'eq', values: [p.alias], negate: false});
            }
            bar._changed();
        };

        function ringItems(p) {
            /* IP versions (System > Settings): no ring for a turned off version (it is not served) */
            const ipv = window.OSPolicyIpVersions;
            return ['v4', 'v6'].filter((fam) => !ipv || ipv[fam === 'v4' ? 'inet' : 'inet6'] !== false)
                .filter((fam) => matches(['family'], {family: fam === 'v4' ? 'IPv4' : 'IPv6'})).map((fam) => {
                const f = p[fam];
                const name = fam === 'v4' ? 'IPv4' : 'IPv6';
                if (f.state !== 'pool') {
                    return {key: fam, ring: false, name: name, value: NOPOOL[f.state] || f.state, color: 'var(--pd-muted, #9aa5ad)'};
                }
                const value = fmtN(t.poolUsage, Number(f.used).toLocaleString(), poolSize(f.size), poolPercent(f));
                const hint = [fmtN(t.poolRange, f.ranges.join(', ')), fmtN(t.poolSizeExact, BigInt(f.size).toLocaleString())].join('\n');
                return {key: fam, pct: f.percent, color: COLORS[fam], name: name, value: value, hint: hint,
                    title: name + ': ' + value + '\n' + hint, detail: !f.reserved ? '' : (f.reserved_in_pool === f.reserved ? fmtN(t.poolReserved, f.reserved)
                        : fmtN(t.poolReservedSome, f.reserved, f.reserved_in_pool))};
            });
        }

        function paint() {
            const seen = {};
            let visible = 0;
            pools.forEach((p) => {
                seen[p.interface] = true;
                let card = cards[p.interface];
                if (!card) {
                    const rings = el('div', {class: 'pn-pool__rings'});
                    const title = el('div', {class: 'pn-pool__title'});
                    const node = el('div', {class: 'pn-pool', role: 'button', tabindex: '0'}, [title, rings]);
                    node.addEventListener('click', () => toggle(card.pool));
                    node.addEventListener('keydown', (e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            toggle(card.pool);
                        }
                    });
                    card = cards[p.interface] = {node: node, title: title, rings: rings};
                }
                card.pool = p;
                const label = p.name && p.name !== p.alias && p.name !== p.interface ? p.name + ' · ' + p.alias : p.alias;
                if (card.title.textContent !== label) {
                    card.title.textContent = label;
                }
                const items = ringItems(p);
                const show = matches(['interface'], {if_descr: p.alias, interface: p.interface}) && items.some((i) => i.ring !== false);
                card.node.hidden = !show;
                if (show) {
                    visible++;
                    window.OSPolicyRings.draw(card.rings, items, {label: label});
                }
                const on = selected(p);
                card.node.classList.toggle('is-selected', on);
                card.node.setAttribute('aria-pressed', String(on));
                card.node.title = on ? t.poolShowAll : fmtN(t.poolShowOnly, label);
                strip.appendChild(card.node); /* keeps the order, moving an existing node does not repaint it */
            });
            Object.keys(cards).filter((k) => !seen[k]).forEach((k) => {
                cards[k].node.remove();
                delete cards[k];
            });
            strip.hidden = !visible;
        }

        return {
            paint: paint,
            load: () => api().get('/api/policy_net/leases/pools', {}, true).then((res) => {
                if (res.ok && Array.isArray(res.data.interfaces)) {
                    pools = res.data.interfaces;
                }
                paint();
            })
        };
    }

    PN.initDhcpMonitor = function (target, t) {
        let list = null;
        let all = [];
        let strip = null;
        const now = () => Date.now() / 1000;
        const bar = filterBar(target, {
            device: {label: t.device, get: (r) => [r.hostname, r.device]},
            ip: {label: t.ip, type: 'ip', get: (r) => r.address, hint: '192.0.2.0/24'},
            mac: {label: t.mac, type: 'mac', get: (r) => r.mac, hint: 'bc:24:*'},
            duid: {label: 'DUID', get: (r) => r.duid},
            interface: {label: t.interface, get: (r) => [r.if_descr, r.interface]},
            family: {label: t.family, get: (r) => r.family.toLowerCase(), values: ['ipv4', 'ipv6']},
            status: {label: t.status, get: (r) => r.status, values: ['leased', 'reserved', 'expired']},
            reserved: {label: t.reservedCol, get: (r) => r.device},
            expires: {label: t.expires, type: 'time', hint: '1h', get: (r) => (r.expire_ts > 0 ? r.expire_ts - now() : null)}
        }, t, 'ospolicy.filter.dhcpmonitor', () => all, () => {
            if (strip) {
                strip.paint();
            }
            if (list) {
                list.reload();
            }
        });
        strip = window.OSPolicyRings ? poolStrip(bar, t) : null;
        const statusText = {leased: t.leased, reserved: t.reserved, expired: t.expired};
        list = new OSP.List(target, {
            id: 'pn-dhcp-monitor',
            primaryColumn: 'device',
            selectionToolbar: false,
            checkboxes: true,
            statusBar: true,
            isDisabled: () => false,
            label: (row) => row.address,
            load: () => Promise.all([api().search('/api/policy_net/leases/search', true), strip ? strip.load() : null]).then(([rows]) => {
                all = (rows || []).map((r) => Object.assign(r, {uuid: r.family + '|' + r.address}));
                return all.filter((r) => bar.match(r));
            }),
            views: [
                {id: 'flat', label: t.noGrouping},
                {id: 'interface', label: t.byInterface, groupBy: (row) => row.if_descr || '', groupLabel: (key) => key || '—'},
                {id: 'family', label: t.byFamily, groupBy: (row) => row.family, groupLabel: (key) => key}
            ],
            viewSwitch: 'dropdown',
            leftTools: [
                {icon: 'fa-thumb-tack', label: t.reserve, title: t.reserveHelp, write: true, area: 'network', onClick: (l) => {
                    const rows = l.selected().filter((r) => r.status !== 'reserved');
                    if (rows.length !== 1) {
                        notify(t.reserve, t.selectOne);
                        return;
                    }
                    reserve(rows[0], t);
                }},
                {icon: 'fa-ban', label: t.revoke, title: t.revokeHelp, write: true, area: 'network', onClick: (l) => {
                    const rows = l.selected();
                    if (!rows.length) {
                        notify(t.revoke, t.selectSome);
                        return;
                    }
                    BootstrapDialog.confirm({
                        title: t.revoke, type: BootstrapDialog.TYPE_WARNING,
                        message: $(el('div', {}, [el('p', {text: t.revokeConfirm}), el('ul', {}, rows.map((r) => el('li', {text: r.address})))])),
                        btnOKLabel: t.revoke, btnOKClass: 'btn-warning',
                        callback: (ok) => {
                            if (ok) {
                                api().sequential(rows, (r) => api().post('/api/policy_net/leases/revoke', {address: r.address}))
                                    .then(() => list.reload());
                            }
                        }
                    });
                }}
            ].filter(mayWrite),
            columns: [
                {id: 'device', title: t.device, minWidth: 130, fixed: true, render: (r) => el('span', {}, [icon('fa-laptop'),
                    el('span', {text: ' ' + (r.hostname || r.device || (r.names || [])[0] || r.mac)})]), text: (r) => [r.hostname, r.device, r.mac].join(' ')},
                {id: 'address', title: t.ip, minWidth: 140, grow: 1.4, render: (r) => el('code', {text: r.address}), text: (r) => r.address},
                {id: 'interface', title: t.interface, minWidth: 80, text: (r) => r.if_descr},
                {id: 'status', title: t.status, minWidth: 90, render: (r) => statusChip(statusText[r.status] || r.status, r.status),
                    text: (r) => statusText[r.status] || r.status},
                {id: 'mac', title: t.mac, minWidth: 130, render: (r) => el('code', {text: r.mac}), text: (r) => r.mac},
                {id: 'duid', title: 'DUID', minWidth: 140, visible: false, text: (r) => r.duid},
                {id: 'reserved', title: t.reservedCol, minWidth: 90, render: (r) => (r.device ? el('a', {href: r.interface ? EDIT + encodeURIComponent(r.interface) + '#dhcp' : '#'},
                    [icon('fa-thumb-tack'), el('span', {text: ' ' + r.device})]) : ''), text: (r) => r.device},
                {id: 'expire', title: t.expires, minWidth: 130, text: (r) => r.expire}
            ],
            tools: [{icon: 'fa-cog', title: t.settings, onClick: () => settings()}],
            empty: {text: t.noLeases}
        });

        /* global DHCP setting: authoritative (the only DHCP server of the segments) */
        function settings() {
            api().get('/api/policy_net/dhcp/settings', {}, true).then((res) => {
                const ro = OSP.isReadOnly();
                const box = el('input', {type: 'checkbox', checked: (res.data || {}).authoritative === '1', disabled: ro});
                BootstrapDialog.show({
                    title: t.settings,
                    message: $(el('div', {}, [
                        el('label', {class: 'pn-setting'}, [box, el('strong', {text: ' ' + t.authoritative})]),
                        el('p', {class: 'pn-muted', text: t.authoritativeHelp})
                    ])),
                    /* read only: no Save, Close instead of Cancel */
                    buttons: (ro ? [] : [
                        {label: t.save, cssClass: 'btn-primary', action: (d) => {
                            api().post('/api/policy_net/dhcp/settings', {authoritative: box.checked ? '1' : '0'}).then(() => d.close());
                        }}
                    ]).concat([{label: ro ? (OSP.i18n.close || 'Close') : (OSP.i18n.cancel || 'Cancel'), action: (d) => d.close()}])
                });
            });
        }
        list.reload();
        window.setInterval(() => document.visibilityState === 'visible' && list.reload(), 30000);
        return list;
    };

    /* -- Detected Devices */

    const ONLINE_STATES = {reachable: 1, delay: 1, probe: 1, stale: 1, lease: 1, permanent: 1};

    /** OS glyph of a detected device, the generic device icon (unchanged) when nothing was detected */
    function osGlyph(r) {
        const OSI = window.OSPolicyOS;
        if (!OSI) {
            return icon('fa-laptop');
        }
        /* network equipment: its type (firewall, switch, access point, router, controller); endpoints: their OS */
        const device = OSI.deviceKey(r.device_type);
        const glyph = device ? OSI.icon(device, [r.type_label, osText(r)].filter(Boolean).join(' · '))
            : (r.os ? OSI.icon(r.os_icon, osText(r)) : null);
        return glyph || icon('fa-laptop');
    }

    function osText(r) {
        return r.os ? r.os + (r.os_version ? ' ' + r.os_version : '') : '';
    }

    const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '');

    /** "5 min ago" style age of an ISO time */
    function ago(iso, t) {
        const secs = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
        if (!iso || isNaN(secs)) {
            return '';
        }
        if (secs < 90) {
            return OSP.fmt(t.agoSeconds, Math.round(secs));
        } else if (secs < 5400) {
            return OSP.fmt(t.agoMinutes, Math.round(secs / 60));
        } else if (secs < 172800) {
            return OSP.fmt(t.agoHours, Math.round(secs / 3600));
        }
        return OSP.fmt(t.agoDays, Math.round(secs / 86400));
    }

    /** popover / detail content: current addresses with family and kind, previous ones collapsed below */
    function addressPopover(r, t) {
        const info = r.address_info || [];
        const row = (a) => el('tr', {class: a.current ? '' : 'pn-addr--prev'}, [
            el('td', {}, el('code', {text: a.address})),
            el('td', {class: 'pn-muted', text: a.family === 'inet6' ? 'IPv6' : 'IPv4'}),
            el('td', {text: t.kinds[a.kind] || a.kind}),
            el('td', {class: 'pn-muted', text: a.current ? (t.states[a.state] || a.state) : ago(a.last_seen, t)})
        ]);
        const current = info.filter((a) => a.current);
        const previous = info.filter((a) => !a.current);
        const nodes = [el('div', {class: 'pn-pop-title', text: t.currentAddresses}),
            current.length ? el('table', {class: 'pn-addr-table'}, el('tbody', {}, current.map(row)))
                : el('div', {class: 'pn-muted', text: t.noCurrent})];
        if (previous.length) {
            const body = el('table', {class: 'pn-addr-table', hidden: true}, el('tbody', {}, previous.map(row)));
            const toggle = el('button', {type: 'button', class: 'btn btn-link btn-xs pn-prev-toggle', 'aria-expanded': 'false'},
                [icon('fa-caret-right'), el('span', {text: ' ' + OSP.fmt(t.previousAddresses, previous.length)})]);
            toggle.addEventListener('click', () => {
                body.hidden = !body.hidden;
                toggle.setAttribute('aria-expanded', String(!body.hidden));
                toggle.firstChild.className = 'fa ' + (body.hidden ? 'fa-caret-right' : 'fa-caret-down');
            });
            nodes.push(toggle, body);
        }
        nodes.push(el('div', {class: 'pn-muted pn-pop-foot', text: t.historyNote}));
        return nodes;
    }
    PN.addressPopover = addressPopover;

    /** create a MAC address object of a device */
    function createAddressObject(row, t) {
        if (row.alias) {
            notify(t.addressObject, OSP.fmt(t.hasObject, row.alias));
            return;
        }
        const name = (row.hostname || row.device || 'device ' + row.mac.replace(/:/g, '').slice(-6));
        api().post('/api/policy/address/add_item', {alias: {display_name: name, type: 'mac', content: row.mac,
            description: t.objectDescr}}).then((res) => {
            const data = res.data || {};
            if (data.result !== 'saved') {
                const msgs = data.validations ? Object.values(data.validations).join(' ') : (OSP.deniedMessage(data) || data.message || '');
                notify(t.addressObject, OSP.fmt(t.objectFailed, msgs), BootstrapDialog.TYPE_WARNING);
                return;
            }
            api().post('/api/firewall/alias/reconfigure', {}).then(() =>
                notify(t.addressObject, OSP.fmt(t.objectCreated, data.name || name)));
        });
    }

    function reserveDevice(row, t) {
        if (!row.ipv4.length) {
            notify(t.reserve, t.selectOneV4);
            return;
        }
        reserve(Object.assign({}, row, {address: (row.lease && row.lease.address) || row.ipv4[0],
            source: row.lease ? 'DHCPv4' : 'Detected'}), t);
    }
    const deviceLabel = (r) => r.hostname || r.device || (r.names || [])[0] || r.mac;

    /**
     * Delete devices: their identity data (detection observations and result) is deleted and they are hidden until
     * seen again. Devices with a DHCP reservation are refused (the reservation is deleted first, Network > Devices).
     */
    function deleteDevices(rows, t, onDone) {
        const reserved = rows.filter((r) => r.reserved);
        const deletable = rows.filter((r) => !r.reserved);
        const nameOf = (r) => deviceLabel(r) + (deviceLabel(r) !== r.mac ? ' (' + r.mac + ')' : '');
        const listOf = (items) => {
            const ul = el('ul', {class: 'ospl-confirm-list'}, items.slice(0, 15).map((r) => el('li', {text: nameOf(r)})));
            if (items.length > 15) {
                ul.appendChild(el('li', {text: '…'}));
            }
            return ul;
        };
        if (!rows.length) {
            notify(t.deleteDevice, t.selectSome);
            return;
        }
        if (!deletable.length) {
            notify(t.deleteDevice, reserved.length === 1 ? OSP.fmt(OSP.fmt(t.deleteReservedOne, deviceLabel(reserved[0])), reserved[0].reserved)
                : t.deleteReservedAll, BootstrapDialog.TYPE_WARNING);
            return;
        }
        const message = el('div', {class: 'pn-delete-confirm'}, [
            el('p', {text: OSP.fmt(t.deleteConfirm, deletable.length)}),
            listOf(deletable),
            el('p', {class: 'pn-muted', text: t.deleteNote}),
            deletable.some((r) => r.online) ? el('p', {class: 'pn-delete-online'}, [icon('fa-exclamation-triangle'), ' ' + t.deleteOnline]) : null,
            reserved.length ? el('div', {class: 'pn-delete-skipped'}, [el('p', {text: t.deleteSkipped}), listOf(reserved)]) : null
        ]);
        BootstrapDialog.confirm({
            title: t.deleteDevice,
            message: $(message),
            type: BootstrapDialog.TYPE_DANGER,
            btnCancelLabel: OSP.i18n.cancel || 'Cancel',
            btnOKLabel: t.deleteDevice,
            btnOKClass: 'btn-danger',
            callback: (ok) => {
                if (!ok) {
                    return;
                }
                api().post('/api/policy_assets/assets/delete', {macs: deletable.map((r) => r.mac)}).then((res) => {
                    const data = res.data || {};
                    if (data.status !== 'ok') {
                        notify(t.deleteDevice, OSP.fmt(t.deleteFailed, OSP.deniedMessage(data) || data.message || ''), BootstrapDialog.TYPE_WARNING);
                        return;
                    }
                    if (typeof onDone === 'function') {
                        onDone(data);
                    }
                });
            }
        });
    }

    PN.assetActions = {reserve: reserveDevice, addressObject: createAddressObject, remove: deleteDevices, osGlyph: osGlyph,
        osText: osText, ago: ago};

    PN.initAssets = function (target, t) {
        let list = null;
        let all = [];
        let updated = 0;
        const online = (r) => !!r.online;
        const bar = filterBar(target, {
            device: {label: t.device, get: (r) => [r.hostname, r.device].concat(r.names || [])},
            ip: {label: t.ip, type: 'ip', get: (r) => r.addresses, hint: '192.0.2.0/24'},
            mac: {label: 'MAC', type: 'mac', get: (r) => r.mac, hint: 'bc:24:*'},
            vendor: {label: t.vendor, get: (r) => r.vendor},
            os: {label: t.os, get: (r) => [r.os, r.os_family, osText(r)].filter(Boolean),
                values: ['windows', 'macos', 'ios', 'android', 'linux', 'chromeos', 'freebsd', 'embedded', 'printer', 'network']},
            type: {label: t.deviceType, get: (r) => [r.device_type, r.type_label].filter(Boolean),
                values: ['computer', 'laptop', 'phone', 'tablet', 'printer', 'firewall', 'switch', 'ap', 'router', 'wlc', 'iot', 'media', 'vm', 'server']},
            confidence: {label: t.confidence, type: 'number', hint: '50', get: (r) => r.confidence || 0},
            interface: {label: t.interface, get: (r) => [r.if_descr, r.interface]},
            status: {label: t.status, get: (r) => (online(r) ? 'online' : 'offline'), values: ['online', 'offline']},
            dhcp: {label: 'DHCP', get: (r) => (r.reserved ? 'reserved' : (r.lease ? 'leased' : 'none')), values: ['reserved', 'leased', 'none']},
            last_seen: {label: t.lastSeen, type: 'time', hint: '1h', get: (r) => (r.last_seen ? (Date.now() - Date.parse(r.last_seen)) / 1000 : null)}
        }, t, 'ospolicy.filter.assets', () => all, () => list && list.reload());
        const openDetail = (row) => PN.AssetDetail && PN.AssetDetail.open(row, t, () => list.reload());
        const selectedOne = (l) => {
            const rows = l.selected();
            return rows.length === 1 ? rows[0] : null;
        };
        list = new OSP.List(target, {
            id: 'pn-assets',
            primaryColumn: 'device',
            selectionToolbar: false,
            checkboxes: true,
            statusBar: true,
            isDisabled: () => false,
            rowClass: (r) => (online(r) ? '' : 'pn-row--offline'),
            label: (row) => row.hostname || row.device || (row.names || [])[0] || row.mac,
            load: () => api().get('/api/policy_net/devices/discovered', {}, true).then((res) => {
                all = ((res.data && res.data.rows) || []).map((r) => Object.assign(r, {uuid: r.mac}));
                updated = Date.now();
                paintUpdated();
                return all.filter((r) => bar.match(r));
            }),
            views: [
                {id: 'flat', label: t.noGrouping},
                {id: 'interface', label: t.byInterface, groupBy: (row) => row.if_descr || '', groupLabel: (key) => key || '—'},
                {id: 'os', label: t.byOs, groupBy: (row) => row.os || '', groupLabel: (key) => key || t.unknownOs},
                {id: 'type', label: t.byType, groupBy: (row) => row.type_label || '', groupLabel: (key) => key || t.unknownType}
            ],
            viewSwitch: 'dropdown',
            leftTools: [
                {icon: 'fa-info-circle', label: t.details, title: t.detailsHelp, onClick: (l) => {
                    const row = selectedOne(l);
                    return row ? openDetail(row) : notify(t.details, t.selectOne);
                }},
                {icon: 'fa-thumb-tack', label: t.reserve, title: t.reserveHelp, write: true, area: 'network', onClick: (l) => {
                    const row = selectedOne(l);
                    return row ? reserveDevice(row, t) : notify(t.reserve, t.selectOneV4);
                }},
                {icon: 'fa-list-alt', label: t.addressObject, title: t.addressObjectHelp, write: true, area: 'policy', onClick: (l) => {
                    const row = selectedOne(l);
                    return row ? createAddressObject(row, t) : notify(t.addressObject, t.selectOne);
                }},
                {icon: 'fa-trash-o', label: t.deleteDevice, title: t.deleteHelp, write: true, area: 'network', onClick: (l) => deleteDevices(l.selected(), t, () => l.reload())}
            ].filter(mayWrite),
            actions: {edit: (row) => openDetail(row)},
            columns: [
                {id: 'device', title: t.device, minWidth: 170, fixed: true, render: (r) => {
                    const name = el('button', {type: 'button', class: 'pn-asset-link', title: t.detailsHelp},
                        [osGlyph(r), el('span', {text: ' ' + (r.hostname || r.device || (r.names || [])[0] || r.mac)})]);
                    name.addEventListener('click', (e) => {
                        e.stopPropagation();
                        openDetail(r);
                    });
                    return el('div', {}, [name, r.hostname || r.device || (r.names || []).length ? el('div', {class: 'pn-muted', text: r.mac}) : null]);
                }, text: (r) => [r.hostname, r.device, r.mac].join(' ')},
                {id: 'os', title: t.os, minWidth: 120, render: (r) => (r.os ? el('span', {class: 'pn-os-cell'}, [osGlyph(r), el('span', {text: ' ' + osText(r)})])
                    : el('span', {class: 'pn-muted', text: '—'})), text: (r) => osText(r)},
                {id: 'type', title: t.deviceType, minWidth: 110, render: (r) => (r.type_label ? el('span', {}, [
                    window.OSPolicyOS ? window.OSPolicyOS.typeIcon(r.device_type, r.type_label) : null, el('span', {text: ' ' + r.type_label})])
                    : el('span', {class: 'pn-muted', text: '—'})), text: (r) => r.type_label || ''},
                {id: 'confidence', title: t.confidence, minWidth: 90, render: (r) => (r.confidence ? el('span', {class: 'pn-conf', title: OSP.fmt(t.confidenceTitle, r.confidence + '%')}, [
                    el('span', {class: 'pn-conf-bar'}, el('span', {class: 'pn-conf-fill pn-conf--' + (r.confidence >= 75 ? 'high' : (r.confidence >= 50 ? 'mid' : 'low')),
                        style: {width: r.confidence + '%'}})),
                    el('span', {class: 'pn-conf-num', text: r.confidence + '%'})]) : el('span', {class: 'pn-muted', text: '—'})),
                    text: (r) => (r.confidence ? r.confidence + '%' : '')},
                {id: 'vendor', title: t.vendor, minWidth: 120, visible: false, text: (r) => r.vendor || ''},
                {id: 'address', title: t.ip, minWidth: 170, grow: 1.6, render: (r) => {
                    const shown = (r.current || []).slice(0, 3);
                    const node = el('div', {class: 'pn-addr-list'}, shown.map((a) => el('div', {}, el('code', {'data-ospl-card': 'ip', 'data-value': a, tabindex: '0', text: a}))));
                    const hidden = (r.current || []).length - shown.length;
                    const prev = (r.previous || []).length;
                    if (hidden > 0 || prev > 0) {
                        const chip = hidden > 0 ? OSP.moreChip(hidden, () => addressPopover(r, t), OSP.fmt(t.allAddresses, r.hostname || r.mac))
                            : OSP.moreChip(0, () => addressPopover(r, t), OSP.fmt(t.allAddresses, r.hostname || r.mac));
                        if (hidden <= 0) {
                            chip.textContent = OSP.fmt(t.previousShort, prev);
                            chip.classList.add('pn-more--prev');
                        }
                        node.appendChild(el('div', {}, chip));
                    }
                    if (!shown.length && !prev) {
                        node.appendChild(el('span', {class: 'pn-muted', text: '—'}));
                    }
                    return node;
                }, text: (r) => (r.current || []).join(' ')},
                {id: 'interface', title: t.interface, minWidth: 80, render: (r) => el('span', {'data-ospl-card': 'intf', 'data-value': r.interface, tabindex: '0', text: r.if_descr}),
                    text: (r) => r.if_descr},
                {id: 'status', title: t.status, minWidth: 90, render: (r) => (online(r) ? statusChip(t.online, 'online')
                    : el('span', {title: r.last_seen ? OSP.fmt(t.lastSeenAt, fmtTime(r.last_seen)) : ''}, [statusChip(t.offline, 'offline'),
                        r.last_seen ? el('div', {class: 'pn-muted', text: ago(r.last_seen, t)}) : null])),
                    text: (r) => (online(r) ? t.online : t.offline)},
                {id: 'dhcp', title: 'DHCP', minWidth: 110, render: (r) => (r.reserved ? el('span', {}, [icon('fa-thumb-tack'), el('span', {text: ' ' + OSP.fmt(t.reservedIp, r.reserved)})])
                    : (r.lease ? el('span', {text: OSP.fmt(t.leasedIp, r.lease.address)}) : el('span', {class: 'pn-muted', text: '—'}))),
                    text: (r) => (r.reserved ? OSP.fmt(t.reservedIp, r.reserved) : (r.lease ? OSP.fmt(t.leasedIp, r.lease.address) : ''))},
                {id: 'alias', title: t.addressObject, minWidth: 100, visible: false, text: (r) => r.alias || ''},
                {id: 'first_seen', title: t.firstSeen, minWidth: 130, visible: false, text: (r) => fmtTime(r.first_seen)},
                {id: 'last_seen', title: t.lastSeen, minWidth: 130, text: (r) => fmtTime(r.last_seen)}
            ],
            tools: [
                {icon: 'fa-refresh', title: t.refresh, onClick: (l) => l.reload()}
            ],
            empty: {text: t.noDevices}
        });
        /* the detection settings are global: System > Settings, section Device Detection */
        const right = list.toolbar && list.toolbar.querySelector('.ospl-toolbar-right');
        if (right) {
            right.insertBefore(el('a', {class: 'pn-settings-link', href: '/ui/policy/system_settings#device-detection'},
                [icon('fa-cog'), el('span', {text: ' ' + t.settings})]), right.firstChild);
        }
                /* "updated 12 s ago" next to the counts */
        const updatedNode = el('span', {class: 'pn-updated', 'aria-live': 'off'});
        if (list.statusNode) {
            list.statusNode.appendChild(updatedNode);
        }
        function paintUpdated() {
            updatedNode.textContent = updated ? OSP.fmt(t.updatedAgo, ago(new Date(updated).toISOString(), t)) : '';
        }
        window.setInterval(paintUpdated, 5000);
        list.reload();
        window.setInterval(() => document.visibilityState === 'visible' && !document.querySelector('.pa-drawer') && list.reload(), 30000);
        /* #mac=bc:24:.. opens the details of a device (links of other pages, hover cards) */
        const fromHash = () => {
            const wanted = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('mac');
            if (!wanted || document.querySelector('.pa-drawer')) {
                return;
            }
            api().get('/api/policy_net/devices/discovered', {}, true).then((res) => {
                const row = ((res.data && res.data.rows) || []).find((r) => r.mac === wanted.toLowerCase());
                if (row) {
                    openDetail(row);
                }
            });
        };
        window.addEventListener('hashchange', () => {
            if (document.querySelector('.pa-drawer') && PN.AssetDetail) {
                PN.AssetDetail.close();
            }
            fromHash();
        });
        fromHash();
        return list;
    };
})(window);
