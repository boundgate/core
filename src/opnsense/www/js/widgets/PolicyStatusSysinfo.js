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

import {PolicyStatusWidget, fetchJSON, el, icon, formatDuration, link, fmt} from './PolicyStatusLib.js';

/* System Information: host name, model / virtual machine, serial, firmware, system time + zone, uptime,
   detected WAN addresses */
export default class PolicyStatusSysinfo extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
        this.info = null;
        this.offset = 0;
    }

    async onMarkupRendered() {
        await super.onMarkupRendered();
        this.every(1000, () => this.updateClock());
    }

    row(label, value, cls = '') {
        return el('tr', {class: cls}, [el('th', {text: label}), el('td', {}, value)]);
    }

    updateClock() {
        if (!this.info || !this.root) {
            return;
        }
        const now = Date.now() + this.offset;
        const time = this.root.querySelector('.pd-clock');
        const up = this.root.querySelector('.pd-uptime');
        if (time) {
            let text;
            try {
                text = new Intl.DateTimeFormat(undefined, {
                    timeZone: this.info.timezone, year: 'numeric', month: '2-digit', day: '2-digit',
                    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
                }).format(new Date(now));
            } catch (e) {
                text = new Date(now).toLocaleString();
            }
            time.textContent = text;
        }
        if (up && this.info.boottime) {
            up.textContent = formatDuration(now / 1000 - this.info.boottime);
        }
    }

    /* one WAN link: a heading line "port (role name) · AS name", then one line per public address "flag address"
       (never broken inside an address; cut with an ellipsis when the card is too narrow, full text as tooltip),
       "behind NAT" when the address seen from the internet differs from the interface address, "interface
       address" when the address check did not answer */
    wanLink(l, portNames) {
        const name = portNames[l.interface] ? `${portNames[l.interface]} (${l.descr})` : l.descr;
        const as = (l.ipv4 || l.ipv6 || {});
        const addr = (a) => a ? el('div', {class: 'pd-wan__addr pd-line', title: [a.address, a.country_name, a.as_name].filter((x) => x).join(' · ')}, [
            a.country ? el('span', {class: 'flag-icon flag-icon-' + a.country.toLowerCase(), title: a.country_name}) : null,
            a.country ? ' ' : null,
            el('span', {class: 'pd-ip', 'data-ospl-card': 'ip', 'data-value': a.address, tabindex: '0', text: a.address}),
            a.as_name && a.as_name !== as.as_name ? el('span', {class: 'pd-muted', text: ' ' + a.as_name, title: a.asn}) : null,
            a.nat ? el('span', {class: 'pd-chip', title: fmt(this.t('nat_title', 'Interface address %s'), a.interface_address),
                                text: this.t('nat', 'behind NAT')}) : null,
            !a.detected ? el('span', {class: 'pd-muted', title: this.t('undetected_title', 'No answer from the address check, interface address shown'),
                                      text: ' (' + this.t('undetected', 'interface address') + ')'}) : null
        ]) : null;
        return el('div', {class: 'pd-wan__link' + (l.up ? '' : ' pd-wan__link--down')}, [
            el('div', {class: 'pd-line', title: [name, as.as_name].filter((x) => x).join(' · ')}, [
                el('span', {class: 'pd-port-ref', 'data-ospl-card': 'intf', 'data-value': l.interface, tabindex: '0', text: name}),
                as.as_name ? el('span', {class: 'pd-muted', text: ' \u00b7 ' + as.as_name}) : null,
                l.up ? null : el('span', {class: 'pd-muted', text: ' ' + this.t('linkdown', 'link down')})
            ]),
            addr(l.ipv4), addr(l.ipv6)
        ]);
    }

    async onWidgetTick() {
        const info = await fetchJSON('/api/policy_dashboard/status/sysinfo', {maxAge: 30000});
        this.info = info;
        this.offset = info.now * 1000 - Date.now();
        const portNames = {};
        try {
            const intf = await fetchJSON('/api/policy_net/interfaces/search_item', {maxAge: 30000});
            (intf.rows || []).forEach((r) => {
                if (r.identifier) {
                    portNames[r.identifier] = r.name;
                }
            });
        } catch (e) {
            /* no access to Network > Interfaces: WAN links named by description only */
        }
        const wan = await fetchJSON('/api/policy_dashboard/status/wanip', {maxAge: 50000}).catch(() => null);
        const model = [];
        if (info.virtual) {
            model.push(this.t('vm', 'Virtual machine') + ` (${info.virtual.toUpperCase()})`);
        }
        const hw = [info.maker, info.product].filter((x) => x).join(' ');
        if (hw) {
            model.push(hw);
        }
        const firmware = `${info.product_name} ${info.product_version}`;
        const rows = [
            this.row(this.t('hostname', 'Host name'), el('span', {class: 'pd-strong', text: info.hostname + (info.domain ? '.' + info.domain : '')})),
            this.row(this.t('model', 'Model'), el('div', {class: 'pd-line', text: model.join(' · ') || info.cpu,
                                                         title: `${model.join(' · ')}\n${info.cpu} (${info.cpus} CPU)`})),
            info.serial ? this.row(this.t('serial', 'Serial number'), el('span', {text: info.serial})) : null,
            this.row(this.t('firmware', 'Firmware'), el('a', {href: '/ui/policy_updates#firmware', text: firmware, title: info.os_version})),
            this.row(this.t('time', 'System time'), el('div', {class: 'pd-line', title: info.timezone},
                [el('span', {class: 'pd-clock'}), el('span', {class: 'pd-muted', text: ' ' + info.timezone})])),
            this.row(this.t('uptime', 'Uptime'), el('span', {class: 'pd-uptime'})),
            wan && (wan.links || []).length ? this.row(this.t('wanip', 'WAN IP'), el('div', {class: 'pd-wan'},
                /* lowest port first (port2 before port3, port10 after port9), like the interface list */
                [...wan.links].sort((a, b) => String(portNames[a.interface] || a.descr || '')
                    .localeCompare(String(portNames[b.interface] || b.descr || ''), undefined, {numeric: true}))
                    .map((l) => this.wanLink(l, portNames)))) : null,
        ];
        const body = el('div', {}, [
            el('table', {class: 'pd-kv'}, rows),
            el('div', {class: 'pd-footer'}, [link('/ui/policy/system_settings', this.t('settings', 'System settings'))])
        ]);
        this.root.replaceChildren(body);
        this.updateClock();
    }
}
