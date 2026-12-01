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

import {PolicyStatusWidget, fetchJSON, el, icon, statusChip, link, fmt, formatBytes, formatDuration} from './PolicyStatusLib.js';

/*
 * IPsec: the tunnels with their state, phase 2 selectors up, traffic and uptime (Dashboard > IPsec Monitor has the
 * details and Bring Up / Bring Down). The reference firewall shows this as the IPsec widget of its Network dashboard.
 */
export default class PolicyStatusIpsec extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
    }

    stateChip(row) {
        const kind = {up: 'good', partial: 'warning', ike: 'warning', connecting: 'busy', down: 'critical', listening: 'muted', disabled: 'muted'}[row.status] || 'muted';
        const label = {up: this.t('up', 'up'), partial: this.t('partial', 'partly up'), ike: this.t('ike', 'phase 1 up'),
            connecting: this.t('connecting', 'connecting'), down: this.t('down', 'down'),
            listening: this.t('listening', 'waiting for users'), disabled: this.t('disabled', 'disabled')}[row.status] || row.status;
        return statusChip(kind, label);
    }

    async onWidgetTick() {
        const data = await fetchJSON('/api/policy_vpn/monitor/list', {maxAge: 8000});
        const rows = data.rows || [];
        const monitor = '/ui/policy_vpn/monitor';
        if (!rows.length) {
            this.root.replaceChildren(el('div', {}, [
                el('div', {class: 'pd-empty', text: this.t('none', 'No IPsec tunnels configured')}),
                el('div', {class: 'pd-footer'}, [link('/ui/policy_vpn', this.t('tunnels', 'IPsec Tunnels'))])
            ]));
            return;
        }
        const live = rows.filter((r) => r.enabled === '1');
        const up = live.filter((r) => r.status === 'up').length;
        const body = rows.map((r) => {
            const sels = r.selectors || [];
            return el('tr', {}, [
                el('td', {}, [el('a', {href: monitor + '#highlight=' + encodeURIComponent(r.uuid), class: 'pd-ipsec-name', title: r.remote_gateway},
                    [icon('fa-lock'), el('span', {text: ' ' + r.name})])]),
                el('td', {}, [this.stateChip(r)]),
                el('td', {class: 'pd-num', title: sels.map((s) => `${s.name}: ${s.state}`).join('\n'),
                    text: sels.length ? `${r.selectors_up}/${sels.length}` : '-'}),
                el('td', {class: 'pd-num', text: formatBytes(r.bytes_in)}),
                el('td', {class: 'pd-num', text: formatBytes(r.bytes_out)}),
                el('td', {class: 'pd-num', text: r.established === null || r.established === undefined ? '-' : formatDuration(r.established)})
            ]);
        });
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-badges'}, [
                statusChip(up === live.length ? 'good' : (up ? 'warning' : 'critical'), fmt(this.t('summary', '%s of %s tunnels up'), up, live.length)),
                data.running || !live.length ? null : statusChip('critical', this.t('stopped', 'IPsec not running'))
            ]),
            el('table', {class: 'pd-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('tunnel', 'Tunnel')}), el('th', {text: this.t('state', 'State')}),
                    el('th', {class: 'pd-num', text: this.t('selectors', 'Phase 2')}),
                    el('th', {class: 'pd-num', text: this.t('in', 'In')}), el('th', {class: 'pd-num', text: this.t('out', 'Out')}),
                    el('th', {class: 'pd-num', text: this.t('uptime', 'Uptime')})
                ])),
                el('tbody', {}, body)
            ]),
            el('div', {class: 'pd-footer'}, [link(monitor, this.t('monitor', 'IPsec Monitor'))])
        ]));
    }
}
