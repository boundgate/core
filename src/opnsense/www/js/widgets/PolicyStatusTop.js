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

import {PolicyStatusWidget, fetchJSON, el, formatBytes, formatNumber, link} from './PolicyStatusLib.js';

/**
 * Top N of the last hour from the Log & Report sessions database (allowed forward traffic, by bytes; denied
 * sessions such as internet scans of the WAN addresses are not traffic of the network, as on the reference).
 * Subclasses: dimension(), cell(row) (name node), sub(row) (detail text), reportLink()
 */
export class TopWidget extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    /* muted detail after the name (address, category), on the same line: compact rows of the same height in all
       three lists */
    sub(r) {
        return '';
    }

    line(r) {
        const main = this.cell(r);
        const sub = this.sub(r);
        if (sub) {
            main.appendChild(el('span', {class: 'pd-top__sub pd-muted', text: sub}));
            main.title = `${r.value} \u00b7 ${sub}`;
        }
        return main;
    }

    async onWidgetTick() {
        const to = Math.floor(Date.now() / 1000);
        const data = await fetchJSON('/api/policy_report/records/aggregate', {
            maxAge: 50000, method: 'POST',
            body: {table: 'sessions', view: 'forward', from: to - 3600 - (to % 60), to: to - (to % 60) + 60,
                   dimension: this.dimension(), metric: 'bytes', limit: 8,
                   filters: [{field: 'action', op: 'eq', values: ['accept']}]}
        });
        const rows = (data.rows || []).filter((r) => r.value !== null && r.value !== '');
        const max = Math.max(1, ...rows.map((r) => Number(r.bytes) || 0));
        const total = Number(data.totals?.bytes) || 0;
        this.root.replaceChildren(el('div', {}, [
            rows.length ? el('table', {class: 'pd-table pd-top'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('name', '')}), el('th', {class: 'pd-num', text: this.t('bytes', 'Bytes')}),
                    el('th', {class: 'pd-num', text: this.t('sessions', 'Sessions')})
                ])),
                el('tbody', {}, rows.map((r) => el('tr', {title: total ? `${(100 * r.bytes / total).toFixed(1)}%` : null}, [
                    el('td', {class: 'pd-top__name'}, [
                        this.line(r),
                        el('span', {class: 'pd-top__bar'}, [el('span', {style: {width: Math.max(1, 100 * r.bytes / max) + '%'}})])
                    ]),
                    el('td', {class: 'pd-num', text: formatBytes(r.bytes)}),
                    el('td', {class: 'pd-num', text: formatNumber(r.count)})
                ])))
            ]) : el('div', {class: 'pd-empty', text: this.t('none', 'No traffic in the last hour')}),
            el('div', {class: 'pd-footer'}, [
                el('span', {class: 'pd-muted', text: this.t('period', 'Last hour, allowed forward traffic')}),
                el('span', {class: 'pd-grow'}),
                link(this.reportLink(), this.t('more', 'Top views'))
            ])
        ]));
    }
}

/* detail line of a device / host row: its address, "+N" when it used more than one (empty when the row is an
   address itself) */
export function addressLine(r) {
    if (!r.address || r.address === r.value) {
        return '';
    }
    const more = (Number(r.addresses) || 1) - 1;
    return more > 0 ? `${r.address} +${more}` : r.address;
}
