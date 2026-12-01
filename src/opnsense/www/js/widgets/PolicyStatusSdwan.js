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

import {PolicyStatusWidget, fetchJSON, el, statusChip, link, fmt} from './PolicyStatusLib.js';

/* SD-WAN: members alive / dead per address family with latency, jitter and loss of their health checks */
export default class PolicyStatusSdwan extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 15;
    }

    async onWidgetTick() {
        const data = await fetchJSON('/api/policy_sdwan/monitor/status', {maxAge: 12000});
        const members = Object.entries(data.members || {});
        const checks = Object.values(data.checks || {});
        if (!members.length) {
            this.root.replaceChildren(el('div', {}, [
                el('div', {class: 'pd-empty', text: this.t('none', 'No SD-WAN members configured')}),
                el('div', {class: 'pd-footer'}, [link('/ui/policy_sdwan', this.t('configure', 'SD-WAN'))])
            ]));
            return;
        }
        const alive = members.filter(([, m]) => Object.values(m.state || {}).some((s) => s === 'alive')).length;
        const rows = members.map(([uuid, m]) => {
            const states = Object.values(m.state || {});
            const kind = !m.enabled ? 'muted' : (states.every((s) => s === 'alive') ? 'good' :
                (states.some((s) => s === 'alive') ? 'warning' : 'critical'));
            const label = !m.enabled ? this.t('disabled', 'disabled') : (kind === 'good' ? this.t('alive', 'alive') :
                (kind === 'warning' ? this.t('partial', 'partly alive') : this.t('dead', 'dead')));
            /* worst health check result of this member */
            let latency = null, jitter = null, loss = null;
            for (const c of checks) {
                const r = (c.members || {})[uuid];
                if (r && r.latency !== null && r.latency !== undefined) {
                    latency = Math.max(latency ?? 0, r.latency);
                    jitter = Math.max(jitter ?? 0, r.jitter ?? 0);
                    loss = Math.max(loss ?? 0, r.loss ?? 0);
                }
            }
            return el('tr', {}, [
                el('td', {}, [el('span', {class: 'pd-port-ref', 'data-ospl-card': 'intf', 'data-value': m.interface, tabindex: '0',
                    text: m.descr || m.interface})]),
                el('td', {}, [statusChip(kind, label)]),
                el('td', {class: 'pd-num', text: latency === null ? '-' : `${latency.toFixed(1)} ms`}),
                el('td', {class: 'pd-num', text: jitter === null ? '-' : `${jitter.toFixed(1)} ms`}),
                el('td', {class: 'pd-num', text: loss === null ? '-' : `${loss}%`})
            ]);
        });
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-badges'}, [
                statusChip(alive === members.length ? 'good' : (alive ? 'warning' : 'critical'),
                    fmt(this.t('summary', '%s of %s members alive'), alive, members.length)),
                data.running ? null : statusChip('critical', this.t('stopped', 'monitor not running'))
            ]),
            el('table', {class: 'pd-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('member', 'Member')}), el('th', {text: this.t('state', 'State')}),
                    el('th', {class: 'pd-num', text: this.t('latency', 'Latency')}), el('th', {class: 'pd-num', text: this.t('jitter', 'Jitter')}),
                    el('th', {class: 'pd-num', text: this.t('loss', 'Loss')})
                ])),
                el('tbody', {}, rows)
            ]),
            el('div', {class: 'pd-footer'}, [link('/ui/policy_sdwan#slas', this.t('monitor', 'Performance SLAs'))])
        ]));
    }
}
