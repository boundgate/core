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

import {PolicyStatusWidget, fetchJSON, el, icon, formatNumber, link} from './PolicyStatusLib.js';

const ENGINES = [
    ['ips', 'fa-shield'], ['av', 'fa-bug'], ['webfilter', 'fa-filter'], ['dnsfilter', 'fa-ban'],
    ['dnsbl', 'fa-list'], ['app', 'fa-th-large'], ['ssl', 'fa-lock'], ['filefilter', 'fa-file']
];

/* Security summary: plain event counts of the last 24 hours per engine and action (blocked, monitored, warned,
   other actions such as authentication or override), link to Dashboard > Security */
export default class PolicyStatusSecurity extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    async onWidgetTick() {
        const data = await fetchJSON('/api/policy_dashboard/status/security', {maxAge: 50000});
        const engines = data.engines || {};
        const num = (n) => el('td', {class: 'pd-num' + (n ? '' : ' pd-muted'), text: n ? formatNumber(n) : '-'});
        const known = ['block', 'monitor', 'warn'];
        const rows = ENGINES.filter(([id]) => engines[id]).map(([id, ic]) => {
            const actions = engines[id].actions || {};
            const other = Object.entries(actions).filter(([a]) => !known.includes(a)).reduce((n, [, c]) => n + c, 0);
            const otherText = Object.entries(actions).filter(([a]) => !known.includes(a)).map(([a, c]) => `${a}: ${c}`).join(', ');
            const name = this.t('e_' + id, id);
            return el('tr', {}, [
                el('td', {}, [el('a', {href: '/ui/policy_report/security#t=24h&q=' + encodeURIComponent('category:' + id),
                                       title: this.t('show', 'Show the events')}, [icon(ic), el('span', {text: name})])]),
                num(actions.block || 0), num(actions.monitor || 0), num(actions.warn || 0),
                Object.assign(num(other), {title: otherText})
            ]);
        });
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-hero'}, [
                el('span', {class: 'pd-hero__value', text: formatNumber(data.total || 0)}),
                el('span', {class: 'pd-hero__label', text: this.t('hero', 'security events in the last 24 hours')})
            ]),
            rows.length ? el('table', {class: 'pd-table pd-sec'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('engine', 'Engine')}),
                    el('th', {class: 'pd-num', text: this.t('a_block', 'Blocked')}),
                    el('th', {class: 'pd-num', text: this.t('a_monitor', 'Monitored')}),
                    el('th', {class: 'pd-num', text: this.t('a_warn', 'Warned')}),
                    el('th', {class: 'pd-num', text: this.t('a_other', 'Other')})
                ])),
                el('tbody', {}, rows)
            ]) : el('div', {class: 'pd-empty', text: data.available === false ? this.t('nolog', 'Log & Report has no data yet') : this.t('none', 'No security events')}),
            el('div', {class: 'pd-footer'}, [link(this.securityPage(), this.t('more', 'Security dashboard'))])
        ]));
    }

    /* Dashboard > Security (the "Security" entry next to Status in the Dashboard menu) when it exists, else the
       Log & Report security view */
    securityPage() {
        const status = document.querySelector('#mainmenu a[href="/ui/policy_dashboard/status"]');
        const group = status ? status.parentElement : null;
        const links = group ? group.querySelectorAll('a[href]') : [];
        for (const a of links) {
            if (a.textContent.trim() === 'Security' || a.textContent.trim() === this.t('menu', 'Security')) {
                return a.getAttribute('href');
            }
        }
        return '/ui/policy_report/security';
    }
}
