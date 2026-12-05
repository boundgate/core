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

/* HA Status (reference firewall: HA Status widget): mode, this unit's role, every member with role and health,
   configuration and session synchronisation, heartbeat ports */
export default class PolicyStatusHa extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
    }

    roleChip(role) {
        const map = {
            primary: ['good', this.t('primary', 'Primary')],
            secondary: ['muted', this.t('secondary', 'Secondary')],
            unreachable: ['critical', this.t('unreachable', 'not reachable')],
            init: ['warning', this.t('starting', 'starting')]
        };
        const m = map[role] || map.init;
        return statusChip(m[0], m[1]);
    }

    async onWidgetTick() {
        const st = await fetchJSON('/api/policy_ha/settings/status', {maxAge: 8000});
        if (!st || !st.enabled) {
            this.root.replaceChildren(el('div', {}, [
                el('div', {class: 'pd-empty', text: this.t('standalone', 'Standalone (no cluster)')}),
                el('div', {class: 'pd-footer'}, [link('/ui/policy_ha', this.t('configure', 'High Availability'))])
            ]));
            return;
        }
        const members = st.members || [];
        const reachable = members.filter((m) => m.reachable).length;
        const hbUp = (st.heartbeat || []).filter((p) => p.up).length;
        const rows = [{hostname: st.hostname, role: st.role, priority: st.priority, self: true,
            sync: st.pfsync && st.pfsync.syncok}].concat(members.map((m) => ({hostname: m.hostname, role: m.role,
            priority: m.priority, sync: m.pfsync && m.pfsync.syncok, error: m.push_error})));
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-badges'}, [
                statusChip('good', this.t('modeAp', 'Active-Passive')),
                statusChip(reachable === members.length ? 'good' : 'critical',
                    fmt(this.t('members', '%s of %s members reachable'), reachable + 1, members.length + 1)),
                statusChip(hbUp === (st.heartbeat || []).length ? 'good' : (hbUp ? 'warning' : 'critical'),
                    fmt(this.t('heartbeat', 'heartbeat %s of %s ports up'), hbUp, (st.heartbeat || []).length))
            ]),
            el('table', {class: 'pd-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('member', 'Member')}), el('th', {text: this.t('role', 'Role')}),
                    el('th', {class: 'pd-num', text: this.t('priority', 'Priority')}),
                    el('th', {text: this.t('sessions', 'Sessions')})
                ])),
                el('tbody', {}, rows.map((r) => el('tr', {}, [
                    el('td', {text: r.hostname + (r.self ? ' *' : '')}),
                    el('td', {}, [this.roleChip(r.role)]),
                    el('td', {class: 'pd-num', text: String(r.priority ?? '-')}),
                    el('td', {}, [r.sync ? statusChip('good', this.t('insync', 'in sync')) : statusChip('warning', this.t('syncing', 'synchronising'))])
                ])))
            ]),
            el('div', {class: 'pd-footer'}, [link('/ui/policy_ha', this.t('configure', 'High Availability'))])
        ]));
    }
}
