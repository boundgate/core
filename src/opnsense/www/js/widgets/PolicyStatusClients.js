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

/* DHCP leases and detected devices, two numbers with links to DHCP Monitor and Asset Identity Center */
export default class PolicyStatusClients extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    stat(value, label, href, ic) {
        return el('a', {class: 'pd-stat', href}, [
            icon(ic),
            el('span', {class: 'pd-stat__value', text: value === null ? '-' : formatNumber(value)}),
            el('span', {class: 'pd-stat__label', text: label})
        ]);
    }

    async onWidgetTick() {
        const [leases, devices] = await Promise.all([
            fetchJSON('/api/policy_net/leases/search', {maxAge: 50000, method: 'POST', body: {current: 1, rowCount: 1}}).catch(() => null),
            fetchJSON('/api/policy_net/devices/discovered', {maxAge: 50000}).catch(() => null)
        ]);
        const devRows = devices ? (devices.rows || []) : [];
        const online = devRows.filter((d) => d.online === true || d.status === 'online').length;
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-stats'}, [
                this.stat(leases ? leases.total : null, this.t('leases', 'DHCP leases'), '/ui/policy_net/leases', 'fa-list'),
                this.stat(devices ? devRows.length : null, this.t('devices', 'Devices'), '/ui/policy_net/assets', 'fa-laptop')
            ]),
            devices && online ? el('div', {class: 'pd-subline pd-muted', text: `${online} ${this.t('online', 'online')}`}) : null,
            el('div', {class: 'pd-footer'}, [
                link('/ui/policy_net/leases', this.t('dhcp', 'DHCP Monitor')),
                link('/ui/policy_net/assets', this.t('assets', 'Asset Identity Center'))
            ])
        ]));
    }
}
