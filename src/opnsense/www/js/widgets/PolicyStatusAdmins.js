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

import {PolicyStatusWidget, fetchJSON, el, icon, formatAgo, fmt, link} from './PolicyStatusLib.js';

/* Administrators: live web GUI sessions (not ended, activity within the GUI session timeout) of users that exist as
   administrators, and SSH logins of existing users, with their source address. As on the reference the badges
   count users (one per user and access, however many browser sessions or SSH logins it has open); the number of
   sessions is in the row's tooltip. API keys open no session and are not listed. */
export default class PolicyStatusAdmins extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 30;
    }

    ip(addr) {
        return addr ? el('span', {class: 'pd-ip', 'data-ospl-card': 'ip', 'data-value': addr, tabindex: '0', text: addr})
            : el('span', {class: 'pd-muted', text: '-'});
    }

    async onWidgetTick() {
        const data = await fetchJSON('/api/policy_dashboard/status/admins', {maxAge: 20000});
        const gui = data.gui || [];
        const ssh = data.ssh || [];
        const sshUsers = new Set(ssh.map((s) => s.user)).size;
        const rows = [];
        for (const u of gui) {
            rows.push(el('tr', {title: fmt(this.t('sessions', '%s GUI sessions'), u.sessions)}, [
                el('td', {class: 'pd-nowrap'}, [el('a', {class: 'pd-user', href: '/ui/auth/user', text: u.user})]),
                el('td', {}, [el('span', {class: 'pd-proto', text: 'HTTPS'})]),
                el('td', {class: 'pd-nowrap'}, [this.ip(u.source)]),
                el('td', {class: 'pd-num pd-muted', text: formatAgo(u.last_access), title: this.t('active', 'Last activity')})
            ]));
        }
        for (const s of ssh) {
            rows.push(el('tr', {}, [
                el('td', {class: 'pd-nowrap'}, [el('span', {class: 'pd-user', text: s.user})]),
                el('td', {}, [el('span', {class: 'pd-proto', text: 'SSH'}),
                    el('span', {class: 'pd-muted', text: s.tty === 'notty' ? '' : ' ' + s.tty})]),
                el('td', {class: 'pd-nowrap'}, [this.ip(s.source)]),
                el('td', {class: 'pd-num pd-muted', text: formatAgo(s.since), title: this.t('since', 'Connected for')})
            ]));
        }
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-badges', title: this.t('badges', 'Logged in users per access')}, [
                el('span', {class: 'pd-badge'}, [el('b', {text: String(gui.length)}), ' HTTPS']),
                el('span', {class: 'pd-badge'}, [el('b', {text: String(sshUsers)}), ' SSH']),
                el('span', {class: 'pd-muted', text: fmt(this.t('users', '%s users'), new Set([...gui, ...ssh].map((x) => x.user)).size)})
            ]),
            rows.length ? el('table', {class: 'pd-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: this.t('user', 'User')}), el('th', {text: this.t('access', 'Access')}),
                    el('th', {text: this.t('source', 'Source')}), el('th', {class: 'pd-num', text: this.t('active', 'Active')})
                ])),
                el('tbody', {}, rows)
            ]) : el('div', {class: 'pd-empty', text: this.t('none', 'Nobody logged in')}),
            el('div', {class: 'pd-footer pd-muted', text: fmt(this.t('timeout', 'Existing administrators only; a GUI session ends after %s minutes without activity (System: Settings: Administration)'), data.timeout)})
        ]));
    }
}
