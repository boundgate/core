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
 * User & Authentication > Firewall User Monitor: identified firewall users (identity store,
 * scripts/policy_user/identity.py): user (groups as a tooltip, no column: users can be in many), address, method, duration; Deauthenticate.
 * One row per user, source and device (MAC, else address; merged by identity.py list --devices): every address of the
 * device in the IP Address column, Deauthenticate ends all of them.
 * A user links to Log & Report (forward traffic of that user); #q=<text> opens the list filtered (user hover card).
 * API: /api/policy_user/monitor/.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {O, L, el, icon} = UA;
    const API = '/api/policy_user/monitor/';
    const SOURCE = {'web-auth': 'Web filter sign-in', 'web-override': 'Web filter override', vpn: 'VPN', captive: 'Captive portal',
        'ad-logon': 'Windows logon', 'sso-ad': 'Windows logon', wireguard: 'WireGuard', openvpn: 'OpenVPN', ipsec: 'IPsec'};
    const METHOD = {local: 'Local', ldap: 'LDAP', radius: 'RADIUS', eventlog: 'DC event log', 'SSO (AD)': 'DC event log',
        hostlog: 'Server event log', 'peer-key': 'Peer key'};
    /* workstation check of logged-on user detection */
    const VERIFY = {pending: ['fa-clock-o ospl-muted', 'checking'], verified: ['fa-check text-success', 'verified'],
        unverified: ['fa-question-circle text-warning', 'unverified']};
    const methodText = (r) => (METHOD[r.method] || r.method || '') + (r.server ? ' (' + r.server + ')' : '') +
        (VERIFY[r.verify] ? ' · ' + VERIFY[r.verify][1] : '');

    /* Log & Report forward traffic of a user (query syntax of report_view.js) */
    const logsUrl = (user) => '/ui/policy_report/forward#' + new URLSearchParams({
        q: 'user:' + (/[\s,"\\]/.test(user) ? '"' + user.replace(/(["\\])/g, '\\$1') + '"' : user), t: '24h'}).toString();

    /* addresses of a (merged) row, IPv4 first (older API: ip only) */
    const ips = (r) => (r.ips && r.ips.length ? r.ips : [r.ip]);

    UA.pages.monitor = function () {
        let lst = null;
        const deauth = function (rows) {
            if (!rows.length) {
                return;
            }
            BootstrapDialog.confirm({
                title: 'Deauthenticate',
                message: 'Deauthenticate ' + rows.map((r) => r.user + ' (' + ips(r).join(', ') + ')').join(', ') + '? Their next request asks for a sign-in again.',
                type: BootstrapDialog.TYPE_WARNING,
                btnOKLabel: 'Deauthenticate',
                btnOKClass: 'btn-warning',
                callback: (ok) => {
                    if (ok) {
                        L.api.post(API + 'deauth', {ids: rows.map((r) => r.id).join(',')}).then(() => lst.reload());
                    }
                }
            });
        };
        lst = new O.List('#ua_list', {
            id: 'policy_user_monitor',
            load: () => L.api.get(API + 'search').then((res) => ((res.ok && res.data.rows) || [])),
            columns: [
                {id: 'user', title: 'User Name', minWidth: 130, grow: 1, fixed: true, text: (r) => r.user,
                    render: (r) => el('span', {class: 'ua-monitor-user', title: r.groups.length ? 'User groups: ' + r.groups.join(', ') : '', style: {display: 'inline-flex', alignItems: 'center', gap: '0.5em', maxWidth: '100%'}}, [O.nameCell(r.user, 'fa-user', ''),
                        el('a', {href: logsUrl(r.user), title: 'Show the logs of ' + r.user + ' (Log & Report)', class: 'ua-monitor-logs',
                            on: {click: (e) => e.stopPropagation()}}, [icon('fa-list')])])},
                {id: 'ip', title: 'IP Address', minWidth: 120, grow: 0.8, priority: 1, text: (r) => ips(r).join(', '),
                    render: (r) => O.lines(ips(r))},
                {id: 'source', title: 'Source', minWidth: 120, grow: 0.8, priority: 2, text: (r) => SOURCE[r.source] || r.source},
                {id: 'method', title: 'Method', minWidth: 90, grow: 0.6, priority: 2, text: methodText,
                    render: (r) => (VERIFY[r.verify] ? el('span', {title: r.verify === 'unverified' ? 'Workstation check: ' + (r.note || 'the computer could not be asked') :
                        r.verify === 'pending' ? 'Workstation check pending: not used by policies yet' : 'Workstation check: the user is signed in on this computer'}, [
                        el('span', {text: (METHOD[r.method] || r.method || '') + (r.server ? ' (' + r.server + ')' : '') + ' '}),
                        icon(VERIFY[r.verify][0]), el('span', {text: ' ' + VERIFY[r.verify][1]})]) : el('span', {text: methodText(r)}))},
                {id: 'duration', title: 'Duration', minWidth: 90, grow: 0.5, priority: 2, text: (r) => UA.duration(r.duration)},
                {id: 'remaining', title: 'Expires in', minWidth: 90, grow: 0.5, priority: 3, text: (r) => UA.duration(r.remaining)},
                {id: 'since', title: 'Since', minWidth: 150, grow: 0.8, priority: 4, visible: false, text: (r) => new Date(r.since * 1000).toLocaleString()}
            ],
            views: [
                {id: 'flat', label: 'List'},
                {id: 'group', label: 'By user', groupBy: (r) => r.user, groupLabel: (k) => k}
            ],
            defaultView: 'flat',
            primaryColumn: 'user',
            label: (r) => r.user + ' (' + ips(r).join(', ') + ')',
            checkboxes: true,
            leftTools: [
                {icon: 'fa-sign-out', label: 'Deauthenticate', title: 'Deauthenticate the selected users', write: true, area: 'userauth', onClick: () => deauth(lst.selected())},
                {icon: 'fa-refresh', label: 'Refresh', title: 'Refresh', onClick: () => lst.reload()}
            ],
            actions: {},
            empty: {text: 'No firewall user is signed in.'}
        });
        lst.reload();
        /* #q=<text>: filtered on arrival (links from the user hover card of Log & Report) */
        const query = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('q');
        if (query) {
            lst.setQuery(query);
        }
        window.setInterval(() => { if (!document.hidden) { lst.reload(); } }, 30000);
    };
})(window);
