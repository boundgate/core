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
 *
 *
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * System > High Availability (reference firewall layout): cluster status and members on top, the cluster settings
 * below (mode, group, HA password, this unit's priority, override, heartbeat, monitored interfaces, session sync).
 * API: /api/policy_ha/settings/. Design: boundgate/docs-internal/ha-design.md.
 *
 *   OSPolicy.Ha.start(tr)   tr: translated strings of the view
 *
 * Load after ospolicy_form.js, ospolicy_list.js, ospolicy_autoapply.js and ospolicy_objects.js.
 * Every value is inserted with textContent / DOM properties.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_ha/settings/';
    const PAGE = '/ui/policy_ha';
    let tr = {};

    function duration(sec) {
        sec = Number(sec) || 0;
        const d = Math.floor(sec / 86400);
        const h = Math.floor(sec % 86400 / 3600);
        const m = Math.floor(sec % 3600 / 60);
        return (d ? d + 'd ' : '') + (d || h ? h + 'h ' : '') + m + 'm';
    }

    function roleBadge(role) {
        const map = {
            primary: ['pha-primary', 'fa-star', tr.rolePrimary],
            secondary: ['pha-secondary', 'fa-circle-o', tr.roleSecondary],
            init: ['pha-init', 'fa-hourglass-half', tr.roleInit],
            unreachable: ['pha-down', 'fa-exclamation-triangle', tr.roleUnreachable],
            standalone: ['pha-init', 'fa-square-o', tr.roleStandalone]
        };
        const m = map[role] || map.init;
        return el('span', {class: 'pha-role ' + m[0]}, [icon(m[1]), el('span', {text: m[2]})]);
    }

    /* the unit itself and the members as one list (the reference firewall lists every cluster member) */
    function memberRows(st) {
        const self = {
            uuid: st.hostid || 'self', hostname: st.hostname, role: st.role, priority: st.priority, version: st.version,
            uptime: st.uptime, self: true, sync: st.role === 'primary' ? tr.syncSource : (st.received && st.received.result === 'ok'
                ? tr.syncInSync : (st.received ? tr.syncError + ': ' + st.received.message : tr.syncWaiting)),
            sessions: st.pfsync ? (st.pfsync.enabled ? (st.pfsync.syncok ? tr.sessionsOk : tr.sessionsBulk) : tr.sessionsOff) : '-'
        };
        const rows = [self];
        (st.members || []).forEach((m) => {
            let sync = '-';
            if (m.push_error) {
                sync = tr.syncError + ': ' + m.push_error;
            } else if (!m.reachable) {
                sync = tr.syncUnknown;
            } else if (st.role === 'primary') {
                sync = m.push_time ? tr.syncInSync : tr.syncPending;
            }
            rows.push({
                uuid: m.hostid, hostname: m.hostname, role: m.role, priority: m.priority, version: m.version, uptime: m.uptime,
                sync: sync, sessions: m.pfsync ? (m.pfsync.syncok ? tr.sessionsOk : tr.sessionsBulk) : '-', error: m.error
            });
        });
        return rows;
    }

    function buildStatus(root) {
        const L = OSP.List;
        const O = OSP.Objects;
        const head = el('div', {class: 'pha-status'});
        const notices = el('div', {class: 'pha-notices'});
        const listNode = el('div', {id: 'ha_members'});
        root.appendChild(el('div', {class: 'pha-top'}, [head, notices, listNode]));
        let last = null;

        function action(label, iconCls, url, confirmText) {
            return el('button', {
                type: 'button', class: 'btn btn-default btn-sm',
                on: {click: () => {
                    if (confirmText && !window.confirm(confirmText)) {
                        return;
                    }
                    L.api.post(API + url, {}).then(() => refresh());
                }}
            }, [icon(iconCls), el('span', {text: ' ' + label})]);
        }

        function paint(st) {
            last = st;
            util.clear(head);
            util.clear(notices);
            if (!st || !st.enabled) {
                head.appendChild(el('div', {class: 'pha-line'}, [roleBadge('standalone'), el('span', {class: 'ospl-muted', text: tr.standaloneText})]));
                listNode.hidden = true;
                return;
            }
            listNode.hidden = false;
            const hb = (st.heartbeat || []).map((p) => el('span', {class: 'pha-port ' + (p.up ? 'pha-up' : 'pha-down')}, [
                icon(p.up ? 'fa-plug' : 'fa-chain-broken'), el('span', {text: p.port})]));
            const maint = (st.demotions || {}).maintenance > 0;
            head.appendChild(el('div', {class: 'pha-line'}, [
                roleBadge(st.role),
                el('span', {class: 'pha-meta', text: tr.thisUnit + ': ' + st.hostname + ' · ' + tr.priority + ' ' + st.priority}),
                el('span', {class: 'pha-meta'}, [el('span', {text: tr.heartbeat + ': '})].concat(hb)),
                el('span', {class: 'pha-actions'}, [
                    maint ? action(tr.failoverCancel, 'fa-undo', 'failover_cancel')
                        : action(tr.failover, 'fa-exchange', 'failover', tr.failoverConfirm),
                    st.role === 'primary' ? action(tr.resync, 'fa-refresh', 'resync') : null
                ].filter(Boolean))
            ]));
            if (st.role === 'secondary') {
                notices.appendChild(el('div', {class: 'alert alert-info', text: tr.secondaryNotice}));
            }
            if (!st.joined) {
                notices.appendChild(el('div', {class: 'alert alert-warning', text: tr.freshNotice}));
            }
            if (maint) {
                notices.appendChild(el('div', {class: 'alert alert-warning', text: tr.maintenanceNotice}));
            }
            if (st.linkmon && (st.linkmon.down || []).length) {
                notices.appendChild(el('div', {class: 'alert alert-danger', text: tr.linkmonDown + ': ' + st.linkmon.down.join(', ')}));
            } else if (st.linkmon && st.linkmon.since) {
                notices.appendChild(el('div', {class: 'alert alert-warning', text: tr.linkmonHold}));
            }
            (st.monitored_down || []).forEach((ifkey) => {
                notices.appendChild(el('div', {class: 'alert alert-danger', text: tr.monitoredDown + ': ' + ifkey}));
            });
            (st.issues || []).forEach((x) => {
                notices.appendChild(el('div', {class: 'alert alert-warning', text: tr.peerIssue + ' ' + x.neighbour + ': ' + x.reason}));
            });
        }

        const list = new O.List(listNode, {
            id: 'ha_members',
            load: () => L.api.get(API + 'status', {}, true).then((res) => {
                const st = res.ok ? res.data : null;
                paint(st);
                return st && st.enabled ? memberRows(st) : [];
            }),
            columns: [
                {id: 'hostname', title: tr.member, minWidth: 160, grow: 1.5, fixed: true,
                    render: (r) => O.nameCell(r.hostname + (r.self ? ' (' + tr.thisUnitShort + ')' : ''), 'fa-server'),
                    text: (r) => r.hostname},
                {id: 'role', title: tr.role, minWidth: 120, grow: 0.8, render: (r) => roleBadge(r.role), text: (r) => r.role},
                {id: 'priority', title: tr.priority, minWidth: 70, grow: 0.4, text: (r) => String(r.priority ?? '-')},
                {id: 'sync', title: tr.configSync, minWidth: 160, grow: 1.4, priority: 1, text: (r) => r.sync},
                {id: 'sessions', title: tr.sessionSync, minWidth: 120, grow: 0.8, priority: 2, text: (r) => r.sessions},
                {id: 'version', title: tr.version, minWidth: 110, grow: 0.8, priority: 2, text: (r) => r.version || '-'},
                {id: 'uptime', title: tr.uptime, minWidth: 90, grow: 0.6, priority: 3, text: (r) => (r.uptime ? duration(r.uptime) : '-')}
            ],
            views: [{id: 'hostname', label: tr.member}],
            defaultView: 'hostname',
            label: (r) => r.hostname,
            actions: {
                remove: (rows) => L.api.sequential(rows.filter((r) => !r.self), (r) =>
                    L.api.post(API + 'remove_member/' + encodeURIComponent(r.uuid), {}))
            },
            empty: {text: tr.noMembers}
        });
        list.reload();
        const refresh = () => list.reload();
        window.setInterval(() => { if (!document.hidden) { refresh(); } }, 10000);
        return {current: () => last};
    }

    function buildForm(root) {
        const O = OSP.Objects;
        const node = el('div', {id: 'ha_settings'});
        root.appendChild(node);
        const clustered = (v) => v.mode !== 'standalone';
        const form = new OSP.Form(node, {
            modelKey: 'general',
            getUrl: API + 'get/',
            setUrl: API + 'set/',
            uuid: 'general',
            title: tr.settings,
            sections: [
                {
                    id: 'cluster', title: tr.clusterSettings, fields: [
                        {id: 'mode', type: 'toggle', label: tr.mode, help: tr.modeHelp},
                        {id: 'group_name', type: 'text', label: tr.groupName, maxlength: 32, help: tr.groupNameHelp, visibleWhen: clustered},
                        {id: 'group_id', type: 'number', label: tr.groupId, help: tr.groupIdHelp, visibleWhen: clustered},
                        {id: 'password', type: 'text', inputType: 'password', label: tr.password, maxlength: 128,
                            hint: tr.passwordHint,
                            help: tr.passwordHelp, visibleWhen: clustered},
                        {id: 'priority', type: 'number', label: tr.devicePriority, help: tr.priorityHelp, visibleWhen: clustered},
                        {id: 'override', type: 'switch', label: tr.override, help: tr.overrideHelp, visibleWhen: clustered},
                        {id: 'mgmt_interface', type: 'select', label: tr.mgmtInterface, help: tr.mgmtHelp, visibleWhen: clustered}
                    ]
                },
                {
                    id: 'heartbeat', title: tr.heartbeat, description: tr.heartbeatHelp, fields: [
                        {id: 'hb_ports', type: 'listbox', multiple: true, separator: ',', size: 4, label: tr.hbPorts, help: tr.hbPortsHelp, visibleWhen: clustered},
                        {id: 'hb_bundle', type: 'select', label: tr.hbBundle, help: tr.hbBundleHelp, visibleWhen: clustered}
                    ]
                },
                {
                    id: 'failover', title: tr.failoverSection, fields: [
                        {id: 'monitored', type: 'listbox', multiple: true, separator: ',', size: 5, label: tr.monitored, help: tr.monitoredHelp, visibleWhen: clustered},
                        {id: 'linkmon_targets', type: 'multitext', separator: ',', label: tr.linkmonTargets, help: tr.linkmonHelp,
                            hint: '192.0.2.1', ip: 'address', addLabel: tr.addTarget, visibleWhen: clustered},
                        {id: 'linkmon_threshold', type: 'number', label: tr.linkmonThreshold, help: tr.linkmonThresholdHelp,
                            visibleWhen: (v) => clustered(v) && (v.linkmon_targets || []).length > 0},
                        {id: 'linkmon_flip', type: 'number', label: tr.linkmonFlip, help: tr.linkmonFlipHelp,
                            visibleWhen: (v) => clustered(v) && (v.linkmon_targets || []).length > 0},
                        {id: 'session_sync', type: 'switch', label: tr.sessionSync, help: tr.sessionSyncHelp, visibleWhen: clustered}
                    ]
                }
            ],
            passthrough: [],
            returnUrl: PAGE,
            beforeSave: (record) => {
                delete record.password_set;
                return record;
            },
            onSaved: (data) => {
                OSP.AutoApply.flash('ospolicy.flash.ha', data);
                window.location.reload();
            },
            onCancel: () => { window.location.reload(); },
            aside: (frm, asideNode) => O.infoAside(frm, asideNode, {
                apiUrl: () => API + 'set/general',
                blocks: [
                    el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: tr.howTitle}),
                        el('p', {class: 'ospl-muted', text: tr.howText}),
                        el('p', {class: 'ospl-muted', text: tr.manageText})
                    ])
                ],
                links: [
                    {href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: tr.interfaces}
                ]
            })
        });
        form.load();
        return form;
    }

    OSP.Ha = {
        start: function (strings) {
            tr = strings;
            const root = document.getElementById('ha_page');
            OSP.AutoApply.attach('#ha_page', {retryUrl: API + 'resync', flashKey: 'ospolicy.flash.ha'});
            buildStatus(root);
            buildForm(root);
        }
    };
})(window, jQuery);
