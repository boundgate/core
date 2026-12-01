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
 * Security Profiles: Overview page. Profile types with their compatibility per inspection mode (from the
 * server matrix), the number of profiles and the state of the engine components.
 *
 *   PolicySecurityOverview.init({modes: '#node', list: '#node', components: '#node', strings: {...}})
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const PS = window.PolicySecurity;
    const u = OSP.util;
    const el = u.el;
    const icon = u.icon;

    const TYPE_ICONS = {
        antivirus: 'fa-bug',
        webfilter: 'fa-globe',
        dnsfilter: 'fa-filter',
        appcontrol: 'fa-th-large',
        ips: 'fa-shield',
        ssl: 'fa-lock'
    };
    const STATE_ICONS = {allowed: 'fa-check', limited: 'fa-adjust', hidden: 'fa-minus'};

    function init(cfg) {
        const s = cfg.strings;
        const stateLabels = {allowed: s.allowed, limited: s.limited, hidden: s.hidden};

        /* t: resolved matrix cell {state, reason, available, unavailable_reason, planned} */
        function badge(t) {
            const missing = t.state !== 'hidden' && !t.available;
            const cls = missing ? (t.planned ? 'planned' : 'unavailable') : t.state;
            const label = missing ? (t.planned ? s.planned : s.notInstalled) : stateLabels[t.state];
            const iconCls = missing ? (t.planned ? 'fa-clock-o' : 'fa-exclamation-triangle') : STATE_ICONS[t.state];
            return el('span', {
                class: ['pls-state', 'pls-state--' + cls],
                title: (missing ? t.unavailable_reason : t.reason) || label
            }, [icon(iconCls), el('span', {text: label})]);
        }

        function modeCard(mode, title, note, matrix, resolved) {
            const items = Object.keys(matrix.types).map(function (type) {
                const t = resolved.types[type];
                return el('li', {class: ['pls-mode-item', 'pls-mode-item--' + t.state]}, [
                    icon(TYPE_ICONS[type] || 'fa-circle-o'),
                    el('span', {class: 'pls-mode-item-label', text: t.label}),
                    badge(t),
                    t.state !== 'hidden' && t.reason ? el('div', {class: 'pls-mode-item-reason', text: t.reason}) : null
                ]);
            });
            return el('section', {class: 'pls-mode', 'aria-label': title}, [
                el('header', {class: 'pls-mode-head'}, [
                    el('h2', {class: 'pls-mode-title', text: title}),
                    el('p', {class: 'pls-mode-note', text: note})
                ]),
                el('ul', {class: 'pls-mode-list'}, items),
                mode === 'proxy' ? el('p', {class: 'pls-mode-foot'}, [icon('fa-info-circle'), el('span', {text: matrix.notes.proxy_nonweb})]) : null
            ]);
        }

        function denyCard(matrix) {
            return el('section', {class: 'pls-mode pls-mode--deny', 'aria-label': s.denyTitle}, [
                el('header', {class: 'pls-mode-head'}, [
                    el('h2', {class: 'pls-mode-title'}, [el('span', {class: 'pls-deny-dot'}), el('span', {text: s.denyTitle})]),
                    el('p', {class: 'pls-mode-note', text: matrix.notes.deny})
                ])
            ]);
        }

        function components(matrix) {
            const usedBy = {};
            Object.keys(matrix.types).forEach(function (type) {
                const t = matrix.types[type];
                ['flow', 'proxy'].forEach(function (mode) {
                    const lists = [t.modes[mode].requires || []];
                    Object.keys(t.variants || {}).forEach((v) => lists.push(t.variants[v][mode].requires || []));
                    lists.forEach(function (req) {
                        req.forEach(function (c) {
                            usedBy[c] = usedBy[c] || [];
                            if (usedBy[c].indexOf(t.label) === -1) {
                                usedBy[c].push(t.label);
                            }
                        });
                    });
                });
            });
            const rows = Object.keys(matrix.engines).map(function (id) {
                const c = matrix.engines[id];
                const status = c.planned ?
                    el('span', {class: 'pls-comp pls-comp--planned'}, [icon('fa-clock-o'), el('span', {text: c.reason})]) : c.available ?
                    el('span', {class: 'pls-comp pls-comp--ok'}, [icon('fa-check-circle'), el('span', {text: c.running === false ? s.installedStopped : s.installed})]) :
                    el('span', {class: 'pls-comp pls-comp--missing'}, [icon('fa-exclamation-triangle'), el('span', {text: c.reason})]);
                return el('tr', {}, [
                    el('td', {class: 'pls-comp-name', text: c.label}),
                    el('td', {}, status),
                    el('td', {class: 'pls-comp-used', text: (usedBy[id] || []).join(', ')}),
                    el('td', {class: 'pls-comp-mem', text: c.memory ? Math.round(c.memory / 1048576) + ' MB' : ''})
                ]);
            });
            return el('table', {class: 'table pls-components-table'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: s.component}), el('th', {text: s.status}), el('th', {text: s.usedBy}), el('th', {text: s.memory})
                ])),
                el('tbody', {}, rows)
            ]);
        }

        Promise.all([PS.matrix(), PS.options('flow', 'accept'), PS.options('proxy', 'accept')]).then(function (res) {
            const matrix = res[0];
            const flow = res[1];
            const proxy = res[2];

            u.append(u.clear(document.querySelector(cfg.modes)), [
                modeCard('flow', s.flowTitle, matrix.notes.flow, matrix, flow),
                modeCard('proxy', s.proxyTitle, matrix.notes.proxy, matrix, proxy),
                denyCard(matrix)
            ]);
            u.append(u.clear(document.querySelector(cfg.components)), components(matrix));

            const rows = Object.keys(matrix.types).map(function (type) {
                const seen = {};
                [flow, proxy].forEach(function (o) {
                    ((o.types[type] && o.types[type].profiles) || []).forEach((p) => { seen[p.uuid] = true; });
                });
                const f = flow.types[type];
                const p = proxy.types[type];
                const installed = f.installed || p.installed;
                const usable = (f.state !== 'hidden' && f.available) || (p.state !== 'hidden' && p.available);
                const missing = [f, p].filter((x) => x.state !== 'hidden' && !x.available).map((x) => x.unavailable_reason);
                return {
                    uuid: type,
                    name: matrix.types[type].label,
                    page: matrix.types[type].page,
                    count: installed ? Object.keys(seen).length : null,
                    flow: f,
                    proxy: p,
                    usable: usable,
                    planned: f.planned && p.planned,
                    statusText: usable ? (missing.length ? missing[0] : s.ready) : (missing[0] || s.notInstalled)
                };
            });

            const list = new OSP.List(cfg.list, {
                id: 'policy_security_types',
                load: () => Promise.resolve(rows),
                primaryColumn: 'name',
                selectionToolbar: false,
                responsive: true,
                statusBar: true,
                isDisabled: () => false,
                actions: {edit: (row) => { if (row.page) { window.location.href = row.page; } }},
                columns: [
                    {id: 'name', title: s.profileType, fixed: true, priority: 0, minWidth: 200, grow: 2,
                        text: (r) => r.name,
                        /* no link while the profile page is not installed (page '') */
                        render: (r) => el(r.page ? 'a' : 'span', r.page ? {class: 'pls-type-link', href: r.page} : {class: 'pls-type-link'}, [
                            icon(TYPE_ICONS[r.uuid] || 'fa-circle-o'), el('span', {text: r.name})])},
                    {id: 'count', title: s.profiles, minWidth: 90, grow: 0.6, priority: 3,
                        text: (r) => (r.count === null ? '' : String(r.count))},
                    {id: 'flow', title: s.flowTitle, minWidth: 150, grow: 1, priority: 1,
                        text: (r) => stateLabels[r.flow.state],
                        render: (r) => badge(r.flow)},
                    {id: 'proxy', title: s.proxyTitle, minWidth: 150, grow: 1, priority: 1,
                        text: (r) => stateLabels[r.proxy.state],
                        render: (r) => badge(r.proxy)},
                    {id: 'status', title: s.status, minWidth: 220, grow: 2.4, priority: 2,
                        text: (r) => r.statusText,
                        render: (r) => el('span', {class: ['pls-status', r.usable ? 'pls-status--ok' : (r.planned ? 'pls-status--planned' : 'pls-status--missing')], title: r.statusText}, [
                            icon(r.usable ? 'fa-check-circle' : (r.planned ? 'fa-clock-o' : 'fa-exclamation-triangle')), el('span', {text: r.statusText})])}
                ],
                empty: {text: s.noTypes}
            });
            list.reload();
        }).catch(function (err) {
            u.append(u.clear(document.querySelector(cfg.modes)),
                el('div', {class: 'alert alert-danger', role: 'alert', text: s.loadFailed + ' ' + (err && err.message ? err.message : '')}));
        });
    }

    window.PolicySecurityOverview = {init: init};
})(window);
