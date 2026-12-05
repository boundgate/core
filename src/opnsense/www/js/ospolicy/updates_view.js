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
 * System > Firmware & Updates: Overview tab (firmware card, security & data summary, items that need attention),
 * Updates tab (summary tiles, item list grouped by category, "Updates" side panel with "Update all now", details
 * slide-out per item), the Firmware / Plugins / Packages tabs (firmware_view.js) and the Update Settings tab
 * (global schedule, notifications, the keys and providers of the sources, firmware mirror / release type).
 * Every value from the server is inserted as text; stored keys are never sent to the browser.
 *
 *   OSPolicyUpdates.init({strings: {...}});
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const u = OSP.util;
    const el = u.el;
    const icon = u.icon;
    const API = '/api/policy_updates/';

    let s = {};
    let list = null;
    let data = {rows: [], summary: {}, schedule: {}, categories: {}};
    let filter = 'all';
    let polling = null;
    let lastProgress = null;
    let detail = null;
    let firstLoad = null;

    /* ---------------------------------------------------------------------------------- helpers */

    function fmt(template, ...values) {
        let out = String(template);
        values.forEach((v) => { out = out.replace('%s', String(v)); });
        return out;
    }

    function pad(n) {
        return n < 10 ? '0' + n : String(n);
    }

    function fmtTime(ts) {
        if (!ts) {
            return '';
        }
        const d = new Date(ts * 1000);
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    function fmtRel(ts) {
        if (!ts) {
            return '';
        }
        const diff = Math.round((Date.now() / 1000) - ts);
        const abs = Math.abs(diff);
        let text;
        if (abs < 90) {
            text = s.relNow;
            return text;
        } else if (abs < 5400) {
            text = fmt(s.relMin, Math.round(abs / 60));
        } else if (abs < 172800) {
            text = fmt(s.relHours, Math.round(abs / 3600));
        } else {
            text = fmt(s.relDays, Math.round(abs / 86400));
        }
        return diff >= 0 ? fmt(s.relAgo, text) : fmt(s.relIn, text);
    }

    function fmtNum(n) {
        return n === null || n === undefined ? '' : Number(n).toLocaleString();
    }

    function fmtSize(b) {
        if (b === null || b === undefined || b === '') {
            return '';
        }
        const units = ['B', 'KB', 'MB', 'GB'];
        let v = Number(b);
        let i = 0;
        while (v >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return (i === 0 ? v : v.toFixed(v >= 100 ? 0 : 1)) + ' ' + units[i];
    }

    function timeCell(ts) {
        return ts ? el('span', {class: 'opu-time', title: fmtRel(ts), text: fmtTime(ts)}) : el('span', {class: 'opu-muted', text: '—'});
    }

    function api(method, path, body) {
        return new Promise((resolve, reject) => {
            const done = (res) => resolve(res || {});
            const opts = {
                url: API + path,
                type: method,
                dataType: 'json',
                contentType: 'application/json',
                success: done,
                error: (xhr) => reject(new Error((xhr && xhr.status ? xhr.status + ' ' : '') + (xhr && xhr.statusText ? xhr.statusText : 'request failed')))
            };
            if (method === 'POST') {
                opts.data = JSON.stringify(body || {});
            }
            $.ajax(opts);
        });
    }

    const STATES = {
        ok: {icon: 'fa-check-circle', cls: 'ok'},
        outdated: {icon: 'fa-clock-o', cls: 'warn'},
        warning: {icon: 'fa-exclamation-triangle', cls: 'warn'},
        failed: {icon: 'fa-times-circle', cls: 'bad'},
        disabled: {icon: 'fa-minus-circle', cls: 'off'},
        not_installed: {icon: 'fa-ban', cls: 'off'},
        info: {icon: 'fa-info-circle', cls: 'info'},
        valid: {icon: 'fa-check-circle', cls: 'ok'},
        expiring: {icon: 'fa-exclamation-triangle', cls: 'warn'},
        expired: {icon: 'fa-times-circle', cls: 'bad'},
        running: {icon: 'fa-refresh fa-spin', cls: 'run'},
        queued: {icon: 'fa-hourglass-half', cls: 'run'}
    };

    function stateLabel(row) {
        if (row.activity === 'running') {
            return s.stRunning;
        }
        if (row.activity === 'queued') {
            return s.stQueued;
        }
        if (['valid', 'expiring', 'expired'].indexOf(row.state) !== -1) {
            const day = row.expires ? new Date(row.expires * 1000).toISOString().slice(0, 10) : '';
            return fmt(s['st_' + row.state], day);
        }
        if (row.state === 'warning' && row.warning) {
            return row.category === 'system' && row.id === 'firmware' ? s.stUpdatesAvailable : s.stWarning;
        }
        return s['st_' + row.state] || row.state;
    }

    function stateChip(row) {
        const key = row.activity || row.state;
        const st = STATES[key] || STATES.info;
        const title = row.error || row.warning || row.note || '';
        return el('span', {class: ['opu-chip', 'opu-chip--' + st.cls], title: title || undefined}, [
            icon(st.icon), el('span', {text: stateLabel(row)})
        ]);
    }

    function catIcon(cat) {
        return {security: 'fa-shield', network: 'fa-globe', objects: 'fa-cubes', system: 'fa-server'}[cat] || 'fa-circle-o';
    }

    const ITEM_ICONS = {av: 'fa-bug', malware: 'fa-bug', ips: 'fa-shield', webcat: 'fa-filter', dnsfilter: 'fa-filter', geoip: 'fa-globe',
        ipinfo: 'fa-info-circle', geocity: 'fa-map-marker', isdb: 'fa-cloud', asn: 'fa-sitemap', hosts: 'fa-server', bogons: 'fa-ban',
        firmware: 'fa-microchip', webgui_cert: 'fa-certificate', inspection_ca: 'fa-certificate', acme: 'fa-lock'};

    function itemIcon(row) {
        if (ITEM_ICONS[row.id]) {
            return ITEM_ICONS[row.id];
        }
        return row.id.indexOf('feed_') === 0 ? 'fa-ban' : (row.id.indexOf('alias_') === 0 ? 'fa-list' : catIcon(row.category));
    }

    /* ---------------------------------------------------------------------------------- tiles */

    function tile(iconCls, label, value, sub, cls, onClick) {
        const node = el(onClick ? 'button' : 'div', {
            type: onClick ? 'button' : undefined,
            class: ['opu-tile', cls ? 'opu-tile--' + cls : ''],
            on: onClick ? {click: onClick} : undefined
        }, [
            el('span', {class: 'opu-tile-icon'}, icon(iconCls)),
            el('span', {class: 'opu-tile-body'}, [
                el('span', {class: 'opu-tile-label', text: label}),
                el('span', {class: 'opu-tile-value', text: value}),
                sub ? el('span', {class: 'opu-tile-sub', text: sub}) : null
            ])
        ]);
        return node;
    }

    function paintTiles() {
        const sm = data.summary || {};
        const sec = sm.security || {ok: 0, total: 0};
        const dat = sm.data || {ok: 0, total: 0};
        const tiles = [
            tile('fa-shield', s.tileSecurity, sec.ok + ' / ' + sec.total, sec.ok === sec.total ? s.allCurrent : fmt(s.attentionCount, sec.total - sec.ok),
                sec.ok === sec.total ? 'ok' : 'warn', () => setFilter('all', 'security')),
            tile('fa-database', s.tileData, dat.ok + ' / ' + dat.total, dat.ok === dat.total ? s.allCurrent : fmt(s.attentionCount, dat.total - dat.ok),
                dat.ok === dat.total ? 'ok' : 'warn', () => setFilter('all', 'network')),
            tile(sm.problems ? 'fa-exclamation-triangle' : 'fa-check', s.tileProblems, String(sm.problems || 0),
                sm.problems ? s.showProblems : s.noProblems, sm.problems ? (sm.failed ? 'bad' : 'warn') : 'ok',
                sm.problems ? () => setFilter('problems') : null),
            tile('fa-history', s.tileLastFull, sm.last_full ? fmtTime(sm.last_full) : s.never,
                sm.next ? fmt(s.nextUpdate, fmtTime(sm.next)) : s.noSchedule, '')
        ];
        u.append(u.clear(document.getElementById('opu_tiles')), tiles);
    }

    /* ---------------------------------------------------------------------------------- side panel */

    function paintSide(progress) {
        const sm = data.summary || {};
        const sched = data.schedule || {};
        const box = u.clear(document.getElementById('opu_side'));
        const running = progress ? progress.running : sm.running;
        const nextText = !sched.enabled ? s.schedOff : (sm.next ? fmtTime(sm.next) : '—');

        const updateAll = el('button', {type: 'button', class: 'btn btn-default opu-update-all', disabled: !!running,
            on: {click: () => run('all')}}, [icon(running ? 'fa-refresh fa-spin' : 'fa-refresh'), el('span', {text: s.updateAll})]);
        const caret = el('button', {type: 'button', class: 'btn btn-default opu-update-more', title: s.more, 'aria-label': s.more,
            'aria-haspopup': 'true', on: {click: () => moreMenu(caret)}}, el('span', {class: 'caret'}));

        const blocks = [
            el('div', {class: 'opu-side-title', text: s.sideUpdates}),
            el('div', {class: 'opu-side-next'}, [el('span', {text: s.nextLabel + ' '}), el('strong', {text: nextText})]),
            el('div', {class: 'btn-group opu-side-actions'}, [updateAll, caret])
        ];
        if (progress && progress.running) {
            const batch = progress.batch || {};
            const total = (batch.ids || []).length;
            const done = (batch.done || []).length;
            const cur = progress.current ? (data.rows.find((r) => r.id === progress.current.id) || {name: progress.current.id}).name : '';
            blocks.push(el('div', {class: 'opu-progress', role: 'status', 'aria-live': 'polite'}, [
                el('div', {class: 'opu-progress-text'}, [icon('fa-refresh fa-spin'), el('span', {text: cur ? fmt(s.updatingItem, cur) : s.starting})]),
                total > 1 ? el('div', {class: 'opu-progress-bar'}, el('span', {style: {width: Math.round(100 * done / total) + '%'}})) : null,
                total > 1 ? el('div', {class: 'opu-progress-count', text: fmt(s.doneOf, done, total)}) : null,
                progress.current && progress.current.started ? el('div', {class: 'opu-muted', text: fmt(s.runningFor, fmtRel(progress.current.started))}) : null
            ]));
        } else if (sm.batch && sm.batch.finished && (Date.now() / 1000 - sm.batch.finished) < 600) {
            const failed = data.rows.filter((r) => (sm.batch.ids || []).includes(r.id) && r.state === 'failed').length;
            blocks.push(el('div', {class: ['opu-progress', failed ? 'opu-progress--bad' : 'opu-progress--ok']}, [
                icon(failed ? 'fa-exclamation-triangle' : 'fa-check'),
                el('span', {text: failed ? fmt(s.batchFailed, failed) : s.batchOk})
            ]));
        }
        blocks.push(el('div', {class: 'opu-side-title', text: s.sideSchedule}));
        blocks.push(el('div', {class: 'opu-side-line', text: scheduleText(sched)}));
        blocks.push(el('a', {class: 'opu-side-link', href: '#settings'},
            [icon('fa-cog'), el('span', {text: s.changeSchedule})]));
        blocks.push(el('div', {class: 'opu-side-title', text: s.sideProxy}));
        blocks.push(el('div', {class: 'opu-side-line opu-muted', text: data.proxy && data.proxy.configured ? fmt(s.proxyOn, data.proxy.value) : s.proxyOff}));
        blocks.push(el('div', {class: 'opu-side-title', text: s.sideRelated}));
        [['#firmware', 'fa-microchip', s.linkFirmware], ['#settings-geoip', 'fa-globe', s.linkGeoip],
            ['/ui/policy_threat/feeds', 'fa-ban', s.linkFeeds], ['/ui/firewall/alias', 'fa-list', s.linkAliases],
            ['/ui/policy_security/overview', 'fa-shield', s.linkProfiles]].forEach(([href, ic, label]) => {
            blocks.push(el('a', {class: 'opu-side-link', href: href}, [icon(ic), el('span', {text: label})]));
        });
        u.append(box, blocks);
    }

    function scheduleText(sched) {
        if (!sched.enabled) {
            return s.schedOff;
        }
        const time = pad(Number(sched.hour)) + ':' + pad(Number(sched.minute));
        switch (sched.mode) {
            case 'every':
                return fmt(s.schedEvery, sched.every_hours);
            case 'daily':
                return fmt(s.schedDaily, time);
            case 'weekly':
                return fmt(s.schedWeekly, s.weekdays[Number(sched.weekday)] || '', time);
            default:
                return s.schedAuto;
        }
    }

    function moreMenu(anchor) {
        closeMenus();
        const menu = el('div', {class: 'opu-menu', role: 'menu'}, [
            el('button', {type: 'button', class: 'opu-menu-item', role: 'menuitem', on: {click: () => { closeMenus(); run('all'); }}},
                [icon('fa-refresh'), el('span', {text: s.updateAll})]),
            el('button', {type: 'button', class: 'opu-menu-item', role: 'menuitem', on: {click: () => {
                closeMenus();
                run(data.rows.filter((r) => r.state === 'failed' || r.state === 'outdated').filter((r) => r.updatable).map((r) => r.id).join(','));
            }}}, [icon('fa-repeat'), el('span', {text: s.retryProblems})]),
            el('button', {type: 'button', class: 'opu-menu-item', role: 'menuitem', on: {click: () => { closeMenus(); run('firmware'); }}},
                [icon('fa-microchip'), el('span', {text: s.checkFirmware})])
        ]);
        anchor.parentNode.appendChild(menu);
        anchor.setAttribute('aria-expanded', 'true');
        menu.querySelector('button').focus();
        window.setTimeout(() => document.addEventListener('click', closeMenus, {once: true}), 0);
    }

    function closeMenus() {
        document.querySelectorAll('.opu-menu').forEach((m) => m.remove());
        document.querySelectorAll('[aria-expanded="true"].opu-update-more').forEach((b) => b.setAttribute('aria-expanded', 'false'));
    }

    /* ---------------------------------------------------------------------------------- list */

    function filteredRows() {
        let rows = data.rows.slice();
        if (filter === 'problems') {
            rows = rows.filter((r) => ['failed', 'outdated', 'warning'].includes(r.state));
        } else if (filter === 'active') {
            rows = rows.filter((r) => r.installed && r.enabled);
        }
        return rows;
    }

    function setFilter(value, category) {
        filter = value;
        document.querySelectorAll('.opu-pill[data-filter]').forEach((p) => {
            const on = p.dataset.filter === value;
            p.classList.toggle('is-active', on);
            p.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        if (list) {
            list.reload().then(() => {
                if (category) {
                    const node = document.querySelector('.opu-list .tabulator-group[data-key="' + category + '"], .opu-list .tabulator-group');
                    const target = Array.from(document.querySelectorAll('.opu-list .tabulator-group'))
                        .find((g) => g.textContent.indexOf(data.categories[category] || '\u0000') !== -1) || node;
                    if (target) {
                        target.scrollIntoView({block: 'start', behavior: 'smooth'});
                    }
                }
            });
        }
    }

    function sourceCell(row) {
        const src = row.source || {};
        const parts = [];
        if (src.name) {
            parts.push(src.home ? el('a', {href: src.home, target: '_blank', rel: 'noopener noreferrer', text: src.name}) : el('span', {text: src.name}));
        }
        if (src.licence) {
            parts.push(el('span', {class: 'opu-licence'}, [
                src.licence_url ? el('a', {href: src.licence_url, target: '_blank', rel: 'noopener noreferrer', text: s.terms}) : el('span', {class: 'opu-muted', text: s.terms}),
                src.commercial === 'no' ? el('span', {class: 'opu-chip opu-chip--warn opu-chip--sm', text: s.nonCommercial}) : null
            ]));
        }
        const title = [src.name, src.licence, src.url].filter(Boolean).join('\n');
        return el('span', {class: 'opu-source', title: title || undefined}, parts);
    }

    function nameCell(row) {
        return el('span', {class: ['opu-name', row.installed && row.enabled ? '' : 'opu-name--muted'], title: row.description || undefined}, [
            icon(itemIcon(row) + ' opu-name-icon'),
            el('span', {class: 'opu-name-text', text: row.name})
        ]);
    }

    function scheduleCell(row) {
        const sc = row.schedule || {};
        if (!row.installed) {
            return el('span', {class: 'opu-muted', text: '—'});
        }
        let label = sc.label || '';
        if (sc.kind === 'scheduler' && sc.auto === false) {
            label = s.manualOnly;
        }
        return el('span', {class: ['opu-sched', sc.kind === 'stock' ? 'opu-sched--stock' : ''], title: label}, [
            sc.kind === 'scheduler' ? icon(sc.auto ? 'fa-clock-o' : 'fa-hand-paper-o') : (sc.kind === 'stock' ? icon('fa-cogs') : null),
            el('span', {text: label})
        ]);
    }

    function entriesText(row) {
        return row.entries === null || row.entries === undefined ? '' : fmtNum(row.entries);
    }

    function buildList() {
        const columns = [
            {id: 'name', title: s.colName, fixed: true, priority: 0, minWidth: 200, grow: 2.2, fitMax: 22,
                text: (r) => r.name, render: nameCell},
            {id: 'status', title: s.colStatus, priority: 0, minWidth: 130, grow: 0.9,
                text: (r) => stateLabel(r), render: stateChip},
            {id: 'version', title: s.colVersion, priority: 5, minWidth: 120, grow: 1,
                text: (r) => String(r.version || '')},
            {id: 'content_date', title: s.colContent, priority: 6, minWidth: 135, grow: 0.8,
                text: (r) => fmtTime(r.content_date), render: (r) => timeCell(r.content_date)},
            {id: 'entries', title: s.colEntries, priority: 4, minWidth: 95, grow: 0.6, align: 'right',
                text: entriesText},
            {id: 'last_check', title: s.colChecked, priority: 5, minWidth: 135, grow: 0.8, visible: false,
                text: (r) => fmtTime(r.last_check), render: (r) => timeCell(r.last_check)},
            {id: 'last_success', title: s.colUpdated, priority: 2, minWidth: 135, grow: 0.8,
                text: (r) => fmtTime(r.last_success), render: (r) => timeCell(r.last_success)},
            {id: 'next', title: s.colNext, priority: 3, minWidth: 135, grow: 0.8,
                text: (r) => fmtTime(r.next), render: (r) => timeCell(r.next)},
            {id: 'schedule', title: s.colSchedule, priority: 6, minWidth: 150, grow: 1.2,
                text: (r) => (r.schedule && r.schedule.label) || '', render: scheduleCell},
            {id: 'source', title: s.colSource, priority: 7, minWidth: 160, grow: 1.3,
                text: (r) => [r.source && r.source.name, r.source && r.source.licence].filter(Boolean).join(' '), render: sourceCell},
            {id: 'size', title: s.colSize, priority: 8, minWidth: 80, grow: 0.5, align: 'right', visible: false,
                text: (r) => fmtSize(r.size)}
        ];
        list = new OSP.List('#opu_list', {
            id: 'policy_updates',
            load: () => Promise.resolve(filteredRows()),
            columns: columns,
            views: [
                {id: 'category', label: s.viewCategory, icon: 'fa-th-list', groupBy: (r) => r.category,
                    groupLabel: (key, rows) => (data.categories[key] || key)},
                {id: 'flat', label: s.viewAll, icon: 'fa-list'}
            ],
            defaultView: 'category',
            primaryColumn: 'name',
            selectionToolbar: false,
            responsive: true,
            statusBar: true,
            groupCountBadge: true,
            isDisabled: () => false,
            label: (r) => r.name,
            leftTools: [
                {icon: 'fa-refresh', label: s.updateNow, title: s.updateNowHelp, onClick: (l) => {
                    const picked = l.selected();
                    const sel = picked.filter((r) => r.updatable && r.installed);
                    if (!sel.length) {
                        notify(picked.length ? s.notUpdatable : s.selectFirst, 'info');
                        return;
                    }
                    run(sel.map((r) => r.id).join(','));
                }},
                {icon: 'fa-info-circle', label: s.details, title: s.details, onClick: (l) => {
                    const sel = l.selected();
                    if (sel.length) {
                        openDetails(sel[0].id);
                    } else {
                        notify(s.selectFirst, 'info');
                    }
                }}
            ],
            actions: {edit: (row) => openDetails(row.id)},
            menuExtra: (row, rows) => {
                const target = rows && rows.length ? rows : [row];
                const items = [];
                const updatable = target.filter((r) => r.updatable && r.installed);
                items.push({icon: 'fa-refresh', label: s.updateNow, disabled: !updatable.length,
                    onClick: () => run(updatable.map((r) => r.id).join(','))});
                items.push({icon: 'fa-info-circle', label: s.details, onClick: () => openDetails(row.id)});
                const sc = row.schedule || {};
                if (sc.auto_editable && row.installed) {
                    items.push({icon: sc.auto ? 'fa-toggle-off' : 'fa-toggle-on', label: sc.auto ? s.autoOff : s.autoOn,
                        onClick: () => setAuto(row, !sc.auto)});
                }
                if (row.link) {
                    items.push({icon: 'fa-external-link', label: fmt(s.openPage, row.link_label || row.link),
                        onClick: () => {
                            const hash = samePageHash(row.link);
                            if (hash !== null) {
                                showTab(hash);
                            } else {
                                window.location.href = row.link;
                            }
                        }});
                }
                return items;
            },
            empty: {text: s.noItems}
        });
    }

    function notify(text, level) {
        const node = document.getElementById('opu_notice');
        u.clear(node);
        if (!text) {
            node.hidden = true;
            return;
        }
        node.className = 'opu-notice opu-notice--' + (level || 'info');
        u.append(node, [icon(level === 'error' ? 'fa-exclamation-circle' : 'fa-info-circle'), el('span', {text: text}),
            el('button', {type: 'button', class: 'opu-notice-close', 'aria-label': s.close, on: {click: () => notify('')}}, icon('fa-times'))]);
        node.hidden = false;
    }

    /* ---------------------------------------------------------------------------------- data / actions */

    function load() {
        return api('GET', 'items/list').then((res) => {
            data = Object.assign({rows: [], summary: {}, schedule: {}, categories: {}}, res);
            data.rows = (data.rows || []).filter((r) => r && r.uuid).map(plainDiag);
            applyProgress(lastProgress);
            paintTiles();
            paintSide(lastProgress);
            paintOverview(lastProgress);
            paintSettingsSide();
            if (list) {
                return list.reload();
            }
            return null;
        }).catch((err) => notify(s.loadFailed + ' ' + err.message, 'error'));
    }

    function applyProgress(p) {
        if (!p) {
            return;
        }
        const queue = p.queue || [];
        data.rows.forEach((r) => {
            r.activity = p.current && p.current.id === r.id ? 'running' : (queue.includes(r.id) ? 'queued' : '');
        });
    }

    function run(ids) {
        if (!ids) {
            notify(s.nothingToDo, 'info');
            return;
        }
        notify('');
        api('POST', 'items/run', {ids: ids}).then((res) => {
            if (res.status !== 'ok') {
                notify(res.message || s.runFailed, 'error');
                return;
            }
            poll(true);
        }).catch((err) => notify(s.runFailed + ' ' + err.message, 'error'));
    }

    function poll(immediate) {
        if (polling) {
            window.clearTimeout(polling);
        }
        polling = window.setTimeout(() => {
            api('GET', 'items/progress').then((p) => {
                const prev = lastProgress;
                lastProgress = p;
                const changed = !prev || JSON.stringify(prev.items) !== JSON.stringify(p.items) || prev.running !== p.running;
                if (changed) {
                    /* an item finished (or the run ended): fresh status from the server */
                    load().then(() => {
                        if (detail) {
                            refreshDetails();
                        }
                    });
                } else {
                    applyProgress(p);
                    paintSide(p);
                    paintOverview(p);
                    if (list) {
                        list.reload();
                    }
                }
                if (p.running) {
                    poll(false);
                } else {
                    polling = null;
                    lastProgress = null;
                    paintSide(null);
                    paintOverview(null);
                }
            }).catch(() => poll(false));
        }, immediate ? 300 : 2000);
    }

    function setAuto(row, on) {
        api('POST', 'items/auto', {id: row.id, enabled: on ? '1' : '0'}).then((res) => {
            if (res.status !== 'ok') {
                notify(res.message || s.saveFailed, 'error');
            }
            return load().then(() => { if (detail) { refreshDetails(); } });
        }).catch((err) => notify(s.saveFailed + ' ' + err.message, 'error'));
    }

    function setItemInterval(row, seconds) {
        return api('POST', 'items/interval', {id: row.id, interval: String(seconds)}).then((res) => {
            if (res.status !== 'ok') {
                notify(res.message || s.saveFailed, 'error');
            }
            return load().then(() => { if (detail) { refreshDetails(); } });
        }).catch((err) => notify(s.saveFailed + ' ' + err.message, 'error'));
    }

    /* ---------------------------------------------------------------------------------- details */

    function kv(rows) {
        return el('dl', {class: 'opu-kv'}, rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== '').map((r) =>
            [el('dt', {text: r[0]}), el('dd', {}, r[1] instanceof Node ? r[1] : String(r[1]))]).flat());
    }

    function section(title, body) {
        return el('section', {class: 'opu-section'}, [el('h4', {class: 'opu-section-title', text: title}), body]);
    }

    function subTable(det, row) {
        const cols = det.columns || [];
        const action = det.item_action;
        const head = el('tr', {}, cols.map((c) => el('th', {text: c[1]})).concat(action ? [el('th', {class: 'opu-td-act'})] : []));
        const body = (det.rows || []).map((r) => el('tr', {class: r.status === 'failed' ? 'opu-tr--bad' : ''}, cols.map((c) => {
            const v = r[c[0]];
            let cell;
            if (['date', 'checked'].includes(c[0])) {
                cell = timeCell(v);
            } else if (c[0] === 'size') {
                cell = fmtSize(v);
            } else if (c[0] === 'entries') {
                cell = fmtNum(v);
            } else if (c[0] === 'interval') {
                cell = v ? (v >= 86400 ? fmt(s.everyDays, Math.round(v / 86400)) : fmt(s.everyHours, Math.round(v / 3600))) : '';
            } else if (c[0] === 'opt_in') {
                cell = v ? el('span', {class: 'opu-chip opu-chip--warn opu-chip--sm', text: s.optIn}) : '';
            } else if (c[0] === 'status') {
                cell = stateChip({state: v === 'pending' ? 'info' : v, activity: '', error: r.error, category: '', id: ''});
            } else if (c[0] === 'name' && (r.terms || r.licence_url)) {
                cell = el('span', {}, [el('span', {text: String(v)}), ' ',
                    el('a', {href: r.terms || r.licence_url, target: '_blank', rel: 'noopener noreferrer', class: 'opu-small', text: s.terms})]);
            } else if (c[0] === 'licence' && r.licence_url) {
                cell = el('a', {href: r.licence_url, target: '_blank', rel: 'noopener noreferrer', text: String(v || s.terms)});
            } else {
                cell = v === null || v === undefined ? '' : String(v);
            }
            return el('td', {title: c[0] === 'status' && r.error ? plain(r.error) : undefined}, cell);
        }).concat(action ? [el('td', {class: 'opu-td-act'}, r.update ? el('button', {type: 'button', class: 'btn btn-default btn-xs',
            title: s.updateSource, 'aria-label': s.updateSource,
            on: {click: () => runSource(row, r.id)}}, icon('fa-refresh')) : null)] : [])));
        return el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable'}, [el('thead', {}, head), el('tbody', {}, body)]));
    }

    function runSource(row, source) {
        api('POST', 'items/run', {ids: row.id, source: source}).then((res) => {
            if (res.status !== 'ok') {
                notify(res.message || s.runFailed, 'error');
            }
            poll(true);
        });
    }

    function scheduleBlock(row) {
        const sc = row.schedule || {};
        const nodes = [];
        if (sc.kind === 'scheduler' && row.installed) {
            const sw = el('input', {type: 'checkbox', class: 'osp-switch-input', checked: !!sc.auto,
                on: {change: () => setAuto(row, sw.checked)}});
            nodes.push(el('label', {class: 'osp-switch opu-switch'}, [sw, el('span', {class: 'osp-switch-track'}, el('span', {class: 'osp-switch-thumb'})),
                el('span', {text: s.autoUpdates})]));
        }
        const choices = sc.choices || {};
        if (Object.keys(choices).length && row.installed && (sc.kind !== 'scheduler' || sc.auto)) {
            const select = el('select', {'data-osp-dropdown': 'auto', class: 'form-control opu-select', 'aria-label': s.interval,
                on: {change: () => setItemInterval(row, Number(select.value))}});
            if (sc.kind === 'scheduler' && sc.global_allowed) {
                select.appendChild(el('option', {value: '0', text: s.useGlobal, selected: sc.interval_source === 'global'}));
            }
            Object.keys(choices).forEach((k) => select.appendChild(el('option', {value: k, text: choices[k],
                selected: sc.interval_source !== 'global' && Number(k) === Number(sc.interval)})));
            nodes.push(el('div', {class: 'opu-field'}, [el('label', {text: s.interval}), select,
                sc.interval_source === 'module' ? el('div', {class: 'opu-help', text: fmt(s.moduleSetting, row.link_label || '')}) : null]));
        }
        nodes.push(kv([
            [s.colSchedule, sc.label],
            [s.colNext, row.next ? fmtTime(row.next) + ' (' + fmtRel(row.next) + ')' : null],
            [s.scheduledBy, {scheduler: s.byUpdates, stock: s.byStock, manual: s.byManual, none: s.byNone}[sc.kind] || '']
        ]));
        return el('div', {}, nodes);
    }

    function historyBlock(history) {
        if (!history || !history.length) {
            return el('div', {class: 'opu-muted', text: s.noHistory});
        }
        return el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable'}, [
            el('thead', {}, el('tr', {}, [s.colTime, s.colResult, s.colTrigger, s.colDuration, s.colMessage].map((t) => el('th', {text: t})))),
            el('tbody', {}, history.map((h) => el('tr', {class: h.ok ? '' : 'opu-tr--bad'}, [
                el('td', {}, timeCell(h.time)),
                el('td', {}, stateChip({state: h.ok ? (h.skipped ? 'info' : 'ok') : 'failed', activity: '', category: '', id: ''})),
                el('td', {text: {manual: s.trManual, scheduled: s.trScheduled, all: s.trAll}[h.trigger] || h.trigger}),
                el('td', {text: h.duration !== undefined ? h.duration + ' s' : ''}),
                el('td', {class: 'opu-msg', text: h.message || ''})
            ])))
        ]));
    }

    /**
     * plain-language cause of a failed download (Diagnose.php): one alert per source with the links to the
     * setting, the original text in a "Technical details" expander. Also used by the Firmware tab.
     * @param {object} d diagnosis {summary, items: [{source, message, link, link_label, profile_link, profile_label}], details}
     * @param {object} labels optional {details}
     */
    /* the GUI's JSON filter escapes markup characters; these texts are shown as text only */
    function plain(text) {
        return new DOMParser().parseFromString(String(text || ''), 'text/html').documentElement.textContent;
    }

    /** every text of a row (names, sources, sub tables, explained errors) decoded once for display as text */
    function deepPlain(value) {
        if (typeof value === 'string') {
            return value.indexOf('&') === -1 ? value : plain(value);
        }
        if (Array.isArray(value)) {
            return value.map(deepPlain);
        }
        if (value && typeof value === 'object') {
            Object.keys(value).forEach((k) => { value[k] = deepPlain(value[k]); });
        }
        return value;
    }

    function plainDiag(row) {
        return row ? deepPlain(row) : row;
    }

    function diagnosisNodes(d, labels) {
        const l = Object.assign({details: s.diagDetails || 'Technical details'}, labels || {});
        const multi = (d.items || []).length > 1;
        const alerts = (d.items || []).map((it) => {
            const links = [];
            if (it.link) {
                links.push(el('a', {href: it.link, class: 'opu-diag-link'}, [icon('fa-arrow-right'), el('span', {text: it.link_label || it.link})]));
            }
            if (it.profile_link) {
                links.push(el('a', {href: it.profile_link, class: 'opu-diag-link'}, [icon('fa-globe'), el('span', {text: it.profile_label || it.profile_link})]));
            }
            return el('div', {class: 'opu-alert opu-alert--bad opu-diag', role: 'alert'}, [
                icon(it.kind === 'geo' ? 'fa-globe' : (it.kind === 'blocked' ? 'fa-ban' : 'fa-times-circle')),
                el('div', {class: 'opu-diag-body'}, [
                    multi && it.source ? el('strong', {class: 'opu-diag-source', text: it.source}) : null,
                    el('span', {text: it.message}),
                    links.length ? el('div', {class: 'opu-diag-links'}, links) : null
                ])
            ]);
        });
        const raw = el('details', {class: 'opu-diag-details'}, [el('summary', {text: l.details}),
            el('pre', {class: 'opu-diag-pre', text: String(d.details || '').replace(/;\s+(?=[a-z0-9][a-z0-9_.-]{1,47}: )/g, '\n')})]);
        return el('div', {class: 'opu-diag-wrap'}, alerts.concat([raw]));
    }

    function detailsBody(res) {
        const row = res.row;
        const src = row.source || {};
        const nodes = [];
        const head = el('div', {class: 'opu-detail-head'}, [stateChip(row),
            row.description ? el('p', {class: 'opu-detail-desc', text: row.description}) : null]);
        nodes.push(head);
        if (row.error && row.diagnosis) {
            nodes.push(diagnosisNodes(row.diagnosis));
        } else if (row.error) {
            nodes.push(el('div', {class: 'opu-alert opu-alert--bad', role: 'alert'}, [icon('fa-times-circle'), el('span', {text: row.error})]));
        } else if (row.warning) {
            nodes.push(el('div', {class: 'opu-alert opu-alert--warn'}, [icon('fa-exclamation-triangle'), el('span', {text: row.warning})]));
        }
        if (row.note && row.state !== 'ok') {
            nodes.push(el('div', {class: 'opu-alert opu-alert--info'}, [icon('fa-info-circle'), el('span', {text: row.note})]));
        }
        const extras = (row.extra || []).map((x) => [x[0], typeof x[1] === 'number' ? fmtNum(x[1]) : x[1]]);
        nodes.push(section(s.secStatus, kv([
            [s.colVersion, row.version],
            [s.colContent, row.content_date ? fmtTime(row.content_date) : null],
            [s.colEntries, entriesText(row)],
            [s.colChecked, row.last_check ? fmtTime(row.last_check) + ' (' + fmtRel(row.last_check) + ')' : null],
            [s.colUpdated, row.last_success ? fmtTime(row.last_success) + ' (' + fmtRel(row.last_success) + ')' : null],
            [s.expires, row.expires ? fmtTime(row.expires) : null],
            [s.colSize, fmtSize(row.size)],
            [s.lastMessage, row.run && row.run.last_message && row.run.last_message !== row.error && row.run.last_message !== row.error_details ? row.run.last_message : null]
        ].concat(extras))));
        if (row.installed && row.schedule && row.schedule.kind !== 'none') {
            nodes.push(section(s.secSchedule, scheduleBlock(row)));
        }
        nodes.push(section(s.secSource, kv([
            [s.srcName, src.home ? el('a', {href: src.home, target: '_blank', rel: 'noopener noreferrer', text: src.name || src.home}) : src.name],
            [s.srcUrl, src.url ? el('code', {class: 'opu-url', text: src.url}) : null],
            [s.srcLicence, src.licence_url ? el('a', {href: src.licence_url, target: '_blank', rel: 'noopener noreferrer', text: src.licence || src.licence_url}) : src.licence],
            [s.srcAttribution, src.attribution]
        ])));
        const det = res.details || {};
        if (det.error) {
            nodes.push(el('div', {class: 'opu-alert opu-alert--bad', text: det.error}));
        } else if (det.rows && det.rows.length) {
            nodes.push(section(fmt(s.secItems, det.rows.length), subTable(det, row)));
        }
        nodes.push(section(s.secHistory, historyBlock(res.history)));
        return nodes;
    }

    function detailsFooter(row) {
        const btns = [];
        if (row.updatable && row.installed) {
            const busy = !!row.activity;
            btns.push(el('button', {type: 'button', class: 'btn btn-primary', disabled: busy, on: {click: () => run(row.id)}},
                [icon(busy ? 'fa-refresh fa-spin' : 'fa-refresh'), el('span', {text: busy ? stateLabel(row) : s.updateNow})]));
        }
        if (row.link) {
            btns.push(el('a', {class: 'btn btn-default', href: row.link, on: {click: (e) => {
                const hash = samePageHash(row.link);
                if (hash !== null) {
                    e.preventDefault();
                    if (detail) {
                        detail.layer.close();
                    }
                    showTab(hash);
                }
            }}}, [icon(row.link.indexOf('/ui/policy_updates') === 0 ? 'fa-arrow-right' : 'fa-external-link'), el('span', {text: row.link_label || s.openModule})]));
        }
        btns.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => detail && detail.layer.close()}, text: s.close}));
        return btns;
    }

    function openDetails(id) {
        api('GET', 'items/details/' + encodeURIComponent(id)).then((res) => {
            deepPlain(res);
            if (res.status !== 'ok') {
                notify(res.message || s.loadFailed, 'error');
                return;
            }
            const footer = el('div', {class: 'opu-detail-foot'}, detailsFooter(res.row));
            const layer = OSP.Slideout.open({
                title: res.row.name,
                subtitle: res.row.category_label,
                body: detailsBody(res),
                footer: [footer],
                size: 'wide',
                docked: false,
                onClose: () => { detail = null; }
            });
            layer.panel.classList.add('opu-slideout');
            detail = {id: id, layer: layer, footer: footer};
        }).catch((err) => notify(s.loadFailed + ' ' + err.message, 'error'));
    }

    function refreshDetails() {
        const d = detail;
        if (!d) {
            return;
        }
        api('GET', 'items/details/' + encodeURIComponent(d.id)).then((res) => {
            deepPlain(res);
            if (!detail || detail !== d || res.status !== 'ok') {
                return;
            }
            const row = data.rows.find((r) => r.id === d.id);
            if (row) {
                res.row.activity = row.activity;
            }
            const scroll = d.layer.body.scrollTop;
            u.append(u.clear(d.layer.body), detailsBody(res));
            u.append(u.clear(d.footer), detailsFooter(res.row));
            d.layer.body.scrollTop = scroll;
        });
    }

    /* ---------------------------------------------------------------------------------- settings tab */

    let settings = null;

    function segmented(options, value, onChange) {
        const group = el('div', {class: 'osp-toggle opu-seg', role: 'radiogroup'});
        options.forEach(([key, label]) => {
            const btn = el('button', {type: 'button', class: ['osp-toggle-btn', 'osp-toggle-btn--neutral', key === value ? 'is-active' : ''],
                role: 'radio', 'aria-checked': key === value ? 'true' : 'false', text: label,
                on: {click: () => {
                    group.querySelectorAll('.osp-toggle-btn').forEach((b) => {
                        b.classList.toggle('is-active', b === btn);
                        b.setAttribute('aria-checked', b === btn ? 'true' : 'false');
                    });
                    onChange(key);
                }}});
            group.appendChild(btn);
        });
        return group;
    }

    function switchField(checked, label, onChange) {
        const input = el('input', {type: 'checkbox', class: 'osp-switch-input', checked: !!checked, on: {change: () => onChange(input.checked)}});
        return el('label', {class: 'osp-switch opu-switch'}, [input, el('span', {class: 'osp-switch-track'}, el('span', {class: 'osp-switch-thumb'})),
            el('span', {class: 'opu-switch-label', text: label})]);
    }

    function renderSettings() {
        const g = settings;
        const box = u.clear(document.getElementById('opu_settings_form'));
        const val = (k) => {
            const v = g[k];
            if (v && typeof v === 'object') {
                const sel = Object.keys(v).find((key) => v[key].selected);
                return sel === undefined ? '' : sel;
            }
            return v;
        };
        const state = {
            enabled: val('enabled') === '1', mode: val('mode') || 'auto', every_hours: val('every_hours') || '6',
            hour: val('hour') || '3', minute: val('minute') || '30', weekday: val('weekday') || '0', notify: val('notify') === '1'
        };
        const errors = el('div', {class: 'opu-alert opu-alert--bad', hidden: true, role: 'alert'});
        const modeArea = el('div', {class: 'opu-mode-area'});
        const timeInput = el('input', {type: 'time', class: 'form-control opu-time-input', value: pad(Number(state.hour)) + ':' + pad(Number(state.minute)),
            'aria-label': s.atTime, on: {change: () => {
                const [h, m] = (timeInput.value || '03:30').split(':');
                state.hour = String(Number(h));
                state.minute = String(Number(m));
            }}});
        const hoursInput = el('input', {type: 'number', min: '1', max: '24', class: 'form-control opu-num-input', value: state.every_hours,
            'aria-label': s.hours, on: {input: () => { state.every_hours = hoursInput.value; }}});
        const daySelect = el('select', {'data-osp-dropdown': 'plain', class: 'form-control opu-select', 'aria-label': s.weekday,
            on: {change: () => { state.weekday = daySelect.value; }}}, s.weekdays.map((d, i) => el('option', {value: String(i), text: d, selected: String(i) === String(state.weekday)})));
        const paintMode = () => {
            const parts = [];
            if (state.mode === 'auto') {
                parts.push(el('div', {class: 'opu-help', text: s.autoHelp}));
            } else if (state.mode === 'every') {
                parts.push(el('div', {class: 'opu-inline'}, [el('span', {text: s.every}), hoursInput, el('span', {text: s.hoursUnit})]));
                parts.push(el('div', {class: 'opu-help', text: s.everyHelp}));
            } else {
                parts.push(el('div', {class: 'opu-inline'}, [state.mode === 'weekly' ? daySelect : null, el('span', {text: s.at}), timeInput]));
                parts.push(el('div', {class: 'opu-help', text: state.mode === 'weekly' ? s.weeklyHelp : s.dailyHelp}));
            }
            u.append(u.clear(modeArea), parts);
        };
        const schedRows = el('div', {class: 'opu-sched-rows', hidden: !state.enabled}, [
            segmented([['auto', s.modeAuto], ['every', s.modeEvery], ['daily', s.modeDaily], ['weekly', s.modeWeekly]], state.mode,
                (k) => { state.mode = k; paintMode(); }),
            modeArea
        ]);
        paintMode();
        const save = el('button', {type: 'button', class: 'btn btn-primary opu-apply', text: s.apply, on: {click: () => {
            errors.hidden = true;
            save.disabled = true;
            const fail = (text) => {
                errors.textContent = text;
                errors.hidden = false;
            };
            api('POST', 'settings/set', {updates: {general: {
                enabled: state.enabled ? '1' : '0', mode: state.mode, every_hours: String(state.every_hours),
                hour: String(state.hour), minute: String(state.minute), weekday: String(state.weekday), notify: state.notify ? '1' : '0'
            }}}).then((res) => {
                if (res.result !== 'saved') {
                    throw new Error(Object.values(res.validations || {}).join(' ') || s.saveFailed);
                }
                /* sources (keys, providers, intervals), then the firmware settings: only what changed */
                return sources.save();
            }).then(() => (fwPanel && fwPanel.dirty() ? fwPanel.save() : null)).then(() => {
                save.disabled = false;
                flash(s.saved);
                loadSettings();
                load();
            }).catch((err) => {
                save.disabled = false;
                fail(err.message || s.saveFailed);
                load();
            });
        }}});
        const sources = sourcesPanel();
        const fwPanel = window.OSPolicyFirmware ? window.OSPolicyFirmware.settingsPanel() : null;
        u.append(box, [
            el('div', {class: 'opu-panel'}, [
                el('div', {class: 'opu-panel-head', text: s.setUpdates}),
                el('div', {class: 'opu-panel-body'}, [
                    el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: s.scheduled}),
                        el('div', {class: 'opu-row-field'}, [switchField(state.enabled, state.enabled ? s.on : s.off, (on) => {
                            state.enabled = on;
                            schedRows.hidden = !on;
                            box.querySelector('.opu-switch-label').textContent = on ? s.on : s.off;
                        }), schedRows])]),
                    el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: s.notifyLabel}),
                        el('div', {class: 'opu-row-field'}, [switchField(state.notify, s.notifyText, (on) => { state.notify = on; }),
                            el('div', {class: 'opu-help', text: s.notifyHelp})])]),
                    el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: s.sideProxy}),
                        el('div', {class: 'opu-row-field'}, [el('div', {text: data.proxy && data.proxy.configured ? fmt(s.proxyOn, data.proxy.value) : s.proxyOff}),
                            el('div', {class: 'opu-help', text: s.proxyHelp})])])
                ])
            ]),
            sources.node,
            fwPanel ? fwPanel.node : null,
            errors,
            el('div', {class: 'opu-apply-bar'}, save)
        ]);
    }

    /* ---------------------------------------------------------------------------------- sources and keys */

    function postForm(url, body) {
        return new Promise((resolve, reject) => {
            $.ajax({url: url, type: 'POST', dataType: 'json', contentType: 'application/json', data: JSON.stringify(body || {}),
                success: (res) => resolve(res || {}),
                error: (xhr) => reject(new Error((xhr && xhr.status ? xhr.status + ' ' : '') + (xhr && xhr.statusText ? xhr.statusText : 'request failed')))});
        });
    }

    function getJson(url) {
        return new Promise((resolve, reject) => {
            $.ajax({url: url, type: 'GET', dataType: 'json', cache: false, success: (res) => resolve(res || {}),
                error: (xhr) => reject(new Error(String(xhr && xhr.status)))});
        });
    }

    /** interval select of an item (same choices as its details), part of the Apply of the settings tab */
    function intervalSelect(row, onChange) {
        const sc = (row && row.schedule) || {};
        const choices = sc.choices || {};
        if (!row || !row.installed || !Object.keys(choices).length || (sc.kind === 'scheduler' && !sc.auto)) {
            return el('span', {class: 'opu-muted', text: row ? scheduleText2(row) : '—'});
        }
        const select = el('select', {'data-osp-dropdown': 'auto', class: 'form-control opu-select opu-src-interval', 'aria-label': s.interval,
            on: {change: () => onChange(Number(select.value))}});
        if (sc.kind === 'scheduler' && sc.global_allowed) {
            select.appendChild(el('option', {value: '0', text: s.useGlobal, selected: sc.interval_source === 'global'}));
        }
        Object.keys(choices).forEach((k) => select.appendChild(el('option', {value: k, text: choices[k],
            selected: sc.interval_source !== 'global' && Number(k) === Number(sc.interval)})));
        return select;
    }

    function scheduleText2(row) {
        const sc = row.schedule || {};
        return sc.kind === 'scheduler' && sc.auto === false ? s.manualOnly : (sc.label || '—');
    }

    function secretField(label, stored, storedText, emptyText, onInput, onClear) {
        let clear = false;
        const input = el('input', {type: 'password', class: 'form-control opu-secret', autocomplete: 'new-password', 'aria-label': label,
            placeholder: stored ? s.keyStoredPh : '', on: {input: () => onInput(input.value.trim())}});
        const help = el('div', {class: 'opu-help', text: stored ? storedText : emptyText});
        const rm = stored && onClear ? el('button', {type: 'button', class: 'btn btn-link btn-xs', text: s.removeKey, on: {click: () => {
            clear = !clear;
            input.disabled = clear;
            input.value = '';
            onInput('');
            rm.textContent = clear ? s.keepKey : s.removeKey;
            help.textContent = clear ? s.keyWillBeRemoved : storedText;
            onClear(clear);
        }}}) : null;
        return [el('div', {class: 'opu-inline'}, [input, rm]), help];
    }

    function sourceHead(row, title, iconCls, anchor, onInterval) {
        return el('div', {class: 'opu-src-head', id: anchor}, [
            el('div', {class: 'opu-src-title'}, [icon(iconCls), el('strong', {text: title}), row ? stateChip(row) : null]),
            el('div', {class: 'opu-src-sched'}, [el('span', {class: 'opu-muted', text: s.colSchedule}), intervalSelect(row, onInterval)])
        ]);
    }

    function fieldRow(label, field) {
        return el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: label}), el('div', {class: 'opu-row-field'}, field)]);
    }

    /**
     * keys and providers of the sources that need them (GeoIP: ipinfo / MaxMind token or own URL, also used by the
     * IP information database; AntiVirus: MalwareBazaar hash feed Auth-Key and retention), next to their schedule.
     * Stored keys only come back as "a key is stored"; an empty field keeps them.
     * @return {node, save()}
     */
    function sourcesPanel() {
        const rowOf = (id) => data.rows.find((r) => r.id === id) || null;
        const body = el('div', {class: 'opu-panel-body'}, el('div', {class: 'opu-muted'}, [icon('fa-spinner fa-pulse'), el('span', {text: s.loading})]));
        const node = el('div', {class: 'opu-panel opu-sources'}, [el('div', {class: 'opu-panel-head', text: s.secSources}), body]);
        const geo = {loaded: false, dirty: false, provider: 'none', token: '', custom_url: '', interval: null};
        const av = {loaded: false, dirty: false, feed: false, key: '', key_clear: false, days: 30, interval: null};
        /* city level locations (MaxMind GeoLite2 City): an extra source next to the GeoIP / IP information data */
        const city = {loaded: false, dirty: false, enabled: false, account: '', key: '', key_clear: false, interval: null};
        const blocks = {geo: el('div', {class: 'opu-src'}), city: el('div', {class: 'opu-src'}), av: el('div', {class: 'opu-src'})};

        function paintGeo(res) {
            const row = rowOf('geoip');
            geo.loaded = true;
            geo.provider = res.provider || 'none';
            geo.custom_url = res.custom_url || '';
            const tokenRow = el('div');
            const urlRow = el('div');
            const providerSel = el('select', {'data-osp-dropdown': 'plain', class: 'form-control opu-select', 'aria-label': s.geoProvider, on: {change: () => {
                geo.provider = providerSel.value;
                geo.dirty = true;
                paintRows();
            }}}, [['none', s.geoNone], ['ipinfo', s.geoIpinfo], ['maxmind', s.geoMaxmind], ['custom', s.geoCustom]].map(([k, t]) =>
                el('option', {value: k, text: t, selected: k === geo.provider})));
            const paintRows = () => {
                const keyed = geo.provider === 'ipinfo' || geo.provider === 'maxmind';
                const stored = !!res.token_set && geo.provider === res.provider;
                geo.token = '';
                u.append(u.clear(tokenRow), keyed ? fieldRow(s.accessToken, secretField(s.accessToken, stored, s.tokenStored,
                    geo.provider === 'ipinfo' ? s.tokenIpinfo : s.tokenMaxmind, (v) => { geo.token = v; geo.dirty = true; }, null)) : null);
                const url = el('input', {type: 'url', class: 'form-control', placeholder: 'https://', value: geo.custom_url, 'aria-label': s.downloadUrl,
                    on: {input: () => { geo.custom_url = url.value.trim(); geo.dirty = true; }}});
                u.append(u.clear(urlRow), geo.provider === 'custom' ? fieldRow(s.downloadUrl, [url, el('div', {class: 'opu-help', text: s.customUrlHelp})]) : null);
            };
            paintRows();
            u.append(u.clear(blocks.geo), [
                sourceHead(row, s.srcGeoip, 'fa-globe', 'opu_src_geoip', (v) => { geo.interval = v; }),
                fieldRow(s.geoProvider, [providerSel, el('div', {class: 'opu-help', text: s.geoHelp})]),
                tokenRow,
                urlRow
            ]);
        }

        function paintCity(res) {
            const row = rowOf('geocity');
            city.loaded = true;
            city.enabled = !!res.enabled;
            city.account = res.account_id || '';
            const sw = el('input', {type: 'checkbox', class: 'osp-switch-input', checked: city.enabled,
                on: {change: () => { city.enabled = sw.checked; city.dirty = true; }}});
            const account = el('input', {type: 'text', inputmode: 'numeric', class: 'form-control opu-num-input', value: city.account,
                autocomplete: 'off', 'aria-label': s.cityAccount, on: {input: () => { city.account = account.value.trim(); city.dirty = true; }}});
            const keyHelp = res.geoip_key && !res.key_set ? s.cityKeyFromGeoip : s.cityKeyHelp;
            u.append(u.clear(blocks.city), [
                sourceHead(row, s.srcCity, 'fa-map-marker', 'opu_src_geocity', (v) => { city.interval = v; }),
                fieldRow(s.cityUse, [el('label', {class: 'osp-switch opu-switch'}, [sw, el('span', {class: 'osp-switch-track'}, el('span', {class: 'osp-switch-thumb'})),
                    el('span', {class: 'opu-switch-label', text: s.cityText})]), el('div', {class: 'opu-help', text: s.cityHelp})]),
                fieldRow(s.cityAccount, [account, el('div', {class: 'opu-help', text: s.cityAccountHelp})]),
                fieldRow(s.cityKey, secretField(s.cityKey, !!res.key_set, s.keyStored, keyHelp,
                    (v) => { city.key = v; city.dirty = true; }, (c) => { city.key_clear = c; city.dirty = true; }))
            ]);
        }

        function paintAv(res) {
            const row = rowOf('av');
            av.loaded = true;
            av.feed = !!res.feed;
            av.days = res.days || 30;
            const sw = el('input', {type: 'checkbox', class: 'osp-switch-input', checked: av.feed, on: {change: () => { av.feed = sw.checked; av.dirty = true; }}});
            const days = el('input', {type: 'number', min: '1', max: '365', class: 'form-control opu-num-input', value: String(av.days), 'aria-label': s.retention,
                on: {input: () => { av.days = days.value; av.dirty = true; }}});
            const st = res.status || {};
            const sig = st.signatures || {};
            const h = st.hashes || {};
            u.append(u.clear(blocks.av), [
                sourceHead(row, s.srcAv, 'fa-bug', 'opu_src_av', (v) => { av.interval = v; }),
                fieldRow(s.hashFeed, [el('label', {class: 'osp-switch opu-switch'}, [sw, el('span', {class: 'osp-switch-track'}, el('span', {class: 'osp-switch-thumb'})),
                    el('span', {class: 'opu-switch-label', text: s.hashFeedText})]), el('div', {class: 'opu-help', text: s.hashFeedHelp})]),
                fieldRow(s.authKey, secretField(s.authKey, !!res.key_set, s.keyStored, s.authKeyHelp,
                    (v) => { av.key = v; av.dirty = true; }, (c) => { av.key_clear = c; av.dirty = true; if (c) { sw.checked = false; av.feed = false; } })),
                fieldRow(s.retention, [el('div', {class: 'opu-inline'}, [days, el('span', {text: s.days})]), el('div', {class: 'opu-help', text: s.retentionHelp})]),
                fieldRow(s.avStatus, el('div', {class: 'opu-muted', text: [
                    sig.installed ? fmt(s.avSigs, Object.entries(sig.databases || {}).map(([n, d]) => n + ' ' + (d.version || '?')).join(' · ')) : s.avNoEngine,
                    h.installed ? fmt(s.avHashes, fmtNum(h.builtin || 0), h.feed_enabled === false && !h.feed ? s.off : fmtNum(h.feed || 0), fmtNum(h.learned || 0)) : ''
                ].filter(Boolean).join(' — ')}))
            ]);
        }

        const parts = [];
        /* the item rows (status, schedule choices) come with the first list load */
        const geoReq = getJson('/api/policy_threat/geoip/get');
        const avReq = getJson('/api/policy_proxy/avdb/get');
        const cityReq = getJson('/api/policy_updates/geocity/get');
        Promise.resolve(firstLoad).catch(() => null).then(() => Promise.all([
            geoReq.then(paintGeo).catch(() => { blocks.geo = null; }),
            cityReq.then(paintCity).catch(() => { blocks.city = null; }),
            avReq.then(paintAv).catch(() => { blocks.av = null; })
        ])).then(() => {
            [blocks.geo, blocks.city, blocks.av].forEach((b) => { if (b) { parts.push(b); } });
            u.append(u.clear(body), parts.length ? parts.concat([el('div', {class: 'opu-help opu-src-note'}, [icon('fa-lock'), el('span', {text: s.keysNote})])])
                : el('div', {class: 'opu-muted', text: s.noSources}));
            scrollToAnchor();
        });

        function check(res, what) {
            if (res.result !== 'saved') {
                throw new Error(what + ': ' + (Object.values(res.validations || {}).join(' ') || s.saveFailed));
            }
        }

        return {
            node: node,
            save: () => {
                const run = [];
                let chain = Promise.resolve();
                if (geo.loaded && geo.dirty) {
                    chain = chain.then(() => postForm('/api/policy_threat/geoip/set', {provider: geo.provider, token: geo.token, custom_url: geo.custom_url}))
                        .then((res) => { check(res, s.srcGeoip); if (geo.provider !== 'none') { run.push('geoip', 'ipinfo'); } });
                }
                if (city.loaded && city.dirty) {
                    chain = chain.then(() => postForm('/api/policy_updates/geocity/set', {enabled: city.enabled ? '1' : '0',
                        account_id: city.account, license_key: city.key, key_clear: city.key_clear ? '1' : '0'}))
                        .then((res) => { check(res, s.srcCity); if (city.enabled) { run.push('geocity'); } });
                }
                if (av.loaded && av.dirty) {
                    chain = chain.then(() => postForm('/api/policy_proxy/avdb/set', {feed: av.feed ? '1' : '0', key: av.key, key_clear: av.key_clear ? '1' : '0', days: String(av.days)}))
                        .then((res) => { check(res, s.srcAv); if (av.feed) { run.push('av'); } });
                }
                [['geoip', geo.interval], ['geocity', city.interval], ['av', av.interval]].forEach(([id, v]) => {
                    if (v !== null) {
                        chain = chain.then(() => api('POST', 'items/interval', {id: id, interval: String(v)})).then((res) => {
                            if (res.status !== 'ok') {
                                throw new Error(res.message || s.saveFailed);
                            }
                        });
                    }
                });
                /* new key or provider: download with it now (through the update queue, rate limits apply) */
                return chain.then(() => {
                    const ids = run.filter((id) => data.rows.some((r) => r.id === id && r.installed));
                    if (ids.length) {
                        return api('POST', 'items/run', {ids: ids.join(',')}).then(() => poll(true));
                    }
                    return null;
                });
            }
        };
    }

    function scrollToAnchor() {
        const target = {'#settings-geoip': 'opu_src_geoip', '#settings-geocity': 'opu_src_geocity', '#settings-av': 'opu_src_av', '#settings-firmware': 'ofw_settings'}[window.location.hash];
        const node = target ? document.getElementById(target) : null;
        if (node && !node.dataset.scrolled) {
            node.dataset.scrolled = '1';
            node.scrollIntoView({block: 'start', behavior: 'smooth'});
            node.classList.add('opu-flash');
        }
    }

    /* ---------------------------------------------------------------------------------- overview tab */

    function donut(parts, total, label) {
        let acc = 0;
        const stops = parts.filter((p) => p[1] > 0).map((p) => {
            const from = acc;
            acc += 100 * p[1] / (total || 1);
            return p[2] + ' ' + from.toFixed(2) + '% ' + acc.toFixed(2) + '%';
        });
        return el('div', {class: 'opu-donut', role: 'img', 'aria-label': label,
            style: {background: stops.length ? 'conic-gradient(' + stops.join(', ') + ')' : 'var(--osp-border)'}},
        el('div', {class: 'opu-donut-hole'}, [el('strong', {text: String(total)}), el('span', {text: s.total})]));
    }

    /** what "Updating" stands for: the item being updated and the batch count (from items/progress) */
    function runningLine(progress) {
        const p = progress || lastProgress || {};
        const batch = p.batch || (data.summary || {}).batch || {};
        const total = (batch.ids || []).length;
        const done = (batch.done || []).length;
        const cur = p.current ? (data.rows.find((r) => r.id === p.current.id) || {name: p.current.id}).name : '';
        return el('div', {class: 'opu-progress', role: 'status', 'aria-live': 'polite'}, [
            el('div', {class: 'opu-progress-text'}, [icon('fa-refresh fa-spin'), el('span', {text: cur ? fmt(s.updatingItem, cur) : s.starting})]),
            total > 1 ? el('div', {class: 'opu-progress-bar'}, el('span', {style: {width: Math.round(100 * done / total) + '%'}})) : null,
            total > 1 ? el('div', {class: 'opu-progress-count', text: fmt(s.doneOf, done, total)}) : null
        ]);
    }

    function paintOverview(progress) {
        const box = document.getElementById('opu_ov_data');
        if (!box) {
            return;
        }
        const rows = data.rows.filter((r) => r.id !== 'firmware');
        const active = rows.filter((r) => r.installed && r.enabled);
        const count = (fn) => active.filter(fn).length;
        const ok = count((r) => ['ok', 'valid', 'info'].includes(r.state));
        const failed = count((r) => ['failed', 'expired'].includes(r.state));
        const attention = active.length - ok - failed;
        const off = rows.length - active.length;
        const sm = data.summary || {};
        const sched = data.schedule || {};
        const running = progress ? progress.running : sm.running;
        const css = window.getComputedStyle(document.documentElement);
        const color = (v, f) => (css.getPropertyValue(v) || '').trim() || f;
        const parts = [[s.st_ok, ok, color('--opu-ok', '#2E8B57'), 'ok'], [s.tileProblems, attention, color('--opu-warn', '#D39E00'), 'warn'],
            [s.st_failed, failed, color('--opu-bad', '#C0392B'), 'bad']];
        u.append(u.clear(box), [
            el('div', {class: 'ofw-card-head'}, [icon('fa-shield'), el('span', {text: s.secUpdates})]),
            el('div', {class: 'opu-ov-chart'}, [
                donut(parts, active.length, s.secUpdates),
                el('ul', {class: 'opu-legend'}, parts.map((p) => el('li', {}, [el('span', {class: 'opu-legend-dot', style: {background: p[2]}}),
                    el('span', {text: p[0]}), el('span', {class: 'opu-legend-n', text: String(p[1])})])).concat([
                    el('li', {class: 'opu-muted'}, [el('span', {class: 'opu-legend-dot opu-legend-dot--off'}), el('span', {text: s.st_disabled}),
                        el('span', {class: 'opu-legend-n', text: String(off)})])]))
            ]),
            el('dl', {class: 'opu-kv'}, [
                el('dt', {text: s.tileLastFull}), el('dd', {text: sm.last_full ? fmtTime(sm.last_full) : s.never}),
                el('dt', {text: s.nextLabel.replace(/:$/, '')}), el('dd', {text: !sched.enabled ? s.schedOff : (sm.next ? fmtTime(sm.next) : '—')}),
                el('dt', {text: s.sideSchedule}), el('dd', {text: scheduleText(sched)})
            ]),
            el('div', {class: 'ofw-card-actions'}, [
                el('button', {type: 'button', class: 'btn btn-primary', disabled: !!running, on: {click: () => run('all')}},
                    [icon(running ? 'fa-refresh fa-spin' : 'fa-refresh'), el('span', {text: running ? s.stRunning : s.updateAll})]),
                el('a', {class: 'btn btn-default', href: '#security'}, [icon('fa-list'), el('span', {text: s.openUpdates})])
            ]),
            running ? runningLine(progress) : null,
            el('div', {class: 'opu-help', text: s.updateAllHelp})
        ]);

        const att = document.getElementById('opu_ov_attention');
        const problems = data.rows.filter((r) => r.installed && r.enabled && ['failed', 'outdated', 'warning', 'expiring', 'expired'].includes(r.state));
        /* firmware is not a security update, but pending firmware updates or a failed check belong here too */
        const fw = window.OSPolicyFirmware ? window.OSPolicyFirmware.state() : null;
        const fwRow = fw && fw.fw && ['warn', 'bad'].includes(fw.fw.cls) ? el('tr', {}, [
            el('td', {}, el('span', {class: 'opu-name'}, [icon('fa-microchip opu-name-icon'), el('span', {class: 'opu-name-text', text: s.linkFirmware})])),
            el('td', {}, el('span', {class: 'opu-chip opu-chip--' + fw.fw.cls}, [icon(fw.fw.icon), el('span', {text: fw.fw.text})])),
            el('td', {}, el('span', {class: 'opu-muted', text: '—'})),
            el('td', {class: 'opu-msg', text: (fw.fw && fw.fw.detail) || (fw.status && fw.status.status_msg) || ''}),
            el('td', {class: 'opu-td-act'}, el('a', {class: 'btn btn-default btn-xs', href: '#firmware', title: s.linkFirmware, 'aria-label': s.linkFirmware}, icon('fa-arrow-right')))
        ]) : null;
        const attCount = problems.length + (fwRow ? 1 : 0);
        u.append(u.clear(att), [
            el('div', {class: 'opu-panel-head', text: fmt(s.attentionTitle, attCount)}),
            attCount ? el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable'}, [
                el('thead', {}, el('tr', {}, [s.colName, s.colStatus, s.colUpdated, s.colMessage, ''].map((t) => el('th', {text: t})))),
                el('tbody', {}, (fwRow ? [fwRow] : []).concat(problems.map((r) => el('tr', {}, [
                    el('td', {}, nameCell(r)),
                    el('td', {}, stateChip(r)),
                    el('td', {}, timeCell(r.last_success)),
                    msgCell(r.error || r.warning || r.note || ''),
                    el('td', {class: 'opu-td-act'}, el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.details, 'aria-label': s.details,
                        on: {click: () => openDetails(r.id)}}, icon('fa-info-circle')))
                ]))))
            ])) : el('div', {class: 'opu-ov-allgood'}, [icon('fa-check-circle'), el('span', {text: s.noProblems})])
        ]);
    }

    /** message cell of a list: long texts (e.g. one line per failed source) shortened, the full text on expand */
    function msgCell(text) {
        const MAX = 160;
        text = String(text || '');
        if (text.length <= MAX) {
            return el('td', {class: 'opu-msg', text: text});
        }
        const cut = text.lastIndexOf(' ', MAX);
        const toggle = el('span', {class: 'opu-msg-toggle', text: ' ' + s.showFull});
        const box = el('details', {class: 'opu-msg-more', on: {toggle: () => { toggle.textContent = ' ' + (box.open ? s.showShort : s.showFull); }}}, [
            el('summary', {}, [el('span', {class: 'opu-msg-short', text: text.slice(0, cut > 80 ? cut : MAX) + ' …'}), toggle]),
            el('div', {class: 'opu-msg-full', text: text})
        ]);
        return el('td', {class: 'opu-msg'}, box);
    }

    function paintSettingsSide() {
        const box = document.getElementById('opu_settings_side');
        if (!box) {
            return;
        }
        const rows = data.rows.filter((r) => r.installed && r.schedule && r.schedule.kind !== 'none');
        u.append(u.clear(box), [
            el('div', {class: 'opu-side-title', text: s.itemSchedules}),
            el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable opu-subtable--schedules'}, [
                el('thead', {}, el('tr', {}, [el('th', {text: s.colName}), el('th', {text: s.colSchedule})])),
                el('tbody', {}, rows.map((r) => el('tr', {}, [
                    el('td', {}, el('a', {href: '#', text: r.name, on: {click: (e) => { e.preventDefault(); openDetails(r.id); }}})),
                    el('td', {}, scheduleCell(r))
                ])))
            ])),
            el('div', {class: 'opu-help', text: s.schedulesHelp})
        ]);
    }

    function flash(text) {
        const node = el('div', {class: 'opu-toast', role: 'status', text: text});
        document.body.appendChild(node);
        window.setTimeout(() => node.classList.add('is-open'), 10);
        window.setTimeout(() => { node.classList.remove('is-open'); window.setTimeout(() => node.remove(), 300); }, 2200);
    }

    function loadSettings() {
        return api('GET', 'settings/get').then((res) => {
            settings = (res.updates && res.updates.general) || {};
            renderSettings();
            scrollToAnchor();
        }).catch((err) => notify(s.loadFailed + ' ' + err.message, 'error'));
    }

    /* ---------------------------------------------------------------------------------- tabs */

    const TABS = ['overview', 'firmware', 'aps', 'security', 'settings'];
    const FW_SECTIONS = ['updates', 'plugins', 'packages'];
    const rendered = {};

    /** '#settings-geoip' -> 'settings-geoip' for links into this page, null for other pages */
    function samePageHash(link) {
        const m = /^(?:\/ui\/policy_updates\/?)?#([a-z-]+)$/.exec(String(link || ''));
        return m ? m[1] : null;
    }

    /**
     * canonical [tab, hash] of a hash. Old hashes keep working: #updates / #items -> #security,
     * #plugins / #packages -> #firmware-plugins / #firmware-packages; '' and unknown -> overview.
     */
    function route(hash) {
        const key = String(hash || '').replace(/^#/, '');
        const base = key.split('-')[0];
        if (base === 'updates' || base === 'items' || base === 'security') {
            return ['security', '#security'];
        }
        if (base === 'plugins' || base === 'packages') {
            return ['firmware', '#firmware-' + base];
        }
        if (base === 'firmware') {
            const sub = key.split('-')[1];
            return ['firmware', FW_SECTIONS.indexOf(sub) > 0 ? '#firmware-' + sub : '#firmware'];
        }
        if (base === 'settings') {
            return ['settings', '#' + key];
        }
        if (key === 'access-points') {
            return ['aps', '#access-points'];
        }
        return ['overview', ''];
    }

    /** Firmware tab: segmented switch Updates / Plugins / Packages, each section rendered on first use */
    function showFirmwareSection(sub) {
        const fw = window.OSPolicyFirmware;
        document.querySelectorAll('.opu-fwswitch [data-sub]').forEach((b) => {
            const on = b.dataset.sub === sub;
            b.classList.toggle('is-active', on);
            b.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        FW_SECTIONS.forEach((k) => {
            const node = document.getElementById('opu_fw_' + k);
            if (node) {
                node.hidden = k !== sub;
            }
        });
        if (fw && !rendered[sub]) {
            rendered[sub] = true;
            const fn = {updates: 'renderFirmware', plugins: 'renderPlugins', packages: 'renderPackages'}[sub];
            fw[fn](document.getElementById('opu_fw_' + sub));
        }
    }

    function showTab(name) {
        const [tab, hash] = route(name);
        document.querySelectorAll('.opu-tabs [data-tab]').forEach((a) => {
            const on = a.dataset.tab === tab;
            a.parentNode.classList.toggle('active', on);
            a.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        TABS.forEach((t) => {
            const panelNode = document.getElementById('opu_tab_' + t);
            if (panelNode) {
                panelNode.hidden = t !== tab;
            }
        });
        if (window.location.hash !== hash) {
            window.history.replaceState(null, '', window.location.pathname + window.location.search + hash);
        }
        if (tab === 'settings') {
            if (settings === null) {
                loadSettings();
            } else {
                document.querySelectorAll('[data-scrolled]').forEach((n) => { delete n.dataset.scrolled; });
                scrollToAnchor();
            }
        } else if (tab === 'security' && list) {
            list.redraw();
        } else if (tab === 'firmware') {
            showFirmwareSection(hash.indexOf('#firmware-') === 0 ? hash.slice(10) : 'updates');
        } else if (tab === 'aps' && window.OSPolicyWifiFirmware && !rendered.aps) {
            /* firmware of the managed access points (WiFi controller, policy_wifi/firmware.js) */
            rendered.aps = true;
            window.OSPolicyWifiFirmware.render(document.getElementById('opu_aps'));
        }
    }

    function init(cfg) {
        s = Object.assign({}, cfg.strings || {});
        Object.keys(s).forEach((k) => {
            if (typeof s[k] === 'string') {
                s[k] = u.decodeEntities(s[k]);
            }
        });
        s.weekdays = (cfg.strings.weekdays || []).map((d) => u.decodeEntities(d));
        OSP.applyTheme();
        document.querySelectorAll('.opu-tabs [data-tab]').forEach((a) => a.addEventListener('click', (e) => {
            e.preventDefault();
            showTab(a.dataset.tab);
        }));
        document.querySelectorAll('.opu-pill[data-filter]').forEach((p) => p.addEventListener('click', () => setFilter(p.dataset.filter)));
        document.querySelectorAll('.opu-fwswitch [data-sub]').forEach((b) => b.addEventListener('click', () =>
            showTab(b.dataset.sub === 'updates' ? '#firmware' : '#firmware-' + b.dataset.sub)));
        window.addEventListener('hashchange', () => showTab(window.location.hash));
        if (window.OSPolicyFirmware) {
            window.OSPolicyFirmware.on(() => paintOverview(lastProgress));
            window.OSPolicyFirmware.renderOverview(document.getElementById('opu_ov_fw'));
        }
        if (window.OSPolicyWifiFirmware) {
            window.OSPolicyWifiFirmware.renderOverview(document.getElementById('opu_ov_aps'));
        }
        buildList();
        firstLoad = load();
        showTab(window.location.hash);
        firstLoad.then(() => api('GET', 'items/progress')).then((p) => {
            if (p && p.running) {
                lastProgress = p;
                applyProgress(p);
                paintSide(p);
                poll(false);
            }
        });
    }

    window.OSPolicyUpdates = {init: init, diagnosis: diagnosisNodes, plainDiagnosis: (d) => plainDiag({diagnosis: d}).diagnosis};
})(window, jQuery);
