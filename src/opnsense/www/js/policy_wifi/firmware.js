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
 * Access point firmware (WiFi controller): installed and available OpenWrt release per managed access point,
 * "Check now", "Upgrade" per access point, "Upgrade all" (rolling), the running upgrade, recent events and the
 * settings (release series, automatic upgrades in a maintenance window).
 * Used by System > Firmware & Updates (tab Access points, overview card) and WiFi Controller > Managed APs
 * (Firmware panel, firmware column). API: /api/policy_wifi/aps/firmware, firmware_check, upgrade, set_firmware.
 * Every value from the server is inserted as text.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const u = OSP.util;
    const el = u.el;
    const icon = u.icon;
    const API = '/api/policy_wifi/aps/';
    const DOCS = 'https://docs.boundgate.org/guides/wifi-controller/firmware/#manual-upgrade';

    let s = {};
    let data = null;
    let loading = null;
    let timer = null;
    const views = new Set();
    const listeners = [];

    function fmt(template, ...values) {
        let out = String(template);
        values.forEach((v) => { out = out.replace('%s', String(v)); });
        return out;
    }

    function request(method, path, body) {
        return new Promise((resolve) => {
            $.ajax({type: method, url: API + path, data: method === 'POST' ? JSON.stringify(body || {}) : undefined,
                contentType: 'application/json', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? xhr.responseJSON : {status: 'failed', denied: xhr.status === 403})});
        });
    }

    function ago(ts) {
        if (!ts) {
            return s.never;
        }
        const sec = Math.max(0, Math.round(Date.now() / 1000 - ts));
        if (sec < 90) {
            return s.justNow;
        }
        if (sec < 5400) {
            return fmt(s.minAgo, Math.round(sec / 60));
        }
        if (sec < 172800) {
            return fmt(s.hoursAgo, Math.round(sec / 3600));
        }
        return new Date(ts * 1000).toLocaleDateString();
    }

    function mayWrite() {
        return !(OSP.isReadOnly && OSP.isReadOnly()) && (!OSP.mayWriteArea || OSP.mayWriteArea('network'));
    }

    /* ------------------------------------------------------------------ state of a row */

    function running() {
        return !!(data && data.job && data.job.running);
    }

    /** :return: [kind ok|warn|bad|run|off, text, title] */
    function rowState(r) {
        const job = data && data.job;
        if (job && job.running && job.current && job.current.uuid === r.uuid) {
            return ['run', s['phase_' + job.current.phase] || s.upgrading, job.current.message || ''];
        }
        if (job && job.running && (job.queue || []).indexOf(r.name) > 0 && r.state === 'available') {
            return ['run', s.queued, ''];
        }
        if (r.upgrade && r.upgrade.state === 'failed' && r.state === 'available') {
            return ['bad', s.failed, r.upgrade.message || ''];
        }
        if (r.state === 'manual') {
            return ['off', s.manual, s['reason_' + r.reason] || ''];
        }
        if (r.reachable === false || (r.state === 'unknown' && r.reason === 'unreachable')) {
            return ['off', s.unreachable, ''];
        }
        if (r.state === 'available') {
            return ['warn', s.available, ''];
        }
        if (r.state === 'current') {
            return ['ok', s.current, ''];
        }
        return ['off', s.notChecked, ''];
    }

    function chip(kind, text, title) {
        return el('span', {class: 'wfw-chip wfw-chip--' + kind, title: title || text}, [
            icon({ok: 'fa-check-circle', warn: 'fa-arrow-circle-up', bad: 'fa-exclamation-circle', run: 'fa-refresh fa-spin', off: 'fa-minus-circle'}[kind]),
            el('span', {text: text})
        ]);
    }

    /* ------------------------------------------------------------------ data */

    function load() {
        if (!loading) {
            loading = request('GET', 'firmware').then((raw) => {
                /* JSON strings arrive HTML escaped (Response::send): decoded here, inserted as text only */
                const res = u.decodeResponse(raw);
                loading = null;
                if (res && res.rows) {
                    data = res;
                } else if (!data) {
                    data = {rows: [], error: res && res.denied ? s.noAccess : s.loadFailed, denied: !!(res && res.denied)};
                }
                paintAll();
                schedule();
                return data;
            });
        }
        return loading;
    }

    function schedule() {
        clearTimeout(timer);
        if (running()) {
            timer = setTimeout(load, 5000);
        }
    }

    function paintAll() {
        views.forEach((v) => v.paint());
        listeners.forEach((fn) => fn(data));
    }

    function notice(node, text, kind) {
        u.clear(node);
        node.hidden = !text;
        if (text) {
            node.className = 'wfw-notice wfw-notice--' + (kind || 'info');
            u.append(node, [icon(kind === 'bad' ? 'fa-exclamation-circle' : 'fa-info-circle'), el('span', {text: text})]);
        }
    }

    function checkNow(btn, msgNode) {
        btn.disabled = true;
        u.clear(btn);
        u.append(btn, [icon('fa-refresh fa-spin'), el('span', {text: ' ' + s.checking})]);
        request('POST', 'firmware_check').then((res) => {
            if (res && res.status === 'failed' && msgNode) {
                notice(msgNode, res.message || s.checkFailed, 'bad');
            }
            load();
        });
    }

    function confirmUpgrade(rows, onOk) {
        const one = rows.length === 1;
        const body = el('div', {}, [
            el('p', {text: one ? fmt(s.confirmOne, rows[0].name, rows[0].current, rows[0].available)
                : fmt(s.confirmAll, rows.length)}),
            one ? null : el('ul', {}, rows.map((r) => el('li', {text: fmt(s.fromTo, r.name, r.current, r.available)}))),
            el('p', {text: s.confirmHelp})
        ]);
        BootstrapDialog.show({
            type: BootstrapDialog.TYPE_WARNING,
            title: one ? s.upgradeTitle : s.upgradeAllTitle,
            message: $(body),
            buttons: [{label: one ? s.upgrade : s.upgradeAll, cssClass: 'btn-warning', action: (d) => { d.close(); onOk(); }},
                {label: s.cancel, action: (d) => d.close()}]
        });
    }

    function upgrade(which, msgNode) {
        const rows = (data.rows || []).filter((r) => r.enabled === '1' && r.state === 'available' && (which === 'all' || r.uuid === which));
        if (!rows.length) {
            return;
        }
        confirmUpgrade(rows, () => {
            request('POST', 'upgrade/' + encodeURIComponent(which)).then((res) => {
                if (!res || (res.status !== 'started')) {
                    if (msgNode) {
                        notice(msgNode, (res && res.message) || s.startFailed, 'bad');
                    }
                }
                load();
            });
        });
    }

    /* ------------------------------------------------------------------ full view (tab, panel) */

    function summaryText(rows, avail) {
        if (!rows.length) {
            return s.noAps;
        }
        if (rows.length === 1) {
            return avail.length ? s.oneAvailable : s.oneCurrent;
        }
        return avail.length ? fmt(s.nAvailable, avail.length, rows.length) : fmt(s.allCurrent, rows.length);
    }

    function jobLine(job) {
        if (!job) {
            return null;
        }
        if (job.running) {
            const cur = job.current || {};
            const queue = job.queue || [];
            return el('div', {class: 'wfw-job wfw-job--run'}, [icon('fa-refresh fa-spin'),
                el('span', {text: cur.name ? fmt(s.jobRunning, cur.name, s['phase_' + cur.phase] || s.upgrading) : s.jobStarting}),
                cur.message ? el('span', {class: 'wfw-muted', text: ' · ' + cur.message}) : null,
                queue.length > 1 ? el('span', {class: 'wfw-muted', text: ' · ' + fmt(s.jobQueue, queue.join(', '))}) : null]);
        }
        if (!job.finished || Date.now() / 1000 - job.finished > 86400) {
            return null;
        }
        const results = job.results || [];
        const failed = results.filter((r) => r.status === 'failed');
        const done = results.filter((r) => r.status === 'ok');
        if (job.status === 'interrupted') {
            return el('div', {class: 'wfw-job wfw-job--bad'}, [icon('fa-exclamation-circle'), el('span', {text: s.jobInterrupted})]);
        }
        if (failed.length) {
            return el('div', {class: 'wfw-job wfw-job--bad'}, [icon('fa-exclamation-circle'),
                el('span', {text: fmt(s.jobFailed, ago(job.finished), failed.map((r) => (r.name ? r.name + ': ' : '') + r.message).join('; '))})]);
        }
        return el('div', {class: 'wfw-job wfw-job--ok'}, [icon('fa-check-circle'),
            el('span', {text: done.length ? fmt(s.jobDone, ago(job.finished), done.map((r) => r.name + ' ' + r.to).join(', ')) : fmt(s.jobNothing, ago(job.finished))})]);
    }

    function table(rows, msgNode) {
        const write = mayWrite();
        if (!rows.length) {
            return el('p', {class: 'wfw-muted', text: s.noAps});
        }
        const head = [s.colName, s.colModel, s.colCurrent, s.colAvailable, s.colStatus, s.colChecked, ''];
        return el('div', {class: 'wfw-table-wrap'}, el('table', {class: 'wfw-table'}, [
            el('thead', {}, el('tr', {}, head.map((t) => el('th', {text: t})))),
            el('tbody', {}, rows.map((r) => {
                const [kind, text, title] = rowState(r);
                const canUpgrade = write && r.enabled === '1' && r.state === 'available' && !running();
                return el('tr', {class: r.enabled === '1' ? '' : 'wfw-disabled'}, [
                    el('td', {'data-label': s.colName}, el('a', {href: '/ui/policy_wifi/aps#edit=' + encodeURIComponent(r.uuid), text: r.name})),
                    el('td', {'data-label': s.colModel, class: 'wfw-muted', text: r.model || ''}),
                    el('td', {'data-label': s.colCurrent, text: r.current ? 'OpenWrt ' + r.current : '—'}),
                    el('td', {'data-label': s.colAvailable}, r.available ? el('strong', {text: 'OpenWrt ' + r.available})
                        : el('span', {class: 'wfw-muted', text: r.newest && r.state === 'current' && r.newest !== r.current ? fmt(s.newestSeries, r.newest) : '—'})),
                    el('td', {'data-label': s.colStatus}, [chip(kind, text, title),
                        r.state === 'manual' ? el('a', {class: 'wfw-doc', href: DOCS, target: '_blank', rel: 'noopener noreferrer', text: s.howTo}) : null]),
                    el('td', {'data-label': s.colChecked, class: 'wfw-muted', text: ago(r.checked)}),
                    el('td', {class: 'wfw-act'}, canUpgrade ? el('button', {type: 'button', class: 'btn btn-default btn-xs',
                        on: {click: () => upgrade(r.uuid, msgNode)}}, [icon('fa-arrow-circle-up'), el('span', {text: ' ' + s.upgrade})]) : null)
                ]);
            }))
        ]));
    }

    function eventsBlock() {
        const events = (data.events || []).slice(0, 8);
        if (!events.length) {
            return null;
        }
        return el('details', {class: 'wfw-events'}, [
            el('summary', {text: s.events}),
            el('ul', {}, events.map((e) => el('li', {class: 'wfw-ev wfw-ev--' + e.event}, [
                el('span', {class: 'wfw-muted', text: new Date(e.time * 1000).toLocaleString() + ' '}),
                el('strong', {text: e.name + ' '}),
                el('span', {text: (s['ev_' + e.event] || e.event) + ': ' + e.message})
            ])))
        ]);
    }

    function settingsBlock() {
        const st = data.settings || {};
        if (!mayWrite()) {
            return null;
        }
        const id = 'wfw' + Math.random().toString(36).slice(2, 9);
        const series = el('select', {class: 'form-control wfw-input', id: id + '_series'}, [
            el('option', {value: 'release', text: s.seriesRelease}), el('option', {value: 'newest', text: s.seriesNewest})]);
        series.value = st.fw_series || 'release';
        const auto = el('input', {type: 'checkbox', id: id + '_auto'});
        auto.checked = st.fw_auto === '1';
        const days = new Set(String(st.fw_days || '').split(',').filter((d) => d !== ''));
        const dayBox = el('div', {class: 'wfw-days', role: 'group', 'aria-label': s.days}, [1, 2, 3, 4, 5, 6, 0].map((d) => {
            const b = el('button', {type: 'button', class: 'wfw-day' + (days.has(String(d)) ? ' is-on' : ''), 'aria-pressed': days.has(String(d)) ? 'true' : 'false',
                text: (s.weekdays || [])[d] || String(d), on: {click: () => {
                    if (days.has(String(d))) { days.delete(String(d)); } else { days.add(String(d)); }
                    b.classList.toggle('is-on', days.has(String(d)));
                    b.setAttribute('aria-pressed', days.has(String(d)) ? 'true' : 'false');
                }}});
            return b;
        }));
        const start = el('input', {type: 'time', class: 'form-control wfw-input wfw-time', value: st.fw_start || '02:00', 'aria-label': s.windowStart});
        const end = el('input', {type: 'time', class: 'form-control wfw-input wfw-time', value: st.fw_end || '05:00', 'aria-label': s.windowEnd});
        const windowRow = el('div', {class: 'wfw-window'}, [dayBox, el('div', {class: 'wfw-times'}, [start, el('span', {text: ' – '}), end])]);
        const sync = () => { windowRow.hidden = !auto.checked; };
        auto.addEventListener('change', sync);
        sync();
        const msg = el('div', {hidden: true});
        const save = el('button', {type: 'button', class: 'btn btn-primary btn-sm', on: {click: () => {
            save.disabled = true;
            request('POST', 'set_firmware', {general: {fw_series: series.value, fw_auto: auto.checked ? '1' : '0',
                fw_days: Array.from(days).join(','), fw_start: start.value, fw_end: end.value}}).then((res) => {
                save.disabled = false;
                if (res && res.result === 'saved') {
                    notice(msg, s.saved, 'ok');
                    load();
                } else {
                    notice(msg, Object.values((res && res.validations) || {}).join(' ') || s.saveFailed, 'bad');
                }
            });
        }}}, [icon('fa-check'), el('span', {text: ' ' + s.save})]);
        return el('details', {class: 'wfw-settings'}, [
            el('summary', {text: s.settings}),
            el('div', {class: 'wfw-form'}, [
                el('label', {for: id + '_series', text: s.series}), el('div', {}, [series, el('div', {class: 'wfw-help', text: s.seriesHelp})]),
                el('label', {for: id + '_auto', text: s.autoUpgrade}), el('div', {}, [
                    el('label', {class: 'wfw-check'}, [auto, el('span', {text: ' ' + s.autoText})]),
                    windowRow, el('div', {class: 'wfw-help', text: s.autoHelp})])
            ]),
            el('div', {class: 'wfw-form-foot'}, [save, msg])
        ]);
    }

    /**
     * full view into node: summary line, buttons, running / last run, table, events, settings
     */
    function render(node) {
        const view = {paint: () => {
            if (!data) {
                u.append(u.clear(node), el('p', {class: 'wfw-muted', text: s.loading}));
                return;
            }
            if (data.denied) {
                u.append(u.clear(node), el('p', {class: 'wfw-muted', text: s.noAccess}));
                return;
            }
            const rows = data.rows || [];
            const msg = el('div', {hidden: true});
            const write = mayWrite();
            const avail = rows.filter((r) => r.enabled === '1' && r.state === 'available');
            const checkBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => checkNow(checkBtn, msg)}},
                [icon('fa-refresh'), el('span', {text: ' ' + s.checkNow})]);
            checkBtn.disabled = running() || !rows.length;
            const allBtn = write ? el('button', {type: 'button', class: 'btn btn-primary', disabled: running() || !avail.length,
                on: {click: () => upgrade('all', msg)}}, [icon('fa-arrow-circle-up'), el('span', {text: ' ' + (avail.length > 1 ? fmt(s.upgradeAllN, avail.length) : s.upgradeAll)})]) : null;
            u.append(u.clear(node), el('div', {class: 'wfw'}, [
                el('div', {class: 'wfw-head'}, [
                    el('div', {class: 'wfw-summary'}, [
                        el('span', {text: summaryText(rows, avail)}),
                        el('span', {class: 'wfw-muted', text: ' · ' + fmt(s.lastCheck, ago(data.checked))})
                    ]),
                    el('div', {class: 'wfw-buttons'}, [allBtn, checkBtn])
                ]),
                data.error ? el('div', {class: 'wfw-notice wfw-notice--bad'}, [icon('fa-exclamation-circle'), el('span', {text: fmt(s.checkError, data.error)})]) : null,
                msg,
                jobLine(data.job),
                table(rows, msg),
                el('p', {class: 'wfw-help', text: s.help}),
                eventsBlock(),
                settingsBlock()
            ]));
        }};
        views.add(view);
        view.paint();
        load();
        return view;
    }

    /** overview card of System > Firmware & Updates (hidden without managed access points) */
    function renderOverview(node) {
        const view = {paint: () => {
            const rows = (data && data.rows) || [];
            node.hidden = !rows.length;
            if (!rows.length) {
                return;
            }
            const avail = rows.filter((r) => r.enabled === '1' && r.state === 'available');
            const manual = rows.filter((r) => r.state === 'manual');
            u.append(u.clear(node), [
                el('div', {class: 'ofw-card-head'}, [icon('fa-wifi'), el('span', {text: s.accessPoints})]),
                el('div', {class: 'wfw-ov'}, [
                    running() ? chip('run', s.upgrading) : chip(avail.length ? 'warn' : 'ok', summaryText(rows, avail)),
                    manual.length ? chip('off', fmt(s.nManual, manual.length)) : null,
                    el('span', {class: 'wfw-muted', text: fmt(s.lastCheck, ago(data.checked))})
                ]),
                avail.length ? el('div', {class: 'wfw-muted', text: avail.map((r) => fmt(s.fromTo, r.name, r.current, r.available)).join(', ')}) : null,
                el('div', {class: 'ofw-card-actions'}, [
                    mayWrite() && avail.length ? el('button', {type: 'button', class: 'btn btn-primary', disabled: running(),
                        on: {click: () => upgrade('all', null)}}, [icon('fa-arrow-circle-up'), el('span', {text: s.upgradeAll})]) : null,
                    el('a', {class: 'btn btn-default', href: '#access-points'}, [icon('fa-list'), el('span', {text: s.accessPoints})])
                ])
            ]);
        }};
        node.hidden = true;
        views.add(view);
        load();
        return view;
    }

    /** slide-out panel (WiFi Controller > Managed APs) */
    function openPanel(onClose) {
        const body = el('div', {class: 'wfw-panel'});
        let view = null;
        const layer = OSP.Slideout.open({title: s.title, subtitle: s.subtitle, size: 'wide', body: [body],
            footer: [el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: s.close}))],
            onClose: () => {
                views.delete(view);
                if (onClose) {
                    onClose();
                }
            }});
        view = render(body);
        return layer;
    }

    /** firmware cell of the Managed APs list: installed release, an available one as a chip */
    function cell(row) {
        const parts = [el('span', {text: row.firmware || ''})];
        if (row.fw_running) {
            parts.push(chip('run', s.upgrading));
        } else if (row.fw_state === 'available' && row.fw_available) {
            parts.push(chip('warn', fmt(s.availableShort, row.fw_available)));
        } else if (row.fw_state === 'manual') {
            parts.push(chip('off', s.manual, s['reason_' + row.fw_reason] || ''));
        } else if (row.fw_upgrade && row.fw_upgrade.state === 'failed') {
            parts.push(chip('bad', s.failed, row.fw_upgrade.message || ''));
        }
        return el('span', {class: 'wfw-cell'}, parts);
    }

    function setStrings(strings) {
        Object.keys(strings || {}).forEach((k) => {
            s[k] = Array.isArray(strings[k]) ? strings[k].map((x) => u.decodeEntities(String(x))) : u.decodeEntities(String(strings[k]));
        });
    }

    window.OSPolicyWifiFirmware = {
        setStrings: setStrings, render: render, renderOverview: renderOverview, openPanel: openPanel, cell: cell,
        upgrade: (which) => load().then(() => upgrade(which, null)),
        load: load, on: (fn) => listeners.push(fn), state: () => data
    };
})(window, jQuery);
