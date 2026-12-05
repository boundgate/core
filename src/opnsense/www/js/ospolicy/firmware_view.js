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
 * System > Firmware & Updates: the firmware parts of the page (Overview card, Firmware, Plugins and Packages tabs,
 * firmware settings panel of the Update Settings tab). Everything goes through the stock firmware API
 * (/api/core/firmware/*, configd "firmware ..." actions); nothing here installs or removes packages by itself.
 *
 * Safety: updates, upgrades, reinstalls, plugin installs and removals only start after an explicit confirmation;
 * firmware updates show the reboot requirement, offer a configuration backup and need a ticked acknowledgement.
 * Nothing runs automatically. Values from the server are inserted as text; the changelog / major upgrade notes
 * (HTML signed by the project) are sanitised before they are shown.
 *
 *   OSPolicyFirmware.init({strings: {...}});
 *   OSPolicyFirmware.renderOverview(node) / renderFirmware(node) / renderPlugins(node) / renderPackages(node)
 *   OSPolicyFirmware.settingsPanel() -> {node, dirty(), save()}
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const u = OSP.util;
    const el = u.el;
    const icon = u.icon;
    const API = '/api/core/firmware/';

    let s = {};
    let info = null;
    let infoPromise = null;
    let status = null;
    let statusPromise = null;
    let checking = false;
    let lastLog = '';
    let diag = null;
    let job = null;
    const views = {};
    const listeners = [];

    /* ---------------------------------------------------------------------------------- helpers */

    /* "%s" placeholders; a missing template or value (failed check: fields absent) gives '' instead of "undefined" */
    function fmt(template, ...values) {
        let out = template === undefined || template === null ? '' : String(template);
        values.forEach((v) => { out = out.replace('%s', v === undefined || v === null ? '' : String(v)); });
        return out;
    }

    function api(method, path, body) {
        return new Promise((resolve, reject) => {
            const opts = {
                url: API + path,
                type: method,
                dataType: 'json',
                contentType: 'application/json',
                cache: false,
                success: (res) => resolve(res && typeof res === 'object' ? res : {}),
                error: (xhr) => reject(new Error((xhr && xhr.status ? xhr.status + ' ' : '') + (xhr && xhr.statusText ? xhr.statusText : 'request failed')))
            };
            if (method === 'POST') {
                opts.data = JSON.stringify(body || {});
            }
            $.ajax(opts);
        });
    }

    function chip(cls, iconCls, text, title) {
        return el('span', {class: ['opu-chip', 'opu-chip--' + cls], title: title || undefined}, [icon(iconCls), el('span', {text: text})]);
    }

    function kv(rows) {
        return el('dl', {class: 'opu-kv'}, rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== '').map((r) =>
            [el('dt', {text: r[0]}), el('dd', {}, r[1] instanceof Node ? r[1] : String(r[1]))]).flat());
    }

    function panel(title, body, extraHead) {
        return el('div', {class: 'opu-panel ofw-panel'}, [
            el('div', {class: 'opu-panel-head ofw-panel-head'}, [el('span', {text: title}), extraHead || null]),
            el('div', {class: 'opu-panel-body'}, body)
        ]);
    }

    function btn(cls, iconCls, text, onClick, extra) {
        return el('button', Object.assign({type: 'button', class: 'btn ' + cls, on: {click: onClick}}, extra || {}),
            [icon(iconCls), el('span', {text: text})]);
    }

    /* release version of a package version (26.7.10_2 -> 26.7.10), as the stock firmware page does */
    function release(version) {
        return String(version || '').replace(/[p_-].*/, '').replace(/\.0/, '');
    }

    /* signed HTML from the project (changelog, major upgrade notes): keep the markup, drop anything active */
    function safeHtml(html) {
        const doc = new DOMParser().parseFromString('<div>' + String(html || '') + '</div>', 'text/html');
        doc.querySelectorAll('script, style, iframe, object, embed, form, input, button, link, meta, base, svg').forEach((n) => n.remove());
        doc.querySelectorAll('*').forEach((n) => {
            Array.from(n.attributes).forEach((a) => {
                const name = a.name.toLowerCase();
                if (name.startsWith('on') || name === 'style' || name === 'srcset') {
                    n.removeAttribute(a.name);
                } else if ((name === 'href' || name === 'src') && !/^(https?:|#|\/)/i.test(a.value.trim())) {
                    n.removeAttribute(a.name);
                }
            });
            if (n.tagName === 'A') {
                n.setAttribute('target', '_blank');
                n.setAttribute('rel', 'noopener noreferrer');
            }
        });
        const wrap = el('div', {class: 'ofw-html'});
        Array.from(doc.body.firstChild ? doc.body.firstChild.childNodes : []).forEach((n) => wrap.appendChild(document.importNode(n, true)));
        return wrap;
    }

    function textDialog(title, text) {
        BootstrapDialog.show({
            title: title,
            message: $(el('pre', {class: 'ofw-pre ofw-pre--dialog', text: text || s.nothingFound})),
            size: BootstrapDialog.SIZE_WIDE,
            buttons: [{label: s.close, action: (d) => d.close()}]
        });
    }

    function errorDialog(text, d) {
        const node = d ? diagnosisNode(d) : null;
        BootstrapDialog.show({type: BootstrapDialog.TYPE_DANGER, title: s.fwTitle, message: $(el('div', {}, [el('div', {text: text}), node])),
            buttons: [{label: s.close, action: (d) => d.close()}]});
    }

    function on(fn) {
        listeners.push(fn);
    }

    function emit() {
        listeners.forEach((fn) => { try { fn(); } catch (e) { /* a view went away */ } });
        Object.keys(views).forEach((k) => { if (views[k] && views[k].isConnected) { paint(k); } });
    }

    /* ---------------------------------------------------------------------------------- data */

    function loadInfo(force) {
        if (!force && infoPromise) {
            return infoPromise;
        }
        infoPromise = api('GET', 'info').then((res) => {
            info = res;
            return res;
        }).catch((err) => {
            infoPromise = null;
            throw err;
        });
        return infoPromise;
    }

    /* status of the last check (GET: no new check, the stock API only probes on POST) */
    function loadStatus(force) {
        if (!force && statusPromise) {
            return statusPromise;
        }
        statusPromise = api('GET', 'status').then((res) => {
            status = res;
            if (res && res.status === 'error') {
                return loadDiagnosis().then(() => res);
            }
            diag = null;
            return res;
        }).catch((err) => {
            statusPromise = null;
            throw err;
        });
        return statusPromise;
    }

    /**
     * plain-language cause of a failed check / job from the stock firmware logs (os-policy updates API:
     * Diagnose.php, e.g. the mirror blocked by Geo Blocking); null when nothing is recognised
     */
    function loadDiagnosis() {
        return new Promise((resolve) => {
            $.ajax({url: '/api/policy_updates/items/firmware', type: 'GET', dataType: 'json', cache: false,
                success: (res) => resolve(res && res.diagnosis ? res.diagnosis : null), error: () => resolve(null)});
        }).then((d) => {
            diag = d && window.OSPolicyUpdates && window.OSPolicyUpdates.plainDiagnosis ? window.OSPolicyUpdates.plainDiagnosis(d) : d;
            return d;
        });
    }

    function diagnosisNode(d) {
        return window.OSPolicyUpdates && window.OSPolicyUpdates.diagnosis ? window.OSPolicyUpdates.diagnosis(d) : null;
    }

    function reload() {
        return Promise.all([loadInfo(true), loadStatus(true)]).then(emit, emit);
    }

    function product() {
        return (info && info.product) || (status && status.product) || {};
    }

    function lastCheck() {
        const check = product().product_check;
        return check && check.last_check ? check.last_check : '';
    }

    /** repositories of the product and of the platform (under its upstream or the product's name) */
    function trustedRepo(name) {
        const p = product();
        return name === 'OPNsense' || name === p.product_repository || name === p.product_platform_repository;
    }

    /**
     * the product itself: the core package when installed from the product repository, the os-policy plugin
     * package of earlier installations, else a manual installation (deploy script)
     */
    function ospolicy() {
        const p = product();
        if (p.product_repository && p.product_repository !== 'OPNsense' && p.product_id) {
            return {name: p.product_id, version: p.product_version || '', flatsize: '', comment: s.productDesc, installed: '1'};
        }
        const pkg = ((info && info.plugin) || []).find((x) => x.name === 'os-policy' || x.name === 'os-policy-devel');
        return pkg && pkg.installed === '1' ? pkg : null;
    }

    /** {cls, icon, text, detail}: state of the firmware as shown in chips */
    function fwState() {
        if (checking) {
            return {cls: 'run', icon: 'fa-refresh fa-spin', text: s.checking};
        }
        if (!status) {
            return {cls: 'off', icon: 'fa-hourglass-half', text: s.loading};
        }
        switch (status.status) {
            case 'update':
                return {cls: 'warn', icon: 'fa-arrow-circle-up', text: fmt(s.updatesAvailable, Object.keys(status.all_packages || {}).length),
                    reboot: status.status_reboot === '1'};
            case 'upgrade':
                return {cls: 'warn', icon: 'fa-arrow-circle-up', text: fmt(s.upgradeAvailable, status.upgrade_major_version || ''),
                    reboot: true};
            case 'error':
                return {cls: 'bad', icon: 'fa-times-circle', text: s.checkFailed, detail: diag ? diag.summary : status.status_msg};
            default:
                if (!product().product_check) {
                    return {cls: 'info', icon: 'fa-question-circle', text: s.notChecked};
                }
                return {cls: 'ok', icon: 'fa-check-circle', text: s.upToDate};
        }
    }

    function stateChips() {
        const st = fwState();
        return [chip(st.cls, st.icon, st.text, st.detail), st.reboot ? chip('bad', 'fa-power-off', s.rebootRequired) : null];
    }

    /** target version of a minor update (the product package), '' when unknown */
    function updateTarget() {
        if (!status || status.status !== 'update') {
            return '';
        }
        const pkgs = status.all_packages || {};
        const target = pkgs[status.product_target] || pkgs[product().product_id];
        return target && target.new && target.new !== 'N/A' ? target.new : '';
    }

    /* ---------------------------------------------------------------------------------- jobs (stock backend actions) */

    /**
     * start a backend action (check, update, upgrade, install/x, ...) and follow its log. Long running actions show the
     * log in a slide-out; the update check only updates the log panel and the status.
     */
    function runJob(path, title, quiet) {
        if (job) {
            errorDialog(s.busy);
            return Promise.resolve();
        }
        job = {path: path, title: title, quiet: !!quiet};
        if (path === 'check') {
            checking = true;
            emit();
        }
        if (!quiet) {
            openJobLayer(title);
        }
        return api('POST', path, {}).then((res) => {
            if (res.status && res.status !== 'ok') {
                finishJob(false, res.status_msg || s.startFailed);
                return;
            }
            window.setTimeout(trackJob, 600);
        }).catch((err) => finishJob(false, s.startFailed + ' ' + err.message));
    }

    function openJobLayer(title) {
        const pre = el('pre', {class: 'ofw-pre ofw-pre--log', 'aria-live': 'polite', text: s.starting});
        const line = el('div', {class: 'ofw-job-line'}, [icon('fa-refresh fa-spin'), el('span', {text: s.running})]);
        const closeBtn = btn('btn-default', 'fa-times', s.close, () => job && job.layer && !job.running ? job.layer.close() : null, {disabled: true});
        job.running = true;
        job.pre = pre;
        job.line = line;
        job.closeBtn = closeBtn;
        job.layer = OSP.Slideout.open({
            title: title,
            subtitle: s.fwTitle,
            body: [line, pre],
            footer: [closeBtn],
            size: 'wide',
            docked: false,
            onClose: () => { if (job && !job.running) { job = null; } }
        });
        job.layer.panel.classList.add('opu-slideout');
    }

    function showLog(text) {
        lastLog = text || '';
        if (job && job.pre) {
            const pre = job.pre;
            const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
            pre.textContent = lastLog || s.starting;
            if (stick) {
                pre.scrollTop = pre.scrollHeight;
            }
        }
        document.querySelectorAll('.ofw-lastlog').forEach((pre) => {
            pre.textContent = lastLog || s.noLog;
            pre.scrollTop = pre.scrollHeight;
        });
    }

    function trackJob() {
        api('GET', 'upgradestatus?v=' + Date.now()).then((res) => {
            if (res.log) {
                showLog(res.log);
            }
            if (res.status === 'done') {
                finishJob(true);
            } else if (res.status === 'reboot') {
                rebooting();
            } else {
                window.setTimeout(trackJob, 800);
            }
        }).catch(() => window.setTimeout(trackJob, 1500));
    }

    function finishJob(ok, message) {
        const j = job;
        checking = false;
        if (!j) {
            return;
        }
        j.running = false;
        if (j.layer) {
            u.append(u.clear(j.line), [icon(ok ? 'fa-check' : 'fa-exclamation-triangle'), el('span', {text: ok ? s.finished : (message || s.startFailed)})]);
            j.line.classList.add(ok ? 'is-ok' : 'is-bad');
            j.closeBtn.disabled = false;
        } else {
            job = null;
            if (!ok) {
                errorDialog(message || s.startFailed);
            }
        }
        if (j.layer === undefined) {
            job = null;
        }
        reload().then(() => {
            if (j.path === 'check' && status && status.status === 'error') {
                errorDialog(status.status_msg || s.checkFailed, diag);
            } else if (j.path !== 'check' && j.layer && /Permission denied|Operation not permitted|No address record|timed out|certificate|Unable to update|Unable to fetch|Error updating/i.test(lastLog)) {
                /* an update / upgrade / install that failed to download: explain it under the job line */
                loadDiagnosis().then((d) => {
                    const node = d ? diagnosisNode(d) : null;
                    if (node && j.line && j.line.parentNode) {
                        j.line.parentNode.insertBefore(node, j.line.nextSibling);
                    }
                });
            }
        });
    }

    function rebooting() {
        if (job && job.layer) {
            u.append(u.clear(job.line), [icon('fa-cog fa-spin'), el('span', {text: s.rebootingNow})]);
        }
        BootstrapDialog.show({
            type: BootstrapDialog.TYPE_INFO,
            title: s.rebootTitle,
            closable: false,
            message: $(el('div', {}, [el('span', {text: s.rebootWait + ' '}), icon('fa-cog fa-spin')])),
            onshow: () => window.setTimeout(waitForReboot, 45000)
        });
    }

    function waitForReboot() {
        $.ajax({url: '/', timeout: 2500}).fail(() => window.setTimeout(waitForReboot, 2500)).done(() => { window.location.href = '/'; });
    }

    /* a job may already run (started on another page or before a reload): follow it */
    function attachRunning() {
        return api('GET', 'running').then((res) => {
            if (res.status === 'busy' && !job) {
                job = {path: 'running', title: s.runningJob};
                openJobLayer(s.runningJob);
                trackJob();
            }
        }).catch(() => null);
    }

    /* ---------------------------------------------------------------------------------- firmware update confirmation */

    /** upgrade path: current -> target version; package-only updates keep the version */
    function pathLine(current, target, major, extra) {
        return el('div', {class: 'ofw-path'}, [
            el('span', {class: 'ofw-path-ver', text: current || ''}),
            icon('fa-long-arrow-right'),
            el('span', {class: 'ofw-path-ver ofw-path-ver--new', text: target || current || ''}),
            target ? null : el('span', {class: 'opu-muted', text: s.newVersions}),
            major ? el('span', {class: 'opu-chip opu-chip--warn opu-chip--sm', text: s.majorUpgrade}) : null,
            extra ? el('span', {class: 'opu-muted', text: extra}) : null
        ]);
    }

    function confirmUpdate(major) {
        if (!status || (status.status !== 'update' && status.status !== 'upgrade')) {
            return;
        }
        /* "Always reboot after a successful update" (firmware settings) makes every update a reboot */
        api('GET', 'get').then((res) => (res.firmware || {}).reboot === '1', () => false).then((always) => confirmDialog(major, always));
    }

    function confirmDialog(major, alwaysReboot) {
        const p = product();
        const reboot = major || status.status_reboot === '1' || alwaysReboot;
        const target = major ? status.upgrade_major_version : updateTarget();
        const count = Object.keys((major ? status.all_sets : status.all_packages) || {}).length;
        let backupDone = false;
        let dialog = null;
        const understood = el('input', {type: 'checkbox', on: {change: () => sync()}});
        const skip = el('input', {type: 'checkbox', on: {change: () => sync()}});
        const backupState = el('span', {class: 'opu-muted'});
        const sync = () => {
            const ok = understood.checked && (backupDone || skip.checked);
            if (dialog) {
                const b = dialog.getButton('ofw-go');
                if (b) {
                    b.toggleEnable(ok);
                }
            }
        };
        const manual = !ospolicy();
        const body = el('div', {class: 'ofw-confirm'}, [
            pathLine(p.product_version, target, major, fmt(major ? s.setsCount : s.pkgCount, count)),
            status.status_msg ? el('p', {text: status.status_msg}) : null,
            el('div', {class: ['opu-alert', reboot ? 'opu-alert--bad' : 'opu-alert--warn']}, [icon(reboot ? 'fa-power-off' : 'fa-exclamation-triangle'),
                el('span', {text: major ? s.rebootMajor : (reboot ? s.rebootUpdate : s.noRebootUpdate)})]),
            manual ? el('div', {class: 'opu-alert opu-alert--warn'}, [icon('fa-wrench'), el('span', {text: s.manualInstallWarn})]) : null,
            el('ol', {class: 'ofw-steps'}, [
                el('li', {}, [
                    el('div', {text: s.stepBackup}),
                    el('div', {class: 'ofw-step-actions'}, [
                        el('a', {class: 'btn btn-default btn-sm', href: '/api/policy_config/revisions/download/current', download: '',
                            on: {click: () => {
                                backupDone = true;
                                backupState.textContent = s.backupStarted;
                                sync();
                            }}}, [icon('fa-download'), el('span', {text: s.downloadBackup})]),
                        backupState
                    ]),
                    el('label', {class: 'ofw-check'}, [skip, el('span', {text: s.skipBackup})])
                ]),
                el('li', {}, [
                    el('label', {class: 'ofw-check'}, [understood, el('span', {text: reboot ? s.ackReboot : s.ackRestart})])
                ])
            ])
        ]);
        dialog = BootstrapDialog.show({
            type: BootstrapDialog.TYPE_WARNING,
            title: major ? fmt(s.upgradeTitle, target) : s.updateTitle,
            message: $(body),
            buttons: [{
                id: 'ofw-go',
                label: major ? s.upgradeNow : (reboot ? s.updateReboot : s.updateNow),
                cssClass: 'btn-warning',
                action: (d) => {
                    d.close();
                    runJob(major ? 'upgrade' : 'update', major ? fmt(s.upgradeTitle, target) : s.updateTitle);
                }
            }, {label: s.cancel, action: (d) => d.close()}],
            onshown: () => sync()
        });
        sync();
    }

    function confirmMajorNotes() {
        if (status && status.upgrade_major_message) {
            BootstrapDialog.show({
                type: BootstrapDialog.TYPE_WARNING,
                title: s.upgradeNotes,
                message: $(safeHtml($('<textarea/>').html(status.upgrade_major_message).text())),
                buttons: [{label: s.continue, cssClass: 'btn-warning', action: (d) => { d.close(); confirmUpdate(true); }},
                    {label: s.cancel, action: (d) => d.close()}]
            });
        } else {
            confirmUpdate(true);
        }
    }

    /* ---------------------------------------------------------------------------------- overview card */

    function renderOverview(node) {
        views.overview = node;
        paint('overview');
        Promise.all([loadInfo(), loadStatus()]).then(emit, () => paint('overview'));
    }

    function paintOverview(node) {
        const p = product();
        const check = p.product_check || {};
        const plugins = ((info && info.plugin) || []).filter((x) => x.installed === '1');
        const os = ospolicy();
        u.append(u.clear(node), [
            el('div', {class: 'ofw-card-head'}, [icon('fa-microchip'), el('span', {text: s.fwTitle})]),
            el('div', {class: 'ofw-card-ver'}, [
                el('span', {class: 'ofw-ver', text: [p.product_name, p.product_display_version || p.product_version].filter(Boolean).join(' ') || '—'}),
                p.product_nickname ? el('span', {class: 'opu-muted', text: ' ' + p.product_nickname}) : null
            ]),
            el('div', {class: 'ofw-chips'}, stateChips()),
            kv([
                [s.build, p.product_hash],
                [s.osVersion, check.os_version],
                [s.arch, p.product_arch],
                [s.lastCheck, lastCheck() || s.never],
                [s.plugins, plugins.length ? String(plugins.length) : null],
                [s.ospolicy, os ? os.version : s.manualInstall]
            ]),
            el('div', {class: 'ofw-card-actions'}, [
                btn('btn-default', checking ? 'fa-refresh fa-spin' : 'fa-search', s.checkNow, () => runJob('check', s.checkNow, true), {disabled: checking || !!job}),
                el('a', {class: 'btn btn-default', href: '#firmware'}, [icon('fa-arrow-right'), el('span', {text: s.openFirmware})])
            ])
        ]);
    }

    /* ---------------------------------------------------------------------------------- firmware tab */

    let changelogAll = false;
    const openNotes = {};

    function renderFirmware(node) {
        views.firmware = node;
        paint('firmware');
        Promise.all([loadInfo(), loadStatus()]).then(emit, (err) => {
            u.append(u.clear(node), el('div', {class: 'opu-alert opu-alert--bad', text: s.loadFailed + ' ' + err.message}));
        });
        api('GET', 'upgradestatus?v=' + Date.now()).then((res) => showLog(res.log || '')).catch(() => null);
    }

    function updatesTable(rows) {
        const list = Object.keys(rows || {}).map((k) => rows[k]);
        return el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable ofw-table'}, [
            el('thead', {}, el('tr', {}, [s.colPackage, s.colCurrent, s.colNew, s.colAction, s.colRepo].map((t) => el('th', {text: t})))),
            el('tbody', {}, list.map((r) => el('tr', {}, [
                el('td', {class: 'ofw-name', text: r.name}), el('td', {text: r.old}), el('td', {class: 'ofw-new', text: r.new}),
                el('td', {}, el('span', {class: 'opu-chip opu-chip--sm opu-chip--' + (r.reason === s.reasonObsolete ? 'off' : 'info'), text: r.reason})),
                el('td', {text: r.repository})
            ])))
        ]));
    }

    function changelogSection() {
        const p = product();
        const installed = release(p.product_version);
        const rows = (info && info.changelog) || [];
        if (!rows.length) {
            return el('div', {class: 'opu-muted', text: s.noChangelog});
        }
        const shown = changelogAll ? rows : rows.slice(0, 8);
        const body = [];
        shown.forEach((r) => {
            const open = openNotes[r.version];
            const isInstalled = r.version === installed;
            const toggle = el('button', {type: 'button', class: 'btn btn-default btn-xs', 'aria-expanded': open ? 'true' : 'false',
                on: {click: () => toggleNotes(r.version)}}, [icon(open ? 'fa-chevron-up' : 'fa-book'), el('span', {text: open ? s.hideNotes : s.viewNotes})]);
            body.push(el('tr', {class: isInstalled ? 'ofw-tr--current' : ''}, [
                el('td', {}, [el('strong', {text: r.version}), isInstalled ? el('span', {class: 'opu-chip opu-chip--ok opu-chip--sm', text: s.installed}) : null]),
                el('td', {text: r.date || ''}),
                el('td', {class: 'opu-td-act'}, toggle)
            ]));
            if (open) {
                body.push(el('tr', {class: 'ofw-notes-row'}, el('td', {colspan: '3'}, open === true ? el('div', {class: 'opu-muted'}, [icon('fa-spinner fa-pulse'), s.loading]) : open)));
            }
        });
        const nodes = [el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable ofw-table'}, [
            el('thead', {}, el('tr', {}, [el('th', {text: s.colVersion}), el('th', {text: s.colDate}), el('th')])),
            el('tbody', {}, body)
        ]))];
        if (!changelogAll && rows.length > shown.length) {
            nodes.push(el('button', {type: 'button', class: 'btn btn-link ofw-more', on: {click: () => { changelogAll = true; paint('firmware'); }}},
                fmt(s.showAllVersions, rows.length)));
        }
        return el('div', {}, nodes);
    }

    function toggleNotes(version) {
        if (openNotes[version]) {
            delete openNotes[version];
            paint('firmware');
            return;
        }
        openNotes[version] = true;
        paint('firmware');
        api('POST', 'changelog/' + encodeURIComponent(version), {}).then((res) => {
            if (!openNotes[version]) {
                return;
            }
            openNotes[version] = res.status === 'ok' && res.html
                ? safeHtml($('<textarea/>').html(res.html).text()) : el('div', {class: 'opu-muted', text: s.noNotes});
            paint('firmware');
        }).catch(() => {
            openNotes[version] = el('div', {class: 'opu-muted', text: s.noNotes});
            paint('firmware');
        });
    }

    function auditMenu(anchor) {
        document.querySelectorAll('.opu-menu').forEach((m) => m.remove());
        const items = [['health', 'fa-heartbeat', s.auditHealth], ['connection', 'fa-plug', s.auditConnection],
            ['audit', 'fa-shield', s.auditSecurity], ['cleanup', 'fa-eraser', s.auditCleanup]];
        const menu = el('div', {class: 'opu-menu', role: 'menu'}, items.map(([path, ic, label]) =>
            el('button', {type: 'button', class: 'opu-menu-item', role: 'menuitem', on: {click: () => {
                menu.remove();
                runJob(path, label);
            }}}, [icon(ic), el('span', {text: label})])));
        anchor.parentNode.appendChild(menu);
        menu.querySelector('button').focus();
        window.setTimeout(() => document.addEventListener('click', () => menu.remove(), {once: true}), 0);
    }

    function paintFirmware(node) {
        const p = product();
        const check = p.product_check || {};
        const st = status || {};
        const busy = checking || !!job;
        const canUpdate = st.status === 'update';
        const canUpgrade = st.status === 'upgrade';
        const target = canUpgrade ? st.upgrade_major_version : updateTarget();

        const current = panel(s.currentVersion, [
            el('div', {class: 'ofw-current'}, [
                el('div', {class: 'ofw-ver', text: [p.product_name, p.product_display_version || p.product_version].filter(Boolean).join(' ') || '—'}),
                el('div', {class: 'opu-muted', text: p.product_nickname || ''}),
                el('div', {class: 'ofw-chips'}, stateChips())
            ]),
            kv([
                [s.build, p.product_hash],
                [s.series, p.product_series],
                [s.osVersion, check.os_version],
                [s.arch, p.product_arch],
                [s.releaseType, p.product_tier ? fmt(s.tier, p.product_tier) : null],
                [s.mirror, p.product_mirror],
                [s.repositories, p.product_repos],
                [s.lastCheck, lastCheck() || s.never]
            ].concat(Object.keys(p.product_license || {}).map((k) => [s.licence + ': ' + k, p.product_license[k]])))
        ]);

        const updBody = [];
        if (canUpdate || canUpgrade) {
            updBody.push(pathLine(p.product_version, target, canUpgrade));
            updBody.push(el('p', {class: 'ofw-msg', text: st.status_msg || ''}));
            if (canUpgrade || st.status_reboot === '1') {
                updBody.push(el('div', {class: 'opu-alert opu-alert--bad'}, [icon('fa-power-off'), el('span', {text: canUpgrade ? s.rebootMajor : s.rebootUpdate})]));
            }
            updBody.push(updatesTable(canUpgrade ? st.all_sets : st.all_packages));
            updBody.push(el('div', {class: 'ofw-actions'}, [
                canUpdate ? btn('btn-primary', 'fa-download', st.status_reboot === '1' ? s.updateReboot : s.updateFirmware, () => confirmUpdate(false), {disabled: busy}) : null,
                canUpgrade ? btn('btn-primary', 'fa-level-up', fmt(s.upgradeTo, target), confirmMajorNotes, {disabled: busy}) : null,
                el('span', {class: 'opu-muted ofw-never-auto', text: s.neverAutomatic})
            ]));
        } else if (st.status === 'error') {
            updBody.push(el('div', {class: 'opu-alert opu-alert--bad'}, [icon('fa-times-circle'), el('span', {text: st.status_msg || s.checkFailed})]));
            const dn = diag ? diagnosisNode(diag) : null;
            if (dn) {
                updBody.push(dn);
            }
        } else if (!p.product_check) {
            updBody.push(el('p', {class: 'opu-muted', text: s.checkFirst}));
        } else {
            updBody.push(el('div', {class: 'ofw-uptodate'}, [icon('fa-check-circle'), el('span', {text: st.status_msg || s.upToDate})]));
        }
        const available = panel(s.availableUpdates, updBody,
            btn('btn-default btn-sm', checking ? 'fa-refresh fa-spin' : 'fa-search', checking ? s.checking : s.checkNow, () => runJob('check', s.checkNow, true), {disabled: busy}));

        const notes = panel(s.releaseNotes, changelogSection());

        const auditBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm', 'aria-haspopup': 'true', disabled: busy,
            on: {click: () => auditMenu(auditBtn)}}, [icon('fa-stethoscope'), el('span', {text: s.audit + ' '}), el('span', {class: 'caret'})]);
        const logPanel = panel(s.activityLog, [
            el('pre', {class: 'ofw-pre ofw-pre--log ofw-lastlog', text: lastLog || s.noLog})
        ], el('span', {class: 'btn-group ofw-head-tools'}, [
            p.product_log ? btn('btn-default btn-sm', 'fa-history', s.upgradeLog, () => api('POST', 'log/0', {}).then((r) => textDialog(s.upgradeLog, r.log))) : null,
            auditBtn
        ]));

        const os = ospolicy();
        const side = el('aside', {class: 'opu-side'}, [
            el('div', {class: 'opu-side-title', text: s.fwTitle}),
            el('div', {class: 'ofw-chips'}, stateChips()),
            el('div', {class: 'opu-side-line'}, [el('span', {text: s.lastCheck + ': '}), el('strong', {text: lastCheck() || s.never})]),
            el('div', {class: 'btn-group opu-side-actions'}, [
                btn('btn-default opu-update-all', checking ? 'fa-refresh fa-spin' : 'fa-search', s.checkNow, () => runJob('check', s.checkNow, true), {disabled: busy})
            ]),
            el('div', {class: 'opu-side-title', text: s.backup}),
            el('div', {class: 'opu-side-line opu-muted', text: s.backupHelp}),
            el('a', {class: 'opu-side-link', href: '/api/policy_config/revisions/download/current', download: ''}, [icon('fa-download'), el('span', {text: s.downloadBackup})]),
            el('a', {class: 'opu-side-link', href: '/ui/policy_config/backup'}, [icon('fa-history'), el('span', {text: s.backupPage})]),
            el('div', {class: 'opu-side-title', text: s.ospolicy}),
            el('div', {class: 'opu-side-line' + (os ? '' : ' opu-muted'), text: os ? fmt(s.ospolicyPkg, os.version) : s.manualInstallShort}),
            el('div', {class: 'opu-side-title', text: s.related}),
            el('a', {class: 'opu-side-link', href: '#settings-firmware'}, [icon('fa-cog'), el('span', {text: s.linkFwSettings})]),
            el('a', {class: 'opu-side-link', href: '/ui/diagnostics/log/core/pkg'}, [icon('fa-file-text-o'), el('span', {text: s.linkPkgLog})]),
            el('a', {class: 'opu-side-link', href: '/ui/core/firmware'}, [icon('fa-external-link'), el('span', {text: s.linkStock})])
        ]);

        u.append(u.clear(node), el('div', {class: 'opu-layout'}, [
            el('div', {class: 'opu-main content-box ofw-main'}, [current, available, notes, logPanel]),
            side
        ]));
        showLog(lastLog);
    }

    /* ---------------------------------------------------------------------------------- plugins tab */

    let pluginFilter = 'installed';
    let pluginSearch = '';

    function renderPlugins(node) {
        views.plugins = node;
        paint('plugins');
        loadInfo().then(emit, (err) => u.append(u.clear(node), el('div', {class: 'opu-alert opu-alert--bad', text: s.loadFailed + ' ' + err.message})));
    }

    function pluginState(r) {
        if (r.installed === '1' && r.configured === '0') {
            return ['warn', s.misconfigured];
        }
        if (r.installed === '0' && r.configured === '1') {
            return ['bad', s.missing];
        }
        if (r.installed === '1') {
            return r.provided === '0' ? ['warn', s.orphaned] : ['ok', s.installed];
        }
        return ['off', s.available];
    }

    function confirmAction(title, message, okLabel, onOk, danger) {
        BootstrapDialog.show({
            type: danger ? BootstrapDialog.TYPE_DANGER : BootstrapDialog.TYPE_WARNING,
            title: title,
            message: $(el('div', {}, message)),
            buttons: [{label: okLabel, cssClass: danger ? 'btn-danger' : 'btn-warning', action: (d) => { d.close(); onOk(); }},
                {label: s.cancel, action: (d) => d.close()}]
        });
    }

    function toolbar(searchValue, onSearch, pills, active, onPill, count) {
        const input = el('input', {type: 'search', class: 'form-control ofw-search', placeholder: s.search, value: searchValue,
            'aria-label': s.search, on: {input: () => onSearch(input.value)}});
        return el('div', {class: 'ofw-toolbar'}, [
            pills ? el('div', {class: 'opu-pills', role: 'group'}, pills.map(([key, label]) => el('button', {type: 'button',
                class: ['opu-pill', key === active ? 'is-active' : ''], 'aria-pressed': key === active ? 'true' : 'false', text: label,
                on: {click: () => onPill(key)}}))) : null,
            el('div', {class: 'ofw-search-wrap'}, [icon('fa-search'), input]),
            el('span', {class: 'opu-muted ofw-count', text: count})
        ]);
    }

    function paintPlugins(node) {
        const all = ((info && info.plugin) || []).slice();
        const os = ospolicy();
        const q = pluginSearch.trim().toLowerCase();
        // only the product theme ships: theme plugins are not offered (they conflict with the core package)
        let rows = all.filter((r) => r !== os && !/^os-theme-/.test(r.name));
        if (pluginFilter === 'installed') {
            rows = rows.filter((r) => r.installed === '1' || r.configured === '1');
        } else if (pluginFilter === 'available') {
            rows = rows.filter((r) => r.installed !== '1');
        }
        if (q) {
            rows = rows.filter((r) => (r.name + ' ' + r.comment).toLowerCase().indexOf(q) !== -1);
        }
        const broken = all.filter((r) => (r.installed === '1' && r.configured === '0') || (r.installed === '0' && r.configured === '1'));
        const missing = all.some((r) => r.installed === '0' && r.configured === '1');
        const busy = !!job;

        const pinned = el('tr', {class: 'ofw-tr--pinned'}, [
            el('td', {}, [icon('fa-thumb-tack ofw-pin'), el('strong', {text: os ? os.name : s.ospolicy})]),
            el('td', {text: os ? os.version : '—'}),
            el('td', {text: os ? os.flatsize : ''}),
            el('td', {}, os ? chip('ok', 'fa-check', s.installed) : chip('info', 'fa-wrench', s.manualInstall)),
            el('td', {class: 'ofw-desc', text: os ? u.decodeEntities(os.comment || '') : s.ospolicyDesc}),
            el('td', {class: 'opu-td-act'}, os ? el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.info, 'aria-label': s.info,
                on: {click: () => api('POST', 'details/' + encodeURIComponent(os.name), {}).then((r) => textDialog(os.name, r.details))}}, icon('fa-info-circle')) : null)
        ]);

        const body = rows.map((r) => {
            const [cls, label] = pluginState(r);
            const installed = r.installed === '1';
            return el('tr', {class: installed ? '' : 'ofw-tr--muted'}, [
                el('td', {class: 'ofw-name', text: r.name}),
                el('td', {text: r.version}),
                el('td', {text: r.flatsize}),
                el('td', {}, el('span', {class: 'opu-chip opu-chip--sm opu-chip--' + cls, text: label})),
                el('td', {class: 'ofw-desc', text: u.decodeEntities(r.comment || '')}),
                el('td', {class: 'opu-td-act'}, [
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.info, 'aria-label': s.info,
                        on: {click: () => api('POST', 'details/' + encodeURIComponent(r.name), {}).then((res) => textDialog(r.name, res.details))}}, icon('fa-info-circle')),
                    installed
                        ? el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.remove, 'aria-label': s.remove, disabled: busy,
                            on: {click: () => confirmAction(s.removeTitle, [el('p', {text: fmt(s.removeMsg, r.name)})], s.remove,
                                () => runJob('remove/' + encodeURIComponent(r.name), fmt(s.removing, r.name)), true)}}, icon('fa-trash'))
                        : el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.install, 'aria-label': s.install, disabled: busy,
                            on: {click: () => confirmAction(s.installTitle, [el('p', {text: fmt(s.installMsg, r.name, r.version)}),
                                !trustedRepo(r.repository) ? el('div', {class: 'opu-alert opu-alert--warn'}, [icon('fa-exclamation-triangle'), el('span', {text: s.thirdParty})]) : null],
                            s.install, () => runJob('install/' + encodeURIComponent(r.name), fmt(s.installing, r.name)))}}, icon('fa-plus'))
                ])
            ]);
        });

        const nodes = [
            toolbar(pluginSearch, (v) => { pluginSearch = v; paintPluginsKeepFocus(node); },
                [['installed', s.filterInstalled], ['available', s.filterAvailable], ['all', s.filterAll]], pluginFilter,
                (k) => { pluginFilter = k; paint('plugins'); }, fmt(s.shownOf, rows.length, all.length))
        ];
        if (broken.length) {
            nodes.push(el('div', {class: 'opu-alert opu-alert--warn ofw-alert-actions'}, [icon('fa-exclamation-triangle'),
                el('span', {text: fmt(s.pluginsBroken, broken.map((r) => r.name).join(', '))}),
                missing ? btn('btn-default btn-xs', 'fa-download', s.syncPlugins, () => confirmAction(s.syncPlugins, [el('p', {text: s.syncPluginsMsg})],
                    s.syncPlugins, () => runJob('syncPlugins', s.syncPlugins)), {disabled: busy}) : null,
                btn('btn-default btn-xs', 'fa-refresh', s.resyncPlugins, () => confirmAction(s.resyncPlugins, [el('p', {text: s.resyncPluginsMsg})],
                    s.resyncPlugins, () => runJob('resyncPlugins', s.resyncPlugins)), {disabled: busy})
            ]));
        }
        if (!all.length || (pluginFilter !== 'installed' && !all.some((r) => r.installed !== '1') && status && status.status === 'error')) {
            /* no catalogue (never checked, or the last check failed): only the installed plugins are known */
            nodes.push(el('div', {class: 'opu-alert opu-alert--info'}, [icon('fa-info-circle'), el('span', {text: s.pluginsCheckFirst})]));
        }
        nodes.push(el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable ofw-table ofw-table--plugins'}, [
            el('thead', {}, el('tr', {}, [s.colName, s.colVersion, s.colSize, s.colStatus, s.colDesc, ''].map((t) => el('th', {text: t})))),
            el('tbody', {}, [pinned].concat(body.length ? body : [el('tr', {}, el('td', {colspan: '6', class: 'opu-muted', text: s.noMatches}))]))
        ])));
        u.append(u.clear(node), el('div', {class: 'content-box opu-main ofw-main'}, nodes));
    }

    function paintPluginsKeepFocus(node) {
        paintKeepFocus(node, () => paint('plugins'));
    }

    function paintKeepFocus(node, fn) {
        const active = document.activeElement;
        const wasSearch = active && active.classList.contains('ofw-search') && node.contains(active);
        const pos = wasSearch ? active.selectionStart : 0;
        fn();
        if (wasSearch) {
            const input = node.querySelector('.ofw-search');
            if (input) {
                input.focus();
                input.setSelectionRange(pos, pos);
            }
        }
    }

    /* ---------------------------------------------------------------------------------- packages tab */

    let pkgSearch = '';
    let pkgAll = false;
    const PKG_PAGE = 150;

    function renderPackages(node) {
        views.packages = node;
        paint('packages');
        loadInfo().then(emit, (err) => u.append(u.clear(node), el('div', {class: 'opu-alert opu-alert--bad', text: s.loadFailed + ' ' + err.message})));
    }

    function reinstall(name) {
        const sets = name === 'kernel' || name === 'base';
        confirmAction(s.reinstallTitle, [
            el('p', {text: fmt(s.reinstallMsg, name)}),
            sets ? el('div', {class: 'opu-alert opu-alert--bad'}, [icon('fa-power-off'), el('span', {text: s.reinstallReboot})]) : null
        ], sets ? s.reinstallRebootBtn : s.reinstall, () => runJob('reinstall/' + encodeURIComponent(name), fmt(s.reinstalling, name)), sets);
    }

    function paintPackages(node) {
        const all = ((info && info.package) || []).filter((r) => r.installed === '1');
        const q = pkgSearch.trim().toLowerCase();
        const rows = q ? all.filter((r) => (r.name + ' ' + r.comment + ' ' + r.origin).toLowerCase().indexOf(q) !== -1) : all;
        const shown = pkgAll || q ? rows : rows.slice(0, PKG_PAGE);
        const busy = !!job;
        const body = shown.map((r) => {
            const locked = r.locked === '1';
            return el('tr', {}, [
                el('td', {class: 'ofw-name'}, [el('span', {text: r.name}), locked ? el('span', {class: 'opu-chip opu-chip--sm opu-chip--warn', title: s.lockedHelp}, [icon('fa-lock'), el('span', {text: s.locked})]) : null]),
                el('td', {text: r.version}),
                el('td', {text: r.flatsize}),
                el('td', {text: r.repository}),
                el('td', {text: r.license}),
                el('td', {class: 'ofw-desc', text: u.decodeEntities(r.comment || '')}),
                el('td', {class: 'opu-td-act'}, [
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.licence, 'aria-label': s.licence,
                        on: {click: () => api('POST', 'license/' + encodeURIComponent(r.name), {}).then((res) => textDialog(fmt(s.licenceOf, r.name), res.license))}}, icon('fa-balance-scale')),
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', title: s.reinstall, 'aria-label': s.reinstall, disabled: busy,
                        on: {click: () => reinstall(r.name)}}, icon('fa-recycle')),
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', title: locked ? s.unlock : s.lock, 'aria-label': locked ? s.unlock : s.lock, disabled: busy,
                        on: {click: () => confirmAction(locked ? s.unlock : s.lock, [el('p', {text: fmt(locked ? s.unlockMsg : s.lockMsg, r.name)})],
                            locked ? s.unlock : s.lock, () => runJob((locked ? 'unlock/' : 'lock/') + encodeURIComponent(r.name), (locked ? s.unlock : s.lock) + ': ' + r.name))}},
                    icon(locked ? 'fa-lock' : 'fa-unlock'))
                ])
            ]);
        });
        const nodes = [
            toolbar(pkgSearch, (v) => { pkgSearch = v; paintKeepFocus(node, () => paint('packages')); }, null, null, null, fmt(s.shownOf, shown.length, all.length)),
            el('div', {class: 'opu-alert opu-alert--info'}, [icon('fa-info-circle'), el('span', {text: s.packagesHelp})]),
            el('div', {class: 'opu-subtable-wrap'}, el('table', {class: 'opu-subtable ofw-table ofw-table--packages'}, [
                el('thead', {}, el('tr', {}, [s.colName, s.colVersion, s.colSize, s.colRepo, s.licence, s.colDesc, ''].map((t) => el('th', {text: t})))),
                el('tbody', {}, body.length ? body : [el('tr', {}, el('td', {colspan: '7', class: 'opu-muted', text: info ? s.noMatches : s.loading}))])
            ]))
        ];
        if (shown.length < rows.length) {
            nodes.push(el('button', {type: 'button', class: 'btn btn-link ofw-more', on: {click: () => { pkgAll = true; paint('packages'); }}},
                fmt(s.showAllPackages, rows.length)));
        }
        u.append(u.clear(node), el('div', {class: 'content-box opu-main ofw-main'}, nodes));
    }

    /* ---------------------------------------------------------------------------------- firmware settings panel */

    /**
     * mirror / flavour / release type / subscription / reboot / auxiliary repository (stock firmware settings).
     * The subscription key is kept in memory only, never put into the form; an empty field keeps it.
     * @return {node, dirty(), save(), reset()}
     */
    function settingsPanel() {
        let opts = null;
        let conf = null;
        let initial = '';
        let clearSub = false;
        const st = {};
        const body = el('div', {class: 'ofw-settings'}, el('div', {class: 'opu-muted'}, [icon('fa-spinner fa-pulse'), el('span', {text: s.loading})]));
        const node = el('div', {class: 'opu-panel', id: 'ofw_settings'}, [
            el('div', {class: 'opu-panel-head', text: s.fwSettings}),
            el('div', {class: 'opu-panel-body'}, body)
        ]);

        const snapshot = () => JSON.stringify(st) + (clearSub ? '1' : '0');

        function selectRow(label, help, options, key, customLabel) {
            const known = Object.prototype.hasOwnProperty.call(options, st[key]);
            const sel = el('select', {'data-osp-dropdown': 'auto', class: 'form-control opu-select ofw-select', 'aria-label': label});
            Object.keys(options).forEach((k) => sel.appendChild(el('option', {value: k, text: options[k], selected: known && k === st[key]})));
            let custom = null;
            if (customLabel) {
                sel.appendChild(el('option', {value: '\u0000custom', text: s.custom, selected: !known}));
                custom = el('input', {type: 'text', class: 'form-control ofw-custom', value: known ? '' : st[key], placeholder: customLabel,
                    'aria-label': customLabel, style: {display: known ? 'none' : ''}, on: {input: () => { st[key] = custom.value.trim(); }}});
            }
            sel.addEventListener('change', () => {
                if (sel.value === '\u0000custom') {
                    custom.style.display = '';
                    st[key] = custom.value.trim();
                    custom.focus();
                } else {
                    if (custom) {
                        custom.style.display = 'none';
                    }
                    st[key] = sel.value;
                }
                paintSub();
            });
            return el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: label}),
                el('div', {class: 'opu-row-field'}, [sel, custom, el('div', {class: 'opu-help', text: help})])]);
        }

        const subRow = el('div', {class: 'opu-row'});
        function paintSub() {
            const needs = (opts.families_has_subscription || []).indexOf(st.type) !== -1 ||
                (st.flavour !== '' && (opts.flavours_has_subscription || []).indexOf(st.flavour) !== -1) || (conf && conf.subscription);
            subRow.style.display = needs ? '' : 'none';
            if (subRow.childNodes.length) {
                return;
            }
            const stored = conf && conf.subscription !== '';
            const input = el('input', {type: 'password', class: 'form-control ofw-secret', autocomplete: 'new-password', 'aria-label': s.subscription,
                placeholder: stored ? s.keyStoredPh : '', on: {input: () => { st.subscription = input.value.trim(); }}});
            const help = el('div', {class: 'opu-help', text: stored ? s.keyStored : s.subscriptionHelp});
            const rm = stored ? el('button', {type: 'button', class: 'btn btn-link btn-xs ofw-remove-key', on: {click: () => {
                clearSub = !clearSub;
                rm.textContent = clearSub ? s.keepKey : s.removeKey;
                help.textContent = clearSub ? s.keyWillBeRemoved : s.keyStored;
                input.disabled = clearSub;
            }}, text: s.removeKey}) : null;
            u.append(subRow, [el('div', {class: 'opu-row-label', text: s.subscription}), el('div', {class: 'opu-row-field'}, [
                el('div', {class: 'opu-inline'}, [input, rm]), help])]);
        }

        function switchRow(label, text, key) {
            const input = el('input', {type: 'checkbox', class: 'osp-switch-input', checked: st[key] === '1', on: {change: () => { st[key] = input.checked ? '1' : '0'; }}});
            return el('div', {class: 'opu-row'}, [el('div', {class: 'opu-row-label', text: label}), el('div', {class: 'opu-row-field'},
                el('label', {class: 'osp-switch opu-switch'}, [input, el('span', {class: 'osp-switch-track'}, el('span', {class: 'osp-switch-thumb'})),
                    el('span', {class: 'opu-switch-label', text: text})]))]);
        }

        function paintForm() {
            u.clear(subRow);
            u.append(u.clear(body), [
                selectRow(s.releaseTypeLabel, s.releaseTypeHelp, opts.families || {}, 'type', null),
                selectRow(s.mirror, s.mirrorHelp, opts.mirrors || {}, 'mirror', 'https://'),
                selectRow(s.flavour, s.flavourHelp, opts.flavours || {}, 'flavour', s.flavour),
                subRow,
                switchRow(s.reboot, s.rebootAlways, 'reboot'),
                switchRow(s.auxRepo, s.auxRepoText, 'aux'),
                el('div', {class: 'opu-help ofw-settings-note'}, [icon('fa-info-circle'), el('span', {text: s.fwSettingsNote})])
            ]);
            paintSub();
        }

        function load() {
            return Promise.all([api('GET', 'get_options'), api('GET', 'get')]).then(([o, c]) => {
                opts = o || {};
                conf = (c && c.firmware) || {};
                ['mirror', 'flavour', 'type', 'reboot', 'aux'].forEach((k) => { st[k] = String(conf[k] || (k === 'reboot' || k === 'aux' ? '0' : '')); });
                st.subscription = '';
                clearSub = false;
                initial = snapshot();
                paintForm();
            }).catch((err) => u.append(u.clear(body), el('div', {class: 'opu-alert opu-alert--bad', text: s.loadFailed + ' ' + err.message})));
        }

        load();
        return {
            node: node,
            dirty: () => opts !== null && snapshot() !== initial,
            reset: load,
            save: () => {
                const payload = {mirror: st.mirror, flavour: st.flavour, type: st.type, reboot: st.reboot, aux: st.aux,
                    subscription: clearSub ? '' : (st.subscription || conf.subscription || '')};
                return api('POST', 'set', {firmware: payload}).then((res) => {
                    if (res.status !== 'ok') {
                        const msgs = (res.status_msg || []).map((m) => $('<textarea/>').html(m).text());
                        throw new Error(msgs.join(' ') || s.saveFailed);
                    }
                    infoPromise = null;
                    statusPromise = null;
                    return load().then(reload);
                });
            }
        };
    }

    /* ---------------------------------------------------------------------------------- dispatch */

    function paint(name) {
        const node = views[name];
        if (!node || !node.isConnected) {
            return;
        }
        ({overview: paintOverview, firmware: paintFirmware, plugins: paintPlugins, packages: paintPackages})[name](node);
    }

    function init(cfg) {
        s = Object.assign({}, cfg.strings || {});
        Object.keys(s).forEach((k) => {
            if (typeof s[k] === 'string') {
                s[k] = u.decodeEntities(s[k]);
            }
        });
        attachRunning();
    }

    window.OSPolicyFirmware = {
        init: init,
        on: on,
        state: () => ({status: status, info: info, fw: fwState(), checking: checking, running: !!job}),
        load: () => Promise.all([loadInfo(), loadStatus()]).then(emit),
        check: () => runJob('check', s.checkNow, true),
        renderOverview: renderOverview,
        renderFirmware: renderFirmware,
        renderPlugins: renderPlugins,
        renderPackages: renderPackages,
        settingsPanel: settingsPanel
    };
})(window, jQuery);
