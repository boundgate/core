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
 * System > Configuration > Backup & Restore (/ui/policy_config/backup): tabs Backup, Restore and Remote Backup
 * (only when a backup provider plugin is installed). API: /api/policy_config/backup/*.
 * Every value enters the DOM as text (OSPolicy.util.el).
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const API = '/api/policy_config/backup/';
    let tr = {};

    /* file upload: a button that opens the browser's file chooser, the chosen file's name next to it */
    OSP.widgets.pcfFile = function (field, fs) {
        const input = el('input', {
            type: 'file',
            class: 'pcf-file-input',
            id: fs.inputId(field),
            accept: field.accept || undefined,
            on: {change: () => { paint(); fs.changed(field.id); }}
        });
        const name = el('span', {class: 'pcf-file-name'});
        const button = el('label', {class: 'btn btn-default pcf-file-btn', for: input.id}, [
            icon('fa-upload'), el('span', {text: tr.upload})
        ]);
        function file() {
            return input.files && input.files[0] ? input.files[0] : null;
        }
        function paint() {
            const f = file();
            name.textContent = f ? f.name + ' (' + util_size(f.size) + ')' : tr.noFile;
            name.classList.toggle('is-empty', !f);
        }
        paint();
        return {
            node: el('div', {class: 'pcf-file'}, [input, button, name]),
            focusNode: input,
            get: () => (file() ? file().name : ''),
            set: () => {},
            file: file,
            reset: () => { input.value = ''; paint(); },
            setDisabled: (b) => { input.disabled = b; button.classList.toggle('disabled', b); }
        };
    };

    function util_size(bytes) {
        if (bytes >= 1048576) {
            return (bytes / 1048576).toFixed(1) + ' MB';
        }
        if (bytes >= 1024) {
            return Math.round(bytes / 1024) + ' KB';
        }
        return bytes + ' B';
    }

    function fmt(text) {
        const args = Array.prototype.slice.call(arguments, 1);
        return String(text).replace(/%s/g, () => (args.length ? args.shift() : ''));
    }

    /* POST: FormData (multipart, files) or a plain object; jQuery adds the CSRF header */
    function post(url, data) {
        const multipart = data instanceof FormData;
        return new Promise((resolve) => {
            $.ajax({
                url: url,
                type: 'POST',
                data: multipart ? data : JSON.stringify(data || {}),
                contentType: multipart ? false : 'application/json',
                processData: !multipart,
                dataType: 'json',
                global: false
            }).done((res) => resolve(res || {})).fail((xhr) => {
                let res = null;
                try {
                    res = JSON.parse(xhr.responseText);
                } catch (e) {
                    res = null;
                }
                resolve(res && typeof res === 'object' ? Object.assign({result: 'failed'}, res) : {result: 'failed', message: tr.requestFailed});
            });
        });
    }

    /*
     * One tab: a titled form (labels left), messages above it, the action button in the footer band below
     * (reference layout). opts: {id, title, description, fields, record, okLabel, okIcon, submit(panel)}
     */
    function panel(target, opts) {
        const fs = new OSP.FieldSet(opts.fields, {idPrefix: opts.id});
        fs.setRecord(opts.record || {});
        const rows = el('div', {class: 'osp-rows'}, fs.fields.map((f) => fs.renderRow(f)));
        fs.updateVisibility();
        const alertNode = el('div', {class: 'alert alert-danger osp-alert pcf-alert', role: 'alert', hidden: true});
        const okNode = el('div', {class: 'alert alert-success pcf-alert', role: 'status', hidden: true});
        const okBtn = el('button', {type: 'submit', class: 'btn btn-primary osp-save'}, [
            icon(opts.okIcon || 'fa-check'), el('span', {text: opts.okLabel})
        ]);
        const p = {fs: fs, okBtn: okBtn};
        const form = el('form', {class: 'osp-form pcf-form', novalidate: true, autocomplete: 'off', on: {submit: (e) => {
            e.preventDefault();
            if (okBtn.disabled || OSP.isReadOnly()) {
                return;
            }
            p.clear();
            const missing = fs.requiredErrors();
            if (Object.keys(missing).length) {
                fs.showErrors(missing);
                return;
            }
            okBtn.disabled = true;
            Promise.resolve(opts.submit(p)).finally(() => { okBtn.disabled = false; });
        }}}, [
            el('section', {class: 'osp-section'}, [
                el('h3', {class: 'osp-section-title', text: opts.title}),
                opts.description ? el('p', {class: 'osp-section-desc', text: opts.description}) : null,
                rows
            ]),
            el('div', {class: 'osp-footer pcf-footer'}, OSP.isReadOnly() ? [] : [okBtn])
        ]);
        p.clear = function () {
            fs.clearErrors();
            alertNode.hidden = true;
            okNode.hidden = true;
        };
        p.error = function (res, prefix) {
            const unmatched = res && res.validations ? fs.showErrors(res.validations, prefix) : [];
            const lines = unmatched.map((u) => u[0] + ': ' + u[1]);
            if (res && res.message) {
                lines.unshift(res.message);
            }
            if (!lines.length && !(res && res.validations)) {
                lines.push(tr.requestFailed);
            }
            clear(alertNode);
            lines.forEach((l) => alertNode.appendChild(el('div', {text: l})));
            alertNode.hidden = lines.length === 0;
        };
        p.ok = function (nodes) {
            clear(okNode);
            util.append(okNode, nodes);
            okNode.hidden = false;
        };
        clear(target);
        util.append(target, el('div', {class: 'osp-root pcf-panel'}, [alertNode, okNode, form]));
        return p;
    }

    /* ---------------------------------------------------------------------------------------------- */

    /* hand a downloaded configuration ({filename, content}) to the browser */
    function saveFile(res) {
        const blob = new Blob([res.content], {type: 'application/octet-stream'});
        const link = el('a', {href: URL.createObjectURL(blob), download: res.filename, style: {display: 'none'}});
        document.body.appendChild(link);
        link.click();
        setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
    }

    function backupTab(target) {
        panel(target, {
            id: 'pcfb',
            title: tr.backupTitle,
            description: tr.backupHelp,
            okLabel: tr.download,
            okIcon: 'fa-download',
            record: {rrd: '0', encrypt: '0', password: '', password_confirm: ''},
            fields: [
                {id: 'encrypt', type: 'switch', label: tr.encryption, help: tr.encryptionHelp},
                {id: 'password', label: tr.password, inputType: 'password', required: true, ip: false,
                    visibleWhen: {field: 'encrypt', is: '1'}},
                {id: 'password_confirm', label: tr.passwordConfirm, inputType: 'password', required: true, ip: false,
                    visibleWhen: {field: 'encrypt', is: '1'}},
                {id: 'rrd', type: 'switch', label: tr.rrd, help: tr.rrdHelp}
            ],
            submit: (p) => {
                const v = p.fs.values;
                return post(API + 'download', {
                    rrd: v.rrd, encrypt: v.encrypt,
                    password: v.encrypt === '1' ? v.password : '',
                    password_confirm: v.encrypt === '1' ? v.password_confirm : ''
                }).then((res) => {
                    if (res.result !== 'ok') {
                        p.error(res, 'backup');
                        return;
                    }
                    saveFile(res);
                    p.ok(el('span', {text: fmt(tr.downloaded, res.filename)}));
                });
            }
        });
    }

    function restoreTab(target, areas) {
        const p = panel(target, {
            id: 'pcfr',
            title: tr.restoreTitle,
            description: tr.restoreHelp,
            okLabel: tr.restore,
            okIcon: 'fa-upload',
            record: {file: '', password: '', scope: 'all', areas: [], keep_console: '1', flush_history: '1', reboot: '1'},
            fields: [
                {id: 'file', type: 'pcfFile', label: tr.file, required: true, accept: '.xml,.txt,text/xml,application/xml,text/plain'},
                {id: 'password', label: tr.password, inputType: 'password', ip: false, hint: tr.passwordHint},
                {id: 'scope', type: 'toggle', label: tr.scope, options: [
                    {value: 'all', label: tr.scopeAll},
                    {value: 'areas', label: tr.scopeAreas}
                ], onChange: (value, fs) => {
                    /* the stock page: clearing the history only makes sense for a whole configuration */
                    fs.set('flush_history', value === 'all' ? '1' : '0');
                }},
                {id: 'areas', type: 'picker', label: tr.areas, required: true, help: tr.areasHelp,
                    visibleWhen: {field: 'scope', is: 'areas'},
                    picker: {title: tr.areas, sources: [{id: 'areas', label: tr.areas, icon: 'fa-sitemap', rows: areas}]}},
                {id: 'keep_console', type: 'switch', label: tr.keepConsole, help: tr.keepConsoleHelp,
                    visibleWhen: {field: 'scope', is: 'all'}},
                {id: 'flush_history', type: 'switch', label: tr.flushHistory, help: tr.flushHistoryHelp},
                {id: 'reboot', type: 'switch', label: tr.reboot, help: tr.rebootHelp}
            ],
            submit: (pp) => confirmRestore(pp).then((go) => {
                if (!go) {
                    return null;
                }
                const v = pp.fs.values;
                const file = pp.fs.widgets.file.file();
                const data = new FormData();
                data.append('file', file, file.name);
                data.append('password', v.password || '');
                data.append('areas', JSON.stringify(v.scope === 'areas' ? (v.areas || []) : []));
                data.append('keep_console', v.keep_console);
                data.append('flush_history', v.flush_history);
                data.append('reboot', v.reboot);
                return post(API + 'restore', data).then((res) => {
                    if (res.result !== 'restored') {
                        pp.error(res, 'restore');
                        return;
                    }
                    pp.fs.widgets.file.reset();
                    pp.fs.set('password', '');
                    const nodes = [el('strong', {text: tr.restored}), ' '];
                    if (res.mismatch) {
                        nodes.push(el('span', {text: tr.mismatch + ' '}));
                        nodes.push(el('a', {href: '/ui/policy_net/interfaces', text: tr.interfacesPage}));
                    } else if (res.reboot) {
                        nodes.push(el('span', {text: tr.rebooting}));
                        waitForReboot();
                    } else {
                        nodes.push(el('span', {text: tr.rebootLater}));
                    }
                    pp.ok(nodes);
                });
            })
        });
        return p;
    }

    function confirmRestore(p) {
        const v = p.fs.values;
        const text = v.scope === 'areas' ? tr.confirmAreas : tr.confirmAll;
        return new Promise((resolve) => {
            BootstrapDialog.show({
                type: BootstrapDialog.TYPE_WARNING,
                title: tr.restoreTitle,
                message: $('<div/>').text(text),
                buttons: [{
                    label: tr.restore,
                    cssClass: 'btn-warning',
                    action: (dlg) => { dlg.close(); resolve(true); }
                }, {
                    label: tr.cancel,
                    action: (dlg) => { dlg.close(); resolve(false); }
                }],
                onhidden: () => resolve(false)
            });
        });
    }

    /* ---------------------------------------------------------------------------------------------- */

    /*
     * Factory reset: a separate box below the restore form. Two modes, one confirmation that names the
     * consequence and asks for the host name of the firewall (checked again by the API).
     */
    function factoryResetBox(target, info) {
        const modes = {
            full: {title: tr.resetFull, points: [fmt(tr.resetFullLan, info.factory_lan || ''), tr.resetFullLogin, tr.resetFullErase],
                consequence: tr.resetFullConfirm},
            keep: {title: tr.resetKeep, points: [tr.resetKeepKept, tr.resetKeepErase, tr.resetKeepNotes],
                consequence: tr.resetKeepConfirm}
        };
        let mode = 'full';
        const status = el('div', {class: 'pcf-alert', hidden: true});
        const options = Object.keys(modes).map((key) => {
            const radio = el('input', {type: 'radio', name: 'pcf_reset_mode', value: key, checked: key === mode,
                on: {change: () => { mode = key; paint(); }}});
            const card = el('label', {class: 'pcf-reset-option'}, [
                radio,
                el('span', {class: 'pcf-reset-option-body'}, [
                    el('span', {class: 'pcf-reset-option-title', text: modes[key].title}),
                    el('ul', {class: 'pcf-reset-points'}, modes[key].points.map((t) => el('li', {text: t})))
                ])
            ]);
            return {key: key, card: card};
        });
        function paint() {
            options.forEach((o) => o.card.classList.toggle('is-selected', o.key === mode));
        }
        paint();

        const backupBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => {
            backupBtn.disabled = true;
            post(API + 'download', {rrd: '0', encrypt: '0'}).then((res) => {
                backupBtn.disabled = false;
                if (res.result === 'ok') {
                    saveFile(res);
                }
            });
        }}}, [icon('fa-download'), el('span', {text: tr.resetBackupButton})]);
        const resetBtn = el('button', {type: 'button', class: 'btn btn-danger', on: {click: () => confirmReset()}}, [
            icon('fa-exclamation-triangle'), el('span', {text: tr.resetButton})
        ]);

        const box = el('section', {class: 'pcf-reset', 'aria-labelledby': 'pcf_reset_title'}, [
            el('h3', {class: 'pcf-reset-title', id: 'pcf_reset_title'}, [icon('fa-exclamation-triangle'), el('span', {text: tr.resetTitle})]),
            el('p', {class: 'pcf-reset-desc', text: tr.resetHelp}),
            el('div', {class: 'pcf-reset-options', role: 'radiogroup', 'aria-labelledby': 'pcf_reset_title'}, options.map((o) => o.card)),
            el('div', {class: 'pcf-reset-backup'}, [
                icon('fa-info-circle'), el('span', {class: 'pcf-reset-backup-text', text: tr.resetBackup}), backupBtn
            ]),
            status,
            el('div', {class: 'pcf-reset-footer'}, [resetBtn])
        ]);
        target.appendChild(box);

        function done(res) {
            resetBtn.disabled = true;
            backupBtn.disabled = true;
            box.querySelectorAll('input').forEach((i) => { i.disabled = true; });
            clear(status);
            status.className = 'alert alert-info pcf-alert';
            if (res.mode === 'full') {
                util.append(status, [el('strong', {text: tr.resetStarted}), ' ',
                    el('span', {text: fmt(tr.resetFullDone, res.address || '')})]);
            } else {
                util.append(status, [el('strong', {text: tr.resetStarted}), ' ', el('span', {text: tr.rebooting})]);
                waitForReboot();
            }
            status.hidden = false;
        }

        function confirmReset() {
            const host = String(info.hostname || '');
            const input = el('input', {type: 'text', class: 'form-control', autocomplete: 'off', spellcheck: 'false',
                id: 'pcf_reset_host', 'aria-describedby': 'pcf_reset_host_help'});
            const error = el('div', {class: 'alert alert-danger pcf-reset-dialog-error', role: 'alert', hidden: true});
            const typeHost = String(tr.resetTypeHost).split('%s');
            const message = el('div', {class: 'pcf-reset-dialog'}, [
                el('p', {}, [el('strong', {text: modes[mode].title + ': '}), modes[mode].consequence]),
                el('p', {text: tr.resetIrreversible}),
                el('label', {for: 'pcf_reset_host', id: 'pcf_reset_host_help'}, [
                    typeHost[0], el('code', {text: host}), typeHost[1] || ''
                ]),
                input,
                error
            ]);
            const matches = () => host !== '' && input.value.trim().toLowerCase() === host.toLowerCase();
            const dlg = BootstrapDialog.show({
                type: BootstrapDialog.TYPE_DANGER,
                title: tr.resetTitle,
                message: $(message),
                buttons: [{
                    id: 'pcf_reset_go',
                    label: tr.resetConfirmButton,
                    cssClass: 'btn-danger',
                    action: (d) => {
                        if (!matches()) {
                            return;
                        }
                        const go = d.getButton('pcf_reset_go');
                        go.disable();
                        go.spin();
                        error.hidden = true;
                        post(API + 'factory_reset', {mode: mode, hostname: input.value}).then((res) => {
                            if (res.result === 'reset') {
                                d.close();
                                done(res);
                                return;
                            }
                            go.stopSpin();
                            go.enable();
                            const v = res.validations || {};
                            error.textContent = res.message || v['reset.hostname'] || v['reset.mode'] || tr.requestFailed;
                            error.hidden = false;
                        });
                    }
                }, {
                    label: tr.cancel,
                    action: (d) => d.close()
                }],
                onshown: () => input.focus()
            });
            const go = dlg.getButton('pcf_reset_go');
            go.disable();
            input.addEventListener('input', () => { matches() ? go.enable() : go.disable(); });
            input.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && matches()) {
                    e.preventDefault();
                    go.trigger('click');
                }
            });
        }
    }

    /* after a reboot: reload the page once the firewall answers again */
    function waitForReboot() {
        let down = false;
        const probe = function () {
            $.ajax({url: '/api/policy_admin/self/menu', type: 'GET', dataType: 'json', global: false, timeout: 4000})
                .done(() => {
                    if (down) {
                        window.location.reload();
                    } else {
                        setTimeout(probe, 5000);
                    }
                })
                .fail(() => {
                    down = true;
                    setTimeout(probe, 5000);
                });
        };
        setTimeout(probe, 15000);
    }

    /* ---------------------------------------------------------------------------------------------- */

    function providerFields(provider) {
        return provider.fields.map((f) => {
            const base = {id: f.name, label: f.label, help: f.help || undefined, ip: false};
            switch (f.type) {
                case 'checkbox':
                    return Object.assign(base, {type: 'switch'});
                case 'password':
                    return Object.assign(base, {inputType: 'password', hint: f.stored ? tr.storedSecret : ''});
                case 'textarea':
                    return Object.assign(base, {type: 'textarea', rows: 6});
                case 'passwordarea':
                    return Object.assign(base, {type: 'textarea', rows: 6, hint: f.stored ? tr.storedSecret : ''});
                case 'file':
                    return Object.assign(base, {type: 'pcfFile'});
                case 'dropdown':
                    return Object.assign(base, {type: 'select', options: Object.keys(f.options || {}).map((k) => ({value: k, label: String(f.options[k])}))});
                default:
                    return base;
            }
        });
    }

    function providersTab(target, providers) {
        clear(target);
        Object.keys(providers).forEach((id) => {
            const provider = providers[id];
            const box = el('div', {class: 'pcf-provider'});
            target.appendChild(box);
            const record = {};
            provider.fields.forEach((f) => {
                record[f.name] = f.type === 'checkbox' ? (f.value && f.value !== '0' ? '1' : '0') : f.value;
            });
            panel(box, {
                id: 'pcfp_' + id.replace(/[^A-Za-z0-9_]/g, '_'),
                title: provider.name,
                fields: providerFields(provider),
                record: record,
                okLabel: tr.saveTest,
                okIcon: 'fa-check',
                submit: (p) => {
                    const data = new FormData();
                    provider.fields.forEach((f) => {
                        if (f.type === 'file') {
                            const file = p.fs.widgets[f.name].file();
                            if (file) {
                                data.append(f.name, file, file.name);
                            }
                        } else {
                            data.append(f.name, p.fs.values[f.name] === undefined ? '' : p.fs.values[f.name]);
                        }
                    });
                    return post(API + 'provider/' + encodeURIComponent(id), data).then((res) => {
                        if (res.result !== 'saved') {
                            p.error(res);
                            return;
                        }
                        const nodes = [el('strong', {text: tr.providerSaved})];
                        if (Array.isArray(res.files)) {
                            nodes.push(' ', el('span', {text: res.files.length ? fmt(tr.providerFiles, res.files.length) : tr.providerNoFiles}));
                        }
                        p.ok(nodes);
                    });
                }
            });
        });
    }

    /* ---------------------------------------------------------------------------------------------- */

    function init(strings) {
        tr = strings;
        const tabs = document.getElementById('pcf_tabs');
        const panels = {
            backup: document.getElementById('pcf_panel_backup'),
            restore: document.getElementById('pcf_panel_restore'),
            remote: document.getElementById('pcf_panel_remote')
        };
        function show(name) {
            if (!panels[name] || tabs.querySelector('li[data-panel="' + name + '"]').hidden) {
                name = 'backup';
            }
            Object.keys(panels).forEach((k) => { panels[k].hidden = k !== name; });
            tabs.querySelectorAll('li').forEach((li) => li.classList.toggle('active', li.dataset.panel === name));
        }
        tabs.addEventListener('click', (e) => {
            const a = e.target.closest('a');
            if (!a) {
                return;
            }
            e.preventDefault();
            const name = a.closest('li').dataset.panel;
            history.replaceState(null, '', '#' + name);
            show(name);
        });
        window.addEventListener('hashchange', () => show(location.hash.substring(1)));

        backupTab(panels.backup);
        panels.restore.appendChild(el('div', {class: 'pcf-loading'}, [icon('fa-spinner fa-pulse'), el('span', {text: tr.loading})]));
        $.ajax({url: API + 'get', type: 'GET', dataType: 'json', global: false}).done((data) => {
            restoreTab(panels.restore, (data.areas || []).map((a) => ({value: a.value, label: a.label})));
            if (!OSP.isReadOnly()) {
                factoryResetBox(panels.restore, data);
            }
            const providers = data.providers || {};
            if (Object.keys(providers).length) {
                tabs.querySelector('li[data-panel="remote"]').hidden = false;
                providersTab(panels.remote, providers);
            }
            show(location.hash.substring(1));
        }).fail(() => {
            clear(panels.restore);
            panels.restore.appendChild(el('div', {class: 'alert alert-danger', text: tr.requestFailed}));
        });
        show(location.hash.substring(1));
    }

    OSP.ConfigBackup = {init: init};
})(window, jQuery);
