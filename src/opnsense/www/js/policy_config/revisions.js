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
 * System > Configuration > Revisions (/ui/policy_config/revisions): every saved configuration (newest first).
 * Toolbar like the reference: Delete, Details (changes made by the revision), Diff (two selected revisions, or one
 * against the running configuration), Revert, Download; the gear sets how many revisions are kept.
 * API: /api/policy_config/revisions/*. Every value enters the DOM as text (OSPolicy.util.el).
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const API = '/api/policy_config/revisions/';
    let tr = {};
    let list = null;
    let rows = [];

    function fmt(text) {
        const args = Array.prototype.slice.call(arguments, 1);
        return String(text).replace(/%s/g, () => (args.length ? args.shift() : ''));
    }

    function size(bytes) {
        if (bytes >= 1048576) {
            return (bytes / 1048576).toFixed(1) + ' MB';
        }
        return Math.max(1, Math.round(bytes / 1024)) + ' KB';
    }

    function when(row) {
        if (!row.time) {
            return '';
        }
        const d = new Date(Number(row.time) * 1000);
        const pad = (n) => String(n).padStart(2, '0');
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
            pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    function post(url, data) {
        return new Promise((resolve) => {
            $.ajax({url: url, type: 'POST', data: JSON.stringify(data || {}), contentType: 'application/json', dataType: 'json', global: false})
                .done((res) => resolve(res || {}))
                .fail((xhr) => {
                    let res = null;
                    try {
                        res = JSON.parse(xhr.responseText);
                    } catch (e) {
                        res = null;
                    }
                    resolve(Object.assign({result: 'failed', message: tr.requestFailed}, res || {}));
                });
        });
    }

    function load() {
        return new Promise((resolve) => {
            $.ajax({url: API + 'search', type: 'GET', dataType: 'json', global: false})
                .done((data) => {
                    rows = (data.rows || []);
                    /* revision numbers count from the oldest kept revision */
                    rows.forEach((r, i) => { r.number = rows.length - i; });
                    resolve(rows);
                })
                .fail(() => resolve([]));
        });
    }

    function message(title, text, type) {
        BootstrapDialog.show({
            type: type || BootstrapDialog.TYPE_INFO,
            title: title,
            message: $('<div/>').text(text),
            buttons: [{label: tr.close, action: (dlg) => dlg.close()}]
        });
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* diff                                                                                           */
    /* ---------------------------------------------------------------------------------------------- */

    function label(row) {
        return row === 'current' ? tr.running : fmt(tr.revisionLabel, row.number, when(row));
    }

    /* unified diff lines => table rows with old / new line numbers */
    function diffTable(lines) {
        const body = el('tbody');
        let oldNo = 0;
        let newNo = 0;
        let changes = 0;
        lines.forEach((line, idx) => {
            if (idx < 2 && (line.startsWith('--- ') || line.startsWith('+++ '))) {
                return;
            }
            const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
            if (hunk) {
                oldNo = Number(hunk[1]);
                newNo = Number(hunk[2]);
                body.appendChild(el('tr', {class: 'pcr-hunk'}, [el('td', {colspan: 3, text: line})]));
                return;
            }
            const kind = line.charAt(0);
            let cls = 'pcr-ctx';
            let a = '';
            let b = '';
            if (kind === '-') {
                cls = 'pcr-del';
                a = oldNo++;
                changes++;
            } else if (kind === '+') {
                cls = 'pcr-add';
                b = newNo++;
                changes++;
            } else if (kind === '\\') {
                cls = 'pcr-meta';
            } else {
                a = oldNo++;
                b = newNo++;
            }
            body.appendChild(el('tr', {class: cls}, [
                el('td', {class: 'pcr-no', text: String(a)}),
                el('td', {class: 'pcr-no', text: String(b)}),
                el('td', {class: 'pcr-code', text: line})
            ]));
        });
        return {node: el('table', {class: 'pcr-diff'}, body), changes: changes};
    }

    /* older => newer (by time; the running configuration is newest) */
    function showDiff(a, b) {
        const ta = a === 'current' ? Infinity : Number(a.time);
        const tb = b === 'current' ? Infinity : Number(b.time);
        const older = ta <= tb ? a : b;
        const newer = older === a ? b : a;
        const id = (r) => (r === 'current' ? 'current' : r.id);
        const content = el('div', {class: 'pcr-diff-wrap'}, el('div', {class: 'pcr-loading'}, [icon('fa-spinner fa-pulse'), el('span', {text: tr.loading})]));
        const head = el('div', {class: 'pcr-diff-head'}, [
            el('div', {class: 'pcr-diff-side pcr-del'}, [el('strong', {text: '− '}), el('span', {text: label(older)})]),
            el('div', {class: 'pcr-diff-side pcr-add'}, [el('strong', {text: '+ '}), el('span', {text: label(newer)})])
        ]);
        const closeBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.close}));
        const layer = OSP.Slideout.open({
            title: tr.diffTitle,
            body: [head, content],
            footer: [closeBtn],
            docked: false
        });
        layer.panel.classList.add('pcr-diff-panel');
        $.ajax({url: API + 'diff/' + encodeURIComponent(id(older)) + '/' + encodeURIComponent(id(newer)), type: 'GET', dataType: 'json', global: false})
            .done((res) => {
                clear(content);
                if (res.result !== 'ok') {
                    content.appendChild(el('div', {class: 'alert alert-danger', text: tr.requestFailed}));
                    return;
                }
                const lines = res.lines || [];
                if (!lines.length) {
                    content.appendChild(el('div', {class: 'pcr-same', text: tr.identical}));
                    return;
                }
                const t = diffTable(lines);
                content.appendChild(el('div', {class: 'pcr-diff-count', text: fmt(tr.changedLines, t.changes)}));
                content.appendChild(t.node);
            })
            .fail(() => {
                clear(content);
                content.appendChild(el('div', {class: 'alert alert-danger', text: tr.requestFailed}));
            });
    }

    /* changes made by one revision: against the revision before it */
    function details(row) {
        const idx = rows.indexOf(row);
        const prev = rows[idx + 1];
        if (!prev) {
            message(tr.details, tr.noPrevious);
            return;
        }
        showDiff(prev, row);
    }

    function diffSelected() {
        const sel = list.selected();
        if (sel.length === 1) {
            if (sel[0].current) {
                details(sel[0]);
            } else {
                showDiff(sel[0], 'current');
            }
        } else if (sel.length === 2) {
            showDiff(sel[0], sel[1]);
        } else {
            message(tr.diff, tr.selectOneOrTwo);
        }
    }

    /* ---------------------------------------------------------------------------------------------- */
    /* revert, download, delete, settings                                                             */
    /* ---------------------------------------------------------------------------------------------- */

    function revert() {
        const sel = list.selected();
        if (sel.length !== 1 || sel[0].current) {
            message(tr.revert, sel.length === 1 ? tr.alreadyRunning : tr.selectOne);
            return;
        }
        const row = sel[0];
        const reboot = el('input', {type: 'checkbox', id: 'pcr_reboot', checked: true});
        const body = el('div', {}, [
            el('p', {text: fmt(tr.revertConfirm, label(row))}),
            el('p', {class: 'pcr-note', text: tr.revertNote}),
            el('label', {class: 'pcr-check', for: 'pcr_reboot'}, [reboot, el('span', {text: tr.rebootNow})])
        ]);
        BootstrapDialog.show({
            type: BootstrapDialog.TYPE_WARNING,
            title: tr.revert,
            message: $(body),
            buttons: [{
                label: tr.revert,
                cssClass: 'btn-warning',
                action: (dlg) => {
                    dlg.close();
                    post(API + 'revert/' + encodeURIComponent(row.id), {reboot: reboot.checked ? '1' : '0'}).then((res) => {
                        if (res.result !== 'reverted') {
                            message(tr.revert, res.message || tr.requestFailed, BootstrapDialog.TYPE_DANGER);
                            return;
                        }
                        if (res.reboot) {
                            message(tr.revert, tr.revertedReboot);
                            waitForReboot();
                        } else {
                            message(tr.revert, tr.reverted);
                            list.reload();
                        }
                    });
                }
            }, {label: tr.cancel, action: (dlg) => dlg.close()}]
        });
    }

    function waitForReboot() {
        let down = false;
        const probe = function () {
            $.ajax({url: API + 'settings', type: 'GET', dataType: 'json', global: false, timeout: 4000})
                .done(() => (down ? window.location.reload() : setTimeout(probe, 5000)))
                .fail(() => { down = true; setTimeout(probe, 5000); });
        };
        setTimeout(probe, 15000);
    }

    function download() {
        const sel = list.selected();
        if (sel.length !== 1) {
            message(tr.download, tr.selectOne);
            return;
        }
        const link = el('a', {href: API + 'download/' + encodeURIComponent(sel[0].id), download: '', style: {display: 'none'}});
        document.body.appendChild(link);
        link.click();
        link.remove();
    }

    function settings() {
        const fs = new OSP.FieldSet([
            {id: 'count', type: 'number', label: tr.keep, help: tr.keepHelp, required: true, min: 1, max: 10000},
            {id: 'used', type: 'static', label: tr.used, render: (f) => String(f.get('used') || '')}
        ], {idPrefix: 'pcrs'});
        const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
        const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
        const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: tr.ok})]);
        const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.cancel}));
        const submit = () => {
            fs.clearErrors();
            alertNode.hidden = true;
            okBtn.disabled = true;
            post(API + 'set_settings', {count: String(fs.get('count'))}).then((res) => {
                okBtn.disabled = false;
                if (res.result === 'saved') {
                    layer.close();
                    list.reload();
                    return;
                }
                const unmatched = res.validations ? fs.showErrors(res.validations, 'settings') : [];
                if (!res.validations || unmatched.length) {
                    alertNode.textContent = res.message || tr.requestFailed;
                    alertNode.hidden = false;
                }
            });
        };
        okBtn.addEventListener('click', submit);
        const layer = OSP.Slideout.open({
            title: tr.settingsTitle,
            size: 'narrow',
            body: [alertNode, el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (e) => { e.preventDefault(); submit(); }}}, rowsNode)],
            footer: OSP.isReadOnly() ? [cancelBtn] : [okBtn, cancelBtn]
        });
        $.ajax({url: API + 'settings', type: 'GET', dataType: 'json', global: false}).done((data) => {
            fs.setRecord({count: String(data.count || ''), used: data.used || ''});
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            fs.focusFirst();
        });
    }

    /* ---------------------------------------------------------------------------------------------- */

    function init(strings) {
        tr = strings;
        list = new OSP.List('#pcr_list', {
            id: 'policyconfig_revisions',
            load: load,
            primaryColumn: 'description',
            label: (row) => label(row),
            canRemove: (row) => !row.current,
            columns: [
                {id: 'number', title: tr.revision, fixed: true, minWidth: 90, fitMax: 120,
                    render: (row) => el('span', {class: 'pcr-num'}, [
                        el('span', {text: '#' + row.number}),
                        row.current ? el('span', {class: 'pcr-badge', title: tr.runningHelp, text: tr.runningShort}) : null
                    ]),
                    text: (row) => String(row.number) + (row.current ? ' ' + tr.runningShort : '')},
                {id: 'time', title: tr.date, minWidth: 160, fitMax: 200, priority: 0, text: when},
                {id: 'username', title: tr.administrator, minWidth: 150, priority: 2},
                {id: 'description', title: tr.description, minWidth: 220, grow: 2, priority: 0},
                {id: 'size', title: tr.size, minWidth: 80, fitMax: 100, align: 'right', priority: 3, text: (row) => size(row.size)}
            ],
            actions: {
                edit: (row) => details(row),
                remove: (sel) => post(API + 'delete', {ids: sel.map((r) => r.id)}).then(() => list.reload())
            },
            selectionToolbar: false,
            leftTools: [
                {icon: 'fa-trash-o', label: tr.delete, title: tr.deleteHelp, write: true, onClick: () => list.confirmDelete(list.selected())},
                {icon: 'fa-info', label: tr.details, title: tr.detailsHelp, onClick: () => {
                    const sel = list.selected();
                    if (sel.length === 1) {
                        details(sel[0]);
                    } else {
                        message(tr.details, tr.selectOne);
                    }
                }},
                {icon: 'fa-columns', label: tr.diff, title: tr.diffHelp, onClick: diffSelected},
                {icon: 'fa-undo', label: tr.revert, title: tr.revertHelp, write: true, onClick: revert},
                {icon: 'fa-download', label: tr.download, title: tr.downloadHelp, onClick: download}
            ],
            tools: [{icon: 'fa-cog', title: tr.settingsTitle, onClick: settings}],
            statusBar: true,
            responsive: true,
            empty: {text: tr.noRevisions}
        });

        /* the toolbar buttons follow the selection (Delete: not the running configuration's revision) */
        const buttons = Array.from(list.root.querySelectorAll('.ospl-toolbar-left > button'));
        const [delBtn, detailsBtn, diffBtn, revertBtn, downloadBtn] = buttons;
        const paint = () => {
            const sel = list.selected();
            const one = sel.length === 1;
            if (delBtn) {
                delBtn.disabled = !sel.length || sel.some((r) => r.current);
            }
            if (detailsBtn) {
                detailsBtn.disabled = !one;
            }
            if (diffBtn) {
                diffBtn.disabled = sel.length < 1 || sel.length > 2;
            }
            if (revertBtn) {
                revertBtn.disabled = !one || sel[0].current;
            }
            if (downloadBtn) {
                downloadBtn.disabled = !one;
            }
        };
        const original = list._paintSelection.bind(list);
        list._paintSelection = function () {
            original();
            paint();
        };
        paint();
        list.reload();
    }

    OSP.ConfigRevisions = {init: init};
})(window, jQuery);
