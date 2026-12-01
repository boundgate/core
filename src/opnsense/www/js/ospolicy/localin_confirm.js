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

/*
 * Local-In rollback timer on every Local-In view (list, settings tab, policy editor):
 *  - while a timer is armed (an apply not confirmed yet, e.g. started on a page that was left), a banner
 *    "Unconfirmed Local-In changes, confirm within N s" with Confirm / Revert; it confirms automatically when this
 *    browser still reaches the API (the server checks that this client would still be let in, token "current");
 *  - after a rollback, a persistent notice with what was restored, until dismissed (also the header notification).
 * OSPolicy.LocalInConfirm.mount(container, {tr, skip: () => bool}) - skip: the page's own apply dialog is running.
 */
(function () {
    'use strict';
    const API = '/api/policy/local_in/';

    function decode(value) {
        if (typeof value === 'string') {
            return value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        } else if (Array.isArray(value)) {
            return value.map(decode);
        } else if (value && typeof value === 'object') {
            return Object.fromEntries(Object.entries(value).map(([k, v]) => [decode(k), decode(v)]));
        }
        return value;
    }

    function request(type, url, data) {
        return new Promise(function (resolve) {
            $.ajax({
                type: type, url: url, data: data, dataType: 'json', cache: false, global: false, timeout: 10000,
                headers: {'Cache-Control': 'no-store', 'Pragma': 'no-cache'},
                /* GUI API answers arrive HTML-escaped once (see OSPolicy.util.decodeResponse) */
                complete: (xhr, status) => resolve({ok: status === 'success', data: decode(xhr.responseJSON || {})})
            });
        });
    }

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([k, v]) => {
            if (k === 'text') {
                node.textContent = v;
            } else if (k === 'on') {
                Object.entries(v).forEach(([ev, fn]) => node.addEventListener(ev, fn));
            } else if (v !== null && v !== undefined && v !== false) {
                node.setAttribute(k, v);
            }
        });
        (Array.isArray(children) ? children : [children]).forEach((c) => {
            if (c !== null && c !== undefined) {
                node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
            }
        });
        return node;
    }

    const fmtTime = (epoch) => (epoch ? new Date(epoch * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}) : '');

    function mount(container, opts) {
        const tr = opts.tr;
        const skip = opts.skip || (() => false);
        const box = el('div', {class: 'lic-banner'});
        container.insertBefore(box, container.firstChild);
        let armed = null;           /* {deadline (ms), since} */
        let autoTried = '';         /* the armed episode (since + applies) already confirmed automatically */
        let message = '';
        let messageKind = '';
        let busy = false;
        let notice = null;

        function paint() {
            box.replaceChildren();
            if (armed && !skip()) {
                const left = Math.max(0, Math.ceil((armed.deadline - Date.now()) / 1000));
                box.appendChild(el('div', {class: 'alert alert-warning lic-armed', role: 'alert'}, [
                    el('i', {class: 'fa fa-fw fa-clock-o', 'aria-hidden': 'true'}),
                    el('strong', {text: ' ' + tr.unconfirmed + ' '}),
                    el('span', {text: tr.confirmWithin.replace('%s', left)}),
                    el('span', {class: 'lic-buttons'}, [
                        el('button', {type: 'button', class: 'btn btn-primary btn-xs', disabled: busy ? 'disabled' : null,
                            on: {click: () => confirm(false)}}, [el('i', {class: 'fa fa-check'}), ' ' + tr.confirm]),
                        el('button', {type: 'button', class: 'btn btn-default btn-xs', disabled: busy ? 'disabled' : null,
                            on: {click: revert}}, [el('i', {class: 'fa fa-undo'}), ' ' + tr.revert])
                    ]),
                    message ? el('div', {class: 'lic-msg' + (messageKind === 'error' ? ' text-danger' : ''), text: message}) : null
                ]));
            } else if (message && messageKind === 'ok') {
                box.appendChild(el('div', {class: 'alert alert-success', role: 'status'}, [
                    el('i', {class: 'fa fa-fw fa-check-circle', 'aria-hidden': 'true'}), ' ' + message]));
            }
            if (notice) {
                const restored = (notice.restored || []);
                box.appendChild(el('div', {class: 'alert alert-danger lic-notice', role: 'alert'}, [
                    el('i', {class: 'fa fa-fw fa-undo', 'aria-hidden': 'true'}),
                    el('strong', {text: ' ' + (notice.reason === 'revert' ? tr.revertedAt : tr.rolledBackAt)
                        .replace('%s', fmtTime(notice.since || notice.time)) + ' '}),
                    el('span', {text: tr.rolledBackWhen.replace('%s', fmtTime(notice.time))}),
                    restored.length ? el('ul', {class: 'lic-restored'}, restored.map((line) => el('li', {text: line}))) :
                        el('div', {text: tr.nothingRestored}),
                    el('button', {type: 'button', class: 'btn btn-default btn-xs', on: {click: dismiss}}, tr.dismiss)
                ]));
            }
        }

        function confirm(auto) {
            if (busy || !armed) {
                return;
            }
            busy = true;
            message = tr.checking;
            messageKind = '';
            paint();
            request('POST', API + 'confirm', {token: 'current'}).then(function (res) {
                busy = false;
                const data = res.data || {};
                if (res.ok && data.status === 'ok') {
                    armed = null;
                    message = tr.confirmed;
                    messageKind = 'ok';
                    window.setTimeout(() => { if (messageKind === 'ok') { message = ''; paint(); } }, 4000);
                    if (opts.onConfirmed) {
                        opts.onConfirmed();
                    }
                } else {
                    message = (data.message ? String(data.message) + ' ' : '') + (auto ? tr.autoFailed : tr.confirmFailed);
                    messageKind = 'error';
                }
                paint();
            });
        }

        function revert() {
            if (busy) {
                return;
            }
            busy = true;
            paint();
            request('POST', API + 'revert', {}).then(function () {
                busy = false;
                message = '';
                window.setTimeout(poll, 3000);
                paint();
            });
        }

        function dismiss() {
            notice = null;
            paint();
            request('POST', API + 'rollback_dismiss', {});
        }

        function poll() {
            request('GET', API + 'rollback_status').then(function (res) {
                if (!res.ok) {
                    return;
                }
                const data = res.data || {};
                const wasArmed = !!armed;
                if (data.armed && Number(data.remaining) > 0) {
                    armed = {deadline: Date.now() + Number(data.remaining) * 1000, since: data.since};
                    const episode = String(data.since) + ':' + String(data.applies);
                    if (!skip() && autoTried !== episode) {
                        autoTried = episode;
                        window.setTimeout(() => confirm(true), 1500);
                    }
                } else {
                    armed = null;
                    if (wasArmed && messageKind !== 'ok') {
                        message = '';
                    }
                }
                notice = data.notice || null;
                if (wasArmed && !armed && notice && opts.onRolledBack) {
                    opts.onRolledBack();
                }
                paint();
            });
        }

        poll();
        window.setInterval(poll, 3000);
        window.setInterval(() => { if (armed) { paint(); } }, 1000);
        return {poll: poll};
    }

    window.OSPolicy = window.OSPolicy || {};
    window.OSPolicy.LocalInConfirm = {mount: mount};
})();
