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
 * User & Authentication pages (User Definition, User Groups, Guest Management, LDAP / RADIUS Servers,
 * Authentication Settings, Firewall User Monitor): shared helpers. Every page file registers
 * OSPolicy.UserAuth.pages.<page> = function (route) and builds the list (#ua_list) or the editor (#ua_editor).
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;

    const UA = OSP.UserAuth = {pages: {}, O: O, L: L, el: el, icon: icon, util: util};

    UA.start = function (page) {
        O.page('#ua_page');
        const route = O.watchRoute(function () {});
        const builder = UA.pages[page];
        if (!builder) {
            return;
        }
        if (route.mode === 'list') {
            document.getElementById('ua_editor').hidden = true;
        } else {
            document.getElementById('ua_list').hidden = true;
            O.formUi();
        }
        builder(route);
    };

    /** Enabled / Disabled / Expired */
    UA.statusCell = function (r) {
        if (r.enabled === '0') {
            return el('span', {class: 'ospl-muted'}, [icon('fa-ban'), el('span', {text: ' Disabled'})]);
        }
        if (r.expired === '1') {
            return el('span', {class: 'text-warning'}, [icon('fa-clock-o'), el('span', {text: ' Expired'})]);
        }
        return el('span', {}, [icon('fa-check-circle text-success'), el('span', {text: ' Enabled'})]);
    };

    UA.statusText = (r) => (r.enabled === '0' ? 'Disabled' : (r.expired === '1' ? 'Expired' : 'Enabled'));

    UA.boolCell = function (on, yes, no) {
        return el('span', {}, [
            icon(on ? 'fa-check-circle text-success' : 'fa-times-circle text-danger'),
            el('span', {text: ' ' + (on ? yes || 'Enabled' : no || 'Disabled')})
        ]);
    };

    /** "Ref." column: count, click lists the referencing objects */
    UA.refColumn = function (titleOf) {
        return {
            id: 'ref', title: 'Ref.', minWidth: 60, grow: 0.2, priority: 1, align: 'right',
            render: (r) => O.refCell((r.refs || []).map((x) => ({kind: x.kind, name: x.name, url: x.url})), titleOf(r)),
            text: (r) => String((r.refs || []).length)
        };
    };

    UA.canRemove = (r) => !(r.refs || []).length;

    UA.removeAll = function (url, rows) {
        return rows.reduce((p, row) => p.then(() => L.api.post(url + encodeURIComponent(row.uuid))), Promise.resolve());
    };

    UA.alert = function (cls, iconCls, text) {
        return el('div', {class: 'alert ' + cls + ' adm-note'}, [icon(iconCls), el('span', {text: ' ' + text})]);
    };

    UA.aside = function (frm, node, apiUrl, help, links) {
        return O.infoAside(frm, node, {
            apiUrl: apiUrl,
            blocks: [el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: 'How it works'})]
                .concat(help.map((p) => el('p', {text: p}))))],
            links: links || []
        });
    };

    /** duration in seconds as "1h 05m" */
    UA.duration = function (s) {
        s = Math.max(0, Math.floor(s || 0));
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        if (d) {
            return d + 'd ' + h + 'h';
        }
        if (h) {
            return h + 'h ' + String(m).padStart(2, '0') + 'm';
        }
        return m + 'm ' + String(s % 60).padStart(2, '0') + 's';
    };

    UA.copyButton = function (getText, label) {
        const span = el('span', {text: ' ' + (label || 'Copy')});
        return el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: function () {
            const text = getText();
            const done = () => { span.textContent = ' Copied'; setTimeout(() => { span.textContent = ' ' + (label || 'Copy'); }, 1500); };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(done, function () {});
            } else {
                const area = el('textarea', {class: 'adm-copy-area'});
                area.value = text;
                document.body.appendChild(area);
                area.select();
                try {
                    document.execCommand('copy');
                    done();
                } catch (e) { /* stays selectable */ }
                document.body.removeChild(area);
            }
        }}}, [icon('fa-clipboard'), span]);
    };
})(window, jQuery);
