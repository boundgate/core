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
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Virtual Servers (Policy & Objects): the real server table of the editor (form widget "lb_realservers",
 * value: JSON list stored in the realservers field) and small helpers shared by the virtual server, health check
 * and monitor pages. Values are inserted with textContent / properties only.
 */

(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const Lb = OSP.Lb = OSP.Lb || {};

    Lb.t = {};
    Lb.setI18n = function (strings) {
        Object.keys(strings).forEach((k) => { Lb.t[k] = util.decodeEntities(strings[k]); });
    };
    const t = (key) => Lb.t[key] || key;

    Lb.isAddress = (value) => util.isIPv4(value) || util.isIPv6(value);

    function parse(value) {
        try {
            const list = JSON.parse(value || '[]');
            return Array.isArray(list) ? list : [];
        } catch (e) {
            return [];
        }
    }

    const MODES = ['active', 'standby', 'disable'];
    const CHECKS = ['vip', 'enable', 'disable'];

    /*
     * Real servers: one row per server (address, port, weight, maximum connections, mode, health check, HTTP host,
     * hold down), "+" adds a row, x removes it. field.method() returns the load balancing method (HTTP host column).
     */
    OSP.widgets.lb_realservers = function (field, fs) {
        const body = el('div', {class: 'lbrs-rows'});
        const addBtn = el('button', {
            type: 'button', class: 'btn btn-default btn-sm lbrs-add',
            on: {click: () => { addRow({}, true); fs.changed(field.id); }}
        }, [icon('fa-plus'), el('span', {text: ' ' + t('addServer')})]);
        const empty = el('div', {class: 'lbrs-empty ospl-muted', text: t('noServers')});
        const node = el('div', {class: 'lbrs', id: fs.inputId(field) + '_box'}, [empty, body, addBtn]);
        let rows = [];
        let disabled = false;

        function input(cls, props) {
            return el('input', Object.assign({class: 'form-control osp-input ' + cls, autocomplete: 'off', spellcheck: 'false',
                on: {input: () => { check(); fs.changed(field.id); }}}, props));
        }
        function select(options, value) {
            const s = el('select', {'data-osp-dropdown': 'plain', class: 'form-control osp-input', on: {change: () => fs.changed(field.id)}},
                options.map((o) => el('option', {value: o, text: t('opt_' + o)})));
            s.value = options.indexOf(value) !== -1 ? value : options[0];
            return s;
        }
        function labelled(text, control, cls) {
            return el('label', {class: 'lbrs-cell ' + (cls || '')}, [el('span', {class: 'lbrs-label', text: text}), control]);
        }

        function addRow(data, focus) {
            const ip = input('lbrs-ip', {type: 'text', placeholder: '192.0.2.10', value: data.ip || ''});
            const port = input('lbrs-port', {type: 'text', inputmode: 'numeric', placeholder: t('samePort'),
                value: data.port ? String(data.port) : ''});
            const weight = input('lbrs-weight', {type: 'text', inputmode: 'numeric', value: String(data.weight || 1)});
            const maxconn = input('lbrs-max', {type: 'text', inputmode: 'numeric', value: String(data.max_connections || 0)});
            const holddown = input('lbrs-hold', {type: 'text', inputmode: 'numeric',
                value: String(data.holddown === undefined || data.holddown === '' ? 300 : data.holddown)});
            const host = input('lbrs-host', {type: 'text', placeholder: 'www.example.com', value: data.http_host || ''});
            const mode = select(MODES, data.status || 'active');
            const hc = select(CHECKS, data.healthcheck || 'vip');
            const hostCell = labelled(t('httpHost'), host, 'lbrs-hostcell');
            const remove = el('button', {
                type: 'button', class: 'btn btn-link lbrs-remove', title: t('remove'), 'aria-label': t('remove'),
                on: {click: () => {
                    rows = rows.filter((r) => r !== row);
                    row.node.remove();
                    paint();
                    fs.changed(field.id);
                }}
            }, [icon('fa-times')]);
            const row = {
                ip, port, weight, maxconn, holddown, host, mode, hc, hostCell,
                node: el('div', {class: 'lbrs-row'}, [
                    labelled(t('ip'), ip, 'lbrs-ipcell'),
                    labelled(t('port'), port),
                    labelled(t('weight'), weight),
                    labelled(t('maxConnections'), maxconn),
                    labelled(t('mode'), mode),
                    labelled(t('healthCheck'), hc),
                    labelled(t('holddown'), holddown),
                    hostCell,
                    remove
                ])
            };
            rows.push(row);
            body.appendChild(row.node);
            paint();
            check();
            if (focus) {
                ip.focus();
            }
        }

        function check() {
            rows.forEach((r) => {
                const v = r.ip.value.trim();
                const bad = v !== '' && !Lb.isAddress(v);
                r.ip.classList.toggle('osp-input--warn', bad);
                r.ip.setAttribute('aria-invalid', bad ? 'true' : 'false');
                r.ip.title = bad ? t('badAddress') : '';
            });
        }

        function paint() {
            const httpHost = typeof field.method === 'function' && field.method(fs) === 'http-host';
            empty.hidden = rows.length > 0;
            node.classList.toggle('lbrs--host', httpHost);
            rows.forEach((r) => {
                r.hostCell.hidden = !httpHost;
                [r.ip, r.port, r.weight, r.maxconn, r.holddown, r.host, r.mode, r.hc].forEach((n) => { n.disabled = disabled; });
            });
            addBtn.disabled = disabled;
        }

        function value() {
            return JSON.stringify(rows.filter((r) => r.ip.value.trim() !== '').map((r) => ({
                ip: r.ip.value.trim(),
                port: r.port.value === '' ? 0 : Number(r.port.value),
                weight: Number(r.weight.value || 1),
                max_connections: Number(r.maxconn.value || 0),
                status: r.mode.value,
                healthcheck: r.hc.value,
                http_host: r.host.value.trim(),
                holddown: r.holddown.value === '' ? 300 : Number(r.holddown.value)
            })));
        }

        return {
            node: node,
            focusNode: addBtn,
            get: value,
            set: (v) => {
                rows.forEach((r) => r.node.remove());
                rows = [];
                parse(v).forEach((data) => addRow(data, false));
                paint();
            },
            refresh: paint,
            setDisabled: (b) => { disabled = b; paint(); },
            validate: () => (rows.some((r) => r.ip.value.trim() !== '' && !Lb.isAddress(r.ip.value.trim())) ? t('badAddress') : '')
        };
    };

    /** "192.0.2.10:443, 2001:db8::10 port 443" */
    Lb.endpointText = function (addresses, port) {
        return (addresses || []).map((a) => (a.indexOf(':') !== -1 ? '[' + a + ']' : a) + ':' + port).join(', ');
    };

    /** status chip of a real server in the monitor */
    Lb.statusChip = function (status) {
        const s = String(status || '').toUpperCase();
        let kind = 'unknown';
        let text = t('st_unknown');
        if (s.indexOf('UP') === 0 || s === 'OPEN' || s === 'NO CHECK') {
            kind = 'up';
            text = s === 'NO CHECK' ? t('st_nocheck') : (s.indexOf('/') !== -1 ? t('st_goingdown') : t('st_up'));
        } else if (s.indexOf('DOWN') === 0) {
            kind = 'down';
            text = s.indexOf('/') !== -1 ? t('st_goingup') : t('st_down');
        } else if (s === 'MAINT' || s.indexOf('MAINT') !== -1) {
            kind = 'maint';
            text = t('st_maint');
        } else if (s === 'DRAIN' || s === 'NOLB') {
            kind = 'drain';
            text = t('st_drain');
        }
        return el('span', {class: 'lb-chip lb-chip--' + kind, title: status || ''}, [
            el('span', {class: 'lb-dot', 'aria-hidden': 'true'}), el('span', {text: text})
        ]);
    };
}(window));
