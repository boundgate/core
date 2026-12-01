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
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Interface editor, DHCP sections: "Additional DHCP Options" (code, value type, value(s), force), like the reference
 * firewall. The list is kept as JSON in a scope field (v4_options / v6_options), checked again by the server.
 *
 *   const opts = OSPolicy.PolicyNet.DhcpOptions({family: 'v4'|'v6', i18n, onChange})
 *   opts.node, opts.set(json), opts.get() => json
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const PN = OSP.PolicyNet = OSP.PolicyNet || {};

    /* well-known options: code => [name, fixed value format, always send, example]; the server enforces the format */
    const PRESETS = {
        v4: {
            4: ['Time server', 'ip', false, '192.0.2.123'], 43: ['Vendor specific information', 'hex', true, '01:04:c0:a8:01:0a'],
            44: ['NetBIOS name server (WINS)', 'ip', false, '192.0.2.20'], 46: ['NetBIOS node type', 'node', false, ''],
            60: ['Vendor class identifier', 'string', false, 'MSFT 5.0'], 66: ['TFTP server name', 'string', true, 'tftp.example.com'],
            67: ['Boot file name', 'string', true, 'pxelinux.0'], 119: ['Domain search list', 'fqdn', false, 'corp.example.com'],
            150: ['TFTP server address', 'ip', true, '192.0.2.69'], 252: ['WPAD URL', 'string', false, 'http://wpad.example.com/wpad.dat']
        },
        v6: {
            22: ['SIP server addresses', 'ip', false, '2001:db8::5060'], 31: ['SNTP servers', 'ip', false, '2001:db8::123'],
            56: ['NTP server', 'ip', false, '2001:db8::123']
        }
    };
    const NODE_TYPES = [['01', 'B-node (1)'], ['02', 'P-node (2)'], ['04', 'M-node (4)'], ['08', 'H-node (8)']];
    /* the stored format of a preset ("node" is a one byte hex value) */
    const storedType = (t) => (t === 'node' ? 'hex' : t);

    PN.DhcpOptions = function (opts) {
        const family = opts.family === 'v6' ? 'v6' : 'v4';
        const e = Object.assign({
            title: 'Additional DHCP Options', createNew: 'Create New', edit: 'Edit', remove: 'Delete', code: 'Code', type: 'Type',
            value: 'Value', force: 'Always send', forceHelp: 'Send the option even when the client does not ask for it (e.g. 43, 66, 67 for IP phones).',
            description: 'Description', custom: 'Other (option code)', optionCode: 'Option code', noOptions: 'No results',
            typeHex: 'Hexadecimal', typeNode: 'Node type', typeString: 'String', typeIp: 'IP', typeFqdn: 'FQDN', createTitle: 'Create New DHCP Option',
            editTitle: 'Edit DHCP Option', ok: 'OK', cancel: 'Cancel', valueHelp: 'One value per row.',
            invalidCode: 'Enter an option code between 1 and %s.', duplicate: 'This option is already in the list.',
            hexHint: '01:02:0a', invalid: 'Not a valid value for this type.'
        }, opts.i18n || {});
        const TYPES = {hex: e.typeHex, string: e.typeString, ip: e.typeIp, fqdn: e.typeFqdn};
        const presets = PRESETS[family];
        const maxCode = family === 'v6' ? 150 : 254;
        let list = [];
        let table = null;
        const holder = el('div', {class: 'pn-rules-list'});
        const node = el('div', {class: 'pn-rules pn-dhcp-options'}, [el('div', {class: 'pn-rules-title', text: e.title}), holder]);
        const label = (code) => (presets[code] ? code + ' (' + presets[code][0] + ')' : String(code));
        const rowsOf = () => list.map((opt, idx) => Object.assign({uuid: 'opt' + idx, _idx: idx}, opt));

        function valueOk(type, v) {
            switch (type) {
                case 'hex':
                    return /^([0-9a-fA-F]{2})(:?[0-9a-fA-F]{2})*$/.test(v);
                case 'string':
                    return /^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,255}$/.test(v);
                case 'ip':
                    return family === 'v6' ? util.isIPv6(v) : util.isIPv4(v);
                default:
                    return util.isFqdn(v) || /^[A-Za-z0-9-]+$/.test(v);
            }
        }

        /* the shared list, built once the row is shown (it measures its container) */
        function ensureList() {
            if (table || !OSP.List || holder.offsetParent === null || holder.clientWidth === 0) {
                return;
            }
            table = new OSP.List(holder, {
                id: 'pn-dhcp-options-' + family,
                primaryColumn: 'code',
                load: () => rowsOf(),
                label: (row) => label(row.code),
                isDisabled: () => false,
                statusBar: true,
                columns: [
                    {id: 'code', title: e.code, minWidth: 140, shrink: true, fitMin: 8, fixed: true, text: (row) => label(row.code)},
                    {id: 'type', title: e.type, minWidth: 90, shrink: true, fitMin: 6, text: (row) => TYPES[row.type] || row.type},
                    {id: 'value', title: e.value, minWidth: 140, grow: 2, shrink: true, fitMin: 8,
                        render: (row) => el('div', {}, (row.values || []).map((v) => el('div', {}, el('code', {text: v})))),
                        text: (row) => (row.values || []).join(' ')},
                    {id: 'force', title: e.force, minWidth: 90, shrink: true, fitMin: 6,
                        render: (row) => (row.force ? icon('fa-check') : ''), text: (row) => (row.force ? e.force : '')},
                    {id: 'description', title: e.description, minWidth: 100, visible: false, text: (row) => row.description || ''}
                ],
                actions: {
                    create: () => dialog(null),
                    edit: (row) => dialog(row._idx),
                    remove: (selected) => {
                        const drop = selected.map((r) => r._idx);
                        list = list.filter((o, i) => drop.indexOf(i) === -1);
                        changed();
                        return Promise.resolve();
                    }
                },
                empty: {text: e.noOptions, createLabel: e.createNew}
            });
            table.reload();
        }

        function paint() {
            if (table) {
                table.reload();
            } else {
                window.requestAnimationFrame(ensureList);
            }
        }

        function changed() {
            paint();
            if (typeof opts.onChange === 'function') {
                opts.onChange();
            }
        }

        function dialog(idx) {
            const current = idx === null ? null : list[idx];
            const preset = current ? (presets[current.code] ? String(current.code) : 'custom') : Object.keys(presets)[0];
            const fields = [
                {id: 'preset', type: 'select', label: e.optionCode,
                    options: Object.keys(presets).map((c) => ({value: c, label: label(c)})).concat([{value: 'custom', label: e.custom}])},
                {id: 'code', label: e.code, required: true, inputMode: 'numeric', visibleWhen: {field: 'preset', is: 'custom'}},
                {id: 'type', type: 'toggle', label: e.type, visibleWhen: {field: 'preset', is: 'custom'},
                    options: Object.keys(TYPES).map((t) => ({value: t, label: TYPES[t]}))},
                {id: 'type_info', type: 'static', label: e.type, visibleWhen: (v) => v.preset !== 'custom',
                    render: (f) => el('span', {text: presetType(f.get('preset')) === 'node' ? e.typeNode : (TYPES[presetType(f.get('preset'))] || '')})},
                {id: 'node', type: 'select', label: e.value, visibleWhen: {field: 'preset', is: '46'},
                    options: NODE_TYPES.map(([v, l]) => ({value: v, label: l}))},
                {id: 'values', type: 'multitext', label: e.value, required: true, help: e.valueHelp,
                    visibleWhen: (v) => v.preset !== '46',
                    validateItem: (v) => (valueOk(effType(), v) ? '' : e.invalid)},
                {id: 'force', type: 'switch', label: e.force, help: e.forceHelp},
                {id: 'description', label: e.description, maxlength: 255}
            ];
            const presetType = (p) => (presets[p] ? presets[p][1] : null);
            const effType = () => storedType(presetType(fs.get('preset')) || fs.get('type'));
            const fs = new OSP.FieldSet(fields, {idPrefix: util.uniqueId('pnopt'), onChange: (id, value) => {
                if (id === 'preset' && presets[value]) {
                    fs.set('type', storedType(presets[value][1]));
                    fs.set('force', presets[value][2] ? '1' : '0');
                    fs.widgets.type_info && fs.widgets.type_info.refresh();
                    setHint();
                }
            }});
            /* example of the chosen option as placeholder of the value rows */
            function setHint() {
                const p = presets[fs.get('preset')];
                fs.field('values').hint = p ? p[3] : '';
                const box = fs.rows.values ? fs.rows.values.querySelectorAll('input') : [];
                box.forEach((input) => { input.placeholder = p ? p[3] : ''; });
            }
            const p = presets[preset];
            fs.setRecord(current ? {preset: preset, code: String(current.code), type: current.type, values: current.values,
                node: current.code === 46 ? String((current.values || [])[0] || '08').replace(/:/g, '').toLowerCase() : '08',
                force: current.force ? '1' : '0', description: current.description || ''}
                : {preset: preset, type: p ? storedType(p[1]) : 'hex', node: '08', force: p && p[2] ? '1' : '0', values: []});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
            const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: e.ok})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: e.cancel}));
            const layer = OSP.Slideout.open({title: current ? e.editTitle : e.createTitle, size: 'narrow',
                body: [el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (ev) => { ev.preventDefault(); submit(); }}}, rowsNode)],
                footer: [okBtn, cancelBtn]});
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            setHint();
            okBtn.addEventListener('click', (ev) => { ev.preventDefault(); submit(); });

            function submit() {
                fs.clearErrors();
                const presetValue = fs.get('preset');
                const code = presetValue === 'custom' ? parseInt(String(fs.get('code')).trim(), 10) : parseInt(presetValue, 10);
                const type = effType();
                const values = presetValue === '46' ? [String(fs.get('node') || '08')]
                    : (fs.get('values') || []).map((v) => String(v).trim()).filter((v) => v !== '');
                const errors = {};
                if (!(code >= 1 && code <= maxCode)) {
                    errors['opt.code'] = OSP.fmt(e.invalidCode, maxCode);
                } else if (list.some((o, i) => i !== idx && o.code === code)) {
                    errors[presetValue === 'custom' ? 'opt.code' : 'opt.preset'] = e.duplicate;
                }
                if (!values.length || values.some((v) => !valueOk(type, v)) || ((type === 'hex' || type === 'string') && values.length > 1)) {
                    errors['opt.values'] = e.invalid;
                }
                if (Object.keys(errors).length) {
                    fs.showErrors(errors, 'opt');
                    return;
                }
                const item = {code: code, type: type, values: values, force: fs.get('force') === '1', description: String(fs.get('description') || '').trim()};
                if (current) {
                    list[idx] = item;
                } else {
                    list.push(item);
                }
                layer.close();
                changed();
            }
        }

        return {
            node: node,
            refresh: paint,
            set: (json) => {
                try {
                    const parsed = JSON.parse(json || '[]');
                    list = Array.isArray(parsed) ? parsed : [];
                } catch (err) {
                    list = [];
                }
                paint();
            },
            get: () => (list.length ? JSON.stringify(list) : '')
        };
    };
})(window);
