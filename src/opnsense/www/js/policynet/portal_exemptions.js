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
 * Interface editor, section "Network Exemptions" of the captive portal (Security mode): entries of source addresses,
 * destination addresses and services whose traffic passes without signing in (reference firewall "Network
 * Exemptions"). Kept as a list of {source, destination, services} and saved with the portal settings.
 *
 *   const ex = OSPolicy.PolicyNet.PortalExemptions({i18n, onChange})
 *   ex.node, ex.set(list), ex.get() => list, ex.refresh()
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const PN = OSP.PolicyNet = OSP.PolicyNet || {};

    PN.PortalExemptions = function (opts) {
        const e = Object.assign({
            title: 'Network Exemptions', createNew: 'Create New', id: 'ID', source: 'Source address', destination: 'Destination address',
            service: 'Service', all: 'all', none: 'No exemptions', createTitle: 'Create New Network Exemption',
            editTitle: 'Edit Network Exemption', ok: 'OK', cancel: 'Cancel', addresses: 'Addresses', networks: 'Networks',
            services: 'Services', groups: 'Groups', needOne: 'Select a source, a destination or a service.',
            help: 'Traffic matching an entry passes without signing in (still subject to the policies).'
        }, opts.i18n || {});
        let list = [];
        let table = null;
        let names = {};
        const holder = el('div', {class: 'pn-rules-list'});
        const node = el('div', {class: 'pn-rules pn-portal-exemptions'}, [holder]);
        const rowsOf = () => list.map((item, idx) => Object.assign({uuid: 'ex' + idx, _idx: idx, id: idx + 1}, item));
        const show = (values) => (values && values.length ? values.map((v) => names[v] || v) : [e.all]);

        /* display names of services (uuids) and address objects */
        function loadNames() {
            return $.ajax({url: '/api/policy/service/list_all', dataType: 'json'}).then((res) => {
                ((res && res.rows) || []).forEach((row) => { names[row.uuid] = row.name; });
            }, () => null);
        }

        function ensureList() {
            if (table || !OSP.List || holder.offsetParent === null || holder.clientWidth === 0) {
                return;
            }
            const cell = (key) => (row) => el('div', {}, show(row[key]).map((v) => el('div', {text: v})));
            table = new OSP.List(holder, {
                id: 'pn-portal-exemptions',
                primaryColumn: 'id',
                load: () => rowsOf(),
                label: (row) => '#' + row.id,
                isDisabled: () => false,
                statusBar: true,
                columns: [
                    {id: 'id', title: e.id, minWidth: 50, shrink: true, fitMin: 4, fixed: true, text: (row) => String(row.id)},
                    {id: 'source', title: e.source, minWidth: 140, grow: 1, shrink: true, fitMin: 8, render: cell('source'),
                        text: (row) => show(row.source).join(' ')},
                    {id: 'destination', title: e.destination, minWidth: 140, grow: 1, shrink: true, fitMin: 8, render: cell('destination'),
                        text: (row) => show(row.destination).join(' ')},
                    {id: 'services', title: e.service, minWidth: 110, grow: 1, shrink: true, fitMin: 6, render: cell('services'),
                        text: (row) => show(row.services).join(' ')}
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
                empty: {text: e.none, createLabel: e.createNew}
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
            const P = OSP.Picker.presets;
            const current = idx === null ? null : list[idx];
            const addressPicker = {
                sources: [P.addresses({label: e.addresses}), P.networks({label: e.networks})],
                exclusive: ['any'], emptyValue: [], labels: {any: e.all}
            };
            const fields = [
                {id: 'source', type: 'picker', label: e.source, picker: addressPicker},
                {id: 'destination', type: 'picker', label: e.destination, picker: addressPicker},
                {id: 'services', type: 'picker', label: e.service, picker: {title: e.service,
                    sources: [P.services({label: e.services, type: 'service'}), P.services({label: e.groups, type: 'group'})],
                    emptyValue: [], labels: {}}},
                {id: 'help', type: 'static', noLabel: true, render: () => el('div', {class: 'osp-help', text: e.help})}
            ];
            const fs = new OSP.FieldSet(fields, {idPrefix: util.uniqueId('pnex')});
            fs.setRecord(current ? {source: current.source.slice(), destination: current.destination.slice(), services: current.services.slice()}
                : {source: [], destination: [], services: []});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
            const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [util.icon('fa-check'), el('span', {text: e.ok})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: e.cancel}));
            const layer = OSP.Slideout.open({title: current ? e.editTitle : e.createTitle, size: 'narrow',
                body: [el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (ev) => { ev.preventDefault(); submit(); }}}, rowsNode)],
                footer: [okBtn, cancelBtn]});
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            okBtn.addEventListener('click', (ev) => { ev.preventDefault(); submit(); });

            function values(id) {
                const v = fs.get(id);
                return (Array.isArray(v) ? v : String(v || '').split(',')).map((x) => String(x).trim()).filter((x) => x !== '');
            }

            function submit() {
                fs.clearErrors();
                const item = {source: values('source'), destination: values('destination'), services: values('services')};
                const real = (a) => a.filter((x) => x !== 'any');
                if (!real(item.source).length && !real(item.destination).length && !item.services.length) {
                    fs.showErrors({'ex.source': e.needOne}, 'ex');
                    return;
                }
                if (current) {
                    list[idx] = item;
                } else {
                    list.push(item);
                }
                layer.close();
                changed();
            }
        }

        loadNames().then(paint);
        return {
            node: node,
            refresh: paint,
            set: (value) => {
                list = Array.isArray(value) ? value.map((x) => ({source: x.source || [], destination: x.destination || [],
                    services: x.services || []})) : [];
                paint();
            },
            get: () => list.map((x) => ({source: x.source, destination: x.destination, services: x.services}))
        };
    };
})(window);
