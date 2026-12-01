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
 * Interface editor, DHCP Server section: "IP address assignment rules" (DHCPv4 reservations and blocked
 * clients of one interface), like the reference firewall. The rules are the devices of PolicyNet\Devices
 * on this interface; changes are staged in the page and written when the interface is saved
 * (commit()), so Cancel discards them like every other field.
 *
 *   const rules = OSPolicy.PolicyNet.DhcpRules({i18n, network: () => '192.0.2.1/24',
 *                                              range: () => [start, end], onChange: () => ...});
 *   rules.node            container for the list (place it in the form)
 *   rules.load(ifkey)     Promise, reads the devices
 *   rules.state()         string, changes with every staged edit (dirty tracking)
 *   rules.dirty()         staged changes exist
 *   rules.commit(ifkey)   Promise<{ok, changed, errors: []}>, writes the staged changes (no apply)
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const api = () => OSP.List.api;
    const DEVICES = '/api/policy_net/devices/';
    const MAC_RE = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
    const DUID_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){3,129}$/;
    const NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,26}$/;

    const PN = OSP.PolicyNet = OSP.PolicyNet || {};

    function ip2long(ip) {
        return String(ip).split('.').reduce((n, o) => n * 256 + parseInt(o, 10), 0);
    }

    function long2ip(n) {
        return [24, 16, 8, 0].map((sh) => Math.floor(n / Math.pow(2, sh)) % 256).join('.');
    }

    /** {address, network, broadcast, bits} of "a.b.c.d/nn", null when not IPv4 */
    function bounds(cidr) {
        const parts = String(cidr || '').split('/');
        const bits = parseInt(parts[1], 10);
        if (!util.isIPv4(parts[0]) || !(bits >= 0 && bits <= 32)) {
            return null;
        }
        const size = Math.pow(2, 32 - bits);
        const net = ip2long(parts[0]) - (ip2long(parts[0]) % size);
        return {address: parts[0], network: long2ip(net), broadcast: long2ip(net + size - 1), bits: bits,
            first: net, last: net + size - 1};
    }

    function normMac(mac) {
        return String(mac || '').trim().toLowerCase().replace(/-/g, ':');
    }

    /** 8 hextets of an IPv6 address (host parts like ::1178 too), null when invalid */
    function expand6(addr) {
        const text = String(addr || '').trim().toLowerCase().split('/')[0];
        if (!util.isIPv6(text)) {
            return null;
        }
        const halves = text.split('::');
        const head = halves[0] ? halves[0].split(':') : [];
        const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
        const fill = halves.length > 1 ? 8 - head.length - tail.length : 0;
        const parts = head.concat(new Array(fill).fill('0'), tail).map((h) => parseInt(h, 16));
        return parts.length === 8 && parts.every((n) => n >= 0 && n <= 0xffff) ? parts : null;
    }

    /** same address: host parts compare by their value */
    function same6(a, b) {
        const x = expand6(a);
        const y = expand6(b);
        return !!x && !!y && x.every((n, i) => n === y[i]);
    }

    /** device name from a host name / description or the MAC address, unique among `used` (lower case) */
    function deviceName(hint, mac, used) {
        let name = String(hint || '').split('.')[0].replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^[-_]+|[-_]+$/g, '');
        if (!name || !/^[A-Za-z]/.test(name)) {
            name = 'dhcp-' + normMac(mac).replace(/:/g, '').slice(-6);
        }
        name = name.slice(0, 22);
        let candidate = name;
        for (let idx = 2; used.indexOf(candidate.toLowerCase()) !== -1; idx++) {
            candidate = name + '-' + idx;
        }
        return candidate;
    }

    PN.DhcpRules = function (opts) {
        /* v4: MAC -> IPv4 (DHCPv4); v6: DUID (preferred) or MAC -> IPv6 host part / address (DHCPv6) */
        const V6 = opts.family === 'v6';
        const ADDR = V6 ? 'ipv6' : 'ipv4';
        const e = Object.assign({
            duidType: 'DUID', duid: 'DUID', matchBy: 'Match by', unknownClients: 'Unknown clients',
            invalidDuid: 'Enter the DUID as colon separated hex, e.g. 00:01:00:01:2a:...',
            invalidIp6: 'Enter a host part like ::1178 or a full IPv6 address of the interface prefix.',
            outsidePrefix6: 'The address must be inside the interface prefix %s.', duidTaken: 'This DUID already has a rule (%s).',
            duidMacConflict: 'This client already has a rule by its MAC address (%s). Edit that rule and match it by DUID instead.',
            matchNote: 'DUID: works for every DHCPv6 client. MAC: only when the client is on this link (no relay) and dnsmasq learns its MAC.',
            title: 'IP Address Assignment Rules',
            typeCol: 'Type', matchCol: 'Match Criteria', actionCol: 'Action', ipCol: 'IP', descrCol: 'Description',
            deviceCol: 'Device', macType: 'MAC Address', implicit: 'Implicit', unknownMacs: 'Unknown MAC Addresses',
            assignIp: 'Assign IP', reserveIp: 'Reserve IP', block: 'Block', addFromClients: 'Add from DHCP Client List',
            createTitle: 'Create New IP Address Assignment Rule', editTitle: 'Edit IP Address Assignment Rule',
            matchCriteria: 'Match Criteria', action: 'Action', actionType: 'Action type', macAddress: 'MAC address',
            description: 'Description', ip: 'IP', deviceName: 'Device name', deviceNameHint: 'automatic',
            deviceNameHelp: 'Reservations are kept as devices (Network > Devices), which also give them a DNS name.',
            ok: 'OK', cancel: 'Cancel', clientsTitle: 'Select existing clients to create IP assignment rule(s)',
            reserveSelected: 'Reserve IP(s)', clientDevice: 'Device', clientExpires: 'Expires', clientSource: 'Source',
            noClients: 'No clients without a rule on this interface.', loadingClients: 'Loading...',
            invalidMac: 'Enter a MAC address like 00:11:22:33:44:55.', invalidIp: 'Enter an IPv4 address.',
            outsideNetwork: 'The address must be inside the interface network %s.',
            interfaceAddress: 'This is the address of the interface itself.',
            networkAddress: 'This is the network address of the interface network.',
            broadcastAddress: 'This is the broadcast address of the interface network.',
            macTaken: 'This MAC address already has a rule (%s).', ipTaken: 'This address is already reserved for %s.',
            nameInvalid: 'A name starts with a letter and may contain up to 27 letters, digits and _ - characters.',
            nameTaken: 'A device with this name already exists.', noNetwork: 'Save a manual IPv4 address first.',
            pendingNote: 'Changes to the rules are saved with the interface.', inRange: 'inside the address range',
            detected: 'Detected'
        }, opts.i18n || {});

        let ifkey = '';
        let all = [];          /* every device (server state), for unique names / MACs / addresses */
        let rows = [];         /* working copy of this interface's rules */
        let original = {};     /* uuid => JSON of the loaded rule */
        let seq = 0;
        let list = null;
        const holder = el('div', {class: 'pn-rules-list'});
        const note = el('div', {class: 'pn-rules-note', hidden: true}, [icon('fa-info-circle'), el('span', {text: ' ' + e.pendingNote})]);
        const node = el('div', {class: 'pn-rules'}, [el('div', {class: 'pn-rules-title', text: e.title}), holder, note]);

        const isRule = V6
            ? (d) => (d.interface === ifkey || (d.interface === '' && inPrefix6(d.ipv6))) &&
                ((d.ipv6 || '') !== '' || (d.dhcp_action === 'block' && (d.duid || '') !== '' && (d.mac || '') === ''))
            : (d) => (d.interface === ifkey || (d.interface === '' && inNetwork(d.ipv4))) &&
                ((d.ipv4 || '') !== '' || d.dhcp_action === 'block');
        const net = () => bounds(typeof opts.network === 'function' ? opts.network() : '');
        function inNetwork(ip) {
            const b = net();
            return !!b && util.isIPv4(ip) && ip2long(ip) >= b.first && ip2long(ip) <= b.last;
        }
        /* {address: [8], bits, text} of the interface prefix (static IPv6 address/len), null otherwise */
        function prefix6() {
            const cidr = String(typeof opts.network === 'function' ? opts.network() || '' : '');
            const bits = parseInt(cidr.split('/')[1], 10);
            const parts = expand6(cidr);
            return parts && bits >= 1 && bits <= 128 ? {address: parts, bits: bits, text: cidr} : null;
        }
        function inPrefix6(addr) {
            const p = prefix6();
            const parts = expand6(addr);
            if (!p || !parts || String(addr).startsWith('::')) {
                return false;
            }
            for (let bit = 0; bit < p.bits; bit++) {
                const i = Math.floor(bit / 16);
                const mask = 0x8000 >> (bit % 16);
                if ((parts[i] & mask) !== (p.address[i] & mask)) {
                    return false;
                }
            }
            return true;
        }
        const fields = V6 ? ['name', 'interface', 'mac', 'duid', 'ipv6', 'description', 'dhcp_action']
            : ['name', 'interface', 'mac', 'ipv4', 'description', 'dhcp_action'];
        const pick = (d) => {
            const r = {};
            fields.forEach((f) => { r[f] = d[f] === undefined || d[f] === null ? '' : String(d[f]); });
            return r;
        };
        const flat = (row) => {
            /* search_device returns option fields as their selected value already, keep strings */
            const r = Object.assign({}, row);
            r.dhcp_action = r.dhcp_action || 'reserve';
            r.mac = normMac(r.mac);
            r.duid = String(r.duid || '').toLowerCase().replace(/-/g, ':');
            return r;
        };

        function changed() {
            note.hidden = !dirty();
            if (list) {
                list.reload();
            }
            if (typeof opts.onChange === 'function') {
                opts.onChange();
            }
        }

        function dirty() {
            const now = {};
            rows.forEach((r) => { now[r.uuid] = JSON.stringify(pick(r)); });
            const keys = Object.keys(now).concat(Object.keys(original));
            return keys.some((k) => now[k] !== original[k]);
        }

        function state() {
            return JSON.stringify(rows.map((r) => [r.uuid, pick(r)]));
        }

        function load(key) {
            ifkey = key || '';
            return api().search(DEVICES + 'search_device', true).then((data) => {
                all = (data || []).map(flat);
                rows = ifkey ? all.filter(isRule).map((d) => Object.assign({}, d)) : [];
                original = {};
                rows.forEach((r) => { original[r.uuid] = JSON.stringify(pick(r)); });
                note.hidden = true;
                if (list) {
                    list.reload();
                } else {
                    ensureList();
                    if (list) {
                        list.reload();
                    }
                }
                return rows;
            });
        }

        /* the list --------------------------------------------------------------------------- */

        function actionChip(row) {
            const block = row.dhcp_action === 'block';
            return el('span', {class: 'pn-rule-action pn-rule-action--' + (block ? 'block' : 'reserve')}, [
                icon(block ? 'fa-ban' : 'fa-thumb-tack'), el('span', {text: ' ' + (block ? e.block : e.reserveIp)})]);
        }

        /* DHCPv6 rules match the DUID when there is one (dnsmasq: id:<duid>), else the MAC */
        const byDuid = (row) => V6 && (row.duid || '') !== '';
        const matchOf = (row) => (byDuid(row) ? row.duid : row.mac);
        const typeText = (row) => (row._implicit ? e.implicit : (byDuid(row) ? e.duidType : e.macType));

        /* the table measures its container when it is built: only build it once the row is shown */
        function ensureList() {
            if (list || !OSP.List || holder.offsetParent === null || holder.clientWidth === 0) {
                return;
            }
            list = new OSP.List(holder, {
                id: V6 ? 'pn-dhcp6-rules' : 'pn-dhcp-rules',
                primaryColumn: 'match',
                load: () => rows.slice(),
                label: (row) => (row.duid && V6 ? row.duid : row.mac || '') + (row[ADDR] ? ' → ' + row[ADDR] : ''),
                isDisabled: () => false,
                statusBar: true,
                checkboxes: true,
                leftTools: [{icon: 'fa-list', label: e.addFromClients, title: e.addFromClients, onClick: () => fromClients()}],
                pinned: () => {
                    const range = typeof opts.range === 'function' ? opts.range() : null;
                    const r = {uuid: '_implicit', type: e.implicit, mac: '', _implicit: true};
                    r[ADDR] = range && range[0] ? range[0] + ' - ' + range[1] : '';
                    return r;
                },
                columns: [
                    {id: 'type', title: e.typeCol, minWidth: 80, shrink: true, fitMin: 6, fixed: true,
                        render: (row) => typeText(row), text: (row) => typeText(row)},
                    {id: 'match', title: e.matchCol, minWidth: 130, shrink: true, fitMin: 10, fixed: true,
                        render: (row) => (row._implicit ? (V6 ? e.unknownClients : e.unknownMacs) : el('code', {class: 'pn-rule-mac', text: matchOf(row)})),
                        text: (row) => (row._implicit ? (V6 ? e.unknownClients : e.unknownMacs) : matchOf(row))},
                    {id: 'action', title: e.actionCol, minWidth: 90, shrink: true, fitMin: 7,
                        render: (row) => (row._implicit ? el('span', {class: 'pn-rule-action', text: e.assignIp}) : actionChip(row)),
                        text: (row) => (row._implicit ? e.assignIp : (row.dhcp_action === 'block' ? e.block : e.reserveIp))},
                    {id: 'ip', title: e.ipCol, minWidth: 100, shrink: true, fitMin: 8,
                        render: (row) => (row.dhcp_action === 'block' ? '' : row[ADDR] || ''),
                        text: (row) => (row.dhcp_action === 'block' ? '' : row[ADDR] || '')},
                    {id: 'description', title: e.descrCol, minWidth: 100, shrink: true, fitMin: 7, grow: 2, text: (row) => row.description || ''},
                    {id: 'device', title: e.deviceCol, minWidth: 90, visible: false,
                        render: (row) => (row._implicit ? '' : el('span', {class: 'pn-muted', text: row.name || ''})),
                        text: (row) => row.name || ''}
                ],
                actions: {
                    create: () => openDialog(null),
                    edit: (row) => (row._implicit ? null : openDialog(row)),
                    remove: (selected) => {
                        const uuids = selected.map((r) => r.uuid);
                        rows = rows.filter((r) => uuids.indexOf(r.uuid) === -1);
                        changed();
                        return Promise.resolve();
                    }
                },
                empty: {text: '', createLabel: e.createTitle}
            });
        }

        /* rule dialog ------------------------------------------------------------------------- */

        function ruleErrors(values, self) {
            const errors = {};
            const mac = normMac(values.mac);
            const viaDuid = V6 && values.match_by === 'duid';
            if (viaDuid) {
                const duid = String(values.duid || '').toLowerCase().replace(/-/g, ':');
                if (!DUID_RE.test(duid)) {
                    errors.duid = e.invalidDuid;
                } else {
                    const owner = rows.find((r) => r !== self && r.duid === duid) ||
                        all.find((d) => d.duid === duid && !rows.some((r) => r.uuid === d.uuid) && (!self || d.uuid !== self.uuid));
                    /* DUID-LLT / DUID-LL carry the MAC: a MAC rule for the same client would win in dnsmasq */
                    const m = /^00:0[13]:00:01:(?:[0-9a-f]{2}:){0,4}((?:[0-9a-f]{2}:){5}[0-9a-f]{2})$/.exec(duid);
                    const viaMac = m ? rows.find((r) => r !== self && !byDuid(r) && r.mac === m[1] && (r.ipv6 || '') !== '') : null;
                    if (owner) {
                        errors.duid = OSP.fmt(e.duidTaken, owner.description || owner.name);
                    } else if (viaMac) {
                        errors.duid = OSP.fmt(e.duidMacConflict, viaMac.description || viaMac.name);
                    }
                }
            } else if (!MAC_RE.test(mac)) {
                errors.mac = e.invalidMac;
            } else {
                const owner = rows.find((r) => r !== self && r.mac === mac);
                if (owner) {
                    errors.mac = OSP.fmt(e.macTaken, owner[ADDR] || owner.name);
                }
            }
            if (V6 && values.dhcp_action !== 'block') {
                const ip = String(values.ipv6 || '').trim();
                const p = prefix6();
                const parts = expand6(ip);
                const hostPart = ip.startsWith('::');
                if (!parts || (hostPart && (parts[0] || parts[1] || parts[2] || parts[3]))) {
                    errors.ipv6 = e.invalidIp6;
                } else if (!hostPart && p && !inPrefix6(ip)) {
                    errors.ipv6 = OSP.fmt(e.outsidePrefix6, p.text);
                } else if (!hostPart && p && same6(ip, p.text)) {
                    errors.ipv6 = e.interfaceAddress;
                } else {
                    const holderRow = rows.find((r) => r !== self && r.dhcp_action !== 'block' && same6(r.ipv6, ip)) ||
                        all.find((d) => same6(d.ipv6, ip) && !rows.some((r) => r.uuid === d.uuid) && (!self || d.uuid !== self.uuid));
                    if (holderRow) {
                        errors.ipv6 = OSP.fmt(e.ipTaken, holderRow.description || holderRow.name || holderRow.mac);
                    }
                }
            }
            if (!V6 && values.dhcp_action !== 'block') {
                const ip = String(values.ipv4 || '').trim();
                const b = net();
                if (!util.isIPv4(ip)) {
                    errors.ipv4 = e.invalidIp;
                } else if (!b) {
                    errors.ipv4 = e.noNetwork;
                } else if (!inNetwork(ip)) {
                    errors.ipv4 = OSP.fmt(e.outsideNetwork, b.network + '/' + b.bits);
                } else if (b.bits < 31 && ip === b.address) {
                    errors.ipv4 = e.interfaceAddress;
                } else if (b.bits < 31 && ip === b.network) {
                    errors.ipv4 = e.networkAddress;
                } else if (b.bits < 31 && ip === b.broadcast) {
                    errors.ipv4 = e.broadcastAddress;
                } else {
                    /* other rules here, and devices elsewhere that are not in this list */
                    const holderRow = rows.find((r) => r !== self && r.dhcp_action !== 'block' && r.ipv4 === ip) ||
                        all.find((d) => d.ipv4 === ip && !rows.some((r) => r.uuid === d.uuid) && (!self || d.uuid !== self.uuid));
                    if (holderRow) {
                        errors.ipv4 = OSP.fmt(e.ipTaken, holderRow.description || holderRow.name || holderRow.mac);
                    }
                }
            }
            const name = String(values.name || '').trim();
            if (name !== '') {
                if (!NAME_RE.test(name)) {
                    errors.name = e.nameInvalid;
                } else if (usedNames(self).indexOf(name.toLowerCase()) !== -1) {
                    errors.name = e.nameTaken;
                }
            }
            return errors;
        }

        /** lower case names of all devices and staged rules, except `self` */
        function usedNames(self) {
            const names = all.filter((d) => !self || d.uuid !== self.uuid).map((d) => String(d.name).toLowerCase());
            rows.forEach((r) => {
                if (r !== self && r.name) {
                    names.push(String(r.name).toLowerCase());
                }
            });
            return names;
        }

        function openDialog(row) {
            const existing = !!row && !String(row.uuid).startsWith('new-');
            const fieldsSpec = [
                V6 ? {id: 'match_by', type: 'toggle', label: e.typeCol, default: 'duid', help: e.matchNote,
                    options: [{value: 'duid', label: e.duidType}, {value: 'mac', label: e.macType}]}
                    : {id: 'type_info', type: 'static', label: e.typeCol, render: () => el('span', {text: e.macType})},
                {id: 'description', label: e.description, maxlength: 255},
                {id: 'duid', label: e.duid, required: true, hint: '00:01:00:01:...', visibleWhen: (v) => V6 && v.match_by === 'duid'},
                {id: 'mac', label: e.macAddress, required: true, hint: '00:11:22:33:44:55',
                    visibleWhen: (v) => !V6 || v.match_by === 'mac'},
                {id: 'dhcp_action', type: 'toggle', label: e.actionType, default: 'reserve',
                    options: [{value: 'reserve', label: e.reserveIp}, {value: 'block', label: e.block}]},
                {id: ADDR, label: e.ip, required: true, hint: V6 ? '::1178' : '', visibleWhen: {field: 'dhcp_action', is: 'reserve'}},
                {id: 'name', label: e.deviceName, hint: e.deviceNameHint, help: e.deviceNameHelp,
                    readonly: existing}
            ];
            const fs = new OSP.FieldSet(fieldsSpec, {idPrefix: util.uniqueId('pnrule')});
            fs.setRecord(Object.assign(row ? pick(row) : {dhcp_action: 'reserve'},
                V6 ? {match_by: row && !byDuid(row) ? 'mac' : 'duid'} : {}));
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
            const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: e.ok})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
                el('span', {text: e.cancel}));
            const form = el('form', {class: 'osp-form osp-form--compact pn-rule-form', novalidate: true,
                on: {submit: (ev) => { ev.preventDefault(); submit(); }}}, [rowsNode]);
            form.addEventListener('keydown', (ev) => {
                if (ev.key === 'Enter' && util.enterSubmits(ev.target)) {
                    ev.preventDefault();
                    submit();
                }
            });
            okBtn.addEventListener('click', (ev) => { ev.preventDefault(); submit(); });
            const layer = OSP.Slideout.open({
                title: row ? e.editTitle : e.createTitle,
                size: 'narrow',
                body: [form],
                footer: [okBtn, cancelBtn]
            });
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            if (existing && fs.widgets.name && fs.widgets.name.setDisabled) {
                fs.widgets.name.setDisabled(true);
            }

            function submit() {
                fs.clearErrors();
                const values = {};
                ['description', 'mac', 'dhcp_action', ADDR, 'name'].concat(V6 ? ['duid', 'match_by'] : []).forEach((id) => {
                    values[id] = String(fs.get(id) ?? '').trim();
                });
                if (values.dhcp_action === 'block') {
                    values[ADDR] = '';
                }
                if (V6) {
                    values.duid = values.match_by === 'duid' ? values.duid.toLowerCase().replace(/-/g, ':') : '';
                    if (values.match_by === 'duid' && row) {
                        values.mac = row.mac || ''; /* the device keeps its MAC (DHCPv4, address object) */
                    }
                }
                const errors = ruleErrors(values, row);
                if (Object.keys(errors).length) {
                    const validations = {};
                    Object.keys(errors).forEach((k) => { validations['rule.' + k] = errors[k]; });
                    fs.showErrors(validations, 'rule');
                    return;
                }
                values.mac = normMac(values.mac);
                delete values.match_by;
                if (row) {
                    Object.assign(row, values, existing ? {name: row.name} : {});
                } else {
                    stageNew(values);
                }
                layer.close();
                changed();
            }
        }

        /** a new rule, or the existing device with that MAC (elsewhere) takes the reservation */
        function stageNew(values) {
            const mac = normMac(values.mac);
            const duid = String(values.duid || '');
            const owner = all.find((d) => ((mac !== '' && d.mac === mac) || (duid !== '' && d.duid === duid)) &&
                !rows.some((r) => r.uuid === d.uuid));
            if (owner) {
                const change = {interface: ifkey, dhcp_action: values.dhcp_action, description: owner.description || values.description};
                change[ADDR] = values[ADDR];
                if (V6 && duid !== '') {
                    change.duid = duid;
                }
                rows.push(Object.assign({}, owner, change));
                return;
            }
            rows.push(Object.assign({uuid: 'new-' + (++seq), interface: ifkey, _new: true}, values, {
                mac: mac,
                name: values.name || deviceName(values.description, mac || duid, usedNames(null))
            }));
        }

        /* "Add from DHCP Client List" ----------------------------------------------------------- */

        function fromClients() {
            const body = el('div', {class: 'pn-clients'}, el('div', {class: 'pn-muted', text: e.loadingClients}));
            const reserveBtn = el('button', {type: 'button', class: 'btn btn-primary', disabled: true},
                [icon('fa-thumb-tack'), el('span', {text: e.reserveSelected})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
                el('span', {text: e.cancel}));
            const layer = OSP.Slideout.open({title: e.clientsTitle, size: 'wide', body: [body], footer: [reserveBtn, cancelBtn]});
            const chosen = new Set();
            let clients = [];

            /* one entry per device (MAC), the shared device list of all pages (DeviceDiscovery) */
            api().get('/api/policy_net/devices/discovered', {interface: ifkey, all: '1'}, true).then((res) => {
                const b = net();
                const data = res.ok && res.data && Array.isArray(res.data.rows) ? res.data.rows : [];
                clients = V6 ? [] : data.map((d) => Object.assign({}, d, {
                    address: (d.lease && d.lease.address) || (d.ipv4 || []).find((a) => inNetwork(a)) || '',
                    source: d.lease ? 'DHCPv4' : e.detected,
                    expire: d.lease && d.lease.expire ? new Date(d.lease.expire * 1000).toLocaleString() : ''
                })).filter((c) => {
                    const mac = normMac(c.mac);
                    return util.isIPv4(c.address) && MAC_RE.test(mac) && (!b || c.address !== b.address) &&
                        !rows.some((r) => r.mac === mac);
                });
                if (V6) {
                    /* DHCPv6 leases, one per DUID: reserved as host part, so the rule follows prefix changes */
                    data.forEach((d) => (d.leases6 || []).forEach((l) => {
                        const parts = expand6(l.address);
                        if (!parts || !l.duid || rows.some((r) => r.duid === l.duid) || clients.some((c) => c.duid === l.duid)) {
                            return;
                        }
                        const host = '::' + parts.slice(4).map((n) => n.toString(16)).join(':').replace(/^(0:)+/, '');
                        clients.push(Object.assign({}, d, {duid: l.duid, address: l.address, host: host, source: 'DHCPv6',
                            expire: l.expire ? new Date(l.expire * 1000).toLocaleString() : ''}));
                    }));
                }
                paint();
            });

            function paint() {
                clear(body);
                if (!clients.length) {
                    body.appendChild(el('div', {class: 'pn-muted pn-clients-empty', text: e.noClients}));
                    return;
                }
                const head = el('tr', {}, [el('th', {class: 'pn-clients-check'}), el('th', {text: e.clientDevice}),
                    el('th', {text: V6 ? e.duid : e.macAddress}), el('th', {text: e.ip}), el('th', {text: e.clientSource}), el('th', {text: e.clientExpires})]);
                const tbody = el('tbody', {}, clients.map((c, idx) => {
                    const box = el('input', {type: 'checkbox', 'aria-label': c.address, on: {change: () => {
                        if (box.checked) {
                            chosen.add(idx);
                        } else {
                            chosen.delete(idx);
                        }
                        tr.classList.toggle('is-selected', box.checked);
                        reserveBtn.disabled = chosen.size === 0;
                    }}});
                    const tr = el('tr', {on: {click: (ev) => {
                        if (ev.target !== box) {
                            box.checked = !box.checked;
                            box.dispatchEvent(new Event('change'));
                        }
                    }}}, [
                        el('td', {class: 'pn-clients-check'}, box),
                        el('td', {text: c.hostname || c.device || ''}),
                        el('td', {}, [el('code', {text: V6 ? c.duid : normMac(c.mac)}),
                            el('div', {class: 'pn-muted', text: V6 ? normMac(c.mac) : (c.vendor || '')})]),
                        el('td', {text: c.address}),
                        el('td', {text: c.source}),
                        el('td', {text: c.expire || ''})
                    ]);
                    return tr;
                }));
                body.appendChild(el('table', {class: 'table table-condensed table-hover pn-clients-table'}, [el('thead', {}, head), tbody]));
            }

            reserveBtn.addEventListener('click', () => {
                Array.from(chosen).sort((a, b) => a - b).forEach((idx) => {
                    const c = clients[idx];
                    if (V6) {
                        const taken6 = rows.some((r) => same6(r.ipv6, c.host)) || all.some((d) => same6(d.ipv6, c.host) && !rows.some((r) => r.uuid === d.uuid));
                        if (!taken6) {
                            stageNew({mac: normMac(c.mac), duid: c.duid, ipv6: c.host, dhcp_action: 'reserve', description: c.hostname || '', name: ''});
                        }
                        return;
                    }
                    const taken = rows.some((r) => r.dhcp_action !== 'block' && r.ipv4 === c.address) ||
                        all.some((d) => d.ipv4 === c.address && !rows.some((r) => r.uuid === d.uuid));
                    if (!taken) {
                        stageNew({mac: c.mac, ipv4: c.address, dhcp_action: 'reserve', description: c.hostname || '', name: ''});
                    }
                });
                layer.close();
                changed();
            });
        }

        /* save ---------------------------------------------------------------------------------- */

        /**
         * Write the staged changes (devices API, deferred apply). A removed rule deletes a device that only
         * existed as reservation; a device with other uses (address object, IPv6, DUID, DNS name) only loses
         * its IPv4 reservation.
         */
        function commit() {
            const ops = [];
            const now = {};
            rows.forEach((r) => { now[r.uuid] = r; });
            Object.keys(original).forEach((uuid) => {
                if (now[uuid]) {
                    return;
                }
                const d = all.find((x) => x.uuid === uuid) || {};
                /* the other family's reservation or a DNS name keep the device, only this reservation goes */
                const otherUse = V6 ? (d.ipv4 || '') !== '' || (d.dns_name || '') !== ''
                    : (d.ipv6 || '') !== '' || (d.duid || '') !== '' || (d.dns_name || '') !== '';
                const clearing = {};
                clearing[ADDR] = '';
                ops.push(otherUse
                    ? {url: DEVICES + 'set_device/' + encodeURIComponent(uuid), payload: {device: clearing}, label: d.name}
                    : {url: DEVICES + 'del_device/' + encodeURIComponent(uuid), payload: {}, label: d.name});
            });
            rows.forEach((r) => {
                const rec = pick(r);
                if (r._new) {
                    ops.push({url: DEVICES + 'add_device', payload: {device: Object.assign(rec, {address_object: '0'})}, label: r.mac});
                } else if (original[r.uuid] !== JSON.stringify(rec)) {
                    /* only the fields changed here: the other family's list may change the same device */
                    const before = JSON.parse(original[r.uuid] || '{}');
                    const diff = {};
                    Object.keys(rec).forEach((k) => {
                        if (k !== 'name' && rec[k] !== before[k]) {
                            diff[k] = rec[k];
                        }
                    });
                    ops.push({url: DEVICES + 'set_device/' + encodeURIComponent(r.uuid), payload: {device: diff}, label: r.name || r.mac});
                }
            });
            if (!ops.length) {
                return Promise.resolve({ok: true, changed: false, errors: []});
            }
            const errors = [];
            return api().sequential(ops, (op) => api().post(op.url + (op.url.indexOf('?') === -1 ? '?' : '&') + 'autoapply=0',
                Object.assign({}, op.payload, {autoapply: '0'})).then((res) => {
                const data = res.data || {};
                if (data.result === 'saved' || data.result === 'deleted') {
                    return true;
                }
                const messages = data.validations ? Object.keys(data.validations).map((k) => {
                    const v = data.validations[k];
                    return op.label + ': ' + (Array.isArray(v) ? v.join(' ') : v);
                }) : [op.label + ': ' + (data.message || data.result || 'failed')];
                errors.push.apply(errors, messages);
                return false;
            })).then(() => ({ok: errors.length === 0, changed: true, errors: errors}));
        }

        return {
            node: node,
            load: load,
            state: state,
            dirty: dirty,
            commit: commit,
            refresh: () => {
                /* only once the table exists (load() builds it); the row may just have become visible */
                if (!list) {
                    window.requestAnimationFrame(() => {
                        ensureList();
                        if (list && !list.loaded) {
                            list.reload();
                        }
                    });
                } else if (list.loaded && list.table && list.built) {
                    list.reload().catch(() => {});
                }
            }
        };
    };
})(window);
