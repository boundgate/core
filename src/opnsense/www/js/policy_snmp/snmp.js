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
 * System > SNMP (reference firewall layout): system information and agent switch, SNMP events, the SNMP v1/v2c
 * community list and the SNMPv3 user list on one page; communities and users open in full page editors on the
 * same URL (#new-community, #edit-community=<uuid>, #new-user, ...). API: /api/policy_snmp/settings/.
 *
 *   OSPolicy.Snmp.start(tr)   tr: translated strings of the view
 *
 * Load after ospolicy_form.js, ospolicy_list.js, ospolicy_autoapply.js and ospolicy_objects.js.
 * Every value is inserted with textContent / DOM properties.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_snmp/settings/';
    const PAGE = '/ui/policy_snmp';
    const FLASH = 'ospolicy.flash.snmp';
    let tr = {};

    /* ------------------------------------------------------------------------------------ */
    /* hosts of a community: one row per host, address/prefix and host type, stored as        */
    /* "address type,address type"; readable information: named areas (checkboxes)          */
    /* ------------------------------------------------------------------------------------ */

    function parseHosts(value, fallback) {
        return String(value || '').split(',').map((item) => item.trim()).filter((item) => item !== '').map((item) => {
            const parts = item.split(/\s+/);
            return {address: parts[0], type: parts[1] || fallback || 'any'};
        });
    }

    function typeLabel(type) {
        return {any: tr.typeAny, query: tr.typeQuery, trap: tr.typeTrap}[type] || type;
    }

    /*
     * Rows of "value type" (stored "value type,value type"): community hosts (address/prefix and host type).
     * opts: types, typeLabel(type), typeAria, addLabel, ip
     */
    function typedRows(opts) {
        return function (field, fs) {
            const list = el('div', {class: 'pls-hosts'});
            const first = opts.types[0];
            let rows = [];
            let disabled = false;
            const addBtn = el('button', {
                type: 'button', class: 'osp-chip-add',
                on: {click: (e) => { e.stopPropagation(); addRow({address: '', type: first}, true); fs.changed(field.id); }}
            }, [icon('fa-plus'), el('span', {class: 'osp-chip-add-text', text: opts.addLabel()})]);
            const node = el('div', {class: 'pls-hostfield', id: fs.inputId(field) + '_box'}, [list, addBtn]);

            function paint() {
                rows.forEach((r) => {
                    r.input.disabled = disabled;
                    r.select.disabled = disabled;
                    r.remove.disabled = disabled || (rows.length <= 1 && r.input.value.trim() === '');
                });
                addBtn.hidden = disabled;
            }

            function addRow(item, focus) {
                const input = el('input', {
                    type: 'text', class: 'form-control osp-input pls-host-addr', placeholder: field.hint || '',
                    autocomplete: 'off', spellcheck: 'false', 'aria-label': field.label || field.id,
                    id: rows.length === 0 ? fs.inputId(field) : undefined,
                    on: {
                        input: () => { paint(); fs.changed(field.id); },
                        /* addresses (opts.ip): "10.0.0.0 255.0.0.0" => "10.0.0.0/8", as stored */
                        blur: () => {
                            const norm = opts.ip ? OSP.ip.normalize(input.value, opts.ip).trim() : input.value;
                            if (norm !== input.value) {
                                input.value = norm;
                                fs.changed(field.id);
                            }
                        }
                    }
                });
                input.value = item.address;
                const select = el('select', {
                    'data-osp-dropdown': 'plain',
                    class: 'form-control osp-input pls-host-type', 'aria-label': opts.typeAria(),
                    on: {change: () => fs.changed(field.id)}
                }, opts.types.map((t) => el('option', {value: t, text: opts.typeLabel(t)})));
                select.value = opts.types.indexOf(item.type) !== -1 ? item.type : first;
                const row = {input: input, select: select};
                row.remove = el('button', {
                    type: 'button', class: 'btn btn-default pls-host-remove', title: OSP.i18n.remove, 'aria-label': OSP.i18n.remove,
                    on: {click: (e) => {
                        e.stopPropagation();
                        if (rows.length > 1) {
                            rows = rows.filter((r) => r !== row);
                            row.node.remove();
                        } else {
                            input.value = '';
                            select.value = first;
                        }
                        paint();
                        fs.changed(field.id);
                    }}
                }, icon('fa-times'));
                row.node = el('div', {class: 'pls-host-row'}, [input, select, row.remove]);
                list.appendChild(row.node);
                rows.push(row);
                paint();
                if (focus) {
                    input.focus();
                }
            }

            return {
                node: node,
                get focusNode() {
                    return rows.length ? rows[0].input : addBtn;
                },
                get: () => rows.filter((r) => r.input.value.trim() !== '')
                    .map((r) => (opts.ip ? OSP.ip.normalize(r.input.value, opts.ip) : r.input.value).trim() + ' ' + r.select.value).join(','),
                set: (v) => {
                    util.clear(list);
                    rows = [];
                    parseHosts(v, first).forEach((h) => addRow(h, false));
                    if (!rows.length) {
                        addRow({address: '', type: first}, false);
                    }
                    paint();
                },
                setDisabled: (b) => { disabled = !!b; paint(); }
            };
        };
    }

    OSP.widgets.snmphosts = typedRows({
        types: ['any', 'query', 'trap'], typeLabel: typeLabel, typeAria: () => tr.hostType, addLabel: () => tr.addHost, ip: 'network'
    });

    /* readable areas (model read_areas, PolicySnmp::AREAS maps them to OID subtrees): label and description */
    const AREAS = ['system', 'interfaces', 'ip', 'protocols', 'resources', 'software'];

    function areaLabel(key) {
        return tr['area_' + key] || key;
    }

    /*
     * Checkbox list of the readable areas, each with a short description. Value: list of area keys.
     */
    OSP.widgets.snmpareas = function (field, fs) {
        const id = fs.inputId(field);
        const boxes = {};
        const node = el('div', {class: 'pls-areas', id: id + '_box', role: 'group', 'aria-label': field.label || field.id},
            AREAS.map((key, i) => {
                boxes[key] = el('input', {
                    type: 'checkbox', id: i === 0 ? id : id + '_' + key, value: key,
                    on: {change: () => fs.changed(field.id)}
                });
                return el('label', {class: 'pls-area', for: boxes[key].id}, [
                    boxes[key],
                    el('span', {class: 'pls-area-text'}, [
                        el('span', {class: 'pls-area-name', text: areaLabel(key)}),
                        el('span', {class: 'pls-area-desc', text: tr['area_' + key + '_desc'] || ''})
                    ])
                ]);
            }));
        return {
            node: node,
            focusNode: boxes[AREAS[0]],
            get: () => AREAS.filter((key) => boxes[key].checked),
            set: (v) => {
                const wanted = Array.isArray(v) ? v : OSP.model.toList(v);
                AREAS.forEach((key) => { boxes[key].checked = wanted.indexOf(key) !== -1; });
            },
            setDisabled: (b) => { AREAS.forEach((key) => { boxes[key].disabled = b; }); }
        };
    };

    /* read only access line of the editors (no read / write choice: SNMP never changes settings) */
    function accessNote() {
        return el('span', {class: 'pls-readonly'}, [icon('fa-eye'), el('span', {text: tr.readOnly})]);
    }

    /* fields of the editors: access (fixed), readable information (everything / selected areas) */
    function readFields(active) {
        const selected = (v) => active(v) && v.read_access === 'selected';
        return [
            {id: 'access', type: 'static', local: true, label: tr.access, render: accessNote, help: tr.accessHelp, visibleWhen: active},
            {id: 'read_access', type: 'toggle', label: tr.readable, help: tr.readableHelp, visibleWhen: active,
                options: [{value: 'all', label: tr.readAll}, {value: 'selected', label: tr.readSelected}]},
            {id: 'read_areas', type: 'snmpareas', multiple: true, separator: ',', label: tr.areas, visibleWhen: selected,
                clearWhenHidden: true}
        ];
    }

    /* ------------------------------------------------------------------------------------ */
    /* page                                                                                  */
    /* ------------------------------------------------------------------------------------ */

    function heading(text) {
        return el('div', {class: 'pls-heading'}, el('h3', {text: text}));
    }

    function statusCell(r) {
        const on = String(r.enabled) === '1';
        return el('span', {class: 'pls-status ' + (on ? 'pls-on' : 'pls-off')}, [
            icon(on ? 'fa-check-circle' : 'fa-minus-circle'), el('span', {text: on ? tr.statusOn : tr.statusOff})
        ]);
    }

    function hostLines(value, withType) {
        const hosts = withType ? parseHosts(value) : String(value || '').split(',').filter((h) => h.trim() !== '')
            .map((h) => ({address: h.trim()}));
        if (!hosts.length) {
            return el('span', {class: 'ospl-muted', text: '-'});
        }
        return OSP.Objects.lines(hosts.map((h) => h.address + (withType ? ' (' + typeLabel(h.type) + ')' : '')), 3);
    }

    /* readable information of a row: "Everything" or the names of the selected areas */
    function readNames(r) {
        if (String(r.read_access) !== 'selected') {
            return null;
        }
        return OSP.model.toList(r.read_areas).filter((key) => AREAS.indexOf(key) !== -1).map(areaLabel);
    }

    function readLines(r) {
        const names = readNames(r);
        if (names === null) {
            return el('span', {text: tr.readAll});
        }
        if (!names.length) {
            return el('span', {class: 'ospl-muted', text: tr.readNothing});
        }
        return OSP.Objects.lines(names, 3);
    }

    function readText(r) {
        const names = readNames(r);
        return names === null ? tr.readAll : (names.length ? names.join(', ') : tr.readNothing);
    }

    function versions(r, a, b) {
        const list = [];
        if (String(r[a]) === '1') {
            list.push('v1');
        }
        if (String(r[b]) === '1') {
            list.push('v2c');
        }
        return list.length ? list.join(', ') : '-';
    }

    function buildPage(root, route) {
        const O = OSP.Objects;
        const L = OSP.List;
        const generalNode = el('div', {id: 'snmp_general'});
        const commNode = el('div', {id: 'snmp_communities'});
        const userNode = el('div', {id: 'snmp_users'});
        root.appendChild(generalNode);
        root.appendChild(el('div', {class: 'pls-lists'}, [heading(tr.v12), commNode, heading(tr.v3), userNode]));

        const autoApply = OSP.AutoApply.attach('#snmp_page', {retryUrl: API + 'apply', flashKey: FLASH});

        const evRow = (id, label, threshold, thresholdLabel) => {
            const fields = [{id: 'event_' + id, type: 'switch', label: label}];
            if (threshold) {
                fields.push({id: threshold, type: 'number', label: thresholdLabel, required: true,
                    visibleWhen: (v) => v['event_' + id] === '1'});
            }
            return fields;
        };
        const agentOn = (v) => v.enabled === '1';
        const statusBlock = el('div', {class: 'osp-aside-block pls-agent-status'});
        const form = new OSP.Form(generalNode, {
            modelKey: 'general',
            getUrl: API + 'get_general/',
            setUrl: API + 'set_general/',
            uuid: 'general',
            title: tr.title,
            sections: [
                {
                    id: 'sysinfo', title: tr.sysInfo, fields: [
                        {id: 'enabled', type: 'switch', label: tr.agent},
                        {id: 'description', type: 'text', label: tr.description, maxlength: 255, visibleWhen: agentOn},
                        {id: 'location', type: 'text', label: tr.location, maxlength: 255, visibleWhen: agentOn},
                        {id: 'contact', type: 'text', label: tr.contact, maxlength: 255, visibleWhen: agentOn},
                        {id: 'query_port', type: 'number', label: tr.queryPortLabel, required: true, help: tr.queryPortHelp,
                            visibleWhen: agentOn}
                    ]
                },
                {
                    id: 'events', title: tr.events, description: tr.eventsHelp,
                    fields: [].concat(
                        evRow('cpu_high', tr.evCpu, 'cpu_threshold', tr.cpuThreshold),
                        evRow('mem_low', tr.evMem, 'mem_threshold', tr.memThreshold),
                        evRow('log_full', tr.evLog, 'log_threshold', tr.logThreshold),
                        evRow('interface', tr.evIf),
                        evRow('auth_fail', tr.evAuth)
                    )
                }
            ],
            returnUrl: PAGE,
            onSaved: (data) => {
                OSP.AutoApply.flash(FLASH, data);
                window.location.reload();
            },
            onCancel: () => { window.location.reload(); },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: () => API + 'set_general/general',
                blocks: [
                    statusBlock,
                    el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: tr.accessTitle}),
                        el('p', {class: 'ospl-muted', text: tr.accessText}),
                        el('p', {class: 'ospl-muted', text: tr.gapsText})
                    ])
                ],
                links: [
                    {href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: tr.interfaces},
                    {href: '/ui/policy/local_in', icon: 'fa-shield', text: tr.localIn}
                ]
            }),
            onLoaded: (f) => {
                /* get_general answers the agent status next to the values (general.status, never sent back) */
                const st = (f.record && f.record.status) || {};
                util.clear(statusBlock);
                if (st.installed === false) {
                    root.prepend(el('div', {class: 'alert alert-warning', text: tr.notInstalled}));
                } else if (String(f.record.enabled) === '1') {
                    statusBlock.appendChild(el('span', {class: 'pls-status ' + (st.running ? 'pls-on' : 'pls-off')}, [
                        icon(st.running ? 'fa-play-circle' : 'fa-stop-circle'), el('span', {text: st.running ? tr.running : tr.stopped})
                    ]));
                }
                statusBlock.hidden = !statusBlock.firstChild;
            }
        });
        form.load();

        const listOpts = (kind, endpoint, columns, empty, createLabel, iconCls) => ({
            id: 'snmp' + kind,
            load: () => L.api.search(API + 'search_' + endpoint),
            columns: [
                {id: 'name', title: tr.name, minWidth: 140, grow: 1.5, fixed: true, render: (r) => O.nameCell(r.name, iconCls), text: (r) => r.name}
            ].concat(columns, [
                {id: 'enabled', title: tr.status, minWidth: 90, grow: 0.5, priority: 1, render: statusCell,
                    text: (r) => (String(r.enabled) === '1' ? tr.statusOn : tr.statusOff)}
            ]),
            views: [{id: 'name', label: tr.name}],
            defaultView: 'name',
            isDisabled: (r) => String(r.enabled) !== '1',
            label: (r) => r.name,
            actions: {
                create: () => O.go('new', kind),
                edit: (row) => O.go('edit', kind, row.uuid),
                clone: (row) => O.go('clone', kind, row.uuid),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(OSP.AutoApply.defer(
                    API + 'toggle_' + endpoint + '/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d))),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSP.AutoApply.defer(
                    API + 'del_' + endpoint + '/' + encodeURIComponent(row.uuid), d)))
            },
            empty: {text: empty, createLabel: createLabel}
        });

        new O.List(commNode, listOpts('community', 'community', [
            {id: 'queries', title: tr.queries, minWidth: 80, grow: 0.6, priority: 2, text: (r) => versions(r, 'query_v1', 'query_v2c')},
            {id: 'traps', title: tr.traps, minWidth: 80, grow: 0.6, priority: 2, text: (r) => versions(r, 'trap_v1', 'trap_v2c')},
            {id: 'hosts', title: tr.hosts, minWidth: 180, grow: 2, priority: 1, render: (r) => hostLines(r.hosts, true), text: (r) => String(r.hosts || '')},
            {id: 'hosts6', title: tr.hosts6, minWidth: 160, grow: 1.5, priority: 3, render: (r) => hostLines(r.hosts6, true), text: (r) => String(r.hosts6 || '')},
            {id: 'read_access', title: tr.readable, minWidth: 140, grow: 1.2, priority: 2, render: readLines, text: readText}
        ], tr.emptyCommunities, tr.createCommunity, 'fa-users')).reload();

        new O.List(userNode, listOpts('user', 'user', [
            {id: 'security_level', title: tr.securityLevel, minWidth: 130, grow: 1, priority: 1,
                text: (r) => ({noAuthNoPriv: tr.noAuth, authNoPriv: tr.auth, authPriv: tr.authPriv})[r.security_level] || String(r['%security_level'] || r.security_level || '')},
            {id: 'queries', title: tr.queries, minWidth: 80, grow: 0.5, priority: 2, text: (r) => (String(r.queries) === '1' ? tr.statusOn : tr.statusOff)},
            {id: 'traps', title: tr.traps, minWidth: 80, grow: 0.5, priority: 2, text: (r) => (String(r.traps) === '1' ? tr.statusOn : tr.statusOff)},
            {id: 'hosts', title: tr.hosts, minWidth: 140, grow: 1.5, priority: 1, render: (r) => hostLines(r.hosts, false), text: (r) => String(r.hosts || '')},
            {id: 'hosts6', title: tr.hosts6, minWidth: 140, grow: 1.5, priority: 3, render: (r) => hostLines(r.hosts6, false), text: (r) => String(r.hosts6 || '')},
            {id: 'read_access', title: tr.readable, minWidth: 140, grow: 1.2, priority: 2, render: readLines, text: readText}
        ], tr.emptyUsers, tr.createUser, 'fa-user')).reload();
    }

    function buildCommunityEditor(root, rt) {
        const O = OSP.Objects;
        O.formUi();
        const node = el('div');
        root.appendChild(node);
        const form = new OSP.Form(node, {
            modelKey: 'community',
            getUrl: API + 'get_community/',
            addUrl: API + 'add_community',
            setUrl: API + 'set_community/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            sections: [
                {
                    id: 'general', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.communityName, required: true, maxlength: 35},
                        {id: 'enabled', type: 'switch', label: tr.enabled}
                    ]
                },
                {
                    id: 'hosts', title: tr.hosts, fields: [
                        {id: 'hosts', type: 'snmphosts', label: tr.ipAddress, hint: tr.hostHint, help: tr.hostsHelp}
                    ]
                },
                {
                    id: 'hosts6', title: tr.hosts6, fields: [
                        {id: 'hosts6', type: 'snmphosts', label: tr.ipAddress, hint: tr.host6Hint, help: tr.hosts6Help}
                    ]
                },
                {
                    id: 'queries', title: tr.queries, fields: [
                        {id: 'query_v1', type: 'switch', label: tr.v1Enabled},
                        {id: 'query_v2c', type: 'switch', label: tr.v2cEnabled},
                        {id: 'query_port', type: 'static', local: true, label: tr.port, render: queryPortNote,
                            visibleWhen: (v) => v.query_v1 === '1' || v.query_v2c === '1'}
                    ].concat(readFields((v) => v.query_v1 === '1' || v.query_v2c === '1'))
                },
                {
                    id: 'traps', title: tr.traps, fields: [
                        {id: 'trap_v1', type: 'switch', label: tr.v1Enabled},
                        {id: 'trap_v2c', type: 'switch', label: tr.v2cEnabled},
                        {id: 'trap_port', type: 'number', label: tr.remotePort, required: true,
                            visibleWhen: (v) => v.trap_v1 === '1' || v.trap_v2c === '1'}
                    ]
                }
            ],
            returnUrl: PAGE,
            onSaved: (data, f) => {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            },
            title: (f) => (f.clone ? tr.cloneCommunity : (f.isNew ? tr.newCommunity : tr.editCommunity)),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            aside: (frm, n) => O.infoAside(frm, n, {
                apiUrl: (f) => (f.isNew ? API + 'add_community' : API + 'set_community/' + f.uuid),
                blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.accessText})])],
                links: [{href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: tr.interfaces}]
            }),
            onLoaded: (f) => O.compactHelp(f)
        });
        form.load();
    }

    function buildUserEditor(root, rt) {
        const O = OSP.Objects;
        O.formUi();
        const node = el('div');
        root.appendChild(node);
        const auth = (v) => v.security_level !== 'noAuthNoPriv';
        const priv = (v) => v.security_level === 'authPriv';
        const form = new OSP.Form(node, {
            modelKey: 'user',
            getUrl: API + 'get_user/',
            addUrl: API + 'add_user',
            setUrl: API + 'set_user/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            sections: [
                {
                    id: 'general', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.userName, required: true, maxlength: 32},
                        {id: 'enabled', type: 'switch', label: tr.enabled}
                    ]
                },
                {
                    id: 'security', title: tr.securityLevel, fields: [
                        {id: 'security_level', type: 'toggle', label: tr.securityLevel, options: [
                            {value: 'noAuthNoPriv', label: tr.noAuth}, {value: 'authNoPriv', label: tr.auth}, {value: 'authPriv', label: tr.authPriv}
                        ]},
                        {id: 'auth_proto', type: 'select', label: tr.authAlgo, visibleWhen: auth},
                        {id: 'auth_pass', type: 'text', inputType: 'password', label: tr.authPass, hint: tr.passHint, maxlength: 64, visibleWhen: auth},
                        {id: 'priv_proto', type: 'select', label: tr.privAlgo, visibleWhen: priv},
                        {id: 'priv_pass', type: 'text', inputType: 'password', label: tr.privPass, hint: tr.passHint, maxlength: 64, visibleWhen: priv}
                    ]
                },
                {
                    id: 'hosts', title: tr.notifyHosts, fields: [
                        {id: 'hosts', type: 'multitext', ip: 'host', separator: ',', label: tr.ipAddress, hint: '192.0.2.10', help: tr.notifyHostsHelp},
                        {id: 'hosts6', type: 'multitext', ip: 'host', separator: ',', label: tr.ipv6Address, hint: '2001:db8::10'}
                    ]
                },
                {
                    id: 'queries', title: tr.queries, fields: [
                        {id: 'queries', type: 'switch', label: tr.enabled},
                        {id: 'query_port', type: 'static', local: true, label: tr.port, render: queryPortNote,
                            visibleWhen: (v) => v.queries === '1'}
                    ].concat(readFields((v) => v.queries === '1'))
                },
                {
                    id: 'traps', title: tr.traps, fields: [
                        {id: 'traps', type: 'switch', label: tr.enabled},
                        {id: 'trap_port', type: 'number', label: tr.remotePort, required: true, visibleWhen: (v) => v.traps === '1'}
                    ]
                }
            ],
            returnUrl: PAGE,
            onSaved: (data, f) => {
                OSP.AutoApply.flash(FLASH, data);
                f.leave();
            },
            title: (f) => (f.clone ? tr.cloneUser : (f.isNew ? tr.newUser : tr.editUser)),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            aside: (frm, n) => O.infoAside(frm, n, {
                apiUrl: (f) => (f.isNew ? API + 'add_user' : API + 'set_user/' + f.uuid),
                blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.accessText})])],
                links: [{href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: tr.interfaces}]
            }),
            onLoaded: (f) => {
                O.compactHelp(f);
                /* write only passwords: a stored one is kept when the field stays empty */
                ['auth_pass', 'priv_pass'].forEach((id) => {
                    const input = f.fieldset.rows[id] && f.fieldset.rows[id].querySelector('input');
                    if (input && !f.clone && String(f.record[id + '_set']) === '1') {
                        input.placeholder = tr.passStored;
                    }
                });
            }
        });
        form.load();
    }

    /* query port of the agent (one for all communities and users), shown read only in the editors */
    let queryPort = '';

    function queryPortNote() {
        return el('span', {}, [
            el('span', {text: (queryPort || '161') + ' ' + tr.queryPortUdp + ' '}),
            el('a', {href: PAGE, text: tr.queryPortWhere})
        ]);
    }

    function withQueryPort(build) {
        OSP.List.api.get(API + 'get_general/', {}, true).then((res) => {
            queryPort = String((((res || {}).data || {}).general || {}).query_port || '');
        }).then(build, build);
    }

    OSP.Snmp = {
        start: function (strings) {
            tr = {};
            Object.keys(strings || {}).forEach((k) => { tr[k] = util.decodeEntities(String(strings[k])); });
            const O = OSP.Objects;
            const route = O.watchRoute();
            const root = O.page('#snmp_page');
            if (route.mode === 'list') {
                buildPage(root, route);
            } else if (route.kind === 'user') {
                withQueryPort(() => buildUserEditor(root, route));
            } else {
                withQueryPort(() => buildCommunityEditor(root, route));
            }
        }
    };
})(window, jQuery);
