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
 * User & Authentication > User Groups: Firewall groups (members: users of User Definition, remote servers with
 * optional directory group names, one per row) and Guest groups (accounts of Guest Management).
 * API: /api/policy_user/groups/.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {O, L, el, icon, util} = UA;
    const API = '/api/policy_user/groups/';
    const TYPE_LABEL = {firewall: 'Firewall', guest: 'Guest'};

    function list() {
        const lst = new O.List('#ua_list', {
            id: 'policy_user_groups',
            load: () => L.api.get(API + 'search').then((res) => ((res.ok && res.data.rows) || [])),
            columns: [
                {id: 'name', title: 'Name', minWidth: 150, grow: 1, fixed: true,
                    render: (r) => O.nameCell(r.name, 'fa-users', r.comments || ''), text: (r) => r.name},
                {id: 'type', title: 'Group Type', minWidth: 110, grow: 0.5, priority: 1,
                    render: (r) => el('span', {}, [icon(r.type === 'guest' ? 'fa-id-badge' : 'fa-shield'), el('span', {text: ' ' + TYPE_LABEL[r.type]})]),
                    text: (r) => TYPE_LABEL[r.type]},
                {id: 'members', title: 'Members', minWidth: 140, grow: 1, priority: 1,
                    render: function (r) {
                        if (r.type === 'guest') {
                            return el('span', {class: 'ospl-muted', text: r.guests + ' guest account(s)'});
                        }
                        const items = r.members.concat(r.remote.filter((x) => !x.group).map((x) => x.server + ' (all users)'));
                        return items.length ? O.lines(items, 4) : el('span', {class: 'ospl-muted', text: '–'});
                    },
                    text: (r) => r.members.join(', ')},
                {id: 'remote', title: 'Remote Groups', minWidth: 140, grow: 1, priority: 2,
                    render: function (r) {
                        const remote = r.remote.filter((x) => x.group);
                        if (!remote.length) {
                            return el('span', {class: 'ospl-muted', text: '–'});
                        }
                        /* DNs as their CN, the full DN as hover */
                        const node = O.lines(remote.map((x) => x.server + ': ' + (cnOf(x.group) || x.group)), 3);
                        node.querySelectorAll('.ospo-line').forEach((line, i) => {
                            if (remote[i] && cnOf(remote[i].group)) {
                                line.title = remote[i].group;
                            }
                        });
                        return node;
                    },
                    text: (r) => r.remote.map((x) => x.server + (x.group ? ': ' + x.group : '')).join(', ')},
                {id: 'comments', title: 'Comments', minWidth: 120, grow: 1, priority: 4, visible: false, text: (r) => r.comments || ''},
                UA.refColumn((r) => r.name)
            ],
            views: [
                {id: 'type', label: 'By type', groupBy: (r) => r.type, groupLabel: (k) => TYPE_LABEL[k] || k, hiddenColumns: ['type']},
                {id: 'flat', label: 'List'}
            ],
            defaultView: 'flat',
            primaryColumn: 'name',
            label: (r) => r.name,
            canRemove: UA.canRemove,
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                remove: (rows) => UA.removeAll(API + 'del/', rows)
            },
            empty: {text: 'No user groups.', createLabel: 'Create New'}
        });
        lst.reload();
    }

    /* CN of an LDAP DN ("CN=FW-Staff,OU=Groups,..." -> FW-Staff), '' when the value is not a DN */
    function cnOf(value) {
        const m = /^\s*cn=((?:\\.|[^,\\])+)\s*,/i.exec(String(value || ''));
        return m ? m[1].replace(/\\(.)/g, '$1') : '';
    }

    /**
     * Browse slide-out: LDAP = search the server's group objects, RADIUS = Class values seen in Access-Accepts.
     * onAdd(values) receives the chosen group names (LDAP: DNs).
     * @param {object} server {value, label, type}
     * @param {string[]} existing group names already listed for the server (shown as added)
     */
    function browse(server, existing, onAdd) {
        const isLdap = server.type === 'ldap';
        const chosen = new Map();
        const have = new Set(existing.map((x) => x.toLowerCase()));
        const results = el('div', {class: 'ua-dir-results'});
        const status = el('div', {class: 'ua-dir-status ospl-muted'});
        const count = el('span', {text: ' Add Selected'});
        const addBtn = el('button', {type: 'button', class: 'btn btn-primary', disabled: true, on: {click: function () {
            const values = Array.from(chosen.keys());
            const other = otherInput ? otherInput.value.trim() : '';
            if (other && !values.some((v) => v.toLowerCase() === other.toLowerCase())) {
                values.push(other);
            }
            layer.close();
            onAdd(values);
        }}}, [icon('fa-plus'), count]);
        const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', text: 'Cancel', on: {click: () => layer.close()}});

        function updateCount() {
            const n = chosen.size + (otherInput && otherInput.value.trim() ? 1 : 0);
            count.textContent = ' Add Selected' + (n ? ' (' + n + ')' : '');
            addBtn.disabled = n === 0;
        }

        function resultTable(rows, columns) {
            if (!rows.length) {
                return el('p', {class: 'ospl-muted ua-dir-empty', text: isLdap ? 'No groups found.' : 'No Class values seen yet.'});
            }
            const tbody = el('tbody');
            rows.forEach(function (r) {
                const key = r.key;
                const added = have.has(key.toLowerCase());
                const box = el('input', {type: 'checkbox', disabled: added || !r.selectable, checked: added || chosen.has(key),
                    'aria-label': 'Select ' + r.name});
                const tr = el('tr', {class: [added ? 'is-added' : '', r.selectable ? '' : 'is-unselectable'], title: r.note || ''}, [
                    el('td', {class: 'ua-dir-check'}, box)
                ].concat(columns.map((c) => el('td', {class: c.cls || ''}, c.render(r, added)))));
                box.addEventListener('change', function () {
                    if (box.checked) {
                        chosen.set(key, true);
                    } else {
                        chosen.delete(key);
                    }
                    tr.classList.toggle('is-selected', box.checked);
                    updateCount();
                });
                tr.addEventListener('click', function (e) {
                    if (e.target !== box && !box.disabled) {
                        box.checked = !box.checked;
                        box.dispatchEvent(new Event('change'));
                    }
                });
                tbody.appendChild(tr);
            });
            return el('table', {class: 'table table-condensed table-hover ua-dir-table'}, [
                el('thead', {}, el('tr', {}, [el('th', {})].concat(columns.map((c) => el('th', {text: c.title}))))),
                tbody
            ]);
        }

        let otherInput = null;
        let body;
        if (isLdap) {
            const query = el('input', {type: 'search', class: 'form-control', placeholder: 'Group name contains...', 'aria-label': 'Search groups'});
            const baseSel = el('select', {class: 'form-control', 'aria-label': 'Search in'}, el('option', {value: '', text: 'Whole directory (base DN)'}));
            const searchBtn = el('button', {type: 'button', class: 'btn btn-default'}, [icon('fa-search'), el('span', {text: ' Search'})]);
            let seq = 0;
            const run = function () {
                const my = ++seq;
                status.textContent = 'Searching...';
                util.clear(results);
                L.api.get(API + 'directory_groups', {server: server.value, q: query.value.trim(), base: baseSel.value}, true).then(function (res) {
                    if (my !== seq) {
                        return;
                    }
                    const d = res.data || {};
                    if (!res.ok || d.status !== 'ok') {
                        status.textContent = '';
                        results.appendChild(UA.alert('alert-danger', 'fa-exclamation-triangle', d.message || 'The directory search failed.'));
                        return;
                    }
                    const rows = (d.rows || []).map((r) => Object.assign({key: r.dn, name: r.cn}, r));
                    status.textContent = rows.length + ' group(s) in ' + d.base + (d.truncated ? '' : '.');
                    if (d.truncated) {
                        results.appendChild(UA.alert('alert-warning', 'fa-filter',
                            'Only the first ' + d.limit + ' groups are shown: refine your search.'));
                    }
                    results.appendChild(resultTable(rows, [
                        {title: 'Name', cls: 'ua-dir-name', render: (r, added) => el('div', {}, [
                            el('div', {}, [icon('fa-users'), el('strong', {text: ' ' + r.cn}),
                                added ? el('span', {class: 'label label-default ua-dir-badge', text: 'added'}) : null]),
                            el('div', {class: 'ua-dir-dn', text: r.dn, title: r.dn}),
                            r.description ? el('div', {class: 'ospl-muted ua-dir-desc', text: r.description}) : null,
                            r.note ? el('div', {class: 'text-warning ua-dir-note'}, [icon('fa-info-circle'), el('span', {text: ' ' + r.note})]) : null
                        ])},
                        {title: 'Type', cls: 'ua-dir-kind', render: (r) => el('span', {text: r.kind})},
                        {title: 'Members', cls: 'ua-dir-members', render: (r) => el('span', {text: r.members === null || r.members === undefined ? '' : r.members})}
                    ]));
                });
            };
            searchBtn.addEventListener('click', run);
            query.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    run();
                }
            });
            baseSel.addEventListener('change', run);
            L.api.get(API + 'directory_tree', {server: server.value}, true).then(function (res) {
                const d = res.data || {};
                if (res.ok && d.status === 'ok') {
                    baseSel.options[0].textContent = 'Whole directory (' + d.base + ')';
                    (d.rows || []).forEach((r) => baseSel.appendChild(el('option', {value: r.dn, title: r.dn,
                        text: '  '.repeat(Math.max(0, r.depth - 1)) + r.name})));
                }
            });
            body = [
                el('div', {class: 'ua-dir-search'}, [
                    el('label', {class: 'ua-dir-label', text: 'Search in'}), baseSel,
                    el('div', {class: 'ua-dir-query'}, [query, searchBtn])
                ]),
                status, results
            ];
            window.setTimeout(run, 0);
        } else {
            otherInput = el('input', {type: 'text', class: 'form-control', maxlength: 253, placeholder: 'Class value, e.g. FW-Staff',
                'aria-label': 'Other Class value', on: {input: updateCount}});
            body = [
                UA.alert('alert-info', 'fa-info-circle', 'RADIUS servers can not list their groups. Groups are matched against the ' +
                    'Class attribute the server returns in an Access-Accept. Listed below are the Class values this firewall ' +
                    'received from ' + server.label + ' (firewall user sign-ins, Test User Credentials); you can also type any value.'),
                el('h4', {class: 'ua-dir-sub', text: 'Seen values'}),
                status, results,
                el('h4', {class: 'ua-dir-sub', text: 'Other value'}),
                otherInput
            ];
            status.textContent = 'Loading...';
            L.api.get(API + 'radius_seen', {server: server.value}, true).then(function (res) {
                const d = res.data || {};
                status.textContent = '';
                if (!res.ok || d.status !== 'ok') {
                    results.appendChild(UA.alert('alert-danger', 'fa-exclamation-triangle', d.message || 'Could not load the seen values.'));
                    return;
                }
                const rows = (d.rows || []).map((r) => ({key: r.value, name: r.value, selectable: true, count: r.count, last: r.last}));
                if (!rows.length) {
                    status.textContent = 'Nothing seen yet: run Test User Credentials on the RADIUS server, or wait for sign-ins.';
                }
                results.appendChild(resultTable(rows, [
                    {title: 'Class value', render: (r, added) => el('span', {}, [el('strong', {text: r.value || r.name}),
                        added ? el('span', {class: 'label label-default ua-dir-badge', text: 'added'}) : null])},
                    {title: 'Seen', cls: 'ua-dir-members', render: (r) => el('span', {text: r.count + 'x'})},
                    {title: 'Last seen', render: (r) => el('span', {text: r.last ? new Date(r.last * 1000).toLocaleString() : ''})}
                ]));
            });
        }

        const layer = OSP.Slideout.open({
            title: isLdap ? 'Browse LDAP Groups' : 'RADIUS Group Names',
            subtitle: server.label + (isLdap ? ' (LDAP)' : ' (RADIUS)'),
            size: 'wide',
            body: el('div', {class: 'ua-dir'}, body),
            footer: [addBtn, cancelBtn]
        });
    }

    /* remote servers of a group: one row per server, optional directory group (LDAP DN / CN, RADIUS Class) */
    function remoteWidget(servers) {
        return function (field, fs) {
            let rows = [];
            let disabled = false;
            const tbody = el('tbody');
            const serverOf = (name) => servers.find((s) => s.value === name);
            const addBtn = el('button', {type: 'button', class: 'btn btn-default btn-sm', 'data-osp-write': '1', on: {click: () => {
                rows.push({server: (servers[0] || {}).value || '', group: ''});
                paint();
                fs.changed(field.id);
            }}}, [icon('fa-plus'), el('span', {text: ' Add server'})]);
            const node = el('div', {class: 'ua-remote', id: fs.inputId(field)}, [
                el('table', {class: 'table table-condensed ua-remote-table'}, [
                    el('thead', {}, el('tr', {}, [el('th', {text: 'Remote Server'}), el('th', {text: 'Group Name'}), el('th', {}), el('th', {})])),
                    tbody
                ]),
                servers.length ? addBtn : el('p', {class: 'ospl-muted', text: 'No LDAP or RADIUS server defined yet.'})
            ]);

            /* add the browsed groups: the first fills the row it was opened from when that row has no group yet */
            function addGroups(idx, values) {
                const row = rows[idx];
                const have = new Set(rows.filter((r) => r.server === row.server).map((r) => r.group.toLowerCase()));
                const fresh = values.filter((v) => !have.has(v.toLowerCase()));
                if (!fresh.length) {
                    return;
                }
                let at = idx + 1;
                if (!row.group) {
                    row.group = fresh.shift();
                    row.editing = false;
                }
                fresh.forEach((v) => rows.splice(at++, 0, {server: row.server, group: v}));
                paint();
                fs.changed(field.id);
            }

            function groupCell(row) {
                const cn = cnOf(row.group);
                if (cn && !row.editing) {
                    /* a DN: its CN as label, the DN as hover and in small text */
                    return el('div', {class: 'ua-remote-dn', title: row.group}, [
                        el('div', {}, [icon('fa-users'), el('strong', {text: ' ' + cn}),
                            el('button', {type: 'button', class: 'btn btn-link btn-xs ua-remote-edit', title: 'Edit the DN', disabled: disabled,
                                'aria-label': 'Edit ' + cn, on: {click: () => { row.editing = true; paint(); }}}, icon('fa-pencil'))]),
                        el('div', {class: 'ua-dir-dn', text: row.group})
                    ]);
                }
                const srv = serverOf(row.server);
                return el('input', {type: 'text', class: 'form-control input-sm', value: row.group, disabled: disabled,
                    placeholder: srv && srv.type === 'radius' ? 'Any, or a Class value' : 'Any (every user of the server)',
                    on: {input: (e) => { row.group = e.target.value; fs.changed(field.id); }}});
            }

            function paint() {
                util.clear(tbody);
                if (!rows.length) {
                    tbody.appendChild(el('tr', {}, el('td', {colspan: '4', class: 'ospl-muted', text: 'No remote servers.'})));
                }
                rows.forEach(function (row, idx) {
                    const sel = el('select', {'data-osp-dropdown': 'auto', class: 'form-control input-sm', disabled: disabled, on: {change: (e) => {
                        row.server = e.target.value;
                        paint();
                        fs.changed(field.id);
                    }}}, servers.map((s) => el('option', {value: s.value, text: s.label + ' (' + s.type.toUpperCase() + ')'})));
                    if (row.server && !servers.some((s) => s.value === row.server)) {
                        sel.appendChild(el('option', {value: row.server, text: row.server + ' (missing)'}));
                    }
                    sel.value = row.server;
                    const srv = serverOf(row.server);
                    const browseBtn = srv ? el('button', {type: 'button', class: 'btn btn-default btn-sm ua-remote-browse', disabled: disabled,
                        title: srv.type === 'ldap' ? 'Search the groups of ' + srv.label : 'Class values seen from ' + srv.label,
                        on: {click: () => browse(srv, rows.filter((r) => r.server === row.server && r.group).map((r) => r.group), (v) => addGroups(idx, v))}},
                    [icon(srv.type === 'ldap' ? 'fa-sitemap' : 'fa-list'), el('span', {text: srv.type === 'ldap' ? ' Browse...' : ' Seen values...'})]) : null;
                    const del = el('button', {type: 'button', class: 'btn btn-default btn-xs', title: 'Remove', disabled: disabled, 'data-osp-write': '1',
                        on: {click: () => { rows.splice(idx, 1); paint(); fs.changed(field.id); }}}, icon('fa-times'));
                    tbody.appendChild(el('tr', {}, [el('td', {}, sel), el('td', {class: 'ua-remote-group'}, groupCell(row)),
                        el('td', {class: 'ua-remote-actions'}, browseBtn), el('td', {}, del)]));
                });
            }
            paint();
            return {
                node: node,
                focusNode: node,
                get: () => rows.filter((r) => r.server).map((r) => r.server + (r.group.trim() ? '|' + r.group.trim() : '')),
                set: (v) => {
                    const items = Array.isArray(v) ? v : String(v || '').split('\n');
                    rows = items.filter((x) => String(x).trim()).map((x) => {
                        const parts = String(x).split('|');
                        return {server: parts[0].trim(), group: parts.slice(1).join('|').trim()};
                    });
                    paint();
                },
                setDisabled: (b) => { disabled = b; paint(); addBtn.disabled = b; }
            };
        };
    }

    /**
     * Members that can not sign in with IKEv2 EAP yet: their password was set before the group allowed EAP (or before
     * they became members), the hash EAP-MSCHAPv2 needs is missing. Each name opens the user.
     */
    function eapNotice(missing) {
        const links = [];
        missing.forEach((u, i) => {
            if (i) {
                links.push(', ');
            }
            links.push(el('a', {href: '/ui/policy_user/users#edit=' + encodeURIComponent(u.uuid), text: u.name}));
        });
        return el('div', {class: 'alert alert-warning adm-note ua-eap-note'}, [
            icon('fa-exclamation-triangle'),
            el('span', {text: ' ' + (missing.length === 1 ? '1 member' : missing.length + ' members') +
                ' can not sign in with IPsec IKEv2 EAP yet: '}),
            el('span', {}, links),
            el('div', {class: 'ua-eap-note-help', text: 'Their password was set before this group allowed EAP. Set it again in User Definition, ' +
                'or the hash is stored at their next sign-in with the password to another service of this firewall (for example the captive portal or OpenVPN).'})
        ]);
    }

    function editor(rt) {
        const isNew = rt.mode !== 'edit';
        L.api.get(API + 'get/' + (isNew ? '' : encodeURIComponent(rt.uuid))).then(function (res) {
            const meta = Object.assign({servers: []}, (res.ok && res.data.meta) || {});
            OSP.widgets.ua_remote = remoteWidget(meta.servers);
            const P = OSP.Picker.presets;
            const fw = {field: 'type', is: ['firewall']};
            const guest = {field: 'type', is: ['guest']};
            /* saved members without the password hash IPsec IKEv2 EAP needs (only while the group allows EAP) */
            const eapMissing = (res.ok && res.data.group && Array.isArray(res.data.group.eap_missing)) ? res.data.group.eap_missing : [];
            const form = new OSP.Form('#ua_editor', {
                modelKey: 'group',
                getUrl: API + 'get/',
                addUrl: API + 'add',
                setUrl: API + 'set/',
                uuid: isNew ? '' : rt.uuid,
                returnUrl: '/ui/policy_user/groups',
                title: (f) => (f.isNew ? 'New User Group' : 'Edit User Group'),
                sections: [
                    {id: 'main', fields: [
                        {id: 'name', type: 'text', label: 'Name', required: true, maxlength: 64,
                            help: 'Letters, digits, spaces and . _ - (at most 64). Security profiles reference the group by this name.'},
                        {id: 'type', type: 'toggle', label: 'Type', options: [
                            {value: 'firewall', label: 'Firewall', icon: 'fa-shield'},
                            {value: 'guest', label: 'Guest', icon: 'fa-id-badge'}
                        ], help: 'Firewall: users of User Definition and users of remote servers. Guest: temporary accounts created in Guest Management.'},
                        {id: 'members', type: 'picker', label: 'Members', visibleWhen: fw, picker: {
                            sources: [P.endpoint({id: 'users', label: 'Users', icon: 'fa-user', url: API + 'member_options'})]
                        }, help: 'Local and remote users of User Definition.'},
                        {id: 'remote', type: 'ua_remote', label: 'Remote Groups', multiple: true, separator: '\n', visibleWhen: fw,
                            /* the API sends an array: the generic list reader would join it with commas (DNs contain commas) */
                            fromModel: (raw) => (Array.isArray(raw) ? raw.map(String) : OSP.model.toList(raw, '\n')),
                            help: 'Users of an LDAP / RADIUS server that are not in User Definition: every user of the server (group name empty) or only members of a directory group (LDAP: group DN from memberOf, or its CN; RADIUS: Class attribute value). One group per row. Browse... searches the groups of an LDAP server; RADIUS servers can not list groups, Seen values... offers the Class values received so far.'},
                        {id: 'comments', type: 'text', label: 'Comments', maxlength: 255, hint: 'Write a comment...'},
                        {id: 'vpn_eap', type: 'switch', label: 'IPsec IKEv2 EAP', visibleWhen: fw,
                            onLabel: 'Allow', offLabel: 'Off',
                            help: 'Local members may sign in to IPsec dial-up tunnels (IKEv2, EAP-MSCHAPv2) with their password. For this the firewall stores a second hash of the password (NT hash, needed by MSCHAPv2), never shown. It is created when the password is set, or at the member\'s next sign-in with the password to another service of this firewall (for example the captive portal or OpenVPN). Members whose password was set before still need this once: they are listed below and marked in User Definition. Switching this off deletes the stored hashes. Users of LDAP / RADIUS servers are not affected (IKEv2 sign-ins of directory users go through RADIUS).'},
                        {id: 'eap_missing_info', type: 'static', label: ' ',
                            visibleWhen: (v) => v.type === 'firewall' && v.vpn_eap === '1' && eapMissing.length > 0,
                            render: () => eapNotice(eapMissing)}
                    ]},
                    {id: 'guest_s', title: 'Guest Accounts', fields: [
                        {id: 'guest_user_id', type: 'toggle', label: 'User ID', visibleWhen: guest, options: [
                            {value: 'auto', label: 'Auto-generate'}, {value: 'email', label: 'E-mail'}, {value: 'specify', label: 'Specify'}
                        ]},
                        {id: 'guest_prefix', type: 'text', label: 'Name prefix', visibleWhen: (v) => v.type === 'guest' && v.guest_user_id === 'auto',
                            help: 'Generated names: <prefix>-<4 characters>.'},
                        {id: 'guest_password', type: 'toggle', label: 'Password', visibleWhen: guest, options: [
                            {value: 'auto', label: 'Auto-generate'}, {value: 'specify', label: 'Specify'}
                        ]},
                        {id: 'guest_expire', type: 'number', label: 'Expire after (minutes)', visibleWhen: guest,
                            help: 'Lifetime of a guest account from its creation (5 minutes to 365 days).'},
                        {id: 'guest_sponsor', type: 'toggle', label: 'Sponsor', visibleWhen: guest, options: [
                            {value: 'disabled', label: 'Disabled'}, {value: 'optional', label: 'Optional'}, {value: 'mandatory', label: 'Mandatory'}
                        ]},
                        {id: 'guest_max', type: 'number', label: 'Maximum accounts', visibleWhen: guest, help: '0: no limit.'}
                    ]}
                ],
                aside: (frm, node) => UA.aside(frm, node, (f) => (f.isNew ? API + 'add' : API + 'set/' + f.uuid), [
                    'A signed-in user belongs to every group that lists it as member, and to every group with a matching remote entry for the server that checked its password.',
                    'Servers listed here are the only remote servers firewall users are checked against (never the administrator login servers).'
                ], [
                    {href: '/ui/policy_user/users', icon: 'fa-user', text: 'User Definition'},
                    {href: '/ui/policy_user/guests', icon: 'fa-id-badge', text: 'Guest Management'},
                    {href: '/ui/policy_proxy/webfilter', icon: 'fa-globe', text: 'Web Filter'}
                ]),
                beforeSave: function (record) {
                    delete record.eap_missing_info;
                    return record;
                },
                onSaved: function (data, f) {
                    const missing = Array.isArray(data.eap_missing) ? data.eap_missing : [];
                    if (!missing.length) {
                        f.leave();
                        return;
                    }
                    BootstrapDialog.show({
                        title: 'IPsec IKEv2 EAP: passwords needed',
                        message: $(el('div', {}, [eapNotice(missing)])),
                        type: BootstrapDialog.TYPE_WARNING,
                        closable: false,
                        buttons: [
                            {label: 'Open User Definition', action: (d) => {
                                d.close();
                                f.leaving = true;
                                window.location.href = '/ui/policy_user/users';
                            }},
                            {label: 'OK', cssClass: 'btn-primary', action: (d) => { d.close(); f.leave(); }}
                        ]
                    });
                },
                onLoaded: function (f) {
                    if (!isNew && f.record && Number(f.record.ref) > 0 && f.fieldset.widgets.name && f.fieldset.widgets.name.setDisabled) {
                        /* referenced by name: renaming is refused by the server */
                        f.fieldset.widgets.name.setDisabled(true);
                    }
                }
            });
            form.load();
        });
    }

    UA.pages.groups = function (rt) {
        if (rt.mode === 'list') {
            list();
        } else {
            editor(rt);
        }
    };
})(window);
