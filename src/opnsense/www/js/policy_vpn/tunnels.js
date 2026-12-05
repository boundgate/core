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
 * VPN: IPsec Tunnels (views/OPNsense/PolicyVpn/index.volt).
 *
 * List like the reference's VPN Tunnels: Tunnel, Interface Binding, Status (per phase 2 selector), Ref.; grouped by
 * template; Bring up / Bring down. Full page editor (#new, #edit=<uuid>, #clone=<uuid>) with the reference's
 * sections: Network, Authentication, Phase 1 proposal, Phase 2 selectors. Algorithms are shown with the reference's
 * names only (catalog from the API: only what this firewall can do is offered).
 * Remote gateway "Dialup User" (remote access, PolicyVpn\Dialup): mode config (client address ranges, DNS, split
 * tunnel networks), one user group (EAP for IKEv2, XAuth for IKEv1), accepted peer ID; the tunnel is one interface
 * "vpn:<name>" for the firewall policies; client profiles for the built-in clients in the info panel.
 *
 *   OSPolicy.VpnTunnels.init(strings)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const O = OSP.Objects;
    const L = OSP.List;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const API = '/api/policy_vpn/tunnels/';
    const PAGE = '/ui/policy_vpn';
    const FLASH = 'ospolicy.flash.vpn';
    let tr = {};
    let names = {};

    const V = OSP.VpnTunnels = {};

    function strings(src) {
        tr = {};
        Object.keys(src || {}).forEach((k) => { tr[k] = util.decodeEntities(String(src[k])); });
    }

    function t(key, fallback) {
        return tr[key] || fallback;
    }

    function getJson(url, quiet) {
        return L.api.get(url, {}, quiet).then((res) => (res.ok ? res.data : null));
    }

    const upper = (s) => String(s || '').toUpperCase();

    function bytes(n) {
        n = Number(n || 0);
        const units = ['B', 'kB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1000 && i < units.length - 1) {
            n /= 1000;
            i++;
        }
        return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
    }

    function duration(sec) {
        sec = Number(sec || 0);
        const d = Math.floor(sec / 86400);
        const h = Math.floor((sec % 86400) / 3600);
        const m = Math.floor((sec % 3600) / 60);
        return (d ? d + 'd ' : '') + (d || h ? h + 'h ' : '') + m + 'm';
    }

    /* ------------------------------------------------------------------------------------ */
    /* list                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    V.init = function (src) {
        strings(src);
        O.page('#vpn_page');
        const route = O.watchRoute();
        O.interfaceNames().then(function (result) {
            names = result || {};
            if (route.mode === 'list') {
                document.getElementById('vpn_editor').hidden = true;
                buildList();
            } else {
                document.getElementById('vpn_list').hidden = true;
                buildEditor(route);
            }
        });
    };

    const STATE = {
        up: ['vpn-state--up', 'fa-arrow-circle-up'],
        partial: ['vpn-state--partial', 'fa-arrow-circle-up'],
        ike: ['vpn-state--partial', 'fa-arrow-circle-down'],
        down: ['vpn-state--down', 'fa-arrow-circle-down'],
        listening: ['vpn-state--listening', 'fa-circle-o'],
        disabled: ['vpn-state--off', 'fa-minus-circle']
    };

    function stateText(state) {
        return {up: t('up', 'Up'), partial: t('partial', 'Partially up'), ike: t('ikeOnly', 'Phase 1 up'), down: t('down', 'Down'),
            listening: t('listening', 'Waiting for users'), disabled: t('disabled', 'Disabled')}[state] || state;
    }

    function buildList() {
        let list = null;
        const readOnly = OSP.isReadOnly && OSP.isReadOnly();
        const autoApply = OSP.AutoApply.attach('#vpn_list', {
            retryUrl: API + 'reconfigure',
            flashKey: FLASH,
            onApplied: () => list && list.reload()
        });
        const defer = OSP.AutoApply.defer;

        function upDown(what, row, selector) {
            const label = what === 'up' ? t('bringingUp', 'Bringing up %s ...') : t('bringingDown', 'Bringing down %s ...');
            OSP.AutoApply.toast(OSP.fmt(label, row.name + (selector ? ' / ' + selector : '')));
            return L.api.post(API + what, {tunnel: row.name, selector: selector || ''}).then(function (res) {
                if (!res.ok || !res.data || res.data.result !== 'ok') {
                    OSP.AutoApply.toast((res.data && res.data.message) || t('actionFailed', 'The action failed.'), 'danger');
                }
                window.setTimeout(() => list.reload(), 800);
            });
        }

        function actionBtn(what, row, selector) {
            const up = what === 'up';
            return el('button', {
                type: 'button', class: 'btn btn-default btn-xs vpn-act',
                title: up ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down'),
                'aria-label': (up ? t('bringUp', 'Bring Up') : t('bringDown', 'Bring Down')) + ' ' + row.name + (selector ? ' / ' + selector : ''),
                on: {click: (e) => { e.stopPropagation(); upDown(what, row, selector); }, dblclick: (e) => e.stopPropagation()}
            }, icon(up ? 'fa-arrow-up' : 'fa-arrow-down'));
        }

        function statusCell(row) {
            const item = STATE[row.status] || STATE.down;
            if (row.type === 'dialup') {
                /* dial-up: users connect themselves (Dashboard > IPsec Monitor lists and disconnects them) */
                return el('div', {class: 'vpn-status'}, el('div', {class: 'vpn-state ' + item[0]}, [icon(item[1]),
                    el('span', {text: row.status === 'up' ? OSP.fmt(t('usersConnected', '%s user(s) connected'), String(row.clients)) : stateText(row.status)})]));
            }
            const head = el('div', {class: 'vpn-state ' + item[0]}, [
                icon(item[1]), el('span', {text: stateText(row.status)}),
                row.status !== 'disabled' && !readOnly ? (row.status === 'down' ? actionBtn('up', row) : actionBtn('down', row)) : null
            ]);
            const lines = (row.selectors || []).length > 1 || row.status === 'partial' ? (row.selectors || []).map(function (sel) {
                const up = sel.state === 'up';
                return el('div', {class: 'vpn-sel ' + (up ? 'vpn-state--up' : 'vpn-state--down'),
                    title: sel.local + ' ↔ ' + sel.remote}, [
                    icon(up ? 'fa-arrow-up' : 'fa-arrow-down'), el('span', {text: sel.name}),
                    row.status !== 'disabled' && !readOnly ? actionBtn(up ? 'down' : 'up', row, sel.name) : null
                ]);
            }) : [];
            return el('div', {class: 'vpn-status'}, [head].concat(lines));
        }

        function statusTitle(row) {
            const parts = [];
            if (row.remote_host) {
                parts.push(t('peer', 'Peer') + ': ' + row.remote_host);
            }
            if (row.ike_proposal) {
                parts.push('IKE: ' + row.ike_proposal);
            }
            (row.selectors || []).forEach((s) => {
                parts.push(s.name + ': ' + stateText(s.state === 'up' ? 'up' : 'down') +
                    (s.state === 'up' ? ' (' + bytes(s.bytes_in) + ' ↓ / ' + bytes(s.bytes_out) + ' ↑, ' + duration(s.installed) + ')' : ''));
            });
            return parts.join('\n');
        }

        const columns = [
            {id: 'name', title: t('tunnel', 'Tunnel'), minWidth: 180, grow: 1.4, fixed: true,
                render: (r) => el('span', {class: 'vpn-name', title: [r.remote_gateway, r.comments].filter(Boolean).join('\n')}, [
                    icon('fa-lock vpn-name-icon'), el('span', {text: r.name}),
                    el('span', {class: 'vpn-sub', text: r.remote_gateway})
                ]),
                text: (r) => r.name + ' ' + r.remote_gateway},
            {id: 'interface', title: t('interfaceBinding', 'Interface Binding'), minWidth: 150, grow: 1.1, priority: 1,
                render: (r) => el('span', {class: 'vpn-if'}, [icon('fa-ethernet'), el('span', {text: O.ifLabel(names, r.interface, r.interface_descr)})]),
                text: (r) => O.ifLabel(names, r.interface, r.interface_descr)},
            {id: 'status', title: t('status', 'Status'), minWidth: 150, grow: 1, priority: 0,
                render: (r) => Object.assign(statusCell(r), {title: statusTitle(r)}), text: (r) => stateText(r.status)},
            {id: 'tunnelif', title: t('tunnelInterface', 'Tunnel Interface'), visible: false, minWidth: 140, grow: 0.9, priority: 3,
                text: (r) => (r.device ? r.device + (r.tunnel_ip ? ' ' + r.tunnel_ip + (r.tunnel_remote ? ' → ' + r.tunnel_remote : '') : '') : '')},
            {id: 'comments', title: t('comments', 'Comments'), visible: false, minWidth: 140, grow: 1, priority: 3, text: (r) => r.comments || ''},
            {id: 'refs', title: t('ref', 'Ref.'), minWidth: 60, grow: 0.3, priority: 2, align: 'right',
                render: (r) => O.refCell((r.refs || []).map((x) => ({kind: '', name: x.label, url: x.url})), r.name),
                text: (r) => String((r.refs || []).length)}
        ];
        const TEMPLATE = {custom: t('custom', 'Custom'), 'site-to-site': t('siteToSite', 'Site to Site'), dialup: t('dialup', 'Dial-up')};
        list = new O.List('#vpn_list', {
            id: 'vpn_tunnels',
            load: () => getJson(API + 'list').then((data) => (data && data.rows) || []),
            columns: columns,
            views: [
                {id: 'type', label: t('byType', 'By Type'), groupBy: (r) => (r.type === 'dialup' && r.template === 'custom' ? 'dialup' : r.template),
                    groupLabel: (k) => TEMPLATE[k] || k},
                {id: 'flat', label: t('flat', 'List')}
            ],
            defaultView: 'type',
            primaryColumn: 'name',
            isDisabled: (r) => r.enabled !== '1',
            canRemove: (r) => !(r.refs || []).length,
            removeBlocked: (rows) => (rows.some((r) => (r.refs || []).length) ? t('inUse', 'The tunnel interface is still used: remove the references first.') : null),
            label: (r) => r.name,
            tools: [{icon: 'fa-refresh', title: t('refresh', 'Refresh'), onClick: () => list.reload()}],
            actions: {
                create: () => O.go('new'),
                edit: (row) => O.go('edit', '', row.uuid),
                clone: (row) => O.go('clone', '', row.uuid),
                remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(defer(API + 'del_tunnel/' + encodeURIComponent(row.uuid), d))),
                toggle: (rows, enable) => autoApply.batch(rows, (row, d) => L.api.post(defer(
                    API + 'toggle_tunnel/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), d)))
            },
            empty: {text: t('empty', 'No IPsec tunnels.'), createLabel: t('createNew', 'Create New')}
        });
        list.reload();
        window.setInterval(function () {
            if (!document.hidden && !document.querySelector('.ospl-popup, .modal.in')) {
                list.reload();
            }
        }, 10000);
    }

    /* ------------------------------------------------------------------------------------ */
    /* editor widgets                                                                       */
    /* ------------------------------------------------------------------------------------ */

    let catalog = null;

    function optionNodes(select, options, value) {
        util.clear(select);
        options.forEach((o) => select.appendChild(el('option', {value: o.value, text: o.label})));
        select.value = value;
        if (select.value !== value && options.length) {
            select.value = options[0].value;
        }
    }

    /**
     * "Encryption - authentication" rows (max 10), value = comma separated tokens
     * @param {string} phase 'p1' | 'p2'
     * @param {function} get current value
     * @param {function} set(value) new value
     */
    function proposalEditor(phase, get, set, disabled, allowed) {
        const box = el('div', {class: 'vpn-props'});
        /* allowed(): optional filter of the ciphers (IKEv1 has no authenticated encryption in phase 1) */
        const cipherList = () => (allowed ? catalog[phase + '_ciphers'].filter((o) => allowed(o.value)) : catalog[phase + '_ciphers']);
        const aead = catalog.aead;
        function second(cipher) {
            if (aead.indexOf(cipher) !== -1) {
                return phase === 'p1' ? catalog.p1_prf : [];
            }
            return catalog[phase + '_integrity'];
        }
        function read() {
            return String(get() || '').split(',').map((s) => s.trim()).filter(Boolean).map((tok) => {
                const parts = tok.split('-');
                return [parts[0], parts[1] || ''];
            });
        }
        function write(rows) {
            set(rows.map((r) => (r[1] ? r[0] + '-' + r[1] : r[0])).join(','));
        }
        function paint() {
            util.clear(box);
            const rows = read();
            const ciphers = cipherList();
            rows.forEach(function (row, idx) {
                const c = el('select', {class: 'form-control vpn-sel-c', disabled: !!disabled, 'aria-label': t('encryption', 'Encryption')});
                const i = el('select', {class: 'form-control vpn-sel-i', disabled: !!disabled, 'aria-label': t('authentication', 'Authentication')});
                optionNodes(c, ciphers, row[0]);
                const seconds = second(c.value);
                optionNodes(i, seconds, row[1]);
                i.hidden = seconds.length === 0;
                const sync = () => {
                    const all = read();
                    const sec = second(c.value);
                    const cur = sec.find((o) => o.value === i.value) ? i.value : (sec[0] ? sec[0].value : '');
                    all[idx] = [c.value, sec.length ? cur : ''];
                    write(all);
                    paint();
                };
                c.addEventListener('change', sync);
                i.addEventListener('change', sync);
                const del = el('button', {type: 'button', class: 'btn btn-default btn-xs vpn-del', title: t('remove', 'Remove'),
                    disabled: !!disabled || rows.length <= 1,
                    on: {click: () => { const all = read(); all.splice(idx, 1); write(all); paint(); }}}, icon('fa-times'));
                box.appendChild(el('div', {class: 'vpn-prop'}, [c, el('span', {class: 'vpn-dash', text: seconds.length ? '-' : ''}), i, del]));
            });
            if (rows.length < 10 && !disabled) {
                box.appendChild(el('button', {type: 'button', class: 'btn btn-default btn-xs vpn-add', title: t('addProposal', 'Add proposal'),
                    on: {click: () => {
                        const all = read();
                        all.push(phase === 'p1' ? ['aes256', 'sha256'] : ['aes256', 'sha256']);
                        write(all);
                        paint();
                    }}}, [icon('fa-plus'), el('span', {text: ' ' + t('addProposal', 'Add proposal')})]));
            }
        }
        paint();
        return {node: box, refresh: paint};
    }

    /** DH group checkboxes in two columns like the reference */
    function groupEditor(get, set, disabled, label) {
        const box = el('div', {class: 'vpn-dh', role: 'group', 'aria-label': label || 'Diffie-Hellman groups'});
        function paint() {
            util.clear(box);
            const on = String(get() || '').split(',').filter(Boolean);
            catalog.dh_groups.forEach(function (g) {
                const input = el('input', {type: 'checkbox', value: String(g), checked: on.indexOf(String(g)) !== -1, disabled: !!disabled});
                input.addEventListener('change', function () {
                    const now = Array.from(box.querySelectorAll('input:checked')).map((x) => x.value);
                    set(now.join(','));
                });
                box.appendChild(el('label', {class: 'vpn-dh-item'}, [input, el('span', {text: ' ' + g})]));
            });
        }
        paint();
        return {node: box, refresh: paint};
    }

    /* ------------------------------------------------------------------------------------ */
    /* phase 2 selectors                                                                    */
    /* ------------------------------------------------------------------------------------ */

    function selectorTable(form, disabled) {
        const box = el('div', {class: 'vpn-p2'});
        let open = null;
        const read = () => {
            try {
                return JSON.parse(form.get('selectors_json') || '[]');
            } catch (e) {
                return [];
            }
        };
        const write = (rows) => form.set('selectors_json', JSON.stringify(rows));
        /* all selectors of a tunnel are negotiated as one SA (one tunnel interface): they share these settings */
        const SHARED = ['proposals', 'pfs', 'dh_groups', 'pq_ke', 'replay', 'auto_negotiate', 'keepalive', 'keylife_type', 'keylife_seconds', 'keylife_kbytes'];
        const assign = (rows, idx, key, value) => {
            (SHARED.indexOf(key) !== -1 ? rows : [rows[idx]]).forEach((r) => { r[key] = value; });
        };
        const defaults = () => {
            const row = {uuid: '', name: '', local: form.get('family') === 'inet6' ? '::/0' : '0.0.0.0/0',
                remote: form.get('family') === 'inet6' ? '::/0' : '0.0.0.0/0', protocol: '0', local_port: '0', remote_port: '0',
                proposals: catalog.defaults.p2, pfs: '1', dh_groups: catalog.defaults.p2_dh, pq_ke: catalog.pq_default || 'off', replay: '1', auto_negotiate: '0',
                keepalive: '0', keylife_type: 'seconds', keylife_seconds: '43200', keylife_kbytes: '5120', comments: ''};
            const first = read()[0];
            if (first) {
                SHARED.forEach((k) => { row[k] = first[k]; });
            }
            return row;
        };

        // IP version of a selector, worked out from its addresses (a ':' means IPv6)
        function selectorFamily(row) {
            const v6 = (a) => String(a || '').indexOf(':') !== -1;
            const l = v6(row.local), r = v6(row.remote);
            if (!String(row.local || '') && !String(row.remote || '')) {
                return '';
            }
            return l === r ? (l ? 'IPv6' : 'IPv4') : t('mixedFamily', 'Mixed (invalid)');
        }

        function input(row, key, opts) {
            const o = opts || {};
            const node = el('input', {type: o.type || 'text', class: 'form-control', value: row[key] || '', placeholder: o.hint || '',
                disabled: !!disabled, maxlength: o.max || 64, 'aria-label': o.label || key});
            node.addEventListener('input', () => {
                const rows = read();
                assign(rows, o.idx, key, node.value.trim());
                write(rows);
                if (key === 'name' || key === 'local' || key === 'remote' || key === 'comments') {
                    const cells = box.querySelectorAll('tr[data-idx="' + o.idx + '"] td[data-key="' + key + '"]');
                    cells.forEach((c) => { c.textContent = node.value.trim(); });
                }
                if (key === 'local' || key === 'remote') {
                    box.querySelectorAll('tr[data-idx="' + o.idx + '"] td[data-key="family"]').forEach((c) => { c.textContent = selectorFamily(rows[o.idx]); });
                }
            });
            return node;
        }

        function check(row, key, idx, text) {
            const node = el('input', {type: 'checkbox', checked: row[key] === '1', disabled: !!disabled});
            node.addEventListener('change', () => {
                const rows = read();
                assign(rows, idx, key, node.checked ? '1' : '0');
                write(rows);
                paint();
            });
            return el('label', {class: 'vpn-check'}, [node, el('span', {text: ' ' + text})]);
        }

        function line(label, control) {
            return el('div', {class: 'vpn-p2-line'}, [el('div', {class: 'vpn-p2-label', text: label}), el('div', {class: 'vpn-p2-control'}, control)]);
        }

        function panel(row, idx) {
            const rowsNow = () => read();
            const setKey = (key) => (value) => { const rows = rowsNow(); assign(rows, idx, key, value); write(rows); };
            const lifetype = el('select', {class: 'form-control', disabled: !!disabled, 'aria-label': t('keyLifetime', 'Key Lifetime')});
            optionNodes(lifetype, [{value: 'seconds', label: t('seconds', 'Seconds')}, {value: 'kbytes', label: t('kilobytes', 'Kilobytes')},
                {value: 'both', label: t('both', 'Both')}], row.keylife_type || 'seconds');
            lifetype.addEventListener('change', () => { setKey('keylife_type')(lifetype.value); paint(); });
            const proto = el('select', {class: 'form-control', disabled: !!disabled, 'aria-label': t('protocol', 'Protocol')});
            optionNodes(proto, [{value: '0', label: t('all', 'All')}, {value: '6', label: 'TCP'}, {value: '17', label: 'UDP'},
                {value: '1', label: 'ICMP'}, {value: '58', label: 'ICMPv6'}, {value: '132', label: 'SCTP'}], String(row.protocol || '0'));
            if (proto.value !== String(row.protocol || '0')) {
                proto.appendChild(el('option', {value: String(row.protocol), text: String(row.protocol)}));
                proto.value = String(row.protocol);
            }
            proto.addEventListener('change', () => { setKey('protocol')(proto.value); paint(); });
            const v2 = form.get('ike_version') !== '1';
            const pq = el('select', {class: 'form-control', disabled: !!disabled, 'aria-label': t('pqKe', 'Post-quantum Key Exchange')});
            optionNodes(pq, catalog.pq || [], row.pq_ke || 'off');
            pq.addEventListener('change', () => { setKey('pq_ke')(pq.value); });
            const life = [];
            if (row.keylife_type !== 'kbytes') {
                life.push(el('span', {class: 'vpn-inline'}, [input(row, 'keylife_seconds', {idx: idx, type: 'number', label: t('seconds', 'Seconds')}),
                    el('span', {text: ' ' + t('secondsUnit', 'second(s)')})]));
            }
            if (row.keylife_type !== 'seconds') {
                life.push(el('span', {class: 'vpn-inline'}, [input(row, 'keylife_kbytes', {idx: idx, type: 'number', label: t('kilobytes', 'Kilobytes')}),
                    el('span', {text: ' KB'})]));
            }
            return el('div', {class: 'vpn-p2-panel'}, [
                line(t('name', 'Name'), input(row, 'name', {idx: idx, max: 35, hint: form.get('name') || '', label: t('name', 'Name')})),
                line(t('comments', 'Comments'), input(row, 'comments', {idx: idx, max: 255, label: t('comments', 'Comments')})),
                line(t('localAddress', 'Local Address'), input(row, 'local', {idx: idx, hint: '192.0.2.0/24 / 2001:db8::/64', label: t('localAddress', 'Local Address')})),
                line(t('remoteAddress', 'Remote Address'), input(row, 'remote', {idx: idx, hint: '198.51.100.0/24 / 2001:db8:1::/64', label: t('remoteAddress', 'Remote Address')})),
                line('', el('div', {class: 'help-block vpn-p2-help', text: t('selectorFamilyHelp',
                    'IPv4 or IPv6: a subnet, a range (a-b) or a host. 0.0.0.0/0 or ::/0 = everything. Both may be used in any tunnel; add one selector per IP version to carry both.')})),
                el('h5', {class: 'vpn-p2-adv', text: t('advanced', 'Advanced')}),
                rowsNow().length > 1 ? line('', el('div', {class: 'help-block vpn-p2-help', text: t('sharedHelp',
                    'All selectors of this tunnel are negotiated as one SA on the tunnel interface: these settings apply to every selector.')})) : null,
                line(t('p2Proposal', 'Phase 2 Proposal'), proposalEditor('p2', () => rowsNow()[idx].proposals, setKey('proposals'), disabled,
                    (cipher) => !(form.get('ike_version') === '1' && (catalog.p2_not_ikev1 || []).indexOf(cipher) !== -1)).node),
                line('', check(row, 'replay', idx, t('replay', 'Enable replay detection'))),
                line('', check(row, 'pfs', idx, t('pfs', 'Enable perfect forward secrecy (PFS)'))),
                row.pfs === '1' ? line(t('dhGroups', 'Diffie-Hellman Groups'),
                    groupEditor(() => rowsNow()[idx].dh_groups, setKey('dh_groups'), disabled, t('dhGroups', 'Diffie-Hellman Groups')).node) : null,
                row.pfs === '1' && v2 ? line(t('pqKe', 'Post-quantum Key Exchange'), [pq, el('div', {class: 'help-block vpn-p2-help', text: t('pqP2Help',
                    'ML-KEM next to the Diffie-Hellman group each time the SA is rekeyed. Classical fallback: peers without it rekey with the Diffie-Hellman group alone.')})]) : null,
                line(t('protocol', 'Protocol'), proto),
                row.protocol !== '0' && row.protocol !== '1' && row.protocol !== '58' ? line(t('localPort', 'Local Port'),
                    input(row, 'local_port', {idx: idx, type: 'number', hint: '0 = ' + t('all', 'All'), label: t('localPort', 'Local Port')})) : null,
                row.protocol !== '0' && row.protocol !== '1' && row.protocol !== '58' ? line(t('remotePort', 'Remote Port'),
                    input(row, 'remote_port', {idx: idx, type: 'number', hint: '0 = ' + t('all', 'All'), label: t('remotePort', 'Remote Port')})) : null,
                line('', check(row, 'auto_negotiate', idx, t('autoNegotiate', 'Auto-negotiate'))),
                line('', check(row, 'keepalive', idx, t('keepalive', 'Autokey Keep Alive'))),
                line(t('keyLifetime', 'Key Lifetime'), [lifetype].concat(life))
            ]);
        }

        function paint() {
            util.clear(box);
            const rows = read();
            const table = el('table', {class: 'table table-condensed vpn-p2-table'}, [
                el('thead', {}, el('tr', {}, [t('name', 'Name'), t('ipVersion', 'IP Version'), t('localAddress', 'Local Address'), t('remoteAddress', 'Remote Address'),
                    t('comments', 'Comments'), ''].map((h) => el('th', {text: h}))))
            ]);
            const body = el('tbody');
            rows.forEach(function (row, idx) {
                const tr = el('tr', {'data-idx': String(idx), class: open === idx ? 'vpn-p2-open' : ''}, [
                    el('td', {'data-key': 'name', text: row.name || (form.get('name') || '')}),
                    el('td', {'data-key': 'family', text: selectorFamily(row)}),
                    el('td', {'data-key': 'local', text: row.local}),
                    el('td', {'data-key': 'remote', text: row.remote}),
                    el('td', {'data-key': 'comments', text: row.comments || ''}),
                    el('td', {class: 'vpn-p2-btns'}, [
                        el('button', {type: 'button', class: 'btn btn-default btn-xs', title: t('edit', 'Edit'),
                            on: {click: () => { open = open === idx ? null : idx; paint(); }}}, icon(open === idx ? 'fa-chevron-up' : 'fa-pencil')),
                        el('button', {type: 'button', class: 'btn btn-default btn-xs', title: t('delete', 'Delete'),
                            disabled: !!disabled || rows.length <= 1,
                            on: {click: () => { const all = read(); all.splice(idx, 1); write(all); open = null; paint(); }}}, icon('fa-trash-o'))
                    ])
                ]);
                tr.addEventListener('dblclick', () => { open = open === idx ? null : idx; paint(); });
                body.appendChild(tr);
                if (open === idx) {
                    body.appendChild(el('tr', {class: 'vpn-p2-edit'}, el('td', {colspan: '6'}, panel(row, idx))));
                }
            });
            table.appendChild(body);
            box.appendChild(el('div', {class: 'vpn-p2-tools'}, disabled ? [] : [
                el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: () => {
                    const all = read();
                    all.push(defaults());
                    write(all);
                    open = all.length - 1;
                    paint();
                }}}, [icon('fa-plus'), el('span', {text: ' ' + t('createNew', 'Create New')})])
            ]));
            box.appendChild(table);
        }
        paint();
        return {node: box, refresh: paint};
    }

    /* ------------------------------------------------------------------------------------ */
    /* editor                                                                               */
    /* ------------------------------------------------------------------------------------ */

    function buildEditor(rt) {
        O.formUi();
        getJson(API + 'options').then(function (opts) {
            opts = opts || {interfaces: [], certificates: [], cas: [], algorithms: null};
            catalog = opts.algorithms;
            const readOnly = OSP.isReadOnly && OSP.isReadOnly();
            let form = null;
            const widgets = {};
            const ifOptions = [{value: '', label: t('select', 'Select...')}].concat((opts.interfaces || []).map((r) => ({
                value: r.value, label: O.ifLabel(names, r.value, r.label) + (r.address ? ' — ' + r.address : '')})));
            const certOptions = [{value: '', label: t('select', 'Select...')}].concat(opts.certificates || []);
            const caOptions = [{value: '', label: t('select', 'Select...')}].concat(opts.cas || []);
            const v1 = (v) => v.ike_version === '1';
            const P = OSP.Picker.presets;
            const dial = (v) => v.type === 'dialup';
            const modecfg = (v) => dial(v) && v.mode_cfg === '1';
            /* users sign in: IKEv2 with EAP, IKEv1 with XAuth */
            const users = (v) => dial(v) && (v1(v) ? v.xauth !== 'disable' : v.eap === '1');
            const groups = opts.groups || [];
            const groupInfo = function (v) {
                const g = groups.find((x) => x.value === v.user_group);
                if (!g) {
                    return '';
                }
                if (v1(v)) {
                    return t('xauthGroupInfo', 'XAuth checks the password on this firewall: local members, and users of the LDAP / Active Directory and RADIUS servers of the group.');
                }
                if (g.radius.length) {
                    return OSP.fmt(t('eapRadiusInfo', 'IKEv2 sign-ins are relayed to RADIUS (%s): Active Directory users through NPS. Local members of the group can not sign in to this tunnel with IKEv2 (use a second tunnel for them, or IKEv1 XAuth).'), g.radius.join(', '));
                }
                const ldap = g.ldap.length ? ' ' + OSP.fmt(t('eapLdapInfo', 'LDAP rows (%s) do not work with IKEv2 EAP-MSCHAPv2: add the directory\'s RADIUS server (e.g. NPS) to the group, or use IKEv1 XAuth.'), g.ldap.join(', ')) : '';
                return (g.vpn_eap ? OSP.fmt(t('eapLocalInfo', 'Local members (%s) sign in with EAP-MSCHAPv2.'), String(g.members))
                    : t('eapLocalOff', 'The group does not allow IPsec IKEv2 EAP: switch it on in User & Authentication > User Groups (members then set their password again).')) + ldap;
            };
            const sections = [
                {id: 'general', title: '', fields: [
                    {id: 'name', required: true, maxlength: 15, label: t('name', 'Name'), help: t('nameHelp', 'Up to 15 characters, also the name of the tunnel interface.')},
                    {id: 'comments', type: 'textarea', label: t('comments', 'Comments'), maxlength: 255},
                    {id: 'enabled', type: 'switch', label: t('status', 'Status'), onLabel: t('enabled', 'Enabled'), offLabel: t('disabled', 'Disabled')},
                    {id: 'template', type: 'hidden'},
                    {id: 'proposals', type: 'hidden'},
                    {id: 'dh_groups', type: 'hidden'},
                    {id: 'selectors_json', type: 'hidden'},
                    {id: 'psk_set', type: 'hidden'}
                ]},
                {id: 'network', title: t('network', 'Network'), fields: [
                    {id: 'family', type: 'toggle', label: t('ipVersion', 'IP Version'),
                        help: t('familyHelp', 'IP version of the tunnel endpoints (the outside addresses). The traffic inside the tunnel can be IPv4, IPv6 or both, set by the phase 2 selectors.')},
                    {id: 'type', type: 'toggle', label: t('remoteGateway', 'Remote Gateway'),
                        help: t('typeHelp', 'Dialup User: remote access for users and devices with changing addresses. The tunnel becomes one interface named after it for the firewall policies (incoming interface: traffic of the connected users).')},
                    {id: 'remote_gateway', label: t('ipAddress', 'IP Address'), ip: 'host', required: true, maxlength: 45,
                        visibleWhen: {field: 'type', is: 'static'}},
                    {id: 'remote_fqdn', label: t('dynamicDns', 'Dynamic DNS'), required: true, maxlength: 255, hint: 'vpn.example.com',
                        visibleWhen: {field: 'type', is: 'ddns'}},
                    {id: 'interface', type: 'select', label: t('interface', 'Interface'), required: true, options: ifOptions,
                        help: t('interfaceHelp', 'Outgoing interface: IKE and ESP to the remote gateway leave and arrive here. The tunnel interface is shown below it in Network > Interfaces.')},
                    {id: 'local_gateway_mode', type: 'toggle', label: t('localGateway', 'Local Gateway')},
                    {id: 'local_gateway', label: t('localAddress', 'Local Address'), ip: 'host', required: true, maxlength: 45,
                        visibleWhen: {field: 'local_gateway_mode', is: 'specify'}},
                    {id: 'mode_cfg', type: 'switch', label: t('modeCfg', 'Mode Config'), visibleWhen: dial,
                        help: t('modeCfgHelp', 'Clients get an address, DNS servers and the split tunnel networks from the firewall.')},
                    {id: 'pool4', label: t('pool4', 'Client Address Range (IPv4)'), maxlength: 64, hint: '198.51.100.0/24 / 198.51.100.10-198.51.100.200',
                        visibleWhen: modecfg, help: t('poolHelp', 'A subnet or a range start-end. Must not overlap the firewall\'s networks. Leave one family empty to give no addresses of it.')},
                    {id: 'pool6', label: t('pool6', 'Client Address Range (IPv6)'), maxlength: 128, hint: '2001:db8:30::/64', visibleWhen: modecfg},
                    {id: 'dns_mode', type: 'toggle', label: t('dnsServer', 'DNS Server'), visibleWhen: modecfg,
                        help: t('dnsHelp', 'This Firewall: its address on the local network (reached through the tunnel; DNS from the clients is allowed in Local-In). None: clients keep their own DNS.')},
                    {id: 'dns_servers', type: 'multitext', label: t('dnsServers', 'DNS Servers'), hint: '192.0.2.53', ip: 'host',
                        visibleWhen: (v) => modecfg(v) && v.dns_mode === 'specify', help: t('dnsServersHelp', 'One address per row (up to 4).')},
                    {id: 'split_tunnel', type: 'switch', label: t('splitTunnel', 'Enable Split Tunnel'), visibleWhen: modecfg,
                        help: t('splitHelp', 'On: only the networks below go through the tunnel. Off: all client traffic (internet access then needs a policy from this tunnel to the WAN with NAT).')},
                    {id: 'split_networks', type: 'picker', label: t('splitNetworks', 'Accessible Networks'), visibleWhen: (v) => modecfg(v) && v.split_tunnel === '1',
                        picker: {sources: [P.addresses({exclude: (row) => ['host', 'network'].indexOf(String(row.type)) === -1})]},
                        help: t('splitNetworksHelp', 'Address objects (subnet, range or host) or networks the clients reach through the tunnel; they are also the tunnel\'s local traffic selectors.')},
                    {id: 'nat_traversal', type: 'toggle', label: t('natTraversal', 'NAT Traversal')},
                    {id: 'dpd', type: 'toggle', label: t('dpd', 'Dead Peer Detection')},
                    {id: 'dpd_retrycount', type: 'number', label: t('dpdRetryCount', 'DPD Retry Count'), visibleWhen: {field: 'dpd', not: 'disable'}},
                    {id: 'dpd_retryinterval', type: 'number', label: t('dpdRetryInterval', 'DPD Retry Interval (s)'), visibleWhen: {field: 'dpd', not: 'disable'}},
                    {id: 'add_route', type: 'switch', advanced: true, label: t('addRoute', 'Add Route'), onLabel: t('enable', 'Enable'), offLabel: t('disable', 'Disable'),
                        visibleWhen: {field: 'type', is: 'dialup'},
                        help: t('addRouteHelp', 'While a dial-up client is connected, a route to its tunnel address and networks is added to the tunnel interface. Site to site tunnels need static routes (Network > Static Routes).')},
                    {id: 'fragmentation', type: 'switch', advanced: true, label: t('fragmentation', 'IKE Fragmentation'), onLabel: t('enable', 'Enable'), offLabel: t('disable', 'Disable')},
                    {id: 'mobike', type: 'switch', advanced: true, label: 'MOBIKE', onLabel: t('enable', 'Enable'), offLabel: t('disable', 'Disable'),
                        visibleWhen: (v) => !v1(v)},
                    {id: 'net_device_info', type: 'static', advanced: true, label: t('netDevice', 'Device Creation'), visibleWhen: dial,
                        render: () => el('span', {class: 'help-block', text: t('netDeviceInfo', 'Disabled: all users share one interface named after the tunnel (incoming / outgoing interface of the firewall policies).')})}
                ]},
                {id: 'auth', title: t('authentication', 'Authentication'), fields: [
                    {id: 'auth_method', type: 'toggle', label: t('method', 'Method')},
                    {id: 'psk', label: t('psk', 'Pre-shared Key'), inputType: 'password', maxlength: 128, ip: false,
                        visibleWhen: {field: 'auth_method', is: 'psk'},
                        hint: '', help: t('pskHelp', 'Never shown again after saving; leave empty to keep the stored key.')},
                    {id: 'certificate', type: 'select', label: t('certificate', 'Certificate'), options: certOptions, visibleWhen: {field: 'auth_method', is: 'signature'}},
                    {id: 'peer_ca', type: 'select', label: t('peerCa', 'Peer Certificate CA'), options: caOptions, visibleWhen: {field: 'auth_method', is: 'signature'}},
                    {id: 'ike_version', type: 'toggle', label: 'IKE'},
                    {id: 'ike_mode', type: 'toggle', label: t('mode', 'Mode'), visibleWhen: v1},
                    {id: 'peer_id', label: t('peerId', 'Accepted Peer ID'), maxlength: 128, hint: t('anyPeer', 'Any peer ID'),
                        help: t('peerIdHelp', 'IKE identity the peer must present (IP address, name, user@name or key ID). Empty: any. Several dial-up tunnels on one address are told apart by it; keep "any" on the tunnel for clients that identify with their IP address. IKEv1 clients with a group name (pre-shared key + XAuth): keyid:<group>.')},
                    {id: 'peer_id_type', type: 'select', label: t('peerIdType', 'Peer ID Type'), visibleWhen: (v) => !!String(v.peer_id || '').trim(),
                        help: t('peerIdTypeHelp', 'IKE ID type the peer sends with this ID (it must match as well). Automatic: an IP address or a distinguished name as such, otherwise a name (FQDN), user@name included (IPsec clients that send an FQDN identity); choose E-mail for clients that send it as an e-mail address.')},
                    {id: 'eap', type: 'switch', label: 'EAP', visibleWhen: (v) => dial(v) && !v1(v),
                        help: t('eapHelp', 'Users sign in with user name and password (EAP-MSCHAPv2; relayed to RADIUS when the user group has RADIUS servers). Off: clients authenticate with the pre-shared key or a certificate only.')},
                    {id: 'eap_identity', type: 'toggle', label: t('eapIdentity', 'EAP Peer Identification'), visibleWhen: (v) => dial(v) && !v1(v) && v.eap === '1'},
                    {id: 'xauth', type: 'toggle', label: 'XAUTH', visibleWhen: (v) => dial(v) && v1(v),
                        help: t('xauthHelp', 'User name and password after phase 1, checked by this firewall (PAP, CHAP and Auto all ask for the password; strongSwan does not do CHAP).')},
                    {id: 'user_group', type: 'select', label: t('userGroup', 'User Group'), visibleWhen: users, required: true,
                        options: () => [{value: '', label: t('selectGroup', '(select a user group)')}].concat(groups),
                        help: t('userGroupHelp', 'Who may connect: local members and the users of the group\'s LDAP / RADIUS rows. A user must also appear in an enabled policy with this tunnel as incoming interface (a policy without users admits everyone of the group).')},
                    {id: 'user_group_info', type: 'static', noLabel: true, visibleWhen: (v) => users(v) && !!v.user_group,
                        render: () => { widgets.groupInfo = el('div', {class: 'help-block vpn-group-info'}); return widgets.groupInfo; }}
                ]},
                {id: 'p1', title: t('p1', 'Phase 1 Proposal'), fields: [
                    {id: 'proposals_ui', type: 'static', label: t('encAuth', 'Encryption - Authentication'),
                        render: () => { widgets.p1 = proposalEditor('p1', () => (form ? form.get('proposals') : ''), (v) => form.set('proposals', v), readOnly,
                    (cipher) => !(form && form.get('ike_version') === '1' && catalog.aead.indexOf(cipher) !== -1)); return widgets.p1.node; }},
                    {id: 'recommended', type: 'static', noLabel: true, visibleWhen: () => !readOnly,
                        render: () => el('button', {type: 'button', class: 'btn btn-default btn-sm vpn-reco', on: {click: () => {
                            form.set('proposals', catalog.recommended.proposals);
                            form.set('dh_groups', catalog.recommended.dh_groups);
                            widgets.p1.refresh();
                            widgets.dh.refresh();
                        }}}, [icon('fa-magic'), el('span', {text: ' ' + t('recommended', 'Recommended: AES256 - SHA256, DH group 20')})])},
                    {id: 'dh_ui', type: 'static', label: t('dhGroups', 'Diffie-Hellman Groups'),
                        render: () => { widgets.dh = groupEditor(() => (form ? form.get('dh_groups') : ''), (v) => form.set('dh_groups', v), readOnly,
                            t('dhGroups', 'Diffie-Hellman Groups')); return widgets.dh.node; }},
                    {id: 'pq_ke', type: 'select', label: t('pqKe', 'Post-quantum Key Exchange'), visibleWhen: (v) => !v1(v),
                        help: t('pqKeHelp', 'Hybrid key exchange: ML-KEM (FIPS 203) runs as additional key exchange (RFC 9370) next to the Diffie-Hellman group, so recorded traffic stays protected against a future quantum computer. Classical fallback: peers without ML-KEM negotiate the Diffie-Hellman group alone, as before. Required: such peers can not connect.')},
                    {id: 'pq_v1_info', type: 'static', label: t('pqKe', 'Post-quantum Key Exchange'), visibleWhen: v1,
                        render: () => el('span', {class: 'help-block', text: t('pqV1Info', 'Not available with IKE version 1 (it has no additional key exchanges).')})},
                    {id: 'keylife', type: 'number', label: t('keyLifetime', 'Key Lifetime (s)')},
                    {id: 'local_id', label: t('localId', 'Local ID'), maxlength: 128, hint: t('auto', 'Auto (interface address)')},
                    {id: 'rekey', type: 'switch', advanced: true, label: t('rekey', 'Rekey'), onLabel: t('enable', 'Enable'), offLabel: t('disable', 'Disable')},
                    {id: 'reauth', type: 'switch', advanced: true, label: t('reauth', 'Reauthenticate'), onLabel: t('enable', 'Enable'), offLabel: t('disable', 'Disable')}
                ]},
                {id: 'p2', title: t('p2', 'Phase 2 Selectors'), fields: [
                    {id: 'p2_dial_info', type: 'static', noLabel: true, visibleWhen: dial,
                        render: () => el('div', {class: 'help-block', text: t('p2DialInfo', 'Dial-up: the local side is the accessible networks (split tunnel) or everything, the remote side is the address each client gets; the selector gives the phase 2 proposal, PFS and lifetimes.')})},
                    {id: 'selectors_ui', type: 'static', noLabel: true, className: 'vpn-row-full',
                        render: () => { widgets.p2 = selectorTable(form, readOnly); return widgets.p2.node; }}
                ]}
            ];
            /* dial-up: group hint and the aside (remote access text, client profiles of a saved tunnel) */
            function paintDial(f) {
                const v = {type: f.get('type'), ike_version: f.get('ike_version'), eap: f.get('eap'), xauth: f.get('xauth'),
                    user_group: f.get('user_group'), auth_method: f.get('auth_method')};
                if (widgets.groupInfo) {
                    widgets.groupInfo.textContent = groupInfo(v);
                }
                if (widgets.asideRoute) {
                    widgets.asideRoute.hidden = dial(v);
                    widgets.asideDial.hidden = !dial(v);
                }
                const box = widgets.asideProfiles;
                if (!box) {
                    return;
                }
                util.clear(box);
                box.hidden = !dial(v) || f.isNew || !!f.clone;
                if (box.hidden) {
                    return;
                }
                const server = el('input', {type: 'text', class: 'form-control input-sm', maxlength: 253,
                    placeholder: t('serverAuto', 'Name or address the clients dial (empty: automatic)'), 'aria-label': t('serverAddress', 'Server address')});
                const get = (kind) => {
                    const q = new URLSearchParams({kind: kind});
                    if (server.value.trim()) {
                        q.set('server', server.value.trim());
                    }
                    /* errors come back as JSON (e.g. a pre-shared key tunnel for Windows) */
                    L.api.get(API + 'profile/' + encodeURIComponent(f.uuid) + '?' + q.toString(), {}, true).then(function (res) {
                        if (res.ok && res.data && res.data.result === 'failed') {
                            OSP.AutoApply.toast(res.data.message, 'warning');
                        } else {
                            window.location.href = API + 'profile/' + encodeURIComponent(f.uuid) + '?' + q.toString();
                        }
                    });
                };
                const btn = (kind, label, ic, ok, why) => el('button', {type: 'button', class: 'btn btn-default btn-sm vpn-prof', disabled: !ok, title: ok ? '' : why,
                    on: {click: () => get(kind)}}, [icon(ic), el('span', {text: ' ' + label})]);
                const ikev2 = v.ike_version === '2';
                box.appendChild(el('h4', {class: 'osp-aside-title', text: t('profiles', 'Client profiles')}));
                box.appendChild(el('p', {class: 'help-block', text: t('profilesHelp', 'For the clients built into the operating systems, from the saved settings. The pre-shared key is never part of a download: enter it on the device.')}));
                box.appendChild(server);
                box.appendChild(el('div', {class: 'vpn-prof-list'}, [
                    btn('windows', t('profWindows', 'Windows (PowerShell, IKEv2)'), 'fa-windows', ikev2 && v.auth_method === 'signature',
                        t('profWindowsNo', 'Windows needs IKEv2 with a gateway certificate (Signature).')),
                    btn('apple', t('profApple', 'Apple (IKEv2 .mobileconfig)'), 'fa-apple', ikev2, t('profAppleNo', 'Needs IKE version 2.')),
                    btn('apple_ikev1', t('profAppleV1', 'Apple built-in client (IKEv1)'), 'fa-apple', !ikev2 && v.auth_method === 'psk' && v.xauth !== 'disable',
                        t('profAppleV1No', 'Needs IKE version 1 with a pre-shared key and XAUTH.'))
                ]));
            }
            form = new OSP.Form('#vpn_editor', {
                modelKey: 'tunnel',
                getUrl: API + 'get_tunnel/', addUrl: API + 'add_tunnel', setUrl: API + 'set_tunnel/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                returnUrl: PAGE,
                title: (f) => (f.clone ? t('cloneTitle', 'Clone VPN Tunnel') : (f.isNew ? t('newTitle', 'New VPN Tunnel') : t('editTitle', 'Edit VPN Tunnel'))),
                sections: sections,
                aside: (frm, node) => {
                    widgets.asideRoute = el('div', {class: 'osp-aside-block'}, [
                        el('h4', {class: 'osp-aside-title', text: t('routeBased', 'Route-based tunnel')}),
                        el('p', {text: t('routeBasedHelp', 'The tunnel gets its own interface (shown under its outgoing interface in Network > Interfaces). Allow traffic with firewall policies to or from that interface and route the remote networks to it with static routes. Its IP and Remote IP are set in the interface editor.')})
                    ]);
                    widgets.asideDial = el('div', {class: 'osp-aside-block', hidden: true}, [
                        el('h4', {class: 'osp-aside-title', text: t('dialupTitle', 'Remote access')}),
                        el('p', {text: t('dialupAside', 'All connected users share one interface named after the tunnel: allow their traffic with firewall policies from it (users or user groups as source decide who gets what). Users in no such policy are refused. Connected users appear in Dashboard > IPsec Monitor and in the Firewall User Monitor.')}),
                        el('p', {text: t('dialupClients', 'Clients: Windows needs a gateway certificate (Signature); Apple devices and other IKEv2 clients with EAP also work with a pre-shared key; Linux / strongSwan with both.')})
                    ]);
                    widgets.asideProfiles = el('div', {class: 'osp-aside-block', hidden: true});
                    O.infoAside(frm, node, {
                        apiUrl: (f) => (f.isNew ? API + 'add_tunnel' : API + 'set_tunnel/' + f.uuid),
                        blocks: [widgets.asideRoute, widgets.asideDial, widgets.asideProfiles],
                        links: [
                            {href: '/ui/policy_net/interfaces', icon: 'fa-sitemap', text: t('interfaces', 'Interfaces')},
                            {href: '/ui/policy_route', icon: 'fa-map-signs', text: t('staticRoutes', 'Static Routes')},
                            {href: '/ui/policy/policy', icon: 'fa-shield', text: t('firewallPolicy', 'Firewall Policy')}
                        ]
                    });
                    return true;
                },
                onLoaded: function (f) {
                    paintDial(f);
                    if (f.get('psk_set') === '1') {
                        const w = f.fieldset.widgets.psk;
                        if (w && w.focusNode) {
                            w.focusNode.placeholder = t('pskStored', '(stored, unchanged)');
                        }
                    }
                    ['p1', 'dh', 'p2'].forEach((k) => widgets[k] && widgets[k].refresh());
                    f.initial = f.fieldset.snapshot();
                },
                onChange: function (id, value, f) {
                    if (['type', 'user_group', 'ike_version', 'eap', 'xauth', 'auth_method'].indexOf(id) !== -1) {
                        paintDial(f);
                    }
                    if (id === 'type' && value === 'dialup' && !f.get('pool4') && !f.get('pool6')) {
                        f.set('mode_cfg', '1');
                    }
                    if (id === 'family') {
                        /* default selectors follow the IP version */
                        const anyOld = value === 'inet6' ? '0.0.0.0/0' : '::/0';
                        const anyNew = value === 'inet6' ? '::/0' : '0.0.0.0/0';
                        try {
                            const rows = JSON.parse(f.get('selectors_json') || '[]').map((r) => Object.assign(r, {
                                local: r.local === anyOld ? anyNew : r.local, remote: r.remote === anyOld ? anyNew : r.remote}));
                            f.set('selectors_json', JSON.stringify(rows));
                            widgets.p2 && widgets.p2.refresh();
                        } catch (e) {
                            /* keep */
                        }
                    }
                    if (id === 'ike_version' && value === '1') {
                        /* IKEv1 has no authenticated encryption (GCM, CHACHA20POLY1305) for the IKE SA: drop those rows */
                        const keep = String(f.get('proposals') || '').split(',').filter((tok) => tok && catalog.aead.indexOf(tok.split('-')[0]) === -1);
                        f.set('proposals', keep.length ? keep.join(',') : catalog.recommended.proposals);
                        /* and CHACHA20POLY1305 has no IKEv1 ESP transform */
                        try {
                            const rows = JSON.parse(f.get('selectors_json') || '[]').map(function (r) {
                                const p2 = String(r.proposals || '').split(',').filter((tok) => tok && (catalog.p2_not_ikev1 || []).indexOf(tok.split('-')[0]) === -1);
                                return Object.assign(r, {proposals: p2.length ? p2.join(',') : catalog.recommended.proposals});
                            });
                            f.set('selectors_json', JSON.stringify(rows));
                            widgets.p2 && widgets.p2.refresh();
                        } catch (e) {
                            /* keep */
                        }
                    }
                    if (id === 'ike_version' && value === '1') {
                        /* IKEv1 has no additional key exchanges: a required post-quantum exchange becomes the fallback
                           variant (ignored with IKEv1, kept for a switch back to IKEv2) */
                        const relax = (v) => String(v || '').replace(/_req$/, '');
                        f.set('pq_ke', relax(f.get('pq_ke')));
                        try {
                            const rows = JSON.parse(f.get('selectors_json') || '[]').map((r) => Object.assign(r, {pq_ke: relax(r.pq_ke)}));
                            f.set('selectors_json', JSON.stringify(rows));
                        } catch (e) {
                            /* keep */
                        }
                    }
                    if (id === 'ike_version' && widgets.p1) {
                        widgets.p1.refresh();
                    }
                    if (id === 'ike_version' && widgets.p2) {
                        widgets.p2.refresh();
                    }
                    if (id === 'name' && widgets.p2) {
                        widgets.p2.refresh();
                    }
                },
                beforeSave: (record) => {
                    ['proposals_ui', 'dh_ui', 'recommended', 'selectors_ui', 'psk_set', 'net_device_info', 'user_group_info', 'p2_dial_info', 'pq_v1_info'].forEach((k) => { delete record[k]; });
                    return record;
                },
                onSaved: function (data, f) {
                    OSP.AutoApply.flash(FLASH, data);
                    f.leave();
                }
            });
            /* errors of the hidden fields belong to their editors */
            const showErrors = form.fieldset.showErrors.bind(form.fieldset);
            form.fieldset.showErrors = function (validations, prefix) {
                const mapped = Object.assign({}, validations || {});
                [['proposals', 'proposals_ui'], ['dh_groups', 'dh_ui'], ['selectors_json', 'selectors_ui']].forEach(function (pair) {
                    if (mapped['tunnel.' + pair[0]] !== undefined) {
                        mapped['tunnel.' + pair[1]] = mapped['tunnel.' + pair[0]];
                        delete mapped['tunnel.' + pair[0]];
                    }
                });
                return showErrors(mapped, prefix);
            };
            form.load();
        });
    }
})(window, jQuery);
