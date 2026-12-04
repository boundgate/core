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
 * System > Setup Wizard: steps System, Administrator, WAN, LAN, DNS & Time, Review. One field set holds every value;
 * each step renders its own rows. Finish posts everything once (/api/policy_setup/wizard/finish), the server only
 * changes what differs from the current configuration.
 */
(function () {
    'use strict';

    const OSP = window.OSPolicy;
    const {el, append, icon, clear} = OSP.util;
    const API = '/api/policy_setup/wizard/';
    const DASHBOARD = '/ui/policy_dashboard/status';

    window.PolicySetupWizard = function (target, T, opts) {
        const root = typeof target === 'string' ? document.querySelector(target) : target;
        OSP.applyTheme();
        const tr = (key) => OSP.util.decodeEntities(T[key] || key);
        const fmt = (key, ...args) => {
            let i = 0;
            return tr(key).replace(/%s/g, () => String(args[i++] ?? ''));
        };
        let initial = {};
        let session = {};
        let fs = null;
        let current = 0;
        let busy = false;

        const ip = {v4: (v) => OSP.util.isIPv4(v), v6: (v) => OSP.util.isIPv6(v)};
        const toggle = (pairs) => pairs.map(([value, label]) => ({value: value, label: label}));

        function keepOption(field, list) {
            /* settings made elsewhere (e.g. on the classic pages) stay selectable unchanged */
            const extra = {keep: tr('keepCurrent'), routed: tr('routedPrefix'), track: tr('v6Track'), slaac: 'SLAAC',
                dhcp6: 'DHCPv6', dhcp: tr('dhcpClient'), none: tr('none')};
            const value = initial[field];
            if (value && !list.some(([v]) => v === value) && extra[value]) {
                list.push([value, extra[value]]);
            }
            return toggle(list);
        }

        /* LAN IPv6 like the interface editor: none, manual, or delegated from WAN when WAN asks for a prefix */
        function lanV6Options() {
            const list = [['none', tr('none')], ['static', tr('manual')]];
            if (pdSupported()) {
                list.splice(1, 0, ['track', tr('v6Track')]);
            }
            return initial.lan_v6 === 'track' ? toggle(list) : keepOption('lan_v6', list);
        }

        function pdSupported() {
            return !fs || fs.get('wan_v6') === 'dhcp6' && fs.get('wan_pd_len') !== 'none';
        }

        /* without an IPv6 address on LAN there is no IPv6 for clients: Off, not changeable */
        function syncClients() {
            const none = fs.get('lan_v6') === 'none';
            if (none && fs.get('dhcp6_mode') !== 'off') {
                fs.set('dhcp6_mode', 'off', true);
            }
            const widget = fs.widgets.dhcp6_mode;
            if (widget && widget.setDisabled) {
                widget.setDisabled(none);
            }
        }

        function ifIntro(key, label) {
            return label ? tr(key) + ' ' + fmt('interfaceIs', label) : tr(key);
        }

        function steps() {
            return [
                {key: 'system', title: tr('stepSystem'), intro: tr('introSystem'), fields: [
                    {id: 'hostname', label: tr('hostname'), required: true, maxlength: 63, help: tr('hostnameHelp')},
                    {id: 'domain', label: tr('domain'), hint: 'internal', help: tr('domainHelp')},
                    {id: 'timezone', type: 'select', label: tr('timezone'), dropdown: 'search', options: opts.timezones}
                ]},
                {key: 'admin', title: tr('stepAdmin'), intro: tr('introAdmin'), fields: [
                    {id: 'pwnote', type: 'static', local: true, noLabel: true, className: 'osu-wide', visibleWhen: () => initial.password_default === '1',
                        render: () => el('div', {class: 'alert alert-warning osu-alert'}, [icon('fa-exclamation-triangle'), ' ', tr('defaultPassword')])},
                    {id: 'password', label: tr('newPassword'), inputType: 'password', help: tr('passwordHelp')},
                    {id: 'password_confirm', label: tr('confirmPassword'), inputType: 'password'}
                ]},
                {key: 'wan', title: tr('stepWan'), intro: ifIntro('introWan', initial.wan_label), absent: initial.wan_present !== '1', fields: [
                    {id: 'h_wan4', type: 'static', local: true, noLabel: true, render: () => el('h4', {class: 'osu-sub', text: 'IPv4'})},
                    {id: 'wan_v4', type: 'toggle', label: tr('addressingMode'),
                        options: keepOption('wan_v4', [['dhcp', 'DHCP'], ['static', tr('manual')], ['pppoe', 'PPPoE']])},
                    {id: 'wan_address', label: tr('ipNetmask'), required: true, hint: '192.0.2.10/24', ip: 'cidr',
                        visibleWhen: {field: 'wan_v4', is: 'static'}},
                    {id: 'wan_gateway', label: tr('defaultGateway'), hint: '192.0.2.1', ip: 'address',
                        visibleWhen: {field: 'wan_v4', is: 'static'}, help: tr('gatewayHelp')},
                    {id: 'pppoe_username', label: tr('username'), required: true, visibleWhen: {field: 'wan_v4', is: 'pppoe'}},
                    {id: 'pppoe_password', label: tr('password'), inputType: 'password', visibleWhen: {field: 'wan_v4', is: 'pppoe'},
                        hint: initial.pppoe_password_set === '1' ? tr('storedKeep') : ''},
                    {id: 'h_wan6', type: 'static', local: true, noLabel: true, render: () => el('h4', {class: 'osu-sub', text: 'IPv6'})},
                    {id: 'wan_v6', type: 'toggle', label: tr('addressingMode'),
                        options: keepOption('wan_v6', [['none', tr('none')], ['dhcp6', 'DHCPv6'], ['slaac', 'SLAAC'], ['static', tr('manual')]])},
                    {id: 'wan_address6', label: tr('ipPrefix'), required: true, hint: '2001:db8:1::2/64', ip: 'cidr',
                        visibleWhen: {field: 'wan_v6', is: 'static'}},
                    {id: 'wan_gateway6', label: tr('defaultGateway'), hint: '2001:db8:1::1', ip: 'address',
                        visibleWhen: {field: 'wan_v6', is: 'static'}},
                    {id: 'wan_pd_len', type: 'select', label: tr('requestPrefix'), help: tr('requestPrefixHelp'),
                        visibleWhen: {field: 'wan_v6', is: 'dhcp6'},
                        options: toggle([['none', tr('noPrefix')], ['0', '/64'], ['4', '/60'], ['8', '/56'], ['16', '/48']])}
                ]},
                {key: 'lan', title: tr('stepLan'), intro: ifIntro('introLan', initial.lan_label), absent: initial.lan_present !== '1', fields: [
                    {id: 'h_lan4', type: 'static', local: true, noLabel: true, render: () => el('h4', {class: 'osu-sub', text: 'IPv4'})},
                    {id: 'lan_v4', type: 'toggle', label: tr('addressingMode'), visibleWhen: () => initial.lan_v4 !== 'static',
                        options: keepOption('lan_v4', [['static', tr('manual')]])},
                    {id: 'lan_address', label: tr('ipNetmask'), required: true, hint: '192.168.1.1/24', ip: 'cidr',
                        visibleWhen: {field: 'lan_v4', is: 'static'}, help: tr('lanAddressHelp'), onChange: suggestRange},
                    {id: 'dhcp_enabled', type: 'switch', label: tr('dhcpServer'), visibleWhen: {field: 'lan_v4', is: 'static'}},
                    {id: 'dhcp_start', label: tr('rangeStart'), required: true, ip: 'address', hint: '192.168.1.100',
                        visibleWhen: [{field: 'lan_v4', is: 'static'}, {field: 'dhcp_enabled', is: '1'}]},
                    {id: 'dhcp_end', label: tr('rangeEnd'), required: true, ip: 'address', hint: '192.168.1.199',
                        visibleWhen: [{field: 'lan_v4', is: 'static'}, {field: 'dhcp_enabled', is: '1'}]},
                    {id: 'dhcpnote', type: 'static', local: true, noLabel: true,
                        visibleWhen: [{field: 'lan_v4', is: 'static'}, {field: 'dhcp_enabled', is: '1'}],
                        render: () => el('div', {class: 'osp-help', text: tr('dhcpNote')})},
                    {id: 'h_lan6', type: 'static', local: true, noLabel: true, render: () => el('h4', {class: 'osu-sub', text: 'IPv6'})},
                    {id: 'lan_v6', type: 'toggle', label: tr('addressingMode'), help: () => (pdSupported() ? tr('lanV6Help') : tr('lanV6NoPd')),
                        options: () => lanV6Options(), onChange: syncClients},
                    {id: 'lan_address6', label: tr('ipPrefix'), required: true, hint: '2001:db8:1::1/64', ip: 'cidr',
                        visibleWhen: {field: 'lan_v6', is: 'static'}},
                    {id: 'dhcp6_mode', type: 'select', label: tr('v6Clients'), help: tr('v6ClientsHelp'),
                        options: toggle([['off', tr('off')], ['slaac', 'SLAAC'], ['slaac_dns', tr('slaacDns')], ['managed', tr('dhcp6Managed')]])},
                    {id: 'dhcp6note', type: 'static', local: true, noLabel: true, visibleWhen: {field: 'lan_v6', is: 'none'},
                        render: () => el('div', {class: 'osp-help', text: tr('v6ClientsNeedsAddress')})},
                    {id: 'dhcp6_start', label: tr('rangeStart'), required: true, hint: '::1000',
                        visibleWhen: [{field: 'lan_v6', not: 'none'}, {field: 'dhcp6_mode', is: 'managed'}]},
                    {id: 'dhcp6_end', label: tr('rangeEnd'), required: true, hint: '::2000',
                        visibleWhen: [{field: 'lan_v6', not: 'none'}, {field: 'dhcp6_mode', is: 'managed'}]}
                ]},
                {key: 'services', title: tr('stepServices'), intro: tr('introServices'), fields: [
                    {id: 'dns_mode', type: 'toggle', label: tr('dnsServers'), help: tr('dnsHelp'),
                        options: toggle([['resolver', tr('dnsResolver')], ['isp', tr('dnsIsp')], ['custom', tr('specify')]])},
                    {id: 'dns_servers', type: 'multitext', label: tr('servers'), required: true, ip: 'address', hint: '9.9.9.9',
                        visibleWhen: {field: 'dns_mode', is: 'custom'}},
                    {id: 'h_dnsproto', type: 'static', local: true, noLabel: true, visibleWhen: {field: 'dns_mode', is: 'custom'},
                        render: () => el('h4', {class: 'osu-sub', text: tr('dnsProtocols')})},
                    {id: 'dns_proto_dns', type: 'switch', label: tr('protoDns'), help: tr('protoDnsHelp'), visibleWhen: {field: 'dns_mode', is: 'custom'}},
                    {id: 'dns_proto_dot', type: 'switch', label: tr('protoTls'), help: tr('protoTlsHelp'), visibleWhen: {field: 'dns_mode', is: 'custom'}},
                    {id: 'dns_proto_doh', type: 'switch', label: tr('protoHttps'),
                        help: () => (initial.dns_doh_available === '1' ? tr('protoHttpsHelp') : tr('protoHttpsMissing')),
                        visibleWhen: {field: 'dns_mode', is: 'custom'}},
                    {id: 'ntp_mode', type: 'toggle', label: tr('ntpServers'), help: tr('ntpHelp'),
                        options: toggle([['default', tr('ntpDefault')], ['custom', tr('specify')]])},
                    {id: 'ntp_servers', type: 'multitext', label: tr('servers'), required: true, hint: 'pool.ntp.org',
                        visibleWhen: {field: 'ntp_mode', is: 'custom'},
                        validateItem: (v) => (ip.v4(v) || ip.v6(v) || OSP.util.isFqdn(v) ? '' : tr('invalidHost'))}
                ]},
                {key: 'review', title: tr('stepReview'), intro: tr('introReview'), fields: [
                    {id: 'summary', type: 'static', local: true, noLabel: true, className: 'osu-wide', render: () => summary()}
                ]}
            ].filter((s) => !s.absent);
        }

        let STEPS = [];

        /* LAN address typed: propose a DHCP range in the new network (x.x.x.100 - x.x.x.199 style) */
        function suggestRange(value) {
            const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(String(value || '').trim());
            if (!m || Number(m[5]) > 24 || Number(m[5]) < 8) {
                return;
            }
            const net = m[1] + '.' + m[2] + '.' + m[3] + '.';
            const old = /^(\d+\.\d+\.\d+\.)/.exec(fs.get('dhcp_start') || '');
            if (!fs.get('dhcp_start') || (old && old[1] !== net)) {
                fs.set('dhcp_start', net + '100', true);
                fs.set('dhcp_end', net + '199', true);
            }
        }

        /* ---------- review ---------- */

        const LABELS = () => ({
            hostname: tr('hostname'), domain: tr('domain'), timezone: tr('timezone'),
            wan_v4: 'WAN IPv4', wan_address: 'WAN ' + tr('ipNetmask'), wan_gateway: 'WAN ' + tr('defaultGateway'),
            pppoe_username: 'PPPoE ' + tr('username'), wan_v6: 'WAN IPv6', wan_address6: 'WAN ' + tr('ipPrefix'),
            wan_gateway6: 'WAN IPv6 ' + tr('defaultGateway'), wan_pd_len: tr('requestPrefix'),
            lan_v4: 'LAN IPv4', lan_address: 'LAN ' + tr('ipNetmask'), dhcp_enabled: tr('dhcpServer'),
            dhcp_start: 'DHCP ' + tr('rangeStart'), dhcp_end: 'DHCP ' + tr('rangeEnd'),
            lan_v6: 'LAN IPv6', lan_address6: 'LAN ' + tr('ipPrefix'), dhcp6_mode: tr('v6Clients'),
            dhcp6_start: 'DHCPv6 ' + tr('rangeStart'), dhcp6_end: 'DHCPv6 ' + tr('rangeEnd'),
            dns_mode: tr('dnsServers'), dns_servers: tr('dnsServers') + ': ' + tr('servers'),
            dns_proto_dns: tr('protoDns'), dns_proto_dot: tr('protoTls'), dns_proto_doh: tr('protoHttps'),
            ntp_mode: tr('ntpServers'), ntp_servers: tr('ntpServers') + ': ' + tr('servers')
        });

        function display(id, value) {
            const field = fs.field(id);
            if (Array.isArray(value)) {
                return value.join(', ') || '-';
            }
            if (field && field.type === 'switch') {
                return value === '1' ? tr('on') : tr('off');
            }
            if (field && field.options) {
                const opt = fs.optionsFor(field).find((o) => o.value === value);
                if (opt) {
                    return opt.label;
                }
            }
            return value === '' || value === undefined ? '-' : String(value);
        }

        function changes() {
            const payload = fs.serialize();
            const labels = LABELS();
            const rows = [];
            Object.keys(labels).forEach((id) => {
                const field = fs.field(id);
                if (!field || !(id in payload) || !fs.isVisible(field)) {
                    return;
                }
                const before = Array.isArray(initial[id]) ? initial[id].join(',') : String(initial[id] ?? '');
                if (payload[id] !== before) {
                    rows.push([labels[id], display(id, fs.get(id))]);
                }
            });
            if (fs.get('password')) {
                rows.push([tr('newPassword'), '********']);
            }
            if (fs.get('pppoe_password') && fs.isVisible(fs.field('pppoe_password'))) {
                rows.push(['PPPoE ' + tr('password'), '********']);
            }
            return rows;
        }

        function summary() {
            const rows = changes();
            if (!rows.length) {
                return el('div', {class: 'alert alert-info osu-alert'}, [icon('fa-info-circle'), ' ', tr('noChanges')]);
            }
            const lanMoves = fs.get('lan_address') !== initial.lan_address && session.server &&
                initial.lan_address && initial.lan_address.split('/')[0] === session.server;
            return el('div', {}, [
                el('table', {class: 'table osu-summary'}, [
                    el('thead', {}, el('tr', {}, [el('th', {text: tr('setting')}), el('th', {text: tr('newValue')})])),
                    el('tbody', {}, rows.map(([k, v]) => el('tr', {}, [el('td', {text: k}), el('td', {text: v})])))
                ]),
                lanMoves ? el('div', {class: 'alert alert-warning osu-alert'}, [icon('fa-exclamation-triangle'), ' ',
                    fmt('lanMoves', fs.get('lan_address').split('/')[0])]) : null
            ]);
        }

        /* ---------- frame ---------- */

        const head = el('div', {class: 'osu-head'});
        const stepper = el('ol', {class: 'osu-steps', 'aria-label': tr('progress')});
        const alertBox = el('div', {class: 'alert alert-danger osu-alert', role: 'alert', hidden: true});
        const body = el('form', {class: 'osp-form osu-body', novalidate: true, on: {submit: (e) => { e.preventDefault(); next(); }}});
        const foot = el('div', {class: 'osu-foot'});
        append(root, [head, stepper, alertBox, body, foot]);

        function btn(cls, text, onClick, iconCls) {
            return el('button', {type: 'button', class: 'btn ' + cls, on: {click: onClick}},
                [iconCls ? icon(iconCls) : null, el('span', {text: text})]);
        }

        function paintStepper() {
            clear(stepper);
            STEPS.forEach((s, i) => stepper.appendChild(el('li', {
                class: ['osu-step', i < current ? 'is-done' : '', i === current ? 'is-current' : ''],
                'aria-current': i === current ? 'step' : undefined
            }, [el('button', {type: 'button', class: 'osu-step-dot', disabled: busy, title: s.title, 'aria-label': s.title,
                on: {click: () => go(i)}}, i < current ? icon('fa-check') : el('span', {text: String(i + 1)})),
            el('span', {class: 'osu-step-label', text: s.title})])));
        }

        function render() {
            const step = STEPS[current];
            paintStepper();
            clear(head);
            append(head, [el('h2', {class: 'osu-title', text: step.title}), el('p', {class: 'osu-intro', text: step.intro})]);
            clear(body);
            fs.rows = {};
            fs.widgets = {};
            if (step.key === 'lan' && fs.get('lan_v6') === 'track' && !pdSupported()) {
                fs.set('lan_v6', 'none', true);
            }
            const rows = step.fields.map((f) => fs.renderRow(fs.field(f.id)));
            append(body, [el('section', {class: 'osp-section'}, el('div', {class: 'osp-rows'}, rows)),
                el('button', {type: 'submit', hidden: true, tabIndex: -1, 'aria-hidden': 'true'})]);
            fs.updateVisibility();
            if (step.key === 'lan') {
                syncClients();
            }
            const last = current === STEPS.length - 1;
            clear(foot);
            append(foot, [
                el('div', {class: 'osu-foot-left'}, [btn('btn-link osu-skip-all', tr('skipWizard'), skipWizard)]),
                el('div', {class: 'osu-foot-right'}, [
                    current > 0 ? btn('btn-default', tr('back'), () => go(current - 1), 'fa-chevron-left') : null,
                    !last && step.key !== 'review' ? btn('btn-default', tr('skipStep'), skipStep) : null,
                    last ? btn('btn-primary', tr('finish'), finish, 'fa-check') : btn('btn-primary', tr('next'), next, 'fa-chevron-right')
                ])
            ]);
            if (busy) {
                foot.querySelectorAll('button').forEach((b) => { b.disabled = true; });
            }
        }

        function go(index) {
            if (busy || index < 0 || index >= STEPS.length) {
                return;
            }
            alertBox.hidden = true;
            current = index;
            render();
            window.scrollTo(0, 0);
        }

        function next() {
            const errors = fs.requiredErrors();
            if (Object.keys(errors).length) {
                fs.showErrors(errors);
                return;
            }
            const step = STEPS[current];
            if (step.key === 'admin' && fs.get('password') !== fs.get('password_confirm')) {
                fs.showErrors({password_confirm: [tr('noMatch')]});
                return;
            }
            go(current + 1);
        }

        /* the step's values go back to the current configuration: nothing of it changes */
        function skipStep() {
            STEPS[current].fields.forEach((f) => {
                if (!f.local) {
                    fs.set(f.id, initial[f.id] !== undefined ? fs.readModel(fs.field(f.id), initial[f.id]) : '', true);
                }
            });
            go(current + 1);
        }

        function post(url, data) {
            return $.ajax({url: url, type: 'POST', dataType: 'json', contentType: 'application/json',
                data: JSON.stringify(data || {})});
        }

        function skipWizard() {
            post(API + 'skip', {}).always(() => { window.location.href = DASHBOARD; });
        }

        function setBusy(on) {
            busy = on;
            render();
        }

        function finish() {
            const payload = Object.assign(fs.serialize(), {
                password: fs.get('password') || '',
                password_confirm: fs.get('password_confirm') || '',
                pppoe_password: fs.get('pppoe_password') || ''
            });
            setBusy(true);
            post(API + 'finish', {setup: payload}).done((res) => {
                busy = false;
                if (!res || res.result !== 'saved') {
                    showServerErrors(res || {});
                    return;
                }
                done(res);
            }).fail(() => {
                busy = false;
                render();
                alertBox.textContent = tr('saveFailed');
                alertBox.hidden = false;
            });
        }

        function showServerErrors(res) {
            const keys = Object.keys(res.validations || {}).map((k) => k.replace(/^setup\./, ''));
            const index = STEPS.findIndex((s) => s.fields.some((f) => keys.indexOf(f.id) !== -1));
            current = index === -1 ? current : index;
            render();
            const unmatched = fs.showErrors(res.validations || {}, 'setup');
            alertBox.textContent = unmatched.length ? unmatched.map((u) => u.join(': ')).join(' ') : tr('fixErrors');
            alertBox.hidden = false;
        }

        /* ---------- after finish ---------- */

        function done(res) {
            clear(stepper);
            clear(foot);
            clear(body);
            alertBox.hidden = true;
            clear(head);
            append(head, [el('h2', {class: 'osu-title', text: tr('doneTitle')})]);
            const lanAddr = (fs.get('lan_address') || '').split('/')[0];
            const viaLan = res.lan_changed && session.server && initial.lan_address &&
                initial.lan_address.split('/')[0] === session.server;
            if (!res.network) {
                append(body, el('div', {class: 'alert alert-success osu-alert'}, [icon('fa-check'), ' ', tr('doneText')]));
                setTimeout(() => { window.location.href = DASHBOARD; }, 1500);
                return;
            }
            if (viaLan) {
                const port = session.port && session.port !== '443' ? ':' + session.port : '';
                const url = 'https://' + lanAddr + port + DASHBOARD;
                append(body, el('div', {class: 'alert alert-info osu-alert'}, [icon('fa-info-circle'), ' ', tr('lanMovedText'), ' ',
                    el('a', {href: url, text: url})]));
                return;
            }
            const progress = el('div', {class: 'alert alert-info osu-alert'}, [icon('fa-spinner fa-spin'), ' ', tr('applyingNetwork')]);
            append(body, progress);
            let tries = 0;
            const poll = () => {
                $.ajax({url: API + 'status', dataType: 'json', timeout: 4000}).done((st) => {
                    if (st.state === 'done') {
                        clear(progress);
                        progress.className = 'alert alert-success osu-alert';
                        append(progress, [icon('fa-check'), ' ', tr('doneText')]);
                        setTimeout(() => { window.location.href = DASHBOARD; }, 1500);
                    } else if (st.state === 'failed') {
                        clear(progress);
                        progress.className = 'alert alert-danger osu-alert';
                        append(progress, [icon('fa-exclamation-triangle'), ' ', tr('networkFailed'), ' ', (st.errors || []).join(' ')]);
                        append(foot, el('div', {class: 'osu-foot-right'}, [btn('btn-primary', tr('toDashboard'),
                            () => { window.location.href = DASHBOARD; })]));
                    } else if (++tries < 90) {
                        setTimeout(poll, 2000);
                    }
                }).fail(() => {
                    if (++tries < 90) {
                        setTimeout(poll, 2000);
                    }
                });
            };
            setTimeout(poll, 2000);
        }

        /* ---------- load ---------- */

        $.ajax({url: API + 'get', dataType: 'json'}).done((res) => {
            initial = res.setup || {};
            session = res.session || {};
            opts.timezones = res.timezones || [];
            STEPS = steps();
            const fields = [];
            STEPS.forEach((s) => s.fields.forEach((f) => fields.push(f)));
            fs = new OSP.FieldSet(fields.filter((f, i) => fields.findIndex((g) => g.id === f.id) === i),
                {idPrefix: 'osu'});
            const record = Object.assign({}, initial, {
                password: '', password_confirm: '', pppoe_password: '',
                dhcp_enabled: initial.dhcp_enabled === '1' ? '1' : '0'
            });
            /* a new wizard proposes a DHCP server on LAN when there is none */
            if (initial.first_boot === '1' && initial.dhcp_enabled !== '1') {
                record.dhcp_enabled = '1';
            }
            fs.setRecord(record);
            if (initial.first_boot === '1' && !fs.get('dhcp_start')) {
                suggestRange(fs.get('lan_address'));
            }
            render();
            fs.focusFirst();
        }).fail(() => {
            alertBox.textContent = tr('loadFailed');
            alertBox.hidden = false;
        });
    };
})();
