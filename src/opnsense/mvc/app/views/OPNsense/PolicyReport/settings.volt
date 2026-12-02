{#
 # Copyright (c) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

{#
 # Log & Report > Settings: session logging and its retention, retention of the system logs, remote syslog
 # servers (the system's syslog destinations: every change applied right away) and the lookups that enrich
 # the session log. The form is applied on save.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<style>
    /* the server list uses the whole width of the section (no label column) */
    .osp-row.osprs-wide-row { grid-template-columns: minmax(0, 1fr); }
    .osp-row.osprs-wide-row > .osp-label { display: none; }
    .osp-row.osprs-wide-row > .osp-control { max-width: none; }
    .osprs-remote { min-width: 0; max-width: 100%; width: 100%; }
    .osprs-remote .ospl-muted { margin-bottom: 6px; }
    .osprs-types { display: flex; flex-wrap: wrap; gap: 4px; }
    .osprs-type { display: inline-block; padding: 1px 8px; border-radius: 10px; background: rgba(127, 127, 127, 0.14); font-size: 0.92em; white-space: nowrap; }
    .osprs-status.is-on { color: #2E8B57; }
    .osprs-status { white-space: nowrap; }
</style>

<script>
    $(document).ready(function() {
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const apiRemote = '/api/policy_report/remote/';
        const flashKey = 'ospolicy.flash.report_settings';

        OSPolicy.setI18n({
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "",
            save: "{{ lang._('Apply') }}"
        });
        const tr = {};
        Object.entries({
            title: "{{ lang._('Log Settings') }}",
            sectionSession: "{{ lang._('Session Logging') }}",
            enabled: "{{ lang._('Session logging') }}",
            enabledHelp: "{{ lang._('One record per session in Forward Traffic and Local Traffic: the start from the policy log (policy, interfaces, action), the end from the flow export (bytes, packets, duration, NAT). Only policies with logging enabled record their start.') }}",
            localTraffic: "{{ lang._('Local traffic logging') }}",
            localTrafficHelp: "{{ lang._('Also record sessions to and from the firewall itself (Local Traffic).') }}",
            unlogged: "{{ lang._('Sessions without start log') }}",
            unloggedHelp: "{{ lang._('Also record the sessions of policies without logging, from their end record only (no policy name).') }}",
            events: "{{ lang._('Event logging') }}",
            eventsHelp: "{{ lang._('System, router, VPN, SD-WAN, user and HA events from the system logs: configuration changes, administrator logins, services, updates, link and gateway state, tunnels, user authentication, logged-on users.') }}",
            eventsDebug: "{{ lang._('Debug events') }}",
            eventsDebugHelp: "{{ lang._('Also record the routine lines the events leave out (backend actions polled by the web interface, SSH protocol messages, internal configuration saves) as Debug events. They are only shown when filtering on type Debug.') }}",
            flowPort: "{{ lang._('Flow export port') }}",
            flowPortHelp: "{{ lang._('Local UDP port (on 127.0.0.1) the flow exporter sends its records to.') }}",
            sectionLocal: "{{ lang._('Local Logs') }}",
            retention: "{{ lang._('Keep session logs (days)') }}",
            retentionHelp: "{{ lang._('Sessions, security events and events older than this are removed every hour (1 - 3650 days).') }}",
            maxSize: "{{ lang._('Session log size limit (MB)') }}",
            maxSizeHelp: "{{ lang._('When the session log database grows beyond this size, the oldest records are removed first.') }}",
            systemDays: "{{ lang._('Keep system logs (days)') }}",
            systemDaysHelp: "{{ lang._('System log files (one per day and service) older than this are removed every night.') }}",
            systemSize: "{{ lang._('System log file size limit (MB)') }}",
            systemSizeHelp: "{{ lang._('A system log file larger than this is rotated early. Empty: no limit.') }}",
            noLimit: "{{ lang._('no limit') }}",
            sectionRemote: "{{ lang._('Remote Syslog Servers') }}",
            remoteHelp: "{{ lang._('The firewall sends its system log messages to these servers as they are written. Changes to this list are applied right away.') }}",
            sectionPrefs: "{{ lang._('Preferences') }}",
            dns: "{{ lang._('Resolve host names') }}",
            dnsHelp: "{{ lang._('Destination host names from the DNS cache and query log of the firewall, DNS filter hits as security events.') }}",
            suricata: "{{ lang._('Use intrusion prevention data') }}",
            suricataHelp: "{{ lang._('Alerts as security events, applications and TLS server names from the intrusion prevention engine, when it runs.') }}",
            geoip: "{{ lang._('Resolve countries') }}",
            geoipHelp: "{{ lang._('Country of public addresses, from the downloaded geography data.') }}",
            name: "{{ lang._('Name') }}",
            server: "{{ lang._('Server') }}",
            serverHint: "{{ lang._('IP address or host name') }}",
            protocol: "{{ lang._('Protocol') }}",
            family: "{{ lang._('IP version') }}",
            port: "{{ lang._('Port') }}",
            cert: "{{ lang._('Client certificate') }}",
            certHelp: "{{ lang._('Optional, for servers that require TLS client authentication.') }}",
            noCert: "{{ lang._('None') }}",
            logTypes: "{{ lang._('Log types') }}",
            logTypesHelp: "{{ lang._('All: every system log message. Specify: only the selected types.') }}",
            all: "{{ lang._('All') }}",
            specify: "{{ lang._('Specify') }}",
            selectTypes: "{{ lang._('Select log types') }}",
            severity: "{{ lang._('Minimum severity') }}",
            severityHelp: "{{ lang._('Messages of this severity and more severe ones are sent.') }}",
            allSeverities: "{{ lang._('All (debug and above)') }}",
            facility: "{{ lang._('Facilities') }}",
            facilityHelp: "{{ lang._('Only messages of these syslog facilities. None selected: all facilities.') }}",
            allFacilities: "{{ lang._('All facilities') }}",
            selectFacilities: "{{ lang._('Select facilities') }}",
            rfc5424: "{{ lang._('RFC 5424 format') }}",
            rfc5424Help: "{{ lang._('Send messages in the RFC 5424 format (structured, with the year and time zone) instead of the BSD format (RFC 3164).') }}",
            status: "{{ lang._('Status') }}",
            enabledState: "{{ lang._('Enabled') }}",
            disabledState: "{{ lang._('Disabled') }}",
            newServer: "{{ lang._('New Syslog Server') }}",
            editServer: "{{ lang._('Edit Syslog Server') }}",
            remoteEmpty: "{{ lang._('No remote syslog server. Log messages are only kept on the firewall.') }}",
            remoteCreate: "{{ lang._('Add Syslog Server') }}",
            ok: "{{ lang._('OK') }}",
            cancel: "{{ lang._('Cancel') }}",
            forward: "{{ lang._('Forward Traffic') }}",
            local: "{{ lang._('Local Traffic') }}",
            eventsPage: "{{ lang._('Events') }}",
            securityPage: "{{ lang._('Security') }}",
            typeTraffic: "{{ lang._('Traffic') }}",
            typeSecurity: "{{ lang._('Security (intrusion prevention, scan detection)') }}",
            typeDns: "{{ lang._('DNS') }}",
            typeDhcp: "{{ lang._('DHCP') }}",
            typeVpn: "{{ lang._('VPN') }}",
            typeAdmin: "{{ lang._('Administration (audit, logins, configuration, updates)') }}",
            typeRouting: "{{ lang._('Routing and gateways') }}",
            typeSystem: "{{ lang._('System (kernel and services)') }}",
            typeOther: "{{ lang._('Other: %s') }}"
        }).forEach(([k, v]) => { tr[k] = util.decodeEntities(v); });

        /* log types of the remote servers: groups of the syslog applications (program filter of a destination) */
        const TYPES = [
            {value: 'traffic', label: tr.typeTraffic, short: tr.typeTraffic, programs: ['filterlog']},
            {value: 'security', label: tr.typeSecurity, short: tr.securityPage, programs: ['suricata', 'policy_ips', 'scanwatch']},
            {value: 'dns', label: tr.typeDns, short: tr.typeDns, programs: ['unbound']},
            {value: 'dhcp', label: tr.typeDhcp, short: tr.typeDhcp,
                programs: ['dnsmasq', 'kea-dhcp4', 'kea-dhcp6', 'kea-ctrl-agent', 'kea-dhcp-ddns', 'dhcrelay']},
            {value: 'vpn', label: tr.typeVpn, short: tr.typeVpn, programs: ['charon', 'openvpn', 'wireguard']},
            {value: 'admin', label: tr.typeAdmin, short: tr.typeAdmin.replace(/\s*\(.*$/, ''),
                programs: ['audit', 'configd.py', 'lighttpd', 'pkg', 'pkg-static', 'policy_updates']},
            {value: 'routing', label: tr.typeRouting, short: tr.typeRouting,
                programs: ['routed', 'olsrd', 'zebra', 'ospfd', 'bgpd', 'dpinger', 'ppp']},
            {value: 'system', label: tr.typeSystem, short: tr.typeSystem.replace(/\s*\(.*$/, ''),
                programs: ['kernel', 'firewall', 'ntp', 'ntpd', 'ntpdate', 'monit', 'hostwatch', 'policy_assetd', 'policylogd',
                    'hostapd', 'captiveportal', 'acmeclient', 'acme.sh', 'haproxy']}
        ];
        const typeOf = {};
        TYPES.forEach((t) => t.programs.forEach((p) => { typeOf[p] = t.value; }));
        /* syslog levels, most severe first (stock option keys) */
        const LEVELS = ['emerg', 'alert', 'crit', 'err', 'warn', 'notice', 'info', 'debug'];
        const LEVEL_LABELS = {
            emerg: "{{ lang._('Emergency') }}", alert: "{{ lang._('Alert') }}", crit: "{{ lang._('Critical') }}",
            err: "{{ lang._('Error') }}", warn: "{{ lang._('Warning') }}", notice: "{{ lang._('Notice') }}",
            info: "{{ lang._('Information') }}", debug: "{{ lang._('Debug') }}"
        };
        const split = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
        const typesOf = (programs) => TYPES.filter((t) => t.programs.some((p) => programs.indexOf(p) !== -1)).map((t) => t.value);
        const minLevel = (levels) => {
            /* the least severe selected level; an incomplete set keeps its least severe level as minimum */
            const idx = levels.map((l) => LEVELS.indexOf(l)).filter((i) => i !== -1);
            return idx.length && idx.length < LEVELS.length ? LEVELS[Math.max.apply(null, idx)] : '';
        };

        /** compact form in a slide-out: fields, record, save(fs) => Promise<{ok, data}> */
        function dialog(opts) {
            const fs = new OSPolicy.FieldSet(opts.fields, {onChange: opts.onChange});
            const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
            const okBtn = el('button', {type: 'button', class: 'btn btn-primary'}, [util.icon('fa-check'), el('span', {text: tr.ok})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr.cancel}));
            const submit = function() {
                fs.clearErrors();
                alertNode.hidden = true;
                const missing = fs.requiredErrors();
                if (Object.keys(missing).length) {
                    fs.showErrors(missing, '');
                    return;
                }
                okBtn.disabled = true;
                Promise.resolve(opts.save(fs)).then(function(res) {
                    okBtn.disabled = false;
                    if (res && res.ok && res.data && res.data.result === 'saved') {
                        layer.close();
                        opts.onSaved(res);
                        return;
                    }
                    const validations = res && res.data && res.data.validations ? res.data.validations : null;
                    const unmatched = validations ? fs.showErrors(validations, opts.prefix) : [];
                    util.clear(alertNode);
                    alertNode.appendChild(el('strong', {text: OSPolicy.i18n.saveFailed}));
                    unmatched.forEach((u) => alertNode.appendChild(el('div', {text: u[0] + ': ' + u[1]})));
                    alertNode.hidden = false;
                });
            };
            okBtn.addEventListener('click', submit);
            const layer = OSPolicy.Slideout.open({
                title: opts.title,
                size: 'narrow',
                body: [alertNode, el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (e) => {
                    e.preventDefault();
                    submit();
                }}}, rowsNode)],
                footer: [okBtn, cancelBtn],
                onKey: function(e) {
                    if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox' && layer.panel.contains(e.target)) {
                        submit();
                        return true;
                    }
                    return false;
                }
            });
            fs.setRecord(opts.record || {});
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            fs.focusFirst();
            return {fs: fs, layer: layer};
        }

        /* ---------- remote syslog servers ---------- */

        let remoteList = null;
        let autoApply = null;

        function openServer(row) {
            L.api.get(apiRemote + 'get_server/' + (row ? encodeURIComponent(row.uuid) : '')).then(function(res) {
                const rec = res.ok && res.data.server ? res.data.server : null;
                if (!rec) {
                    return;
                }
                const sel = (map) => Object.keys(map || {}).filter((k) => k !== '' && map[k].selected);
                const transport = sel(rec.transport)[0] || 'udp4';
                const programs = sel(rec.program);
                const known = Object.keys(rec.program || {});
                /* applications outside the log types are kept as they are */
                const extra = programs.filter((p) => !typeOf[p]);
                const certs = Object.keys(rec.certificate || {}).filter((k) => k !== '')
                    .map((k) => ({value: k, label: util.decodeEntities(rec.certificate[k].value)}));
                const record = {
                    enabled: String(rec.enabled),
                    description: util.decodeEntities(String(rec.description || '')),
                    hostname: String(rec.hostname || ''),
                    proto: transport.replace(/[46]$/, ''),
                    family: transport.slice(-1) === '6' ? '6' : '4',
                    port: String(rec.port || '514'),
                    certificate: sel(rec.certificate)[0] || '',
                    log_mode: programs.length ? 'specify' : 'all',
                    log_types: typesOf(programs),
                    min_level: minLevel(sel(rec.level)),
                    facility: sel(rec.facility),
                    rfc5424: String(rec.rfc5424)
                };
                const facilityRows = Object.keys(rec.facility || {}).filter((k) => k !== '')
                    .map((k) => ({value: k, label: k + ' - ' + util.decodeEntities(rec.facility[k].value)}));
                dialog({
                    title: row ? tr.editServer : tr.newServer,
                    prefix: 'server',
                    record: record,
                    fields: [
                        {id: 'enabled', type: 'switch', label: tr.status},
                        {id: 'description', type: 'text', label: tr.name},
                        {id: 'hostname', type: 'text', label: tr.server, hint: tr.serverHint, required: true},
                        {id: 'proto', type: 'toggle', label: tr.protocol,
                            options: [{value: 'udp', label: 'UDP'}, {value: 'tcp', label: 'TCP'}, {value: 'tls', label: 'TLS'}]},
                        {id: 'family', type: 'toggle', label: tr.family, options: [{value: '4', label: 'IPv4'}, {value: '6', label: 'IPv6'}]},
                        {id: 'port', type: 'number', label: tr.port, required: true},
                        {id: 'certificate', type: 'select', label: tr.cert, help: tr.certHelp, visibleWhen: {field: 'proto', is: 'tls'},
                            options: [{value: '', label: tr.noCert}].concat(certs)},
                        {id: 'log_mode', type: 'toggle', label: tr.logTypes, help: tr.logTypesHelp,
                            options: [{value: 'all', label: tr.all}, {value: 'specify', label: tr.specify}]},
                        {id: 'log_types', type: 'picker', label: '', noLabel: true, required: true, visibleWhen: {field: 'log_mode', is: 'specify'},
                            picker: {title: tr.selectTypes, emptyLabel: tr.selectTypes,
                                sources: [{id: 'types', label: tr.logTypes, rows: TYPES.map((t) => ({value: t.value, label: t.label}))}]}},
                        {id: 'min_level', type: 'select', label: tr.severity, help: tr.severityHelp,
                            options: [{value: '', label: tr.allSeverities}].concat(LEVELS.slice(0, -1).map((l) => ({value: l, label: LEVEL_LABELS[l]})))},
                        {id: 'facility', type: 'picker', label: tr.facility, help: tr.facilityHelp,
                            picker: {title: tr.selectFacilities, emptyLabel: tr.allFacilities,
                                sources: [{id: 'facilities', label: tr.facility, rows: facilityRows}]}},
                        {id: 'rfc5424', type: 'switch', label: tr.rfc5424, help: tr.rfc5424Help}
                    ],
                    save: (fs) => {
                        const v = fs.values;
                        let program = [];
                        if (v.log_mode === 'specify') {
                            TYPES.filter((t) => (v.log_types || []).indexOf(t.value) !== -1)
                                .forEach((t) => { program = program.concat(t.programs.filter((p) => known.indexOf(p) !== -1)); });
                            program = program.concat(extra);
                        }
                        const level = v.min_level ? LEVELS.slice(0, LEVELS.indexOf(v.min_level) + 1) : [];
                        const server = {
                            enabled: v.enabled, description: v.description, hostname: v.hostname,
                            transport: v.proto + v.family, port: v.port, certificate: v.proto === 'tls' ? v.certificate : '',
                            program: program.join(','), level: level.join(','), facility: (v.facility || []).join(','), rfc5424: v.rfc5424
                        };
                        return L.api.post(row ? apiRemote + 'set_server/' + encodeURIComponent(row.uuid) : apiRemote + 'add_server', {server: server});
                    },
                    onSaved: (res) => { autoApply.handle(res); remoteList.reload(); }
                });
            });
        }

        /* udp4 -> UDP (IPv4) */
        const transportText = (t) => {
            const m = /^(udp|tcp|tls)([46])$/.exec(String(t || ''));
            return m ? m[1].toUpperCase() + ' (IPv' + m[2] + ')' : String(t || '');
        };

        function typesText(r) {
            const programs = split(r.program);
            if (!programs.length) {
                return [tr.all];
            }
            const names = TYPES.filter((t) => t.programs.some((p) => programs.indexOf(p) !== -1)).map((t) => t.short);
            const other = programs.filter((p) => !typeOf[p]);
            return other.length ? names.concat([OSPolicy.fmt(tr.typeOther, other.join(', '))]) : names;
        }

        function remoteBlock() {
            const box = el('div', {class: 'osprs-remote', id: 'remote_box'}, [
                el('p', {class: 'ospl-muted', text: tr.remoteHelp}),
                el('div', {id: 'remote_list'})
            ]);
            window.setTimeout(() => {
                autoApply = OSPolicy.AutoApply.attach('#remote_box', {retryUrl: apiRemote + 'apply', onApplied: () => remoteList.reload()});
                remoteList = new L('#remote_list', {
                    id: 'report_remote',
                    responsive: true,
                    load: () => L.api.search(apiRemote + 'search_server').then((rows) => rows || []),
                    columns: [
                        {
                            id: 'description', title: tr.name, minWidth: 140, grow: 1, fixed: true,
                            render: (r) => O.nameCell(util.decodeEntities(r.description || r.hostname), 'fa-server'),
                            text: (r) => util.decodeEntities(r.description || r.hostname)
                        },
                        {id: 'hostname', title: tr.server, minWidth: 160, grow: 1, priority: 0, text: (r) => r.hostname + ':' + r.port},
                        {id: 'transport', title: tr.protocol, minWidth: 100, grow: 0.5, priority: 2, text: (r) => transportText(r.transport)},
                        {
                            id: 'program', title: tr.logTypes, minWidth: 160, grow: 1.5, priority: 1,
                            render: (r) => el('span', {class: 'osprs-types'}, typesText(r).map((t) => el('span', {class: 'osprs-type', text: t}))),
                            text: (r) => typesText(r).join(', ')
                        },
                        {
                            id: 'level', title: tr.severity, minWidth: 110, grow: 0.6, priority: 3,
                            text: (r) => { const m = minLevel(split(r.level)); return m ? LEVEL_LABELS[m] : tr.all; }
                        },
                        {
                            id: 'enabled', title: tr.status, minWidth: 100, grow: 0.5, priority: 4,
                            render: (r) => el('span', {class: 'osprs-status' + (r.enabled === '1' ? ' is-on' : '')}, [
                                util.icon(r.enabled === '1' ? 'fa-check-circle' : 'fa-minus-circle'),
                                el('span', {text: ' ' + (r.enabled === '1' ? tr.enabledState : tr.disabledState)})]),
                            text: (r) => (r.enabled === '1' ? tr.enabledState : tr.disabledState)
                        }
                    ],
                    isDisabled: (r) => r.enabled !== '1',
                    primaryColumn: 'description',
                    label: (r) => util.decodeEntities(r.description || r.hostname),
                    actions: {
                        create: () => openServer(null),
                        edit: (row) => openServer(row),
                        toggle: (rows, enable) => autoApply.batch(rows, (row) =>
                            L.api.post(apiRemote + 'toggle_server/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'))
                        ).then(() => remoteList.reload()),
                        remove: (rows) => autoApply.batch(rows, (row) =>
                            L.api.post(apiRemote + 'del_server/' + encodeURIComponent(row.uuid))
                        ).then(() => remoteList.reload())
                    },
                    empty: {text: tr.remoteEmpty, createLabel: tr.remoteCreate}
                });
                remoteList.reload();
            }, 0);
            return box;
        }
        let remoteNode = null;

        /* ---------- settings form ---------- */

        O.page('#settings_page');
        O.formUi();
        OSPolicy.AutoApply.attach('#settings_page', {flashKey: flashKey});
        const sessionOn = {field: 'enabled', is: '1'};
        const form = new OSPolicy.Form('#settings_editor', {
            modelKey: 'settings',
            getUrl: '/api/policy_report/settings/get_page/',
            setUrl: '/api/policy_report/settings/set_page/',
            uuid: 'general',
            title: tr.title,
            returnUrl: '/ui/policy_report/settings',
            sections: [
                {
                    id: 'session', title: tr.sectionSession, fields: [
                        {id: 'enabled', type: 'switch', label: tr.enabled, help: tr.enabledHelp},
                        {id: 'local_traffic', type: 'switch', label: tr.localTraffic, help: tr.localTrafficHelp, visibleWhen: sessionOn},
                        {id: 'unlogged_flows', type: 'switch', label: tr.unlogged, help: tr.unloggedHelp, visibleWhen: sessionOn},
                        {id: 'events', type: 'switch', label: tr.events, help: tr.eventsHelp, visibleWhen: sessionOn},
                        {id: 'events_debug', type: 'switch', label: tr.eventsDebug, help: tr.eventsDebugHelp, advanced: true,
                            visibleWhen: (v) => v.enabled === '1' && v.events === '1'},
                        {id: 'flow_port', type: 'number', label: tr.flowPort, help: tr.flowPortHelp, required: true, advanced: true, visibleWhen: sessionOn}
                    ]
                },
                {
                    id: 'local', title: tr.sectionLocal, fields: [
                        {id: 'retention_days', type: 'number', label: tr.retention, help: tr.retentionHelp, required: true},
                        {id: 'max_size', type: 'number', label: tr.maxSize, help: tr.maxSizeHelp, required: true},
                        {id: 'system_days', type: 'number', label: tr.systemDays, help: tr.systemDaysHelp, required: true},
                        {id: 'system_file_size', type: 'number', label: tr.systemSize, help: tr.systemSizeHelp, hint: tr.noLimit, advanced: true}
                    ]
                },
                {
                    id: 'remote', title: tr.sectionRemote, fields: [
                        {
                            id: 'remote_servers', type: 'static', local: true, label: '', noLabel: true, className: 'osprs-wide-row',
                            render: () => { remoteNode = remoteNode || remoteBlock(); return remoteNode; }
                        }
                    ]
                },
                {
                    id: 'prefs', title: tr.sectionPrefs, fields: [
                        {id: 'dns', type: 'switch', label: tr.dns, help: tr.dnsHelp},
                        {id: 'suricata', type: 'switch', label: tr.suricata, help: tr.suricataHelp},
                        {id: 'geoip', type: 'switch', label: tr.geoip, help: tr.geoipHelp}
                    ]
                }
            ],
            onSaved: (data) => {
                OSPolicy.AutoApply.flash(flashKey, data);
                window.location.reload();
            },
            onCancel: () => { window.location.reload(); },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: () => '/api/policy_report/settings/set_page/general',
                links: [
                    {href: '/ui/policy_report/forward', icon: 'fa-exchange', text: tr.forward},
                    {href: '/ui/policy_report/local', icon: 'fa-home', text: tr.local},
                    {href: '/ui/policy_report/events', icon: 'fa-bell', text: tr.eventsPage},
                    {href: '/ui/policy_report/security', icon: 'fa-shield', text: tr.securityPage}
                ]
            }),
            onLoaded: (f) => { O.compactHelp(f); }
        });
        form.load();
    });
</script>

<div class="content-box ospl-page" id="settings_page">
    <div id="settings_editor"></div>
</div>
