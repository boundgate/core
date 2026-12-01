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
 * Network > Diagnostics (views/OPNsense/PolicyDiag/index.volt), tabs like the reference firewall:
 *   #capture   Packet Capture: captures (list), new capture (slide-out), live decoded view, pcap download
 *   #flow      Debug Flow: trace a packet through routing, policies, SD-WAN, inspection and NAT; live mode follows
 *              real packets in the pf log with the rule that logged them
 *   #tools     Ping / Traceroute / DNS lookup from an interface or SD-WAN member (each member side by side)
 *   #route     Route Lookup: policy route, routing table, SD-WAN rule and member
 *   #sessions  Sessions: the state table, filters, end selected sessions
 *
 *   OSPolicy.Diag.init(strings)
 *
 * Every value from the server is inserted as text (OSP.util.el), never as markup.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const api = OSP.List.api;
    const API = '/api/policy_diag/';
    const STORE = 'ospolicy.diag.';

    const defaults = {
        auto: 'Automatic',
        autoRoute: 'Automatic (route to the source)',
        any: 'Any',
        other: 'Other',
        interface: 'Interface',
        name: 'Name',
        status: 'Status',
        packets: 'Packets',
        size: 'Size',
        started: 'Started',
        filter: 'Filter',
        filters: 'Filters',
        none: 'none',
        newCapture: 'New packet capture',
        startCapture: 'Start capture',
        stop: 'Stop',
        view: 'View',
        download: 'Download pcap',
        remove: 'Delete',
        close: 'Close',
        refresh: 'Refresh',
        running: 'Running',
        stopped: 'Completed',
        reasonCount: 'packet limit reached',
        reasonTime: 'time limit reached',
        reasonSize: 'size limit reached',
        reasonDisk: 'stopped: low disk space',
        reasonUser: 'stopped',
        reasonError: 'failed',
        maxPackets: 'Maximum captured packets',
        maxSeconds: 'Maximum duration (seconds)',
        hosts: 'Host',
        hostsHint: 'Address or network, e.g. 192.0.2.10',
        addHost: 'Add host',
        badHost: 'Enter an IP address or a network.',
        ports: 'Port',
        portsHint: 'Port or range, e.g. 443',
        addPort: 'Add port',
        badPort: 'Enter a port (1-65535) or a range, e.g. 8000-8080.',
        protocol: 'Protocol',
        protocolNumber: 'Protocol name or number',
        ipVersion: 'IP version',
        vlan: 'VLAN ID',
        nonIp: 'Include non-IP packets',
        snaplen: 'Bytes per packet',
        excludeSelf: 'Exclude my own GUI session',
        guiWarning: 'Your own browser session to this firewall runs over this interface. The exclusion of your own session keeps the capture from capturing its own display traffic.',
        captureLimits: 'Up to %s captures are kept, %s packets and %s per capture. Each capture is removed one day after it ends, and at every restart.',
        noCaptures: 'No packet captures.',
        captureOf: 'Capture %s',
        shownOf: '%s packets shown',
        moreRows: 'Show more',
        latestOnly: 'Only the latest %s packets are shown, download the pcap for all of them.',
        time: 'Time',
        source: 'Source',
        destination: 'Destination',
        length: 'Length',
        info: 'Info',
        noPackets: 'No packets yet.',
        // debug flow
        traceTitle: 'Trace a packet',
        liveTitle: 'Follow live packets',
        modeTrace: 'Trace',
        modeLive: 'Live (pf log)',
        incoming: 'Incoming interface',
        sourceHint: 'IPv4 or IPv6 address',
        sourcePort: 'Source port',
        destinationHint: 'IP address or host name',
        destinationPort: 'Destination port',
        portOptional: 'Optional',
        icmpType: 'ICMP type',
        startFlow: 'Start debug flow',
        tracing: 'Tracing...',
        copyText: 'Copy as text',
        copied: 'Copied',
        open: 'Open',
        checked: '%s checked',
        numberPackets: 'Number of packets',
        liveHelp: 'Shows the packets the firewall logs (policies with logging, implicit deny, Local-In with logging, protections) with the rule that decided them. Traffic of rules without logging does not appear: use the trace for those.',
        action: 'Action',
        rule: 'Rule',
        decidedBy: 'Decided by',
        direction: 'Direction',
        traceThis: 'Trace this packet',
        waiting: 'Waiting for packets...',
        liveDone: 'Finished: %s packets',
        failed: 'The request failed.',
        resultMatch: 'matches',
        resultNomatch: 'no match',
        resultSkipped: 'skipped',
        // tools
        tool: 'Tool',
        ping: 'Ping',
        traceroute: 'Traceroute',
        dnsLookup: 'DNS lookup',
        target: 'Target',
        targetHint: 'IP address or host name',
        count: 'Count',
        packetSize: 'Packet size',
        maxHops: 'Maximum hops',
        icmpProbes: 'Use ICMP probes',
        sourceAuto: 'Automatic (routing table)',
        eachMember: 'Each SD-WAN member (side by side)',
        memberTable: 'routing table %s',
        run: 'Run',
        recordType: 'Record type',
        dnsServer: 'DNS server',
        dnsServerHint: 'Empty: the DNS servers this firewall uses for its own lookups',
        answers: 'Answers',
        noAnswers: 'No answer records.',
        queryTime: '%s ms, server %s',
        ipv4: 'IPv4',
        ipv6: 'IPv6',
        // route lookup
        lookup: 'Look up',
        routeHelp: 'The route a session would take: policy routes first, then the routing table. Towards an SD-WAN zone, with a source (or incoming interface) the firewall policy, the SD-WAN rule and the member a new session uses.',
        // sessions
        sessionsTotal: '%s sessions',
        statesUsage: '%s of %s states',
        endSessions: 'End sessions',
        endTitle: 'End sessions',
        endMessage: 'End the %s selected session(s)? The applications reconnect if they need to.',
        endDone: '%s session(s) ended.',
        endRefused: '%s of your own management session(s) were not ended.',
        protectedHelp: 'Your own management session: it can not be ended here.',
        incomingShort: 'Incoming',
        outgoingShort: 'Outgoing',
        natSource: 'NAT source',
        policy: 'Policy',
        state: 'State',
        bytes: 'Bytes',
        duration: 'Duration',
        expires: 'Expires',
        sourcePortShort: 'Source port',
        destinationPortShort: 'Destination port',
        apply: 'Apply',
        clear: 'Clear',
        allInterfaces: 'All interfaces',
        truncated: 'Only the first %s matching sessions are listed, narrow the filter.',
        filterSource: 'Filter by source',
        filterDestination: 'Filter by destination'
    };
    let tr = Object.assign({}, defaults);

    function fmt(text) {
        const args = Array.prototype.slice.call(arguments, 1);
        let i = 0;
        return String(text).replace(/%s/g, () => String(args[i++] ?? ''));
    }

    function bytes(value) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = Number(value) || 0;
        let u = 0;
        while (v >= 1024 && u < units.length - 1) {
            v /= 1024;
            u++;
        }
        return (u === 0 ? String(v) : v.toFixed(1)) + ' ' + units[u];
    }

    function stamp(epoch) {
        if (!epoch) {
            return '';
        }
        const d = new Date(epoch * 1000);
        const pad = (n) => String(n).padStart(2, '0');
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    function remember(key, value) {
        try {
            sessionStorage.setItem(STORE + key, JSON.stringify(value));
        } catch (e) { /* storage full or disabled */ }
    }

    function recall(key) {
        try {
            const value = JSON.parse(sessionStorage.getItem(STORE + key) || 'null');
            return value && typeof value === 'object' ? value : {};
        } catch (e) {
            return {};
        }
    }

    function button(cls, iconCls, label, onClick, title) {
        return el('button', {type: 'button', class: 'btn ' + cls, title: title || undefined, on: {click: onClick}},
            [iconCls ? icon(iconCls) : null, label ? el('span', {text: label}) : null]);
    }

    function ipCell(addr, port) {
        if (!addr) {
            return el('span', {text: ''});
        }
        return el('span', {class: 'pdg-ip'}, [
            el('span', {text: addr, dataset: {osplCard: 'ip', value: addr}, tabindex: '0'}),
            port ? el('span', {class: 'pdg-port', text: ':' + port}) : null
        ]);
    }

    function intfCell(key, label) {
        if (!label) {
            return el('span', {text: ''});
        }
        return el('span', key ? {text: label, dataset: {osplCard: 'intf', value: key}, tabindex: '0'} : {text: label});
    }

    /** form card: title, fieldset rows, alert, action buttons */
    function card(title, fs, actions, extra) {
        const rows = el('div', {class: 'osp-rows osp-rows--compact'});
        const alert = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
        const form = el('form', {class: 'osp-form osp-form--compact pdg-form', novalidate: true}, [alert, rows]);
        fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
        fs.updateVisibility();
        const node = el('section', {class: 'pdg-card'}, [
            title ? el('h2', {class: 'pdg-card-title', text: title}) : null,
            extra || null,
            form,
            el('div', {class: 'pdg-actions'}, actions)
        ]);
        return {node: node, form: form, alert: alert, rows: rows};
    }

    /** POST with validations shown on the fieldset; resolves the data of a successful answer, null otherwise */
    function submit(url, key, fs, formCard, payload) {
        fs.clearErrors();
        formCard.alert.hidden = true;
        const missing = fs.requiredErrors ? fs.requiredErrors() : {};
        if (missing && Object.keys(missing).length) {
            fs.showErrors(missing);
            return Promise.resolve(null);
        }
        const body = {};
        body[key] = payload;
        return api.post(url, body).then(function (res) {
            const data = res.data || {};
            if (data.validations) {
                const unmatched = fs.showErrors(data.validations, key) || [];
                if (unmatched.length) {
                    formCard.alert.textContent = unmatched.map((u) => u[1]).join(' ');
                    formCard.alert.hidden = false;
                }
                return null;
            }
            if (!res.ok || data.status !== 'ok') {
                formCard.alert.textContent = data.detail ? data.message + ' (' + data.detail + ')' : (data.message || tr.failed);
                formCard.alert.hidden = false;
                return null;
            }
            return data;
        });
    }

    /* host / port filters: one entry per row (shared multitext field), sent comma separated; max as the API allows */
    function hostList(max) {
        return {id: 'hosts', type: 'multitext', ip: 'network', label: tr.hosts, hint: tr.hostsHint, max: max, addLabel: tr.addHost,
            validateItem: (v) => (util.addressFamily(v) && v.indexOf('%') === -1 ? '' : tr.badHost)};
    }

    function portList(max) {
        return {id: 'ports', type: 'multitext', label: tr.ports, hint: tr.portsHint, max: max, addLabel: tr.addPort,
            validateItem: (v) => (util.isPortRange(v) ? '' : tr.badPort)};
    }

    function values(fs) {
        const result = {};
        fs.fields.forEach((f) => {
            const v = fs.isVisible(f) ? fs.get(f.id) : '';
            result[f.id] = Array.isArray(v) ? v.join(',') : (v === true ? '1' : (v === false ? '0' : String(v ?? '').trim()));
        });
        return result;
    }

    /* ------------------------------------------------------------------------------------ */
    /* decision chain (debug flow and route lookup)                                          */
    /* ------------------------------------------------------------------------------------ */

    const STEP_ICON = {ok: 'fa-check-circle', info: 'fa-info-circle', warn: 'fa-exclamation-triangle', deny: 'fa-ban', skip: 'fa-minus-circle'};

    /* L.api answers are decoded already (OSPolicy.util.decodeResponse), every string below is inserted as text */
    function plain(value) {
        return String(value ?? '');
    }

    function decodeResult(data) {
        if (data.verdict) {
            data.verdict.text = plain(data.verdict.text);
        }
        (data.steps || []).forEach(function (step) {
            step.title = plain(step.title);
            if (step.action) {
                step.action.text = plain(step.action.text);
                step.action.href = plain(step.action.href);
            }
            step.lines = (step.lines || []).map(plain);
            (step.checks || []).forEach(function (c) {
                c.name = plain(c.name);
                c.reason = plain(c.reason);
            });
        });
        return data;
    }

    function renderSteps(target, data) {
        util.clear(target);
        decodeResult(data);
        const lines = [];
        if (data.verdict) {
            const ok = data.verdict.action === 'accept';
            const deny = data.verdict.action === 'deny';
            target.appendChild(el('div', {class: ['pdg-verdict', ok ? 'is-accept' : (deny ? 'is-deny' : 'is-info')], role: 'status'}, [
                icon(ok ? 'fa-check-circle' : (deny ? 'fa-ban' : 'fa-question-circle')),
                el('strong', {text: data.verdict.text})
            ]));
            lines.push('# ' + data.verdict.text);
        }
        const list = el('ol', {class: 'pdg-steps'});
        (data.steps || []).forEach(function (step, i) {
            const checks = step.checks || [];
            lines.push(String(i + 1).padStart(2, '0') + ' ' + step.title);
            (step.lines || []).forEach((l) => lines.push('     ' + l));
            if (step.action) {
                lines.push('     ' + step.action.text);
            }
            checks.forEach((c) => lines.push('     checked ' + c.name + ': ' + (c.result === 'match' ? tr.resultMatch : c.result + (c.reason ? ', ' + c.reason : ''))));
            const body = el('div', {class: 'pdg-step-body'}, [
                el('div', {class: 'pdg-step-title'}, [
                    el('span', {text: step.title}),
                    step.link ? el('a', {class: 'pdg-step-link', href: step.link, title: tr.open}, [icon('fa-external-link')]) : null
                ]),
                (step.lines || []).length ? el('ul', {class: 'pdg-step-lines'}, step.lines.map((l) => el('li', {text: l}))) : null,
                step.action && /^\/ui\//.test(step.action.href || '') ? el('a', {class: 'pdg-step-action', href: step.action.href}, [
                    icon('fa-search'), el('span', {text: ' ' + step.action.text})
                ]) : null,
                checks.length ? el('details', {class: 'pdg-checks'}, [
                    el('summary', {text: fmt(tr.checked, checks.length)}),
                    el('ol', {}, checks.map((c) => el('li', {class: 'is-' + c.result}, [
                        icon(c.result === 'match' ? 'fa-check-circle' : (c.result === 'skipped' ? 'fa-minus-circle' : 'fa-circle-o')),
                        el('span', {class: 'pdg-check-name', text: c.name}),
                        el('span', {class: 'pdg-check-reason', text: c.result === 'match' ? tr.resultMatch :
                            (c.reason || (c.result === 'skipped' ? tr.resultSkipped : tr.resultNomatch))}),
                        (c.notes || []).length ? el('span', {class: 'pdg-check-note', text: c.notes.join(', ')}) : null
                    ])))
                ]) : null
            ]);
            list.appendChild(el('li', {class: ['pdg-step', 'is-' + step.status, 'pdg-step--' + step.id]}, [
                el('span', {class: 'pdg-step-icon', 'aria-hidden': 'true'}, icon(STEP_ICON[step.status] || 'fa-circle')),
                body
            ]));
        });
        target.appendChild(list);
        const copy = button('btn-default btn-xs pdg-copy', 'fa-clipboard', tr.copyText, function () {
            navigator.clipboard.writeText(lines.join('\n')).then(() => {
                copy.querySelector('span').textContent = tr.copied;
                setTimeout(() => { copy.querySelector('span').textContent = tr.copyText; }, 1500);
            });
        });
        target.appendChild(el('div', {class: 'pdg-result-tools'}, copy));
    }

    /* ------------------------------------------------------------------------------------ */
    /* shared data                                                                          */
    /* ------------------------------------------------------------------------------------ */

    let ifPromise = null;
    function interfaces() {
        if (!ifPromise) {
            ifPromise = api.get(API + 'capture/interfaces', {}, true).then((res) => (res.ok ? res.data : {interfaces: []}));
        }
        return ifPromise;
    }

    /* ------------------------------------------------------------------------------------ */
    /* Packet Capture                                                                       */
    /* ------------------------------------------------------------------------------------ */

    function capturePanel(root) {
        const viewer = el('div', {class: 'pdg-viewer', hidden: true});
        const notice = el('div', {class: 'pdg-note'});
        const listNode = el('div', {id: 'pdg_capture_list'});
        root.appendChild(notice);
        root.appendChild(listNode);
        root.appendChild(viewer);
        let limits = null;
        let viewing = null;
        let pollTimer = null;
        let listTimer = null;

        const reasonText = (job) => {
            if (job.status === 'running') {
                return tr.running;
            }
            const map = {count: tr.reasonCount, time: tr.reasonTime, size: tr.reasonSize, disk: tr.reasonDisk, user: tr.reasonUser, error: tr.reasonError};
            return tr.stopped + (map[job.reason] ? ' (' + map[job.reason] + ')' : '');
        };

        const list = new OSP.List('#pdg_capture_list', {
            id: 'diag_captures',
            load: () => api.get(API + 'capture/list', {}, true).then(function (res) {
                const data = res.data || {};
                limits = data.limits || limits;
                if (limits) {
                    notice.textContent = fmt(tr.captureLimits, limits.kept, Number(limits.count).toLocaleString(), bytes(limits.bytes));
                }
                const rows = (data.jobs || []).map((j) => Object.assign({uuid: j.id}, j));
                clearTimeout(listTimer);
                if (rows.some((r) => r.status === 'running')) {
                    listTimer = setTimeout(() => list.reload(), 2000);
                }
                return rows;
            }),
            columns: [
                {id: 'name', title: tr.name, minWidth: 160, grow: 1.2, fixed: true, text: (r) => r.name},
                {id: 'interface', title: tr.interface, minWidth: 140, render: (r) => intfCell(r.interface, r.interface_label), text: (r) => r.interface_label},
                {id: 'filter', title: tr.filter, minWidth: 200, grow: 1.5, render: (r) => el('code', {class: 'pdg-filter', text: r.filter || tr.none}), text: (r) => r.filter},
                {id: 'status', title: tr.status, minWidth: 180, render: (r) => el('span', {class: 'pdg-status is-' + r.status}, [
                    icon(r.status === 'running' ? 'fa-circle-o-notch fa-spin' : (r.reason === 'error' ? 'fa-exclamation-triangle' : 'fa-check')),
                    el('span', {text: reasonText(r)})
                ]), text: reasonText},
                {id: 'packets', title: tr.packets, minWidth: 90, align: 'right', text: (r) => (r.packets === null || r.packets === undefined ? '' : String(r.packets))},
                {id: 'size', title: tr.size, minWidth: 90, align: 'right', text: (r) => bytes(r.size)},
                {id: 'started', title: tr.started, minWidth: 150, text: (r) => stamp(r.started)}
            ],
            primaryColumn: 'name',
            selectionToolbar: false,
            isDisabled: () => false,
            label: (r) => r.name,
            leftTools: [
                {icon: 'fa-plus', label: tr.newCapture, onClick: () => newCapture()},
                {icon: 'fa-eye', label: tr.view, onClick: () => { const r = list.selected()[0]; if (r) { view(r); } }},
                {icon: 'fa-stop', label: tr.stop, onClick: () => list.selected().forEach((r) => stop(r.id))},
                {icon: 'fa-download', label: tr.download, onClick: () => { const r = list.selected()[0]; if (r) { download(r.id); } }}
            ],
            tools: [{icon: 'fa-refresh', title: tr.refresh, onClick: () => list.reload()}],
            actions: {
                edit: (row) => view(row),
                remove: (rows) => Promise.all(rows.map((r) => api.post(API + 'capture/remove/' + r.id, {}))).then(function () {
                    if (viewing && rows.some((r) => r.id === viewing.id)) {
                        closeViewer();
                    }
                    list.reload();
                })
            },
            empty: {text: tr.noCaptures}
        });
        list.reload();

        function stop(id) {
            api.post(API + 'capture/stop/' + id, {}).then(() => list.reload());
        }

        function download(id) {
            window.location.href = API + 'capture/download/' + encodeURIComponent(id);
        }

        function newCapture() {
            interfaces().then(function (info) {
                const last = recall('capture');
                const ifs = info.interfaces || [];
                const fields = [
                    {id: 'interface', type: 'select', label: tr.interface, required: true, options: ifs.map((i) => ({value: i.value, label: i.label})),
                        default: last.interface || (ifs[0] && ifs[0].value)},
                    {id: 'name', label: tr.name},
                    {id: 'count', type: 'number', label: tr.maxPackets, default: last.count || '1000'},
                    {id: 'seconds', type: 'number', label: tr.maxSeconds, default: last.seconds || '60'},
                    {id: 'filters', type: 'switch', label: tr.filters, default: last.filters === '1' ? '1' : '0'},
                    Object.assign(hostList(8), {visibleWhen: {field: 'filters', is: '1'}, default: last.hosts || ''}),
                    Object.assign(portList(8), {visibleWhen: {field: 'filters', is: '1'}, default: last.ports || ''}),
                    {id: 'protocol', type: 'select', label: tr.protocol, visibleWhen: {field: 'filters', is: '1'}, default: last.protocol || '',
                        options: [{value: '', label: tr.any}, {value: 'tcp', label: 'TCP'}, {value: 'udp', label: 'UDP'}, {value: 'icmp', label: 'ICMP'},
                            {value: 'icmp6', label: 'ICMPv6'}, {value: 'esp', label: 'ESP'}, {value: 'gre', label: 'GRE'}, {value: 'ospf', label: 'OSPF'},
                            {value: 'vrrp', label: 'VRRP / CARP'}, {value: 'sctp', label: 'SCTP'}]},
                    {id: 'family', type: 'toggle', label: tr.ipVersion, visibleWhen: {field: 'filters', is: '1'}, default: last.family || 'any',
                        options: [{value: 'any', label: tr.any}, {value: 'ip', label: tr.ipv4}, {value: 'ip6', label: tr.ipv6}]},
                    {id: 'vlan', type: 'number', label: tr.vlan, visibleWhen: {field: 'filters', is: '1'}, default: last.vlan || ''},
                    {id: 'nonip', type: 'switch', label: tr.nonIp, visibleWhen: {field: 'filters', is: '1'}, default: last.nonip === '1' ? '1' : '0'},
                    {id: 'snaplen', type: 'number', label: tr.snaplen, default: last.snaplen || '1600'},
                    {id: 'exclude_self', type: 'switch', label: tr.excludeSelf, default: last.exclude_self === '0' ? '0' : '1'}
                ];
                const fs = new OSP.FieldSet(fields, {idPrefix: 'pdgc'});
                const rec = {};
                fields.forEach((f) => { rec[f.id] = f.default; });
                fs.setRecord(rec);
                const warn = el('div', {class: 'alert alert-warning pdg-warning', role: 'status', hidden: true},
                    [icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.guiWarning})]);
                const startBtn = button('btn-primary', 'fa-play', tr.startCapture, () => start());
                const formCard = card('', fs, [], warn);
                const layer = OSP.Slideout.open({
                    title: tr.newCapture, size: 'narrow', body: [formCard.node],
                    footer: [startBtn, button('btn-default', null, tr.close, () => layer.close())]
                });
                const checkGui = () => { warn.hidden = fs.get('interface') !== info.gui_interface; };
                fs.opts.onChange = checkGui;
                checkGui();
                function start() {
                    const v = values(fs);
                    v.filters = fs.get('filters');
                    remember('capture', v);
                    startBtn.disabled = true;
                    submit(API + 'capture/start', 'capture', fs, formCard, v).then(function (data) {
                        startBtn.disabled = false;
                        if (data) {
                            layer.close();
                            list.reload();
                            setTimeout(() => view({id: data.id, uuid: data.id, name: v.name || '', status: 'running'}), 400);
                        }
                    });
                }
            });
        }

        function closeViewer() {
            clearTimeout(pollTimer);
            viewing = null;
            viewer.hidden = true;
            util.clear(viewer);
        }

        function view(job) {
            closeViewer();
            viewer.hidden = false;
            const state = {id: job.id, offset: 0, rows: 0, running: true};
            viewing = state;
            const title = el('h2', {class: 'pdg-card-title', text: fmt(tr.captureOf, job.name || job.id)});
            const status = el('span', {class: 'pdg-status'});
            const count = el('span', {class: 'pdg-count'});
            const stopBtn = button('btn-default btn-sm', 'fa-stop', tr.stop, () => stop(job.id));
            const head = el('div', {class: 'pdg-viewer-head'}, [title, status, count, el('span', {class: 'pdg-spacer'}),
                stopBtn, button('btn-default btn-sm', 'fa-download', tr.download, () => download(job.id)),
                button('btn-default btn-sm', 'fa-times', tr.close, () => closeViewer())]);
            const tbody = el('tbody');
            const table = el('table', {class: 'table table-condensed pdg-packets'}, [
                el('thead', {}, el('tr', {}, [tr.time, tr.source, tr.destination, tr.protocol, tr.length, tr.info].map((h, i) =>
                    el('th', {text: h, class: i === 0 ? 'pdg-col-time' : undefined})).concat([el('th', {class: 'pdg-col-n', text: '#'})]))),
                tbody
            ]);
            const empty = el('div', {class: 'pdg-empty', text: tr.noPackets});
            const more = button('btn-default btn-sm', 'fa-angle-double-down', tr.moreRows, () => poll(true));
            more.hidden = true;
            const cap = el('div', {class: 'pdg-note', hidden: true});
            viewer.appendChild(el('section', {class: 'pdg-card pdg-card--wide'}, [head, cap, table, empty, more]));
            const MAX_ROWS = 1000;

            function addRow(p) {
                ['info', 'raw', 'proto', 'type'].forEach((k) => { if (p[k]) { p[k] = plain(p[k]); } });
                const tr1 = el('tr', {class: 'pdg-pkt', on: {click: () => {
                    const next = tr1.nextSibling;
                    if (next && next.classList.contains('pdg-pkt-detail')) {
                        next.remove();
                        return;
                    }
                    tbody.insertBefore(el('tr', {class: 'pdg-pkt-detail'}, el('td', {colspan: '7'}, [
                        p.smac ? el('div', {class: 'pdg-mono', text: p.smac + ' → ' + p.dmac + (p.vlan ? '  vlan ' + p.vlan : '') + '  ' + (p.type || '')}) : null,
                        el('div', {class: 'pdg-mono', text: p.raw})
                    ])), tr1.nextSibling);
                }}}, [
                    el('td', {class: 'pdg-col-time', text: (p.time || '').substring(11)}),
                    el('td', {}, p.src ? ipCell(p.src, p.sport) : el('span', {text: p.smac || ''})),
                    el('td', {}, p.dst ? ipCell(p.dst, p.dport) : el('span', {text: p.dmac || ''})),
                    el('td', {text: p.proto || p.type || ''}),
                    el('td', {class: 'pdg-num', text: p.length ? String(p.length) : ''}),
                    el('td', {class: 'pdg-info', text: p.info || p.raw}),
                    el('td', {class: 'pdg-col-n', text: String(p.n)})
                ]);
                tbody.appendChild(tr1);
                state.rows++;
                while (tbody.querySelectorAll('tr.pdg-pkt').length > MAX_ROWS) {
                    const first = tbody.querySelector('tr.pdg-pkt');
                    if (first.nextSibling && first.nextSibling.classList.contains('pdg-pkt-detail')) {
                        first.nextSibling.remove();
                    }
                    first.remove();
                    cap.hidden = false;
                    cap.textContent = fmt(tr.latestOnly, MAX_ROWS);
                }
            }

            function poll(manual) {
                if (viewing !== state) {
                    return;
                }
                api.get(API + 'capture/read/' + encodeURIComponent(job.id), {offset: state.offset, limit: 500}, true).then(function (res) {
                    if (viewing !== state) {
                        return;
                    }
                    const data = res.data || {};
                    if (data.status !== 'ok') {
                        status.textContent = data.message || tr.failed;
                        return;
                    }
                    (data.rows || []).forEach(addRow);
                    state.offset = data.next;
                    const jobInfo = data.job || {};
                    state.running = jobInfo.status === 'running';
                    util.clear(status);
                    status.className = 'pdg-status is-' + jobInfo.status;
                    util.append(status, [icon(state.running ? 'fa-circle-o-notch fa-spin' : 'fa-check'), el('span', {text: ' ' + reasonText(jobInfo)})]);
                    count.textContent = fmt(tr.shownOf, state.offset) + (jobInfo.packets ? ' / ' + jobInfo.packets : '') + ' · ' + bytes(jobInfo.size);
                    stopBtn.hidden = !state.running;
                    empty.hidden = state.offset > 0;
                    const full = (data.rows || []).length >= 500;
                    more.hidden = state.running || !full;
                    if (state.running || (full && !manual && state.offset < 2000)) {
                        pollTimer = setTimeout(() => poll(false), state.running ? 1000 : 50);
                    } else if (!state.running) {
                        list.reload();
                    }
                });
            }
            poll(false);
            viewer.scrollIntoView({behavior: 'smooth', block: 'start'});
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* Debug Flow                                                                           */
    /* ------------------------------------------------------------------------------------ */

    const ICMP_TYPES = ['echoreq', 'echorep', 'unreach', 'timex', 'paramprob', 'redir', 'toobig', 'neighbrsol', 'neighbradv', 'routersol', 'routeradv'];

    function packetFields(prefix, last, ifs, required) {
        return [
            {id: 'srcintf', type: 'select', label: tr.incoming, default: last.srcintf || '',
                options: [{value: '', label: tr.autoRoute}].concat(ifs.map((i) => ({value: i.value, label: i.label})))},
            {id: 'protocol', type: 'toggle', label: tr.protocol, default: last.protocol || 'tcp',
                options: [{value: 'tcp', label: 'TCP'}, {value: 'udp', label: 'UDP'}, {value: 'icmp', label: 'ICMP'}, {value: 'other', label: tr.other}]},
            {id: 'protonum', label: tr.protocolNumber, required: true, default: last.protonum || '', visibleWhen: {field: 'protocol', is: 'other'}},
            {id: 'source', label: tr.source, hint: tr.sourceHint, required: required, default: last.source || ''},
            {id: 'source_port', label: tr.sourcePort, hint: tr.portOptional, inputMode: 'numeric', default: last.source_port || '',
                visibleWhen: {field: 'protocol', is: ['tcp', 'udp']}},
            {id: 'destination', label: tr.destination, hint: tr.destinationHint, required: true, default: last.destination || ''},
            {id: 'destination_port', label: tr.destinationPort, inputMode: 'numeric', required: required, default: last.destination_port || '',
                visibleWhen: {field: 'protocol', is: ['tcp', 'udp']}},
            {id: 'icmptype', type: 'select', label: tr.icmpType, default: last.icmptype || 'echoreq', visibleWhen: {field: 'protocol', is: 'icmp'},
                options: ICMP_TYPES.map((k) => ({value: k, label: k}))}
        ];
    }

    function packetPayload(fs) {
        const v = values(fs);
        if (v.protocol === 'other') {
            v.protocol = v.protonum;
        }
        delete v.protonum;
        return v;
    }

    function flowPanel(root) {
        const modeBar = el('div', {class: 'pdg-modes btn-group', role: 'group'});
        const traceBox = el('div', {class: 'pdg-split'});
        const liveBox = el('div', {class: 'pdg-split', hidden: true});
        root.appendChild(modeBar);
        root.appendChild(traceBox);
        root.appendChild(liveBox);
        let mode = 'trace';
        let traceApi = null;
        [['trace', tr.modeTrace], ['live', tr.modeLive]].forEach(function ([key, label]) {
            modeBar.appendChild(el('button', {type: 'button', class: 'btn btn-default' + (key === mode ? ' active' : ''), dataset: {mode: key},
                on: {click: () => setMode(key)}}, el('span', {text: label})));
        });
        function setMode(key) {
            mode = key;
            modeBar.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b.dataset.mode === key));
            traceBox.hidden = key !== 'trace';
            liveBox.hidden = key !== 'live';
        }

        interfaces().then(function (info) {
            const ifs = info.interfaces || [];
            /* trace */
            const fs = new OSP.FieldSet(packetFields('flow', recall('flow'), ifs, true), {idPrefix: 'pdgf'});
            const rec = {};
            fs.fields.forEach((f) => { rec[f.id] = f.default; });
            fs.setRecord(rec);
            /* #flow&src=..&dst=..&proto=..&dport=..&sport=..&srcintf=.. (Route Lookup "trace a session") prefills the packet */
            flowPrefill = function () {
                const q = flowParams;
                flowParams = null;
                if (!q || !q.has('dst')) {
                    return;
                }
                const next = Object.assign({}, rec, {
                    srcintf: q.get('srcintf') || '', source: q.get('src') || '', destination: q.get('dst') || '',
                    source_port: q.get('sport') || '', destination_port: q.get('dport') || ''
                });
                const proto = (q.get('proto') || '').toLowerCase();
                if (['tcp', 'udp'].indexOf(proto) !== -1) {
                    next.protocol = proto;
                } else if (proto === 'icmp' || proto === 'ipv6-icmp') {
                    next.protocol = 'icmp';
                }
                fs.setRecord(next);
                setMode('trace');
            };
            flowPrefill();
            const result = el('div', {class: 'pdg-result', 'aria-live': 'polite'});
            const go = button('btn-primary', 'fa-play', tr.startFlow, () => run());
            const formCard = card(tr.traceTitle, fs, [go]);
            formCard.form.addEventListener('submit', (e) => { e.preventDefault(); run(); });
            formCard.form.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
                    e.preventDefault();
                    run();
                }
            });
            traceBox.appendChild(formCard.node);
            traceBox.appendChild(result);
            function run() {
                const payload = packetPayload(fs);
                remember('flow', Object.assign(values(fs)));
                go.disabled = true;
                go.querySelector('span').textContent = tr.tracing;
                submit(API + 'flow/trace', 'flow', fs, formCard, payload).then(function (data) {
                    go.disabled = false;
                    go.querySelector('span').textContent = tr.startFlow;
                    if (data) {
                        renderSteps(result, data);
                    }
                });
            }
            traceApi = {
                fill: function (p) {
                    ['source', 'source_port', 'destination', 'destination_port'].forEach((k) => fs.set(k, p[k] || ''));
                    fs.set('protocol', ['tcp', 'udp', 'icmp'].indexOf(p.protocol) !== -1 ? p.protocol : 'tcp');
                    if (p.icmptype) {
                        fs.set('icmptype', p.icmptype);
                    }
                    fs.set('srcintf', p.srcintf || '');
                    setMode('trace');
                    run();
                }
            };

            /* live */
            const lastLive = recall('live');
            const lfs = new OSP.FieldSet([
                Object.assign(hostList(4), {default: lastLive.hosts || ''}),
                Object.assign(portList(4), {default: lastLive.ports || ''}),
                {id: 'protocol', type: 'select', label: tr.protocol, default: lastLive.protocol || '',
                    options: [{value: '', label: tr.any}, {value: 'tcp', label: 'TCP'}, {value: 'udp', label: 'UDP'}, {value: 'icmp', label: 'ICMP'}, {value: 'icmp6', label: 'ICMPv6'}]},
                {id: 'count', type: 'number', label: tr.numberPackets, default: lastLive.count || '100'},
                {id: 'seconds', type: 'number', label: tr.maxSeconds, default: lastLive.seconds || '120'}
            ], {idPrefix: 'pdgl'});
            const lrec = {};
            lfs.fields.forEach((f) => { lrec[f.id] = f.default; });
            lfs.setRecord(lrec);
            const startLive = button('btn-primary', 'fa-play', tr.startFlow, () => liveStart());
            const stopLive = button('btn-default', 'fa-stop', tr.stop, () => liveStop());
            stopLive.hidden = true;
            const liveCard = card(tr.liveTitle, lfs, [startLive, stopLive], el('p', {class: 'pdg-help', text: tr.liveHelp}));
            const liveStatus = el('div', {class: 'pdg-live-status'});
            const ltbody = el('tbody');
            const ltable = el('table', {class: 'table table-condensed pdg-packets pdg-live', hidden: true}, [
                el('thead', {}, el('tr', {}, [tr.time, tr.action, tr.interface, tr.source, tr.destination, tr.info, tr.decidedBy, ''].map((h) => el('th', {text: h})))),
                ltbody
            ]);
            liveBox.appendChild(liveCard.node);
            liveBox.appendChild(el('section', {class: 'pdg-card pdg-card--wide'}, [liveStatus, ltable]));
            let live = null;
            function liveStart() {
                const v = values(lfs);
                remember('live', v);
                startLive.disabled = true;
                submit(API + 'flow/live_start', 'live', lfs, liveCard, v).then(function (data) {
                    startLive.disabled = false;
                    if (!data) {
                        return;
                    }
                    util.clear(ltbody);
                    ltable.hidden = false;
                    live = {id: data.id, offset: 0, n: 0};
                    startLive.hidden = true;
                    stopLive.hidden = false;
                    liveStatus.textContent = tr.waiting;
                    livePoll(live);
                });
            }
            function liveStop() {
                if (live) {
                    api.post(API + 'flow/live_stop/' + live.id, {});
                }
            }
            function parseTuple(row) {
                /*
                 * tcpdump: "a.b.c.d.port > e.f.g.h.port: Flags ..." / "...: UDP ..." (IPv6: "x::y.port"), ICMP without
                 * ports: "a.b.c.d > e.f.g.h: ICMP ..." (an IPv4 address must keep its four parts, never read as
                 * address + port)
                 */
                const icmp = /^((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]*) > ((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]*): (ICMP6?)/.exec(row.packet);
                if (icmp) {
                    /* the trace takes ICMP for both families; the message type when tcpdump names it */
                    const type = /: ICMP6?,? echo request/.test(row.packet) ? 'echoreq' : (/: ICMP6?,? echo reply/.test(row.packet) ? 'echorep' : '');
                    return {source: icmp[1], destination: icmp[2], protocol: 'icmp', icmptype: type};
                }
                const m = /^((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]*)\.(\d+) > ((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:]*)\.(\d+): (Flags|UDP)?/.exec(row.packet);
                if (!m) {
                    return null;
                }
                return {source: m[1], source_port: m[2], destination: m[3], destination_port: m[4], protocol: m[5] === 'Flags' ? 'tcp' : 'udp'};
            }
            function livePoll(state) {
                if (live !== state) {
                    return;
                }
                api.get(API + 'flow/live_read/' + state.id, {offset: state.offset}, true).then(function (res) {
                    const data = res.data || {};
                    if (data.status !== 'ok') {
                        liveStatus.textContent = data.message || tr.failed;
                        startLive.hidden = false;
                        stopLive.hidden = true;
                        return;
                    }
                    state.offset = data.next;
                    (data.rows || []).forEach(function (row) {
                        state.n++;
                        ['packet', 'rule', 'label'].forEach((k) => { if (row[k]) { row[k] = plain(row[k]); } });
                        if (row.by && row.by.text) {
                            row.by.text = plain(row.by.text);
                        }
                        const tuple = parseTuple(row);
                        const by = row.by || {};
                        const pass = row.action === 'pass';
                        const ifkey = (info.interfaces || []).find((i) => i.device === row.device);
                        const main = el('tr', {class: 'pdg-pkt'}, [
                            el('td', {class: 'pdg-col-time', text: row.time.substring(11)}),
                            el('td', {}, el('span', {class: 'pdg-badge ' + (pass ? 'is-accept' : 'is-deny'), text: row.action + ' ' + row.dir})),
                            el('td', {}, intfCell(ifkey ? ifkey.value : '', ifkey ? ifkey.label : row.device)),
                            el('td', {}, tuple ? ipCell(tuple.source, tuple.source_port) : el('span')),
                            el('td', {}, tuple ? ipCell(tuple.destination, tuple.destination_port) : el('span')),
                            el('td', {class: 'pdg-info', text: row.packet}),
                            el('td', {}, by.link ? el('a', {href: by.link, text: by.text || row.label}) : el('span', {text: by.text || row.label || ('rule ' + row.number)})),
                            el('td', {}, tuple ? button('btn-default btn-xs', 'fa-search', '', () => traceApi.fill(Object.assign({srcintf: ''}, tuple)), tr.traceThis) : null)
                        ]);
                        main.addEventListener('click', function (e) {
                            if (e.target.closest('a, button')) {
                                return;
                            }
                            const next = main.nextSibling;
                            if (next && next.classList.contains('pdg-pkt-detail')) {
                                next.remove();
                                return;
                            }
                            ltbody.insertBefore(el('tr', {class: 'pdg-pkt-detail'}, el('td', {colspan: '8'}, [
                                el('div', {class: 'pdg-mono', text: (row.anchor ? row.anchor + ' ' : '') + '@' + row.number + ' ' + (row.rule || '')})
                            ])), main.nextSibling);
                        });
                        ltbody.appendChild(main);
                    });
                    if (data.state === 'running') {
                        liveStatus.textContent = state.n ? fmt(tr.shownOf, state.n) : tr.waiting;
                        setTimeout(() => livePoll(state), 1000);
                    } else {
                        liveStatus.textContent = fmt(tr.liveDone, state.n) + ((data.messages || []).length ? ' · ' + data.messages.join(' ') : '');
                        startLive.hidden = false;
                        stopLive.hidden = true;
                        live = null;
                    }
                });
            }
        });
        return {fill: (p) => traceApi && traceApi.fill(p)};
    }

    /* ------------------------------------------------------------------------------------ */
    /* Ping / Traceroute / DNS                                                              */
    /* ------------------------------------------------------------------------------------ */

    function toolsPanel(root) {
        const box = el('div', {class: 'pdg-split'});
        const outputs = el('div', {class: 'pdg-outputs'});
        root.appendChild(box);
        root.appendChild(outputs);
        api.get(API + 'tools/sources', {}, true).then(function (res) {
            const sources = (res.data && res.data.sources) || [];
            const members = sources.filter((s) => s.kind === 'sdwan');
            const last = recall('tools');
            const srcOptions = [{value: '', label: tr.sourceAuto}].concat(sources.map((s) => ({
                value: s.value,
                label: s.label + (s.kind === 'sdwan' && s.fib ? ' (' + fmt(tr.memberTable, s.fib) + ')' : '')
            })));
            if (members.length > 1) {
                srcOptions.push({value: 'sdwan:*', label: tr.eachMember});
            }
            const fs = new OSP.FieldSet([
                {id: 'tool', type: 'toggle', label: tr.tool, default: last.tool || 'ping',
                    options: [{value: 'ping', label: tr.ping}, {value: 'traceroute', label: tr.traceroute}, {value: 'dns', label: tr.dnsLookup}]},
                {id: 'target', label: tr.target, hint: tr.targetHint, required: true, default: last.target || ''},
                {id: 'family', type: 'toggle', label: tr.ipVersion, default: last.family || '',
                    options: [{value: '', label: tr.auto}, {value: 'inet', label: tr.ipv4}, {value: 'inet6', label: tr.ipv6}],
                    visibleWhen: {field: 'tool', is: ['ping', 'traceroute']}},
                {id: 'source', type: 'select', label: tr.source, default: last.source || '', options: srcOptions},
                {id: 'count', type: 'number', label: tr.count, default: last.count || '5', visibleWhen: {field: 'tool', is: 'ping'}},
                {id: 'size', type: 'number', label: tr.packetSize, default: last.size || '56', visibleWhen: {field: 'tool', is: 'ping'}},
                {id: 'maxhops', type: 'number', label: tr.maxHops, default: last.maxhops || '30', visibleWhen: {field: 'tool', is: 'traceroute'}},
                {id: 'icmp', type: 'switch', label: tr.icmpProbes, default: last.icmp === '1' ? '1' : '0', visibleWhen: {field: 'tool', is: 'traceroute'}},
                {id: 'type', type: 'select', label: tr.recordType, default: last.type || 'A', visibleWhen: {field: 'tool', is: 'dns'},
                    options: ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'CAA', 'HTTPS', 'DS', 'DNSKEY', 'ANY'].map((x) => ({value: x, label: x}))},
                {id: 'server', label: tr.dnsServer, hint: tr.dnsServerHint, default: last.server || '', visibleWhen: {field: 'tool', is: 'dns'}}
            ], {idPrefix: 'pdgt'});
            const rec = {};
            fs.fields.forEach((f) => { rec[f.id] = f.default; });
            fs.setRecord(rec);
            const runBtn = button('btn-primary', 'fa-play', tr.run, () => run());
            const stopBtn = button('btn-default', 'fa-stop', tr.stop, () => stopAll());
            stopBtn.hidden = true;
            const formCard = card('', fs, [runBtn, stopBtn]);
            formCard.form.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
                    e.preventDefault();
                    run();
                }
            });
            box.appendChild(formCard.node);
            let jobs = [];

            function stopAll() {
                jobs.forEach((j) => { if (j.running) { api.post(API + 'tools/stop/' + j.id, {}); } });
            }

            function pane(title) {
                const pre = el('pre', {class: 'pdg-output'});
                const head = el('div', {class: 'pdg-output-head'}, [el('strong', {text: title}), el('span', {class: 'pdg-output-cmd'})]);
                const node = el('section', {class: 'pdg-card pdg-output-card'}, [head, pre]);
                outputs.appendChild(node);
                return {pre: pre, cmd: head.lastChild};
            }

            function run() {
                const v = values(fs);
                v.icmp = fs.get('icmp');
                remember('tools', v);
                util.clear(outputs);
                outputs.classList.toggle('pdg-outputs--multi', v.source === 'sdwan:*' && v.tool !== 'dns');
                if (v.tool === 'dns') {
                    runBtn.disabled = true;
                    submit(API + 'tools/dns', 'dns', fs, formCard, {name: v.target, type: v.type, server: v.server, source: v.source === 'sdwan:*' ? '' : v.source}).then(function (data) {
                        runBtn.disabled = false;
                        if (!data) {
                            return;
                        }
                        const out = pane(tr.dnsLookup + ': ' + v.target);
                        out.cmd.textContent = fmt(tr.queryTime, data.ms, data.server || '-') + (data.rcode ? ' · ' + data.rcode : '');
                        const answers = data.answers || [];
                        const table = answers.length ? el('table', {class: 'table table-condensed pdg-answers'}, [
                            el('thead', {}, el('tr', {}, ['Name', 'TTL', 'Type', 'Data'].map((h) => el('th', {text: h})))),
                            el('tbody', {}, answers.map((a) => el('tr', {}, [el('td', {text: a.name}), el('td', {text: a.ttl}), el('td', {text: a.type}),
                                el('td', {}, /^[0-9a-fA-F:.]+$/.test(a.data) && (a.type === 'A' || a.type === 'AAAA') ? ipCell(a.data) : el('span', {text: a.data}))])))
                        ]) : el('div', {class: 'pdg-empty', text: tr.noAnswers});
                        out.pre.parentNode.insertBefore(table, out.pre);
                        out.pre.textContent = plain(data.text);
                    });
                    return;
                }
                const list = v.source === 'sdwan:*' ? members.map((m) => m.value) : [v.source];
                const payloads = list.map((src) => ({tool: v.tool, target: v.target, family: v.family, source: src, count: v.count, size: v.size,
                    maxhops: v.maxhops, icmp: v.icmp}));
                runBtn.disabled = true;
                jobs = [];
                const started = payloads.map((p, i) => submit(API + 'tools/start', 'probe', fs, formCard, p).then(function (data) {
                    if (!data) {
                        return;
                    }
                    const srcLabel = (srcOptions.find((o) => o.value === p.source) || {label: tr.sourceAuto}).label;
                    const out = pane((v.tool === 'ping' ? tr.ping : tr.traceroute) + ' ' + v.target + ' · ' + srcLabel);
                    out.cmd.textContent = data.command || '';
                    const job = {id: data.id, offset: 0, running: true, out: out, order: i};
                    jobs.push(job);
                    poll(job);
                }));
                Promise.all(started).then(() => {
                    runBtn.disabled = false;
                    stopBtn.hidden = !jobs.length;
                });
            }

            function poll(job) {
                api.get(API + 'tools/read/' + job.id, {offset: job.offset}, true).then(function (res) {
                    const data = res.data || {};
                    if (data.status !== 'ok') {
                        job.running = false;
                        return;
                    }
                    if (data.text) {
                        job.out.pre.appendChild(document.createTextNode(plain(data.text)));
                    }
                    job.offset = data.next;
                    job.running = data.state === 'running';
                    if (job.running) {
                        setTimeout(() => poll(job), 700);
                    } else if (!jobs.some((j) => j.running)) {
                        stopBtn.hidden = true;
                    }
                });
            }
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Route Lookup                                                                         */
    /* ------------------------------------------------------------------------------------ */

    function routePanel(root) {
        const box = el('div', {class: 'pdg-split'});
        root.appendChild(box);
        interfaces().then(function (info) {
            const last = recall('route');
            const fields = packetFields('route', last, info.interfaces || [], false);
            const fs = new OSP.FieldSet(fields, {idPrefix: 'pdgr'});
            const rec = {};
            fs.fields.forEach((f) => { rec[f.id] = f.default; });
            fs.setRecord(rec);
            const result = el('div', {class: 'pdg-result', 'aria-live': 'polite'});
            const go = button('btn-primary', 'fa-search', tr.lookup, () => run());
            const formCard = card('', fs, [go], el('p', {class: 'pdg-help', text: tr.routeHelp}));
            formCard.form.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
                    e.preventDefault();
                    run();
                }
            });
            box.appendChild(formCard.node);
            box.appendChild(result);
            function run() {
                remember('route', values(fs));
                go.disabled = true;
                submit(API + 'route/lookup', 'route', fs, formCard, packetPayload(fs)).then(function (data) {
                    go.disabled = false;
                    if (data) {
                        renderSteps(result, data);
                    }
                });
            }
        });
    }

    /* ------------------------------------------------------------------------------------ */
    /* Sessions                                                                             */
    /* ------------------------------------------------------------------------------------ */

    function sessionsPanel(root) {
        const summary = el('div', {class: 'pdg-summary'});
        const notice = el('div', {class: 'pdg-note', hidden: true});
        const bar = el('form', {class: 'pdg-filterbar', novalidate: true});
        const listNode = el('div', {id: 'pdg_sessions_list'});
        root.appendChild(summary);
        root.appendChild(bar);
        root.appendChild(notice);
        root.appendChild(listNode);
        const last = recall('sessions');
        /* #sessions&src=192.0.2.10 (links of other pages, e.g. the Detected Devices page) prefills the filters */
        const fromHash = new URLSearchParams((window.location.hash || '').replace(/^#[^&]*&?/, ''));
        if (['src', 'dst', 'port', 'proto', 'interface'].some((k) => fromHash.has(k))) {
            ['src', 'dst', 'port', 'proto', 'interface'].forEach((k) => { last[k] = fromHash.get(k) || ''; });
        }
        const inputs = {};
        const field = (key, label, hint, type) => {
            const input = type === 'select' ? el('select', {'data-osp-dropdown': 'auto', class: 'form-control input-sm', id: 'pdgs_' + key}) :
                el('input', {type: 'text', class: 'form-control input-sm', id: 'pdgs_' + key, placeholder: hint || '', value: last[key] || ''});
            inputs[key] = input;
            return el('div', {class: 'pdg-filter'}, [el('label', {for: 'pdgs_' + key, text: label}), input]);
        };
        util.append(bar, [
            field('src', tr.source, tr.sourceHint), field('dst', tr.destination, tr.sourceHint), field('port', tr.ports, '443'),
            field('proto', tr.protocol, '', 'select'), field('interface', tr.interface, '', 'select'),
            el('div', {class: 'pdg-filter pdg-filter--buttons'}, [
                el('button', {type: 'submit', class: 'btn btn-primary btn-sm'}, [icon('fa-filter'), el('span', {text: ' ' + tr.apply})]),
                button('btn-default btn-sm', null, tr.clear, () => {
                    Object.keys(inputs).forEach((k) => { inputs[k].value = ''; });
                    load();
                })
            ])
        ]);
        [['', tr.any], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP'], ['ipv6-icmp', 'ICMPv6'], ['esp', 'ESP'], ['gre', 'GRE']].forEach(([v, l]) =>
            inputs.proto.appendChild(el('option', {value: v, text: l, selected: v === (last.proto || '')})));
        inputs.interface.appendChild(el('option', {value: '', text: tr.allInterfaces}));
        interfaces().then((info) => (info.interfaces || []).forEach((i) =>
            inputs.interface.appendChild(el('option', {value: i.value, text: i.label, selected: i.value === (last.interface || '')}))));
        bar.addEventListener('submit', (e) => {
            e.preventDefault();
            load();
        });

        function params() {
            const p = {};
            Object.keys(inputs).forEach((k) => { p[k] = inputs[k].value.trim(); });
            remember('sessions', p);
            return p;
        }

        let rows = [];
        const list = new OSP.List('#pdg_sessions_list', {
            id: 'diag_sessions',
            load: () => api.get(API + 'sessions/search', params(), true).then(function (res) {
                const data = res.data || {};
                rows = data.rows || [];
                rows.forEach((r) => { r.policy = plain(r.policy); r.out_label = plain(r.out_label); r.in_label = plain(r.in_label); });
                notice.hidden = !data.truncated;
                notice.textContent = fmt(tr.truncated, rows.length);
                api.get(API + 'sessions/info', {}, true).then(function (r2) {
                    const i = (r2.data && r2.data.info) || {};
                    util.clear(summary);
                    const pct = i.limit ? Math.min(100, Math.round(100 * (i.current_entries || 0) / i.limit)) : 0;
                    util.append(summary, [
                        el('div', {class: 'pdg-sum'}, [el('strong', {text: Number(data.total || 0).toLocaleString()}), el('span', {text: ' ' + fmt(tr.sessionsTotal, '').trim()})]),
                        el('div', {class: 'pdg-sum'}, [
                            el('span', {text: fmt(tr.statesUsage, Number(i.current_entries || 0).toLocaleString(), Number(i.limit || 0).toLocaleString())}),
                            el('span', {class: 'pdg-meter'}, el('span', {class: 'pdg-meter-bar', style: {width: pct + '%'}}))
                        ])
                    ]);
                });
                return rows;
            }),
            columns: [
                {id: 'src', title: tr.source, minWidth: 150, grow: 1.2, fixed: true, render: (r) => ipCell(r.src), text: (r) => r.src},
                {id: 'sport', title: tr.sourcePortShort, minWidth: 80, visible: false, text: (r) => String(r.sport || '')},
                {id: 'dst', title: tr.destination, minWidth: 150, grow: 1.2, render: (r) => ipCell(r.dst, r.dport), text: (r) => r.dst + ':' + r.dport},
                {id: 'proto', title: tr.protocol, minWidth: 80, text: (r) => String(r.proto || '').toUpperCase()},
                {id: 'in', title: tr.incomingShort, minWidth: 120, render: (r) => intfCell(r.in_if, r.in_label), text: (r) => r.in_label || ''},
                {id: 'out', title: tr.outgoingShort, minWidth: 120, render: (r) => intfCell(r.out_if, r.out_label), text: (r) => r.out_label || ''},
                {id: 'nat', title: tr.natSource, minWidth: 140, render: (r) => (r.nat ? ipCell(r.nat, r.nat_port) : el('span')),
                    text: (r) => (r.nat ? r.nat + ':' + r.nat_port : '')},
                {id: 'policy', title: tr.policy, minWidth: 160, grow: 1.2, render: (r) => el('span', {class: 'pdg-policy'}, [
                    r.protected ? el('span', {class: 'pdg-lock', title: tr.protectedHelp}, icon('fa-lock')) : null,
                    r.policy_link ? el('a', {href: r.policy_link, text: r.policy}) : el('span', {text: r.policy || r.label || ''})
                ]), text: (r) => r.policy || r.label || ''},
                {id: 'state', title: tr.state, minWidth: 150, visible: false, text: (r) => r.state || ''},
                {id: 'bytes', title: tr.bytes, minWidth: 90, align: 'right', text: (r) => bytes(r.bytes)},
                {id: 'packets', title: tr.packets, minWidth: 80, align: 'right', visible: false, text: (r) => Number(r.packets || 0).toLocaleString()},
                {id: 'age', title: tr.duration, minWidth: 90, text: (r) => r.age || ''},
                {id: 'expires', title: tr.expires, minWidth: 90, visible: false, text: (r) => r.expires || ''}
            ],
            primaryColumn: 'src',
            selectionToolbar: false,
            checkboxes: true,
            filterBuilder: true,
            statusBar: true,
            exportFormats: ['csv', 'json'],
            isDisabled: () => false,
            label: (r) => (r.proto || '') + ' ' + r.src + ':' + r.sport + ' → ' + r.dst + ':' + r.dport,
            leftTools: [{icon: 'fa-trash', label: tr.endSessions, onClick: () => endSelected()}],
            tools: [{icon: 'fa-refresh', title: tr.refresh, onClick: () => list.reload()}],
            empty: {text: tr.noMatches || ''}
        });

        function load() {
            list.reload();
        }

        function endSelected() {
            const selected = list.selected();
            if (!selected.length) {
                return;
            }
            const own = selected.filter((r) => r.protected);
            const target = selected.filter((r) => !r.protected);
            const items = el('ul', {class: 'ospl-confirm-list'}, target.slice(0, 15).map((r) => el('li', {text: list.opts.label(r)})));
            const message = el('div', {}, [el('p', {text: fmt(tr.endMessage, target.length)}), items,
                own.length ? el('p', {class: 'text-warning', text: fmt(tr.endRefused, own.length)}) : null]);
            if (!target.length) {
                BootstrapDialog.alert({title: tr.endTitle, message: $(message)});
                return;
            }
            BootstrapDialog.confirm({
                title: tr.endTitle,
                message: $(message),
                type: BootstrapDialog.TYPE_DANGER,
                btnCancelLabel: OSP.i18n.cancel || 'Cancel',
                btnOKLabel: tr.endSessions,
                btnOKClass: 'btn-danger',
                callback: function (ok) {
                    if (!ok) {
                        return;
                    }
                    const ids = [].concat.apply([], target.map((r) => r.ids)).slice(0, 200);
                    api.post(API + 'sessions/end', {ids: ids}).then(function (res) {
                        const data = res.data || {};
                        const parts = [];
                        if (data.status === 'ok') {
                            parts.push(fmt(tr.endDone, target.length));
                            if ((data.refused || []).length) {
                                parts.push(fmt(tr.endRefused, data.refused.length));
                            }
                        } else {
                            parts.push(data.message || tr.failed);
                        }
                        notice.hidden = false;
                        notice.textContent = parts.join(' ');
                        list.reload();
                    });
                }
            });
        }

        if (window.OSPolicyCard) {
            window.OSPolicyCard.actions.ip = (value) => [
                {label: tr.filterSource, icon: 'fa-filter', run: () => { inputs.src.value = value; inputs.dst.value = ''; load(); }},
                {label: tr.filterDestination, icon: 'fa-filter', run: () => { inputs.dst.value = value; inputs.src.value = ''; load(); }}
            ];
        }
        list.reload();
        return {reload: load};
    }

    /* ------------------------------------------------------------------------------------ */
    /* page                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    let flowPrefill = null;
    let flowParams = null;
    const PANELS = {capture: capturePanel, flow: flowPanel, tools: toolsPanel, route: routePanel, sessions: sessionsPanel};

    OSP.Diag = {
        defaults: defaults,
        init: function (strings) {
            tr = Object.assign({}, defaults);
            Object.keys(strings || {}).forEach((k) => { tr[k] = util.decodeEntities(String(strings[k])); });
            const tabs = document.getElementById('pdg_tabs');
            const started = {};
            const show = function (name) {
                if (name === 'flow') {
                    /* parameters of the hash, read now: the panel starts asynchronously */
                    const q = new URLSearchParams((window.location.hash || '').replace(/^#[^&]*&?/, ''));
                    flowParams = q.has('dst') ? q : null;
                    if (flowParams) {
                        history.replaceState(null, '', '#flow');
                    }
                }
                if (!PANELS[name]) {
                    name = 'capture';
                }
                tabs.querySelectorAll('li').forEach((li) => li.classList.toggle('active', li.dataset.panel === name));
                Object.keys(PANELS).forEach((key) => { document.getElementById('pdg_panel_' + key).hidden = key !== name; });
                if (!started[name]) {
                    started[name] = PANELS[name](document.getElementById('pdg_panel_' + name)) || true;
                } else if (name === 'flow' && flowPrefill) {
                    flowPrefill();
                }
            };
            tabs.querySelectorAll('a').forEach(function (a) {
                a.addEventListener('click', function (e) {
                    e.preventDefault();
                    history.replaceState(null, '', a.getAttribute('href'));
                    show(a.parentNode.dataset.panel);
                });
            });
            window.addEventListener('hashchange', () => show((window.location.hash || '#capture').substring(1).split('&')[0]));
            show((window.location.hash || '#capture').substring(1).split('&')[0]);
        }
    };
})(window, jQuery);
