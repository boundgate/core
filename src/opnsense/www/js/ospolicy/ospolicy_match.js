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
 * "Policy match" slide-out of the firewall policy list: enter a packet (incoming interface, protocol,
 * source, destination, ports), the server evaluates the policies in sequence order
 * (/api/policy/policy/match_policy, see PolicyMatcher.php) and the matching policy is highlighted in the list.
 *
 *   OSPolicy.PolicyMatch.open({
 *       url: '/api/policy/policy/match_policy',
 *       interfaces: () => Promise<[{value, label}]>,
 *       list: OSPolicy.List instance (highlight(uuid), byUuid),
 *       implicitId: 'implicit_deny',
 *       tr: {...}                                translated strings, see `defaults`
 *   });
 *
 * Load after ospolicy_form.js, ospolicy_picker.js and ospolicy_list.js.
 */

(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const STORE = 'ospolicy.match.last';

    const defaults = {
        title: 'Policy Match Tool',
        incoming: 'Incoming interface',
        outgoing: 'Outgoing interface',
        outgoingAuto: 'Automatic (route lookup)',
        protocol: 'Protocol',
        protocolNumber: 'Protocol name or number',
        protocolHint: 'e.g. gre or 47',
        other: 'Other',
        source: 'Source',
        sourceHint: 'IPv4 or IPv6 address',
        sourcePort: 'Source port',
        portOptional: 'Optional 1-65535',
        destination: 'Destination',
        destinationHint: 'IP address or hostname',
        destinationPort: 'Destination port',
        icmpType: 'ICMP type',
        find: 'Find matching policy',
        searching: 'Searching...',
        showInList: 'Show in list',
        result: 'Result',
        matches: 'Matching policy',
        implicitDeny: 'Implicit Deny',
        implicitHelp: 'No policy matches, the traffic is blocked by the implicit deny.',
        zone: 'zone',
        intrazone: 'Intra-zone traffic of zone %s',
        intrazoneHelp: 'No policy matches. Both interfaces are members of this zone and the zone does not block intra-zone traffic, so the traffic is allowed.',
        local: 'The destination is an address of this firewall. Traffic to the firewall is not forwarded and is handled by the firewall rules, not by policies.',
        engineOff: 'The policy engine is disabled: policies are not enforced.',
        route: 'route lookup',
        resolved: 'resolved',
        evaluation: 'Evaluation',
        failed: 'The request failed.',
        notLoaded: 'Not active in the running ruleset (apply pending changes).',
        widened: 'Contains entries that can not be resolved, they match any (deny policy).',
        dropped: 'Entries that can not be resolved are ignored.',
        reasons: {
            match: 'matches',
            disabled: 'disabled',
            schedule: 'outside its schedule',
            unresolved: 'skipped, an address can not be resolved',
            srcintf: 'incoming interface differs',
            dstintf: 'outgoing interface differs',
            source: 'source does not match',
            destination: 'destination does not match',
            service: 'service does not match'
        },
        icmpTypes: {
            echoreq: 'Echo request (ping)',
            echorep: 'Echo reply',
            unreach: 'Destination unreachable',
            timex: 'Time exceeded',
            paramprob: 'Parameter problem',
            redir: 'Redirect',
            toobig: 'Packet too big (IPv6)',
            neighbrsol: 'Neighbor solicitation (IPv6)',
            neighbradv: 'Neighbor advertisement (IPv6)',
            routersol: 'Router solicitation',
            routeradv: 'Router advertisement'
        }
    };

    const PROTOCOLS = [
        {value: 'tcp', label: 'TCP'},
        {value: 'udp', label: 'UDP'},
        {value: 'icmp', label: 'ICMP'},
        {value: 'ipv6-icmp', label: 'ICMPv6'}
    ];

    function readLast() {
        try {
            const value = JSON.parse(sessionStorage.getItem(STORE) || 'null');
            return value && typeof value === 'object' ? value : {};
        } catch (e) {
            return {};
        }
    }

    function open(opts) {
        const tr = Object.assign({}, defaults, opts.tr || {});
        tr.reasons = Object.assign({}, defaults.reasons, (opts.tr || {}).reasons || {});
        tr.icmpTypes = Object.assign({}, defaults.icmpTypes, (opts.tr || {}).icmpTypes || {});
        const list = opts.list;
        const last = readLast();
        let ifOptions = [];

        const fields = [
            {id: 'srcintf', type: 'select', label: tr.incoming, required: true, options: () => ifOptions},
            {id: 'protocol', type: 'toggle', label: tr.protocol, default: 'tcp',
                options: PROTOCOLS.concat([{value: 'other', label: tr.other}])},
            {id: 'protonum', label: tr.protocolNumber, hint: tr.protocolHint, required: true,
                visibleWhen: {field: 'protocol', is: 'other'}},
            {id: 'source', label: tr.source, hint: tr.sourceHint, required: true},
            {id: 'source_port', label: tr.sourcePort, hint: tr.portOptional, inputMode: 'numeric',
                visibleWhen: {field: 'protocol', is: ['tcp', 'udp']}},
            {id: 'destination', label: tr.destination, hint: tr.destinationHint, required: true},
            {id: 'destination_port', label: tr.destinationPort, hint: tr.portOptional, inputMode: 'numeric',
                visibleWhen: {field: 'protocol', is: ['tcp', 'udp']}},
            {id: 'icmptype', type: 'select', label: tr.icmpType, default: 'echoreq',
                options: Object.keys(tr.icmpTypes).map((k) => ({value: k, label: tr.icmpTypes[k]})),
                visibleWhen: {field: 'protocol', is: ['icmp', 'ipv6-icmp']}},
            {id: 'dstintf', type: 'select', label: tr.outgoing,
                options: () => [{value: '', label: tr.outgoingAuto}].concat(ifOptions)}
        ];
        const fs = new OSP.FieldSet(fields, {idPrefix: 'ospm'});
        const record = {};
        fields.forEach((f) => {
            if (last[f.id] !== undefined) {
                record[f.id] = last[f.id];
            }
        });
        fs.setRecord(record);
        const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
        const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
        const resultNode = el('div', {class: 'ospm-result', hidden: true, 'aria-live': 'polite'});
        const findBtn = el('button', {type: 'button', class: 'btn btn-primary'},
            [icon('fa-search'), el('span', {text: tr.find})]);
        const closeBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
            el('span', {text: OSP.i18n.close || 'Close'}));
        const form = el('form', {class: 'osp-form osp-form--compact ospm-form', novalidate: true, on: {submit: (e) => {
            e.preventDefault();
            find();
        }}}, [alertNode, rowsNode]);
        form.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
                e.preventDefault();
                find();
            }
        });
        findBtn.addEventListener('click', (e) => {
            e.preventDefault();
            find();
        });

        const layer = OSP.Slideout.open({
            title: tr.title,
            size: 'narrow',
            body: [form, resultNode],
            footer: [findBtn, closeBtn]
        });

        Promise.resolve(opts.interfaces()).then((options) => {
            ifOptions = options || [];
            /* a remembered choice that is no longer offered (e.g. a zone) falls back to the first interface */
            const offered = (v) => ifOptions.some((o) => o.value === v);
            if ((!record.srcintf || !offered(record.srcintf)) && ifOptions.length) {
                fs.values.srcintf = ifOptions[0].value;
            }
            if (record.dstintf && !offered(record.dstintf)) {
                fs.values.dstintf = '';
            }
            fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            const first = fs.widgets.source && fs.widgets.source.focusNode;
            if (first && !fs.get('source')) {
                first.focus();
            }
        });

        function payload() {
            const values = {};
            fs.fields.forEach((f) => {
                values[f.id] = fs.isVisible(f) ? String(fs.get(f.id) ?? '').trim() : '';
            });
            sessionStorage.setItem(STORE, JSON.stringify(Object.assign({}, values, {protocol: fs.get('protocol'), protonum: fs.get('protonum')})));
            if (values.protocol === 'other') {
                values.protocol = values.protonum;
            }
            delete values.protonum;
            return values;
        }

        function find() {
            if (findBtn.disabled) {
                return;
            }
            fs.clearErrors();
            alertNode.hidden = true;
            const missing = fs.fields.filter((f) => f.required && fs.isVisible(f) && String(fs.get(f.id) ?? '').trim() === '');
            if (missing.length) {
                const validations = {};
                missing.forEach((f) => { validations['match.' + f.id] = OSP.i18n.required; });
                fs.showErrors(validations, 'match');
                return;
            }
            findBtn.disabled = true;
            findBtn.querySelector('span').textContent = tr.searching;
            OSP.List.api.post(opts.url, {match: payload()}).then((res) => {
                findBtn.disabled = false;
                findBtn.querySelector('span').textContent = tr.find;
                const data = res.data || {};
                if (data.validations) {
                    const unmatched = fs.showErrors(data.validations, 'match');
                    if (unmatched.length) {
                        alertNode.textContent = unmatched.map((u) => u[1]).join(' ');
                        alertNode.hidden = false;
                    }
                    return;
                }
                if (!res.ok || data.status !== 'ok') {
                    alertNode.textContent = data.message || tr.failed;
                    alertNode.hidden = false;
                    return;
                }
                showResult(data);
            });
        }

        const ifLabel = (key) => {
            const opt = ifOptions.find((o) => o.value === key);
            return opt ? (opt.name || opt.label) : key;
        };
        /* "port1 (zone Internal)": the zones the policies of that interface are written for */
        const ifWithZones = (key, zones) => {
            const names = (zones || []).map((z) => String(z).replace(/^(zone|sdwan):/, ''));
            return ifLabel(key) + (names.length ? ' (' + tr.zone + ' ' + names.join(', ') + ')' : '');
        };

        function packetLine(p) {
            const proto = (PROTOCOLS.find((x) => x.value === p.protocol) || {label: String(p.protocol).toUpperCase()}).label;
            const host = (addr, port) => (port ? (addr.indexOf(':') !== -1 ? '[' + addr + ']' : addr) + ':' + port : addr);
            const parts = [
                ifWithZones(p.srcintf, p.srcintf_zones) + ' → ' +
                    (p.dstintf ? ifWithZones(p.dstintf, p.dstintf_zones) + (p.dstintf_auto ? ' (' + tr.route + ')' : '') : '—'),
                proto + ' ' + host(p.source, p.source_port) + ' → ' + host(p.destination, p.destination_port) +
                    (p.resolved ? ' (' + tr.resolved + ')' : '') + (p.icmptype ? ' ' + (tr.icmpTypes[p.icmptype] || p.icmptype) : '')
            ];
            return parts;
        }

        function showResult(data) {
            util.clear(resultNode);
            resultNode.hidden = false;
            const head = el('div', {class: 'ospm-result-head'});
            const lines = packetLine(data.packet || {});
            if (data.local) {
                append(head, [icon('fa-info-circle ospm-icon-info'), el('span', {text: tr.local})]);
                list.highlight(null);
            } else {
                const implicit = data.match === 'implicit_deny';
                const intrazone = data.match === 'intrazone';
                const policy = implicit ? null : (list.byUuid[data.match] || (data.trace || []).find((t) => t.uuid === data.match));
                const accept = data.action === 'accept';
                const policyText = implicit ? tr.implicitDeny : (intrazone && policy ? tr.intrazone.replace('%s', policy.name)
                    : (policy ? policy.name + ' (' + policy.sequence + ')' : data.match));
                append(head, [
                    el('div', {class: 'ospm-result-label', text: tr.matches}),
                    el('div', {class: 'ospm-result-policy'}, [
                        el('span', {class: ['ospm-action', accept ? 'is-accept' : 'is-deny']},
                            [icon(accept ? 'fa-check' : 'fa-ban'), el('span', {text: accept ? 'ACCEPT' : 'DENY'})]),
                        el('strong', {text: policyText})
                    ]),
                    implicit ? el('div', {class: 'ospm-muted', text: tr.implicitHelp}) : null,
                    intrazone ? el('div', {class: 'ospm-muted', text: tr.intrazoneHelp}) : null,
                    data.service ? el('div', {class: 'ospm-muted', text: tr.reasons.match + ': ' + data.service}) : null,
                    intrazone ? null : el('button', {type: 'button', class: 'btn btn-default btn-sm ospm-show', on: {click: () => {
                        layer.close();
                        list.highlight(implicit ? opts.implicitId : data.match);
                    }}}, [icon('fa-crosshairs'), el('span', {text: tr.showInList})])
                ]);
                list.highlight(implicit ? opts.implicitId : (intrazone ? null : data.match));
            }
            resultNode.appendChild(el('div', {class: 'ospm-packet'}, lines.map((l) => el('div', {text: l}))));
            if (data.engine === false) {
                resultNode.appendChild(el('div', {class: 'alert alert-warning ospm-warning', role: 'status'},
                    [icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.engineOff})]));
            }
            resultNode.insertBefore(head, resultNode.firstChild);
            const trace = data.trace || [];
            if (trace.length) {
                const items = trace.map((entry) => {
                    const notes = (entry.notes || []).map((n) => (n === 'not_loaded' ? tr.notLoaded
                        : (/_widened$/.test(n) ? tr.widened : (/_dropped$/.test(n) ? tr.dropped : n))));
                    return el('li', {class: ['ospm-trace-item', 'is-' + entry.result]}, [
                        icon(entry.result === 'match' ? 'fa-check-circle' : (entry.result === 'skipped' ? 'fa-minus-circle' : 'fa-circle-o')),
                        el('span', {class: 'ospm-trace-name', text: entry.implicit === 'intrazone' ? tr.intrazone.replace('%s', entry.name) : entry.name + ' (' + entry.sequence + ')'}),
                        el('span', {class: 'ospm-trace-reason', text: entry.result === 'match' ? tr.reasons.match : (tr.reasons[entry.reason] || entry.reason)}),
                        notes.length ? el('span', {class: 'ospm-trace-note', text: notes.join(' ')}) : null
                    ]);
                });
                if (data.match === 'implicit_deny') {
                    items.push(el('li', {class: 'ospm-trace-item is-match'}, [
                        icon('fa-check-circle'), el('span', {class: 'ospm-trace-name', text: tr.implicitDeny}),
                        el('span', {class: 'ospm-trace-reason', text: tr.reasons.match})
                    ]));
                }
                resultNode.appendChild(el('div', {class: 'ospm-trace'}, [
                    el('div', {class: 'ospm-trace-title', text: tr.evaluation}),
                    el('ol', {class: 'ospm-trace-list'}, items)
                ]));
            }
        }

        function append(node, children) {
            util.append(node, children);
        }

        return layer;
    }

    OSP.PolicyMatch = {open: open, defaults: defaults};
})(window);
