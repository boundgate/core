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
 # Firewall Policy: "Edit Policy" of the pinned Implicit Deny row (/ui/policy/policy_edit/implicit_deny), like the
 # reference: interfaces any / any, source and destination all (IPv4 and IPv6), action DENY, all read only, and
 # the only settings "Log IPv4 Violation Traffic" / "Log IPv6 Violation Traffic" (Policy general.implicit_deny_log /
 # implicit_deny_log6, compiled per address family by PolicyCompiler::implicitDeny()).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/policy/';
        const util = OSPolicy.util;
        const el = util.el;
        const L = OSPolicy.List;
        const O = OSPolicy.Objects;
        OSPolicy.setI18n({
            save: "{{ lang._('OK') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}"
        });
        const tr = {
            title: "{{ lang._('Edit Policy') }}",
            subtitle: "{{ lang._('Implicit Deny') }}",
            incoming: "{{ lang._('Incoming interface') }}",
            outgoing: "{{ lang._('Outgoing interface') }}",
            source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}",
            action: "{{ lang._('Action') }}",
            accept: "{{ lang._('ACCEPT') }}",
            deny: "{{ lang._('DENY') }}",
            any: "{{ lang._('any') }}",
            all: "{{ lang._('all') }}",
            log4: "{{ lang._('Log IPv4 Violation Traffic') }}",
            log6: "{{ lang._('Log IPv6 Violation Traffic') }}",
            logHelp: "{{ lang._('Log forwarded traffic dropped because no policy accepted it.') }}",
            statistics: "{{ lang._('Statistics (since last reset)') }}",
            policyId: "{{ lang._('ID') }}",
            hits: "{{ lang._('Hit count') }}",
            bytes: "{{ lang._('Total bytes') }}",
            unavailable: "{{ lang._('Not available') }}",
            viewLogs: "{{ lang._('View matching logs') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            reports: "{{ lang._('Forward Traffic') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });
        O.formUi();

        const chips = (items) => el('div', {class: 'osp-static-chips'}, items.map((item) => L.chip(item[1], item[0])));
        const both = [['fa-sitemap', 'IPv4 ' + tr.all], ['fa-sitemap', 'IPv6 ' + tr.all]];
        const readonlyAction = () => el('div', {class: 'osp-toggle', role: 'radiogroup', 'aria-label': tr.action}, [
            el('button', {type: 'button', class: 'osp-toggle-btn osp-toggle-btn--accept', disabled: true}, [util.icon('fa-check'), el('span', {text: ' ' + tr.accept})]),
            el('button', {type: 'button', class: 'osp-toggle-btn is-active osp-toggle-btn--deny', disabled: true, 'aria-checked': 'true'},
                [util.icon('fa-ban'), el('span', {text: ' ' + tr.deny})])
        ]);

        function aside(frm, node) {
            const stats = el('dl', {class: 'osp-kv osp-kv--table'}, [
                el('dt', {text: tr.policyId}), el('dd', {text: '0'}),
                el('dt', {text: tr.hits}), el('dd', {text: '…'})
            ]);
            L.api.get(endpoint + 'stats', {}, true).then(function(res) {
                const hit = res.ok && res.data && res.data.stats ? (res.data.stats.implicit_deny || {}) : null;
                util.clear(stats);
                const num = (v) => Number(v || 0).toLocaleString();
                util.append(stats, [
                    el('dt', {text: tr.policyId}), el('dd', {text: '0'}),
                    el('dt', {text: tr.hits}), el('dd', {text: hit ? num(hit.packets) : tr.unavailable}),
                    el('dt', {text: tr.bytes}), el('dd', {text: hit ? num(hit.bytes) : tr.unavailable})
                ]);
            });
            const logsUrl = '/ui/policy_report/forward#' + new URLSearchParams({q: 'policyid:implicit_deny', t: '24h'}).toString();
            node.appendChild(el('div', {class: 'osp-aside-block'}, [
                el('h4', {class: 'osp-aside-title', text: tr.statistics}),
                stats,
                el('a', {class: 'btn btn-default osp-aside-btn', href: logsUrl}, [util.icon('fa-search'), el('span', {text: tr.viewLogs})])
            ]));
            return O.infoAside(frm, node, {
                apiUrl: () => endpoint + 'set_implicit/implicit_deny',
                links: [
                    {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.policies},
                    {href: '/ui/policy_report/forward', icon: 'fa-eye', text: tr.reports}
                ]
            });
        }

        const form = new OSPolicy.Form('#implicit_edit', {
            modelKey: 'implicit',
            getUrl: endpoint + 'get_implicit/',
            setUrl: endpoint + 'set_implicit/',
            uuid: 'implicit_deny',
            sections: [
                {
                    id: 'match', title: '', fields: [
                        {id: 'ro_srcintf', type: 'static', local: true, label: tr.incoming, render: () => chips([['fa-exchange', tr.any]])},
                        {id: 'ro_dstintf', type: 'static', local: true, label: tr.outgoing, render: () => chips([['fa-exchange', tr.any]])},
                        {id: 'ro_source', type: 'static', local: true, label: tr.source, render: () => chips(both)},
                        {id: 'ro_destination', type: 'static', local: true, label: tr.destination, render: () => chips(both)},
                        {id: 'ro_action', type: 'static', local: true, label: tr.action, render: readonlyAction}
                    ]
                },
                {
                    id: 'logging', title: '', fields: [
                        {id: 'implicit_deny_log', type: 'switch', label: tr.log4, help: tr.logHelp, family: 'inet'},
                        {id: 'implicit_deny_log6', type: 'switch', label: tr.log6, help: tr.logHelp, family: 'inet6'}
                    ]
                }
            ],
            title: tr.title,
            subtitle: tr.subtitle,
            returnUrl: '/ui/policy/policy',
            onSaved: (data, f) => {
                OSPolicy.AutoApply.flash('ospolicy.flash.policy', data);
                f.leave();
            },
            aside: aside,
            onLoaded: (f) => O.compactHelp(f)
        });
        form.load();
    });
</script>

<div class="content-box">
    <div id="implicit_edit"></div>
</div>
