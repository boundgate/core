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
 # Policy & Objects: Health Check (health checks of the virtual servers' real servers, model OPNsense.PolicyLb).
 # PING and DNS are probed by the firewall's health agent, TCP / HTTP / HTTPS by the load balancer itself.
 # One URL for the list and the full page editor (#new, #edit=<uuid>, #clone=<uuid>).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy_lb/virtual_server/';
        const pageUrl = '/ui/policy_lb/health_check';
        const flashKey = 'ospolicy.flash.lbmonitor';
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;

        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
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
            notFound: "{{ lang._('The requested health check does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}"
        });
        const tr = {
            name: "{{ lang._('Name') }}",
            comments: "{{ lang._('Comments') }}",
            type: "{{ lang._('Type') }}",
            interval: "{{ lang._('Interval (s)') }}",
            timeout: "{{ lang._('Timeout (s)') }}",
            retry: "{{ lang._('Retry') }}",
            retryHelp: "{{ lang._('Failed checks in a row before a real server is down. It is up again after its hold down time with passing checks.') }}",
            port: "{{ lang._('Port') }}",
            portHelp: "{{ lang._('0: the port of the real server (DNS: 53).') }}",
            httpGet: "{{ lang._('URL') }}",
            httpMatch: "{{ lang._('Matched content') }}",
            httpMatchHelp: "{{ lang._('Text the response has to contain. Empty: any 2xx / 3xx answer.') }}",
            httpStatus: "{{ lang._('Expected status') }}",
            httpStatusHelp: "{{ lang._('Status code or range, e.g. 200 or 200-299 (used when no content is matched).') }}",
            httpHost: "{{ lang._('Host header') }}",
            dnsProtocol: "{{ lang._('Protocol') }}",
            dnsDomain: "{{ lang._('Request domain') }}",
            dnsMatch: "{{ lang._('Matched IP') }}",
            dnsMatchHelp: "{{ lang._('The answer has to contain this address. Empty: any successful answer.') }}",
            sectionHttp: "{{ lang._('HTTP') }}",
            sectionDns: "{{ lang._('DNS') }}",
            ref: "{{ lang._('Ref.') }}",
            empty: "{{ lang._('No health checks yet.') }}",
            createFirst: "{{ lang._('Create New Health Check') }}",
            titleNew: "{{ lang._('New Health Check') }}",
            titleEdit: "{{ lang._('Edit Health Check') }}",
            titleClone: "{{ lang._('Clone Health Check') }}",
            deleteRefused: "{{ lang._('Not deleted') }}",
            vservers: "{{ lang._('Virtual Servers') }}",
            monitorPage: "{{ lang._('Load Balance Monitor') }}",
            howItWorks: "{{ lang._('A virtual server uses one health check for its real servers (each real server can turn it off). PING and DNS checks run on the firewall itself, TCP, HTTP and HTTPS checks in the load balancer.') }}",
            refTitle: "{{ lang._('Used by') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const route = O.watchRoute();
        O.page('#hc_page');
        if (route.mode === 'list') {
            document.getElementById('hc_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('hc_list').hidden = true;
            buildEditor(route);
        }

        function refsCell(r) {
            const refs = r.refs || [];
            if (!refs.length) {
                return el('span', {class: 'ospl-muted', text: '0'});
            }
            return el('span', {title: refs.map((x) => x.name).join(', '), text: String(refs.length)});
        }

        function buildList() {
            const autoApply = OSPolicy.AutoApply.attach('#hc_list', {
                retryUrl: endpoint + 'apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey
            });
            const columns = [
                {id: 'name', title: tr.name, minWidth: 140, grow: 2, fixed: true, render: (r) => O.nameCell(r.name, 'fa-heartbeat', r.comments), text: (r) => r.name},
                {id: 'type', title: tr.type, minWidth: 80, grow: 0.5, priority: 1, text: (r) => String(r.type || '').toUpperCase()},
                {id: 'interval', title: tr.interval, minWidth: 90, grow: 0.5, priority: 2, text: (r) => String(r.interval || '')},
                {id: 'timeout', title: tr.timeout, minWidth: 90, grow: 0.5, priority: 2, text: (r) => String(r.timeout || '')},
                {id: 'retry', title: tr.retry, minWidth: 70, grow: 0.5, priority: 3, text: (r) => String(r.retry || '')},
                {id: 'port', title: tr.port, minWidth: 70, grow: 0.5, priority: 3, text: (r) => (String(r.port) === '0' ? '' : String(r.port || ''))},
                {id: 'refs', title: tr.ref, minWidth: 60, grow: 0.3, priority: 1, render: refsCell, text: (r) => String((r.refs || []).length)}
            ];
            const list = new O.List('#hc_list', {
                id: 'lbmonitor',
                load: () => L.api.search(endpoint + 'search_monitor'),
                columns: columns,
                views: [{id: 'name', label: tr.name}],
                defaultView: 'name',
                label: (r) => r.name,
                canRemove: (r) => !(r.refs || []).length,
                actions: {
                    create: () => O.go('new'),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => autoApply.batch(rows, (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_monitor/' + encodeURIComponent(row.uuid), d)))
                        .then(function(results) {
                            const msgs = (results || []).filter((r) => r && r.ok && r.data && r.data.result === 'failed').map((r) => String(r.data.message || ''));
                            if (msgs.length) {
                                BootstrapDialog.alert({title: tr.deleteRefused, type: BootstrapDialog.TYPE_WARNING, message: $(el('ul', {}, msgs.map((m) => el('li', {text: m}))))});
                            }
                            return results;
                        })
                },
                empty: {text: tr.empty, createLabel: tr.createFirst}
            });
            list.reload();
        }

        function buildEditor(rt) {
            O.formUi();
            const http = {field: 'type', is: ['http', 'https']};
            const sections = [
                {
                    id: 'general', title: '', fields: [
                        {id: 'name', type: 'text', label: tr.name, required: true, maxlength: 35},
                        {id: 'comments', type: 'text', label: tr.comments, maxlength: 255},
                        {id: 'type', type: 'toggle', label: tr.type},
                        {id: 'interval', type: 'number', label: tr.interval, required: true},
                        {id: 'timeout', type: 'number', label: tr.timeout, required: true},
                        {id: 'retry', type: 'number', label: tr.retry, help: tr.retryHelp, required: true},
                        {id: 'port', type: 'number', label: tr.port, help: tr.portHelp, visibleWhen: {field: 'type', not: 'ping'}}
                    ]
                },
                {
                    id: 'http', title: tr.sectionHttp, fields: [
                        {id: 'http_get', type: 'text', label: tr.httpGet, hint: '/', visibleWhen: http},
                        {id: 'http_match', type: 'text', label: tr.httpMatch, help: tr.httpMatchHelp, visibleWhen: http},
                        {id: 'http_status', type: 'text', label: tr.httpStatus, help: tr.httpStatusHelp, hint: '200', advanced: true, visibleWhen: http},
                        {id: 'http_host', type: 'text', label: tr.httpHost, hint: 'www.example.com', advanced: true, visibleWhen: http}
                    ]
                },
                {
                    id: 'dns', title: tr.sectionDns, fields: [
                        {id: 'dns_protocol', type: 'toggle', label: tr.dnsProtocol, visibleWhen: {field: 'type', is: 'dns'}},
                        {id: 'dns_request_domain', type: 'text', label: tr.dnsDomain, hint: 'www.example.com', visibleWhen: {field: 'type', is: 'dns'}},
                        {id: 'dns_match_ip', type: 'text', ip: 'host', label: tr.dnsMatch, help: tr.dnsMatchHelp, visibleWhen: {field: 'type', is: 'dns'}}
                    ]
                }
            ];
            const form = new OSPolicy.Form('#hc_editor', {
                modelKey: 'monitor',
                getUrl: endpoint + 'get_monitor/',
                addUrl: endpoint + 'add_monitor',
                setUrl: endpoint + 'set_monitor/',
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                sections: sections,
                returnUrl: pageUrl,
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: (frm, node) => O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_monitor' : endpoint + 'set_monitor/' + f.uuid),
                    blocks: [el('div', {class: 'osp-aside-block'}, [el('p', {class: 'ospl-muted', text: tr.howItWorks})])],
                    links: [
                        {href: '/ui/policy_lb/virtual_server', icon: 'fa-server', text: tr.vservers},
                        {href: '/ui/policy_lb/monitor', icon: 'fa-server', text: tr.monitorPage}
                    ]
                }),
                onLoaded: (f) => O.compactHelp(f)
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="hc_page">
    <div id="hc_list"></div>
    <div id="hc_editor"></div>
</div>
