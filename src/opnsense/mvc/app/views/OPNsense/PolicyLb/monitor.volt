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
 # Dashboard: Load Balance Monitor, live state of the real servers of every virtual server (load balancer statistics
 # and the firewall's health agent), refreshed every 10 seconds. Real servers can be put into drain / maintenance
 # until the next apply.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_lb.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_lb/lb.js') }}"></script>

<script>
    $(document).ready(function() {
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const Lb = OSPolicy.Lb;
        OSPolicy.setI18n({noMatches: "{{ lang._('No matching entries') }}", groupCount: "%s"});
        Lb.setI18n({
            st_up: "{{ lang._('Up') }}",
            st_down: "{{ lang._('Down') }}",
            st_goingdown: "{{ lang._('Up, failing') }}",
            st_goingup: "{{ lang._('Down, recovering') }}",
            st_maint: "{{ lang._('Maintenance') }}",
            st_drain: "{{ lang._('Draining') }}",
            st_nocheck: "{{ lang._('Up (no check)') }}",
            st_unknown: "{{ lang._('Unknown') }}"
        });
        const tr = {
            vs: "{{ lang._('Virtual Server') }}",
            server: "{{ lang._('Real Server') }}",
            status: "{{ lang._('Status') }}",
            mode: "{{ lang._('Mode') }}",
            check: "{{ lang._('Health Check') }}",
            rtt: "{{ lang._('Response Time') }}",
            sessions: "{{ lang._('Sessions') }}",
            total: "{{ lang._('Total Sessions') }}",
            bytes: "{{ lang._('Bytes') }}",
            changed: "{{ lang._('Last Change') }}",
            downs: "{{ lang._('Down Count') }}",
            refresh: "{{ lang._('Refresh') }}",
            markUp: "{{ lang._('Mark as Up') }}",
            drain: "{{ lang._('Drain') }}",
            maint: "{{ lang._('Maintenance') }}",
            selectFirst: "{{ lang._('Select one or more real servers first.') }}",
            byVs: "{{ lang._('By virtual server') }}",
            notRunning: "{{ lang._('The load balancer is not running.') }}",
            empty: "{{ lang._('No virtual servers configured.') }}",
            active: "{{ lang._('Active') }}",
            standby: "{{ lang._('Standby') }}",
            disable: "{{ lang._('Disabled') }}",
            ago: "{{ lang._('%s ago') }}",
            edit: "{{ lang._('Edit virtual server') }}",
            ms: "{{ lang._('%s ms') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });

        const duration = function(seconds) {
            if (seconds === null || seconds === undefined || seconds < 0) {
                return '';
            }
            const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60), s = seconds % 60;
            const text = d ? d + 'd ' + h + 'h' : (h ? h + 'h ' + m + 'm' : (m ? m + 'm ' + s + 's' : s + 's'));
            return tr.ago.replace('%s', text);
        };
        const bytes = function(n) {
            if (n === null || n === undefined) {
                return '';
            }
            const units = ['B', 'kB', 'MB', 'GB', 'TB'];
            let i = 0;
            let v = n;
            while (v >= 1000 && i < units.length - 1) {
                v /= 1000;
                i++;
            }
            return (i ? v.toFixed(1) : String(v)) + ' ' + units[i];
        };
        let running = true;
        const notice = document.getElementById('lbm_notice');

        function load() {
            return new Promise(function(resolve) {
                $.ajax({type: 'GET', url: '/api/policy_lb/monitor/state', dataType: 'json', global: false,
                    complete: function(xhr, status) {
                        const data = status === 'success' && xhr.responseJSON ? xhr.responseJSON : {rows: []};
                        running = !!data.running;
                        notice.hidden = running || !(data.rows || []).length;
                        const rows = [];
                        (data.rows || []).forEach(function(vs) {
                            const servers = vs.servers || [];
                            if (!servers.length) {
                                rows.push({uuid: 'vs-' + vs.uuid, vs: vs, server: null});
                            }
                            servers.forEach((s) => rows.push({uuid: s.key, vs: vs, server: s}));
                        });
                        resolve(rows);
                    }});
            });
        }

        function setState(list, state) {
            const rows = list.selected().filter((r) => r.server);
            if (!rows.length) {
                BootstrapDialog.alert({type: BootstrapDialog.TYPE_INFO, message: tr.selectFirst});
                return;
            }
            Promise.all(rows.map((r) => L.api.post('/api/policy_lb/monitor/server/' + encodeURIComponent(r.server.key) + '/' + state))).then(() => list.reload());
        }

        const columns = [
            {id: 'server', title: tr.server, minWidth: 150, grow: 2, fixed: true,
                render: (r) => (r.server ? O.nameCell(r.server.ip + ':' + r.server.port, 'fa-hdd-o', '') : el('span', {class: 'ospl-muted', text: '-'})),
                text: (r) => (r.server ? r.server.ip + ':' + r.server.port : '')},
            {id: 'status', title: tr.status, minWidth: 120, grow: 1, priority: 0,
                render: (r) => (r.server ? Lb.statusChip(running ? r.server.status : '') : ''), text: (r) => (r.server ? String(r.server.status || '') : '')},
            {id: 'mode', title: tr.mode, minWidth: 90, grow: 0.6, priority: 2, text: (r) => (r.server ? tr[r.server.configured] || String(r.server.configured || '') : '')},
            {id: 'check', title: tr.check, minWidth: 160, grow: 2, priority: 1,
                text: (r) => (r.server ? [r.server.check_status, r.server.check_desc].filter(Boolean).join(': ') : '')},
            {id: 'rtt', title: tr.rtt, minWidth: 100, grow: 0.6, priority: 2,
                text: (r) => (r.server && r.server.check_duration !== null && r.server.check_duration !== undefined ? tr.ms.replace('%s', r.server.check_duration) : '')},
            {id: 'changed', title: tr.changed, minWidth: 100, grow: 0.8, priority: 3, text: (r) => (r.server ? duration(r.server.last_change) : '')},
            {id: 'sessions', title: tr.sessions, minWidth: 80, grow: 0.5, priority: 1, text: (r) => (r.server && r.server.sessions !== null ? String(r.server.sessions) : '')},
            {id: 'total', title: tr.total, minWidth: 100, grow: 0.6, priority: 3, text: (r) => (r.server && r.server.total !== null ? String(r.server.total) : '')},
            {id: 'bytes', title: tr.bytes, minWidth: 110, grow: 0.8, priority: 3,
                text: (r) => (r.server ? bytes(r.server.bytes_in) + ' / ' + bytes(r.server.bytes_out) : '')},
            {id: 'downs', title: tr.downs, minWidth: 90, grow: 0.5, priority: 4, visible: false, text: (r) => (r.server && r.server.down_count !== null ? String(r.server.down_count) : '')}
        ];
        const list = new O.List('#lbm_list', {
            id: 'lbmonitor_live',
            load: load,
            columns: columns,
            views: [{
                id: 'vs', label: tr.byVs, groupBy: (r) => r.vs.name,
                groupLabel: (key, rows) => {
                    const vs = rows.length ? rows[0].vs : {addresses: [], port: ''};
                    return key + '  ' + Lb.endpointText(vs.addresses, vs.port) + (vs.sessions !== null && vs.sessions !== undefined ? '  · ' + tr.sessions + ' ' + vs.sessions : '');
                }
            }],
            defaultView: 'vs',
            label: (r) => (r.server ? r.server.ip : r.vs.name),
            leftTools: [
                {icon: 'fa-refresh', label: tr.refresh, onClick: (lst) => lst.reload()},
                {icon: 'fa-check', label: tr.markUp, write: true, area: 'policy', onClick: (lst) => setState(lst, 'ready')},
                {icon: 'fa-pause', label: tr.drain, write: true, area: 'policy', onClick: (lst) => setState(lst, 'drain')},
                {icon: 'fa-wrench', label: tr.maint, write: true, area: 'policy', onClick: (lst) => setState(lst, 'maint')}
            ],
            actions: {
                edit: (row) => { window.location.href = '/ui/policy_lb/virtual_server#edit=' + encodeURIComponent(row.vs.uuid); }
            },
            empty: {text: tr.empty}
        });
        list.reload();
        setInterval(() => { if (!document.hidden) { list.reload(); } }, 10000);
    });
</script>

<div class="content-box ospl-page" id="lbm_page">
    <div class="alert alert-warning" id="lbm_notice" hidden>{{ lang._('The load balancer is not running.') }}</div>
    <div id="lbm_list"></div>
</div>
