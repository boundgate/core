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

<script>
    'use strict';

    $(document).ready(function() {
        const gridId = '#grid-traffic';
        const REFRESH_MS = 10000;
        let pfStats = {};
        let policyList = [];
        let lastSummary = null;
        let refreshTimer = null;
        /* #policy=<uuid> (links from the policy pages) preselects the policy filter */
        let hashPolicy = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('policy') || '';

        const esc = (value) => $('<div/>').text(value ?? '').html();

        function badge(action) {
            return action === 'accept'
                ? '<span class="label label-success traffic-badge"><i class="fa fa-check fa-fw"></i> ACCEPT</span>'
                : '<span class="label label-danger traffic-badge"><i class="fa fa-ban fa-fw"></i> DENY</span>';
        }

        function endpoint(addr, port) {
            if (port === undefined || port === '') {
                return esc(addr);
            }
            return addr.includes(':') ? `[${esc(addr)}]:${esc(port)}` : `${esc(addr)}:${esc(port)}`;
        }

        function formatBytes(bytes) {
            const units = ['B', 'KB', 'MB', 'GB', 'TB'];
            let value = Number(bytes) || 0;
            let unit = 0;
            while (value >= 1024 && unit < units.length - 1) {
                value /= 1024;
                unit++;
            }
            return (unit === 0 ? value : value.toFixed(1)) + ' ' + units[unit];
        }

        function fillSelect(id, items, valueKey, labelFn) {
            const $select = $(id);
            items.forEach(item => $select.append($('<option/>').val(item[valueKey]).text(labelFn(item))));
            $select.selectpicker('refresh');
        }

        function renderTop(target, items, labelFn) {
            const $body = $(target).empty();
            if (items.length === 0) {
                $body.append($('<tr/>').append($('<td colspan="2" class="text-muted"/>').text("{{ lang._('No data') }}")));
                return;
            }
            const max = items[0].count;
            items.forEach(item => {
                const pct = max > 0 ? Math.round(100 * item.count / max) : 0;
                $body.append($('<tr/>').append(
                    $('<td class="traffic-top-label"/>').html(labelFn(item)).append(
                        $('<div class="traffic-bar"/>').css('width', pct + '%')
                    ),
                    $('<td class="text-right"/>').text(item.count)
                ));
            });
        }

        /* per policy: log records in the loaded window and pf counters since the last rule load */
        function renderPolicies() {
            const $body = $('#traffic_policies').empty();
            const logged = {};
            (lastSummary?.policies ?? []).forEach(item => logged[item.uuid] = item.count);
            const rows = policyList.filter(item => logged[item.uuid] || Number(pfStats[item.uuid]?.packets ?? 0) > 0);
            if (rows.length === 0) {
                $body.append($('<tr/>').append($('<td colspan="5" class="text-muted"/>').text("{{ lang._('No data') }}")));
                return;
            }
            rows.forEach(item => {
                const stats = pfStats[item.uuid] ?? null;
                const id = item.uuid === 'implicit_deny' ? '' : `<span class="text-muted">${esc(item.sequence)}</span> `;
                $body.append($('<tr/>').append(
                    $('<td/>').html(id + esc(item.name)),
                    $('<td class="text-right"/>').text(logged[item.uuid] ?? 0),
                    $('<td class="text-right"/>').text(stats ? stats.packets : '-'),
                    $('<td class="text-right"/>').text(stats ? formatBytes(stats.bytes) : '-'),
                    $('<td class="text-right"/>').text(stats ? stats.states : '-')
                ));
            });
        }

        function renderSummary(summary) {
            $('#traffic_total').text(summary.totals.records);
            $('#traffic_accept').text(summary.totals.accept);
            $('#traffic_deny').text(summary.totals.deny);
            renderTop('#traffic_services', summary.services, item => esc(item.label));
            renderTop('#traffic_destinations', summary.destinations, item =>
                item.label !== item.address
                    ? `${esc(item.label)} <small class="text-muted">${esc(item.address)}</small>`
                    : esc(item.label)
            );
            lastSummary = summary;
            renderPolicies();
        }

        /* pf counters since the last rule load, the log only holds policies with logging enabled */
        function loadStats() {
            ajaxGet('/api/policy/policy/stats', {}, function(data) {
                pfStats = data?.stats ?? {};
                renderPolicies();
            });
        }

        $(gridId).UIBootgrid({
            search: '/api/policy/traffic/search',
            datakey: 'seq',
            options: {
                rowCount: [50, 100, 250, 500],
                requestHandler: function(request) {
                    request.limit = $('#traffic_limit').val();
                    request.policy = $('#traffic_policy').val() || hashPolicy;
                    request.interface = $('#traffic_interface').val();
                    request.action = $('#traffic_action').val();
                    return request;
                },
                responseHandler: function(response) {
                    if (response.summary) {
                        renderSummary(response.summary);
                    }
                    return response;
                },
                formatters: {
                    text: (column, row) => esc(row[column.id]),
                    policy: function(column, row) {
                        const id = row.policy_uuid === 'implicit_deny' ? '' : `<span class="text-muted">${esc(row.policy_id)}</span> `;
                        return `${id}<a href="/ui/policy/policy">${esc(row.policy_name)}</a>`;
                    },
                    action: (column, row) => badge(row.action),
                    intf: function(column, row) {
                        return `${esc(row.srcintf_name || '?')} <i class="fa fa-long-arrow-right"></i> ${esc(row.dstintf_name)}`;
                    },
                    src: (column, row) => endpoint(row.src, row.srcport),
                    dst: (column, row) => endpoint(row.dst, row.dstport),
                    hostname: (column, row) => row.hostname ? esc(row.hostname) : '<span class="text-muted">-</span>',
                    protocol: (column, row) => esc((row.protocol || '').toUpperCase()),
                }
            }
        });

        ajaxGet('/api/policy/traffic/filters', {}, function(data) {
            policyList = data.policies ?? [];
            renderPolicies();
            fillSelect('#traffic_policy', data.policies ?? [], 'uuid',
                item => item.uuid === 'implicit_deny' ? item.name : `${item.sequence} ${item.name}`);
            fillSelect('#traffic_interface', data.interfaces ?? [], 'key', item => item.name);
            fillSelect('#traffic_action', data.actions ?? [], 'key', item => item.name);
            if (hashPolicy && (data.policies ?? []).some(item => item.uuid === hashPolicy)) {
                $('#traffic_policy').val(hashPolicy).selectpicker('refresh');
            }
        });

        $('#traffic_policy').change(function() {
            hashPolicy = '';
        });
        $('#traffic_policy, #traffic_interface, #traffic_action, #traffic_limit').change(function() {
            $(gridId).bootgrid('reload');
        });

        $('#traffic_refresh').click(function() {
            loadStats();
            $(gridId).bootgrid('reload');
        });

        $('#traffic_auto').change(function() {
            clearInterval(refreshTimer);
            refreshTimer = null;
            localStorage.setItem('policy_traffic_auto', this.checked ? '1' : '0');
            if (this.checked) {
                refreshTimer = setInterval(function() {
                    /* skip while the tab is hidden, the log read is not free */
                    if (!document.hidden) {
                        loadStats();
                        $(gridId).bootgrid('reload');
                    }
                }, REFRESH_MS);
            }
        });
        $('#traffic_auto').prop('checked', localStorage.getItem('policy_traffic_auto') === '1').change();

        $('.selectpicker').selectpicker();
        loadStats();
    });
</script>

<style>
    .traffic-badge {
        display: inline-block;
        min-width: 70px;
        font-size: 90%;
    }
    .traffic-toolbar {
        padding: 10px 15px 0 15px;
    }
    .traffic-toolbar .bootstrap-select {
        margin-right: 6px;
        margin-bottom: 10px;
    }
    .traffic-toolbar label {
        font-weight: normal;
        margin-right: 12px;
    }
    .traffic-panel table {
        margin-bottom: 0;
    }
    .traffic-panel .panel-heading {
        font-weight: bold;
        padding: 6px 10px;
    }
    .traffic-top-label {
        position: relative;
        word-break: break-all;
    }
    .traffic-bar {
        height: 3px;
        background-color: #4f8ac9;
        opacity: 0.6;
        margin-top: 2px;
    }
</style>

<div class="content-box traffic-toolbar">
    <select id="traffic_policy" class="selectpicker" data-width="220px" data-live-search="true" data-size="10">
        <option value="">{{ lang._('All policies') }}</option>
    </select>
    <select id="traffic_interface" class="selectpicker" data-width="160px" data-size="10">
        <option value="">{{ lang._('All interfaces') }}</option>
    </select>
    <select id="traffic_action" class="selectpicker" data-width="140px">
        <option value="">{{ lang._('All actions') }}</option>
    </select>
    <select id="traffic_limit" class="selectpicker" data-width="190px" title="{{ lang._('Log lines to inspect') }}">
        <option value="500">{{ lang._('Last %s log lines') | format('500') }}</option>
        <option value="2000" selected="selected">{{ lang._('Last %s log lines') | format('2000') }}</option>
        <option value="5000">{{ lang._('Last %s log lines') | format('5000') }}</option>
        <option value="20000">{{ lang._('Last %s log lines') | format('20000') }}</option>
    </select>
    <label><input type="checkbox" id="traffic_auto"/> {{ lang._('Auto refresh (10s)') }}</label>
    <button id="traffic_refresh" type="button" class="btn btn-default btn-sm" style="margin-bottom: 10px;">
        <i class="fa fa-refresh fa-fw"></i> {{ lang._('Refresh') }}
    </button>
    <span class="text-muted" style="margin-left: 12px;">
        {{ lang._('Total') }} <strong id="traffic_total">0</strong> &middot;
        {{ lang._('Accept') }} <strong id="traffic_accept" class="text-success">0</strong> &middot;
        {{ lang._('Deny') }} <strong id="traffic_deny" class="text-danger">0</strong>
    </span>
</div>

<div class="row" style="margin-top: 10px;">
    <div class="col-md-4">
        <div class="panel panel-default traffic-panel">
            <div class="panel-heading">{{ lang._('Top services') }}</div>
            <table class="table table-condensed"><tbody id="traffic_services"></tbody></table>
        </div>
    </div>
    <div class="col-md-4">
        <div class="panel panel-default traffic-panel">
            <div class="panel-heading">{{ lang._('Top destinations') }}</div>
            <table class="table table-condensed"><tbody id="traffic_destinations"></tbody></table>
        </div>
    </div>
    <div class="col-md-4">
        <div class="panel panel-default traffic-panel">
            <div class="panel-heading">{{ lang._('Policies') }}</div>
            <table class="table table-condensed">
                <thead>
                    <tr>
                        <th>{{ lang._('Policy') }}</th>
                        <th class="text-right" title="{{ lang._('Log records in the loaded window') }}">{{ lang._('Logged') }}</th>
                        <th class="text-right" title="{{ lang._('pf counters since the last rule load') }}">{{ lang._('Packets') }}</th>
                        <th class="text-right" title="{{ lang._('pf counters since the last rule load') }}">{{ lang._('Bytes') }}</th>
                        <th class="text-right" title="{{ lang._('pf counters since the last rule load') }}">{{ lang._('States') }}</th>
                    </tr>
                </thead>
                <tbody id="traffic_policies"></tbody>
            </table>
        </div>
    </div>
</div>

<div class="content-box">
    <table id="grid-traffic" class="table table-condensed table-hover table-striped table-responsive">
        <thead>
        <tr>
            <th data-column-id="seq" data-type="string" data-identifier="true" data-visible="false">#</th>
            <th data-column-id="timestamp" data-formatter="text" data-width="11em">{{ lang._('Time') }}</th>
            <th data-column-id="policy_name" data-formatter="policy">{{ lang._('Policy') }}</th>
            <th data-column-id="action" data-formatter="action" data-width="8em">{{ lang._('Action') }}</th>
            <th data-column-id="dstintf_name" data-formatter="intf" data-width="12em">{{ lang._('From / To') }}</th>
            <th data-column-id="src" data-formatter="src">{{ lang._('Source') }}</th>
            <th data-column-id="dst" data-formatter="dst">{{ lang._('Destination') }}</th>
            <th data-column-id="hostname" data-formatter="hostname">{{ lang._('Hostname') }}</th>
            <th data-column-id="service" data-formatter="text" data-width="9em">{{ lang._('Service') }}</th>
            <th data-column-id="protocol" data-formatter="protocol" data-width="6em">{{ lang._('Protocol') }}</th>
        </tr>
        </thead>
        <tbody>
        </tbody>
    </table>
</div>
