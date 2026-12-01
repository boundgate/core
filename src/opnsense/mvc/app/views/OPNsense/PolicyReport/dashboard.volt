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
 #
 # Dashboard > Security: security overview of the session log (aggregates of Log & Report), every row links
 # to the matching records in Log & Report. Data: /api/policy_report/dashboard/widget, script secdash.js.
 #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_secdash.css') }}">
<script src="{{ cache_safe('/ui/js/chart.umd.min.js') }}"></script>
{{ partial('OPNsense/PolicyReport/hovercard') }}
<script>
    'use strict';
    const SD_LABELS = {
        ranges: {
            '5m': "{{ lang._('5 minutes') }}", '1h': "{{ lang._('1 hour') }}", '24h': "{{ lang._('24 hours') }}",
            '7d': "{{ lang._('7 days') }}"
        },
        range_long: {
            '5m': "{{ lang._('Last 5 minutes') }}", '1h': "{{ lang._('Last hour') }}", '24h': "{{ lang._('Last 24 hours') }}",
            '7d': "{{ lang._('Last 7 days') }}"
        },
        previous: {
            '5m': "{{ lang._('vs previous 5 minutes') }}", '1h': "{{ lang._('vs previous hour') }}",
            '24h': "{{ lang._('vs previous 24 hours') }}", '7d': "{{ lang._('vs previous 7 days') }}"
        },
        engines: {
            webfilter: "{{ lang._('Web Filter') }}", dnsfilter: "{{ lang._('DNS Filter') }}", dnsbl: "{{ lang._('DNS blocklist') }}",
            app: "{{ lang._('Application Control') }}", ssl: "{{ lang._('SSL/SSH inspection') }}",
            filefilter: "{{ lang._('File Filter') }}", ips: "{{ lang._('IPS') }}", av: "{{ lang._('AntiVirus') }}",
            geoip: "{{ lang._('Geo Blocking') }}", portscan: "{{ lang._('Port scan') }}", feeds: "{{ lang._('Threat feeds') }}"
        },
        severities: {
            1: "{{ lang._('High') }}", 2: "{{ lang._('Medium') }}", 3: "{{ lang._('Low') }}", 4: "{{ lang._('Informational') }}"
        },
        actions: {
            blocked: "{{ lang._('Blocked') }}", monitored: "{{ lang._('Monitored') }}", warned: "{{ lang._('Warned') }}",
            authenticated: "{{ lang._('Authenticated') }}", allowed: "{{ lang._('Allowed (logged)') }}"
        },
        action_hints: {
            blocked: "{{ lang._('Blocked, including failed authentication and override') }}",
            monitored: "{{ lang._('Logged only (monitor / alert)') }}",
            warned: "{{ lang._('Warning page or authentication page shown') }}",
            authenticated: "{{ lang._('Allowed after authentication, override or proceeding past a warning') }}",
            allowed: "{{ lang._('Allowed and logged (allow, exempt)') }}"
        },
        risks: {
            1: "{{ lang._('Low') }}", 2: "{{ lang._('Medium') }}", 3: "{{ lang._('Elevated') }}", 4: "{{ lang._('High') }}",
            5: "{{ lang._('Critical') }}"
        },
        ssl_reasons: {
            self_signed_chain: "{{ lang._('Self-signed certificate in the chain') }}",
            self_signed: "{{ lang._('Self-signed certificate') }}",
            unknown_issuer: "{{ lang._('Unknown issuer (CA not trusted)') }}",
            expired: "{{ lang._('Certificate expired') }}", not_yet_valid: "{{ lang._('Certificate not yet valid') }}",
            revoked: "{{ lang._('Certificate revoked') }}", name_mismatch: "{{ lang._('Host name does not match the certificate') }}",
            timeout: "{{ lang._('TLS handshake timeout') }}", handshake: "{{ lang._('TLS handshake failed') }}",
            other: "{{ lang._('Other') }}"
        },
        sdwan: {
            dead: "{{ lang._('Member down') }}", alive: "{{ lang._('Member up') }}", missed: "{{ lang._('SLA missed') }}",
            met: "{{ lang._('SLA met') }}", member_change: "{{ lang._('Member changes') }}",
            default_route: "{{ lang._('Default route changes') }}"
        },
        kpi: {
            blocked: "{{ lang._('Blocked (all engines)') }}", ips: "{{ lang._('IPS blocked') }}",
            av: "{{ lang._('AntiVirus blocked') }}", filefilter: "{{ lang._('File Filter blocked') }}",
            webfilter: "{{ lang._('Web Filter blocked') }}", dnsfilter: "{{ lang._('DNS Filter blocked') }}",
            app: "{{ lang._('Applications blocked') }}", ssl: "{{ lang._('SSL/SSH inspection blocked') }}",
            geoip: "{{ lang._('Geo Blocking blocked') }}",
            feeds: "{{ lang._('Threat feed denials') }}", monitored: "{{ lang._('Monitored (all engines)') }}"
        },
        titles: {
            timeline: "{{ lang._('Security Events') }}", engines: "{{ lang._('Events by Engine and Action') }}",
            top: "{{ lang._('Top Events') }}", endpoints: "{{ lang._('Most Events') }}",
            ips: "{{ lang._('Intrusion Prevention') }}", web: "{{ lang._('Web Filter') }}", dns: "{{ lang._('DNS Filter') }}",
            apps: "{{ lang._('Application Control') }}", malware: "{{ lang._('AntiVirus & File Filter') }}",
            ssl: "{{ lang._('SSL/SSH Inspection') }}", feeds: "{{ lang._('Threat Feeds') }}",
            botnet: "{{ lang._('Botnet & Command and Control') }}", countries: "{{ lang._('Denied Traffic by Country') }}",
            sdwan: "{{ lang._('SD-WAN Links') }}", geo: "{{ lang._('Geo Blocking') }}"
        },
        subtitles: {
            timeline: "{{ lang._('by engine') }}", top: "{{ lang._('signatures, viruses, file types, categories, lists, applications') }}",
            endpoints: "{{ lang._('by source or destination') }}", apps: "{{ lang._('detected in traffic') }}",
            malware: "{{ lang._('viruses and file types') }}", feeds: "{{ lang._('IP reputation, denied sessions') }}",
            botnet: "{{ lang._('categories, lists and signatures named so') }}", sdwan: "{{ lang._('health check events') }}"
        },
        tabs: {
            categories: "{{ lang._('Categories') }}", domains: "{{ lang._('Domains') }}", lists: "{{ lang._('Lists') }}",
            errors: "{{ lang._('Issues') }}", servers: "{{ lang._('Servers') }}", signatures: "{{ lang._('Signatures') }}",
            severity: "{{ lang._('Severity') }}", sources: "{{ lang._('Sources') }}",
            destinations: "{{ lang._('Destinations') }}", inbound: "{{ lang._('Sources (inbound)') }}",
            users: "{{ lang._('Users') }}", countries: "{{ lang._('Countries') }}", profiles: "{{ lang._('Profiles') }}"
        },
        cols: {
            item: "{{ lang._('Item') }}", user: "{{ lang._('User') }}", engine: "{{ lang._('Engine') }}", events: "{{ lang._('Events') }}",
            sources: "{{ lang._('Sources') }}", destinations: "{{ lang._('Destinations') }}", last: "{{ lang._('Last Seen') }}",
            trend: "{{ lang._('Trend') }}", source: "{{ lang._('Source') }}", destination: "{{ lang._('Destination') }}",
            engines: "{{ lang._('Engines') }}", category: "{{ lang._('Category') }}", domains: "{{ lang._('Domains') }}",
            domain: "{{ lang._('Domain') }}", list: "{{ lang._('List') }}", application: "{{ lang._('Application') }}",
            risk: "{{ lang._('Risk') }}", sessions: "{{ lang._('Sessions') }}", bytes: "{{ lang._('Bytes') }}",
            detection: "{{ lang._('Virus / file type') }}", seen_at: "{{ lang._('Seen at') }}", issue: "{{ lang._('Issue') }}",
            servers: "{{ lang._('Servers') }}", server: "{{ lang._('Server') }}", example: "{{ lang._('Example') }}",
            country: "{{ lang._('Country') }}", denied: "{{ lang._('Denied sessions') }}",
            security: "{{ lang._('Security blocks') }}", signatures: "{{ lang._('Signatures') }}",
            signature: "{{ lang._('Signature') }}", severity: "{{ lang._('Severity') }}", feed: "{{ lang._('Feed') }}",
            policies: "{{ lang._('Policies') }}", member: "{{ lang._('Member') }}", time: "{{ lang._('Time') }}",
            total: "{{ lang._('Total') }}", profile: "{{ lang._('Profile') }}", profiles: "{{ lang._('Profiles') }}",
            countries: "{{ lang._('Countries') }}", inbound: "{{ lang._('Source checked') }}"
        },
        empty: {
            kpi: "{{ lang._('No security events in this period') }}",
            timeline: "{{ lang._('No security events in this period') }}",
            engines: "{{ lang._('No security events in this period') }}",
            top: "{{ lang._('No security events in this period') }}",
            endpoints: "{{ lang._('No security events in this period') }}",
            ips: "{{ lang._('No IPS events in this period') }}", web: "{{ lang._('No Web Filter events in this period') }}",
            dns: "{{ lang._('No DNS Filter events in this period') }}",
            apps: "{{ lang._('No applications detected in this period') }}",
            malware: "{{ lang._('No AntiVirus or File Filter events in this period') }}",
            ssl: "{{ lang._('No SSL/SSH inspection events in this period') }}",
            feeds: "{{ lang._('No sessions denied by threat feed policies in this period') }}",
            botnet: "{{ lang._('No events of botnet or command and control categories, lists or signatures in this period') }}",
            countries: "{{ lang._('No denied traffic with a known country in this period') }}",
            sdwan: "{{ lang._('No SD-WAN health check events in this period') }}",
            geo: "{{ lang._('No connections blocked by Geo Blocking in this period') }}"
        },
        text: {
            multiple_users: "{{ lang._('multiple users') }}", refresh: "{{ lang._('Refresh') }}", auto: "{{ lang._('Auto-refresh') }}", off: "{{ lang._('Off') }}",
            every: "{{ lang._('every %s') }}", s30: "{{ lang._('30 seconds') }}", m1: "{{ lang._('1 minute') }}",
            m5: "{{ lang._('5 minutes') }}", export: "{{ lang._('Export report') }}",
            print: "{{ lang._('Print / save as PDF') }}", csv_all: "{{ lang._('CSV of all widgets') }}",
            csv: "{{ lang._('Download CSV') }}", open_logs: "{{ lang._('Show in Log & Report') }}",
            show_table: "{{ lang._('Show as table') }}", show_chart: "{{ lang._('Show as chart') }}",
            lookup: "{{ lang._('Look up') }}",
            lookup_hint: "{{ lang._('What every security engine does with this destination (Security Profiles > Diagnostics)') }}",
            show_logs: "{{ lang._('Show the matching records in Log & Report') }}",
            show_sessions: "{{ lang._('Show the sessions in Log & Report') }}",
            show_security: "{{ lang._('Show the security events in Log & Report') }}",
            loading: "{{ lang._('Loading…') }}", error: "{{ lang._('The data could not be loaded') }}",
            nodb: "{{ lang._('No log database yet: enable session logging in Log & Report > Settings.') }}",
            settings: "{{ lang._('Log & Report settings') }}",
            no_previous: "{{ lang._('no earlier data') }}", new: "{{ lang._('new') }}",
            unchanged: "{{ lang._('unchanged') }}", ago_s: "{{ lang._('%d s ago') }}", ago_m: "{{ lang._('%d min ago') }}",
            ago_h: "{{ lang._('%d h ago') }}", ago_d: "{{ lang._('%d d ago') }}", updated: "{{ lang._('Updated %s') }}",
            report: "{{ lang._('Security report') }}", generated: "{{ lang._('Generated %s') }}",
            period: "{{ lang._('Period') }}", other: "{{ lang._('Other') }}", unknown: "{{ lang._('unknown') }}",
            sort_by: "{{ lang._('Sort by %s') }}", menu: "{{ lang._('Widget menu') }}",
            all_events: "{{ lang._('%s events') }}", blocked_of: "{{ lang._('%s blocked') }}",
            severity_hint: "{{ lang._('Signature severity as set by the IPS rule (priority 1 high .. 4 informational)') }}",
            feeds_unused: "{{ lang._('No policy uses a threat feed') }}", feeds_unused_short: "{{ lang._('not in use') }}",
            feeds_page: "{{ lang._('Threat Feeds') }}", internal: "{{ lang._('Internal (proxy inspection)') }}",
            internal_note: "{{ lang._('Internal (proxy inspection, loopback): %s events not listed.') }}",
            show: "{{ lang._('Show') }}", hide: "{{ lang._('Hide') }}", previous_period: "{{ lang._('Previous period') }}",
            total: "{{ lang._('Total') }}", sdwan_settings: "{{ lang._('SD-WAN') }}",
            events_page: "{{ lang._('Show the events in Log & Report') }}",
            dnsbl: "{{ lang._('DNS blocklist') }}", window: "{{ lang._('%s to %s') }}",
            hide_series: "{{ lang._('Click to hide or show') }}", more_rows: "{{ lang._('Top %d') }}"
        }
    };
    $(function () {
        SecDash.init(SD_LABELS);
    });
</script>
<script src="{{ asset.url('/ui/js/ospolicy/secdash.js') }}"></script>

<div class="sd-root" id="sd-root">
    <div class="sd-print-head">
        <h1>{{ lang._('Security report') }}</h1>
        <div id="sd-print-period"></div>
    </div>
    <div class="sd-toolbar">
        <div class="sd-toolbar-title">
            <span class="sd-period" id="sd-period"></span>
            <span class="sd-updated" id="sd-updated"></span>
        </div>
        <div class="sd-toolbar-tools">
            <div class="btn-group sd-ranges" id="sd-ranges" role="group" aria-label="{{ lang._('Time range') }}"></div>
            <div class="btn-group">
                <button type="button" class="btn btn-default dropdown-toggle" data-toggle="dropdown" id="sd-auto-btn"
                        title="{{ lang._('Auto-refresh') }}" aria-haspopup="true" aria-expanded="false">
                    <i class="fa fa-clock-o fa-fw"></i> <span id="sd-auto-label"></span> <span class="caret"></span>
                </button>
                <ul class="dropdown-menu dropdown-menu-right" id="sd-auto"></ul>
            </div>
            <button type="button" class="btn btn-default" id="sd-refresh" title="{{ lang._('Refresh') }}">
                <i class="fa fa-refresh fa-fw"></i>
            </button>
            <div class="btn-group">
                <button type="button" class="btn btn-default dropdown-toggle" data-toggle="dropdown"
                        aria-haspopup="true" aria-expanded="false">
                    <i class="fa fa-file-text-o fa-fw"></i> {{ lang._('Export report') }} <span class="caret"></span>
                </button>
                <ul class="dropdown-menu dropdown-menu-right">
                    <li><a href="#" id="sd-print"><i class="fa fa-print fa-fw"></i> {{ lang._('Print / save as PDF') }}</a></li>
                    <li><a href="#" id="sd-csv-all"><i class="fa fa-table fa-fw"></i> {{ lang._('CSV of all widgets') }}</a></li>
                </ul>
            </div>
        </div>
    </div>
    <div class="sd-banner" id="sd-banner" style="display: none;"></div>
    <div class="sd-kpis" id="sd-kpis"></div>
    <div class="sd-grid" id="sd-grid"></div>
</div>
