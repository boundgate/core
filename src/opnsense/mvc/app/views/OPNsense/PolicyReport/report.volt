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

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_report.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_dropdown.js') }}"></script>
{{ partial('OPNsense/PolicyReport/hovercard') }}

<script>
    'use strict';

    const PL_LABELS = {
        fields: {
            time: "{{ lang._('Time') }}", end: "{{ lang._('End') }}", duration: "{{ lang._('Duration') }}",
            action: "{{ lang._('Action') }}", status: "{{ lang._('Status') }}", policy: "{{ lang._('Policy') }}",
            policyid: "{{ lang._('Policy ID') }}", src: "{{ lang._('Source') }}", dst: "{{ lang._('Destination') }}",
            ip: "{{ lang._('Any address') }}", natsrc: "{{ lang._('Translated source') }}",
            natdst: "{{ lang._('Translated destination') }}", srcport: "{{ lang._('Source port') }}",
            dstport: "{{ lang._('Destination port') }}", proto: "{{ lang._('Protocol') }}",
            ipver: "{{ lang._('IP version') }}", service: "{{ lang._('Service') }}", app: "{{ lang._('Application protocol') }}",
            application: "{{ lang._('Application Name') }}", appcat: "{{ lang._('Application Category') }}",
            hostname: "{{ lang._('Host name') }}", srcdevice: "{{ lang._('Source device') }}",
            dstdevice: "{{ lang._('Destination device') }}", device: "{{ lang._('Device') }}",
            srcmac: "{{ lang._('Source MAC') }}", srcintf: "{{ lang._('Incoming interface') }}",
            dstintf: "{{ lang._('Outgoing interface') }}", intf: "{{ lang._('Interface') }}",
            srccountry: "{{ lang._('Source country') }}", dstcountry: "{{ lang._('Destination country') }}",
            country: "{{ lang._('Country') }}", sent: "{{ lang._('Sent') }}", received: "{{ lang._('Received') }}",
            bytes: "{{ lang._('Bytes') }}", packets: "{{ lang._('Packets') }}", category: "{{ lang._('Category') }}",
            severity: "{{ lang._('Severity') }}", signature: "{{ lang._('Signature') }}", sid: "{{ lang._('Signature ID') }}",
            class: "{{ lang._('Class') }}", subtype: "{{ lang._('Type') }}", user: "{{ lang._('User') }}",
            message: "{{ lang._('Message') }}", client: "{{ lang._('Client') }}", qname: "{{ lang._('Query') }}",
            qtype: "{{ lang._('Query type') }}", blocklist: "{{ lang._('Blocklist') }}",
            nat: "{{ lang._('NAT') }}", kind: "{{ lang._('Kind') }}", rule_label: "{{ lang._('Rule label') }}",
            security: "{{ lang._('Security') }}", secaction: "{{ lang._('Security action') }}",
            seccount: "{{ lang._('Security events') }}", sessionid: "{{ lang._('Session ID') }}",
            profile: "{{ lang._('Profile') }}", profileid: "{{ lang._('Profile ID') }}",
            session: "{{ lang._('Session') }}", url: "{{ lang._('URL') }}",
            group: "{{ lang._('User group') }}", usersource: "{{ lang._('User source') }}",
            type: "{{ lang._('Event type') }}", object: "{{ lang._('Object') }}", logdesc: "{{ lang._('Log Description') }}",
            reason: "{{ lang._('Reason') }}", repeat: "{{ lang._('Repeated') }}", level: "{{ lang._('Level') }}"
        },
        ops: {
            eq: "{{ lang._('is') }}", neq: "{{ lang._('is not') }}", contains: "{{ lang._('contains') }}",
            starts: "{{ lang._('starts with') }}", gt: "{{ lang._('greater than') }}", lt: "{{ lang._('less than') }}",
            in_subnet: "{{ lang._('in subnet') }}"
        },
        text: {
            add_filter: "{{ lang._('Add Filter') }}", apply: "{{ lang._('Apply') }}", cancel: "{{ lang._('Cancel') }}",
            exclude: "{{ lang._('Exclude (NOT)') }}", filter_by: "{{ lang._('Filter by') }}",
            exclude_value: "{{ lang._('Exclude') }}", copy: "{{ lang._('Copy value') }}",
            values: "{{ lang._('Values, press enter to add') }}", no_data: "{{ lang._('No records found') }}",
            loading: "{{ lang._('Loading...') }}", of: "{{ lang._('of') }}", more: "{{ lang._('more than') }}",
            related: "{{ lang._('Related logs') }}", raw: "{{ lang._('Raw data') }}", dns: "{{ lang._('DNS lookups') }}",
            security: "{{ lang._('Security events') }}", sessions: "{{ lang._('Sessions') }}",
            details: "{{ lang._('Details') }}", show_logs: "{{ lang._('Show logs') }}",
            save_filter: "{{ lang._('Save current filter...') }}", filter_name: "{{ lang._('Filter name') }}",
            no_saved: "{{ lang._('No saved filters') }}", error: "{{ lang._('Error') }}",
            unknown_field: "{{ lang._('Unknown field') }}", not_here: "{{ lang._('not available in this view') }}",
            edit_text: "{{ lang._('Edit filters as text') }}", clear: "{{ lang._('Clear all filters') }}",
            nodb: "{{ lang._('No log database yet, enable session logging in Log & Report: Settings.') }}",
            total: "{{ lang._('Total') }}", count: "{{ lang._('Sessions') }}", events: "{{ lang._('Events') }}",
            bytes: "{{ lang._('Bytes') }}", denied: "{{ lang._('Denied') }}", blocked: "{{ lang._('Blocked') }}",
            dim_src: "{{ lang._('Sources') }}", dim_dst: "{{ lang._('Destinations') }}",
            dim_srcdevice: "{{ lang._('Devices') }}", dim_service: "{{ lang._('Services') }}",
            dim_app: "{{ lang._('Application protocols') }}", dim_policy: "{{ lang._('Policies') }}",
            dim_application: "{{ lang._('Applications') }}",
            dim_country: "{{ lang._('Countries') }}", dim_hostname: "{{ lang._('Host names') }}",
            dim_threat: "{{ lang._('Threats') }}", dim_user: "{{ lang._('Users') }}",
            multiple_users: "{{ lang._('multiple users') }}", card_filter_user: "{{ lang._('Filter: user') }}",
            internal: "{{ lang._('Internal (proxy inspection), not listed') }}", show_internal: "{{ lang._('show') }}",
            hide_internal: "{{ lang._('hide') }}",
            kind_forward: "{{ lang._('Forward traffic') }}", kind_local: "{{ lang._('Local traffic') }}",
            kind_all: "{{ lang._('All traffic') }}", accept: "{{ lang._('Accept') }}", deny: "{{ lang._('Deny') }}",
            filterable: "{{ lang._('Filterable Columns') }}", filter: "{{ lang._('Filter') }}",
            not: "{{ lang._('NOT') }}", suggestions: "{{ lang._('Suggestions') }}", close: "{{ lang._('Close') }}",
            search_fields: "{{ lang._('Find a field') }}", all_fields: "{{ lang._('All fields') }}",
            filter_column: "{{ lang._('Filter this column') }}", log_details: "{{ lang._('Log Details') }}",
            reset_columns: "{{ lang._('Reset columns') }}", active_columns: "{{ lang._('Active columns') }}",
            inactive_columns: "{{ lang._('Inactive columns') }}", move_up: "{{ lang._('Move up') }}",
            move_down: "{{ lang._('Move down') }}", drag_column: "{{ lang._('Drag to change the column order') }}",
            resize_column: "{{ lang._('Drag to resize, double-click to fit the content') }}",
            previous: "{{ lang._('Previous record') }}", next: "{{ lang._('Next record') }}",
            sec_general: "{{ lang._('General') }}", sec_source: "{{ lang._('Source') }}",
            sec_destination: "{{ lang._('Destination') }}", sec_application: "{{ lang._('Application') }}",
            sec_nat: "{{ lang._('NAT Translation') }}", sec_data: "{{ lang._('Data') }}",
            sec_other: "{{ lang._('Other') }}", per_page: "{{ lang._('per page') }}", open: "{{ lang._('open') }}",
            value_placeholder: "{{ lang._('Value, press enter to add more') }}",
            card_filter_src: "{{ lang._('Filter: source') }}", card_filter_dst: "{{ lang._('Filter: destination') }}",
            deny_security: "{{ lang._('Deny: security profile') }}",
            engine_ips: "{{ lang._('IPS') }}", engine_ssl: "{{ lang._('SSL inspection') }}",
            engine_webfilter: "{{ lang._('Web Filter') }}", engine_av: "{{ lang._('AntiVirus') }}",
            engine_dnsfilter: "{{ lang._('DNS Filter') }}", engine_dnsbl: "{{ lang._('DNS blocklist') }}",
            engine_app: "{{ lang._('Application Control') }}", engine_filefilter: "{{ lang._('File Filter') }}",
            engine_geoip: "{{ lang._('Geo Blocking') }}", engine_portscan: "{{ lang._('Port scan') }}", engine_feed: "{{ lang._('Threat feed') }}",
            sec_block: "{{ lang._('Blocked') }}", sec_monitor: "{{ lang._('Monitored') }}", sec_alert: "{{ lang._('Monitored') }}",
            sec_allow: "{{ lang._('Allowed') }}", sec_exempt: "{{ lang._('Exempt') }}",
            sec_warn: "{{ lang._('Warned') }}", sec_proceed: "{{ lang._('Proceeded') }}",
            sec_auth: "{{ lang._('Authentication required') }}", sec_authenticated: "{{ lang._('Authenticated') }}",
            sec_authfail: "{{ lang._('Authentication failed') }}",
            sec_override: "{{ lang._('Overridden') }}", sec_ovrfail: "{{ lang._('Override failed') }}",
            sec_security: "{{ lang._('Security') }}", no_security: "{{ lang._('No security profile events for this session') }}",
            profile: "{{ lang._('Profile') }}", edit_profile: "{{ lang._('Edit the security profile') }}",
            lookup: "{{ lang._('Look up') }}", lookup_hint: "{{ lang._('What every security engine does with this destination (Security Profiles > Diagnostics)') }}",
            override_rating: "{{ lang._('Override rating') }}", override_rating_hint: "{{ lang._('Re-rate this domain or URL to another category (Security Profiles > Web Category Overrides)') }}",
            show_policy: "{{ lang._('Show the policy') }}", all_security: "{{ lang._('Show in Security events') }}",
            open_session: "{{ lang._('Show the traffic record') }}",
            why_denied: "{{ lang._('Why denied') }}", evaluated: "{{ lang._('Evaluated') }}",
            why_not_new: "{{ lang._('Not a new connection (TCP flags %flags): no firewall state existed for it. The state expired or was removed (ruleset reload, policy change) or the connection started elsewhere.') }}",
            why_engine: "{{ lang._('Not received on a known interface: the packet was originated or re-injected by the firewall itself (inspection engine).') }}",
            why_no_policy: "{{ lang._('No ACCEPT policy exists for %pair.') }}",
            why_no_match: "{{ lang._('ACCEPT policies exist for %pair, but none matched source, destination, service or schedule:') }}",
            why_reload: "{{ lang._('The policies were reloaded %age seconds before this packet (changes being applied).') }}",
            check_match: "{{ lang._('Which policy matches now?') }}", match_failed: "{{ lang._('The policy lookup failed.') }}",
            match_now: "{{ lang._('Now accepted by') }}", match_now_deny: "{{ lang._('Now denied by') }}", intrazone: "{{ lang._('intra-zone traffic of zone') }}",
            match_now_hint: "{{ lang._('(the policies changed since, or the packet was not a new connection)') }}",
            match_none: "{{ lang._('Still no policy matches: the implicit deny applies.') }}",
            create_policy: "{{ lang._('Create policy for this traffic') }}",
            create_policy_hint: "{{ lang._('New policy with these interfaces, IP version, addresses and service') }}",
            evtype_all: "{{ lang._('All Events') }}", evtype_system: "{{ lang._('System Events') }}",
            evtype_router: "{{ lang._('Router Events') }}", evtype_vpn: "{{ lang._('VPN Events') }}",
            evtype_sdwan: "{{ lang._('SD-WAN Events') }}", evtype_user: "{{ lang._('User Events') }}",
            evtype_ha: "{{ lang._('HA Events') }}", evtype_debug: "{{ lang._('Debug Events') }}",
            type_system: "{{ lang._('System') }}", type_router: "{{ lang._('Router') }}", type_vpn: "{{ lang._('VPN') }}",
            type_sdwan: "{{ lang._('SD-WAN') }}", type_user: "{{ lang._('User') }}", type_ha: "{{ lang._('HA') }}",
            type_debug: "{{ lang._('Debug') }}",
            level_debug: "{{ lang._('Debug') }}", level_info: "{{ lang._('Information') }}", level_notice: "{{ lang._('Notice') }}",
            level_warning: "{{ lang._('Warning') }}", level_error: "{{ lang._('Error') }}", level_critical: "{{ lang._('Critical') }}",
            level_alert: "{{ lang._('Alert') }}", level_emergency: "{{ lang._('Emergency') }}",
            object_vpn: "{{ lang._('VPN Tunnel') }}", object_sdwan: "{{ lang._('Health Check / Rule') }}",
            object_user: "{{ lang._('Server / Peer') }}", object_router: "{{ lang._('Gateway / Route') }}",
            object_ha: "{{ lang._('Virtual IP') }}",
            repeated: "{{ lang._('%n×') }}", last_repeat: "{{ lang._('Repeated, last at') }}",
            subtype_col: "{{ lang._('Subtype') }}"
        },
        placeholders: {
            security: "{{ lang._('Search, e.g.') }} category:webfilter action:block profile:default src:192.0.2.0/24",
            events: "{{ lang._('Search, e.g.') }} type:vpn status:failed user:root level:warning",
            top: "{{ lang._('Search, e.g.') }} policy:\"Web Access\" src:2001:db8:5000::/64"
        },
        sources: {
            'web-auth': "{{ lang._('Web filter sign-in') }}", 'web-override': "{{ lang._('Web filter override') }}",
            'ad-logon': "{{ lang._('Windows logon') }}", 'sso-ad': "{{ lang._('Windows logon') }}", vpn: "{{ lang._('VPN') }}", captive: "{{ lang._('Captive portal') }}", wireguard: "{{ lang._('WireGuard') }}", openvpn: "{{ lang._('OpenVPN') }}"
        },
        keys: {
            kind: "{{ lang._('Kind') }}", status: "{{ lang._('Status') }}", action: "{{ lang._('Action') }}",
            start_time: "{{ lang._('Start time') }}", end_time: "{{ lang._('End time') }}", time: "{{ lang._('Time') }}",
            duration: "{{ lang._('Duration') }}", policy_uuid: "{{ lang._('Policy UUID') }}",
            policy_name: "{{ lang._('Policy') }}", policy_seq: "{{ lang._('Policy sequence') }}",
            rule_label: "{{ lang._('Rule label') }}", ipver: "{{ lang._('IP version') }}", proto: "{{ lang._('Protocol') }}",
            src_ip: "{{ lang._('Source') }}", src_port: "{{ lang._('Source port') }}", dst_ip: "{{ lang._('Destination') }}",
            dst_port: "{{ lang._('Destination port') }}", nat_src_ip: "{{ lang._('Translated source') }}",
            nat_src_port: "{{ lang._('Translated source port') }}", nat_dst_ip: "{{ lang._('Translated destination') }}",
            nat_dst_port: "{{ lang._('Translated destination port') }}", in_intf: "{{ lang._('Source interface') }}",
            out_intf: "{{ lang._('Destination interface') }}", service: "{{ lang._('Service') }}",
            app: "{{ lang._('Application protocol') }}", hostname: "{{ lang._('Host name') }}",
            application: "{{ lang._('Application Name') }}", app_category: "{{ lang._('Application Category') }}",
            src_device: "{{ lang._('Device') }}", src_mac: "{{ lang._('Source MAC') }}",
            dst_device: "{{ lang._('Device') }}", src_country: "{{ lang._('Source country') }}",
            dst_country: "{{ lang._('Destination country') }}", bytes_out: "{{ lang._('Sent bytes') }}",
            bytes_in: "{{ lang._('Received bytes') }}", pkts_out: "{{ lang._('Sent packets') }}",
            pkts_in: "{{ lang._('Received packets') }}", category: "{{ lang._('Category') }}",
            severity: "{{ lang._('Severity') }}", signature: "{{ lang._('Signature') }}", sid: "{{ lang._('Signature ID') }}",
            class: "{{ lang._('Class') }}", subtype: "{{ lang._('Type') }}", user: "{{ lang._('User') }}",
            interface: "{{ lang._('Interface') }}", message: "{{ lang._('Message') }}",
            sec_action: "{{ lang._('Security action') }}", sec_summary: "{{ lang._('Security') }}",
            sec_count: "{{ lang._('Security events') }}", url: "{{ lang._('URL') }}",
            profile_uuid: "{{ lang._('Profile UUID') }}", profile_name: "{{ lang._('Profile') }}",
            session_id: "{{ lang._('Session ID') }}", user_groups: "{{ lang._('User groups') }}",
            user_source: "{{ lang._('User source') }}", client_ip: "{{ lang._('Client') }}",
            internet_service: "{{ lang._('Internet service') }}", type: "{{ lang._('Event type') }}",
            object: "{{ lang._('Object') }}", logdesc: "{{ lang._('Log Description') }}", reason: "{{ lang._('Reason') }}",
            repeat: "{{ lang._('Repeated') }}", last_time: "{{ lang._('Last repetition') }}"
        }
    };

    $(document).ready(function() {
        PolicyReportView.init({mode: "{{ reportMode }}", labels: PL_LABELS});
    });
</script>
<script src="{{ asset.url('/ui/js/ospolicy/report_view.js') }}"></script>
{% if reportMode == 'security' or reportMode == 'forward' %}
{{ partial('OPNsense/PolicyDns/recording_assets') }}
<script>
    /* DNS filter events need the Unbound statistics: always warn on Security events, on Forward Traffic when in use */
    $(function () {
        OSPolicyDnsRecording.banner('#pl-root', {inUseOnly: "{{ reportMode }}" === 'forward'});
    });
</script>
{% endif %}

<div class="content-box pl-page" id="pl-root">
    <div class="pl-toolbar">
        <div class="pl-toolbar-inner">
            <div class="pl-group">
                <button class="btn btn-default pl-icon" id="pl-refresh" type="button" title="{{ lang._('Refresh') }}">
                    <i class="fa fa-refresh"></i>
                </button>
                <button class="btn btn-default pl-icon" id="pl-export" type="button" title="{{ lang._('Download the matching records as CSV') }}">
                    <i class="fa fa-download"></i>
                </button>
                <button class="btn btn-default" id="pl-live" type="button" title="{{ lang._('Live: refresh every 5 seconds') }}">
                    <i class="fa fa-play fa-fw"></i><span class="pl-label-text"> {{ lang._('Live') }}</span>
                </button>
            </div>
            <div class="pl-search" id="pl-filterbar">
                <a class="pl-add" id="pl-add" title="{{ lang._('Add Filter') }}"><i class="fa fa-plus-circle"></i></a>
                <span class="pl-search-icon"><i class="fa fa-search"></i></span>
                <span id="pl-chips"></span>
                <input class="pl-query" id="pl-query" type="text" autocomplete="off" spellcheck="false"
                       aria-label="{{ lang._('Search') }}"
                       placeholder="{{ lang._('Search, e.g.') }} policy:&quot;Web Access&quot; bytes&gt;10MB src:2001:db8:5000::/64">
                <a id="pl-text" title="{{ lang._('Edit filters as text') }}"><i class="fa fa-code"></i></a>
                <a id="pl-clear" title="{{ lang._('Clear all filters') }}"><i class="fa fa-times-circle"></i></a>
                <a id="pl-helpbtn" title="{{ lang._('Search syntax') }}"><i class="fa fa-question-circle"></i></a>
            </div>
            <div class="pl-group">
                <select id="pl-range" class="form-control" data-osp-dropdown="plain" title="{{ lang._('Time range') }}">
                    <option value="5m">{{ lang._('Last 5 minutes') }}</option>
                    <option value="1h">{{ lang._('Last hour') }}</option>
                    <option value="6h">{{ lang._('Last 6 hours') }}</option>
                    <option value="24h">{{ lang._('Last 24 hours') }}</option>
                    <option value="7d">{{ lang._('Last 7 days') }}</option>
                    <option value="30d">{{ lang._('Last 30 days') }}</option>
                    <option value="all">{{ lang._('All') }}</option>
                </select>
                <select id="pl-kind" class="form-control" data-osp-dropdown="plain" style="display: none;" title="{{ lang._('Traffic') }}"></select>
                <select id="pl-evtype" class="form-control" data-osp-dropdown="plain" style="display: none;" title="{{ lang._('Event type') }}"></select>
            </div>
            <div class="pl-group">
                <div class="btn-group">
                    <button class="btn btn-default dropdown-toggle" data-toggle="dropdown" type="button" title="{{ lang._('Saved filters') }}">
                        <i class="fa fa-bookmark"></i><span class="pl-label-text"> {{ lang._('Saved filters') }}</span> <span class="caret"></span>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-right" id="pl-saved"></ul>
                </div>
                <div class="btn-group" id="pl-columns-group">
                    <button class="btn btn-default dropdown-toggle" data-toggle="dropdown" type="button" title="{{ lang._('Columns') }}">
                        <i class="fa fa-columns"></i><span class="pl-label-text"> {{ lang._('Columns') }}</span> <span class="caret"></span>
                    </button>
                    <div class="dropdown-menu dropdown-menu-right pl-columns" id="pl-columns"></div>
                </div>
                <button class="btn btn-default" id="pl-details-toggle" type="button" title="{{ lang._('Show the details of the selected record') }}">
                    <i class="fa fa-columns fa-flip-horizontal"></i><span class="pl-label-text"> {{ lang._('Details') }}</span>
                </button>
            </div>
        </div>
    </div>

    <div class="pl-help" id="pl-help" style="display: none;">
        {{ lang._('Click a value to filter by it or exclude it (or right-click a cell), click a row for its details.') }}
        <code>field:a,b</code> {{ lang._('is (any of)') }}, <code>field~text</code> {{ lang._('contains') }},
        <code>field^text</code> {{ lang._('starts with') }}, <code>field&gt;n</code> <code>field&lt;n</code>,
        <code>field:2001:db8:5000::/56</code> {{ lang._('in subnet') }}, <code>!field:value</code> {{ lang._('not') }}.
        {{ lang._('A bare address searches source and destination, other words the host name.') }}
    </div>
    <div class="pl-errors" id="pl-errors"></div>

    <ul class="ospl-pagetabs" id="pl-top-tabs" style="display: none;"></ul>
    <div id="pl-top" style="display: none;">
        <div class="pl-top-bar">
            <select id="pl-metric" class="form-control" data-osp-dropdown="auto"></select>
            <span id="pl-top-totals" class="pl-top-totals"></span>
        </div>
        <div class="pl-scroll" style="margin-bottom: 1em;">
            <table class="table pl-table" id="pl-top-table">
                <thead></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>

    <div class="pl-body" id="pl-list">
        <div class="pl-main">
            <div class="pl-scroll">
                <table class="table pl-table" id="pl-table">
                    <thead></thead>
                    <tbody></tbody>
                </table>
            </div>
            <div class="pl-pager">
                <label class="pl-perpage">
                    <select id="pl-limit" class="form-control" data-osp-dropdown="plain">
                        <option value="50">50</option>
                        <option value="100" selected="selected">100</option>
                        <option value="250">250</option>
                        <option value="500">500</option>
                    </select>
                    <span class="pl-perpage-text"></span>
                </label>
                <div class="pl-pages">
                    <button class="btn btn-default pl-icon" id="pl-prev" type="button" title="{{ lang._('Previous page') }}"><i class="fa fa-chevron-left"></i></button>
                    <span class="pl-pageno" id="pl-pageno">1</span>
                    <button class="btn btn-default pl-icon" id="pl-next" type="button" title="{{ lang._('Next page') }}"><i class="fa fa-chevron-right"></i></button>
                </div>
                <span id="pl-count"></span>
            </div>
        </div>
        <aside class="pl-details" id="pl-details" aria-label="{{ lang._('Log Details') }}"></aside>
    </div>
</div>

<div class="pl-popover pl-scale" id="pl-editor" style="display: none;"></div>
<ul class="dropdown-menu pl-menu pl-scale" id="pl-cellmenu" style="display: none;"></ul>
