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
 # Network: SD-WAN. Tabs SD-WAN Zones / SD-WAN Rules / Performance SLAs and the full page editors (#new-member,
 # #edit-zone=<uuid>, #edit-sla=<uuid>, #edit-rule=<uuid>, #edit-implicit=1), logic in js/policy_sdwan/sdwan.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_sdwan.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ cache_safe('/ui/js/chart.umd.min.js') }}"></script>
<script src="{{ cache_safe('/ui/js/moment-with-locales.min.js') }}"></script>
<script src="{{ cache_safe('/ui/js/chartjs-adapter-moment.min.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_sdwan/sdwan.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_sdwan/conflicts.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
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
            notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            groupCount: "%s"
        });
        OSPolicy.Sdwan.init({
            alive: "{{ lang._('alive') }}", dead: "{{ lang._('dead') }}", unknown: "{{ lang._('not measured') }}",
            gateways: "{{ lang._('Gateways') }}", interfaces: "{{ lang._('Interfaces') }}",
            policies: "{{ lang._('Firewall Policy') }}", events: "{{ lang._('Events') }}",
            interface: "{{ lang._('Interface') }}", gateway: "{{ lang._('Gateway') }}", gateway6: "{{ lang._('IPv6 Gateway') }}",
            cost: "{{ lang._('Cost') }}", status: "{{ lang._('Status') }}", download: "{{ lang._('Download') }}",
            upload: "{{ lang._('Upload') }}", priority: "{{ lang._('Priority') }}", weight: "{{ lang._('Weight') }}",
            comments: "{{ lang._('Comments') }}", zones: "{{ lang._('Zones') }}", zone: "{{ lang._('SD-WAN Zone') }}",
            enabled: "{{ lang._('Enabled') }}", disabled: "{{ lang._('Disabled') }}", dynamic: "{{ lang._('dynamic') }}",
            gatewayMissing: "{{ lang._('No gateway entry with this address (yet), apply again or check the address.') }}",
            newMember: "{{ lang._('SD-WAN Member') }}", newZone: "{{ lang._('SD-WAN Zone') }}",
            zonesEmpty: "{{ lang._('No SD-WAN zones.') }}",
            sdwanDisabled: "{{ lang._('SD-WAN is disabled.') }}",
            proberStopped: "{{ lang._('Members are not measured: the health prober runs while at least one performance SLA covers a member with a gateway.') }}",
            any: "{{ lang._('any') }}", all: "{{ lang._('all') }}", anyProto: "{{ lang._('Any') }}",
            manual: "{{ lang._('Manual') }}", bestQuality: "{{ lang._('Best quality') }}", lowestCost: "{{ lang._('Lowest cost (SLA)') }}",
            latency: "{{ lang._('Latency') }}", jitter: "{{ lang._('Jitter') }}", packetLoss: "{{ lang._('Packet Loss') }}",
            lbSourceIp: "{{ lang._('Source IP') }}", lbSession: "{{ lang._('Sessions') }}",
            loadBalancing: "{{ lang._('Load balancing') }}", selectedMember: "{{ lang._('Selected member') }}",
            implicit: "{{ lang._('Implicit (sd-wan)') }}", id: "{{ lang._('ID') }}", name: "{{ lang._('Name') }}",
            source: "{{ lang._('Source') }}", destination: "{{ lang._('Destination') }}", members: "{{ lang._('Members') }}",
            criteria: "{{ lang._('Criteria') }}", performanceSla: "{{ lang._('Performance SLA') }}", protocol: "{{ lang._('Protocol') }}",
            ipVersion: "{{ lang._('IP Version') }}", internetService: "{{ lang._('Internet service') }}",
            rule: "{{ lang._('Rule') }}", reason: "{{ lang._('Reason') }}", route: "{{ lang._('Route') }}",
            sdwanRoutes: "{{ lang._('SD-WAN routes') }}",
            routesHelp: "{{ lang._('Members new sessions are steered to, from the current measurements.') }}",
            reason_preferred: "{{ lang._('preferred member alive') }}", reason_failover: "{{ lang._('preferred member dead') }}",
            reason_all_dead: "{{ lang._('all members dead, implicit pool') }}", reason_sla_met: "{{ lang._('lowest cost meeting the SLA') }}",
            reason_sla_pool: "{{ lang._('all members meeting the SLA') }}", reason_sla_none: "{{ lang._('no member meets the SLA') }}",
            reason_quality_best: "{{ lang._('best quality') }}", reason_quality_hold: "{{ lang._('kept, not better by the threshold') }}",
            reason_unmeasured: "{{ lang._('no measurement yet') }}", reason_implicit: "{{ lang._('alive members') }}",
            reason_implicit_all_dead: "{{ lang._('all members dead') }}", reason_no_members: "{{ lang._('no usable member') }}",
            bySequence: "{{ lang._('By Sequence') }}", newRule: "{{ lang._('Create New') }}",
            rulesEmpty: "{{ lang._('No SD-WAN rules: sessions follow the implicit rule (load balancing over the alive members).') }}",
            detectServer: "{{ lang._('Detect Server') }}", slaTargets: "{{ lang._('SLA Targets') }}",
            participants: "{{ lang._('Participants') }}", allMembers: "{{ lang._('All SD-WAN Members') }}",
            newSla: "{{ lang._('Create New') }}", slasEmpty: "{{ lang._('No performance SLAs yet. Members are measured by their performance SLAs.') }}",
            timeRange: "{{ lang._('Time range') }}", bandwidth: "{{ lang._('Bandwidth') }}",
            selectSla: "{{ lang._('Choose a single performance SLA to show its statistics.') }}",
            addTarget: "{{ lang._('Add target') }}",
            newZoneTitle: "{{ lang._('New SD-WAN Zone') }}", editZoneTitle: "{{ lang._('Edit SD-WAN Zone') }}",
            zoneNameHelp: "{{ lang._('Zones are used like interfaces by firewall policies, the sessions leave by one of their members.') }}",
            newMemberTitle: "{{ lang._('New SD-WAN Member') }}", editMemberTitle: "{{ lang._('Edit SD-WAN Member') }}",
            interfaceHelp: "{{ lang._('A WAN interface. Policies use the zone instead of the member interface.') }}",
            gatewayHelp: "{{ lang._('Static interfaces: the gateway address (prefilled with the interface gateway). An address without gateway entry creates one, without default route. Dynamic interfaces (DHCP, PPPoE, SLAAC, DHCPv6) use the gateway they learn.') }}",
            dynamicGateway: "{{ lang._('Dynamic gateway (learnt): %s') }}", dynamicGatewayNone: "{{ lang._('Dynamic gateway (learnt by DHCP / PPPoE / SLAAC)') }}",
            gatewayAddress: "{{ lang._('Gateway address') }}", noIpv4: "{{ lang._('No IPv4 address on this interface') }}",
            noIpv6: "{{ lang._('No IPv6 address on this interface') }}", fromInterface: "{{ lang._('gateway of the interface') }}",
            costHelp: "{{ lang._('Lowest cost rules prefer members with a lower cost among those meeting the SLA.') }}",
            fallbackPriority: "{{ lang._('Fallback priority') }}", fallbackPriority6: "{{ lang._('IPv6 fallback priority') }}",
            priorityHelp: "{{ lang._('Order of the members of a zone (lower first, then cost): rules listing the zone, the implicit rule and the default route to the zone. Default 1.') }}",
            weightHelp: "{{ lang._('Share of the new sessions: implicit rule algorithm Sessions. Empty: automatic, in the ratio of the estimated upstream bandwidth of the interfaces (Network > Interfaces) when every member of the pool has one, also for round robin, Source IP and Source-Destination IP; otherwise equal shares. A manual weight on any member of the pool turns the automatic shares off.') }}",
            auto: "{{ lang._('auto') }}", autoShares: "{{ lang._('auto from estimates %s') }}",
            autoUp: "{{ lang._('estimated upstream bandwidth') }}", autoDown: "{{ lang._('estimated downstream bandwidth') }}",
            autoTotal: "{{ lang._('estimated bandwidth, both directions') }}",
            sharesManual: "{{ lang._('manual %s') }}", sharesEqual: "{{ lang._('equal shares (no estimate on every member)') }}",
            effectiveShares: "{{ lang._('Effective shares') }}", sharesOf: "{{ lang._('%s (%s)') }}",
            utilisation: "{{ lang._('Utilisation') }}", utilDown: "{{ lang._('Download') }}", utilUp: "{{ lang._('Upload') }}",
            utilTip: "{{ lang._('%s: %s of %s estimated (%s)') }}", utilWarning: "{{ lang._('high') }}",
            utilCritical: "{{ lang._('near capacity') }}",
            bwByUtil: "{{ lang._('compares the utilisation (measured ÷ estimated bandwidth): every member has an estimate') }}",
            bwByRate: "{{ lang._('compares the measured rate: an estimated bandwidth is missing on %s') }}",
            newSlaTitle: "{{ lang._('New Performance SLA') }}", editSlaTitle: "{{ lang._('Edit Performance SLA') }}",
            cloneSlaTitle: "{{ lang._('Clone Performance SLA') }}",
            protocolHelp: "{{ lang._('Ping: ICMP echo. HTTP / HTTPS: GET request, time to the first response byte. DNS: query of the domain. TCP connect: handshake time.') }}",
            server: "{{ lang._('Server') }}", servers: "{{ lang._('Servers') }}", systemDns: "{{ lang._('System DNS') }}",
            serverSourceHelp: "{{ lang._('System DNS: the DNS servers this firewall uses (configured ones and those provided by the ISP), updated when they change.') }}",
            serverHelp: "{{ lang._('One or two servers (address or hostname). The second one is used when the first does not answer.') }}",
            addServer: "{{ lang._('Add server') }}", badServer: "{{ lang._('Enter an IP address or a hostname.') }}",
            port: "{{ lang._('Port') }}", portHelp: "{{ lang._('Empty: 80 (HTTP), 443 (HTTPS), 53 (DNS).') }}",
            httpPath: "{{ lang._('HTTP path') }}", httpMatch: "{{ lang._('Expected content') }}",
            httpMatchHelp: "{{ lang._('Optional text the response must contain.') }}",
            dnsDomain: "{{ lang._('Domain') }}", dnsMatch: "{{ lang._('Expected address') }}",
            dnsMatchHelp: "{{ lang._('Optional address the answer must contain.') }}",
            participantsHelp: "{{ lang._('Members measured by this SLA. Empty: all SD-WAN members.') }}",
            slaTarget: "{{ lang._('SLA Target') }}",
            slaTargetsHelp: "{{ lang._('A member meets a target while it is alive and within every threshold set (empty: not checked). Lowest cost rules require targets by their number.') }}",
            linkStatus: "{{ lang._('Link Status') }}", checkInterval: "{{ lang._('Check interval (ms)') }}",
            intervalHelp: "{{ lang._('Time between two probes of a member (default 500 ms).') }}",
            failures: "{{ lang._('Failed probes before down') }}", failuresHelp: "{{ lang._('Consecutive failed probes before the member is declared dead (default 5). A missed SLA target counts after this many consecutive evaluations (one per second).') }}",
            restore: "{{ lang._('Successful probes before up') }}", restoreHelp: "{{ lang._('Consecutive successful probes before a dead member is alive again (default 5). A met SLA target counts again after this many consecutive evaluations (one per second).') }}",
            timeout: "{{ lang._('Probe timeout (ms)') }}", timeoutHelp: "{{ lang._('A probe without answer within this time counts as lost.') }}",
            probeCount: "{{ lang._('Probe count') }}", probeCountHelp: "{{ lang._('Latency, jitter and packet loss are averaged over the last N probes (5 to 30, default 30) and the SLA targets are checked against these averages. Effective window in seconds = check interval × probe count, by default 500 ms × 30 = 15 s.') }}",
            window: "{{ lang._('Window') }}", windowText: "{{ lang._('last %s probes ≈ %s s') }}",
            actionsInactive: "{{ lang._('When a Member Is Down') }}", updateRoutes: "{{ lang._('Update static route') }}",
            updateRoutesHelp: "{{ lang._('A dead member leaves the SD-WAN selections (rules, implicit rule) of its family.') }}",
            on: "{{ lang._('On') }}", off: "{{ lang._('Off') }}",
            editImplicitTitle: "{{ lang._('Implicit SD-WAN rule') }}",
            implicitHelp: "{{ lang._('Sessions matching no SD-WAN rule are spread over the alive members of the zone.') }}",
            lbAlgorithm: "{{ lang._('Load balancing algorithm') }}",
            lbHelp: "{{ lang._('Source IP: a client stays on one member. Sessions: new sessions are distributed by member weight. Spillover: the first member (fallback priority) until its spillover threshold is exceeded, then the next. Source-Destination IP: the destinations are split into address ranges, one member each. Volume: new sessions go to the member furthest below its volume ratio of the measured traffic.') }}",
            newRuleTitle: "{{ lang._('New SD-WAN Rule') }}", editRuleTitle: "{{ lang._('Edit SD-WAN Rule') }}",
            cloneRuleTitle: "{{ lang._('Clone SD-WAN Rule') }}",
            addresses: "{{ lang._('Addresses') }}", networks: "{{ lang._('Networks') }}", countries: "{{ lang._('Countries') }}",
            services: "{{ lang._('Services') }}", groups: "{{ lang._('Groups') }}", address: "{{ lang._('Address') }}",
            incomingInterface: "{{ lang._('Incoming interface') }}", incomingHelp: "{{ lang._('Empty: any incoming interface.') }}",
            negateSource: "{{ lang._('Negate source') }}", negateDestination: "{{ lang._('Negate destination') }}",
            internetServiceHelp: "{{ lang._('Internet services replace the destination address and protocol.') }}",
            outgoingInterfaces: "{{ lang._('Outgoing Interfaces') }}", strategy: "{{ lang._('Interface selection strategy') }}",
            manualHelp: "{{ lang._('Fixed order: the first member that is up, in order of preference.') }}",
            bestQualityHelp: "{{ lang._('Traffic uses the interface that currently measures best.') }}",
            lowestCostHelp: "{{ lang._('Traffic uses an interface within the SLA targets, the cheapest one first.') }}",
            interfacePreference: "{{ lang._('Interface preference') }}",
            interfacePreferenceHelp: "{{ lang._('Members in order of preference: drag them or use the arrows to change the order.') }}",
            moveUp: "{{ lang._('Move up') }}", moveDown: "{{ lang._('Move down') }}",
            zonePreference: "{{ lang._('Zone preference') }}", zonePreferenceHelp: "{{ lang._('Members of these zones follow the listed members, by fallback priority.') }}",
            measuredSla: "{{ lang._('Measured SLA') }}", qualityCriteria: "{{ lang._('Quality criteria') }}", none: "{{ lang._('None') }}",
            costThreshold: "{{ lang._('Link cost threshold (%)') }}",
            costThresholdHelp: "{{ lang._('Switch only when another member is better by this percentage.') }}",
            requiredSla: "{{ lang._('Required SLA target') }}",
            loadBalancingHelp: "{{ lang._('Spread the sessions over all members meeting the SLA.') }}",
            lbMethod: "{{ lang._('Load balancing method') }}",
            lbMethodHelp: "{{ lang._('Round robin: new sessions take the members in turn. Source IP: a client stays on one member. Source-Destination IP: the destinations are split into address ranges, one member each, so a destination always uses the same member (the source address is not part of it). These three follow the automatic member weights (estimated bandwidth). Inbound / Outbound / Bidirectional bandwidth: new sessions go to the member with the lowest received / sent / total throughput, as a share of its estimated bandwidth when every member has one, else the lowest absolute rate; re-evaluated every 5 seconds, existing sessions stay.') }}",
            spreadHint: "{{ lang._('To spread traffic over several links, choose Lowest cost (SLA) and turn on Load balancing.') }}",
            lbSpillover: "{{ lang._('Spillover') }}", lbSourceDest: "{{ lang._('Source-Destination IP') }}", lbVolume: "{{ lang._('Volume') }}",
            spilloverUp: "{{ lang._('Spillover threshold, egress (kbit/s)') }}",
            spilloverDown: "{{ lang._('Spillover threshold, ingress (kbit/s)') }}",
            spilloverHelp: "{{ lang._('Implicit rule Spillover: while the member sends (egress) or receives (ingress) more than this, new sessions use the next member. 0: no limit.') }}",
            volumeRatio: "{{ lang._('Volume ratio') }}",
            volumeRatioHelp: "{{ lang._('Implicit rule Volume: share of the traffic volume this member should carry. Empty: automatic, in the ratio of the estimated bandwidth (both directions) when every member has one, else equal.') }}",
            spilloverUpPct: "{{ lang._('Spillover threshold, egress (% of estimate)') }}",
            spilloverDownPct: "{{ lang._('Spillover threshold, ingress (% of estimate)') }}",
            spilloverPctHelp: "{{ lang._('Alternative to the kbit/s threshold of the same direction (used while that one is 0): a percentage of the interface estimated upstream (egress) or downstream (ingress) bandwidth. Empty: none.') }}",
            spilloverEffective: "{{ lang._('= %s') }}",
            reason_bw_lowest: "{{ lang._('lowest measured bandwidth') }}", reason_bw_hold: "{{ lang._('kept, others not lower by 20 %') }}",
            reason_bw_unmeasured: "{{ lang._('bandwidth not measured yet, round robin') }}",
            reason_bw_util_lowest: "{{ lang._('lowest utilisation of the estimated bandwidth') }}",
            reason_bw_util_hold: "{{ lang._('kept, others not lower by 20 % of its utilisation') }}",
            reason_spillover: "{{ lang._('first member below its spillover threshold') }}",
            reason_spillover_next: "{{ lang._('spilled over to the next member') }}",
            reason_spillover_all: "{{ lang._('all members over their thresholds') }}",
            reason_volume: "{{ lang._('member furthest below its volume ratio') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="sdw_page">
    <ul class="ospl-pagetabs" id="sdw_tabs" aria-label="{{ lang._('SD-WAN') }}">
        <li class="active"><a href="#zones" data-tab="zones">{{ lang._('SD-WAN Zones') }}</a></li>
        <li><a href="#rules" data-tab="rules">{{ lang._('SD-WAN Rules') }}</a></li>
        <li><a href="#slas" data-tab="slas">{{ lang._('Performance SLAs') }}</a></li>
    </ul>
    <div id="sdw_panels">
        <div id="sdw_conflicts" hidden></div>
        <div id="sdw_panel_zones">
            <div id="sdw_zone_charts" class="sdw-charts"></div>
            <div id="sdw_zones_list"></div>
        </div>
        <div id="sdw_panel_rules" hidden>
            <div id="sdw_rules_list"></div>
        </div>
        <div id="sdw_panel_slas" hidden>
            <div id="sdw_sla_charts" class="sdw-charts"></div>
            <div id="sdw_slas_list"></div>
        </div>
    </div>
    <div id="sdw_editor"></div>
</div>
