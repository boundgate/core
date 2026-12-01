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
 # Network: Diagnostics, tabs like the reference firewall's diagnostics page: Packet Capture, Debug Flow,
 # Ping / Traceroute / DNS, Route Lookup, Sessions. Logic in js/policy_diag/diag.js (OSPolicy.Diag).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_diag.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
{{ partial('OPNsense/PolicyReport/hovercard') }}
<script src="{{ asset.url('/ui/js/policy_diag/diag.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({noMatches: "{{ lang._('No matching entries') }}"});
        OSPolicy.Diag.init({
            auto: "{{ lang._('Automatic') }}",
            autoRoute: "{{ lang._('Automatic (route to the source)') }}",
            any: "{{ lang._('Any') }}",
            other: "{{ lang._('Other') }}",
            interface: "{{ lang._('Interface') }}",
            name: "{{ lang._('Name') }}",
            status: "{{ lang._('Status') }}",
            packets: "{{ lang._('Packets') }}",
            size: "{{ lang._('Size') }}",
            started: "{{ lang._('Started') }}",
            filter: "{{ lang._('Filter') }}",
            filters: "{{ lang._('Filters') }}",
            none: "{{ lang._('none') }}",
            newCapture: "{{ lang._('New packet capture') }}",
            startCapture: "{{ lang._('Start capture') }}",
            stop: "{{ lang._('Stop') }}",
            view: "{{ lang._('View') }}",
            download: "{{ lang._('Download pcap') }}",
            remove: "{{ lang._('Delete') }}",
            close: "{{ lang._('Close') }}",
            refresh: "{{ lang._('Refresh') }}",
            running: "{{ lang._('Running') }}",
            stopped: "{{ lang._('Completed') }}",
            reasonCount: "{{ lang._('packet limit reached') }}",
            reasonTime: "{{ lang._('time limit reached') }}",
            reasonSize: "{{ lang._('size limit reached') }}",
            reasonDisk: "{{ lang._('stopped: low disk space') }}",
            reasonUser: "{{ lang._('stopped') }}",
            reasonError: "{{ lang._('failed') }}",
            maxPackets: "{{ lang._('Maximum captured packets') }}",
            maxSeconds: "{{ lang._('Maximum duration (seconds)') }}",
            hosts: "{{ lang._('Host') }}",
            hostsHint: "{{ lang._('Address or network, e.g. 192.0.2.10') }}",
            addHost: "{{ lang._('Add host') }}",
            badHost: "{{ lang._('Enter an IP address or a network.') }}",
            ports: "{{ lang._('Port') }}",
            portsHint: "{{ lang._('Port or range, e.g. 443') }}",
            addPort: "{{ lang._('Add port') }}",
            badPort: "{{ lang._('Enter a port (1-65535) or a range, e.g. 8000-8080.') }}",
            protocol: "{{ lang._('Protocol') }}",
            protocolNumber: "{{ lang._('Protocol name or number') }}",
            ipVersion: "{{ lang._('IP version') }}",
            vlan: "{{ lang._('VLAN ID') }}",
            nonIp: "{{ lang._('Include non-IP packets') }}",
            snaplen: "{{ lang._('Bytes per packet') }}",
            excludeSelf: "{{ lang._('Exclude my own GUI session') }}",
            guiWarning: "{{ lang._('Your own browser session to this firewall runs over this interface. The exclusion of your own session keeps the capture from capturing its own display traffic.') }}",
            captureLimits: "{{ lang._('Up to %s captures are kept, %s packets and %s per capture. Each capture is removed one day after it ends, and at every restart.') }}",
            noCaptures: "{{ lang._('No packet captures.') }}",
            captureOf: "{{ lang._('Capture %s') }}",
            shownOf: "{{ lang._('%s packets shown') }}",
            moreRows: "{{ lang._('Show more') }}",
            latestOnly: "{{ lang._('Only the latest %s packets are shown, download the pcap for all of them.') }}",
            time: "{{ lang._('Time') }}",
            source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}",
            length: "{{ lang._('Length') }}",
            info: "{{ lang._('Info') }}",
            noPackets: "{{ lang._('No packets yet.') }}",
            traceTitle: "{{ lang._('Trace a packet') }}",
            liveTitle: "{{ lang._('Follow live packets') }}",
            modeTrace: "{{ lang._('Trace') }}",
            modeLive: "{{ lang._('Live (pf log)') }}",
            incoming: "{{ lang._('Incoming interface') }}",
            sourceHint: "{{ lang._('IPv4 or IPv6 address') }}",
            sourcePort: "{{ lang._('Source port') }}",
            destinationHint: "{{ lang._('IP address or host name') }}",
            destinationPort: "{{ lang._('Destination port') }}",
            portOptional: "{{ lang._('Optional') }}",
            icmpType: "{{ lang._('ICMP type') }}",
            startFlow: "{{ lang._('Start debug flow') }}",
            tracing: "{{ lang._('Tracing...') }}",
            copyText: "{{ lang._('Copy as text') }}",
            copied: "{{ lang._('Copied') }}",
            open: "{{ lang._('Open') }}",
            checked: "{{ lang._('%s checked') }}",
            numberPackets: "{{ lang._('Number of packets') }}",
            liveHelp: "{{ lang._('Shows the packets the firewall logs (policies with logging, implicit deny, Local-In with logging, protections) with the rule that decided them. Traffic of rules without logging does not appear: use the trace for those.') }}",
            action: "{{ lang._('Action') }}",
            rule: "{{ lang._('Rule') }}",
            decidedBy: "{{ lang._('Decided by') }}",
            direction: "{{ lang._('Direction') }}",
            traceThis: "{{ lang._('Trace this packet') }}",
            waiting: "{{ lang._('Waiting for packets...') }}",
            liveDone: "{{ lang._('Finished: %s packets') }}",
            failed: "{{ lang._('The request failed.') }}",
            resultMatch: "{{ lang._('matches') }}",
            resultNomatch: "{{ lang._('no match') }}",
            resultSkipped: "{{ lang._('skipped') }}",
            tool: "{{ lang._('Tool') }}",
            ping: "{{ lang._('Ping') }}",
            traceroute: "{{ lang._('Traceroute') }}",
            dnsLookup: "{{ lang._('DNS lookup') }}",
            target: "{{ lang._('Target') }}",
            targetHint: "{{ lang._('IP address or host name') }}",
            count: "{{ lang._('Count') }}",
            packetSize: "{{ lang._('Packet size') }}",
            maxHops: "{{ lang._('Maximum hops') }}",
            icmpProbes: "{{ lang._('Use ICMP probes') }}",
            sourceAuto: "{{ lang._('Automatic (routing table)') }}",
            eachMember: "{{ lang._('Each SD-WAN member (side by side)') }}",
            memberTable: "{{ lang._('routing table %s') }}",
            run: "{{ lang._('Run') }}",
            recordType: "{{ lang._('Record type') }}",
            dnsServer: "{{ lang._('DNS server') }}",
            dnsServerHint: "{{ lang._('Empty: the DNS servers this firewall uses for its own lookups') }}",
            answers: "{{ lang._('Answers') }}",
            noAnswers: "{{ lang._('No answer records.') }}",
            queryTime: "{{ lang._('%s ms, server %s') }}",
            ipv4: "{{ lang._('IPv4') }}",
            ipv6: "{{ lang._('IPv6') }}",
            lookup: "{{ lang._('Look up') }}",
            routeHelp: "{{ lang._('The route a session would take: policy routes first, then the routing table. Towards an SD-WAN zone, with a source (or incoming interface) the firewall policy, the SD-WAN rule and the member a new session uses.') }}",
            sessionsTotal: "{{ lang._('%s sessions') }}",
            statesUsage: "{{ lang._('%s of %s states') }}",
            endSessions: "{{ lang._('End sessions') }}",
            endTitle: "{{ lang._('End sessions') }}",
            endMessage: "{{ lang._('End the %s selected session(s)? The applications reconnect if they need to.') }}",
            endDone: "{{ lang._('%s session(s) ended.') }}",
            endRefused: "{{ lang._('%s of your own management session(s) were not ended.') }}",
            protectedHelp: "{{ lang._('Your own management session: it can not be ended here.') }}",
            incomingShort: "{{ lang._('Incoming') }}",
            outgoingShort: "{{ lang._('Outgoing') }}",
            natSource: "{{ lang._('NAT source') }}",
            policy: "{{ lang._('Policy') }}",
            state: "{{ lang._('State') }}",
            bytes: "{{ lang._('Bytes') }}",
            duration: "{{ lang._('Duration') }}",
            expires: "{{ lang._('Expires') }}",
            sourcePortShort: "{{ lang._('Source port') }}",
            destinationPortShort: "{{ lang._('Destination port') }}",
            apply: "{{ lang._('Apply') }}",
            clear: "{{ lang._('Clear') }}",
            allInterfaces: "{{ lang._('All interfaces') }}",
            truncated: "{{ lang._('Only the first %s matching sessions are listed, narrow the filter.') }}",
            filterSource: "{{ lang._('Filter by source') }}",
            filterDestination: "{{ lang._('Filter by destination') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="pdg_page">
    <ul class="ospl-pagetabs" id="pdg_tabs" aria-label="{{ lang._('Diagnostics') }}">
        <li class="active" data-panel="capture"><a href="#capture">{{ lang._('Packet Capture') }}</a></li>
        <li data-panel="flow"><a href="#flow">{{ lang._('Debug Flow') }}</a></li>
        <li data-panel="tools"><a href="#tools">{{ lang._('Ping & Traceroute') }}</a></li>
        <li data-panel="route"><a href="#route">{{ lang._('Route Lookup') }}</a></li>
        <li data-panel="sessions"><a href="#sessions">{{ lang._('Sessions') }}</a></li>
    </ul>
    <div class="pdg-panel" id="pdg_panel_capture"></div>
    <div class="pdg-panel" id="pdg_panel_flow" hidden></div>
    <div class="pdg-panel" id="pdg_panel_tools" hidden></div>
    <div class="pdg-panel" id="pdg_panel_route" hidden></div>
    <div class="pdg-panel" id="pdg_panel_sessions" hidden></div>
</div>
