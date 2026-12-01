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
 # Dashboard > IPsec Monitor: the IPsec tunnels' state, counters and Bring Up / Bring Down, logic in
 # js/policy_vpn/monitor.js (the reference firewall shows this as the expanded IPsec widget of its dashboard).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_vpn_monitor.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_vpn/monitor.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({noMatches: "{{ lang._('No results') }}", groupCount: "%s", exportJson: "{{ lang._('Export JSON') }}"});
        OSPolicy.VpnMonitor.init({
            name: "{{ lang._('Name') }}", remoteGateway: "{{ lang._('Remote Gateway') }}", interface: "{{ lang._('Interface') }}",
            bytes: "{{ lang._('Bytes') }}", phase1: "{{ lang._('Phase 1') }}", selector: "{{ lang._('Phase 2 Selector') }}",
            status: "{{ lang._('Status') }}", uptime: "{{ lang._('Uptime') }}", uptimeRange: "{{ lang._('Uptime range') }}",
            created: "{{ lang._('Created') }}", incoming: "{{ lang._('Incoming Data') }}", outgoing: "{{ lang._('Outgoing Data') }}",
            packets: "{{ lang._('Packets (in / out)') }}", peerId: "{{ lang._('Peer ID') }}", localId: "{{ lang._('Local ID') }}",
            proxySrc: "{{ lang._('Local Address') }}", proxyDst: "{{ lang._('Remote Address') }}",
            proxySrcPort: "{{ lang._('Local Port') }}", proxyDstPort: "{{ lang._('Remote Port') }}",
            p2Protocol: "{{ lang._('Phase 2 Protocol') }}", tunnelInterface: "{{ lang._('Tunnel Interface') }}",
            ikeVersion: "{{ lang._('IKE Version') }}", authType: "{{ lang._('Authentication Type') }}",
            psk: "{{ lang._('Pre-shared Key') }}", signature: "{{ lang._('Signature') }}",
            p1Proposal: "{{ lang._('Phase 1 Proposal') }}", p2Proposal: "{{ lang._('Phase 2 Proposal') }}", rekeyIn: "{{ lang._('Rekey in') }}",
            comments: "{{ lang._('Comments') }}", all: "{{ lang._('All') }}", total: "{{ lang._('Total') }}",
            vpnTunnel: "{{ lang._('VPN tunnel') }}", filterBy: "{{ lang._('Show only: %s') }}",
            lt1h: "{{ lang._('Less than 1 hour') }}", lt1d: "{{ lang._('1 to 24 hours') }}", lt7d: "{{ lang._('1 to 7 days') }}",
            gt7d: "{{ lang._('More than 7 days') }}",
            up: "{{ lang._('Up') }}", partial: "{{ lang._('Partially up') }}", ikeOnly: "{{ lang._('Phase 1 up') }}",
            connecting: "{{ lang._('Connecting') }}", down: "{{ lang._('Down') }}", disabled: "{{ lang._('Disabled') }}",
            bringUp: "{{ lang._('Bring Up') }}", bringDown: "{{ lang._('Bring Down') }}",
            bringingUp: "{{ lang._('Bringing up %s ...') }}", bringingDown: "{{ lang._('Bringing down %s ...') }}",
            selectorItem: "{{ lang._('Phase 2 Selector: %s') }}", allSelectors: "{{ lang._('All Phase 2 Selectors') }}",
            allTunnel: "{{ lang._('Phase 1 and all phase 2 selectors') }}", actionFailed: "{{ lang._('The action failed.') }}",
            expand: "{{ lang._('Show phase 2 selectors') }}", collapse: "{{ lang._('Hide phase 2 selectors') }}",
            locate: "{{ lang._('Locate on VPN map') }}", viewTunnel: "{{ lang._('View IPsec tunnel') }}",
            showLogs: "{{ lang._('Show matching logs') }}",
            custom: "{{ lang._('Custom') }}", siteToSite: "{{ lang._('Site to Site') }}", remoteAccess: "{{ lang._('Remote Access') }}",
            byType: "{{ lang._('By Type') }}", flat: "{{ lang._('List') }}", refresh: "{{ lang._('Refresh') }}",
            empty: "{{ lang._('No IPsec tunnels.') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="vpnm_page">
    <div id="vpnm_notice" class="alert alert-warning vpnm-notice" hidden>{{ lang._('The IPsec service is not running.') }}</div>
    <div id="vpnm_summary" class="vpnm-summary"></div>
    <div id="vpnm_list"></div>
</div>
