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
 # Dashboard > WireGuard Monitor: peers with latest handshake, endpoint, counters and linked user, interfaces with
 # Bring Up / Bring Down; same layout as Dashboard > IPsec Monitor. Logic in js/policy_wireguard/monitor.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_vpn_monitor.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_wireguard.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_wireguard/monitor.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({noMatches: "{{ lang._('No results') }}", groupCount: "%s", exportJson: "{{ lang._('Export JSON') }}"});
        OSPolicy.WireguardMonitor.init({
            peer: "{{ lang._('Peer') }}", user: "{{ lang._('User') }}", tunnelAddress: "{{ lang._('Tunnel Address') }}",
            networks: "{{ lang._('Networks') }}", endpoint: "{{ lang._('Endpoint') }}", lastHandshake: "{{ lang._('Last Handshake') }}",
            handshakeAge: "{{ lang._('Handshake age') }}", received: "{{ lang._('Received') }}", sent: "{{ lang._('Sent') }}",
            status: "{{ lang._('Status') }}", type: "{{ lang._('Type') }}", comments: "{{ lang._('Comments') }}",
            device: "{{ lang._('Remote access device') }}", site: "{{ lang._('Site to site') }}",
            up: "{{ lang._('Up') }}", idle: "{{ lang._('Idle') }}", never: "{{ lang._('No handshake yet') }}", down: "{{ lang._('Down') }}",
            disabled: "{{ lang._('Disabled') }}", suspended: "{{ lang._('Suspended') }}", total: "{{ lang._('Total') }}",
            peers: "{{ lang._('WireGuard peers') }}", filterBy: "{{ lang._('Show only: %s') }}",
            lt2m: "{{ lang._('Less than 2 minutes') }}", lt3m: "{{ lang._('2 to 3 minutes') }}", gt3m: "{{ lang._('Older (stale)') }}",
            none: "{{ lang._('Never') }}", bringUp: "{{ lang._('Bring Up') }}", bringDown: "{{ lang._('Bring Down') }}",
            actionFailed: "{{ lang._('The action failed.') }}", editPeer: "{{ lang._('View WireGuard peer') }}",
            byInterface: "{{ lang._('By Interface') }}", flat: "{{ lang._('List') }}", refresh: "{{ lang._('Refresh') }}",
            empty: "{{ lang._('No WireGuard peers.') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="vpnm_page">
    <div id="vpnm_summary" class="vpnm-summary"></div>
    <div id="wgm_list"></div>
</div>
