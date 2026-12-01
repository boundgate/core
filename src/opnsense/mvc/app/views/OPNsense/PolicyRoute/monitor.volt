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
 # Dashboard: Routing Monitor, the kernel routing table like the reference firewall's routing monitor,
 # logic in js/policy_route/routes.js (OSPolicy.Routes.monitor), and the policy routes with their match counters
 # (js/policy_route/policy_routes.js, OSPolicy.PolicyRoutes.monitor), tab "#policy".
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_route.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_route/routes.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_route/policy_routes.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({noMatches: "{{ lang._('No matching entries') }}", groupCount: "%s"});
        OSPolicy.Routes.monitor({
            network: "{{ lang._('Network') }}", gatewayIp: "{{ lang._('Gateway IP') }}",
            interfaces: "{{ lang._('Interfaces') }}", distance: "{{ lang._('Distance') }}", type: "{{ lang._('Type') }}",
            flags: "{{ lang._('Flags') }}", total: "{{ lang._('Total') }}",
            connected: "{{ lang._('Connected') }}", static: "{{ lang._('Static') }}", blackhole: "{{ lang._('Blackhole') }}",
            kernel: "{{ lang._('Kernel') }}", local: "{{ lang._('Local') }}", sdwanZone: "{{ lang._('SD-WAN Zone') }}",
            zoneMember: "{{ lang._('Kernel route of the SD-WAN zone via its member %s') }}",
            standby: "{{ lang._('standby') }}", unresolved: "{{ lang._('no gateway') }}",
            byFamily: "{{ lang._('By IP version') }}", refresh: "{{ lang._('Refresh') }}",
            showLocal: "{{ lang._('Show local addresses') }}", noRoutes: "{{ lang._('No routes.') }}"
        });
        let policyPanel = false;
        const showPanel = function (name) {
            document.querySelectorAll('#osr_monitor_tabs li').forEach((li) => li.classList.toggle('active', li.dataset.panel === name));
            document.getElementById('osr_panel_table').hidden = name !== 'table';
            document.getElementById('osr_panel_policy').hidden = name !== 'policy';
            if (name === 'policy' && !policyPanel) {
                policyPanel = true;
                OSPolicy.PolicyRoutes.monitor('#osr_policy_list', {
                    seq: "{{ lang._('Seq.#') }}", ipVersion: "{{ lang._('IP Version') }}",
                    incomingInterface: "{{ lang._('Incoming Interface') }}", outgoingInterface: "{{ lang._('Outgoing Interface') }}",
                    source: "{{ lang._('Source') }}", destination: "{{ lang._('Destination') }}", protocol: "{{ lang._('Protocol') }}",
                    hitCount: "{{ lang._('Hit Count') }}", status: "{{ lang._('Status') }}", comments: "{{ lang._('Comments') }}",
                    enabled: "{{ lang._('Enabled') }}", disabled: "{{ lang._('Disabled') }}", any: "{{ lang._('any') }}",
                    stop: "{{ lang._('Stop Policy Routing') }}", byGateway: "{{ lang._('by gateway') }}",
                    stopHelp: "{{ lang._('Matching traffic leaves the policy routes: it is routed by the SD-WAN rules or the routing table.') }}",
                    gatewayAddress: "{{ lang._('Gateway address') }}", internetService: "{{ lang._('Internet service') }}",
                    sourcePortShort: "{{ lang._('src') }}", packets: "{{ lang._('Packets') }}", bytes: "{{ lang._('Bytes') }}",
                    sessions: "{{ lang._('Active sessions') }}", matches: "{{ lang._('Matches') }}", inactive: "{{ lang._('not used') }}",
                    inactiveHelp: "{{ lang._('No firewall policy admits traffic on its incoming interface (or its gateway is not available): the route is not applied.') }}",
                    byFamily: "{{ lang._('By IP version') }}", refresh: "{{ lang._('Refresh') }}",
                    noPolicyRoutes: "{{ lang._('No policy routes.') }}"
                });
            }
        };
        document.querySelectorAll('#osr_monitor_tabs a').forEach(function (a) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                history.replaceState(null, '', a.getAttribute('href'));
                showPanel(a.parentNode.dataset.panel);
            });
        });
        showPanel(window.location.hash === '#policy' ? 'policy' : 'table');
    });
</script>

<div class="content-box ospl-page" id="osr_monitor">
    <ul class="ospl-pagetabs" id="osr_monitor_tabs" aria-label="{{ lang._('Routing Monitor') }}">
        <li class="active" data-panel="table"><a href="#table">{{ lang._('Routing Table') }}</a></li>
        <li data-panel="policy"><a href="#policy">{{ lang._('Policy Routes') }}</a></li>
    </ul>
    <div id="osr_panel_table">
        <div id="osr_summary" class="osr-summary"></div>
        <div id="osr_monitor_list"></div>
    </div>
    <div id="osr_panel_policy" hidden><div id="osr_policy_list"></div></div>
</div>
