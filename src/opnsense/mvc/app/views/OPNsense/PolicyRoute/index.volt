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
 # Network: Static Routes. Tabs IPv4 / IPv6 and the full page editor (#new, #edit=<uuid>, #clone=<uuid>),
 # logic in js/policy_route/routes.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_route.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_route/routes.js') }}"></script>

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
            showAdvanced: "{{ lang._('Advanced Options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            createNew: "{{ lang._('Create New') }}"
        });
        OSPolicy.Routes.init({
            destination: "{{ lang._('Destination') }}", gatewayIp: "{{ lang._('Gateway IP') }}",
            interface: "{{ lang._('Interface') }}", status: "{{ lang._('Status') }}", comments: "{{ lang._('Comments') }}",
            distance: "{{ lang._('Administrative Distance') }}", distanceShort: "{{ lang._('Distance') }}", priority: "{{ lang._('Priority') }}",
            enabled: "{{ lang._('Enabled') }}", disabled: "{{ lang._('Disabled') }}",
            standby: "{{ lang._('standby') }}", unresolved: "{{ lang._('no gateway') }}",
            standbyHelp: "{{ lang._('Not installed: another route to this destination has a lower distance.') }}",
            unresolvedHelp: "{{ lang._('The gateway of this route is not known (yet).') }}",
            blackhole: "{{ lang._('Blackhole') }}", sdwanZone: "{{ lang._('SD-WAN Zone') }}",
            tunnelInterface: "{{ lang._('Tunnel interface') }}", tunnelNoGateway: "{{ lang._('Point-to-point, no gateway needed') }}",
            zoneMember: "{{ lang._('Kernel route via the SD-WAN member %s') }}",
            alive: "{{ lang._('Alive') }}", degraded: "{{ lang._('Degraded (SLA not met)') }}", dead: "{{ lang._('Dead') }}",
            healthUnknown: "{{ lang._('Not measured') }}", firewallTraffic: "{{ lang._('firewall traffic') }}",
            zoneGatewaysHelp: "{{ lang._('A route to an SD-WAN zone uses the gateways of its members. Sessions of firewall policies to the zone are distributed over the members by the SD-WAN rules; the member marked “firewall traffic” carries the traffic of the firewall itself and traffic without SD-WAN steering (kernel route, fallback priority and cost, moved on failover).') }}",
            gatewaysLabel: "{{ lang._('Gateways') }}", fromMembers: "{{ lang._('From the SD-WAN members') }}",
            noMemberGateway: "{{ lang._('No member of this zone has a gateway for this IP version.') }}",
            sdwanMembers: "{{ lang._('SD-WAN Members') }}",
            defaultRoute: "{{ lang._('Default route') }}", createNew: "{{ lang._('Create New') }}",
            emptyV4: "{{ lang._('No IPv4 static routes.') }}", emptyV6: "{{ lang._('No IPv6 static routes.') }}",
            keep: "{{ lang._('Keep') }}", confirmed: "{{ lang._('Default route change confirmed') }}",
            confirmTitle: "{{ lang._('The default route was changed.') }}",
            confirmRevert: "{{ lang._('Keep it if this page still works, otherwise the previous routing is restored in') }}",
            newTitle: "{{ lang._('New Static Route') }}", editTitle: "{{ lang._('Edit Static Route') }}",
            cloneTitle: "{{ lang._('Clone Static Route') }}",
            destinationHelp: "{{ lang._('Destination network (0.0.0.0/0 or ::/0 is the default route) or a named address object of the type host or network.') }}",
            internetService: "{{ lang._('Internet Service') }}",
            isdbUnsupported: "{{ lang._('Internet service routes are not supported: use an SD-WAN rule with the internet service.') }}",
            namedAddress: "{{ lang._('Named Address') }}",
            interfaceHelp: "{{ lang._('Outgoing interface, an SD-WAN zone (its members carry the traffic) or Blackhole (discard).') }}",
            gatewayAddress: "{{ lang._('Gateway Address') }}",
            gatewayIs: "{{ lang._('Gateway %s') }}", noGateway: "{{ lang._('No gateway on this interface') }}",
            dynamicIs: "{{ lang._('Uses the interface gateway %s') }}",
            blackholeHelp: "{{ lang._('Discard the traffic to this destination') }}",
            distanceHelp: "{{ lang._('Of several routes to the same destination the lowest distance is installed, the others are standby (1-255, default 10).') }}",
            priorityHelp: "{{ lang._('Tie-break among routes with the same distance (lower first). Default 1 (IPv4), 1024 (IPv6).') }}",
            defaultHelp: "{{ lang._('A default route selects the default gateway of the firewall: the gateway of the default route with the lowest distance. Further default routes are standby (with gateway switching enabled they take over when the gateway is down). A change of the default route has to be confirmed, otherwise it is reverted after two minutes.') }}",
            sdwanHelp: "{{ lang._('A default route to an SD-WAN zone: firewall policies to the zone are steered per session by the SD-WAN rules; traffic of the firewall itself and traffic without SD-WAN policy follow the best member (fallback priority, cost).') }}",
            routingMonitor: "{{ lang._('Routing Monitor') }}", gateways: "{{ lang._('Gateways (advanced)') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="osr_page">
    <ul class="ospl-pagetabs" id="osr_tabs" aria-label="{{ lang._('Static Routes') }}">
        <li class="active"><a href="#ipv4" data-family="inet">{{ lang._('IPv4') }}</a></li>
        <li><a href="#ipv6" data-family="inet6">{{ lang._('IPv6') }}</a></li>
    </ul>
    <div id="osr_panels">
        <div id="osr_panel_inet"><div id="osr_list_inet"></div></div>
        <div id="osr_panel_inet6" hidden><div id="osr_list_inet6"></div></div>
    </div>
    <div id="osr_editor"></div>
</div>
