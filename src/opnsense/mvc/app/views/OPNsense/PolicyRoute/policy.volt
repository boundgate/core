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
 # Network: Policy Routes. Tabs IPv4 / IPv6, list in evaluation order and the full page editor (#new, #edit=<uuid>,
 # #clone=<uuid>), logic in js/policy_route/policy_routes.js.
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
<script src="{{ asset.url('/ui/js/policy_route/policy_routes.js') }}"></script>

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
            createNew: "{{ lang._('Create New') }}",
            groupCount: "%s"
        });
        OSPolicy.PolicyRoutes.init({
            seq: "{{ lang._('Seq.#') }}", incomingInterface: "{{ lang._('Incoming Interface') }}",
            outgoingInterface: "{{ lang._('Outgoing Interface') }}", source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}", protocol: "{{ lang._('Protocol') }}", hitCount: "{{ lang._('Hit Count') }}",
            status: "{{ lang._('Status') }}", comments: "{{ lang._('Comments') }}", enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}", any: "{{ lang._('any') }}", all: "{{ lang._('all') }}",
            stop: "{{ lang._('Stop Policy Routing') }}", forward: "{{ lang._('Forward Traffic') }}",
            stopHelp: "{{ lang._('Matching traffic leaves the policy routes: it is routed by the SD-WAN rules or the routing table.') }}",
            forwardHelp: "{{ lang._('Matching traffic is sent to the gateway (on the outgoing interface), before SD-WAN and the routing table. A firewall policy still has to allow the incoming / outgoing interface pair.') }}",
            byGateway: "{{ lang._('by gateway') }}", gatewayAddress: "{{ lang._('Gateway address') }}",
            internetService: "{{ lang._('Internet service') }}", sourcePortShort: "{{ lang._('src') }}",
            packets: "{{ lang._('Packets') }}", bytes: "{{ lang._('Bytes') }}", sessions: "{{ lang._('Active sessions') }}",
            matches: "{{ lang._('Matches') }}", inactive: "{{ lang._('not used') }}",
            inactiveHelp: "{{ lang._('No firewall policy admits traffic on its incoming interface (or its gateway is not available): the route is not applied.') }}",
            bySequence: "{{ lang._('By sequence') }}", routingMonitor: "{{ lang._('Routing Monitor') }}",
            emptyV4: "{{ lang._('No IPv4 policy routes.') }}", emptyV6: "{{ lang._('No IPv6 policy routes.') }}",
            createNew: "{{ lang._('Create New') }}",
            addresses: "{{ lang._('Addresses') }}", networks: "{{ lang._('Networks') }}", countries: "{{ lang._('Countries') }}",
            interface: "{{ lang._('Interface') }}", memberOf: "{{ lang._('SD-WAN member (%s)') }}",
            gatewayIs: "{{ lang._('Gateway %s') }}", noGateway: "{{ lang._('No gateway on this interface') }}",
            ifMatches: "{{ lang._('If incoming traffic matches:') }}", then: "{{ lang._('Then:') }}",
            sourceAddress: "{{ lang._('Source Address') }}", destinationAddress: "{{ lang._('Destination Address') }}",
            negateSource: "{{ lang._('Negate source') }}", negateDestination: "{{ lang._('Negate destination') }}",
            on: "{{ lang._('On') }}", off: "{{ lang._('Off') }}",
            internetServiceHelp: "{{ lang._('Instead of destination addresses: the addresses (and ports) of internet services.') }}",
            specify: "{{ lang._('Specify') }}", dynamic: "{{ lang._('Dynamic') }}",
            sourcePorts: "{{ lang._('Source ports') }}", destinationPorts: "{{ lang._('Destination ports') }}",
            tos: "{{ lang._('Type of service') }}", bitMask: "{{ lang._('Bit Mask') }}",
            tosHelp: "{{ lang._('Matched on the bits set in the bit mask (0x00: any). The ECN bits are not compared.') }}",
            action: "{{ lang._('Action') }}",
            newTitle: "{{ lang._('New Routing Policy') }}", editTitle: "{{ lang._('Edit Routing Policy') }}",
            cloneTitle: "{{ lang._('Clone Routing Policy') }}",
            evaluation: "{{ lang._('Evaluation') }}",
            evaluationHelp: "{{ lang._('Policy routes are checked in order, the first match decides, before the SD-WAN rules and the routing table. They apply to traffic passing the firewall (not to traffic of the firewall itself).') }}",
            proxyHelp: "{{ lang._('Proxy-based policies: the proxy connects to the server itself. Routes without source address, source port or type of service condition, for TCP or any protocol, whose incoming interfaces cover those of the policy apply to these connections.') }}",
            staticRoutes: "{{ lang._('Static Routes') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="opr_page">
    <ul class="ospl-pagetabs" id="opr_tabs" aria-label="{{ lang._('Policy Routes') }}">
        <li class="active"><a href="#ipv4" data-family="inet">{{ lang._('Routing Policy') }}</a></li>
        <li><a href="#ipv6" data-family="inet6">{{ lang._('IPv6 Routing Policy') }}</a></li>
    </ul>
    <div id="opr_panels">
        <div id="opr_panel_inet"><div id="opr_list_inet"></div></div>
        <div id="opr_panel_inet6" hidden><div id="opr_list_inet6"></div></div>
    </div>
    <div id="opr_editor"></div>
</div>
