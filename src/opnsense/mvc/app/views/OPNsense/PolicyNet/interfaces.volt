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

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_interfaces.css') }}">
<script src="{{ asset.url('/ui/js/policynet/interfaces.js') }}"></script>
<script>
    $(function () {
        OSPolicy.setI18n({createNew: "{{ lang._('Create New') }}"});
        const strings = {
            name: "{{ lang._('Name') }}",
            colType: "{{ lang._('Type') }}",
            colMembers: "{{ lang._('Members') }}",
            colIpv4: "{{ lang._('IP/Netmask') }}",
            colIpv6: "{{ lang._('IPv6 Address') }}",
            colAccess: "{{ lang._('Admin. Access') }}",
            physicalShort: "{{ lang._('Physical') }}",
            colDhcp: "{{ lang._('DHCP Server') }}",
            colStatus: "{{ lang._('Status') }}",
            colRole: "{{ lang._('Role') }}",
            colMac: "{{ lang._('MAC Address') }}",
            colRefs: "{{ lang._('Ref.') }}",
            vlan: "{{ lang._('VLAN') }}",
            lagg: "{{ lang._('Aggregate') }}",
            bridge: "{{ lang._('Bridge') }}",
            loopback: "{{ lang._('Loopback') }}",
            physical: "{{ lang._('Physical Interface') }}",
            tunnel: "{{ lang._('Tunnel Interface') }}",
            other: "{{ lang._('Other') }}",
            groupVlan: "{{ lang._('VLAN') }}",
            groupLagg: "{{ lang._('Aggregate') }}",
            groupBridge: "{{ lang._('Bridge') }}",
            groupLoopback: "{{ lang._('Loopback Interface') }}",
            byType: "{{ lang._('Group by type') }}",
            byRole: "{{ lang._('Group by role') }}",
            alphabetical: "{{ lang._('No grouping') }}",
            byStatus: "{{ lang._('Group by status') }}",
            byZone: "{{ lang._('Group by zone') }}",
            statusUp: "{{ lang._('Up') }}",
            statusDown: "{{ lang._('Down') }}",
            statusDisabled: "{{ lang._('Disabled') }}",
            roleUndefined: "{{ lang._('Undefined') }}",
            references: "{{ lang._('Show references...') }}",
            referencesTitle: "{{ lang._('References') }}",
            noReferences: "{{ lang._('Nothing refers to this interface.') }}",
            inUse: "{{ lang._('%s is in use and cannot be deleted. Remove these references first:') }}",
            notDeletable: "{{ lang._('Physical ports, tunnels and SD-WAN zones cannot be deleted here. Selected: %s') }}",
            zone: "{{ lang._('Zone') }}",
            sdwanZone: "{{ lang._('SD-WAN Zone') }}",
            zoneInUse: "{{ lang._('Zone in use') }}",
            disableTitle: "{{ lang._('Disable interface') }}",
            disableMessage: "{{ lang._('Disabling an interface interrupts all traffic through it. Disable %s?') }}",
            notAssigned: "{{ lang._('not assigned') }}",
            disabled: "{{ lang._('disabled') }}",
            up: "{{ lang._('up') }}",
            down: "{{ lang._('down') }}",
            nocarrier: "{{ lang._('no carrier') }}",
            absent: "{{ lang._('not present') }}",
            portPanel: "{{ lang._('Ports') }}",
            close: "{{ lang._('Close') }}",
            expand: "{{ lang._('Expand') }}",
            collapse: "{{ lang._('Collapse') }}",
            expandAll: "{{ lang._('Expand all') }}",
            collapseAll: "{{ lang._('Collapse all') }}",
            vlanOne: "{{ lang._('%s VLAN') }}",
            vlanMany: "{{ lang._('%s VLANs') }}",
            subMany: "{{ lang._('%s sub-interfaces') }}",
            enabled: "{{ lang._('Enabled') }}",
            configure: "{{ lang._('Configure') }}",
            notEnforcedHelp: "{{ lang._('Not enforced while Local-In Policy is off: takes effect when it is enabled.') }}",
            v6Stateless: "{{ lang._('SLAAC + DNS') }}",
            v6ManagedSlaac: "{{ lang._('DHCPv6 + SLAAC') }}",
            colLldp: "{{ lang._('LLDP neighbour') }}"
        };
        Object.keys(strings).forEach((k) => { OSPolicy.PolicyNet.i18n[k] = OSPolicy.util.decodeEntities(strings[k]); });
        OSPolicy.PolicyNet.initList('#pn-interfaces', {dhcpPage: "{{ dhcpPage }}", panel: '#pn-panel', localInActive: "{{ localInActive }}" === '1'});
    });
</script>

<div class="pn-page">
    <div id="pn-panel" class="pn-panel" hidden></div>
    <div class="tab-content content-box ospl-page">
        <div id="pn-interfaces"></div>
    </div>
</div>
