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
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_filterbar.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_rings.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_filterbar.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_rings.js') }}"></script>
<script src="{{ asset.url('/ui/js/policynet/monitors.js') }}"></script>
<script>
    $(function () {
        const t = {
            filter: {
                placeholder: "{{ lang._('Filter, e.g. interface:LAN status:leased ip:192.0.2.0/24 mac:02:00:* expires<1h') }}",
                addFilter: "{{ lang._('Add filter') }}",
                clear: "{{ lang._('Clear') }}",
                fields: "{{ lang._('Fields') }}",
                apply: "{{ lang._('Apply') }}",
                cancel: "{{ lang._('Cancel') }}",
                not: "{{ lang._('NOT') }}",
                unknownField: "{{ lang._('Unknown field') }}",
                suggestions: "{{ lang._('Suggestions') }}",
                is: "{{ lang._('is') }}",
                contains: "{{ lang._('contains') }}",
                starts: "{{ lang._('starts with') }}",
                gt: "{{ lang._('more than') }}",
                lt: "{{ lang._('less than') }}",
                value: "{{ lang._('Value') }}"
            },
            family: "{{ lang._('IP version') }}",
            device: "{{ lang._('Device') }}",
            ip: "{{ lang._('IP') }}",
            interface: "{{ lang._('Interface') }}",
            status: "{{ lang._('Status') }}",
            mac: "{{ lang._('MAC') }}",
            reservedCol: "{{ lang._('Reserved') }}",
            expires: "{{ lang._('Expires') }}",
            leased: "{{ lang._('Leased') }}",
            reserved: "{{ lang._('Reserved') }}",
            expired: "{{ lang._('Expired') }}",
            reserve: "{{ lang._('Reserve') }}",
            reserveHelp: "{{ lang._('Create an IP address assignment rule for the selected lease') }}",
            reserveFailed: "{{ lang._('Could not reserve') }}",
            revoke: "{{ lang._('Revoke') }}",
            revokeHelp: "{{ lang._('Release the selected leases') }}",
            revokeConfirm: "{{ lang._('Release these leases? The DHCP server restarts for a moment. The client gets a NAK on its next renewal and asks for a new lease at once (a reserved client gets its reserved address again).') }}",
            settings: "{{ lang._('DHCP settings') }}",
            save: "{{ lang._('Save') }}",
            authoritative: "{{ lang._('Authoritative DHCP server') }}",
            authoritativeHelp: "{{ lang._('This firewall is the only DHCP server on its networks: requests for unknown or released leases are refused at once (NAK), so clients get a valid lease immediately, e.g. after a revoke or when they move between networks. Turn it off when another DHCP server serves the same segment.') }}",
            selectOne: "{{ lang._('Select one lease that is not reserved yet.') }}",
            selectSome: "{{ lang._('Select the leases first.') }}",
            noGrouping: "{{ lang._('No grouping') }}",
            byInterface: "{{ lang._('Group by interface') }}",
            byFamily: "{{ lang._('Group by IP version') }}",
            noLeases: "{{ lang._('No DHCP leases.') }}",
            poolUsage: "{{ lang._('%s / %s (%s)') }}",
            poolRange: "{{ lang._('Range: %s') }}",
            poolSizeExact: "{{ lang._('Pool size: %s addresses') }}",
            poolReserved: "{{ lang._('%s reserved') }}",
            poolReservedSome: "{{ lang._('%s reserved (%s in the pool)') }}",
            poolOff: "{{ lang._('Off') }}",
            poolSlaac: "{{ lang._('SLAAC (no pool)') }}",
            poolStateless: "{{ lang._('SLAAC + DNS (no pool)') }}",
            poolRelay: "{{ lang._('Relay (no pool)') }}",
            poolShowOnly: "{{ lang._('Show only the leases of %s') }}",
            poolShowAll: "{{ lang._('Show the leases of all interfaces') }}"
        };
        Object.keys(t).forEach((k) => { t[k] = typeof t[k] === 'string' ? OSPolicy.util.decodeEntities(t[k]) : t[k]; });
        Object.keys(t.filter).forEach((k) => { t.filter[k] = OSPolicy.util.decodeEntities(t.filter[k]); });
        OSPolicy.PolicyNet.initDhcpMonitor('#pn-dhcp-monitor', t);
    });
</script>

<div class="pn-page pn-mon">
    <div class="tab-content content-box ospl-page">
        <div id="pn-dhcp-monitor"></div>
    </div>
</div>
