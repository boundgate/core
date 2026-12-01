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
 # THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #
 # Hover cards (IP and interface information), include once per page:
 #   {{ partial('OPNsense/PolicyReport/hovercard') }}
 # The page controller must call \OPNsense\Policy\Assets::bind($this->view). Then mark elements with
 # data-ospl-card="ip|intf" data-value="..." tabindex="0", see www/js/ospolicy/ospolicy_hovercard.js.
 #}
<link rel="stylesheet" href="{{ asset.url('/ui/css/flags/flag-icon.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_hovercard.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_osicon.css') }}">
<script>
    window.OSPL_CARD_LABELS = {
        ip_address: "{{ lang._('IP address') }}",
        location: "{{ lang._('Location') }}",
        asn: "{{ lang._('AS') }}",
        organisation: "{{ lang._('Organisation') }}",
        domain: "{{ lang._('Domain') }}",
        resolved: "{{ lang._('Resolved name') }}",
        resolving: "{{ lang._('resolving…') }}",
        no_name: "{{ lang._('none') }}",
        rdns_timeout: "{{ lang._('no answer within 1 s') }}",
        firewall: "{{ lang._('Firewall address') }}",
        firewall_intf: "{{ lang._('Firewall interface %s') }}",
        subnet: "{{ lang._('Network') }}",
        route: "{{ lang._('Route') }}",
        route_via: "{{ lang._('via %s') }}",
        gateway: "{{ lang._('gateway %s') }}",
        device: "{{ lang._('Device') }}",
        hostname: "{{ lang._('Host name') }}",
        mac: "{{ lang._('MAC address') }}",
        vendor: "{{ lang._('Vendor') }}",
        os: "{{ lang._('OS') }}",
        device_type: "{{ lang._('Device type') }}",
        os_confidence: "{{ lang._('Confidence %s (passive detection)') }}",
        assignment: "{{ lang._('Assignment') }}",
        reserved: "{{ lang._('Reserved (static)') }}",
        lease: "{{ lang._('DHCP lease, expires %s') }}",
        neighbour: "{{ lang._('Seen on the network (ARP / NDP)') }}",
        last_seen: "{{ lang._('last seen %s') }}",
        other_addresses: "{{ lang._('Other addresses') }}",
        earlier: "{{ lang._('earlier') }}", earlier_count: "{{ lang._('%d earlier') }}",
        services: "{{ lang._('Internet services') }}",
        threats: "{{ lang._('Threat feeds') }}",
        listed: "{{ lang._('Listed in %s') }}",
        not_listed: "{{ lang._('Not in any threat feed (%d checked)') }}",
        no_feeds: "{{ lang._('No threat feeds active') }}",
        no_device: "{{ lang._('No known device for this address') }}",
        range: "{{ lang._('Network range') }}",
        scope_public: "{{ lang._('Public') }}",
        scope_private: "{{ lang._('Private (RFC 1918)') }}",
        scope_cgnat: "{{ lang._('Shared (CGNAT)') }}",
        scope_ula: "{{ lang._('Unique local') }}",
        scope_link_local: "{{ lang._('Link-local') }}",
        scope_loopback: "{{ lang._('Loopback') }}",
        scope_multicast: "{{ lang._('Multicast') }}",
        scope_documentation: "{{ lang._('Documentation') }}",
        scope_reserved: "{{ lang._('Reserved') }}",
        scope_unspecified: "{{ lang._('Unspecified') }}",
        scope_firewall: "{{ lang._('This firewall') }}",
        no_geo: "{{ lang._('No location data for this address') }}",
        no_geo_db: "{{ lang._('Location database not available yet') }}",
        building: "{{ lang._('The location database is being built, try again in a minute.') }}",
        attribution: "{{ lang._('IP data by IPinfo') }}",
        copy: "{{ lang._('Copy') }}",
        copied: "{{ lang._('Copied') }}",
        add_object: "{{ lang._('Add to address object') }}",
        add_object_hint: "{{ lang._('The address was copied, paste it into the new address object.') }}",
        lookup: "{{ lang._('Look up') }}",
        address_objects: "{{ lang._('Address objects') }}",
        edit_device: "{{ lang._('Edit device') }}",
        leases: "{{ lang._('Leases') }}",
        show_report: "{{ lang._('Show sessions') }}",
        close: "{{ lang._('Close') }}",
        loading: "{{ lang._('Loading…') }}",
        error: "{{ lang._('Information not available') }}",
        forbidden: "{{ lang._('You do not have access to this information.') }}",
        interface: "{{ lang._('Interface') }}",
        kind: "{{ lang._('Type') }}",
        status: "{{ lang._('Status') }}",
        link_up: "{{ lang._('up') }}",
        link_down: "{{ lang._('down') }}",
        disabled: "{{ lang._('disabled') }}",
        role: "{{ lang._('Role') }}",
        ipv4: "{{ lang._('IPv4') }}",
        ipv6: "{{ lang._('IPv6') }}",
        more: "{{ lang._('+%d more') }}",
        dhcp: "{{ lang._('DHCP server') }}",
        dhcp_off: "{{ lang._('off') }}",
        admin: "{{ lang._('Administrative access') }}",
        none: "{{ lang._('none') }}",
        vlan_on: "{{ lang._('VLAN %s on %s') }}",
        members: "{{ lang._('Members') }}",
        edit_interface: "{{ lang._('Edit interface') }}",
        unknown_intf: "{{ lang._('Unknown interface') }}",
        mode_static: "{{ lang._('static') }}",
        mode_dhcp: "{{ lang._('DHCP') }}",
        mode_dhcp6: "{{ lang._('DHCPv6') }}",
        mode_slaac: "{{ lang._('SLAAC') }}",
        mode_track6: "{{ lang._('track') }}",
        mode_pppoe: "{{ lang._('PPPoE') }}",
        mode_none: "{{ lang._('none') }}",
        policies: "{{ lang._('Policies') }}"
    };
</script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_osicon.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_hovercard.js') }}"></script>
