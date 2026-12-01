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

{#
 # VPN > VPN Location Map: this firewall and the tunnel peers on a map (js/policy_vpn/map.js, Leaflet bundled in
 # js/policy_vpn/leaflet). Tiles: OpenStreetMap or a configured tile server, loaded by the browser; offline:
 # the bundled outlines js/policy_vpn/worldmap_data.js (Natural Earth, public domain).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/js/policy_vpn/leaflet/leaflet.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_vpn_map.css') }}">
<script src="{{ asset.url('/ui/js/policy_vpn/leaflet/leaflet.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_vpn/worldmap_data.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_vpn/map.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.VpnMap.init(document.getElementById('vpnmap_page'), {
            refresh: "{{ lang._('Refresh') }}", deviceLocation: "{{ lang._('Device Location') }}", legend: "{{ lang._('Legend') }}",
            up: "{{ lang._('Up') }}", partial: "{{ lang._('Partially up') }}", ikeOnly: "{{ lang._('Phase 1 up') }}",
            typeIpsec: "{{ lang._('IPsec') }}", typeWireguard: "{{ lang._('WireGuard') }}", typeOpenvpn: "{{ lang._('OpenVPN') }}",
            idle: "{{ lang._('Idle') }}", filters: "{{ lang._('Show by VPN type and state') }}",
            filterHide: "{{ lang._('Hide %s') }}", filterShow: "{{ lang._('Show %s') }}",
            legendPartial: "{{ lang._('Partly up (dashed)') }}", legendDown: "{{ lang._('Connection down') }}",
            legendCount: "{{ lang._('Several tunnels at one place') }}", tunnelCount: "{{ lang._('%s tunnels') }}",
            type: "{{ lang._('Type') }}", endpoint: "{{ lang._('Endpoint') }}", instance: "{{ lang._('Instance / Portal') }}",
            handshake: "{{ lang._('Last handshake') }}", ago: "{{ lang._('%s ago') }}",
            allFiltered: "{{ lang._('All tunnels are hidden by the filters at the top right of the map.') }}",
            down: "{{ lang._('Down') }}", connecting: "{{ lang._('Connecting') }}", mapSettings: "{{ lang._('Map Settings') }}",
            countryPrecision: "{{ lang._('approximate: country') }}",
            tilesFailed: "{{ lang._('The map tiles could not be loaded: showing the offline outline map (Map Settings).') }}",
            noteTiles: "{{ lang._('Map tiles are loaded by your browser from the tile server set in Map Settings, not by the firewall.') }}",
            noteOffline: "{{ lang._('Offline outline map: nothing is loaded from the internet.') }}",
            background: "{{ lang._('Map background') }}", tilesOsm: "{{ lang._('OpenStreetMap') }}",
            tilesCustom: "{{ lang._('Custom tile server') }}", tilesOffline: "{{ lang._('Offline outline map') }}",
            tileUrl: "{{ lang._('Tile URL') }}",
            tileUrlHint: "{{ lang._('https URL template with {z}, {x} and {y} (optional {s} for a, b, c subdomains), e.g. https://tiles.example.com/{z}/{x}/{y}.png') }}",
            tileAttribution: "{{ lang._('Attribution') }}",
            tileAttributionHint: "{{ lang._('Credit line the tile provider requires, shown on the map (plain text).') }}",
            tilesHint: "{{ lang._("Tiles are requested by the browser of whoever opens this page (not by the firewall); the tile server sees their address and this GUI's address as Referer. OpenStreetMap's public tiles are for light use only (tile usage policy, attribution shown on the map); for heavy use point this at your own or a commercial tile server. Offline: the bundled outline map, no requests.") }}", disabled: "{{ lang._('Disabled') }}",
            zoomIn: "{{ lang._('Zoom in') }}", zoomOut: "{{ lang._('Zoom out') }}", zoomFit: "{{ lang._('Zoom to tunnels') }}",
            zoomWorld: "{{ lang._('Whole world') }}", mapLabel: "{{ lang._('World map with this firewall and the VPN peers') }}",
            credit: "{{ lang._('Map: Natural Earth') }}",
            thisFirewall: "{{ lang._('This firewall') }}", remoteGateway: "{{ lang._('Remote Gateway') }}",
            location: "{{ lang._('Location') }}", as: "{{ lang._('AS') }}", interface: "{{ lang._('Interface') }}",
            selectors: "{{ lang._('Phase 2 Selectors') }}", selectorsUp: "{{ lang._('%s of %s up') }}",
            incoming: "{{ lang._('Incoming Data') }}", outgoing: "{{ lang._('Outgoing Data') }}", uptime: "{{ lang._('Uptime') }}",
            locatedBy: "{{ lang._('Located by') }}", locatedByIp: "{{ lang._('public address %s (IP database)') }}", tunnels: "{{ lang._('Tunnels') }}",
            setManually: "{{ lang._('Set manually: %s, %s') }}",
            locationUnknown: "{{ lang._('Unknown: set the Device Location') }}", locationManual: "{{ lang._("%s, %s (set manually)") }}", countryAuto: "{{ lang._("%s (automatic)") }}",
            onMap: "{{ lang._('Remote gateways') }}", localNetwork: "{{ lang._('Local network') }}",
            localHint: "{{ lang._('Private addresses have no location: listed only, not on the map.') }}",
            unknownLocation: "{{ lang._('Location unknown') }}", unresolved: "{{ lang._('Address not resolved') }}",
            unknownHint: "{{ lang._('No entry in the IP database for the address (or the dynamic DNS name does not resolve): not shown on the map.') }}",
            scope_private: "{{ lang._('private address') }}", scope_cgnat: "{{ lang._('shared address, CGNAT') }}",
            scope_ula: "{{ lang._('unique local address') }}", scope_link_local: "{{ lang._('link-local address') }}",
            scope_loopback: "{{ lang._('loopback') }}", scope_documentation: "{{ lang._('documentation address') }}",
            scope_reserved: "{{ lang._('reserved address') }}",
            noTunnels: "{{ lang._('No VPN tunnels yet.') }}", ipsecTunnels: "{{ lang._('IPsec Tunnels') }}",
            selfUnknown: "{{ lang._('The location of this firewall is unknown (no public address in the IP database): set the Device Location to draw the tunnels.') }}",
            noDatabase: "{{ lang._('The IP database is not available: peers can not be located (System > Firmware & Updates: IP information database).') }}",
            rebuilding: "{{ lang._('The IP database is being rebuilt, locations follow in a minute.') }}",
            notRunning: "{{ lang._('The IPsec service is not running.') }}",
            loadFailed: "{{ lang._('The VPN map data could not be loaded.') }}", saveFailed: "{{ lang._('The location could not be saved.') }}",
            note: "{{ lang._("Peers are placed at the approximate city of their address (MaxMind GeoLite2 City, when switched on in the update settings), else at its country (IP information database). This firewall: its Device Location, else the same for its public address.") }}",
            ipData: "{{ lang._('IP data: %s.') }}",
            posCity: "{{ lang._('City: %s') }}", posCountry: "{{ lang._('Country: %s') }}",
            posMaxmindRadius: "{{ lang._('MaxMind, ±%s km') }}",
            maxmindCredit: "{{ lang._('This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.') }}",
            dragHint: "{{ lang._('Drag this pin to move the firewall; the position is saved as its Device Location.') }}",
            locationSaved: "{{ lang._('Device Location set to %s.') }}", undo: "{{ lang._('Undo') }}",
            locationMode: "{{ lang._('Location') }}", modeAuto: "{{ lang._('Automatic') }}", modeManual: "{{ lang._('Specify') }}",
            modeHint: "{{ lang._("Automatic: the country of the firewall's public address in the local IP database. Specify: exact coordinates.") }}",
            latitude: "{{ lang._('Latitude') }}", longitude: "{{ lang._('Longitude') }}",
            latitudeHint: "{{ lang._('Decimal degrees, north positive (-90 to 90), e.g. 51.5074') }}",
            longitudeHint: "{{ lang._('Decimal degrees, east positive (-180 to 180), e.g. -0.1278') }}",
            autoNow: "{{ lang._('Automatic location now: %s (public address %s).') }}",
            autoNone: "{{ lang._('Automatic location now: unknown (no public address found in the IP database).') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="vpnmap_page"></div>
