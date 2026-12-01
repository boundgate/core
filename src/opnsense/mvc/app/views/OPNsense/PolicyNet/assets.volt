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
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_filterbar.js') }}"></script>
{{ partial('OPNsense/PolicyReport/hovercard') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_assets.css') }}">
<script src="{{ cache_safe('/ui/js/chart.umd.min.js') }}"></script>
<script src="{{ asset.url('/ui/js/policynet/monitors.js') }}"></script>
<script src="{{ asset.url('/ui/js/policynet/asset_detail.js') }}"></script>
<script>
    $(function () {
        const t = {
            filter: {
                placeholder: "{{ lang._('Filter, e.g. os:windows type:printer status:online interface:LAN ip:192.0.2.0/24 last_seen<1h') }}",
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
            device: "{{ lang._('Device') }}",
            vendor: "{{ lang._('Vendor') }}",
            ip: "{{ lang._('IP Address') }}",
            interface: "{{ lang._('Interface') }}",
            status: "{{ lang._('Status') }}",
            online: "{{ lang._('Online') }}",
            offline: "{{ lang._('Offline') }}",
            reservedIp: "{{ lang._('Reserved %s') }}",
            leasedIp: "{{ lang._('Lease %s') }}",
            addressObject: "{{ lang._('Address object') }}",
            addressObjectHelp: "{{ lang._('Create a MAC address object (all addresses of the device) for policies') }}",
            objectDescr: "{{ lang._('Created from the Asset Identity Center') }}",
            objectCreated: "{{ lang._('Address object %s created (Policy & Objects > Addresses).') }}",
            objectFailed: "{{ lang._('The address object could not be created: %s') }}",
            hasObject: "{{ lang._('This device has the address object %s of its DHCP reservation.') }}",
            firstSeen: "{{ lang._('First seen') }}",
            lastSeen: "{{ lang._('Last seen') }}",
            reserve: "{{ lang._('Reserve') }}",
            reserveHelp: "{{ lang._('Create a DHCP reservation (IP address assignment rule) for the selected device') }}",
            reserveFailed: "{{ lang._('Could not reserve') }}",
            selectOne: "{{ lang._('Select one device.') }}",
            selectOneV4: "{{ lang._('Select one device with an IPv4 address.') }}",
            selectSome: "{{ lang._('Select the devices first.') }}",
            deleteDevice: "{{ lang._('Delete') }}",
            deleteHelp: "{{ lang._('Delete the identity data of the device and hide it until it is seen again') }}",
            deleteConfirm: "{{ lang._('Delete the following %s device(s)?') }}",
            deleteNote: "{{ lang._('Their identity data (detection evidence, OS and device type) is deleted and they are hidden from the device lists. A device is listed again, with fresh data, as soon as it is seen again (traffic, DHCP, announcements). Logs, policies and address objects stay unchanged.') }}",
            deleteOnline: "{{ lang._('Online devices are still sending: they reappear within a minute or two.') }}",
            deleteSkipped: "{{ lang._('Not deleted, they have a DHCP reservation (delete the reservation first, Network > Devices):') }}",
            deleteReservedOne: "{{ lang._('%s has the DHCP reservation %s. Delete the reservation first (Network > Devices), then the device.') }}",
            deleteReservedAll: "{{ lang._('The selected devices have DHCP reservations. Delete the reservations first (Network > Devices), then the devices.') }}",
            deleteFailed: "{{ lang._('The devices could not be deleted: %s') }}",
            noGrouping: "{{ lang._('No grouping') }}",
            byInterface: "{{ lang._('Group by interface') }}",
            noDevices: "{{ lang._('No devices detected. Device detection runs on interfaces with the LAN role (Network > Interfaces > Network: Device detection).') }}",
            os: "{{ lang._('OS') }}",
            deviceType: "{{ lang._('Device type') }}",
            confidence: "{{ lang._('Confidence') }}",
            confidenceTitle: "{{ lang._('Detection confidence %s (passive detection, see the details)') }}",
            confidenceShort: "{{ lang._('%s confidence') }}",
            byOs: "{{ lang._('Group by OS') }}",
            byType: "{{ lang._('Group by device type') }}",
            unknownOs: "{{ lang._('Not identified') }}",
            unknownType: "{{ lang._('Unknown type') }}",
            details: "{{ lang._('Details') }}",
            detailsHelp: "{{ lang._('Show everything known about the device') }}",
            detailTitle: "{{ lang._('Asset details - %s') }}",
            refresh: "{{ lang._('Refresh') }}",
            settings: "{{ lang._('Detection settings') }}",
            updatedAgo: "{{ lang._('Updated %s') }}",
            agoSeconds: "{{ lang._('%s s ago') }}",
            agoMinutes: "{{ lang._('%s min ago') }}",
            agoHours: "{{ lang._('%s h ago') }}",
            agoDays: "{{ lang._('%s days ago') }}",
            lastSeenAt: "{{ lang._('Last seen %s') }}",
            allAddresses: "{{ lang._('All addresses of %s') }}",
            currentAddresses: "{{ lang._('Current addresses') }}",
            previousAddresses: "{{ lang._('Previous addresses (%s)') }}",
            previousShort: "{{ lang._('%s previous') }}",
            noCurrent: "{{ lang._('No current address (not in the ARP / NDP table, no active lease).') }}",
            historyNote: "{{ lang._('Current: in the live ARP / NDP table or leased now. Previous addresses are listed for the list window of the detection settings.') }}",
            kinds: {
                dhcp: "{{ lang._('DHCP lease') }}", dhcpv6: "{{ lang._('DHCPv6 lease') }}", reserved: "{{ lang._('Reserved') }}",
                static: "{{ lang._('Static') }}", eui64: "{{ lang._('SLAAC (EUI-64)') }}", slaac: "{{ lang._('SLAAC') }}",
                temporary: "{{ lang._('Temporary (privacy)') }}"
            },
            states: {
                reachable: "{{ lang._('reachable') }}", stale: "{{ lang._('stale') }}", delay: "{{ lang._('delay') }}",
                probe: "{{ lang._('probe') }}", lease: "{{ lang._('leased') }}", permanent: "{{ lang._('permanent') }}"
            },
            families: {
                windows: 'Windows', macos: 'macOS', ios: 'iOS', ipados: 'iPadOS', tvos: 'tvOS', apple: "{{ lang._('Apple OS') }}",
                android: 'Android', chromeos: 'ChromeOS', linux: 'Linux', freebsd: 'FreeBSD', embedded: "{{ lang._('Embedded Linux') }}",
                rtos: "{{ lang._('Embedded (RTOS)') }}", printer: "{{ lang._('Printer firmware') }}", network: "{{ lang._('Network OS') }}",
                firewall: "{{ lang._('Firewall OS') }}"
            },
            types: {
                computer: "{{ lang._('Computer') }}", laptop: "{{ lang._('Laptop') }}", phone: "{{ lang._('Phone') }}", tablet: "{{ lang._('Tablet') }}",
                mobile: "{{ lang._('Phone / tablet') }}", printer: "{{ lang._('Printer') }}", network: "{{ lang._('Network device') }}",
                firewall: "{{ lang._('Firewall') }}", iot: "{{ lang._('IoT device') }}", media: "{{ lang._('Media player / TV') }}",
                speaker: "{{ lang._('Smart speaker') }}", camera: "{{ lang._('IP camera') }}", phone_voip: "{{ lang._('IP phone') }}",
                plug: "{{ lang._('Smart plug / switch') }}", light: "{{ lang._('Smart light') }}", thermostat: "{{ lang._('Thermostat') }}",
                hub: "{{ lang._('Smart home hub') }}",
                gaming: "{{ lang._('Game console') }}", vm: "{{ lang._('Virtual machine') }}", server: "{{ lang._('Server') }}",
                storage: "{{ lang._('Network storage') }}", switch: "{{ lang._('Switch') }}", ap: "{{ lang._('Access point') }}",
                router: "{{ lang._('Router') }}", wlc: "{{ lang._('Wireless controller') }}", endpoint: "{{ lang._('Endpoint') }}"
            },
            engines: {
                ips: "{{ lang._('IPS') }}", av: "{{ lang._('AntiVirus') }}", webfilter: "{{ lang._('Web Filter') }}", dnsfilter: "{{ lang._('DNS Filter') }}",
                dnsbl: "{{ lang._('DNS blocklist') }}", app: "{{ lang._('Application Control') }}", ssl: "{{ lang._('SSL inspection') }}",
                filefilter: "{{ lang._('File Filter') }}"
            },
            close: "{{ lang._('Close') }}",
            loading: "{{ lang._('Loading...') }}",
            loadFailed: "{{ lang._('The device details could not be loaded.') }}",
            identity: "{{ lang._('Identity') }}",
            hostNames: "{{ lang._('Host names') }}",
            mac: "{{ lang._('MAC address') }}",
            none: "{{ lang._('none') }}",
            reservation: "{{ lang._('Reservation') }}",
            lease: "{{ lang._('DHCPv4 lease') }}",
            lease6: "{{ lang._('DHCPv6 lease') }}",
            duid: "{{ lang._('DUID') }}",
            expires: "{{ lang._('expires %s') }}",
            fpOptions: "{{ lang._('Requested options (55)') }}",
            fpVendor: "{{ lang._('Vendor class (60)') }}",
            fpHostname: "{{ lang._('Host name sent (12 / 81)') }}",
            fpSeen: "{{ lang._('Fingerprint seen') }}",
            fp6: "{{ lang._('DHCPv6 fingerprint') }}",
            noFingerprint: "{{ lang._('No DHCP request seen since detection started (the client sends one when it renews).') }}",
            securityLookup: "{{ lang._('Security Diagnostics') }}",
            viewLogs: "{{ lang._('View logs') }}",
            currentSessions: "{{ lang._('Current sessions') }}",
            tabTraffic: "{{ lang._('Traffic (24 h)') }}",
            tabAddresses: "{{ lang._('Addresses (%s)') }}",
            tabDetection: "{{ lang._('Detection') }}",
            tabPolicies: "{{ lang._('Policies & objects') }}",
            tabSecurity: "{{ lang._('Security (%s)') }}",
            tabDns: "{{ lang._('DNS') }}",
            noLogDb: "{{ lang._('Log & Report is not collecting sessions (Log & Report > Settings).') }}",
            sent: "{{ lang._('Sent') }}",
            received: "{{ lang._('Received') }}",
            sessions: "{{ lang._('Sessions') }}",
            openSessions: "{{ lang._('Not closed (log)') }}",
            denied: "{{ lang._('Denied') }}",
            destinations: "{{ lang._('Destinations') }}",
            trafficChart: "{{ lang._('Traffic per hour') }}",
            topApps: "{{ lang._('Top applications / services') }}",
            topDestinations: "{{ lang._('Top destinations') }}",
            links: "{{ lang._('Outgoing interfaces / SD-WAN links') }}",
            noData: "{{ lang._('No sessions in the last 24 hours.') }}",
            family: "{{ lang._('Family') }}",
            kind: "{{ lang._('Assignment') }}",
            state: "{{ lang._('State') }}",
            previous: "{{ lang._('previous') }}",
            evidence: "{{ lang._('Evidence') }}",
            source: "{{ lang._('Source') }}",
            observation: "{{ lang._('Observation') }}",
            suggests: "{{ lang._('Suggests') }}",
            weight: "{{ lang._('Weight') }}",
            infoOnly: "{{ lang._('info') }}",
            value: "{{ lang._('Value') }}",
            count: "{{ lang._('Count') }}",
            rawObservations: "{{ lang._('Recorded observations (%s)') }}",
            lowConfidence: "{{ lang._('The observations are not conclusive enough for an OS guess yet.') }}",
            noEvidence: "{{ lang._('Nothing observed yet. Detection is passive: it learns from DHCP requests, announcements and connections of the device.') }}",
            detectionNote: "{{ lang._('Passive detection: nothing is sent to the device unless the optional SNMP probe is enabled in the detection settings. Combined from DHCP / DHCPv6 fingerprints, TCP SYN fingerprints, HTTP User-Agents and TLS fingerprints of the IPS logs, contacted domains, mDNS / NetBIOS / SSDP / LLDP / CDP and discovery announcements, controller traffic, SNMP answers and the MAC vendor.') }}",
            policyMatch: "{{ lang._('Policy match for its internet traffic (HTTPS, simulated)') }}",
            matchQuestion: "{{ lang._('%s → %s, TCP 443') }}",
            viaInterface: "{{ lang._('out via %s') }}",
            matchFailed: "{{ lang._('The policy match failed.') }}",
            implicitDeny: "{{ lang._('Implicit deny') }}",
            implicit: "{{ lang._('Implicit / stock rule') }}",
            matchDiffers: "{{ lang._('The simulated match differs from the policies this device actually used (below), e.g. when the policy goes to an SD-WAN zone. The log shows what really applied.') }}",
            openMatcher: "{{ lang._('Policy match for other destinations') }}",
            observedPolicies: "{{ lang._('Policies used (last 24 h)') }}",
            policy: "{{ lang._('Policy') }}",
            action: "{{ lang._('Action') }}",
            bytes: "{{ lang._('Bytes') }}",
            logs: "{{ lang._('Logs') }}",
            accept: "{{ lang._('Accept') }}",
            deny: "{{ lang._('Deny') }}",
            objectsTitle: "{{ lang._('Address objects containing the device') }}",
            matchedBy: "{{ lang._('Matched by') }}",
            usedBy: "{{ lang._('Used by') }}",
            ofReservation: "{{ lang._('of its reservation') }}",
            unused: "{{ lang._('not used') }}",
            disabled: "{{ lang._('disabled') }}",
            noObjects: "{{ lang._('No address object contains this device.') }}",
            reservationUsedBy: "{{ lang._('The reservation is used by') }}",
            eventsByEngine: "{{ lang._('Events by engine (last 24 h)') }}",
            viewEvents: "{{ lang._('View security log') }}",
            latestEvents: "{{ lang._('Latest events') }}",
            noEvents: "{{ lang._('No security events in the last 24 hours.') }}",
            time: "{{ lang._('Time') }}",
            engine: "{{ lang._('Engine') }}",
            event: "{{ lang._('Event') }}",
            destination: "{{ lang._('Destination') }}",
            topQueried: "{{ lang._('Top queried domains (%s queries)') }}",
            topBlocked: "{{ lang._('Top blocked domains') }}",
            noDns: "{{ lang._('No DNS queries recorded in the last 24 hours.') }}",
            noBlocked: "{{ lang._('Nothing blocked.') }}",
            lookUp: "{{ lang._('Look up in Security Diagnostics') }}",
            neighbour: "{{ lang._('Neighbour information') }}",
            neighbourLldp: "{{ lang._('LLDP neighbour') }}",
            neighbourCdp: "{{ lang._('CDP neighbour') }}",
            sysName: "{{ lang._('System name') }}",
            sysDescr: "{{ lang._('System description') }}",
            chassis: "{{ lang._('Chassis ID') }}",
            port: "{{ lang._('Its port') }}",
            vlan: "{{ lang._('Port VLAN') }}",
            capabilities: "{{ lang._('Capabilities') }}",
            capsLine: "{{ lang._('enabled: %s (supported: %s)') }}",
            capNames: ["{{ lang._('other') }}", "{{ lang._('repeater') }}", "{{ lang._('bridge') }}", "{{ lang._('WLAN access point') }}",
                "{{ lang._('router') }}", "{{ lang._('telephone') }}", "{{ lang._('DOCSIS') }}", "{{ lang._('station only') }}"],
            mgmtAddress: "{{ lang._('Management address') }}",
            medClass: "{{ lang._('LLDP-MED class') }}",
            medClasses: {1: "{{ lang._('endpoint class I') }}", 2: "{{ lang._('endpoint class II (media)') }}",
                3: "{{ lang._('endpoint class III (communication)') }}", 4: "{{ lang._('network connectivity') }}"},
            inventory: "{{ lang._('Inventory') }}",
            ourPort: "{{ lang._('Connected to our port') }}",
            discoveryOn: "{{ lang._('Discovery (UDP %s)') }}",
            snmpSystem: "{{ lang._('SNMP system') }}",
            snmpObject: "{{ lang._('SNMP object ID') }}",
            snmpSeen: "{{ lang._('SNMP probed') }}"
        };
        const decode = (o) => Object.keys(o).forEach((k) => { o[k] = typeof o[k] === 'string' ? OSPolicy.util.decodeEntities(o[k]) : (o[k] && typeof o[k] === 'object' ? (decode(o[k]), o[k]) : o[k]); });
        decode(t);
        OSPolicy.PolicyNet.initAssets('#pn-assets', t);
    });
</script>

<div class="pn-page pn-mon">
    <div class="tab-content content-box ospl-page">
        <div id="pn-assets"></div>
    </div>
</div>
