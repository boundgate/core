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
 # System > SNMP (reference firewall layout): system information and the agent switch, SNMP events, SNMP v1/v2c
 # communities and SNMPv3 users (model OPNsense.PolicySnmp; agent: net-snmp of os-net-snmp). One URL for the page
 # and the full page editors (#new-community, #edit-community=<uuid>, #new-user, #edit-user=<uuid>, #clone-...).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_snmp.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_snmp/snmp.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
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
            notFound: "{{ lang._('The requested entry does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            addEntry: "{{ lang._('Add') }}",
            remove: "{{ lang._('Remove') }}"
        });
        OSPolicy.Snmp.start({
            title: "{{ lang._('SNMP') }}",
            sysInfo: "{{ lang._('System Information') }}",
            agent: "{{ lang._('SNMP Agent') }}",
            description: "{{ lang._('Description') }}",
            location: "{{ lang._('Location') }}",
            contact: "{{ lang._('Contact Info') }}",
            events: "{{ lang._('SNMP Events') }}",
            eventsHelp: "{{ lang._('Notifications go to every trap host of the enabled communities and SNMPv3 users. The agent itself checks the values every minute (log space: every 5 minutes); coldStart and shutdown notifications are always sent.') }}",
            evCpu: "{{ lang._('CPU usage too high') }}",
            evMem: "{{ lang._('Available memory is low') }}",
            evLog: "{{ lang._('Available log space is low') }}",
            evIf: "{{ lang._('Interface link up / down') }}",
            evAuth: "{{ lang._('Authentication failure (wrong community)') }}",
            cpuThreshold: "{{ lang._('CPU usage threshold (%)') }}",
            memThreshold: "{{ lang._('Memory usage threshold (%)') }}",
            logThreshold: "{{ lang._('Log disk usage threshold (%)') }}",
            v12: "{{ lang._('SNMP v1/v2c') }}",
            v3: "{{ lang._('SNMP v3') }}",
            name: "{{ lang._('Name') }}",
            communityName: "{{ lang._('Community Name') }}",
            userName: "{{ lang._('User Name') }}",
            enabled: "{{ lang._('Enabled') }}",
            status: "{{ lang._('Status') }}",
            statusOn: "{{ lang._('Enabled') }}",
            statusOff: "{{ lang._('Disabled') }}",
            queries: "{{ lang._('Queries') }}",
            traps: "{{ lang._('Traps') }}",
            hosts: "{{ lang._('Hosts') }}",
            hosts6: "{{ lang._('IPv6 Hosts') }}",
            securityLevel: "{{ lang._('Security Level') }}",
            hostType: "{{ lang._('Host Type') }}",
            ipAddress: "{{ lang._('IP Address') }}",
            ipv6Address: "{{ lang._('IPv6 Address') }}",
            typeAny: "{{ lang._('Accept queries and send traps') }}",
            typeQuery: "{{ lang._('Accept queries only') }}",
            typeTrap: "{{ lang._('Send traps only') }}",
            addHost: "{{ lang._('Add host') }}",
            hostsHelp: "{{ lang._('One host or network per row (e.g. 192.0.2.0/24, 0.0.0.0/0 for any). Queries are accepted from the networks, traps are sent to single addresses only. The interface also needs SNMP in its administrative access (Network > Interfaces).') }}",
            hosts6Help: "{{ lang._('One IPv6 host or network per row (e.g. 2001:db8::/64). Traps are sent to single addresses only.') }}",
            hostHint: "192.0.2.0/24",
            host6Hint: "2001:db8::/64",
            notifyHosts: "{{ lang._('Notification hosts') }}",
            notifyHostsHelp: "{{ lang._('Managers that receive the SNMPv3 traps, one address per row.') }}",
            v1Enabled: "{{ lang._('v1 Enabled') }}",
            v2cEnabled: "{{ lang._('v2c Enabled') }}",
            port: "{{ lang._('Port') }}",
            queryPortLabel: "{{ lang._('Query Port (UDP)') }}",
            queryPortHelp: "{{ lang._('Port the agent answers SNMP v1, v2c and v3 queries on, default 161. One port for all communities and users: the agent can not tie a community or user to a port. The administrative access SNMP of the interfaces and the service ADMIN-SNMP follow it.') }}",
            queryPortUdp: "{{ lang._('(UDP, all versions):') }}",
            queryPortWhere: "{{ lang._('set in the agent settings') }}",
            access: "{{ lang._('Access') }}",
            readOnly: "{{ lang._('Read only') }}",
            accessHelp: "{{ lang._('SNMP gives monitoring access only: managers can read information, settings can not be changed through SNMP.') }}",
            readable: "{{ lang._('Readable information') }}",
            readableHelp: "{{ lang._('Everything: managers can read all information the agent provides. Selected: only the areas chosen below. LLDP neighbours (LLDP-MIB) are included when LLDP is enabled.') }}",
            readAll: "{{ lang._('Everything') }}",
            readSelected: "{{ lang._('Selected') }}",
            readNothing: "{{ lang._('Nothing (no area selected)') }}",
            areas: "{{ lang._('Areas') }}",
            area_system: "{{ lang._('System information') }}",
            area_system_desc: "{{ lang._('Name, description, uptime, contact and location of the firewall.') }}",
            area_interfaces: "{{ lang._('Interfaces and traffic') }}",
            area_interfaces_desc: "{{ lang._('Interface names, link status, speed, traffic and error counters.') }}",
            area_ip: "{{ lang._('IP addresses and routing') }}",
            area_ip_desc: "{{ lang._('IPv4 and IPv6 addresses, routing table, ARP / neighbor entries and IP statistics.') }}",
            area_protocols: "{{ lang._('TCP, UDP and ICMP statistics') }}",
            area_protocols_desc: "{{ lang._('Protocol counters, open TCP connections and UDP listeners of the firewall itself.') }}",
            area_resources: "{{ lang._('Resources: CPU, memory, disks') }}",
            area_resources_desc: "{{ lang._('CPU load and usage, memory and swap, disk space and disk I/O, system load averages.') }}",
            area_software: "{{ lang._('Processes and installed software') }}",
            area_software_desc: "{{ lang._('Running processes with their CPU and memory use, installed packages.') }}",
            remotePort: "{{ lang._('Remote Port') }}",
            noAuth: "{{ lang._('No Authentication') }}",
            auth: "{{ lang._('Authentication') }}",
            authPriv: "{{ lang._('Authentication and Private') }}",
            authAlgo: "{{ lang._('Authentication Algorithm') }}",
            authPass: "{{ lang._('Authentication Password') }}",
            privAlgo: "{{ lang._('Encryption Algorithm') }}",
            privPass: "{{ lang._('Encryption Password') }}",
            passHint: "{{ lang._('8 to 64 characters') }}",
            passStored: "{{ lang._('Stored, leave empty to keep') }}",
            emptyCommunities: "{{ lang._('No SNMP communities yet.') }}",
            createCommunity: "{{ lang._('Create New Community') }}",
            emptyUsers: "{{ lang._('No SNMPv3 users yet.') }}",
            createUser: "{{ lang._('Create New User') }}",
            newCommunity: "{{ lang._('New SNMP Community') }}",
            editCommunity: "{{ lang._('Edit SNMP Community') }}",
            cloneCommunity: "{{ lang._('Clone SNMP Community') }}",
            newUser: "{{ lang._('New SNMP User') }}",
            editUser: "{{ lang._('Edit SNMP User') }}",
            cloneUser: "{{ lang._('Clone SNMP User') }}",
            notInstalled: "{{ lang._('The SNMP agent (package os-net-snmp) is not installed. Install it in System > Firmware & Updates.') }}",
            running: "{{ lang._('Agent running') }}",
            stopped: "{{ lang._('Agent stopped') }}",
            accessTitle: "{{ lang._('Access') }}",
            accessText: "{{ lang._('The agent answers on its query port (UDP) of the interfaces with SNMP in their administrative access (IPv4 and IPv6 separately), and only to the hosts of a community. SNMPv3 users are accepted from any host those interfaces admit. Local-In policies can restrict it with the service ADMIN-SNMP, which follows the query port.') }}",
            gapsText: "{{ lang._('Not available on this firewall: HA, VPN tunnel, IPS, antivirus, BGP/OSPF and configuration change notifications, per community event selection, query ports per community or user, trap source ports and SNMP write access.') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            localIn: "{{ lang._('Local-In Policy') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="snmp_page"></div>
