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
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_setup.css') }}">
<script src="{{ asset.url('/ui/js/policy_setup/wizard.js') }}"></script>
<script>
    $(function () {
        PolicySetupWizard('#setup-wizard', {
            progress: "{{ lang._('Progress') }}",
            stepSystem: "{{ lang._('System') }}",
            stepAdmin: "{{ lang._('Administrator') }}",
            stepWan: "{{ lang._('WAN') }}",
            stepLan: "{{ lang._('LAN') }}",
            stepServices: "{{ lang._('DNS & Time') }}",
            stepReview: "{{ lang._('Review') }}",
            introSystem: "{{ lang._('Name this firewall and set its time zone.') }}",
            introAdmin: "{{ lang._('Set the password of the administrator account root. Leave it empty to keep the current password.') }}",
            introWan: "{{ lang._('How the firewall connects to your internet provider.') }}",
            introLan: "{{ lang._('The address of the firewall in your internal network and the addresses it hands out to devices there.') }}",
            introServices: "{{ lang._('Where the firewall resolves names and gets its time from.') }}",
            introReview: "{{ lang._('These settings change. Nothing else is touched.') }}",
            hostname: "{{ lang._('Host name') }}",
            hostnameHelp: "{{ lang._('Letters, digits and hyphens, e.g. fw-office.') }}",
            domain: "{{ lang._('Domain') }}",
            domainHelp: "{{ lang._('Optional, e.g. example.com. Empty uses internal.') }}",
            timezone: "{{ lang._('Time zone') }}",
            defaultPassword: "{{ lang._('The administrator still uses the factory default password. Set a new one now.') }}",
            newPassword: "{{ lang._('New password') }}",
            confirmPassword: "{{ lang._('Confirm password') }}",
            passwordHelp: "{{ lang._('Used to sign in to this page and over SSH as root.') }}",
            noMatch: "{{ lang._('The passwords do not match.') }}",
            addressingMode: "{{ lang._('Addressing mode') }}",
            manual: "{{ lang._('Manual') }}",
            none: "{{ lang._('None') }}",
            keepCurrent: "{{ lang._('Keep current') }}",
            routedPrefix: "{{ lang._('Host in a routed prefix') }}",
            dhcpClient: "{{ lang._('DHCP') }}",
            v6Track: "{{ lang._('Delegated from WAN') }}",
            ipNetmask: "{{ lang._('IP/Netmask') }}",
            ipPrefix: "{{ lang._('IPv6 address/prefix') }}",
            defaultGateway: "{{ lang._('Default gateway') }}",
            gatewayHelp: "{{ lang._('The router of your internet provider. The default route uses it.') }}",
            username: "{{ lang._('User name') }}",
            password: "{{ lang._('Password') }}",
            storedKeep: "{{ lang._('Stored, leave empty to keep') }}",
            requestPrefix: "{{ lang._('Request prefix for LAN') }}",
            requestPrefixHelp: "{{ lang._('Prefix length to request from the provider (prefix delegation), so LAN gets its own IPv6 network.') }}",
            noPrefix: "{{ lang._('Do not request a prefix') }}",
            lanAddressHelp: "{{ lang._('Devices in your network use this address as gateway and DNS server.') }}",
            dhcpServer: "{{ lang._('DHCP server') }}",
            rangeStart: "{{ lang._('First address') }}",
            rangeEnd: "{{ lang._('Last address') }}",
            dhcpNote: "{{ lang._('Clients get this firewall as default gateway and DNS server. More options: Network > Interfaces, LAN, DHCP Server.') }}",
            v6Clients: "{{ lang._('IPv6 for clients') }}",
            v6ClientsHelp: "{{ lang._('SLAAC: devices choose their own address. DHCPv6: addresses from the range below.') }}",
            off: "{{ lang._('Off') }}",
            on: "{{ lang._('On') }}",
            slaacDns: "{{ lang._('SLAAC + DNS') }}",
            dhcp6Managed: "{{ lang._('DHCPv6') }}",
            dnsServers: "{{ lang._('DNS servers') }}",
            dnsHelp: "{{ lang._('Recursive resolver: the firewall asks the root servers itself. Provider: the servers your provider hands out. Specify: your own list.') }}",
            dnsResolver: "{{ lang._('Recursive resolver') }}",
            dnsIsp: "{{ lang._('From provider') }}",
            specify: "{{ lang._('Specify') }}",
            servers: "{{ lang._('Servers') }}",
            ntpServers: "{{ lang._('NTP servers') }}",
            ntpHelp: "{{ lang._('Time servers the firewall synchronizes its clock with.') }}",
            ntpDefault: "{{ lang._('Default (pool.ntp.org)') }}",
            invalidHost: "{{ lang._('Enter a host name or IP address.') }}",
            setting: "{{ lang._('Setting') }}",
            newValue: "{{ lang._('New value') }}",
            noChanges: "{{ lang._('Nothing changes. Finish to go to the dashboard.') }}",
            lanMoves: "{{ lang._('You are connected through the LAN address. After Finish the firewall moves to %s: reconnect your device to the new network (renew its DHCP lease) and sign in there.') }}",
            skipWizard: "{{ lang._('Skip setup') }}",
            skipStep: "{{ lang._('Skip this step') }}",
            back: "{{ lang._('Back') }}",
            next: "{{ lang._('Next') }}",
            finish: "{{ lang._('Finish') }}",
            fixErrors: "{{ lang._('Please correct the highlighted fields.') }}",
            saveFailed: "{{ lang._('The settings could not be saved.') }}",
            loadFailed: "{{ lang._('The current settings could not be loaded.') }}",
            doneTitle: "{{ lang._('Setup complete') }}",
            doneText: "{{ lang._('The settings are active. Opening the dashboard...') }}",
            applyingNetwork: "{{ lang._('Applying the network settings...') }}",
            networkFailed: "{{ lang._('The network settings could not be applied completely:') }}",
            lanMovedText: "{{ lang._('The LAN address changes in a few seconds. Reconnect your device to the new network, then continue at') }}",
            toDashboard: "{{ lang._('Go to the dashboard') }}"
        }, {firstBoot: '{{ firstBoot }}' === '1'});
    });
</script>

<div class="content-box osu-page">
    <div id="setup-wizard" class="osu-wizard"></div>
</div>
