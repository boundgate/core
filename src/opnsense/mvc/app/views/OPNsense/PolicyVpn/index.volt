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
 # VPN: IPsec Tunnels. List and full page editor (#new, #edit=<uuid>, #clone=<uuid>), logic in js/policy_vpn/tunnels.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_vpn.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_vpn/tunnels.js') }}"></script>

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
            createNew: "{{ lang._('Create New') }}"
        });
        OSPolicy.VpnTunnels.init({
            tunnel: "{{ lang._('Tunnel') }}", interfaceBinding: "{{ lang._('Interface Binding') }}", status: "{{ lang._('Status') }}",
            ref: "{{ lang._('Ref.') }}", comments: "{{ lang._('Comments') }}", tunnelInterface: "{{ lang._('Tunnel Interface') }}",
            up: "{{ lang._('Up') }}", down: "{{ lang._('Down') }}", partial: "{{ lang._('Partially up') }}", ikeOnly: "{{ lang._('Phase 1 up') }}",
            enabled: "{{ lang._('Enabled') }}", disabled: "{{ lang._('Disabled') }}", enable: "{{ lang._('Enable') }}", disable: "{{ lang._('Disable') }}",
            bringUp: "{{ lang._('Bring Up') }}", bringDown: "{{ lang._('Bring Down') }}",
            bringingUp: "{{ lang._('Bringing up %s ...') }}", bringingDown: "{{ lang._('Bringing down %s ...') }}",
            actionFailed: "{{ lang._('The action failed.') }}", peer: "{{ lang._('Peer') }}",
            custom: "{{ lang._('Custom') }}", siteToSite: "{{ lang._('Site to Site') }}", byType: "{{ lang._('By Type') }}", flat: "{{ lang._('List') }}",
            inUse: "{{ lang._('The tunnel interface is still used: remove the references first.') }}",
            refresh: "{{ lang._('Refresh') }}", empty: "{{ lang._('No IPsec tunnels.') }}", createNew: "{{ lang._('Create New') }}",
            newTitle: "{{ lang._('New VPN Tunnel') }}", editTitle: "{{ lang._('Edit VPN Tunnel') }}", cloneTitle: "{{ lang._('Clone VPN Tunnel') }}",
            name: "{{ lang._('Name') }}", nameHelp: "{{ lang._('Up to 15 characters, also the name of the tunnel interface.') }}",
            network: "{{ lang._('Network') }}", ipVersion: "{{ lang._('IP Version') }}", remoteGateway: "{{ lang._('Remote Gateway') }}",
            ipAddress: "{{ lang._('IP Address') }}", dynamicDns: "{{ lang._('Dynamic DNS') }}", interface: "{{ lang._('Interface') }}",
            interfaceHelp: "{{ lang._('Outgoing interface: IKE and ESP to the remote gateway leave and arrive here. The tunnel interface is shown below it in Network > Interfaces.') }}",
            localGateway: "{{ lang._('Local Gateway') }}", localAddress: "{{ lang._('Local Address') }}", natTraversal: "{{ lang._('NAT Traversal') }}",
            dpd: "{{ lang._('Dead Peer Detection') }}", dpdRetryCount: "{{ lang._('DPD Retry Count') }}", dpdRetryInterval: "{{ lang._('DPD Retry Interval (s)') }}",
            addRoute: "{{ lang._('Add Route') }}",
            addRouteHelp: "{{ lang._('While a phase 2 selector is up, its remote address (not 0.0.0.0/0) is routed into the tunnel interface.') }}",
            fragmentation: "{{ lang._('IKE Fragmentation') }}", authentication: "{{ lang._('Authentication') }}", method: "{{ lang._('Method') }}",
            psk: "{{ lang._('Pre-shared Key') }}", pskHelp: "{{ lang._('Never shown again after saving; leave empty to keep the stored key.') }}",
            pskStored: "{{ lang._('(stored, unchanged)') }}", certificate: "{{ lang._('Certificate') }}", peerCa: "{{ lang._('Peer Certificate CA') }}",
            mode: "{{ lang._('Mode') }}", peerId: "{{ lang._('Accepted Peer ID') }}", any: "{{ lang._('Any') }}",
            peerIdHelp: "{{ lang._('IKE identity the peer must present (IP address, name, user@name or key ID). Empty: any.') }}",
            p1: "{{ lang._('Phase 1 Proposal') }}", encAuth: "{{ lang._('Encryption - Authentication') }}", encryption: "{{ lang._('Encryption') }}",
            recommended: "{{ lang._('Recommended: AES256 - SHA256, DH group 20') }}", dhGroups: "{{ lang._('Diffie-Hellman Groups') }}",
            keyLifetime: "{{ lang._('Key Lifetime') }}", localId: "{{ lang._('Local ID') }}", auto: "{{ lang._('Auto (interface address)') }}",
            rekey: "{{ lang._('Rekey') }}", reauth: "{{ lang._('Reauthenticate') }}", addProposal: "{{ lang._('Add proposal') }}",
            remove: "{{ lang._('Remove') }}", p2: "{{ lang._('Phase 2 Selectors') }}", localAddressSel: "{{ lang._('Local Address') }}",
            remoteAddress: "{{ lang._('Remote Address') }}", advanced: "{{ lang._('Advanced') }}", p2Proposal: "{{ lang._('Phase 2 Proposal') }}",
            replay: "{{ lang._('Enable replay detection') }}", pfs: "{{ lang._('Enable perfect forward secrecy (PFS)') }}",
            protocol: "{{ lang._('Protocol') }}", all: "{{ lang._('All') }}", localPort: "{{ lang._('Local Port') }}", remotePort: "{{ lang._('Remote Port') }}",
            autoNegotiate: "{{ lang._('Auto-negotiate') }}", keepalive: "{{ lang._('Autokey Keep Alive') }}",
            seconds: "{{ lang._('Seconds') }}", kilobytes: "{{ lang._('Kilobytes') }}", both: "{{ lang._('Both') }}", secondsUnit: "{{ lang._('second(s)') }}",
            edit: "{{ lang._('Edit') }}", delete: "{{ lang._('Delete') }}", select: "{{ lang._('Select...') }}",
            routeBased: "{{ lang._('Route-based tunnel') }}",
            routeBasedHelp: "{{ lang._('The tunnel gets its own interface (shown under its outgoing interface in Network > Interfaces). Allow traffic with firewall policies to or from that interface and route the remote networks to it with static routes. Its IP and Remote IP are set in the interface editor.') }}",
            interfaces: "{{ lang._('Interfaces') }}", staticRoutes: "{{ lang._('Static Routes') }}", firewallPolicy: "{{ lang._('Firewall Policy') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="vpn_page">
    <div id="vpn_list"></div>
    <div id="vpn_editor"></div>
</div>
