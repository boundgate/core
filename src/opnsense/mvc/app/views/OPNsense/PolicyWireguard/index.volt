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
 # VPN: WireGuard. Tabs Peers / Interfaces (monitor: Dashboard > WireGuard Monitor), full page editors (#new-peer, #new-device, #edit-peer=<uuid>,
 # #new, #edit=<uuid>), logic in js/policy_wireguard/wireguard.js. QR codes: stock qrcode.js (generate, MIT),
 # bundled jsQR 1.4.0 (decode, Apache-2.0, js/policy_wireguard/jsQR.LICENSE).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_wireguard.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_wireguard/jsQR.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_wireguard/wireguard.js') }}"></script>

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
        OSPolicy.Wireguard.init({
            peer: "{{ lang._('Peer') }}", user: "{{ lang._('User') }}", type: "{{ lang._('Type') }}",
            tunnelAddress: "{{ lang._('Tunnel Address') }}", networks: "{{ lang._('Networks') }}", status: "{{ lang._('Status') }}",
            lastHandshake: "{{ lang._('Last Handshake') }}", endpoint: "{{ lang._('Endpoint') }}", received: "{{ lang._('Received') }}",
            sent: "{{ lang._('Sent') }}", comments: "{{ lang._('Comments') }}", name: "{{ lang._('Name') }}",
            interfaceBinding: "{{ lang._('Interface Binding') }}", listenPort: "{{ lang._('Listen Port') }}", peers: "{{ lang._('Peers') }}",
            publicKey: "{{ lang._('Public Key') }}", ref: "{{ lang._('Ref.') }}", device: "{{ lang._('Remote access device') }}",
            site: "{{ lang._('Site to site') }}", up: "{{ lang._('Up') }}", down: "{{ lang._('Down') }}", idle: "{{ lang._('Idle') }}",
            never: "{{ lang._('No handshake yet') }}", disabled: "{{ lang._('Disabled') }}", suspended: "{{ lang._('Suspended') }}",
            enabled: "{{ lang._('Enabled') }}", addDevice: "{{ lang._('Add device') }}", import: "{{ lang._('Import') }}",
            pair: "{{ lang._('Pair a firewall') }}", showQr: "{{ lang._('Show QR') }}", refresh: "{{ lang._('Refresh') }}",
            byInterface: "{{ lang._('By Interface') }}", flat: "{{ lang._('List') }}", emptyPeers: "{{ lang._('No WireGuard peers.') }}",
            emptyIfs: "{{ lang._('No WireGuard interfaces.') }}", createNew: "{{ lang._('Create New') }}",
            bringUp: "{{ lang._('Bring Up') }}", bringDown: "{{ lang._('Bring Down') }}", actionFailed: "{{ lang._('The action failed.') }}",
            inUse: "{{ lang._('The interface is still used: remove the references first.') }}",
            stored: "{{ lang._('Stored on this firewall') }}", notStored: "{{ lang._('Not stored (the device keeps it)') }}",
            deviceConfig: "{{ lang._('Device configuration') }}", download: "{{ lang._('Download') }}",
            showText: "{{ lang._('Show text') }}", hideText: "{{ lang._('Hide text') }}",
            close: "{{ lang._('Close') }}", save: "{{ lang._('Save') }}", cancel: "{{ lang._('Cancel') }}"
        });
    });
</script>

<ul class="ospl-pagetabs" id="wg_tabs" aria-label="{{ lang._('WireGuard') }}">
    <li class="active"><a href="#peers" data-wg-tab="peers">{{ lang._('Peers') }}</a></li>
    <li><a href="#interfaces" data-wg-tab="interfaces">{{ lang._('Interfaces') }}</a></li>
</ul>

<div class="content-box ospl-page" id="wg_page">
    <div id="wg_peers"></div>
    <div id="wg_ifs" hidden></div>
    <div id="wg_editor"></div>
</div>
