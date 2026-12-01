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
 # WiFi Controller: list of the WiFi assets (shared by SSIDs, AP Profiles, Managed APs and Dashboard > WiFi Clients)
 #}
{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_wifi.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_wifi/wifi.js') }}"></script>
<script>
    OSPolicy.setI18n({
        moreInfo: "{{ lang._('More information') }}", settingsTab: "{{ lang._('Settings') }}", infoTab: "{{ lang._('Info') }}",
        search: "{{ lang._('Search') }}", noMatches: "{{ lang._('No matching entries') }}", groupCount: "%s",
        additionalInfo: "{{ lang._('Additional Information') }}", apiPreview: "{{ lang._('API Preview') }}",
        apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}", copy: "{{ lang._('Copy') }}",
        copied: "{{ lang._('Copied') }}", related: "{{ lang._('Related pages') }}", unsaved: "{{ lang._('Unsaved changes') }}",
        discardTitle: "{{ lang._('Discard changes?') }}",
        discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
        discard: "{{ lang._('Discard') }}", keepEditing: "{{ lang._('Keep editing') }}",
        showAdvanced: "{{ lang._('Show advanced options') }}", hideAdvanced: "{{ lang._('Hide advanced options') }}",
        shortcuts: "{{ lang._('Enter saves, Esc cancels') }}", ref: "{{ lang._('Ref.') }}", exportJson: "{{ lang._('Export JSON') }}"
    });
    OSPolicy.Wifi.setI18n({
        profile: "{{ lang._('AP profile') }}", auto: "{{ lang._('Auto') }}", manual: "{{ lang._('Manual') }}",
        specify: "{{ lang._('Specify') }}", dbm: "{{ lang._('dBm') }}",
        anyChannel: "{{ lang._('No channel selected: the access point may use every channel allowed in the country.') }}",
        autoHelp: "{{ lang._('The automatic selection only uses the selected channels.') }}",
        online: "{{ lang._('Online') }}", offline: "{{ lang._('Offline') }}", unknown: "{{ lang._('Unknown') }}",
        disabled: "{{ lang._('Not managed') }}", radioOff: "{{ lang._('Off') }}", clients: "{{ lang._('%s clients') }}",
        client: "{{ lang._('1 client') }}", channel: "{{ lang._('ch %s') }}",
        selectAll: "{{ lang._('All') }}", clear: "{{ lang._('Clear') }}", presets: "{{ lang._('Presets') }}", nonOverlapping: "{{ lang._('Three channels (1, 6, 11)') }}",
        fourChannels: "{{ lang._('Four channels (1, 5, 9, 13)') }}", noDfs: "{{ lang._('Without DFS') }}", psc: "{{ lang._('Preferred scanning channels') }}",
        dfsTitle: "{{ lang._('DFS: radar detection, the access point listens for a minute before using the channel') }}",
        indoorTitle: "{{ lang._('indoor only') }}", notAllowed: "{{ lang._('Not allowed in this country, click to remove') }}",
        notAllowedList: "{{ lang._('Not allowed in this country: %s. Remove them or choose another country.') }}",
        modeAuto: "{{ lang._('No channel selected: each access point picks one when it starts.') }}",
        modeFixed: "{{ lang._('One channel: every access point of the profile uses channel %s.') }}",
        modePlanned: "{{ lang._('%s channels: the channel planning gives neighbouring access points different channels from this list.') }}",
        planned: "{{ lang._('Assigned by channel planning') }}"
    });
</script>
