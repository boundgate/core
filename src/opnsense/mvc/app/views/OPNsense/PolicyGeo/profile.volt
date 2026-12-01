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
 # Security Profiles > Geo Blocking: profiles (list + full page editor).
 # Routes: #new, #edit=<uuid>, #clone=<uuid>
 #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<!-- country picker and flags (shared with the geography addresses) -->
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_address.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_geo.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_country.js') }}"></script>
{{ partial('OPNsense/Policy/autoapply_assets') }}
<script src="{{ asset.url('/ui/js/policy_geo.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            save: "{{ lang._('Save') }}",
            saving: "{{ lang._('Saving...') }}",
            cancel: "{{ lang._('Cancel') }}",
            close: "{{ lang._('Close') }}",
            loading: "{{ lang._('Loading...') }}",
            required: "{{ lang._('required') }}",
            validationFailed: "{{ lang._('Please correct the highlighted fields.') }}",
            saveFailed: "{{ lang._('The changes could not be saved.') }}",
            loadFailed: "{{ lang._('The item could not be loaded.') }}",
            createNew: "{{ lang._('Create New') }}",
            edit: "{{ lang._('Edit') }}",
            clone: "{{ lang._('Clone') }}",
            delete: "{{ lang._('Delete') }}",
            search: "{{ lang._('Search') }}",
            columns: "{{ lang._('Columns') }}",
            exportCsv: "{{ lang._('Export CSV') }}",
            enable: "{{ lang._('Enable') }}",
            disable: "{{ lang._('Disable') }}",
            filterBy: "{{ lang._('Filter by “%s”') }}",
            clearFilter: "{{ lang._('Clear filter') }}",
            unapplied: "{{ lang._('Unapplied changes') }}",
            unappliedHelp: "{{ lang._('Saved changes are not active until they are applied.') }}",
            apply: "{{ lang._('Apply') }}",
            applying: "{{ lang._('Applying...') }}",
            applyFailed: "{{ lang._('Applying the changes failed.') }}",
            deleteTitle: "{{ lang._('Delete') }}",
            deleteMessage: "{{ lang._('Delete the following %s item(s)?') }}",
            disabledItem: "{{ lang._('Disabled') }}",
            noItems: "{{ lang._('Nothing here yet.') }}",
            noMatches: "{{ lang._('No matching entries.') }}",
            all: "{{ lang._('all') }}",
            resetColumns: "{{ lang._('Reset columns') }}",
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any firewall policy.') }}",
            refCount: "{{ lang._('Used by %s policy(ies), click for details') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            countrySearch: "{{ lang._('Search') }}",
            countryPlaceholder: "{{ lang._('Select a country/region') }}",
            countryAdd: "{{ lang._('Add another country/region') }}",
            countryAll: "{{ lang._('Select all of %s (%s)') }}",
            countryNone: "{{ lang._('No matching countries') }}"
        });

        PolicyGeo.init({
            formProfile: {{ formProfile|json_encode }},
            tr: {
                name: "{{ lang._('Name') }}",
                comments: "{{ lang._('Comments') }}",
                ref: "{{ lang._('Ref.') }}",
                mode: "{{ lang._('Mode') }}",
                countries: "{{ lang._('Countries/Regions') }}",
                check: "{{ lang._('Check') }}",
                dirSource: "{{ lang._('Source') }}",
                dirDestination: "{{ lang._('Destination') }}",
                dirBoth: "{{ lang._('Source and destination') }}",
                entries: "{{ lang._('Entries') }}",
                ofLimit: "{{ lang._('Table-entries limit: %l') }}",
                more: "{{ lang._('+%n more') }}",
                on: "{{ lang._('On') }}",
                off: "{{ lang._('Off') }}",
                blockList: "{{ lang._('Block-list') }}",
                allowList: "{{ lang._('Allow-list') }}",
                emptyProfiles: "{{ lang._('No Geo Blocking profiles yet.') }}",
                createProfile: "{{ lang._('Create New Profile') }}",
                noDatabase: "{{ lang._('No GeoIP database is loaded, country tables stay empty: Block-lists block nothing and Allow-lists are not applied.') }}",
                databaseLink: "{{ lang._('GeoIP Database') }}",
                titleNew: "{{ lang._('New Geo Blocking Profile') }}",
                titleEdit: "{{ lang._('Edit Geo Blocking Profile') }}",
                titleClone: "{{ lang._('Clone Geo Blocking Profile') }}",
                sectionCountries: "{{ lang._('Countries/Regions') }}",
                sectionExceptions: "{{ lang._('Exceptions') }}",
                exceptionsHelp: "{{ lang._('Never blocked by this profile, in firewall and Local-In policies and on this firewall. Private addresses are never blocked.') }}",
                sectionOptions: "{{ lang._('Options') }}",
                aboutText: "{{ lang._('A Geo Blocking profile acts in front of each policy that uses it: its traffic from or to a blocked country is dropped, the rest is decided by the policy as usual. Blocked connections are listed in Log & Report and on the Security dashboard.') }}",
                vpnText: "{{ lang._('Traffic to this firewall, e.g. VPN clients connecting (IKE, ESP, OpenVPN, WireGuard), administrative access: select this profile under Policy & Objects > Local-In Policy (settings or a Local-In policy). The traffic inside a tunnel is filtered by the firewall policies of the tunnel interface that use this profile.') }}",
                unknownText: "{{ lang._('Addresses without a GeoIP entry pass a Block-list and are blocked by an Allow-list. Connections that are already open are not cut.') }}",
                linkPolicies: "{{ lang._('Firewall Policy') }}",
                linkAddresses: "{{ lang._('Addresses (Geography)') }}",
                linkLocalIn: "{{ lang._('Local-In Policy (Geo Blocking of traffic to this firewall)') }}"
            }
        });
    });
</script>

<div class="content-box ospl-page" id="pgeo_page">
    <div id="pgeo_lists">
        <div id="pgeo_db" class="pgeo-notice" hidden></div>
        <div id="pgeo_notice"></div>
        <div id="pgeo_profile_list"></div>
    </div>
    <div id="pgeo_editor"></div>
</div>
