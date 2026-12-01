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

{# Application Control: shared assets and translations of profiles.volt and signatures.volt #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_categories.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_appcontrol.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_categories.js') }}"></script>
{{ partial('OPNsense/Policy/autoapply_assets') }}
<script src="{{ asset.url('/ui/js/policy_appcontrol.js') }}"></script>

<script>
    const PAPP_TR = {
        name: "{{ lang._('Name') }}",
        comments: "{{ lang._('Comments') }}",
        ref: "{{ lang._('Ref.') }}",
        policy: "{{ lang._('Firewall policy') }}",
        status: "{{ lang._('Status') }}",
        options: "{{ lang._('Options') }}",
        categories: "{{ lang._('Categories') }}",
        category: "{{ lang._('Category') }}",
        action: "{{ lang._('Action') }}",
        application: "{{ lang._('Application') }}",
        applications: "{{ lang._('Applications') }}",
        technology: "{{ lang._('Technology') }}",
        behavior: "{{ lang._('Behavior') }}",
        popularity: "{{ lang._('Popularity') }}",
        popularityN: "{{ lang._('Popularity %n of 5') }}",
        risk: "{{ lang._('Risk') }}",
        vendor: "{{ lang._('Vendor') }}",
        details: "{{ lang._('Details') }}",
        override: "{{ lang._('Override') }}",
        total: "{{ lang._('Total') }}",
        allow: "{{ lang._('Allow') }}",
        monitor: "{{ lang._('Monitor') }}",
        block: "{{ lang._('Block') }}",
        reset: "{{ lang._('Reset') }}",
        risks: {1: "{{ lang._('Low') }}", 2: "{{ lang._('Medium') }}", 3: "{{ lang._('Elevated') }}", 4: "{{ lang._('High') }}", 5: "{{ lang._('Critical') }}"},
        states: {running: "{{ lang._('Running') }}", starting: "{{ lang._('Starting') }}", stopped: "{{ lang._('Stopped') }}",
                 failed: "{{ lang._('Failed') }}", memory: "{{ lang._('Not enough memory') }}"},
        port: "{{ lang._('port %p') }}",
        notInUse: "{{ lang._('Not in use') }}",
        allCategories: "{{ lang._('All Categories') }}",
        setAll: "{{ lang._('Set the action of all categories') }}",
        searchCategories: "{{ lang._('Search categories') }}",
        searchApps: "{{ lang._('Search applications, vendors or server names') }}",
        viewSignatures: "{{ lang._('View Application Signatures') }}",
        addApplications: "{{ lang._('Add Signatures') }}",
        addSelected: "{{ lang._('Use Selected Signatures') }}",
        appsFound: "{{ lang._('%n applications, %s selected') }}",
        nApps: "{{ lang._('%n applications') }}",
        unknownApp: "{{ lang._('(not in the catalogue)') }}",
        noOverrides: "{{ lang._('No application overrides.') }}",
        addFilter: "{{ lang._('Add Filter') }}",
        newFilter: "{{ lang._('New Filter Override') }}",
        editFilter: "{{ lang._('Edit Filter Override') }}",
        noFilters: "{{ lang._('No filter overrides.') }}",
        filterMatches: "{{ lang._('Matches %n applications of the catalogue.') }}",
        filterEmpty: "{{ lang._('Select at least one risk, popularity, technology, behavior or vendor.') }}",
        nCategoriesAction: "{{ lang._('%a: %n categories') }}",
        nOverrides: "{{ lang._('%n application overrides') }}",
        nFilters: "{{ lang._('%n filter overrides') }}",
        allAllowed: "{{ lang._('All applications allowed') }}",
        quicBlocked: "{{ lang._('QUIC blocked') }}",
        quicAllowed: "{{ lang._('QUIC inspected') }}",
        portsEnforced: "{{ lang._('Default ports enforced') }}",
        emptyProfiles: "{{ lang._('No application control profiles yet.') }}",
        createProfile: "{{ lang._('Create New Profile') }}",
        titleNew: "{{ lang._('New Application Control Profile') }}",
        titleEdit: "{{ lang._('Edit Application Control Profile') }}",
        titleClone: "{{ lang._('Clone Application Control Profile') }}",
        sectionCategories: "{{ lang._('Categories') }}",
        sectionOverrides: "{{ lang._('Application and Filter Overrides') }}",
        sectionOptions: "{{ lang._('Options') }}",
        replacemsg: "{{ lang._('Replacement messages for HTTP-based applications') }}",
        replacemsgText: "{{ lang._('Not available with flow-based inspection: blocked connections are dropped or reset, the browser shows a connection error. Use a web filter profile with proxy-based inspection for block pages.') }}",
        summary: "{{ lang._('Applications in this profile') }}",
        catalogueVersion: "{{ lang._('Catalogue %v, %n applications') }}",
        references: "{{ lang._('References') }}",
        aboutHow: "{{ lang._('How applications are identified') }}",
        appOverrides: "{{ lang._('Application overrides') }}",
        filterOverrides: "{{ lang._('Filter overrides') }}",
        aboutText: "{{ lang._('Runs in the inspection instance of each policy using it (flow-based, together with its IPS and certificate inspection profiles). Applications are identified by the server name of TLS and QUIC connections, the HTTP host name, the protocol the engine recognises, known signatures and the published address ranges of the service.') }}",
        aboutLimits: "{{ lang._('Not identified: traffic inside VPNs and proxies, connections with Encrypted Client Hello and applications that only use bare IP addresses. Block QUIC so browsers use TLS, where the server name is visible.') }}",
        defaultPorts: "{{ lang._('Default ports') }}",
        serverNames: "{{ lang._('Server names') }}",
        exactOnly: "{{ lang._('(exact)') }}",
        protocols: "{{ lang._('Protocols') }}",
        signatures: "{{ lang._('Signatures') }}",
        addresses: "{{ lang._('Address lists (Internet Service Database)') }}",
        notes: "{{ lang._('Notes') }}",
        originUpdate: "{{ lang._('downloaded catalogue') }}",
        originBundled: "{{ lang._('catalogue shipped with the plugin') }}",
        sourcesText: "{{ lang._('Server names curated from the vendors\' published network requirements; signatures referenced from Emerging Threats Open (downloaded by this firewall); address ranges from the Internet Service Database.') }}"
    };
</script>
