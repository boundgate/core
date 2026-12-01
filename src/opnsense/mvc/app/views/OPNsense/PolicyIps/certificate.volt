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
 # Security Profiles: Certificate Inspection. Flow based certificate (SNI) inspection profiles, list and full page
 # editor (#new, #edit=<uuid>, #clone=<uuid>).
 #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_ips.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
{{ partial('OPNsense/Policy/autoapply_assets') }}
<script src="{{ asset.url('/ui/js/policy_ips.js') }}"></script>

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
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any policy.') }}",
            refCount: "{{ lang._('Used by %s policy(s), click for details') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}"
        });

        PolicyIps.init({
            page: 'certificate',
            formProfile: {{ formProfile|json_encode }},
            tr: {
                name: "{{ lang._('Name') }}",
                comments: "{{ lang._('Comments') }}",
                ref: "{{ lang._('Ref.') }}",
                status: "{{ lang._('Status') }}",
                none: "{{ lang._('None') }}",
                policy: "{{ lang._('Firewall policy') }}",
                references: "{{ lang._('References') }}",
                refresh: "{{ lang._('Refresh') }}",
                ok: "{{ lang._('OK') }}",
                createNew: "{{ lang._('Create New') }}",
                action: "{{ lang._('Action') }}",
                actBlock: "{{ lang._('Block') }}",
                actReset: "{{ lang._('Reset') }}",
                actMonitor: "{{ lang._('Monitor') }}",
                actAllow: "{{ lang._('Allow') }}",
                actDefault: "{{ lang._('Default') }}",
                failMode: "{{ lang._('If unavailable') }}",
                failOpen: "{{ lang._('Pass (fail open)') }}",
                failClosed: "{{ lang._('Block (fail closed)') }}",
                stRunning: "{{ lang._('Running') }}",
                stStarting: "{{ lang._('Starting') }}",
                stStopped: "{{ lang._('Stopped') }}",
                stFailed: "{{ lang._('Failed') }}",
                stMemory: "{{ lang._('Not enough memory') }}",
                notInUse: "{{ lang._('Not used by a policy') }}",
                portMem: "{{ lang._('port %p, %m') }}",
                sectionAdvanced: "{{ lang._('Advanced') }}",
                aboutTitle: "{{ lang._('About this profile') }}",
                titleNew: "{{ lang._('New Certificate Inspection Profile') }}",
                titleEdit: "{{ lang._('Edit Certificate Inspection Profile') }}",
                titleClone: "{{ lang._('Clone Certificate Inspection Profile') }}",
                sectionCertOptions: "{{ lang._('Certificate Inspection Options') }}",
                sectionServerNames: "{{ lang._('Server Name Filter') }}",
                inspectionMethod: "{{ lang._('Inspection method') }}",
                methodCertificate: "{{ lang._('SSL certificate inspection (no decryption)') }}",
                methodHelp: "{{ lang._('The server name and certificate of TLS connections are checked without decrypting them. Full SSL inspection (decryption) needs a proxy-based policy and an SSL/SSH inspection profile.') }}",
                serverNames: "{{ lang._('Server names') }}",
                certChecks: "{{ lang._('Certificate checks') }}",
                nBlocked: "{{ lang._('%n blocked') }}",
                nMonitored: "{{ lang._('%n monitored') }}",
                nExempt: "{{ lang._('%n exempt') }}",
                chkBad: "{{ lang._('Malicious') }}",
                chkExpired: "{{ lang._('Expired') }}",
                chkLegacy: "{{ lang._('Outdated TLS') }}",
                chkNoSni: "{{ lang._('No server name') }}",
                emptyProfiles: "{{ lang._('No certificate inspection profiles yet.') }}",
                createProfile: "{{ lang._('Create New Profile') }}",
                aboutText: "{{ lang._('Runs in the inspection instance of the policy (together with its IPS profile). Server names are visible in every TLS and QUIC connection except with Encrypted Client Hello; certificates only up to TLS 1.2 (TLS 1.3 encrypts them).') }}",
                attribution: "{{ lang._('Malicious certificates: abuse.ch SSL Certificate Blacklist (CC0).') }}"
            }
        });
    });
</script>

<div class="content-box ospl-page" id="pips_page">
    <div id="pips_lists">
        <div id="pips_cert_list"></div>
    </div>
    <div id="pips_editor"></div>
</div>
