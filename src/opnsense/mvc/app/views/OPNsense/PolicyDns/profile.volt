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
 # Security Profiles > DNS Filter: profiles (list + full page editor), assignments and blocked queries.
 # Routes: #new, #edit=<uuid>, #clone=<uuid>, #new-assignment, #edit-assignment=<uuid>, #assignments, #blocked
 #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_categories.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_dns.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_categories.js') }}"></script>
{{ partial('OPNsense/Policy/autoapply_assets') }}
<script src="{{ asset.url('/ui/js/policy_dns.js') }}"></script>
{{ partial('OPNsense/PolicyDns/recording_assets') }}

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
            refNone: "{{ lang._('Not assigned to any client, policy or DNS service.') }}",
            refCount: "{{ lang._('Used by %s assignment(s), click for details') }}",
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
            infoTab: "{{ lang._('Info') }}"
        });

        PolicyDns.init({
            formProfile: {{ formProfile|json_encode }},
            formAssignment: {{ formAssignment|json_encode }},
            tr: {
                pendingEarlier: "{{ lang._('Earlier changes are not applied yet.') }}",
                profiles: "{{ lang._('DNS Filter Profiles') }}",
                assignments: "{{ lang._('Assignments') }}",
                blocked: "{{ lang._('Blocked Queries') }}",
                name: "{{ lang._('Name') }}",
                comments: "{{ lang._('Comments') }}",
                ref: "{{ lang._('Ref.') }}",
                categories: "{{ lang._('Categories') }}",
                safeSearch: "{{ lang._('Safe Search') }}",
                appliedTo: "{{ lang._('Applied to') }}",
                action: "{{ lang._('Action') }}",
                status: "{{ lang._('Status') }}",
                profile: "{{ lang._('Profile') }}",
                clients: "{{ lang._('Clients') }}",
                managedBy: "{{ lang._('Managed by') }}",
                manual: "{{ lang._('Manual') }}",
                policy: "{{ lang._('Firewall policy') }}",
                dnsService: "{{ lang._('DNS service') }}",
                usageInterface: "{{ lang._('Clients of interface %s (DNS service)') }}",
                usagePolicy: "{{ lang._('Policy %s') }}",
                api: "{{ lang._('API') }}",
                managedReadonly: "{{ lang._('This assignment is managed by %s and can only be changed there.') }}",
                on: "{{ lang._('On') }}",
                off: "{{ lang._('Off') }}",
                titleNew: "{{ lang._('New DNS Filter Profile') }}",
                titleEdit: "{{ lang._('Edit DNS Filter Profile') }}",
                titleClone: "{{ lang._('Clone DNS Filter Profile') }}",
                titleNewAssignment: "{{ lang._('New Assignment') }}",
                titleEditAssignment: "{{ lang._('Edit Assignment') }}",
                sectionSafeSearch: "{{ lang._('Safe Search') }}",
                sectionCategories: "{{ lang._('Category Based Filter') }}",
                sectionStatic: "{{ lang._('Static Domain Filter') }}",
                sectionOptions: "{{ lang._('Options') }}",
                catHelp: "{{ lang._('Select categories and choose an action. Queries for blocked names get the blocked response set under Options; allowed domains of the static filter win within this profile, but not over another profile of the same client.') }}",
                safeSearchLabel: "{{ lang._('Enforce Safe Search') }}",
                safeSearchEngines: "{{ lang._('Google, Bing, DuckDuckGo') }}",
                redirect: "{{ lang._('Redirect') }}",
                block: "{{ lang._('Block') }}",
                allow: "{{ lang._('Allow') }}",
                monitor: "{{ lang._('Monitor') }}",
                blockAll: "{{ lang._('Block all') }}",
                allowAll: "{{ lang._('Allow all') }}",
                source: "{{ lang._('Source') }}",
                licence: "{{ lang._('Licence') }}",
                domains: "{{ lang._('Domains') }}",
                commercialOk: "{{ lang._('Commercial use allowed') }}",
                nonCommercial: "{{ lang._('Non-commercial only') }}",
                searchCategories: "{{ lang._('Search categories') }}",
                totals: "{{ lang._('%c categories blocked, about %d domains, about %m MB resolver memory') }}",
                none: "{{ lang._('None') }}",
                emptyProfiles: "{{ lang._('No DNS filter profiles yet.') }}",
                createProfile: "{{ lang._('Create New Profile') }}",
                emptyAssignments: "{{ lang._('No assignments. A profile filters nothing until it is assigned to clients, used by a firewall policy or by the DNS service of an interface.') }}",
                createAssignment: "{{ lang._('Create New Assignment') }}",
                emptyBlocked: "{{ lang._('No blocked queries recorded.') }}",
                reportingOff: "{{ lang._('DNS query reporting is disabled, blocked queries are not recorded. Enable it under Services > Unbound DNS > General (statistics).') }}",
                time: "{{ lang._('Time') }}",
                client: "{{ lang._('Client') }}",
                domain: "{{ lang._('Domain') }}",
                type: "{{ lang._('Type') }}",
                category: "{{ lang._('Category') }}",
                refresh: "{{ lang._('Refresh') }}",
                test: "{{ lang._('Test a domain') }}",
                testTitle: "{{ lang._('Which answer does a client get?') }}",
                testRun: "{{ lang._('Test') }}",
                testBlocked: "{{ lang._('Blocked by profile %p (%c).') }}",
                ownList: "{{ lang._('Blocked domains (Static Domain Filter)') }}",
                ratingList: "{{ lang._('Web Category Override: %c') }}",
                clientPlaceholder: "{{ lang._('Client address (optional)') }}",
                testSafe: "{{ lang._('Answered with the safe search address %a (profile %p).') }}",
                testPass: "{{ lang._('Not blocked: resolved normally.') }}",
                testNotApplied: "{{ lang._('Saved changes that are not applied yet are not part of the test.') }}",
                overlap: "{{ lang._('Clients with more than one profile: %s. A name blocked by any of their profiles is blocked, allowed domains only apply within their own profile, the strictest safe search wins.') }}",
                unresolved: "{{ lang._('Not resolved (no addresses): %s') }}",
                notApplied: "{{ lang._('not applied') }}",
                applied: "{{ lang._('Applied') }}",
                appliedNets: "{{ lang._('Active for') }}",
                listErrors: "{{ lang._('List download failed, the last copy is used: %s') }}",
                unboundDown: "{{ lang._('The DNS resolver is not running, DNS filter profiles have no effect.') }}",
                aboutTitle: "{{ lang._('Additional Information') }}",
                aboutText: "{{ lang._('DNS filtering only sees queries sent to this firewall. Clients that use another DNS server, or encrypted DNS in the browser, bypass it: redirect DNS to this firewall and block the Filter Bypass categories.') }}",
                combineText: "{{ lang._('A client can get several profiles: the profile of the DNS service on the interface its queries arrive on (Network > DNS Servers) and the profiles of its firewall policies. A name blocked by any of them is blocked; allowed domains only apply within their own profile; the strictest safe search and YouTube restriction win.') }}",
                attribution: "{{ lang._('Lists: HaGeZi DNS Blocklists (GPL-3.0), OISD (GPL-3.0), StevenBlack hosts (MIT), UT1 blacklists by Université Toulouse Capitole (CC BY-SA 4.0).') }}",
                references: "{{ lang._('References') }}",
                memory: "{{ lang._('Resources') }}",
                groups: {
                    security: "{{ lang._('Security Risk') }}",
                    adult: "{{ lang._('Adult/Mature Content') }}",
                    productivity: "{{ lang._('Bandwidth & Productivity') }}",
                    evasion: "{{ lang._('Filter Bypass') }}",
                    ads: "{{ lang._('Advertising & Tracking') }}"
                }
            }
        });
        /* list and editor: DNS filter events are not recorded while the Unbound statistics are off */
        OSPolicyDnsRecording.banner('#pdns_page');
    });
</script>

<div class="content-box ospl-page" id="pdns_page">
    <div id="pdns_lists">
        <ul class="ospl-pagetabs" id="pdns_tabs">
            <li class="active"><a data-toggle="tab" href="#profiles">{{ lang._('DNS Filter Profiles') }}</a></li>
            <li><a data-toggle="tab" href="#assignments">{{ lang._('Assignments') }}</a></li>
            <li><a data-toggle="tab" href="#blocked">{{ lang._('Blocked Queries') }}</a></li>
        </ul>
        <div class="tab-content">
            <div id="profiles" class="tab-pane fade in active">
                <div id="pdns_notice" class="pdns-notice" hidden></div>
                <div id="pdns_profile_list"></div>
            </div>
            <div id="assignments" class="tab-pane fade">
                <div id="pdns_assignment_list"></div>
            </div>
            <div id="blocked" class="tab-pane fade">
                <div id="pdns_blocked"></div>
            </div>
        </div>
    </div>
    <div id="pdns_editor"></div>
</div>
