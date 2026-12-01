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
 # Security Profiles: Intrusion Prevention. IPS profiles (list and full page editor: #new, #edit=<uuid>, #clone=<uuid>),
 # inspection instances (#instances) and recent events (#events).
 #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_ips.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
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
            page: 'ips',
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
                profiles: "{{ lang._('IPS Profiles') }}",
                instances: "{{ lang._('Inspection Instances') }}",
                events: "{{ lang._('Events') }}",
                filtersCol: "{{ lang._('Signature filters') }}",
                individualSignatures: "{{ lang._('Individual signatures') }}",
                botnet: "{{ lang._('Botnet C&C') }}",
                titleNew: "{{ lang._('New IPS Profile') }}",
                titleEdit: "{{ lang._('Edit IPS Profile') }}",
                titleClone: "{{ lang._('Clone IPS Profile') }}",
                sectionFilters: "{{ lang._('IPS Signatures and Filters') }}",
                sectionBotnet: "{{ lang._('Botnet C&C') }}",
                details: "{{ lang._('Details') }}",
                signatures: "{{ lang._('Signatures') }}",
                signature: "{{ lang._('Signature') }}",
                severity: "{{ lang._('Severity') }}",
                categories: "{{ lang._('Categories') }}",
                category: "{{ lang._('Category') }}",
                source: "{{ lang._('Source') }}",
                destination: "{{ lang._('Destination') }}",
                host: "{{ lang._('Server name') }}",
                time: "{{ lang._('Time') }}",
                port: "{{ lang._('Port') }}",
                allCategories: "{{ lang._('All categories') }}",
                allSeverities: "{{ lang._('All severities') }}",
                nCategories: "{{ lang._('%n categories') }}",
                nSignatures: "{{ lang._('%n individual signatures') }}",
                nFailed: "{{ lang._('%n failed') }}",
                searchCategories: "{{ lang._('Search categories') }}",
                searchSignatures: "{{ lang._('Signature ID or text, e.g. 2100498 or log4j') }}",
                addFilter: "{{ lang._('Add Signature Filter') }}",
                editFilter: "{{ lang._('Edit Signature Filter') }}",
                filterSubtitle: "{{ lang._('Signatures of the selected categories and severities get the chosen action.') }}",
                filterCount: "{{ lang._('This filter selects about %n signatures (before earlier filters).') }}",
                addSignatures: "{{ lang._('Add Signatures') }}",
                addSelected: "{{ lang._('Add selected') }}",
                sigFound: "{{ lang._('%n found, %s shown') }}",
                disabledByDefault: "{{ lang._('disabled by default') }}",
                unknownSignature: "{{ lang._('Not in the current signature set') }}",
                noFilters: "{{ lang._('No filters: only individual signatures and botnet C&C are inspected.') }}",
                noSignatures: "{{ lang._('No individual signatures.') }}",
                moveUp: "{{ lang._('Move up') }}",
                moveDown: "{{ lang._('Move down') }}",
                sev: {
                    critical: "{{ lang._('Critical') }}",
                    major: "{{ lang._('Major') }}",
                    minor: "{{ lang._('Minor') }}",
                    informational: "{{ lang._('Info') }}",
                    unknown: "{{ lang._('Unrated') }}"
                },
                actHelp: {
                    default: "{{ lang._('The action the signature publisher recommends, usually Monitor.') }}",
                    monitor: "{{ lang._('Allow the traffic and record an event.') }}",
                    block: "{{ lang._('Drop the packet and the rest of the connection.') }}",
                    reset: "{{ lang._('Drop and reset the TCP connection (other protocols: drop).') }}",
                    disable: "{{ lang._('Do not inspect these signatures.') }}"
                },
                groups: {
                    Threats: "{{ lang._('Threats and vulnerabilities') }}",
                    Botnet: "{{ lang._('Botnet and malware infrastructure') }}",
                    Reputation: "{{ lang._('IP reputation') }}"
                },
                emptyProfiles: "{{ lang._('No IPS profiles yet.') }}",
                createProfile: "{{ lang._('Create New Profile') }}",
                cardSignatures: "{{ lang._('Signatures') }}",
                cardSignaturesSub: "{{ lang._('ruleset version %v, updated %d') }}",
                cardInstances: "{{ lang._('Inspection instances running') }}",
                cardInstancesSub: "{{ lang._('one per IPS / certificate inspection profile pair used by policies') }}",
                cardMemory: "{{ lang._('Memory used by the inspection') }}",
                cardMemorySub: "{{ lang._('%f free of %t') }}",
                never: "{{ lang._('never') }}",
                updateNow: "{{ lang._('Update now') }}",
                updateStarted: "{{ lang._('Update started') }}",
                updateError: "{{ lang._('Signature update failed:') }}",
                engineMissing: "{{ lang._('The IPS engine is not installed: install the package suricata.') }}",
                noSignaturesYet: "{{ lang._('No signatures downloaded yet: click Update now.') }}",
                instMemory: "{{ lang._('Instance on port %p (%n) was not started: it needs about %m and the firewall would run short of memory.') }}",
                instFailed: "{{ lang._('Instance on port %p (%n) failed to start, see the error on the Inspection Instances tab.') }}",
                instBlocking: "{{ lang._('Instance on port %p (%n) is down and fail closed: the traffic of the policies using it is blocked.') }}",
                optIn: "{{ lang._('Not included in all categories (%l): select it explicitly to use it.') }}",
                ipsProfile: "{{ lang._('IPS profile') }}",
                certProfile: "{{ lang._('Certificate inspection') }}",
                usedBy: "{{ lang._('Used by') }}",
                memory: "{{ lang._('Memory') }}",
                traffic: "{{ lang._('Traffic') }}",
                inspected: "{{ lang._('Inspected') }}",
                passesUninspected: "{{ lang._('Passes uninspected (fail open)') }}",
                blockedDown: "{{ lang._('Blocked (fail closed)') }}",
                restart: "{{ lang._('Restart') }}",
                noInstances: "{{ lang._('No inspection instances: an instance starts when a policy uses an IPS or certificate inspection profile.') }}",
                instancesHelp: "{{ lang._('Every profile pair used by policies runs in its own inspection instance with its own memory.') }}",
                eventsHelp: "{{ lang._('Most recent blocked and monitored connections of all instances. Web filter, AntiVirus, File Filter, Application Control and certificate inspection verdicts are listed in Log & Report with their profile.') }}",
                noEvents: "{{ lang._('No events recorded.') }}",
                resources: "{{ lang._('Resources') }}",
                estSignatures: "{{ lang._('signatures inspected (enabled by default, plus individual signatures)') }}",
                estMemory: "{{ lang._('memory per inspection instance (estimate)') }}",
                aboutText: "{{ lang._('Flow based inspection: traffic of the policies using this profile is checked against the signatures while it passes. Encrypted content (HTTPS) is not visible, the server names and certificates are: combine with a certificate inspection profile.') }}",
                attribution: "{{ lang._('Signatures: Emerging Threats Open (GPLv2 / BSD), abuse.ch Feodo Tracker and SSL Certificate Blacklist (CC0).') }}"
            }
        });
    });
</script>

<div class="content-box ospl-page" id="pips_page">
    <div id="pips_lists">
        <div id="pips_cards" class="ospo-cards"></div>
        <div id="pips_notice" class="pips-notice" hidden></div>
        <ul class="ospl-pagetabs" id="pips_tabs">
            <li class="active"><a data-toggle="tab" href="#profiles">{{ lang._('IPS Profiles') }}</a></li>
            <li><a data-toggle="tab" href="#instances">{{ lang._('Inspection Instances') }}</a></li>
            <li><a data-toggle="tab" href="#events">{{ lang._('Events') }}</a></li>
        </ul>
        <div class="tab-content">
            <div id="profiles" class="tab-pane fade in active">
                <div id="pips_profile_list"></div>
            </div>
            <div id="instances" class="tab-pane fade">
                <div id="pips_instances"></div>
            </div>
            <div id="events" class="tab-pane fade">
                <div id="pips_events"></div>
            </div>
        </div>
    </div>
    <div id="pips_editor"></div>
</div>
