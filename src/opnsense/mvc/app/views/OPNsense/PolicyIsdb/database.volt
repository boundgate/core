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
 # Internet Service Database: predefined internet services (grouped by vendor), internet service groups,
 # custom internet services and the download sources. One URL for the lists and the full page editors
 # (#new-group, #edit-group=<uuid>, #clone-group=<uuid>, #new-custom, #edit-custom=<uuid>, #groups, #custom, #sources).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_isdb.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_isdb/isdb.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            groupCount: "%s",
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any policy or group.') }}",
            refCount: "{{ lang._('Used by %s object(s), click for details') }}",
            refUnavailable: "{{ lang._('References could not be determined.') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}"
        });

        const decode = (obj) => { Object.keys(obj).forEach((k) => { obj[k] = OSPolicy.util.decodeEntities(String(obj[k])); }); return obj; };
        OSPolicyIsdb.init({
            forms: {custom: {{ formDialogCustom|json_encode }}, group: {{ formDialogGroup|json_encode }}},
            tr: decode({
                name: "{{ lang._('Name') }}",
                direction: "{{ lang._('Direction') }}",
                dirDestination: "{{ lang._('Destination') }}",
                dirSource: "{{ lang._('Source') }}",
                dirBoth: "{{ lang._('Both') }}",
                protocolsPorts: "{{ lang._('Protocols / Ports') }}",
                totalRanges: "{{ lang._('Total IP Ranges') }}",
                source: "{{ lang._('Source') }}",
                lastUpdate: "{{ lang._('Last Update') }}",
                vendor: "{{ lang._('Vendor') }}",
                ref: "{{ lang._('Ref.') }}",
                comments: "{{ lang._('Comments') }}",
                members: "{{ lang._('Members') }}",
                byVendor: "{{ lang._('By Vendor') }}",
                byName: "{{ lang._('By Name') }}",
                other: "{{ lang._('Other') }}",
                ipLookup: "{{ lang._('IP Address Lookup') }}",
                lookupHelp: "{{ lang._('Internet services and AS number of an IPv4 or IPv6 address') }}",
                lookupHint: "{{ lang._('IPv4 or IPv6 address, e.g. 52.96.0.1') }}",
                lookup: "{{ lang._('Lookup') }}",
                ipQuery: "{{ lang._('IP Address Query') }}",
                lookupFailed: "{{ lang._('The lookup failed.') }}",
                lookupNone: "{{ lang._('The address is not part of any internet service.') }}",
                address: "{{ lang._('Address') }}",
                asn: "{{ lang._('AS number') }}",
                noAsn: "{{ lang._('Not announced (or AS data not downloaded yet)') }}",
                unknownOwner: "{{ lang._('owner not in the catalogue') }}",
                matchedPrefix: "{{ lang._('Matching prefix') }}",
                origin_vendor: "{{ lang._('Vendor') }}",
                origin_curated: "{{ lang._('Curated') }}",
                origin_mixed: "{{ lang._('Mixed') }}",
                origin_custom: "{{ lang._('Custom') }}",
                originHelp_vendor: "{{ lang._('Published by the vendor, downloaded by this firewall') }}",
                originHelp_curated: "{{ lang._('Curated: vendor documentation facts, AS numbers or default ports of the catalogue') }}",
                originHelp_mixed: "{{ lang._('Vendor published and curated data') }}",
                originHelp_custom: "{{ lang._('Defined on this firewall') }}",
                addressesFrom: "{{ lang._('Addresses') }}",
                portsFrom: "{{ lang._('Ports') }}",
                policyService: "{{ lang._('Policy service') }}",
                policyServiceHelp: "{{ lang._('Source direction: the address set identifies the peer, the Service of the policy decides protocol and ports.') }}",
                status_ok: "{{ lang._('Up to date') }}",
                status_partial: "{{ lang._('Partly available') }}",
                status_nodata: "{{ lang._('Not downloaded yet') }}",
                status_disabled: "{{ lang._('Source disabled') }}",
                status_empty: "{{ lang._('Empty') }}",
                status_error: "{{ lang._('Download failed, last good data in use') }}",
                status_pending: "{{ lang._('Not downloaded yet') }}",
                status_unknown: "{{ lang._('Unknown') }}",
                internetService: "{{ lang._('Internet Service') }}",
                internetServices: "{{ lang._('Internet Service Database') }}",
                state: "{{ lang._('Status') }}",
                entries: "{{ lang._('Entries') }}",
                entriesHelp: "{{ lang._('Each entry combines a protocol, its destination ports and the addresses. An internet service only allows the ports listed here, never any port. Source services may leave protocol and ports to the policy.') }}",
                ipVersion: "{{ lang._('IP') }}",
                protocol: "{{ lang._('Protocol') }}",
                ports: "{{ lang._('Ports') }}",
                addresses: "{{ lang._('Addresses') }}",
                table: "{{ lang._('Table') }}",
                origin: "{{ lang._('Origin') }}",
                service: "{{ lang._('Service') }}",
                noTuples: "{{ lang._('No addresses: the data was not downloaded yet or its source is disabled. A policy using it matches nothing.') }}",
                dataSources: "{{ lang._('Data sources and terms') }}",
                downloadedByFirewall: "{{ lang._('Data downloaded from the vendor by this firewall. No vendor data is part of the software.') }}",
                lastChange: "{{ lang._('Last change') }}",
                lastCheck: "{{ lang._('Last check') }}",
                terms: "{{ lang._('Terms') }}",
                termsLink: "{{ lang._('Terms') }}",
                curatedShort: "{{ lang._('Catalogue') }}",
                curatedFacts: "{{ lang._('Curated prefixes (vendor documentation)') }}",
                vendorDocs: "{{ lang._('Documentation') }}",
                customData: "{{ lang._('Defined on this firewall.') }}",
                noSources: "{{ lang._('No download sources.') }}",
                sourceHelp: "{{ lang._('Source direction service: use it as source of a policy. Its addresses identify the peer, the Service of the policy decides protocol and ports.') }}",
                loading: "{{ lang._('Loading...') }}",
                close: "{{ lang._('Close') }}",
                notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
                emptyServices: "{{ lang._('The catalogue is empty.') }}",
                emptyGroups: "{{ lang._('No internet service groups yet. Groups combine internet services of one direction, e.g. all collaboration tools.') }}",
                emptyCustom: "{{ lang._('No custom internet services yet. A custom service combines addresses with the protocols and ports they use.') }}",
                createGroup: "{{ lang._('Create New Group') }}",
                createCustom: "{{ lang._('Create New Custom Service') }}",
                titleNewGroup: "{{ lang._('New Internet Service Group') }}",
                titleEditGroup: "{{ lang._('Edit Internet Service Group') }}",
                titleCloneGroup: "{{ lang._('Clone Internet Service Group') }}",
                titleNewCustom: "{{ lang._('New Custom Internet Service') }}",
                titleEditCustom: "{{ lang._('Edit Custom Internet Service') }}",
                titleCloneCustom: "{{ lang._('Clone Custom Internet Service') }}",
                addEntry: "{{ lang._('Add entry') }}",
                addPort: "{{ lang._('Add port') }}",
                badPort: "{{ lang._('Enter a port (1-65535) or a range, e.g. 8000-8080.') }}",
                addAddress: "{{ lang._('Add address') }}",
                badAddress: "{{ lang._('Enter an IP address or a network.') }}",
                remove: "{{ lang._('Remove') }}",
                policies: "{{ lang._('Firewall Policy') }}",
                addressesPage: "{{ lang._('Addresses') }}",
                cadence: "{{ lang._('Checked') }}",
                everyHours: "{{ lang._('every %s h') }}",
                everyDays: "{{ lang._('every %s d') }}",
                everyWeeks: "{{ lang._('every %s wk') }}",
                records: "{{ lang._('Prefixes') }}",
                services: "{{ lang._('Used by') }}",
                updateNow: "{{ lang._('Update Now') }}",
                updateNowHelp: "{{ lang._('Download all sources now (rate limited sources keep their minimum interval)') }}",
                updateStarted: "{{ lang._('Update started') }}",
                updated: "{{ lang._('Internet service database updated') }}",
                updating: "{{ lang._('Updating...') }}",
                tablesLoaded: "{{ lang._('%s tables loaded') }}",
                entriesTotal: "{{ lang._('%s prefixes') }}",
                built: "{{ lang._('Built') }}",
                automatic: "{{ lang._('Automatic updates') }}",
                automaticHelp: "{{ lang._('Check the sources every hour, each one at its own cadence') }}",
                saved: "{{ lang._('Saved') }}",
                saveFailed: "{{ lang._('The changes could not be saved.') }}"
            })
        });
    });
</script>

<div class="content-box ospl-page" id="isdb_page">
    <div id="isdb_lists">
        <ul class="ospl-pagetabs" id="isdb_tabs">
            <li class="active"><a data-toggle="tab" href="#services">{{ lang._('Internet Service') }}</a></li>
            <li><a data-toggle="tab" href="#groups">{{ lang._('Internet Service Group') }}</a></li>
            <li><a data-toggle="tab" href="#custom">{{ lang._('Custom Internet Service') }}</a></li>
            <li><a data-toggle="tab" href="#sources">{{ lang._('Sources') }}</a></li>
        </ul>
        <div class="tab-content">
            <div id="services" class="tab-pane fade in active">
                <div id="isdb_service_list"></div>
            </div>
            <div id="groups" class="tab-pane fade">
                <div id="isdb_group_list"></div>
            </div>
            <div id="custom" class="tab-pane fade">
                <div id="isdb_custom_list"></div>
            </div>
            <div id="sources" class="tab-pane fade">
                <div id="isdb_source_list"></div>
            </div>
        </div>
    </div>
    <div id="isdb_editor"></div>
</div>
