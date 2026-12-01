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
 # Policy & Objects: Traffic Shaping. Tabs Traffic Shaping Policy / Traffic Shaper / Traffic Shaping Profile and the
 # full page editors (#new-<kind>, #edit-<kind>=<uuid>), logic in js/policy_shaper/shaping.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_shaper.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_shaper/shaping.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}", settingsTab: "{{ lang._('Settings') }}", infoTab: "{{ lang._('Info') }}",
            noMatches: "{{ lang._('No matching entries') }}", additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}", apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}", copied: "{{ lang._('Copied') }}", related: "{{ lang._('Related pages') }}",
            unsaved: "{{ lang._('Unsaved changes') }}", discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}", keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Advanced Options') }}", hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}", remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}", create: "{{ lang._('Create') }}", noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}", done: "{{ lang._('Done') }}", createNew: "{{ lang._('Create New') }}",
            groupCount: "%s"
        });
        OSPolicy.Shaping.init({
            seq: "{{ lang._('Seq.#') }}",
            name: "{{ lang._('Name') }}",
            from: "{{ lang._('From') }}",
            to: "{{ lang._('To') }}",
            source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}",
            service: "{{ lang._('Service') }}",
            services: "{{ lang._('Services') }}",
            groups: "{{ lang._('Service Groups') }}",
            sharedShaper: "{{ lang._('Shared Shaper') }}",
            reverseShaper: "{{ lang._('Reverse Shaper') }}",
            perIpShaper: "{{ lang._('Per-IP Shaper') }}",
            classId: "{{ lang._('Class ID') }}",
            className: "{{ lang._('Class Name') }}",
            schedule: "{{ lang._('Schedule') }}",
            always: "{{ lang._('always') }}",
            status: "{{ lang._('Status') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            comments: "{{ lang._('Comments') }}",
            any: "{{ lang._('any') }}",
            all: "{{ lang._('all') }}",
            none: "{{ lang._('None') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            internetService: "{{ lang._('Internet Service') }}",
            byService: "{{ lang._('by internet service') }}",
            bySequence: "{{ lang._('By sequence') }}",
            monitor: "{{ lang._('Traffic Shaping Monitor') }}",
            createNew: "{{ lang._('Create New') }}",
            emptyPolicies: "{{ lang._('No traffic shaping policies.') }}",
            emptyShapers: "{{ lang._('No shared shapers.') }}",
            emptyPerIp: "{{ lang._('No per-IP shapers.') }}",
            emptyProfiles: "{{ lang._('No traffic shaping profiles.') }}",
            emptyClasses: "{{ lang._('No shaping classes.') }}",
            shared: "{{ lang._('Shared') }}",
            perIp: "{{ lang._('Per-IP') }}",
            shaperType: "{{ lang._('Type') }}",
            guaranteedBandwidth: "{{ lang._('Guaranteed Bandwidth') }}",
            maxBandwidth: "{{ lang._('Maximum Bandwidth') }}",
            utilization: "{{ lang._('Bandwidth Utilization') }}",
            droppedPackets: "{{ lang._('Dropped Packets') }}",
            priority: "{{ lang._('Priority') }}",
            dscp: "{{ lang._('DSCP') }}",
            perPolicy: "{{ lang._('Per policy') }}",
            perPolicyOn: "{{ lang._('Per policy') }}",
            perPolicyOff: "{{ lang._('All policies') }}",
            ref: "{{ lang._('Ref.') }}",
            measuring: "{{ lang._('measuring...') }}",
            notInUse: "{{ lang._('not in use') }}",
            maxSessions: "{{ lang._('Max Concurrent Sessions') }}",
            unlimited: "{{ lang._('unlimited') }}",
            forwardDscp: "{{ lang._('Forward DSCP') }}",
            reverseDscp: "{{ lang._('Reverse DSCP') }}",
            profileName: "{{ lang._('Profile Name') }}",
            defaultClass: "{{ lang._('Default Class ID') }}",
            additionalClasses: "{{ lang._('Additional Class IDs') }}",
            appliedTo: "{{ lang._('Interfaces') }}",
            egress: "{{ lang._('egress') }}",
            ingress: "{{ lang._('ingress') }}",
            interfacesLink: "{{ lang._('Interfaces') }}",
            classSummary: "{{ lang._('guaranteed %s%, maximum %s%, priority %s') }}",
            prio_top: "{{ lang._('Top') }}",
            prio_critical: "{{ lang._('Critical') }}",
            prio_high: "{{ lang._('High') }}",
            prio_medium: "{{ lang._('Medium') }}",
            prio_low: "{{ lang._('Low') }}",
            newPolicy: "{{ lang._('New Traffic Shaping Policy') }}",
            editPolicy: "{{ lang._('Edit Traffic Shaping Policy') }}",
            clonePolicy: "{{ lang._('Clone Traffic Shaping Policy') }}",
            newShaper: "{{ lang._('New Shared Shaper') }}",
            editShaper: "{{ lang._('Edit Shared Shaper') }}",
            cloneShaper: "{{ lang._('Clone Shared Shaper') }}",
            newPerIp: "{{ lang._('New Per-IP Shaper') }}",
            editPerIp: "{{ lang._('Edit Per-IP Shaper') }}",
            clonePerIp: "{{ lang._('Clone Per-IP Shaper') }}",
            newProfile: "{{ lang._('New Traffic Shaping Profile') }}",
            editProfile: "{{ lang._('Edit Traffic Shaping Profile') }}",
            cloneProfile: "{{ lang._('Clone Traffic Shaping Profile') }}",
            newClass: "{{ lang._('New Shaping Class') }}",
            editClass: "{{ lang._('Edit Shaping Class') }}",
            howItWorks: "{{ lang._('How it works') }}",
            firewallPolicy: "{{ lang._('Firewall Policy') }}",
            help_policy: "{{ lang._('Traffic shaping policies are checked in order, the first match applies. Forward is the direction of the session (from its originator, the upload of a client), reverse the replies (the download). A session uses one of: the shared shaper, else the per-IP shaper, else the class of the shaping profile of the outgoing interface. Proxy-based policies: the connections of the proxy itself are shaped, by destination, outgoing interface and service (a source or incoming interface condition can not be checked there). IPS inspected sessions are shaped after the inspection. The Test tool shows which policy, shaper and class a session gets.') }}",
            help_shaper: "{{ lang._('One bandwidth for every session the shaper applies to, in the direction(s) a shaping policy uses it, summed over all outgoing interfaces (also both SD-WAN members). Sessions share it fairly (FQ-CoDel). Per policy: each shaping policy using the shaper gets its own bandwidth. Guaranteed bandwidth and priority only take effect inside a class based profile.') }}",
            help_perip: "{{ lang._('The maximum bandwidth applies to every address on its own: the destination address of the download, the source address of the upload (behind source NAT that is the translated address). The maximum number of sessions is stored, not enforced yet.') }}",
            help_profile: "{{ lang._('A class based profile shares the bandwidth of an interface between classes: each class gets at least its guaranteed share when the link is full (weighted fair queuing, the priority raises the weight). Apply it in the interface editor as egress (upload, sized by the estimated upstream bandwidth) or ingress profile (download, estimated downstream bandwidth). Sessions without class ID use the default class.') }}",
            help_class: "{{ lang._('Shaping class IDs (2 to 31) are assigned by traffic shaping policies and used by the classes of the shaping profiles.') }}",
            addresses: "{{ lang._('Addresses') }}",
            networks: "{{ lang._('Networks') }}",
            countries: "{{ lang._('Countries') }}",
            ifMatches: "{{ lang._('If Traffic Matches:') }}",
            then: "{{ lang._('Then:') }}",
            sourceInterface: "{{ lang._('Source interface') }}",
            sourceInterfaceHelp: "{{ lang._('Optional: only sessions arriving on these interfaces.') }}",
            outgoingInterface: "{{ lang._('Outgoing interface') }}",
            outgoingInterfaceHelp: "{{ lang._('Interfaces or SD-WAN zones the sessions leave by.') }}",
            negateSource: "{{ lang._('Negate source') }}",
            negateDestination: "{{ lang._('Negate destination') }}",
            internetServiceHelp: "{{ lang._('Instead of destination addresses and services: the addresses and ports of internet services.') }}",
            applyShaper: "{{ lang._('Apply shaper') }}",
            sharedShaperHelp: "{{ lang._('Forward direction (upload of the client).') }}",
            reverseShaperHelp: "{{ lang._('Reverse direction (replies, the download of the client).') }}",
            perIpShaperHelp: "{{ lang._('Used when no shared shaper is selected for a direction.') }}",
            assignClass: "{{ lang._('Assign shaping class ID') }}",
            classIdHelp: "{{ lang._('Class of the shaping profile of the outgoing interface.') }}",
            profileDefault: "{{ lang._('Default class of the profile') }}",
            dscpHint: "{{ lang._('6 bits, e.g. 101110') }}",
            bandwidthUnit: "{{ lang._('Bandwidth unit') }}",
            qos: "{{ lang._('Quality of Service') }}",
            trafficPriority: "{{ lang._('Traffic priority') }}",
            priorityHelp: "{{ lang._('Order of the shapers sharing a class based profile.') }}",
            guaranteedHelp: "{{ lang._('Only effective inside a class based profile.') }}",
            perPolicyHelp: "{{ lang._('All policies: one bandwidth shared by every policy using the shaper. Per policy: each policy its own.') }}",
            perIpBandwidthHelp: "{{ lang._('Per address and direction.') }}",
            maxSessionsHelp: "{{ lang._('0 = unlimited (not enforced yet).') }}",
            classIdRange: "{{ lang._('2 to 31') }}",
            shapingClasses: "{{ lang._('Traffic Shaping Classes') }}",
            defaultCol: "{{ lang._('Default') }}",
            guaranteedPct: "{{ lang._('Guaranteed %') }}",
            maximumPct: "{{ lang._('Maximum %') }}",
            remove: "{{ lang._('Remove') }}",
            addClass: "{{ lang._('Add class') }}",
            newClassLink: "{{ lang._('New class ID') }}",
            guaranteedUsage: "{{ lang._('Guaranteed bandwidth usage: %s% of 100%') }}",
            profileHelp: "{{ lang._('The maximum percentage is stored; the classes share the whole interface bandwidth beyond their guarantee.') }}",
            type: "{{ lang._('Type') }}",
            download: "{{ lang._('Download (reverse)') }}",
            upload: "{{ lang._('Upload (forward)') }}",
            sessions: "{{ lang._('Sessions') }}",
            bytes: "{{ lang._('Bytes') }}",
            dummynet: "{{ lang._('Dummynet object') }}",
            byType: "{{ lang._('By type') }}",
            profiles: "{{ lang._('Traffic Shaping Profiles') }}",
            profilePipe: "{{ lang._('Profile') }}",
            classQueue: "{{ lang._('Class') }}",
            refresh: "{{ lang._('Refresh') }}",
            noShaping: "{{ lang._('No shapers configured.') }}",
            testPolicies: "{{ lang._('Test traffic shaping policies') }}",
            testSubtitle: "{{ lang._('Which policy, shaper and class a session would use (read only)') }}",
            testAuto: "{{ lang._('automatic (route back to the source)') }}",
            testRouteLookup: "{{ lang._('route lookup / SD-WAN') }}",
            testSourceHelp: "{{ lang._('Address of the client (IPv4 or IPv6).') }}",
            testProtocol: "{{ lang._('Protocol') }}",
            testPort: "{{ lang._('Destination port') }}",
            testIncoming: "{{ lang._('Incoming interface') }}",
            testOutgoing: "{{ lang._('Outgoing interface') }}",
            testMode: "{{ lang._('Inspection path') }}",
            testModeAuto: "{{ lang._('as the firewall policy decides') }}",
            testModeFlow: "{{ lang._('flow-based') }}",
            testModeProxy: "{{ lang._('web traffic via the proxy') }}",
            testRun: "{{ lang._('Test') }}",
            testRunning: "{{ lang._('Testing...') }}",
            testSession: "{{ lang._('Session') }}",
            testFirewall: "{{ lang._('Firewall policy') }}",
            testPolicy: "{{ lang._('Shaping policy') }}",
            testNoPolicy: "{{ lang._('none matches') }}",
            testShaping: "{{ lang._('Shaping') }}",
            testNotShaped: "{{ lang._('not shaped') }}",
            testPerAddress: "{{ lang._('per address') }}",
            testMatched: "{{ lang._('matches') }}",
            testSkipped: "{{ lang._('skipped') }}",
            testCurrent: "{{ lang._('now') }}",
            testUnchanged: "{{ lang._('unchanged') }}",
            testCaveats: "{{ lang._('Notes') }}",
            dummynetQueue: "{{ lang._('queue') }}",
            dummynetPipe: "{{ lang._('pipe') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            importStock: "{{ lang._('Import legacy shaper settings') }}", importCreate: "{{ lang._('Will be created') }}",
            importDisable: "{{ lang._('Will be disabled (kept, not deleted)') }}", importNotes: "{{ lang._('Notes') }}",
            importRun: "{{ lang._('Import') }}", importNothing: "{{ lang._('Nothing to import: no enabled legacy shaper rule.') }}",
            cancel: "{{ lang._('Cancel') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="tsh_page">
    <ul class="ospl-pagetabs" id="tsh_tabs" aria-label="{{ lang._('Traffic Shaping') }}">
        <li class="active"><a href="#policies" data-tab="policies">{{ lang._('Traffic Shaping Policy') }}</a></li>
        <li><a href="#shapers" data-tab="shapers">{{ lang._('Traffic Shaper') }}</a></li>
        <li><a href="#profiles" data-tab="profiles">{{ lang._('Traffic Shaping Profile') }}</a></li>
    </ul>
    <div id="tsh_panels">
        <div id="tsh_panel_policies"><div id="tsh_list_policies"></div></div>
        <div id="tsh_panel_shapers" hidden><div id="tsh_list_shapers"></div></div>
        <div id="tsh_panel_profiles" hidden>
            <div id="tsh_list_profiles"></div>
            <h3 class="tsh-section-title">{{ lang._('Shaping Class IDs') }}</h3>
            <div id="tsh_list_classes"></div>
        </div>
    </div>
    <div id="tsh_editor"></div>
</div>
