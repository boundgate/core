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
 # Dashboard: Traffic Shaping Monitor, live usage of the shapers and class based profiles (dummynet pipes / queues,
 # rates from the dummynet counters, sessions classified from the live states), logic in js/policy_shaper/shaping.js (OSPolicy.Shaping.monitor):
 # cards with a download and an upload dial per shaper (default) or the table.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_shaper.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_shaper/shaping.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({noMatches: "{{ lang._('No matching entries') }}", groupCount: "%s"});
        OSPolicy.Shaping.monitor('#tsh_monitor_list', {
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
            dummynetQueue: "{{ lang._('queue') }}",
            dummynetPipe: "{{ lang._('pipe') }}",
            draining: "{{ lang._('previous settings still in use') }}",
            drainingNote: "{{ lang._('%s object(s) of previous settings kept until their sessions end') }}",
            liveSessions: "{{ lang._('Live sessions') }}",
            editObject: "{{ lang._('Edit') }}",
            sessionsSummary: "{{ lang._('%s session(s), rates of the last refresh') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            proxyLeg: "{{ lang._('proxy connection') }}",
            noSessions: "{{ lang._('No live sessions.') }}",
            bytesDownUp: "{{ lang._('Bytes down / up') }}",
            gaugePerIpExtra: "{{ lang._('Busiest address %s · total %s · %s address(es) with traffic') }}",
            gaugePerPolicyExtra: "{{ lang._('Total %s over %s policies') }}",
            gaugeBusiestAddress: "{{ lang._('busiest address') }}",
            gaugeBusiestPolicy: "{{ lang._('busiest policy') }}",
            gaugeAutoScale: "{{ lang._('no maximum, scale of the highest rate seen') }}",
            gaugePeak: "{{ lang._('peak 5 min %s') }}",
            gaugeOfMax: "{{ lang._('%s% of %s') }}",
            gaugeAtLimit: "{{ lang._('at the limit') }}",
            gaugePerAddress: "{{ lang._('per address') }}",
            gaugeSessions: "{{ lang._('%s session(s)') }}",
            gaugeLayout: "{{ lang._('Layout') }}",
            gaugeCards: "{{ lang._('Cards') }}",
            gaugeTable: "{{ lang._('Table') }}",
            gaugePolicy: "{{ lang._('Policy %s') }}",
            gaugePerPolicy: "{{ lang._('per policy') }}",
            gaugePerPolicyTotal: "{{ lang._('Total %s down / %s up over %s policies, each policy limited to %s') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="tsh_monitor">
    <div id="tsh_monitor_list"></div>
</div>
