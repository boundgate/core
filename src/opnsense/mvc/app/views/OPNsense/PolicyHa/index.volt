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
 # System > High Availability (reference firewall: System > HA): cluster status and members, cluster settings
 # (model OPNsense.PolicyHa, this unit's priority: OPNsense.PolicyHaLocal). Design: boundgate/docs-internal/ha-design.md.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_ha.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_ha/ha.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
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
            remove: "{{ lang._('Remove') }}"
        });
        OSPolicy.Ha.start({
            settings: "{{ lang._('High Availability') }}",
            clusterSettings: "{{ lang._('Cluster Settings') }}",
            mode: "{{ lang._('Mode') }}",
            modeHelp: "{{ lang._('Active-Passive: one unit (the primary) forwards all traffic, the others take over when it fails. Every unit of the cluster needs the same mode, group, HA password and heartbeat ports; a unit that joins takes over the configuration of the running cluster.') }}",
            groupName: "{{ lang._('Group Name') }}",
            groupNameHelp: "{{ lang._('The same on every unit of the cluster.') }}",
            groupId: "{{ lang._('Group ID') }}",
            groupIdHelp: "{{ lang._('1 to 255, the same on every unit. Separates clusters that share a network; the shared addresses use the virtual MAC address 00:00:5e:00:01:<group ID>.') }}",
            password: "{{ lang._('HA Password') }}",
            passwordHint: "{{ lang._('Leave empty to keep the stored password') }}",
            passwordHelp: "{{ lang._('The same on every unit. Units prove it to each other when they join; it is not stored, only a key derived from it. Changing the group ID needs the password again.') }}",
            devicePriority: "{{ lang._('Device Priority') }}",
            priorityHelp: "{{ lang._('This unit only, 0 to 255: the unit with the highest priority becomes the primary.') }}",
            override: "{{ lang._('Override') }}",
            overrideHelp: "{{ lang._('On: the unit with the highest priority always takes the primary role back when it returns. Off: the current primary keeps its role after a failover.') }}",
            heartbeat: "{{ lang._('Heartbeat') }}",
            heartbeatHelp: "{{ lang._('Dedicated ports that connect the units (cable or isolated network). They carry the cluster communication, configuration and session synchronisation and get no IP addresses of their own.') }}",
            hbPorts: "{{ lang._('Heartbeat Interfaces') }}",
            hbPortsHelp: "{{ lang._('One port is enough, more add redundancy. Ports must not be assigned to an interface and have the same names on every unit.') }}",
            hbBundle: "{{ lang._('Heartbeat Connection') }}",
            hbBundleHelp: "{{ lang._('Direct cables between two units: traffic is spread over all ports. Through a switch: LACP when the switch supports it, otherwise the ports are used one at a time in the listed order.') }}",
            failoverSection: "{{ lang._('Failover') }}",
            monitored: "{{ lang._('Monitor Interfaces') }}",
            monitoredHelp: "{{ lang._('The primary hands over its role when one of these interfaces loses its link.') }}",
            sessionSync: "{{ lang._('Session Synchronisation') }}",
            sessionSyncHelp: "{{ lang._('Firewall sessions (incl. NAT) are copied to the other units, so connections continue after a failover. Proxy and inspection sessions and VPN tunnels are not resumed.') }}",
            howTitle: "{{ lang._('How the cluster works') }}",
            howText: "{{ lang._('The interface addresses are shared: the primary answers for them with a virtual MAC address, the other units take them over when it fails. Configuration changes are made on the primary and copied to every unit, except the host name and the device priority.') }}",
            manageText: "{{ lang._('To reach another unit without a management interface, use the console command ha manage followed by the member name (also in the web console).') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            member: "{{ lang._('Member') }}",
            role: "{{ lang._('Role') }}",
            priority: "{{ lang._('Priority') }}",
            configSync: "{{ lang._('Configuration Sync') }}",
            version: "{{ lang._('Version') }}",
            uptime: "{{ lang._('Uptime') }}",
            rolePrimary: "{{ lang._('Primary') }}",
            roleSecondary: "{{ lang._('Secondary') }}",
            roleInit: "{{ lang._('Starting') }}",
            roleUnreachable: "{{ lang._('Not reachable') }}",
            roleStandalone: "{{ lang._('Standalone') }}",
            standaloneText: "{{ lang._('This unit is not part of a cluster.') }}",
            thisUnit: "{{ lang._('This unit') }}",
            thisUnitShort: "{{ lang._('this unit') }}",
            syncSource: "{{ lang._('Source of the configuration') }}",
            syncInSync: "{{ lang._('In sync') }}",
            syncPending: "{{ lang._('Waiting') }}",
            syncWaiting: "{{ lang._('Waiting for the primary') }}",
            syncUnknown: "{{ lang._('Unknown') }}",
            syncError: "{{ lang._('Error') }}",
            sessionsOk: "{{ lang._('In sync') }}",
            sessionsBulk: "{{ lang._('Synchronising') }}",
            sessionsOff: "{{ lang._('Off') }}",
            failover: "{{ lang._('Fail over to another unit') }}",
            failoverConfirm: "{{ lang._('This unit hands over its primary role (and stays secondary until you undo it). Continue?') }}",
            failoverCancel: "{{ lang._('Undo failover') }}",
            resync: "{{ lang._('Synchronise configuration') }}",
            secondaryNotice: "{{ lang._('This unit is a secondary: its configuration comes from the primary. Make changes on the primary; changes made here are replaced by the next synchronisation (except the host name and the device priority).') }}",
            freshNotice: "{{ lang._('This unit has not joined a cluster yet. When a unit of the same group is running, this unit takes over its configuration (except the host name and the device priority).') }}",
            maintenanceNotice: "{{ lang._('This unit handed over its primary role (failover by an administrator).') }}",
            monitoredDown: "{{ lang._('Monitored interface without link') }}",
            peerIssue: "{{ lang._('Unit on the heartbeat network does not join:') }}",
            noMembers: "{{ lang._('No other units yet.') }}",
            mgmtInterface: "{{ lang._('Management Interface Reservation') }}",
            mgmtHelp: "{{ lang._('This unit only: an interface with its own address (and gateway) to reach this unit directly. It is never shared or failed over and keeps its own settings when the configuration is synchronised. A secondary can only be managed through it (or with ha manage from the primary).') }}",
            linkmonTargets: "{{ lang._('Remote Link Monitor') }}",
            linkmonHelp: "{{ lang._('Addresses the primary pings, one per row (e.g. the ISP gateway). When one of them stops answering, the primary hands over its role.') }}",
            addTarget: "{{ lang._('Add address') }}",
            linkmonThreshold: "{{ lang._('Failover Threshold') }}",
            linkmonThresholdHelp: "{{ lang._('Missed answers in a row (one ping every 10 seconds) before the primary hands over.') }}",
            linkmonFlip: "{{ lang._('Flip Timeout (minutes)') }}",
            linkmonFlipHelp: "{{ lang._('After a failover caused by the link monitor, the unit stays out of the primary role this long, so a flapping link does not move the role back and forth.') }}",
            linkmonDown: "{{ lang._('Remote link monitor: not reachable') }}",
            linkmonHold: "{{ lang._('This unit handed over its primary role because of the remote link monitor (flip timeout running).') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="ha_page"></div>
