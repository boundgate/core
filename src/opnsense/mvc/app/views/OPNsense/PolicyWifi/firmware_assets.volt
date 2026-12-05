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
 # WiFi Controller: access point firmware component (www/js/policy_wifi/firmware.js) with its strings; included by
 # System > Firmware & Updates (tab Access points) and WiFi Controller > Managed APs. Needs list_assets first.
 #}
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_wifi_firmware.css') }}">
<script src="{{ asset.url('/ui/js/policy_wifi/firmware.js') }}"></script>
<script>
    OSPolicyWifiFirmware.setStrings({
        title: "{{ lang._('Access point firmware') }}",
        subtitle: "{{ lang._('OpenWrt releases of the managed access points') }}",
        accessPoints: "{{ lang._('Access points') }}",
        loading: "{{ lang._('Loading...') }}",
        loadFailed: "{{ lang._('The access point firmware status could not be loaded.') }}",
        noAccess: "{{ lang._('Your administrator profile has no access to the WiFi Controller.') }}",
        noAps: "{{ lang._('No managed access points.') }}",
        nAvailable: "{{ lang._('Update available for %s of %s access points') }}",
        allCurrent: "{{ lang._('All %s access points up to date') }}",
        oneAvailable: "{{ lang._('Update available for the access point') }}",
        oneCurrent: "{{ lang._('The access point is up to date') }}",
        nManual: "{{ lang._('%s need a manual upgrade') }}",
        lastCheck: "{{ lang._('last check %s') }}",
        never: "{{ lang._('never') }}", justNow: "{{ lang._('just now') }}",
        minAgo: "{{ lang._('%s min ago') }}", hoursAgo: "{{ lang._('%s h ago') }}",
        checkNow: "{{ lang._('Check now') }}", checking: "{{ lang._('Checking...') }}",
        checkFailed: "{{ lang._('The check failed.') }}",
        checkError: "{{ lang._('Available releases unknown: %s') }}",
        upgrade: "{{ lang._('Upgrade') }}", upgradeAll: "{{ lang._('Upgrade all') }}", upgradeAllN: "{{ lang._('Upgrade all (%s)') }}",
        upgradeTitle: "{{ lang._('Upgrade access point firmware') }}",
        upgradeAllTitle: "{{ lang._('Upgrade all access points') }}",
        confirmOne: "{{ lang._('Upgrade %s from OpenWrt %s to %s?') }}",
        confirmAll: "{{ lang._('Upgrade %s access points one after the other:') }}",
        fromTo: "{{ lang._('%s: %s to %s') }}",
        confirmHelp: "{{ lang._('Each access point installs the new release and restarts; its clients are disconnected for a few minutes. Settings and the adoption are kept, and the controller sends the configuration again when the access point is back. The next access point starts only when the previous one is back online with its SSIDs; the run stops at the first failure.') }}",
        cancel: "{{ lang._('Cancel') }}", close: "{{ lang._('Close') }}",
        startFailed: "{{ lang._('The upgrade could not be started.') }}",
        colName: "{{ lang._('Access point') }}", colModel: "{{ lang._('Model') }}", colCurrent: "{{ lang._('Installed') }}",
        colAvailable: "{{ lang._('Available') }}", colStatus: "{{ lang._('Status') }}", colChecked: "{{ lang._('Last check') }}",
        current: "{{ lang._('Up to date') }}", available: "{{ lang._('Update available') }}", availableShort: "{{ lang._('%s available') }}",
        manual: "{{ lang._('Manual upgrade needed') }}", howTo: "{{ lang._('How to upgrade') }}",
        reason_too_old: "{{ lang._('OpenWrt older than 24.10: install a current release once by hand, after that the controller upgrades it.') }}",
        reason_snapshot: "{{ lang._('Development snapshot: upgrade it by hand.') }}",
        reason_unknown_release: "{{ lang._('The installed release is not known.') }}",
        unreachable: "{{ lang._('Not reachable') }}", notChecked: "{{ lang._('Not checked') }}",
        failed: "{{ lang._('Upgrade failed') }}", upgrading: "{{ lang._('Upgrading') }}", queued: "{{ lang._('Queued') }}",
        newestSeries: "{{ lang._('newer series: %s') }}",
        phase_building: "{{ lang._('Getting the image') }}", phase_downloading: "{{ lang._('Downloading the image') }}",
        phase_uploading: "{{ lang._('Copying the image') }}", phase_flashing: "{{ lang._('Installing') }}",
        phase_rebooting: "{{ lang._('Restarting') }}", phase_configuring: "{{ lang._('Sending the configuration') }}",
        jobStarting: "{{ lang._('Upgrade starting...') }}",
        jobRunning: "{{ lang._('Upgrading %s: %s') }}",
        jobQueue: "{{ lang._('order: %s') }}",
        jobDone: "{{ lang._('Upgrade finished %s: %s') }}",
        jobNothing: "{{ lang._('Upgrade run finished %s: nothing to upgrade') }}",
        jobFailed: "{{ lang._('Upgrade run stopped %s: %s') }}",
        jobInterrupted: "{{ lang._('The last upgrade run was interrupted (the firewall restarted?). Check the access points and start it again.') }}",
        help: "{{ lang._('The access points are upgraded with OpenWrt\'s attended sysupgrade: an image for the exact device with its installed packages, from the OpenWrt upgrade server. Access points with owut and internet access build it themselves, the others get it through the firewall. The release is checked daily.') }}",
        events: "{{ lang._('Recent firmware events') }}",
        ev_upgrading: "{{ lang._('upgrading') }}", ev_rebooting: "{{ lang._('restarting') }}", ev_online: "{{ lang._('back online') }}",
        ev_failed: "{{ lang._('failed') }}",
        settings: "{{ lang._('Settings') }}",
        series: "{{ lang._('Upgrade to') }}",
        seriesRelease: "{{ lang._('Newest release of the installed series') }}",
        seriesNewest: "{{ lang._('Newest release series') }}",
        seriesHelp: "{{ lang._('A new release series (e.g. 24.10 to 25.12) is only installed by access points with owut and internet access; the others stay on the newest release of their series.') }}",
        autoUpgrade: "{{ lang._('Automatic upgrades') }}",
        autoText: "{{ lang._('Upgrade in a maintenance window') }}",
        autoHelp: "{{ lang._('At the start of the window the access points with an available release are upgraded one after the other; none is started after the end of the window.') }}",
        days: "{{ lang._('Days') }}", windowStart: "{{ lang._('Start') }}", windowEnd: "{{ lang._('End') }}",
        weekdays: ["{{ lang._('Sun') }}", "{{ lang._('Mon') }}", "{{ lang._('Tue') }}", "{{ lang._('Wed') }}", "{{ lang._('Thu') }}", "{{ lang._('Fri') }}", "{{ lang._('Sat') }}"],
        save: "{{ lang._('Save') }}", saved: "{{ lang._('Saved') }}", saveFailed: "{{ lang._('The change could not be saved.') }}"
    });
</script>
