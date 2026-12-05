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
 # System > Firmware & Updates: Overview (firmware, security & data summary), Updates (every signature, list and
 # database: "Update all now", details / schedule per item), Firmware / Plugins / Packages (stock firmware API, see
 # firmware_view.js), Access Points (OpenWrt releases of the managed access points, policy_wifi/firmware.js) and
 # Update Settings (global schedule, source keys and providers, firmware mirror / release type).
 # Tabs by hash: (none) #firmware (#firmware-plugins, #firmware-packages) #access-points #security #settings (#settings-geoip,
 # #settings-av, #settings-firmware); the old #updates, #plugins and #packages still lead to their place.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_updates.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/firmware_view.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/updates_view.js') }}"></script>
{{ partial('OPNsense/PolicyWifi/firmware_assets') }}
<script>
    $(function () {
        OSPolicyUpdates.init({strings: {
            tileSecurity: "{{ lang._('Security services') }}",
            tileData: "{{ lang._('Data feeds') }}",
            tileProblems: "{{ lang._('Needs attention') }}",
            tileLastFull: "{{ lang._('Last full update') }}",
            tileFirmware: "{{ lang._('Firmware') }}",
            okOf: "{{ lang._('%s of %s up to date') }}",
            attentionCount: "{{ lang._('%s need(s) attention') }}",
            allCurrent: "{{ lang._('All current') }}",
            someAttention: "{{ lang._('Some need attention') }}",
            showProblems: "{{ lang._('Show them') }}",
            noProblems: "{{ lang._('Nothing failed or outdated') }}",
            never: "{{ lang._('Never') }}",
            nextUpdate: "{{ lang._('Next update: %s') }}",
            noSchedule: "{{ lang._('No update scheduled') }}",
            sideUpdates: "{{ lang._('Security & data updates') }}",
            nextLabel: "{{ lang._('Next update:') }}",
            updateAll: "{{ lang._('Update all now') }}",
            more: "{{ lang._('More update actions') }}",
            retryProblems: "{{ lang._('Update failed and outdated items') }}",
            checkFirmware: "{{ lang._('Check for firmware updates') }}",
            updatingItem: "{{ lang._('Updating %s...') }}",
            starting: "{{ lang._('Starting...') }}",
            doneOf: "{{ lang._('%s of %s done') }}",
            runningFor: "{{ lang._('started %s') }}",
            batchFailed: "{{ lang._('Finished, %s item(s) failed.') }}",
            batchOk: "{{ lang._('All updates finished.') }}",
            sideSchedule: "{{ lang._('Schedule') }}",
            changeSchedule: "{{ lang._('Change the update schedule') }}",
            sideProxy: "{{ lang._('Download proxy') }}",
            proxyOn: "{{ lang._('Configured in the system environment: %s') }}",
            proxyOff: "{{ lang._('Direct (no proxy)') }}",
            proxyHelp: "{{ lang._('The firmware has no proxy setting for these downloads; a proxy set in the configd environment (configd.conf.d) is used by them and shown here.') }}",
            sideRelated: "{{ lang._('Related pages') }}",
            linkFirmware: "{{ lang._('Firmware') }}",
            linkGeoip: "{{ lang._('GeoIP database source') }}",
            linkFeeds: "{{ lang._('Threat feeds') }}",
            linkAliases: "{{ lang._('Firewall aliases') }}",
            linkProfiles: "{{ lang._('Security profiles') }}",
            schedOff: "{{ lang._('Scheduled updates are off') }}",
            schedAuto: "{{ lang._('Automatic: each item at its recommended interval') }}",
            schedEvery: "{{ lang._('Every %s hours') }}",
            schedDaily: "{{ lang._('Daily at %s') }}",
            schedWeekly: "{{ lang._('Weekly on %s at %s') }}",
            weekdays: ["{{ lang._('Sunday') }}", "{{ lang._('Monday') }}", "{{ lang._('Tuesday') }}", "{{ lang._('Wednesday') }}", "{{ lang._('Thursday') }}", "{{ lang._('Friday') }}", "{{ lang._('Saturday') }}"],
            stRunning: "{{ lang._('Updating') }}",
            stQueued: "{{ lang._('Queued') }}",
            stWarning: "{{ lang._('Attention') }}",
            stUpdatesAvailable: "{{ lang._('Updates available') }}",
            st_ok: "{{ lang._('Up to date') }}",
            st_valid: "{{ lang._('Valid until %s') }}",
            st_expiring: "{{ lang._('Expires %s') }}",
            st_expired: "{{ lang._('Expired %s') }}",
            notUpdatable: "{{ lang._('Certificates are not downloaded, so there is nothing to update. Renew or replace them on their own page (see Details).') }}",
            st_outdated: "{{ lang._('Outdated') }}",
            st_failed: "{{ lang._('Failed') }}",
            st_disabled: "{{ lang._('Not in use') }}",
            st_not_installed: "{{ lang._('Not installed') }}",
            st_info: "{{ lang._('Info') }}",
            st_warning: "{{ lang._('Attention') }}",
            terms: "{{ lang._('Terms') }}",
            nonCommercial: "{{ lang._('non-commercial') }}",
            manualOnly: "{{ lang._('Manual only') }}",
            colName: "{{ lang._('Name') }}",
            colStatus: "{{ lang._('Status') }}",
            colVersion: "{{ lang._('Version') }}",
            colContent: "{{ lang._('Content date') }}",
            colEntries: "{{ lang._('Entries') }}",
            colChecked: "{{ lang._('Last check') }}",
            colUpdated: "{{ lang._('Last update') }}",
            colNext: "{{ lang._('Next update') }}",
            colSchedule: "{{ lang._('Schedule') }}",
            colSource: "{{ lang._('Source') }}",
            colSize: "{{ lang._('Size') }}",
            viewCategory: "{{ lang._('By category') }}",
            viewAll: "{{ lang._('All') }}",
            updateNow: "{{ lang._('Update now') }}",
            updateNowHelp: "{{ lang._('Update the selected items now') }}",
            details: "{{ lang._('Details') }}",
            diagDetails: "{{ lang._('Technical details') }}",
            selectFirst: "{{ lang._('Select one or more items first.') }}",
            autoOn: "{{ lang._('Turn automatic updates on') }}",
            autoOff: "{{ lang._('Turn automatic updates off') }}",
            openPage: "{{ lang._('Open %s') }}",
            noItems: "{{ lang._('No items.') }}",
            close: "{{ lang._('Close') }}",
            loadFailed: "{{ lang._('The update status could not be loaded.') }}",
            nothingToDo: "{{ lang._('Nothing to update.') }}",
            runFailed: "{{ lang._('The update could not be started.') }}",
            saveFailed: "{{ lang._('The change could not be saved.') }}",
            everyDays: "{{ lang._('every %s d') }}",
            everyHours: "{{ lang._('every %s h') }}",
            optIn: "{{ lang._('opt-in') }}",
            updateSource: "{{ lang._('Update this source now') }}",
            autoUpdates: "{{ lang._('Automatic updates') }}",
            interval: "{{ lang._('Interval') }}",
            useGlobal: "{{ lang._('Use the global schedule') }}",
            moduleSetting: "{{ lang._('Stored with the module settings (%s).') }}",
            scheduledBy: "{{ lang._('Updated by') }}",
            byUpdates: "{{ lang._('This page (update scheduler)') }}",
            byStock: "{{ lang._('System (built-in job)') }}",
            byManual: "{{ lang._('On request only') }}",
            byNone: "{{ lang._('Not updated, information only') }}",
            noHistory: "{{ lang._('No update was run from this page yet.') }}",
            colTime: "{{ lang._('Time') }}",
            colResult: "{{ lang._('Result') }}",
            colTrigger: "{{ lang._('Started by') }}",
            colDuration: "{{ lang._('Duration') }}",
            colMessage: "{{ lang._('Message') }}",
            trManual: "{{ lang._('Update now') }}",
            trScheduled: "{{ lang._('Schedule') }}",
            trAll: "{{ lang._('Update all') }}",
            secStatus: "{{ lang._('Status') }}",
            secSchedule: "{{ lang._('Automatic updates') }}",
            secSource: "{{ lang._('Source and licence') }}",
            secItems: "{{ lang._('Contents (%s)') }}",
            secHistory: "{{ lang._('Recent updates') }}",
            expires: "{{ lang._('Expires') }}",
            lastMessage: "{{ lang._('Last result') }}",
            srcName: "{{ lang._('Provider') }}",
            srcUrl: "{{ lang._('Download address') }}",
            srcLicence: "{{ lang._('Licence / terms') }}",
            srcAttribution: "{{ lang._('Attribution') }}",
            openModule: "{{ lang._('Open settings') }}",
            relNow: "{{ lang._('just now') }}",
            relMin: "{{ lang._('%s min') }}",
            relHours: "{{ lang._('%s h') }}",
            relDays: "{{ lang._('%s days') }}",
            relAgo: "{{ lang._('%s ago') }}",
            relIn: "{{ lang._('in %s') }}",
            setUpdates: "{{ lang._('Security & data updates') }}",
            scheduled: "{{ lang._('Scheduled updates') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            modeAuto: "{{ lang._('Automatic') }}",
            modeEvery: "{{ lang._('Every') }}",
            modeDaily: "{{ lang._('Daily') }}",
            modeWeekly: "{{ lang._('Weekly') }}",
            autoHelp: "{{ lang._('Every item is updated at its recommended interval, e.g. antivirus signatures every 4 hours, IPS signatures daily, internet services hourly (each source keeps its own cadence).') }}",
            every: "{{ lang._('Every') }}",
            hours: "{{ lang._('Hours') }}",
            hoursUnit: "{{ lang._('hours') }}",
            everyHelp: "{{ lang._('Items without an interval of their own are updated this often.') }}",
            at: "{{ lang._('at') }}",
            atTime: "{{ lang._('Time') }}",
            weekday: "{{ lang._('Day') }}",
            dailyHelp: "{{ lang._('Items without an interval of their own are updated once a day at this time; items with a shorter interval of their own keep it.') }}",
            weeklyHelp: "{{ lang._('Items without an interval of their own are updated once a week at this time; items with a shorter interval of their own keep it.') }}",
            notifyLabel: "{{ lang._('Notifications') }}",
            notifyText: "{{ lang._('Show failed and outdated updates in the notifications') }}",
            notifyHelp: "{{ lang._('The bell in the header lists the items whose last update failed or whose data is outdated.') }}",
            apply: "{{ lang._('Apply') }}",
            saved: "{{ lang._('Saved') }}",
            itemSchedules: "{{ lang._('Schedule per item') }}",
            schedulesHelp: "{{ lang._('Items updated by the system itself (aliases, GeoIP, bogons) keep their built-in jobs; their interval is set per item in the details.') }}",
            total: "{{ lang._('Total') }}",
            secUpdates: "{{ lang._('Security Updates') }}",
            openUpdates: "{{ lang._('All updates') }}",
            updateAllHelp: "{{ lang._('Update all covers signatures, lists and databases only. Firmware is never updated by it: see the Firmware tab.') }}",
            attentionTitle: "{{ lang._('Needs attention (%s)') }}",
            showFull: "{{ lang._('Show full message') }}",
            showShort: "{{ lang._('Show less') }}",
            loading: "{{ lang._('Loading...') }}",
            secSources: "{{ lang._('Sources and keys') }}",
            keyStoredPh: "{{ lang._('(stored)') }}",
            removeKey: "{{ lang._('Remove the stored key') }}",
            keepKey: "{{ lang._('Keep the stored key') }}",
            keyWillBeRemoved: "{{ lang._('The stored key is removed when you apply.') }}",
            keyStored: "{{ lang._('A key is stored. Leave empty to keep it.') }}",
            tokenStored: "{{ lang._('A token is stored. Leave empty to keep it.') }}",
            srcGeoip: "{{ lang._('GeoIP database') }}",
            geoProvider: "{{ lang._('Database source') }}",
            geoNone: "{{ lang._('None (Geography addresses stay empty)') }}",
            geoIpinfo: "{{ lang._('ipinfo Lite (free, token)') }}",
            geoMaxmind: "{{ lang._('MaxMind GeoLite2 Country (free, licence key)') }}",
            geoCustom: "{{ lang._('Custom URL') }}",
            geoHelp: "{{ lang._('Used by Geography addresses (Policy & Objects: Addresses) and, with ipinfo, by the IP information database of Log & Report.') }}",
            accessToken: "{{ lang._('Access token') }}",
            tokenIpinfo: "{{ lang._('Paste the token of your ipinfo.io account.') }}",
            tokenMaxmind: "{{ lang._('Paste the licence key of your MaxMind account.') }}",
            downloadUrl: "{{ lang._('Download URL') }}",
            customUrlHelp: "{{ lang._('A MaxMind GeoLite2 Country CSV zip or an ipinfo CSV (gzip) with network and country_code columns.') }}",
            srcCity: "{{ lang._('City level locations') }}",
            cityUse: "{{ lang._('MaxMind GeoLite2 City') }}",
            cityText: "{{ lang._('City-level locations (MaxMind GeoLite2 City)') }}",
            cityHelp: "{{ lang._('An extra source for the VPN Map: peers and this firewall are placed at their approximate city when the address is in the database, else at their country from the IP information database (IPinfo stays the main IP data). Needs a free MaxMind account (GeoLite2 End User License Agreement); downloaded weekly, about 60 MB.') }}",
            cityAccount: "{{ lang._('Account ID') }}",
            cityAccountHelp: "{{ lang._('The numeric account ID of your MaxMind account (Manage License Keys).') }}",
            cityKey: "{{ lang._('Licence key') }}",
            cityKeyHelp: "{{ lang._('Paste a licence key of your MaxMind account.') }}",
            cityKeyFromGeoip: "{{ lang._('Empty: the licence key of the MaxMind GeoIP source is used.') }}",
            srcAv: "{{ lang._('AntiVirus database') }}",
            hashFeed: "{{ lang._('MalwareBazaar feed') }}",
            hashFeedText: "{{ lang._('Download the hashes of new malware samples') }}",
            hashFeedHelp: "{{ lang._('MalwareBazaar (abuse.ch) publishes the SHA-256 hashes of new malware samples. The export needs a free Auth-Key (abuse.ch authentication portal) and is provided under the abuse.ch fair use terms; commercial or for-profit use may need a subscription.') }}",
            authKey: "{{ lang._('Auth-Key') }}",
            authKeyHelp: "{{ lang._('Paste the Auth-Key from your abuse.ch account.') }}",
            retention: "{{ lang._('Keep hashes') }}",
            days: "{{ lang._('days') }}",
            retentionHelp: "{{ lang._('Feed hashes and learned hashes older than this are removed (learned: since the last detection). At most 250,000 feed and 10,000 learned hashes are kept.') }}",
            avStatus: "{{ lang._('Installed') }}",
            avSigs: "{{ lang._('Virus signatures: %s') }}",
            avNoEngine: "{{ lang._('Virus signatures: antivirus engine not installed') }}",
            avHashes: "{{ lang._('hash list: %s built-in, %s feed, %s learned') }}",
            keysNote: "{{ lang._('Keys and tokens are stored in the configuration and never shown again. A new key or source is used for a download right after Apply.') }}",
            noSources: "{{ lang._('No source needs a key.') }}"
        }});
        OSPolicyFirmware.init({strings: {
            fwTitle: "{{ lang._('Firmware') }}",
            loading: "{{ lang._('Loading...') }}",
            loadFailed: "{{ lang._('The firmware status could not be loaded.') }}",
            saveFailed: "{{ lang._('The change could not be saved.') }}",
            close: "{{ lang._('Close') }}",
            cancel: "{{ lang._('Cancel') }}",
            continue: "{{ lang._('Continue') }}",
            nothingFound: "{{ lang._('Nothing found.') }}",
            busy: "{{ lang._('Another firmware action is still running.') }}",
            startFailed: "{{ lang._('The action could not be started.') }}",
            starting: "{{ lang._('Starting...') }}",
            running: "{{ lang._('Running, do not leave this page...') }}",
            runningJob: "{{ lang._('Firmware action in progress') }}",
            finished: "{{ lang._('Finished.') }}",
            rebootTitle: "{{ lang._('Performing reboot to finish this update') }}",
            rebootWait: "{{ lang._('The system is being rebooted at the moment, please wait...') }}",
            rebootingNow: "{{ lang._('Rebooting...') }}",
            checking: "{{ lang._('Checking...') }}",
            checkNow: "{{ lang._('Check for updates') }}",
            checkFailed: "{{ lang._('Update check failed') }}",
            checkFirst: "{{ lang._('No update check yet. Check for updates to see what is available.') }}",
            notChecked: "{{ lang._('Not checked') }}",
            upToDate: "{{ lang._('Up to date') }}",
            updatesAvailable: "{{ lang._('%s update(s) available') }}",
            upgradeAvailable: "{{ lang._('Upgrade to %s available') }}",
            rebootRequired: "{{ lang._('Reboot required') }}",
            never: "{{ lang._('Never') }}",
            build: "{{ lang._('Build') }}",
            series: "{{ lang._('Series') }}",
            osVersion: "{{ lang._('Operating system') }}",
            arch: "{{ lang._('Architecture') }}",
            releaseType: "{{ lang._('Support tier') }}",
            tier: "{{ lang._('Tier %s') }}",
            mirror: "{{ lang._('Mirror') }}",
            repositories: "{{ lang._('Repositories') }}",
            lastCheck: "{{ lang._('Last check') }}",
            licence: "{{ lang._('Licence') }}",
            licenceOf: "{{ lang._('Licence: %s') }}",
            plugins: "{{ lang._('Plugins installed') }}",
            ospolicy: "{{ lang._('Boundgate') }}",
            ospolicyPkg: "{{ lang._('Package, version %s') }}",
            ospolicyDesc: "{{ lang._('Boundgate user interface and services (this interface). Installed manually, not managed by the package manager.') }}",
            manualInstall: "{{ lang._('Manual installation') }}",
            productDesc: "{{ lang._('Boundgate core package: user interface, services and the platform it is based on.') }}",
            manualInstallShort: "{{ lang._('Installed manually (not a package). A firmware update may replace changed upstream files: install Boundgate again after it.') }}",
            manualInstallWarn: "{{ lang._('Boundgate is installed manually, not as a package: the update may replace upstream files it changed. Install Boundgate again after the update.') }}",
            openFirmware: "{{ lang._('Firmware details') }}",
            currentVersion: "{{ lang._('Current version') }}",
            availableUpdates: "{{ lang._('Available updates') }}",
            newVersions: "{{ lang._('(package updates only)') }}",
            majorUpgrade: "{{ lang._('major upgrade') }}",
            colPackage: "{{ lang._('Package') }}",
            colCurrent: "{{ lang._('Current version') }}",
            colNew: "{{ lang._('New version') }}",
            colAction: "{{ lang._('Action') }}",
            colRepo: "{{ lang._('Repository') }}",
            colVersion: "{{ lang._('Version') }}",
            colDate: "{{ lang._('Date') }}",
            colName: "{{ lang._('Name') }}",
            colSize: "{{ lang._('Size') }}",
            colStatus: "{{ lang._('Status') }}",
            colDesc: "{{ lang._('Description') }}",
            reasonObsolete: "{{ lang._('obsolete') }}",
            updateFirmware: "{{ lang._('Update firmware') }}",
            updateReboot: "{{ lang._('Update and reboot') }}",
            updateNow: "{{ lang._('Update now') }}",
            upgradeTo: "{{ lang._('Upgrade to %s') }}",
            upgradeNow: "{{ lang._('Upgrade and reboot') }}",
            updateTitle: "{{ lang._('Update firmware') }}",
            upgradeTitle: "{{ lang._('Upgrade firmware to %s') }}",
            upgradeNotes: "{{ lang._('Upgrade instructions') }}",
            neverAutomatic: "{{ lang._('Firmware is only updated from here, after your confirmation.') }}",
            pkgCount: "{{ lang._('(%s packages)') }}",
            setsCount: "{{ lang._('(%s sets)') }}",
            rebootUpdate: "{{ lang._('The firewall will reboot directly after this firmware update.') }}",
            rebootMajor: "{{ lang._('The firewall will download all firmware sets and reboot multiple times for this upgrade. All operating system files and packages will be reinstalled as a consequence. This may take several minutes to complete.') }}",
            noRebootUpdate: "{{ lang._('No reboot is needed, but services restart during the update and connections may drop for a moment.') }}",
            stepBackup: "{{ lang._('Download a backup of the current configuration.') }}",
            downloadBackup: "{{ lang._('Download configuration backup') }}",
            backupStarted: "{{ lang._('Download started') }}",
            skipBackup: "{{ lang._('Continue without a new backup') }}",
            ackReboot: "{{ lang._('I understand that the firewall reboots and is unavailable meanwhile.') }}",
            ackRestart: "{{ lang._('I understand that services restart during the update.') }}",
            releaseNotes: "{{ lang._('Release notes') }}",
            noChangelog: "{{ lang._('Check for updates to load the release notes.') }}",
            noNotes: "{{ lang._('No release notes available for this version.') }}",
            viewNotes: "{{ lang._('View') }}",
            hideNotes: "{{ lang._('Hide') }}",
            installed: "{{ lang._('installed') }}",
            showAllVersions: "{{ lang._('Show all %s versions') }}",
            activityLog: "{{ lang._('Last firmware action') }}",
            noLog: "{{ lang._('No previous action log found.') }}",
            upgradeLog: "{{ lang._('Upgrade log') }}",
            audit: "{{ lang._('Run audit') }}",
            auditHealth: "{{ lang._('Health') }}",
            auditConnection: "{{ lang._('Connectivity') }}",
            auditSecurity: "{{ lang._('Security') }}",
            auditCleanup: "{{ lang._('Cleanup') }}",
            backup: "{{ lang._('Backup') }}",
            backupHelp: "{{ lang._('Download a configuration backup before you update.') }}",
            backupPage: "{{ lang._('Configuration backups') }}",
            related: "{{ lang._('Related pages') }}",
            linkFwSettings: "{{ lang._('Mirror and release type') }}",
            linkPkgLog: "{{ lang._('Package log') }}",
            linkStock: "{{ lang._('Original firmware page') }}",
            search: "{{ lang._('Search') }}",
            shownOf: "{{ lang._('%s of %s') }}",
            noMatches: "{{ lang._('No matching entries.') }}",
            filterInstalled: "{{ lang._('Installed') }}",
            filterAvailable: "{{ lang._('Available') }}",
            filterAll: "{{ lang._('All') }}",
            misconfigured: "{{ lang._('misconfigured') }}",
            missing: "{{ lang._('missing') }}",
            orphaned: "{{ lang._('orphaned') }}",
            available: "{{ lang._('available') }}",
            info: "{{ lang._('Details') }}",
            install: "{{ lang._('Install') }}",
            installTitle: "{{ lang._('Install plugin') }}",
            installMsg: "{{ lang._('Install %s (version %s)?') }}",
            installing: "{{ lang._('Installing %s') }}",
            thirdParty: "{{ lang._('This software package is provided by an external vendor, for more information contact the author') }}",
            remove: "{{ lang._('Remove') }}",
            removeTitle: "{{ lang._('Confirm removal') }}",
            removeMsg: "{{ lang._('Do you really want to remove the plugin %s?') }}",
            removing: "{{ lang._('Removing %s') }}",
            pluginsBroken: "{{ lang._('Plugins out of sync with the configuration: %s') }}",
            syncPlugins: "{{ lang._('Install missing plugins') }}",
            syncPluginsMsg: "{{ lang._('Install the plugins of the configuration that are missing on this firewall?') }}",
            resyncPlugins: "{{ lang._('Reset plugin configuration') }}",
            resyncPluginsMsg: "{{ lang._('Make the configuration list the plugins that are installed now?') }}",
            pluginsCheckFirst: "{{ lang._('Check for updates to view available plugins.') }}",
            packagesHelp: "{{ lang._('Installed packages, for reference. Reinstall and lock are for troubleshooting: a locked package is not updated.') }}",
            showAllPackages: "{{ lang._('Show all %s packages') }}",
            locked: "{{ lang._('locked') }}",
            lockedHelp: "{{ lang._('Locked packages are not updated') }}",
            lock: "{{ lang._('Lock') }}",
            unlock: "{{ lang._('Unlock') }}",
            lockMsg: "{{ lang._('Lock %s? It is not updated while it is locked.') }}",
            unlockMsg: "{{ lang._('Unlock %s? It is updated again with the firmware.') }}",
            reinstall: "{{ lang._('Reinstall') }}",
            reinstallTitle: "{{ lang._('Reinstall package') }}",
            reinstallMsg: "{{ lang._('Reinstall %s from the repository?') }}",
            reinstallReboot: "{{ lang._('The firewall will reboot directly after this set reinstall.') }}",
            reinstallRebootBtn: "{{ lang._('Reinstall and reboot') }}",
            reinstalling: "{{ lang._('Reinstalling %s') }}",
            fwSettings: "{{ lang._('Firmware') }}",
            custom: "{{ lang._('(custom)') }}",
            releaseTypeLabel: "{{ lang._('Release type') }}",
            releaseTypeHelp: "{{ lang._('Community releases, business edition (subscription) or development snapshots.') }}",
            mirrorHelp: "{{ lang._('Server the firmware and plugins are downloaded from.') }}",
            flavour: "{{ lang._('Flavour') }}",
            flavourHelp: "{{ lang._('Alternative package flavour (cryptography library).') }}",
            subscription: "{{ lang._('Subscription') }}",
            subscriptionHelp: "{{ lang._('Subscription key of the business edition.') }}",
            keyStored: "{{ lang._('A key is stored. Leave empty to keep it.') }}",
            keyStoredPh: "{{ lang._('(stored)') }}",
            removeKey: "{{ lang._('Remove the stored key') }}",
            keepKey: "{{ lang._('Keep the stored key') }}",
            keyWillBeRemoved: "{{ lang._('The stored key is removed when you apply.') }}",
            reboot: "{{ lang._('Reboot') }}",
            rebootAlways: "{{ lang._('Always reboot after a successful update') }}",
            auxRepo: "{{ lang._('Repository') }}",
            auxRepoText: "{{ lang._('Activate the auxiliary packages repository') }}",
            fwSettingsNote: "{{ lang._('Changes take effect with the next update check; switching the release type or mirror needs a firmware update afterwards, which can include a reboot.') }}"
        }});
    });
</script>

<div class="opu-page">
    <ul class="ospl-pagetabs opu-tabs" id="opu_tabs" role="tablist" aria-label="{{ lang._('Firmware & Updates') }}">
        <li class="active" role="presentation"><a href="#" data-tab="overview" role="tab" aria-selected="true" aria-controls="opu_tab_overview">{{ lang._('Overview') }}</a></li>
        <li role="presentation"><a href="#firmware" data-tab="firmware" role="tab" aria-selected="false" aria-controls="opu_tab_firmware">{{ lang._('Firmware') }}</a></li>
        <li role="presentation"><a href="#access-points" data-tab="aps" role="tab" aria-selected="false" aria-controls="opu_tab_aps">{{ lang._('Access Points') }}</a></li>
        <li role="presentation"><a href="#security" data-tab="security" role="tab" aria-selected="false" aria-controls="opu_tab_security">{{ lang._('Security Updates') }}</a></li>
        <li role="presentation"><a href="#settings" data-tab="settings" role="tab" aria-selected="false" aria-controls="opu_tab_settings">{{ lang._('Update Settings') }}</a></li>
    </ul>

    <div id="opu_tab_overview" class="opu-tab" role="tabpanel">
        <div class="opu-ov-cards">
            <section id="opu_ov_fw" class="content-box opu-ov-card"></section>
            <section id="opu_ov_data" class="content-box opu-ov-card"></section>
            <section id="opu_ov_aps" class="content-box opu-ov-card opu-ov-card--aps" hidden></section>
        </div>
        <section id="opu_ov_attention" class="content-box opu-main opu-ov-attention"></section>
    </div>

    <div id="opu_tab_firmware" class="opu-tab" role="tabpanel" hidden>
        <div class="opu-pills opu-fwswitch" role="group" aria-label="{{ lang._('Firmware') }}">
            <button type="button" class="opu-pill is-active" data-sub="updates" aria-pressed="true">{{ lang._('Updates') }}</button>
            <button type="button" class="opu-pill" data-sub="plugins" aria-pressed="false">{{ lang._('Plugins') }}</button>
            <button type="button" class="opu-pill" data-sub="packages" aria-pressed="false">{{ lang._('Packages') }}</button>
        </div>
        <div id="opu_fw_updates"></div>
        <div id="opu_fw_plugins" hidden></div>
        <div id="opu_fw_packages" hidden></div>
    </div>

    <div id="opu_tab_aps" class="opu-tab" role="tabpanel" hidden>
        <section id="opu_aps" class="content-box opu-main"></section>
    </div>

    <div id="opu_tab_security" class="opu-tab" role="tabpanel" hidden>
        <div id="opu_tiles" class="opu-tiles"></div>
        <div id="opu_notice" class="opu-notice" hidden></div>
        <div class="opu-layout">
            <div class="opu-main content-box">
                <div class="opu-pills" role="group" aria-label="{{ lang._('Filter') }}">
                    <button type="button" class="opu-pill is-active" data-filter="all" aria-pressed="true">{{ lang._('All') }}</button>
                    <button type="button" class="opu-pill" data-filter="active" aria-pressed="false">{{ lang._('In use') }}</button>
                    <button type="button" class="opu-pill" data-filter="problems" aria-pressed="false">{{ lang._('Needs attention') }}</button>
                </div>
                <div id="opu_list" class="ospl-page opu-list"></div>
            </div>
            <aside id="opu_side" class="opu-side" aria-label="{{ lang._('Security & data updates') }}"></aside>
        </div>
    </div>


    <div id="opu_tab_settings" class="opu-tab" role="tabpanel" hidden>
        <div class="opu-layout">
            <div id="opu_settings_form" class="opu-main content-box opu-settings"></div>
            <aside id="opu_settings_side" class="opu-side"></aside>
        </div>
    </div>
</div>
