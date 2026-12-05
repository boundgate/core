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
 # System > Configuration > Backup & Restore: tabs Backup, Restore and Remote Backup (shown when a backup provider
 # plugin is installed). Logic in js/policy_config/backup.js (OSPolicy.ConfigBackup).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_config.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_config/backup.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setUi({helpIcons: true});
        OSPolicy.setI18n({selectEntries: "{{ lang._('Select Entries') }}", noMatches: "{{ lang._('No matching entries') }}"});
        OSPolicy.ConfigBackup.init({
            backupTitle: "{{ lang._('Backup System Configuration') }}",
            backupHelp: "{{ lang._('Download the configuration of this firewall as a file.') }}",
            encryption: "{{ lang._('Encryption') }}",
            encryptionHelp: "{{ lang._('Encrypts the file with a password (AES-256). The password is needed to restore the file; it can not be recovered.') }}",
            password: "{{ lang._('Password') }}",
            passwordConfirm: "{{ lang._('Confirm password') }}",
            rrd: "{{ lang._('Include monitoring graph data') }}",
            rrdHelp: "{{ lang._('Adds the history of the system monitoring graphs (RRD data) to the file. The file gets larger.') }}",
            download: "{{ lang._('Download') }}",
            downloaded: "{{ lang._('Downloaded %s.') }}",
            restoreTitle: "{{ lang._('Restore System Configuration') }}",
            restoreHelp: "{{ lang._('Replace the configuration of this firewall with a configuration file, or restore selected areas of it.') }}",
            file: "{{ lang._('File') }}",
            upload: "{{ lang._('Upload') }}",
            noFile: "{{ lang._('No file selected') }}",
            passwordHint: "{{ lang._('Only for an encrypted file') }}",
            scope: "{{ lang._('Restore') }}",
            scopeAll: "{{ lang._('Whole configuration') }}",
            scopeAreas: "{{ lang._('Selected areas') }}",
            areas: "{{ lang._('Areas') }}",
            areasHelp: "{{ lang._('Only these parts of the file replace the current configuration. Objects they refer to (interfaces, addresses, certificates) are not restored with them: restoring the whole configuration is recommended.') }}",
            keepConsole: "{{ lang._('Keep console settings') }}",
            keepConsoleHelp: "{{ lang._('Keeps the console settings (serial or video console, speed) of this firewall instead of the ones in the file.') }}",
            flushHistory: "{{ lang._('Clear revision history') }}",
            flushHistoryHelp: "{{ lang._('Removes the configuration revisions of this firewall after the restore (System > Configuration > Revisions).') }}",
            reboot: "{{ lang._('Reboot after restore') }}",
            rebootHelp: "{{ lang._('Restarts the firewall so every service runs with the restored configuration.') }}",
            restore: "{{ lang._('Restore') }}",
            confirmAll: "{{ lang._('Replace the whole configuration of this firewall with the uploaded file? Settings that differ, including addresses and administrator accounts, change immediately.') }}",
            confirmAreas: "{{ lang._('Replace the selected areas of the configuration with the ones in the uploaded file?') }}",
            restored: "{{ lang._('The configuration was restored.') }}",
            rebooting: "{{ lang._('The firewall is restarting; this page reloads when it is back (about a minute).') }}",
            rebootLater: "{{ lang._('Reboot the firewall to apply it to every service.') }}",
            mismatch: "{{ lang._('The interfaces of the file do not match the ports of this firewall: assign them before rebooting.') }}",
            interfacesPage: "{{ lang._('Network > Interfaces') }}",
            saveTest: "{{ lang._('Save and test') }}",
            providerSaved: "{{ lang._('Settings saved.') }}",
            providerFiles: "{{ lang._('Backup completed, %s file(s) at the destination.') }}",
            providerNoFiles: "{{ lang._('The destination returned no files.') }}",
            storedSecret: "{{ lang._('Saved, leave empty to keep it') }}",
            resetTitle: "{{ lang._('Factory reset') }}",
            resetHelp: "{{ lang._('Returns this firewall to its factory settings and restarts it. A reset can not be undone.') }}",
            resetFull: "{{ lang._('Reset everything') }}",
            resetFullLan: "{{ lang._('The factory configuration is loaded: LAN address %s, WAN address by DHCP, all other interfaces unassigned.') }}",
            resetFullLogin: "{{ lang._('Sign in as root with the password boundgate; the setup wizard opens on the first sign-in.') }}",
            resetFullErase: "{{ lang._('Erased: all policies, objects, users and administrators, VPN, certificates, configuration revisions and logs.') }}",
            resetKeep: "{{ lang._('Reset but keep network access') }}",
            resetKeepKept: "{{ lang._('Kept: interfaces and their addresses, static routes and gateways, host name and DNS servers, local administrators, administrative access (GUI and SSH settings, Local-In policies) and the GUI certificate.') }}",
            resetKeepErase: "{{ lang._('Reset to factory settings: firewall policies, objects, users, VPN, DHCP, security profiles, other certificates and the configuration revisions.') }}",
            resetKeepNotes: "{{ lang._('Remote administrators and VPN tunnel interfaces are removed. The setup wizard is not shown again.') }}",
            resetBackup: "{{ lang._('Download a backup of the configuration first: it is the only way back to the current settings.') }}",
            resetBackupButton: "{{ lang._('Download backup') }}",
            resetButton: "{{ lang._('Factory reset') }}",
            resetFullConfirm: "{{ lang._('every setting of this firewall is erased and the factory configuration is loaded. The firewall restarts with the LAN address of the factory configuration; connections through it stop.') }}",
            resetKeepConfirm: "{{ lang._('every setting except network access and the local administrators is erased. The firewall restarts; traffic through it is blocked until new policies are added.') }}",
            resetIrreversible: "{{ lang._('This can not be undone without a backup.') }}",
            resetTypeHost: "{{ lang._('Type the host name of this firewall, %s, to confirm:') }}",
            resetConfirmButton: "{{ lang._('Reset and restart') }}",
            resetStarted: "{{ lang._('Factory reset started.') }}",
            resetFullDone: "{{ lang._('The firewall restarts with the factory configuration; it answers at https://%s on the LAN port in a few minutes.') }}",
            cancel: "{{ lang._('Cancel') }}",
            loading: "{{ lang._('Loading...') }}",
            requestFailed: "{{ lang._('The request failed.') }}"
        });
    });
</script>

<div class="content-box ospl-page pcf-page" id="pcf_page">
    <ul class="ospl-pagetabs" id="pcf_tabs" aria-label="{{ lang._('Backup & Restore') }}">
        <li class="active" data-panel="backup"><a href="#backup">{{ lang._('Backup') }}</a></li>
        <li data-panel="restore"><a href="#restore">{{ lang._('Restore') }}</a></li>
        <li data-panel="remote" hidden><a href="#remote">{{ lang._('Remote Backup') }}</a></li>
    </ul>
    <div class="pcf-tabpanel" id="pcf_panel_backup"></div>
    <div class="pcf-tabpanel" id="pcf_panel_restore" hidden></div>
    <div class="pcf-tabpanel" id="pcf_panel_remote" hidden></div>
</div>
