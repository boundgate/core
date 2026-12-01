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
 # System: Administrators, logic in js/policy_admin/admins.js
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_admin.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_admin/admins.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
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
            notFound: "{{ lang._('The requested item does not exist (anymore).') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            addEntry: "{{ lang._('Add') }}",
            save: "{{ lang._('OK') }}",
            createNew: "{{ lang._('Create New') }}",
            view: "{{ lang._('View') }}",
            readOnly: "{{ lang._('Read only') }}",
            readOnlyNote: "{{ lang._('Read only: your administrator profile allows viewing, not changing.') }}"
        });
        OSPolicy.Admins.init({
            driftTitle: "{{ lang._('The stock users and groups differ from the administrators and admin profiles') }}",
            driftManual: "{{ lang._('not changed by Re-sync') }}",
            driftHelp: "{{ lang._('Probably changed on System: Access: Users / Groups / Privileges (To Sort). Re-sync writes privileges, login shell and the admins / shelladmins memberships from the admin profiles again (also done by every save here or on Admin Profiles).') }}",
            driftResync: "{{ lang._('Re-sync') }}",
            name: "{{ lang._('Name') }}",
            trustedHosts: "{{ lang._('Trusted Hosts') }}",
            anyHost: "{{ lang._('any') }}",
            profile: "{{ lang._('Profile') }}",
            type: "{{ lang._('Type') }}",
            local: "{{ lang._('Local') }}",
            twoFactor: "{{ lang._('Two-factor Authentication') }}",
            access: "{{ lang._('Access') }}",
            status: "{{ lang._('Status') }}",
            expiry: "{{ lang._('Expiry') }}",
            lastLogin: "{{ lang._('Last login') }}",
            comments: "{{ lang._('Comments') }}",
            byProfile: "{{ lang._('By profile') }}",
            flat: "{{ lang._('List') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            expired: "{{ lang._('Expired') }}",
            missing: "{{ lang._('User missing') }}",
            you: "{{ lang._('you') }}",
            empty: "{{ lang._('No administrators.') }}",
            createNew: "{{ lang._('Create New') }}",
            hostInvalid: "{{ lang._('Enter an address, a network (192.0.2.0/24, 2001:db8::/32) or an address object name.') }}",
            keyInvalid: "{{ lang._('Not an OpenSSH public key (ssh-ed25519 AAAA... comment).') }}",
            seedHidden: "{{ lang._('(set, not shown)') }}",
            newSeed: "{{ lang._('Generate new seed') }}",
            seedLabel: "{{ lang._('Seed (base32)') }}",
            otpHelp: "{{ lang._('Scan the code with an authenticator app (TOTP). At login, enter the 6 digit code in front of the password.') }}",
            totpNotGui: "{{ lang._('No TOTP authentication server is selected for the GUI login (System: Settings, administration): the code is not asked yet.') }}",
            totpNone: "{{ lang._('There is no TOTP authentication server (User & Authentication: Authentication Servers, type Local + Timebased One Time Password): the code is not asked yet.') }}",
            rootShell: "{{ lang._('root always has the console menu (and SSH when root login is permitted in System: Settings).') }}",
            shellNotPermitted: "{{ lang._('The admin profile does not permit the SSH / console shell.') }}",
            shellSuper: "{{ lang._('super_admin: shell as member of wheel (sudo as configured in System: Settings).') }}",
            shellLimited: "{{ lang._('Restricted profile: unprivileged shell (group shelladmins); the profile areas do not apply to the shell.') }}",
            sshOff: "{{ lang._('SSH is turned off (System: Settings, administration): console only.') }}",
            newAdmin: "{{ lang._('New Administrator') }}",
            editAdmin: "{{ lang._('Edit Administrator') }}",
            username: "{{ lang._('Username') }}",
            usernameHelp: "{{ lang._('Letters, digits and . - _ (at most 32). Administrators and firewall users share one name space.') }}",
            typeHelp: "{{ lang._('Local: the password and keys are stored on this firewall. Match a user: this account, its password checked by the LDAP / RADIUS servers of a user group. Match all users: every member of the user group logs in with this profile (an administrator record is created at the first login). Remote administrators use the GUI only; local administrators are always tried first.') }}",
            remoteAll: "{{ lang._('Match all users in a remote server group') }}",
            remoteServerGroup: "{{ lang._('Remote User Group') }}",
            remoteGroupHelp: "{{ lang._('A user group of User & Authentication with LDAP / RADIUS servers (remote groups). The password is checked by those servers and the user must match the group. Local administrators keep working when the servers are down.') }}",
            profileAttr: "{{ lang._('Profile from server attribute') }}",
            profileAttrHelp: "{{ lang._('Recorded for a later version: today every member gets the administrator profile below.') }}",
            remoteNoShell: "{{ lang._('Remote administrators log in to the GUI only (no SSH / console, no local password).') }}",
            remoteShort: "{{ lang._('Remote') }}",
            wildcardShort: "{{ lang._('Remote group, all users') }}",
            localUser: "{{ lang._('Local User') }}",
            remoteGroup: "{{ lang._('Match a user on a remote server group') }}",
            pkiGroup: "{{ lang._('Use public key infrastructure (PKI) group') }}",
            later: "{{ lang._('Not available yet') }}",
            password: "{{ lang._('Password') }}",
            passwordKeep: "{{ lang._('unchanged when empty') }}",
            passwordConfirm: "{{ lang._('Confirm Password') }}",
            commentHint: "{{ lang._('Write a comment...') }}",
            adminProfile: "{{ lang._('Administrator profile') }}",
            profileHelp: "{{ lang._('None / Read / Read-Write per menu area (System: Admin Profiles). super_admin: everything.') }}",
            twoFactorHelp: "{{ lang._('Time based one time password (TOTP) for the GUI and SSH password logins.') }}",
            authenticator: "{{ lang._('Authenticator') }}",
            restrictTrusted: "{{ lang._('Restrict login to trusted hosts') }}",
            restrictHelp: "{{ lang._('Logins (GUI, SSH and API keys) are only accepted from these hosts. The local console always works.') }}",
            hostHint: "{{ lang._('192.0.2.0/24, 2001:db8::/48 or an address object') }}",
            addHost: "{{ lang._('Add trusted host') }}",
            trustedHelp: "{{ lang._('IPv4 and IPv6 addresses, networks and host / network address objects, one per row.') }}",
            sshConsole: "{{ lang._('SSH / Console') }}",
            shellAccess: "{{ lang._('Shell access') }}",
            shellHelp: "{{ lang._('SSH and console login with a shell, when the admin profile permits it.') }}",
            sshKeys: "{{ lang._('SSH public keys') }}",
            addKey: "{{ lang._('Add key') }}",
            keysHelp: "{{ lang._('One OpenSSH public key per row (key based SSH login).') }}",
            expiryHelp: "{{ lang._('The account can not log in after this day. Empty: never expires.') }}",
            howItWorks: "{{ lang._('How it works') }}",
            helpAdmins: "{{ lang._('An administrator is a user of this firewall with an admin profile. The profile decides which menu areas the administrator sees and whether it may change them; super_admin has full access, including this page.') }}",
            helpEnforcement: "{{ lang._('Read only areas show their pages without write actions, the firewall refuses changes in them. Trusted hosts apply to the GUI, SSH and API keys; root and the local console are never restricted.') }}",
            adminProfiles: "{{ lang._('Admin Profiles') }}",
            settings: "{{ lang._('Settings') }}",
            userDefinition: "{{ lang._('User Definition (firewall users)') }}",
            administrator: "{{ lang._('Administrator') }}",
            restApiAdmin: "{{ lang._('REST API Admin') }}",
            byType: "{{ lang._('By type') }}",
            groupSystem: "{{ lang._('System Administrator') }}",
            groupApi: "{{ lang._('REST API Administrator') }}",
            newApiAdmin: "{{ lang._('New REST API Admin') }}",
            editApiAdmin: "{{ lang._('Edit REST API Admin') }}",
            apiUsernameHelp: "{{ lang._('Letters, digits and . - _ (at most 32). This account only authenticates with API keys: it can not log in to the GUI, SSH or the console.') }}",
            apiProfileHelp: "{{ lang._('Privileges of the API keys: None / Read / Read-Write per menu area (System: Admin Profiles). Read areas answer read requests, writes are refused (403).') }}",
            apiSuperWarn: "{{ lang._('super_admin gives the API keys full access, including administrators, configuration restore and every write. Prefer a profile with only the areas the client needs.') }}",
            apiRestrictHelp: "{{ lang._('API requests with the keys of this account are only accepted from these hosts (checked on every request).') }}",
            apiNoTrusted: "{{ lang._('Strongly recommended: restrict the keys to the hosts of the API client. Without trusted hosts a leaked key works from any address that reaches the GUI port.') }}",
            apiKeys: "{{ lang._('API keys') }}",
            apiKey: "{{ lang._('Key') }}",
            apiSecret: "{{ lang._('Secret') }}",
            apiUser: "{{ lang._('Account') }}",
            created: "{{ lang._('Created') }}",
            lastUsed: "{{ lang._('Last used') }}",
            noKeys: "{{ lang._('No API key: this account can not authenticate.') }}",
            generateKey: "{{ lang._('Generate new key') }}",
            regenerate: "{{ lang._('Regenerate') }}",
            regenerateHelp: "{{ lang._('Generate a new key and revoke this one') }}",
            regenerateTitle: "{{ lang._('Regenerate API key') }}",
            regenerateText: "{{ lang._('A new key is generated and key %s is revoked: clients using it get 401 until they use the new key.') }}",
            revoke: "{{ lang._('Revoke') }}",
            revokeTitle: "{{ lang._('Revoke API key') }}",
            revokeText: "{{ lang._('Revoke key %s? Clients using it get 401 from now on.') }}",
            keyOnCreate: "{{ lang._('A key is generated when you save. Its key and secret are shown once.') }}",
            newApiKey: "{{ lang._('New API key') }}",
            keyOnce: "{{ lang._('Copy the secret now: it is shown only this once. The firewall stores only its hash; when it is lost, regenerate the key.') }}",
            curlExample: "{{ lang._('Example request (HTTP basic authentication, key as user name, secret as password):') }}",
            headerExample: "{{ lang._('Or as a header:') }}",
            keyHelp: "{{ lang._('%s API keys are key and secret pairs, not bearer tokens. Requests come only from the trusted hosts and get the privileges of the admin profile.')|format(product_name) }}",
            keyDone: "{{ lang._('I have copied the secret') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            cancel: "{{ lang._('Cancel') }}",
            apiExpiryHelp: "{{ lang._('The keys stop working after this day. Empty: never expires.') }}",
            helpApi: "{{ lang._('A REST API administrator is an account for scripts and other systems. It has an admin profile and trusted hosts like an administrator, but only API keys: its password is random and unknown, it has no shell, and GUI, SSH and console logins are refused.') }}",
            helpApiKeys: "{{ lang._('Each key is a key and secret pair sent with HTTP basic authentication. Generating and revoking keys is logged (Log & Report: Events, audit). Deleting the account revokes its keys.') }}",
            helpApiCors: "{{ lang._('CORS: the API does not send cross-origin headers, browser pages of other origins can not call it.') }}",
            apiDocs: "{{ lang._('API documentation') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="adm_page">
    <div id="adm_drift" class="alert alert-warning adm-drift" hidden></div>
    <div id="adm_list"></div>
    <div id="adm_editor"></div>
</div>
