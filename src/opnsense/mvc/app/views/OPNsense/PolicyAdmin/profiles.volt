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
 # System: Admin Profiles, logic in js/policy_admin/profiles.js
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_admin.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_admin/profiles.js') }}"></script>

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
        OSPolicy.AdminProfiles.init({
            none: "{{ lang._('None') }}",
            read: "{{ lang._('Read') }}",
            readWrite: "{{ lang._('Read/Write') }}",
            profileName: "{{ lang._('Profile name') }}",
            comments: "{{ lang._('Comments') }}",
            access: "{{ lang._('Access') }}",
            shell: "{{ lang._('Shell') }}",
            permitted: "{{ lang._('Permitted') }}",
            notPermitted: "{{ lang._('Not permitted') }}",
            ref: "{{ lang._('Ref.') }}",
            builtin: "{{ lang._('built-in') }}",
            empty: "{{ lang._('No admin profiles.') }}",
            createNew: "{{ lang._('Create New') }}",
            allRw: "{{ lang._('Read/Write on all areas') }}",
            allRead: "{{ lang._('Read on all areas') }}",
            noAccess: "{{ lang._('No access') }}",
            cloneProfile: "{{ lang._('Clone Admin Profile') }}",
            newProfile: "{{ lang._('New Admin Profile') }}",
            editProfile: "{{ lang._('Edit Admin Profile') }}",
            superLocked: "{{ lang._('super_admin always has full access and can not be changed.') }}",
            builtinNote: "{{ lang._('Built-in profile: it can be changed, not renamed or deleted.') }}",
            name: "{{ lang._('Name') }}",
            commentHint: "{{ lang._('Write a comment...') }}",
            accessPermissions: "{{ lang._('Access Permissions') }}",
            setAll: "{{ lang._('Set All') }}",
            permHelp: "{{ lang._('Each area is a top level section of the menu. None hides it, Read shows it without write actions, Read/Write allows changes. Administrators, user management, configuration restore and the CLI console stay with super_admin.') }}",
            pagesOf: "{{ lang._('Pages:') }}",
            noPages: "{{ lang._('No pages in this area yet.') }}",
            sshConsole: "{{ lang._('SSH / Console') }}",
            permitShell: "{{ lang._('Permit SSH / console shell') }}",
            shellHelp: "{{ lang._('Administrators with this profile may get a shell (SSH and console). The shell is a plain unprivileged FreeBSD shell: the areas above do not apply to it.') }}",
            howItWorks: "{{ lang._('How it works') }}",
            helpNone: "{{ lang._('None: the menu entries of the area are gone and its pages and API are refused.') }}",
            helpRead: "{{ lang._('Read: the pages are shown without Create, Edit, Delete, Save or Apply; editors open read only. The firewall refuses changes, also through the API.') }}",
            helpRw: "{{ lang._('Read/Write: full access to the pages of the area.') }}",
            helpSuper: "{{ lang._('Pages of the To Sort menu without a read only mode only refuse saving the configuration when read only.') }}",
            administrators: "{{ lang._('Administrators') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="prof_page">
    <div id="prof_list"></div>
    <div id="prof_editor"></div>
</div>
