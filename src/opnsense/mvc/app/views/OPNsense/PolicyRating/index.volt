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
 # Security Profiles: Web Category Overrides. Tabs Overrides / Local Categories and the full page editors
 # (#new, #new=<url>, #edit=<uuid>, #new-category, #edit-category=<uuid>), logic in js/policy_rating/rating.js.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_rating.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_rating/rating.js') }}"></script>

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
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}", remove: "{{ lang._('Remove') }}",
            addEntry: "{{ lang._('Add') }}", save: "{{ lang._('OK') }}", createNew: "{{ lang._('Create New') }}",
            refTitle: "{{ lang._('Profiles acting on “%s”') }}",
            refNone: "{{ lang._('No web filter or DNS filter profile blocks or monitors this category: it is allowed everywhere.') }}",
            refCount: "{{ lang._('%s profile(s) block or monitor this category, click for details') }}"
        });
        OSPolicy.Rating.init({
            url: "{{ lang._('URL') }}",
            urlHint: "{{ lang._('example.com or example.com/path') }}",
            urlHelp: "{{ lang._('A domain (with its subdomains), an address, or a URL prefix (domain/path). The most specific override wins: a URL before its domain, a domain before its parent domain.') }}",
            urlHelpNew: "{{ lang._('One domain, address or URL prefix (domain/path) per row, each becomes an override with the category below. A domain includes its subdomains; the most specific override wins: a URL before its domain, a domain before its parent domain.') }}",
            urlInvalid: "{{ lang._('Enter a domain (example.com), an address or a URL (example.com/path).') }}",
            addUrl: "{{ lang._('Add URL') }}",
            lookUp: "{{ lang._('Look up rating') }}",
            lookingUp: "{{ lang._('Looking up...') }}",
            lookupFailed: "{{ lang._('The lookup failed.') }}",
            enterUrl: "{{ lang._('Enter a URL first.') }}",
            currentRating: "{{ lang._('Current rating') }}",
            ratedByOverride: "{{ lang._('rated by local override') }}",
            overrideOf: "{{ lang._('Override of %s') }}",
            originalCategory: "{{ lang._('Original Category') }}",
            noDatabase: "{{ lang._('category database not installed') }}",
            unrated: "{{ lang._('Unrated') }}",
            comments: "{{ lang._('Comments') }}",
            commentHint: "{{ lang._('Write a comment...') }}",
            status: "{{ lang._('Status') }}",
            statusHelp: "{{ lang._('A disabled override is kept but does not apply.') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            enable: "{{ lang._('Enable') }}",
            disable: "{{ lang._('Disable') }}",
            overrideTo: "{{ lang._('Override to') }}",
            categoryGroup: "{{ lang._('Category') }}",
            subCategory: "{{ lang._('Sub-Category') }}",
            groupHelp: "{{ lang._('Category group; Local Categories are the ones of the Local Categories tab.') }}",
            categoryHelp: "{{ lang._('Every web filter profile (proxy-based and flow-based) and the DNS filter treat the URL as this category.') }}",
            select: "{{ lang._('Select...') }}",
            ref: "{{ lang._('Ref.') }}",
            byCategory: "{{ lang._('By category') }}",
            byUrl: "{{ lang._('By URL') }}",
            byName: "{{ lang._('By name') }}",
            name: "{{ lang._('Name') }}",
            overrideUrls: "{{ lang._('Number of Override URLs') }}",
            profileRefs: "{{ lang._('Profile references') }}",
            emptyOverrides: "{{ lang._('No rating overrides.') }}",
            emptyCategories: "{{ lang._('No local categories.') }}",
            newOverride: "{{ lang._('New Web Category Override') }}",
            editOverride: "{{ lang._('Edit Web Category Override') }}",
            cloneOverride: "{{ lang._('Clone Web Category Override') }}",
            newCategory: "{{ lang._('New Local Category') }}",
            editCategory: "{{ lang._('Edit Local Category') }}",
            categoryStatusHelp: "{{ lang._('Overrides into a disabled category do not apply (the sites keep their list categories).') }}",
            howItWorks: "{{ lang._('How it works') }}",
            helpOverride: "{{ lang._('The override replaces the category of the domain or URL for every web filter profile (proxy-based and flow-based) and the DNS filter; the profiles then allow, monitor, warn or block it by the new category. The block page shows the new category.') }}",
            helpPrecedence: "{{ lang._('Static URL filter entries of a web filter profile and the own block and allow lists of a DNS filter profile still decide first. The DNS filter only uses domain overrides (it sees names, not paths); HTTPS without full SSL inspection is judged by the server name, so URL overrides apply to plain HTTP and decrypted HTTPS.') }}",
            helpCategory: "{{ lang._('A local category appears in the category tables of the web filter and DNS filter profiles (group Local Categories) with the action Allow; set the action there. Domains get into it by rating overrides.') }}",
            webFilter: "{{ lang._('Web Filter') }}",
            dnsFilter: "{{ lang._('DNS Filter') }}",
            diagnostics: "{{ lang._('Diagnostics') }}",
            overrides: "{{ lang._('Overrides') }}",
            localCategories: "{{ lang._('Local Categories') }}",
            act_block: "{{ lang._('Block') }}",
            act_monitor: "{{ lang._('Monitor') }}",
            act_warning: "{{ lang._('Warning') }}",
            act_authenticate: "{{ lang._('Authenticate') }}",
            createNew: "{{ lang._('Create New') }}"
        });
    });
</script>

<div class="content-box ospl-page" id="wro_page">
    <ul class="ospl-pagetabs" id="wro_tabs" aria-label="{{ lang._('Web Category Overrides') }}">
        <li class="active"><a href="#overrides" data-tab="overrides">{{ lang._('Overrides') }}</a></li>
        <li><a href="#categories" data-tab="categories">{{ lang._('Local Categories') }}</a></li>
    </ul>
    <div id="wro_panels">
        <div id="wro_panel_overrides"><div id="wro_list_overrides"></div></div>
        <div id="wro_panel_categories" hidden><div id="wro_list_categories"></div></div>
    </div>
    <div id="wro_editor"></div>
</div>
