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
 # VPN > OpenVPN: tabs Instances / Client Overrides (tabs allowed by the ACLs: controller IndexController), full page
 # editors (#new-instance, #edit-instance=<uuid>, #new-override, ...); Dashboard > OpenVPN Monitor (standalone =
 # monitor, no tabs); js/policy_ovpn/ovpn.js
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_ovpn/ovpn.js') }}"></script>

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
            showAdvanced: "{{ lang._('Advanced Options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            remove: "{{ lang._('Remove') }}",
            addEntry: "{{ lang._('Add') }}",
            createNew: "{{ lang._('Create New') }}",
            view: "{{ lang._('View') }}",
            readOnly: "{{ lang._('Read only') }}",
            readOnlyNote: "{{ lang._('Read only: your administrator profile allows viewing, not changing.') }}"
        });
        OSPolicy.Ovpn.start({{ tabsJson }}, "{{ standalone }}");
    });
</script>

{% if standalone == '' %}
<ul class="ospl-pagetabs" id="ovpn_tabs" aria-label="{{ lang._('OpenVPN') }}">
{% for tab in tabs %}
    <li{% if loop.first %} class="active"{% endif %}><a href="#{{ tab }}" data-ovpn-tab="{{ tab }}">{% if tab == "instances" %}{{ lang._("Instances") }}{% else %}{{ lang._("Client Overrides") }}{% endif %}</a></li>
{% endfor %}
</ul>
{% endif %}

<div class="content-box ospl-page" id="ovpn_page">
    <div id="ovpn_instances" hidden></div>
    <div id="ovpn_overrides" hidden></div>
    <div id="ovpn_monitor" hidden></div>
    <div id="ovpn_editor" hidden></div>
</div>
