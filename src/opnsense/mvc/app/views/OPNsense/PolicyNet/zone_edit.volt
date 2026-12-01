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

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>

<script>
    $(function () {
        /* the uuid is validated (hex and dashes only) by InterfacesController::zoneAction() */
        const zoneUuid = '{{ uuid }}';
        const util = OSPolicy.util;
        OSPolicy.setI18n({
            save: "{{ lang._('OK') }}",
            saving: "{{ lang._('Saving...') }}",
            cancel: "{{ lang._('Cancel') }}",
            close: "{{ lang._('Close') }}",
            loading: "{{ lang._('Loading...') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            validationFailed: "{{ lang._('Please correct the highlighted fields.') }}",
            saveFailed: "{{ lang._('The zone could not be saved.') }}",
            loadFailed: "{{ lang._('The zone could not be loaded.') }}",
            notFound: "{{ lang._('The requested zone does not exist (anymore).') }}",
            required: "{{ lang._('required') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            search: "{{ lang._('Search') }}",
            noEntries: "{{ lang._('No entries') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            selected: "{{ lang._('%s selected') }}"
        });
        const tr = {
            titleNew: "{{ lang._('New Zone') }}",
            titleEdit: "{{ lang._('Edit Zone') }}",
            zone: "{{ lang._('Zone') }}",
            name: "{{ lang._('Name') }}",
            nameHelp: "{{ lang._('Policies, central SNAT rules and traffic shaping policies select the zone like an interface.') }}",
            block: "{{ lang._('Block intra-zone traffic') }}",
            blockHelp: "{{ lang._('On: traffic between the member interfaces needs a policy (zone to zone), like any other traffic. Off: it passes without a policy; policies between the members still decide first.') }}",
            members: "{{ lang._('Interface members') }}",
            membersHelp: "{{ lang._('An interface belongs to one zone only and can not be an SD-WAN member. Policies use the zone instead of its members; routes and virtual IPs keep using the interfaces.') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            comments: "{{ lang._('Comments') }}"
        };
        Object.keys(tr).forEach((key) => { tr[key] = util.decodeEntities(tr[key]); });

        const form = new OSPolicy.Form('#zone_edit', {
            modelKey: 'zone',
            getUrl: '/api/policy_net/zones/get_zone/',
            addUrl: '/api/policy_net/zones/add_zone',
            setUrl: '/api/policy_net/zones/set_zone/',
            uuid: zoneUuid,
            returnUrl: '/ui/policy_net/interfaces',
            title: (frm) => (frm.isNew ? tr.titleNew : tr.titleEdit),
            subtitle: (frm) => (!frm.isNew && frm.record ? frm.record.name : ''),
            sections: [{title: tr.zone, fields: [
                {id: 'name', label: tr.name, help: tr.nameHelp, required: true, maxlength: 35},
                {id: 'block_intrazone', type: 'switch', label: tr.block, help: tr.blockHelp},
                {id: 'members', type: 'picker', label: tr.members, help: tr.membersHelp, picker: {
                    title: tr.members,
                    sources: [{
                        id: 'zone_members',
                        label: tr.interfaces,
                        icon: 'fa-ethernet',
                        /* ports lowest first, with their link state; members of other zones / SD-WAN are left out */
                        url: '/api/policy_net/zones/member_options' + (zoneUuid ? '?zone=' + encodeURIComponent(zoneUuid) : ''),
                        method: 'GET'
                    }]
                }},
                {id: 'description', type: 'textarea', label: tr.comments, maxlength: 127}
            ]}]
        });
        form.load();
    });
</script>

<div class="content-box">
    <div id="zone_edit"></div>
</div>
