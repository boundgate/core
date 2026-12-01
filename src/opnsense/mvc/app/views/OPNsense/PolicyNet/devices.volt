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

{{ partial('OPNsense/Policy/autoapply_assets') }}
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_dropdown.js') }}"></script>

<script>
    $( document ).ready(function() {
        $("#{{ formGridDevice['table_id'] }}").UIBootgrid({
            search: '/api/policy_net/devices/search_device',
            get: '/api/policy_net/devices/get_device/',
            set: '/api/policy_net/devices/set_device/',
            add: '/api/policy_net/devices/add_device/',
            del: '/api/policy_net/devices/del_device/',
            options: {
                triggerEditFor: getUrlHash('edit'),
                initialSearchPhrase: getUrlHash('search'),
                formatters: {
                    /* show the address object name to use in policies */
                    object: function (column, row) {
                        return row.alias !== '' ? '<code>' + htmlSafe(row.alias) + '</code>' : '';
                    }
                }
            }
        });

        /* changes are applied on save (AutoApplyTrait): toast, or a banner with "Retry" when that failed */
        OSPolicy.AutoApply.attach('#{{ formGridDevice['table_id'] }}', {
            retryUrl: '/api/policy_net/devices/apply',
            onApplied: () => $('#{{ formGridDevice['table_id'] }}').bootgrid('reload')
        }).watch(/\/api\/policy_net\/devices\/(add|set|del|toggle)_/i);
    });
</script>

<div class="alert alert-info">
    {{ lang._('Devices seen on the network can be added from the') }}
    <a href="/ui/policy_net/leases">{{ lang._('Leases') }}</a> {{ lang._('page.') }}
</div>
<div class="content-box">
    {{ partial('layout_partials/base_bootgrid_table', formGridDevice + {'command_width': '125'}) }}
</div>

{{ partial('layout_partials/base_dialog', ['fields': formDialogDevice, 'id': formGridDevice['edit_dialog_id'], 'label': lang._('Edit device')]) }}
