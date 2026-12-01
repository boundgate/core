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

<script>
    'use strict';

    $(document).ready(function() {
        mapDataToFormUI({'frm_settings': '/api/policy_report/settings/get'}).done(function() {
            $('.selectpicker').selectpicker('refresh');
        });
        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function() {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/policy_report/settings/set', 'frm_settings',
                    function() { dfObj.resolve(); }, true, function() { dfObj.reject(); });
                return dfObj;
            }
        });
        updateServiceControlUI('policy_report');
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': settingsForm, 'id': 'frm_settings']) }}
</div>
<div class="content-box" style="padding: 10px 15px;">
    <p><strong>{{ lang._('Session end records') }}</strong></p>
    <p>
        {{ lang._('Bytes, packets and the end time of a session come from the pf flow export, which only covers states created with the pflow option. The policy rules need "keep state (pflow)", or all states can be exported with "set state-defaults pflow". The collector creates the exporter itself when it starts.') }}
    </p>
    <p>
        {{ lang._('Only policies with logging enabled record the start of a session (policy name, interfaces). Sessions without flow export (local traffic of the built-in rules) are closed from the pf state table a few minutes after their state ended, with the traffic volume last seen.') }}
    </p>
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/policy_report/service/reconfigure', 'data_service_widget': 'policy_report'}) }}
