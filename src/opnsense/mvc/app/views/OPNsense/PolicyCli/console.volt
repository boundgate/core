{#
 # Copyright (C) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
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

<link rel="stylesheet" href="{{ asset.url('/ui/css/policycli/console.css') }}">
<script src="{{ asset.url('/ui/js/policycli/console.js') }}"></script>

<script>
    $(function () {
        function loadSessions() {
            ajaxGet('/api/policy_cli/console/sessions', {}, function (data) {
                const $body = $('#cli_sessions tbody').empty();
                const sessions = (data && data.sessions) || [];
                sessions.forEach(function (s) {
                    $body.append($('<tr>').append(
                        $('<td>').text(s.slot),
                        $('<td>').text(s.user),
                        $('<td>').text(s.address),
                        $('<td>').text(new Date(s.started * 1000).toLocaleString()),
                        $('<td>').text(s.connected ? '{{ lang._('connected') }}' : '{{ lang._('waiting') }}')
                    ));
                });
                if (!sessions.length) {
                    $body.append($('<tr>').append($('<td colspan="5">').text('{{ lang._('No active sessions') }}')));
                }
                $('#cli_session_count').text(sessions.length + ' / ' + ((data && data.max) || 3));
            });
        }

        mapDataToFormUI({'frm_cli_settings': '/api/policy_cli/settings/get'});
        $('#saveAct').click(function () {
            saveFormToEndpoint('/api/policy_cli/settings/set', 'frm_cli_settings', function () {
                $('#saveAct_progress').removeClass('fa fa-spinner fa-pulse');
            }, true);
        });
        $('#openConsoleAct').click(function () {
            window.OSPConsole.open();
            setTimeout(loadSessions, 1500);
        });
        loadSessions();
        setInterval(loadSessions, 10000);

        // temporary launcher (System > CLI Console): open a console right away
        if (window.location.hash !== '#settings') {
            window.OSPConsole.open();
            setTimeout(loadSessions, 1500);
        }
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    <div class="col-md-12" style="padding-top: 1em;">
        <button class="btn btn-primary" id="openConsoleAct" type="button">
            <b>&gt;_</b> {{ lang._('Open CLI Console') }}
        </button>
        <span class="text-muted" style="margin-left: 1em;">
            {{ lang._('Opens the console menu as root, like SSH or the serial console. Sessions in use:') }}
            <span id="cli_session_count">-</span>
        </span>
    </div>
    {{ partial("layout_partials/base_form",['fields':settingsForm,'id':'frm_cli_settings'])}}
    <div class="col-md-12">
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ lang._('Save') }}</b> <i id="saveAct_progress"></i></button>
    </div>
    <div class="col-md-12" style="padding-top: 1.5em;">
        <table class="table table-condensed table-striped" id="cli_sessions">
            <thead>
                <tr>
                    <th>#</th>
                    <th>{{ lang._('User') }}</th>
                    <th>{{ lang._('Source') }}</th>
                    <th>{{ lang._('Started') }}</th>
                    <th>{{ lang._('State') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    </div>
</div>
