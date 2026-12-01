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

{# "DNS query statistics are off" banner and hints (OSPolicyDnsRecording), needs jQuery only #}
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy_dnsrecording.css') }}" data-ospdr="1">
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_dnsrecording.js') }}"></script>
<script>
    OSPolicyDnsRecording.setStrings({
        title: "{{ lang._('DNS query statistics are off.') }}",
        text: "{{ lang._('DNS filter blocks, monitored categories and “Log all queries” are not recorded: Log & Report will show no DNS filter events and Security events will miss DNS filter verdicts. Filtering itself still works.') }}",
        turnOn: "{{ lang._('Turn on') }}",
        turningOn: "{{ lang._('Turning on...') }}",
        settings: "{{ lang._('DNS settings') }}",
        close: "{{ lang._('Close') }}",
        failed: "{{ lang._('The statistics could not be turned on.') }}",
        noPermission: "{{ lang._('Ask an administrator with access to the Unbound DNS settings to turn them on.') }}",
        hint: "{{ lang._('Not recorded while the DNS query statistics are off.') }}"
    });
</script>
