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

{# Security Profiles: Overview - profile types x inspection mode, engine components #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_security.css') }}">
<script src="{{ asset.url('/ui/js/policy_security/profiles.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_security/overview.js') }}"></script>
{{ partial('OPNsense/PolicyDns/recording_assets') }}
<script>
    $(function () {
        PolicySecurityOverview.init({
            modes: '#pls_modes',
            list: '#pls_types',
            components: '#pls_components',
            strings: {
                allowed: "{{ lang._('Full') }}",
                limited: "{{ lang._('Limited') }}",
                hidden: "{{ lang._('Not available') }}",
                notInstalled: "{{ lang._('Not installed') }}",
                planned: "{{ lang._('Not available') }}",
                flowTitle: "{{ lang._('Flow-based') }}",
                proxyTitle: "{{ lang._('Proxy-based') }}",
                denyTitle: "{{ lang._('Deny policies') }}",
                profileType: "{{ lang._('Profile type') }}",
                profiles: "{{ lang._('Profiles') }}",
                status: "{{ lang._('Status') }}",
                ready: "{{ lang._('Ready') }}",
                installed: "{{ lang._('Installed') }}",
                installedStopped: "{{ lang._('Installed, not running') }}",
                component: "{{ lang._('Component') }}",
                usedBy: "{{ lang._('Used by') }}",
                memory: "{{ lang._('Memory') }}",
                noTypes: "{{ lang._('No profile types.') }}",
                loadFailed: "{{ lang._('The security profile information could not be loaded.') }}"
            }
        });
    });
</script>

<script>
    /* DNS filter events are not recorded while the Unbound statistics are off */
    $(function () {
        OSPolicyDnsRecording.banner('.pls-page');
    });
</script>

<div class="content-box pls-page">
    <p class="pls-intro">{{ lang._('Security profiles are selected per firewall policy. The inspection mode of the policy decides which profiles it can use.') }}</p>
    <div id="pls_modes" class="pls-modes"></div>
    <h3 class="pls-section-title">{{ lang._('Profile types') }}</h3>
    <div id="pls_types" class="ospl-page"></div>
    <h3 class="pls-section-title">{{ lang._('Components') }}</h3>
    <div id="pls_components"></div>
</div>
