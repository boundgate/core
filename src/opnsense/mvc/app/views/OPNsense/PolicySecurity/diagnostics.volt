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
 # Security Profiles: Diagnostics - look up a domain, URL or address and see what every security engine does with
 # it and why (read only). Logic in js/policy_security/diagnostics.js, decisions in
 # library/OPNsense/PolicySecurity/Lookup.php. Prefill: #target=<domain|url|ip>&source=<ip>&policy=<uuid>&mode=all
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_security_diag.css') }}">
<script src="{{ asset.url('/ui/js/policy_security/diagnostics.js') }}"></script>

<script>
    $(function () {
        OSPolicy.SecurityDiag.init('#psd_page', {
            title: "{{ lang._('Look up a domain, URL or IP address') }}",
            intro: "{{ lang._('Shows what every security engine would do with it and why, for the traffic of a source device. Nothing is sent to the destination and nothing is changed.') }}",
            target: "{{ lang._('Domain, URL or IP address') }}",
            targetHint: "{{ lang._('e.g. example.com, https://example.com/path or 192.0.2.1') }}",
            source: "{{ lang._('Source') }}",
            sourceHint: "{{ lang._('IP address or device name of the client') }}",
            incoming: "{{ lang._('Incoming interface') }}",
            automatic: "{{ lang._('Automatic (route to the source)') }}",
            policy: "{{ lang._('Firewall policy') }}",
            policyAuto: "{{ lang._('Detect from the source') }}",
            disabled: "{{ lang._('disabled') }}",
            profiles: "{{ lang._('Profiles') }}",
            profilesPolicy: "{{ lang._('Of the policy') }}",
            profilesAll: "{{ lang._('All profiles') }}",
            port: "{{ lang._('Destination port') }}",
            portHint: "{{ lang._('Default: from the URL, else 443') }}",
            sha256: "{{ lang._('File hash (SHA-256)') }}",
            sha256Hint: "{{ lang._('Optional: check the malware hash list') }}",
            run: "{{ lang._('Look up') }}",
            running: "{{ lang._('Looking up...') }}",
            failed: "{{ lang._('The lookup failed.') }}",
            resolved: "{{ lang._('%s resolves to %s (firewall resolver)') }}",
            alias: "{{ lang._('alias %s') }}",
            noAddress: "{{ lang._('%s does not resolve to an address') }}",
            tracedWith: "{{ lang._('Traced: %s → %s, TCP port %s') }}",
            open: "{{ lang._('Open') }}",
            overrideRating: "{{ lang._('Override rating') }}",
            editRating: "{{ lang._('Edit rating override') }}",
            details: "{{ lang._('Why') }}",
            checked: "{{ lang._('%s checked') }}",
            matches: "{{ lang._('matches') }}",
            noMatch: "{{ lang._('no match') }}",
            profile: "{{ lang._('Profile') }}",
            verdict: "{{ lang._('Verdict') }}",
            reason: "{{ lang._('Reason') }}",
            copyText: "{{ lang._('Copy as text') }}",
            copied: "{{ lang._('Copied') }}",
            v_allow: "{{ lang._('Allow') }}",
            v_monitor: "{{ lang._('Monitor') }}",
            v_block: "{{ lang._('Block') }}",
            v_warning: "{{ lang._('Warning') }}",
            v_authenticate: "{{ lang._('Authenticate') }}",
            v_override: "{{ lang._('Block (override)') }}",
            v_na: "{{ lang._('Not applicable') }}",
            v_info: "{{ lang._('Information') }}"
        });
    });
</script>

<div class="content-box psd-page" id="psd_page"></div>
