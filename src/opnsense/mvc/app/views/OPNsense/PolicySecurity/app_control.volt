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

{# Security Profiles: Application Control - placeholder until application identification is supported #}

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_security.css') }}">

<div class="content-box pls-page">
    <div class="pls-placeholder" role="status">
        <i class="fa fa-th-large pls-placeholder-icon" aria-hidden="true"></i>
        <div>
            <h2>{{ lang._('Application Control is coming in a later release') }}</h2>
            <p>{{ lang._('Application Control will identify the applications in the traffic of a policy (for example social media, file sharing, remote access or games) and allow, monitor or block them by category or by single application.') }}</p>
            <p>{{ lang._('It will be selected per policy like the other security profiles and work with flow-based and proxy-based inspection.') }}</p>
            <p>{{ lang._('Until then:') }}</p>
            <ul>
                <li>{{ lang._('Web Filter blocks web sites by category or host name.') }}</li>
                <li>{{ lang._('DNS Filter blocks domains of unwanted services for every application that uses this firewall for DNS.') }}</li>
                <li>{{ lang._('Intrusion Prevention detects and blocks known attacks and malware traffic.') }}</li>
                <li>{{ lang._('Services and addresses in a firewall policy restrict which ports and destinations are reachable.') }}</li>
            </ul>
            <a class="btn btn-primary" href="/ui/policy_security/overview">{{ lang._('Security Profiles overview') }}</a>
            <a class="btn btn-default" href="/ui/policy/policy">{{ lang._('Firewall Policy') }}</a>
        </div>
    </div>
</div>
