<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * System > Certificates: the HTTP-01 redirect of ACME validations lives in the translation anchor "ospolicy_acme",
 * referenced at the head of the main ruleset whenever the ACME client is installed. The anchor is empty except
 * while a validation runs (\OPNsense\PolicyCert\Acme::run() loads and flushes it), so referencing it opens nothing.
 * Anchor contents survive reloads of the main ruleset.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_cert_firewall(\OPNsense\Firewall\Plugin $fw)
{
    if (!class_exists('\OPNsense\AcmeClient\AcmeClient') || !class_exists('\OPNsense\PolicyCert\Acme')) {
        return;
    }
    $fw->registerAnchor(\OPNsense\PolicyCert\Acme::ANCHOR, 'rdr', 0, 'head');
}

function policy_cert_xmlrpc_sync()
{
    return [[
        'description' => gettext('Certificates: ACME settings'),
        'help' => gettext('Synchronize the ACME interface, account e-mail and CA of System > Certificates to the other HA host.'),
        'section' => 'OPNsense.PolicyCert',
        'id' => 'policycert',
    ]];
}
