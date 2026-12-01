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

namespace OPNsense\PolicyIps\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Seed the predefined profiles (reference firewall style names). Nothing runs until a policy uses a profile.
 */
class M1_0_0 extends BaseModelMigration
{
    /* noisy categories (inventory, policy and hunting signatures) are left out of the broad profiles */
    private const NOISY = [
        'emerging-info', 'emerging-hunting', 'emerging-policy', 'emerging-games', 'emerging-chat',
        'emerging-inappropriate', 'emerging-p2p', 'tor', 'emerging-user_agents', 'emerging-ja3',
    ];

    public const IPS = [
        'default' => [
            'description' => 'Critical and major severity signatures, blocked',
            'filters' => [
                ['categories' => self::NOISY, 'severities' => [], 'action' => 'disable'],
                ['categories' => [], 'severities' => ['critical', 'major'], 'action' => 'block'],
            ],
        ],
        'high_security' => [
            'description' => 'Critical, major and minor severity signatures, blocked',
            'filters' => [
                ['categories' => self::NOISY, 'severities' => [], 'action' => 'disable'],
                ['categories' => [], 'severities' => ['critical', 'major', 'minor'], 'action' => 'block'],
            ],
        ],
        'protect_client' => [
            'description' => 'Protect against client side vulnerabilities and malware',
            'filters' => [[
                'categories' => [
                    'emerging-malware', 'emerging-mobile_malware', 'emerging-exploit_kit', 'emerging-phishing',
                    'emerging-web_client', 'emerging-coinminer', 'emerging-adware_pup', 'emerging-current_events',
                    'emerging-attack_response', 'emerging-activex', 'emerging-worm',
                ],
                'severities' => ['critical', 'major'],
                'action' => 'block',
            ]],
        ],
        'protect_server' => [
            'description' => 'Protect against server side vulnerabilities',
            'filters' => [[
                'categories' => [
                    'emerging-web_server', 'emerging-web_specific_apps', 'emerging-exploit', 'emerging-sql',
                    'emerging-scan', 'emerging-dos', 'emerging-shellcode', 'emerging-attack_response',
                    'emerging-rpc', 'emerging-netbios', 'emerging-smtp', 'emerging-ftp', 'emerging-telnet',
                ],
                'severities' => ['critical', 'major'],
                'action' => 'block',
            ]],
        ],
    ];

    public function run($model)
    {
        $names = [];
        foreach ($model->profiles->profile->iterateItems() as $profile) {
            $names[] = (string)$profile->name;
        }
        foreach (self::IPS as $name => $entry) {
            if (!in_array($name, $names, true)) {
                $model->profiles->profile->Add()->setNodes([
                    'name' => $name,
                    'description' => $entry['description'],
                    'filters' => json_encode($entry['filters']),
                    'overrides' => '',
                    'botnet' => 'block',
                    'fail_mode' => 'open',
                ]);
            }
        }
        $names = [];
        foreach ($model->certprofiles->profile->iterateItems() as $profile) {
            $names[] = (string)$profile->name;
        }
        if (!in_array('certificate-inspection', $names, true)) {
            $model->certprofiles->profile->Add()->setNodes([
                'name' => 'certificate-inspection',
                'description' => 'Server name and certificate checks without decryption',
                'expired' => 'block',
                'bad_cert' => 'block',
                'legacy_tls' => 'allow',
                'no_sni' => 'allow',
                'quic' => 'allow',
                'fail_mode' => 'open',
            ]);
        }
    }
}
