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

namespace OPNsense\PolicyIps;

use OPNsense\PolicySecurity\SecurityProfilesProvider;

/**
 * Provider for the Security Profiles framework (module PolicySecurity): IPS profiles (type "ips") and
 * certificate inspection profiles (type "ssl", variant "certificate"), engine status and the divert port.
 * @package OPNsense\PolicyIps
 */
class SecurityProfiles implements SecurityProfilesProvider
{
    /**
     * {@inheritdoc}
     */
    public function profiles($type)
    {
        $mdl = new PolicyIps();
        $rows = [];
        if ($type === 'ips') {
            foreach ($mdl->profiles->profile->iterateItems() as $uuid => $node) {
                $rows[] = ['uuid' => $uuid, 'name' => (string)$node->name, 'description' => (string)$node->description];
            }
        } elseif ($type === 'ssl') {
            foreach ($mdl->certprofiles->profile->iterateItems() as $uuid => $node) {
                $rows[] = [
                    'uuid' => $uuid,
                    'name' => (string)$node->name,
                    'description' => (string)$node->description,
                    'variant' => 'certificate',
                ];
            }
        }
        usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        return $rows;
    }

    /**
     * {@inheritdoc}
     */
    public function status()
    {
        $available = is_executable('/usr/local/bin/suricata');
        $memory = 0;
        $running = false;
        $blocking = [];
        if (count(Engine::instances()) > 0) {
            foreach (Engine::status() as $inst) {
                $memory += (int)($inst['rss_kb'] ?? 0) * 1024;
                $running = $running || ($inst['state'] ?? '') === 'running';
                if (($inst['action'] ?? '') === 'block' || (!$available && ($inst['fail_mode'] ?? '') === 'closed')) {
                    $blocking[] = (int)$inst['port'];
                }
            }
        }
        return ['ips' => [
            'available' => $available,
            'reason' => $available ? '' : gettext('The IPS engine is not installed. Install the package suricata.'),
            'install' => $available ? '' : 'suricata',
            'running' => $running,
            'memory' => $memory,
            /* fail closed instances that are down: the traffic of their policies is blocked */
            'blocking' => $blocking,
        ], 'webfilter_flow' => [
            /*
             * web filter profiles of flow-based policies run in the policy's inspection instance
             * (scripts/policy_ips/webfilter.py): server name / HTTP host and categories, full URLs for plain HTTP
             */
            'available' => $available,
            'reason' => $available ? '' : gettext('The IPS engine is not installed. Install the package suricata.'),
            'install' => $available ? '' : 'suricata',
        ], 'av_flow' => [
            /* AntiVirus profiles of flow-based policies: malware hashes (and optional scan) in the inspection instance */
            'available' => $available,
            'reason' => $available ? '' : gettext('The IPS engine is not installed. Install the package suricata.'),
            'install' => $available ? '' : 'suricata',
        ], 'filefilter_flow' => [
            /* File Filter profiles of flow-based policies: file type signatures in the inspection instance */
            'available' => $available,
            'reason' => $available ? '' : gettext('The IPS engine is not installed. Install the package suricata.'),
            'install' => $available ? '' : 'suricata',
        ]];
    }

    /**
     * what the policy compiler emits for a profile pair, see Engine::divertTarget()
     * @param string $ips IPS profile uuid or ''
     * @param string $cert certificate inspection profile uuid or ''
     * @return array ['action' => divert|pass|block|none, 'port' => int|null, 'fail_mode', 'reason']
     */
    public static function divertTarget($ips, $cert)
    {
        return Engine::divertTarget((string)$ips, (string)$cert);
    }

    /**
     * @deprecated use divertTarget()
     */
    public static function divertPort($ips, $cert)
    {
        return Engine::divertPort((string)$ips, (string)$cert);
    }
}
