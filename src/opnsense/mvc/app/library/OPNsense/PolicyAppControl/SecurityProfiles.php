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

namespace OPNsense\PolicyAppControl;

use OPNsense\PolicySecurity\SecurityProfilesProvider;

/**
 * Provider for the Security Profiles framework (module PolicySecurity): Application Control profiles (type
 * "appcontrol") and the "appcontrol" engine component (the flow based inspection instances of PolicyIps).
 * @package OPNsense\PolicyAppControl
 */
class SecurityProfiles implements SecurityProfilesProvider
{
    /**
     * {@inheritdoc}
     */
    public function profiles($type)
    {
        $rows = [];
        if ($type === 'appcontrol') {
            foreach ((new PolicyAppControl())->profiles->profile->iterateItems() as $uuid => $node) {
                $rows[] = ['uuid' => $uuid, 'name' => (string)$node->name, 'description' => (string)$node->description];
            }
            usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        }
        return $rows;
    }

    /**
     * {@inheritdoc}
     */
    public function status()
    {
        $engine = is_executable('/usr/local/bin/suricata');
        $module = class_exists('OPNsense\\PolicyIps\\Engine');
        $available = $engine && $module;
        return ['appcontrol' => [
            'available' => $available,
            'reason' => $available ? '' : (!$module ? gettext('Application Control needs the IPS module of this plugin.') :
                gettext('The IPS engine is not installed. Install the package suricata.')),
            'install' => $engine ? '' : 'suricata',
        ]];
    }
}
