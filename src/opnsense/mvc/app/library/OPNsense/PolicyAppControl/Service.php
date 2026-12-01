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

use OPNsense\Core\Backend;

/**
 * Applying Application Control: the signatures live in the inspection instances of the IPS module, a changed
 * profile regenerates and reloads them (configd policy_ips apply). The catalogue updater reads its settings
 * from SETTINGS (written here, configd scripts do not read the model).
 * @package OPNsense\PolicyAppControl
 */
class Service
{
    public const SETTINGS = '/usr/local/etc/policy_ips/appcontrol.json';

    public static function exportSettings(?PolicyAppControl $mdl = null): void
    {
        $mdl = $mdl ?? new PolicyAppControl();
        @mkdir(dirname(self::SETTINGS), 0750, true);
        $tmp = self::SETTINGS . '.tmp';
        if (@file_put_contents($tmp, json_encode(['catalogue_url' => (string)$mdl->general->catalogue_url])) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, self::SETTINGS);
        }
    }

    /**
     * @return array ['status' => ok|error, ...]
     */
    public static function apply(): array
    {
        self::exportSettings();
        if (!class_exists('OPNsense\\PolicyIps\\Engine')) {
            return ['status' => 'error', 'message' => gettext('The IPS module is not installed.')];
        }
        return \OPNsense\PolicyIps\Engine::apply();
    }

    /**
     * @return array catalogue status (appctl.py status)
     */
    public static function status(): array
    {
        $data = json_decode((string)(new Backend())->configdRun('policy_appcontrol status'), true);
        return is_array($data) ? $data : [];
    }

    /**
     * instances running a profile, with their state
     * @return array uuid => [[port, owner, state, rss_kb, rules]]
     */
    public static function instances(): array
    {
        if (!class_exists('OPNsense\\PolicyIps\\References')) {
            return [];
        }
        $status = \OPNsense\PolicyIps\References::instanceStatus(new \OPNsense\PolicyIps\PolicyIps());
        return $status['app'] ?? [];
    }
}
