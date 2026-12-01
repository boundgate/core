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
namespace OPNsense\PolicyGeo\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;

/**
 * Geo Blocking of the traffic to the firewall moved from the profile ("Apply to traffic to this firewall",
 * interfaces, outgoing) to the Local-In settings (Policy & Objects > Local-In Policy, settings). The first enabled
 * profile that had it becomes the Local-In Geo Blocking profile, unless one is set there already; the old profile
 * fields are dropped with this model version.
 */
class M1_0_1 extends BaseModelMigration
{
    public function run($model)
    {
        if (!class_exists('OPNsense\\Policy\\LocalIn')) {
            return;
        }
        $found = Config::getInstance()->object()->xpath('/opnsense/OPNsense/PolicyGeo/profiles/profile');
        foreach ($found ?: [] as $profile) {
            if ((string)$profile->local_in !== '1' || trim((string)$profile->local_interfaces) === '' ||
                (string)$profile->enabled === '0') {
                continue;
            }
            $localin = new \OPNsense\Policy\LocalIn();
            if (!$localin->general->geo_profile->isEmpty()) {
                return;
            }
            $localin->general->geo_profile = (string)$profile['uuid'];
            $localin->general->geo_interfaces = (string)$profile->local_interfaces;
            $localin->general->geo_out = (string)$profile->local_out === '1' ? '1' : '0';
            $localin->serializeToConfig(false, true);
            return;
        }
    }
}
