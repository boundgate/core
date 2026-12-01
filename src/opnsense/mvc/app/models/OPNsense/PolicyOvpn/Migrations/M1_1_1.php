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

namespace OPNsense\PolicyOvpn\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;

/**
 * 1.1.0 -> 1.1.1: remote access instances select one user group (its local members and remote entries decide who
 * may connect) instead of user sources + allowed groups. An instance with exactly one allowed group keeps it; others
 * are disabled without group until the administrator selects one (syslog says so).
 */
class M1_1_1 extends BaseModelMigration
{
    public function run($model)
    {
        $old = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyOvpn/instances/instance') ?: [] as $node) {
            $old[(string)$node['uuid']] = array_values(array_filter(explode(',', (string)$node->groups)));
        }
        foreach ($model->instances->instance->iterateItems() as $uuid => $n) {
            if ((string)$n->type !== 'remote_access' || (string)$n->user_group !== '') {
                continue;
            }
            $groups = $old[$uuid] ?? [];
            if (count($groups) === 1) {
                $n->user_group = $groups[0];
            } else {
                /* nobody may connect until the administrator chooses the group: the instance is switched off */
                $n->enabled = '0';
                syslog(LOG_WARNING, sprintf('OpenVPN migration: instance %s had %d allowed user groups and was disabled; select its user group and enable it (VPN > OpenVPN)',
                    (string)$n->name, count($groups)));
            }
        }
    }
}
