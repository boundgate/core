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

namespace OPNsense\PolicyDns\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Create the "default" DNS filter profile (threat intelligence and filter bypass lists, both GPL-3.0).
 * It is not assigned to any client, so nothing is downloaded until the user or a policy uses it.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        foreach ($model->profiles->profile->iterateItems() as $profile) {
            if ((string)$profile->name === 'default') {
                return;
            }
        }
        $model->profiles->profile->Add()->setNodes([
            'enabled' => '1',
            'name' => 'default',
            'description' => 'Default DNS filtering.',
            'categories' => 'hgz_tif_mini,hgz_doh',
            'action' => 'nxdomain',
            'log_blocked' => '1',
        ]);
    }
}
