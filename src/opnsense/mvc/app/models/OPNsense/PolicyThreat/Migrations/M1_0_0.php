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

namespace OPNsense\PolicyThreat\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\PolicyThreat\FeedCatalog;

/**
 * Seed the catalogue feeds, all disabled: nothing is downloaded and no licence is accepted on the user's behalf.
 * Existing feeds with the same name are left untouched.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        $names = [];
        foreach ($model->feeds->feed->iterateItems() as $feed) {
            $names[] = (string)$feed->name;
        }
        foreach (FeedCatalog::FEEDS as $id => $entry) {
            if (in_array($id, $names, true)) {
                continue;
            }
            $model->feeds->feed->Add()->setNodes([
                'enabled' => '0',
                'builtin' => $id,
                'name' => $id,
                'format' => $entry['format'],
                'updatefreq' => $entry['updatefreq'],
                'licence_ack' => '0',
                'description' => $entry['name'],
            ]);
        }
    }
}
