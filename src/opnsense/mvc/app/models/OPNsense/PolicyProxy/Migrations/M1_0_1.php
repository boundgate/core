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

namespace OPNsense\PolicyProxy\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\PolicyProxy\Catalog;

/**
 * Authenticate groups per category: the profile-wide auth_groups become the groups of every Authenticate category
 * of the profile (auth_category_groups), auth_groups is emptied. Categories that already have groups keep them.
 */
class M1_0_1 extends BaseModelMigration
{
    public function run($model)
    {
        foreach ($model->webfilters->webfilter->iterateItems() as $wf) {
            $groups = array_values(array_filter(array_map('trim', explode(',', (string)$wf->auth_groups))));
            if (empty($groups)) {
                continue;
            }
            $current = [];
            foreach (array_filter(array_map('trim', explode(',', (string)$wf->auth_category_groups))) as $item) {
                $current[explode('=', $item, 2)[0]] = $item;
            }
            foreach (Catalog::split((string)$wf->auth_categories) as $cat) {
                if (!isset($current[$cat])) {
                    $current[$cat] = $cat . '=' . implode('|', array_slice($groups, 0, 32));
                }
            }
            $wf->auth_category_groups = implode(',', array_values($current));
            $wf->auth_groups = '';
        }
    }
}
