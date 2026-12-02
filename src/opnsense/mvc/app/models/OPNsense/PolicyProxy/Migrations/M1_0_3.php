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

/**
 * Factory defaults (first ISO installation feedback):
 *  - the AntiVirus engine is always on (the setting is no longer offered)
 *  - the "default" web filter profile blocks the security categories only: a profile that still blocks exactly the
 *    categories of the earlier default (security plus adult) gets the new list, a changed profile is kept
 */
class M1_0_3 extends BaseModelMigration
{
    /* block list of the "default" profile before this version (M1_0_0 with the earlier categories.json) */
    private const OLD_DEFAULT = ['malware', 'phishing', 'cryptojacking', 'ddos', 'stalkerware', 'dialer', 'adult',
        'mixed_adult', 'dangerous_material'];
    public const SECURITY = ['malware', 'phishing', 'cryptojacking', 'ddos', 'stalkerware', 'dialer'];

    public function run($model)
    {
        $model->general->av_engine = '1';
        $old = self::OLD_DEFAULT;
        sort($old);
        foreach ($model->webfilters->webfilter->iterateItems() as $wf) {
            if ((string)$wf->name !== 'default') {
                continue;
            }
            $current = array_values(array_filter(explode(',', (string)$wf->block_categories)));
            sort($current);
            if ($current === $old) {
                $wf->block_categories = implode(',', self::SECURITY);
            }
        }
    }
}
