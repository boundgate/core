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
namespace OPNsense\PolicySdwan\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Member weight and volume ratio became optional (empty = automatic from the interfaces' estimated bandwidth).
 * Before, both were required with the default 1, which can not be told apart from an explicit 1: a 1 becomes
 * "automatic". Without estimates automatic means equal shares, i.e. what 1 : 1 did; a pool with any other manual
 * value keeps manual shares (Compiler::weights()), so the steering only changes once estimates are entered.
 */
class M1_0_3 extends BaseModelMigration
{
    public function run($model)
    {
        foreach ($model->members->member->iterateItems() as $member) {
            if ((string)$member->weight === '1') {
                $member->weight = '';
            }
            if ((string)$member->volume_ratio === '1') {
                $member->volume_ratio = '';
            }
        }
    }
}
