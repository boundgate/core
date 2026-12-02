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
namespace OPNsense\PolicyNet\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\PolicyNet\NetServices;

/**
 * Network > DNS upstream default "ISP / system DNS servers" (was the recursive resolver). A configuration that
 * never stored an upstream keeps what Unbound actually does: forwarding on -> isp, else the recursive resolver.
 * A new installation has Unbound forwarding on (factory default), so it starts with isp.
 */
class M1_0_7 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof NetServices)) {
            return;
        }
        $raw = Config::getInstance()->object()->OPNsense->PolicyNet->NetServices->dns ?? null;
        if ($raw !== null && isset($raw->upstream) && (string)$raw->upstream !== '') {
            return;
        }
        $forwarding = (string)(new \OPNsense\Unbound\Unbound())->forwarding->enabled;
        $model->dns->upstream = $forwarding === '1' ? 'isp' : 'resolver';
    }
}
