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
 * Upstream DNS protocols: the former "DNS over TLS" upstream becomes the specified servers with the TLS protocol,
 * its single TLS server name applies to every server.
 */
class M1_0_3 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof NetServices)) {
            return;
        }
        $raw = Config::getInstance()->object()->OPNsense->PolicyNet->NetServices->dns ?? null;
        if ($raw === null || (string)$raw->upstream !== 'dot') {
            return;
        }
        $model->dns->upstream = 'custom';
        $model->dns->protocols = 'dot';
        $name = strtolower(trim((string)$raw->tls_name));
        if ($name !== '') {
            $names = [];
            foreach ($model->dns->servers->getValues() as $server) {
                $names[] = "{$server}={$name}";
            }
            $model->dns->server_names = implode(',', $names);
        }
    }
}
