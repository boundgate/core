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

/**
 * 1.1.2 -> 1.1.3: the address clients connect to has its own field (server_address); servers that kept it in
 * "remote" (the client field) move it there.
 */
class M1_1_3 extends BaseModelMigration
{
    public function run($model)
    {
        foreach ($model->instances->instance->iterateItems() as $n) {
            if ((string)$n->role !== 'server' || trim((string)$n->remote) === '') {
                continue;
            }
            if (trim((string)$n->server_address) === '') {
                $host = trim(preg_split('/[,\n]+/', (string)$n->remote)[0]);
                /* host:port / [IPv6]:port -> host (the port is the instance's own) */
                if (preg_match('/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/', $host, $m)) {
                    $host = $m[1];
                } elseif (substr_count($host, ':') === 1) {
                    $host = explode(':', $host)[0];
                }
                $n->server_address = $host;
            }
            $n->remote = '';
        }
    }
}
