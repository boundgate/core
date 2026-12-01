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

namespace OPNsense\Policy\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Policy\AddressMeta;
use OPNsense\Policy\PredefinedAddresses;

/**
 * Seed the predefined address objects Private_IPv4_Ranges and Public_IPv4_Ranges (see
 * library PredefinedAddresses). A user object already carrying one of the names is kept unchanged and reported.
 */
class MAM1_0_1 extends BaseModelMigration
{
    /** @var array names of the objects created */
    private $created = [];

    public function run($model)
    {
        if (!($model instanceof AddressMeta)) {
            return;
        }
        $result = PredefinedAddresses::ensure($model);
        $this->created = $result['created'];
        foreach ($result['messages'] as $message) {
            syslog(LOG_WARNING, 'Policy addresses migration: ' . $message);
            echo $message . "\n";
        }
    }

    public function post($model)
    {
        /* load the Public_IPv4_Ranges table right away (the configuration is saved after all migrations) */
        $script = '/usr/local/opnsense/scripts/policy/public_ranges.py';
        if (in_array(PredefinedAddresses::PUBLIC_V4, $this->created, true) && is_executable($script)) {
            exec(escapeshellcmd($script) . ' update --force --no-groups > /dev/null 2>&1');
        }
    }
}
