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
use OPNsense\Policy\AdminPorts;

/**
 * Seed the built-in dynamic service ADMIN-SNMP (UDP, follows the query port of the SNMP agent in System > SNMP,
 * see Policy\AdminPorts). A user service already named ADMIN-SNMP is renamed (suffix "_user"), so the built-in
 * name is unambiguous. The static SNMP service (UDP 161-162) stays as it is.
 */
class MS1_0_2 extends BaseModelMigration
{
    public function run($model)
    {
        $kind = 'admin_snmp';
        [$name, , $description, $protocol] = AdminPorts::KINDS[$kind];
        foreach ($model->services->service->iterateItems() as $service) {
            if ((string)$service->dynamic === $kind) {
                return;
            }
        }
        foreach ($model->services->service->iterateItems() as $service) {
            if ((string)$service->name === $name) {
                $service->name->setValue(substr($name, 0, 26) . '_user');
            }
        }
        $node = $model->services->service->Add();
        $node->setNodes([
            'name' => $name,
            'category' => 'Administrative Access',
            'protocol' => $protocol,
            'dst_ports' => '',
            'src_ports' => '',
            'dynamic' => $kind,
            'builtin' => '1',
            'description' => $description,
        ]);
    }
}
