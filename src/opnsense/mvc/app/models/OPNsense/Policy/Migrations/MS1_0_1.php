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
 * Flag the predefined general services (ALL, ALL_TCP, ALL_UDP, ALL_ICMP) as built-in and seed the built-in
 * dynamic services ADMIN-HTTPS, ADMIN-HTTP and ADMIN-SSH (ports follow the management
 * services, see Policy\AdminPorts). A user service already carrying one of these names is renamed (suffix
 * "_user"), so the built-in name is unambiguous. Local-In policies are converted separately
 * (AdminPorts::convertLocalIn(), scripts/policy/admin_services.php), as their change has to be
 * applied with the rollback timer.
 */
class MS1_0_1 extends BaseModelMigration
{
    /* predefined "General" services (MS1_0_0) the engine relies on: name => [protocol, dst_ports, icmptype, ipproto] */
    const BUILTIN = [
        'ALL' => ['IP', '', '', ''],
        'ALL_TCP' => ['TCP', '1-65535', '', ''],
        'ALL_UDP' => ['UDP', '1-65535', '', ''],
        'ALL_ICMP' => ['ICMP', '', '', ''],
    ];

    public function run($model)
    {
        /* flag the predefined general services, only while they still have their seeded definition */
        foreach ($model->services->service->iterateItems() as $service) {
            $seed = self::BUILTIN[(string)$service->name] ?? null;
            if ($seed !== null && $seed === [(string)$service->protocol, (string)$service->dst_ports,
                (string)$service->icmptype, (string)$service->ipproto] && (string)$service->src_ports === '') {
                $service->builtin->setValue('1');
            }
        }

        $by_name = [];
        $have = [];
        foreach ($model->services->service->iterateItems() as $uuid => $service) {
            $by_name[(string)$service->name] = $service;
            if ((string)$service->dynamic !== '') {
                $have[(string)$service->dynamic] = true;
            }
        }
        foreach (AdminPorts::KINDS as $kind => [$name, , $description]) {
            /* ADMIN-SNMP came later (MS1_0_2) */
            if (!empty($have[$kind]) || $kind == 'admin_snmp') {
                continue;
            }
            if (isset($by_name[$name])) {
                $by_name[$name]->name->setValue(substr($name, 0, 26) . '_user');
            }
            $node = $model->services->service->Add();
            $node->setNodes([
                'name' => $name,
                'category' => 'Administrative Access',
                'protocol' => 'TCP',
                'dst_ports' => '',
                'src_ports' => '',
                'dynamic' => $kind,
                'builtin' => '1',
                'description' => $description,
            ]);
        }
    }
}
