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
use OPNsense\PolicyNet\InterfaceMeta;
use OPNsense\PolicyNet\NetServices;

/**
 * DNS service per interface: the interfaces DNS answered on so far
 * become recursive DNS service entries. An empty selection meant every interface, the firewall rules only
 * opened it on interfaces without a gateway, so those are taken.
 */
class M1_0_2 extends BaseModelMigration
{
    public function run($model)
    {
        /* InterfaceMeta: LLDP reception on by default, unless the global LLDP values were changed (both still off) */
        if ($model instanceof InterfaceMeta) {
            $raw = Config::getInstance()->object()->OPNsense->PolicyNet->Interfaces ?? null;
            $rx = $raw !== null ? (string)$raw->lldp_rx_global : '';
            $tx = $raw !== null ? (string)$raw->lldp_tx_global : '';
            if (in_array($rx, ['', '0'], true) && in_array($tx, ['', '0'], true)) {
                $model->lldp_rx_global = '1';
            }
            return;
        }
        if (!($model instanceof NetServices) || count(iterator_to_array($model->dns->service->iterateItems())) > 0) {
            return;
        }
        $selected = array_filter(explode(',', (string)$model->dns->interfaces));
        if (empty($selected)) {
            foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
                if (
                    $key == 'lo0' || !empty((string)$node->virtual) || empty((string)$node->enable) ||
                    (string)$node->gateway !== '' || (string)$node->gatewayv6 !== '' || (string)$node->ipaddr == 'dhcp'
                ) {
                    continue;
                }
                $selected[] = $key;
            }
        }
        foreach ($selected as $key) {
            $node = $model->dns->service->Add();
            $node->interface = $key;
            $node->mode = 'recursive';
            $node->view = 'shadow';
            $node->dns = '1';
        }
    }
}
