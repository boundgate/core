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

namespace OPNsense\PolicyRoute\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Routing\Gateways;

/**
 * Take over the existing routing without changing it: the default gateway(s) of each family become default
 * routes (0.0.0.0/0, ::/0) to their interface and gateway, ordered as before (distance 10, 20, ... in gateway
 * order), the system static routes become static routes managed by this module.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        if (count(iterator_to_array($model->routes->route->iterateItems()))) {
            return;
        }
        $gws = new Gateways();
        $byName = [];
        foreach (['inet', 'inet6'] as $family) {
            $upstream = [];
            foreach ($gws->getGateways() as $gw) {
                if (($gw['ipprotocol'] ?? '') !== $family || !empty($gw['is_loopback']) || !empty($gw['disabled'])) {
                    continue;
                }
                $byName[$gw['name']] = $gw;
                if (!empty($gw['defaultgw'])) {
                    $upstream[] = $gw;
                }
            }
            if (empty($upstream)) {
                $default = $gws->getDefaultGW(null, $family);
                if (!empty($default) && empty($default['is_loopback'])) {
                    $upstream[] = $default;
                }
            }
            $distance = 10;
            foreach ($upstream as $gw) {
                $dynamic = !empty($gw['dynamic']) || !Util::isIpAddress($gw['gateway'] ?? '');
                $model->routes->route->Add()->setNodes([
                    'enabled' => '1',
                    'family' => $family,
                    'dst_type' => 'subnet',
                    'destination' => $family === 'inet' ? '0.0.0.0/0' : '::/0',
                    'interface' => (string)$gw['interface'],
                    'gateway_mode' => $dynamic ? 'dynamic' : 'specify',
                    'gateway' => $dynamic ? '' : (string)$gw['gateway'],
                    'distance' => (string)min(255, $distance),
                    'priority' => $family === 'inet' ? '1' : '1024',
                    /* no comment of its own: the stock default route has none */
                    'comments' => '',
                ]);
                $distance += 10;
            }
        }
        /* system static routes */
        $cfg = Config::getInstance()->object();
        if (isset($cfg->staticroutes->route)) {
            foreach ($cfg->staticroutes->route as $route) {
                $gw = $byName[(string)$route->gateway] ?? null;
                $network = (string)$route->network;
                $family = strpos($network, ':') !== false ? 'inet6' : 'inet';
                $uuid = (string)$route->attributes()['uuid'];
                if (in_array((string)$route->gateway, ['Null4', 'Null6'], true)) {
                    $intf = 'blackhole';
                    $mode = 'specify';
                    $address = '';
                } elseif ($gw !== null) {
                    $intf = (string)$gw['interface'];
                    $mode = !empty($gw['dynamic']) ? 'dynamic' : 'specify';
                    $address = $mode === 'specify' ? (string)$gw['gateway'] : '';
                } else {
                    continue;
                }
                $model->routes->route->Add()->setNodes([
                    'enabled' => isset($route->enabled) ? ((string)$route->enabled === '1' ? '1' : '0')
                        : (empty((string)$route->disabled) ? '1' : '0'),
                    'family' => $family,
                    'dst_type' => 'subnet',
                    'destination' => $network,
                    'interface' => $intf,
                    'gateway_mode' => $mode,
                    'gateway' => $address,
                    'distance' => '10',
                    'priority' => $family === 'inet' ? '1' : '1024',
                    'comments' => (string)$route->descr,
                    'stock_routes' => $uuid,
                ]);
            }
        }
    }
}
