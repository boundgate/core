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

namespace OPNsense\PolicyVpn;

use OPNsense\Base\IndexController as BaseIndexController;
use OPNsense\Mvc\Dispatcher;

/**
 * VPN > VPN Location Map (/ui/policy_vpn/map): this firewall and the remote gateways of the tunnels on a map
 * (Leaflet, bundled): tiles of OpenStreetMap or a configured tile server loaded by the browser, or the bundled
 * outline map without any external request; #tunnel=<name> selects a tunnel.
 */
class MapController extends BaseIndexController
{
    /**
     * the map tiles are loaded by the browser from the configured tile server: allow that host for images on this
     * page only (Device Location model, tiles setting)
     */
    public function beforeExecuteRoute(Dispatcher $dispatcher)
    {
        $tiles = (new DeviceLocation())->tiles();
        if ($tiles['csp'] !== '') {
            $this->content_security_policy['img-src'] = $tiles['csp'];
        }
        return parent::beforeExecuteRoute($dispatcher);
    }

    public function indexAction()
    {
        \OPNsense\Policy\Assets::bind($this->view);
        $this->view->pick('OPNsense/PolicyVpn/map');
    }
}
