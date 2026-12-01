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

namespace OPNsense\PolicyOvpn;

use OPNsense\Base\IndexController as BaseIndexController;
use OPNsense\Core\ACL;

/**
 * VPN > OpenVPN: one page with the tabs Instances / Client Overrides (like VPN > WireGuard), logic in
 * js/policy_ovpn/ovpn.js. A tab is shown when the administrator may use its API (ACLs per tab: VPN: OpenVPN Instances
 * / Client Overrides). The monitor is Dashboard > OpenVPN Monitor (MonitorController). The former URLs
 * /ui/policy_ovpn/settings and /portals redirect to Instances and Client Overrides (TabRedirect).
 */
class IndexController extends BaseIndexController
{
    private const TABS = [
        'instances' => '/api/policy_ovpn/instances/search_instance',
        'overrides' => '/api/policy_ovpn/overrides/search_override',
    ];

    public function indexAction()
    {
        \OPNsense\Policy\Assets::bind($this->view);
        $acl = new ACL();
        $user = $this->session->get('Username');
        $tabs = [];
        foreach (self::TABS as $tab => $url) {
            if ($acl->isPageAccessible($user, $url)) {
                $tabs[] = $tab;
            }
        }
        $this->view->tabs = $tabs;
        $this->view->tabsJson = json_encode($tabs);
        $this->view->standalone = '';
        $this->view->pick('OPNsense/PolicyOvpn/page');
    }
}
