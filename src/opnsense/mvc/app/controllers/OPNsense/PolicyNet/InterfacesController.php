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

namespace OPNsense\PolicyNet;

class InterfacesController extends \OPNsense\Base\IndexController
{
    /**
     * shared view variables of the list and the editor
     */
    private function pageVars()
    {
        \OPNsense\Policy\Assets::bind($this->view);
        /* administrative access is only enforced once the Local-In policy engine is active */
        $flag = \OPNsense\Core\Config::getInstance()->object()->xpath('//OPNsense/Policy/LocalIn/general/enabled');
        $this->view->localInActive = !empty($flag) && (string)$flag[0] === '1' ? '1' : '0';
    }

    public function indexAction()
    {
        $this->pageVars();
        $this->view->pick('OPNsense/PolicyNet/interfaces');
        /* DHCP is configured in the editor (DHCP Server section), the list links there */
        $this->view->dhcpPage = '';
    }

    /**
     * full page editor
     * @param string|null $id interface identifier or unassigned device name, empty for a new interface (?type=vlan)
     */
    public function editAction($id = null)
    {
        $this->pageVars();
        $this->view->pick('OPNsense/PolicyNet/interface_edit');
        $this->view->ifid = preg_match('/^[a-z0-9_.]{1,32}$/i', (string)$id) ? $id : '';
        $type = (string)$this->request->get('type', 'string', 'vlan');
        $this->view->kind = in_array($type, ['vlan', 'lagg', 'bridge', 'loopback']) ? $type : 'vlan';
        $this->view->formJson = json_encode(
            $this->getForm('dialogInterface'),
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
        );
    }

    /**
     * zone editor (Create New > Zone)
     * @param string|null $uuid zone, empty for a new one
     */
    public function zoneAction($uuid = null)
    {
        $this->pageVars();
        $this->view->pick('OPNsense/PolicyNet/zone_edit');
        $this->view->uuid = preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ? $uuid : '';
    }
}
