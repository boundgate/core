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

namespace OPNsense\PolicyWifi\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyWifi\Controller;
use OPNsense\PolicyWifi\PolicyWifi;

/**
 * WiFi Controller: SSIDs, each bridged to a firewall interface. Saved changes are pushed to the access points.
 * @package OPNsense\PolicyWifi
 */
class SsidsController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    protected static $internalModelName = 'ssid';
    protected static $internalModelClass = 'OPNsense\PolicyWifi\PolicyWifi';

    public function searchSsidAction()
    {
        $result = $this->searchBase('ssids.ssid', null, 'name');
        $interfaces = Controller::interfaces();
        $aps = iterator_to_array((new PolicyWifi())->aps->ap->iterateItems());
        foreach ($result['rows'] as &$row) {
            unset($row['passphrase']);
            /* access points broadcasting the SSID (Ref. column) */
            $row['aps'] = count(array_filter($aps, fn($ap) => (string)$ap->ssid_mode !== 'selected' ||
                in_array($row['uuid'], explode(',', (string)$ap->ssids), true)));
            $ifkey = (string)$this->getModel()->getNodeByReference('ssids.ssid.' . $row['uuid'])->interface;
            $if = $interfaces[$ifkey] ?? null;
            $row['vlan'] = $if === null ? '' : ($if['tag'] > 0 ? (string)$if['tag'] : gettext('untagged'));
        }
        return $result;
    }

    /**
     * the passphrase is write only: the editor gets an empty field and passphrase_set
     */
    public function getSsidAction($uuid = null)
    {
        $result = $this->getBase('ssid', 'ssids.ssid', $uuid);
        if (isset($result['ssid'])) {
            $result['ssid']['passphrase_set'] = ($result['ssid']['passphrase'] ?? '') !== '' ? '1' : '0';
            $result['ssid']['passphrase'] = '';
        }
        return $result;
    }

    /**
     * an empty passphrase keeps the stored one (write only field)
     */
    private function keepPassphrase($uuid): void
    {
        $post = $this->request->getPost('ssid');
        if (is_array($post) && array_key_exists('passphrase', $post) && (string)$post['passphrase'] === '') {
            unset($post['passphrase']);
            $_POST['ssid'] = $post;
        }
    }

    public function addSsidAction()
    {
        return $this->addBase('ssid', 'ssids.ssid');
    }

    public function setSsidAction($uuid)
    {
        $this->keepPassphrase($uuid);
        return $this->setBase('ssid', 'ssids.ssid', $uuid);
    }

    public function delSsidAction($uuid)
    {
        if ($this->request->isPost()) {
            $users = [];
            foreach ((new PolicyWifi())->aps->ap->iterateItems() as $ap) {
                if ((string)$ap->ssid_mode === 'selected' && in_array((string)$uuid, explode(',', (string)$ap->ssids), true)) {
                    $users[] = (string)$ap->name;
                }
            }
            if (!empty($users)) {
                return ['result' => 'failed', 'message' => sprintf(
                    gettext('This SSID is selected on: %s. Remove it from these access points first.'),
                    implode(', ', $users)
                )];
            }
        }
        return $this->delBase('ssids.ssid', $uuid);
    }

    public function toggleSsidAction($uuid, $enabled = null)
    {
        return $this->toggleBase('ssids.ssid', $uuid, $enabled);
    }

    protected function autoApplyRun(): array
    {
        return ProfilesController::pushResult(Controller::push('all'));
    }
}
