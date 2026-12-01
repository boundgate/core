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

namespace OPNsense\PolicyAssets\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyAssets\PolicyAssets;

/**
 * Asset Identity Center settings: passive detection sources and the address history window
 * @package OPNsense\PolicyAssets
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'policyassets';
    protected static $internalModelClass = 'OPNsense\PolicyAssets\PolicyAssets';

    /* SNMP credentials are write only: never sent back, an empty field keeps the stored value */
    private const SECRETS = ['snmp_community', 'snmp_auth_pass', 'snmp_priv_pass'];

    public function getAction()
    {
        $result = parent::getAction();
        foreach (self::SECRETS as $field) {
            if (isset($result['policyassets']['general'][$field])) {
                $result['policyassets']['general'][$field . '_set'] = $result['policyassets']['general'][$field] !== '' ? '1' : '0';
                $result['policyassets']['general'][$field] = '';
            }
        }
        return $result;
    }

    /**
     * save and apply: restart (or stop) the detection daemon, write the history window of the MAC address objects
     */
    public function setAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            $post = $this->request->getPost(static::$internalModelName);
            if (is_array($post) && is_array($post['general'] ?? null)) {
                foreach (self::SECRETS as $field) {
                    if (!isset($post['general'][$field]) || $post['general'][$field] === '') {
                        unset($post['general'][$field]);
                    }
                }
            }
            Config::getInstance()->lock();
            $mdl = $this->getModel();
            $mdl->setNodes(is_array($post) ? $post : []);
            $result = $this->validate();
            if (empty($result['result'])) {
                $result = $this->save(false, true);
            }
        }
        if (($result['result'] ?? '') === 'saved') {
            PolicyAssets::writeWindow();
            $backend = new Backend();
            $enabled = (string)(new PolicyAssets())->general->enabled === '1';
            $backend->configdRun($enabled ? 'policy_assets restart' : 'policy_assets stop');
            /* reload MAC address objects with the new window */
            $backend->configdRun('filter refresh_aliases', true);
        }
        return $result;
    }

    public function statusAction()
    {
        $status = trim((new Backend())->configdRun('policy_assets status'));
        return ['running' => strpos($status, 'is running') !== false, 'status' => $status];
    }
}
