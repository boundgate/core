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

namespace OPNsense\PolicyAppControl\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyAppControl\PolicyAppControl;
use OPNsense\PolicyAppControl\Service;

/**
 * Apply profile changes (regenerates the signatures of the inspection instances), catalogue status / update,
 * general settings.
 * @package OPNsense\PolicyAppControl
 */
class ServiceController extends ApiControllerBase
{
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $result = Service::apply();
        $result['status'] = ($result['status'] ?? '') === 'ok' ? 'ok' : 'error';
        return $result;
    }

    public function statusAction()
    {
        return Service::status();
    }

    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        Service::exportSettings();
        $data = json_decode((string)(new Backend())->configdpRun('policy_appcontrol update', ['force']), true);
        return is_array($data) ? $data : ['status' => 'error'];
    }

    public function getSettingsAction()
    {
        return ['general' => (new PolicyAppControl())->general->getNodes()];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('general'))) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyAppControl();
        $mdl->general->setNodes($this->request->getPost('general'));
        $result = ['result' => 'failed', 'validations' => []];
        foreach ($mdl->performValidation() as $msg) {
            if (strpos($msg->getField(), 'general.') === 0) {
                $result['validations'][$msg->getField()] = $msg->getMessage();
            }
        }
        if (empty($result['validations'])) {
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            Service::exportSettings($mdl);
            $result = ['result' => 'saved'];
        } else {
            Config::getInstance()->unlock();
        }
        return $result;
    }
}
