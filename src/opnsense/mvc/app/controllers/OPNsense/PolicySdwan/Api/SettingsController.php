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

namespace OPNsense\PolicySdwan\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicySdwan\ApiSupport;

/**
 * SD-WAN settings (general section) and the service.
 * @package OPNsense\PolicySdwan
 */
class SettingsController extends ApiMutableModelControllerBase
{
    use ApiSupport;

    protected static $internalModelName = 'sdwan';
    protected static $internalModelClass = 'OPNsense\PolicySdwan\PolicySdwan';

    public function getGeneralAction()
    {
        return ['general' => $this->getModel()->general->getNodes()];
    }

    public function setGeneralAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            $mdl = $this->getModel();
            $post = $this->request->getPost('general');
            if (is_array($post)) {
                $mdl->general->setNodes($post);
            }
            $result = $this->validate($mdl->general, 'general');
            if (empty($result['result'])) {
                $this->save();
                $result = ['result' => 'saved'];
            }
        }
        return $result;
    }

    /**
     * apply again (e.g. after a failed apply)
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        return self::applyChanges();
    }

    public function statusAction()
    {
        $reply = trim((string)(new Backend())->configdRun('policy_sdwan status'));
        return ['status' => strpos($reply, 'is running') !== false ? 'running' : 'stopped', 'message' => $reply];
    }
}
