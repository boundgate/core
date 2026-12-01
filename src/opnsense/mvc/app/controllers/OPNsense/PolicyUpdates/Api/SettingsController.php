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

namespace OPNsense\PolicyUpdates\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;

/**
 * System > Updates: global schedule (scheduled updates on/off, Automatic / Every N hours / Daily / Weekly at
 * hour:minute) and notifications. The per item settings have their own actions (Items).
 * @package OPNsense\PolicyUpdates
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'updates';
    protected static $internalModelClass = 'OPNsense\PolicyUpdates\PolicyUpdates';

    private const FIELDS = ['enabled', 'mode', 'every_hours', 'hour', 'minute', 'weekday', 'notify'];

    public function getAction()
    {
        $general = $this->getModel()->general->getNodes();
        return ['updates' => ['general' => array_intersect_key($general, array_flip(self::FIELDS))]];
    }

    public function setAction()
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost()) {
            return $result;
        }
        $post = $this->request->getPost('updates');
        $general = is_array($post) && is_array($post['general'] ?? null) ? $post['general'] : [];
        $mdl = $this->getModel();
        $mdl->general->setNodes(array_intersect_key($general, array_flip(self::FIELDS)));
        $result = $this->validate();
        if (empty($result['result'])) {
            $result = $this->save(false, true);
            /* the cron job follows "enabled" and "minute" */
            (new Backend())->configdRun('cron restart');
        }
        return $result;
    }
}
