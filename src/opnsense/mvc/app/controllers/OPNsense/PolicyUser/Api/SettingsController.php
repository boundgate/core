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

namespace OPNsense\PolicyUser\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Config;
use OPNsense\PolicyUser\PolicyUser;

/**
 * User & Authentication > Authentication Settings (only the settings node of the model: users and their hashes
 * are never part of the answer).
 *
 *   get    GET   {settings: {...}, meta: {certificates: [{value, label}]}}
 *   set    POST  {settings: {...}}
 */
class SettingsController extends ApiControllerBase
{
    private const FIELDS = ['auth_timeout', 'timeout_type', 'prompt', 'certificate', 'lockout_threshold', 'lockout_duration'];

    public function getAction()
    {
        $mdl = new PolicyUser();
        $rec = [];
        foreach (self::FIELDS as $f) {
            $rec[$f] = (string)$mdl->settings->$f;
        }
        $certs = [['value' => '', 'label' => gettext('Web GUI certificate')]];
        foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
            if (!empty((string)$cert->prv)) {
                $certs[] = ['value' => (string)$cert->refid, 'label' => (string)$cert->descr];
            }
        }
        return ['settings' => $rec, 'meta' => ['certificates' => $certs]];
    }

    public function setAction()
    {
        $data = $this->request->getPost('settings');
        if (!$this->request->isPost() || !is_array($data)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        foreach (self::FIELDS as $f) {
            if (is_string($data[$f] ?? null)) {
                $mdl->settings->$f = trim($data[$f]);
            }
        }
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, 'settings.')) {
                $errors[$field] ??= $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('authentication settings changed by %s', $this->getUserName()));
        return ['result' => 'saved'];
    }
}
