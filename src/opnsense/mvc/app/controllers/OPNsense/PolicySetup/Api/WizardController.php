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

namespace OPNsense\PolicySetup\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicySetup\Wizard;

/**
 * System > Setup Wizard (see PolicySetup\Wizard)
 *   get       current values (time zones as option list)
 *   finish    POST setup[...]: validate everything, apply what changed (network in the background)
 *   skip      POST: leave the wizard, clears the first boot marker
 *   status    progress of the background network apply
 * @package OPNsense\PolicySetup\Api
 */
class WizardController extends ApiControllerBase
{
    public function getAction()
    {
        $cur = Wizard::current();
        $zones = json_decode((string)(new \OPNsense\Core\Backend())->configdRun('system list timezones'), true);
        $options = [];
        foreach (is_array($zones) ? $zones : [] as $key => $label) {
            $options[] = ['value' => (string)$key, 'label' => (string)$label];
        }
        return [
            'setup' => $cur,
            'timezones' => $options,
            'session' => [
                'server' => (string)($_SERVER['SERVER_ADDR'] ?? ''),
                'port' => (string)($_SERVER['SERVER_PORT'] ?? ''),
            ],
        ];
    }

    public function finishAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('setup'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $cur = Wizard::current();
        $new = Wizard::wanted($this->request->getPost('setup'), $cur);
        $validations = Wizard::validate($new, $cur);
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $result = Wizard::apply($new, $cur);
        Wizard::clearFirstBoot();
        return ['result' => 'saved'] + $result;
    }

    public function skipAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Wizard::clearFirstBoot();
        return ['result' => 'done'];
    }

    public function statusAction()
    {
        return Wizard::status();
    }
}
