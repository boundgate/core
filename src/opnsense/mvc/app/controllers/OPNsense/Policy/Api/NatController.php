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

namespace OPNsense\Policy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\NatObjects;

/**
 * NAT mode of the policy engine (the "Central SNAT" switch of System: Settings, see SystemSettingsController)
 *   get    {mode: central|policy, conflicts: policies blocking a switch to central NAT}
 *   set    POST mode=central|policy, refused (validations) while the switch would orphan virtual IPs / IP pools
 * @package OPNsense\Policy\Api
 */
class NatController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    protected static $internalModelName = 'policy';
    protected static $internalModelClass = 'OPNsense\Policy\Policy';

    public function getAction()
    {
        return [
            'mode' => NatObjects::mode(),
            'conflicts' => NatObjects::switchConflicts(NatObjects::MODE_CENTRAL),
            'snat_rules' => $this->snatRuleCount(),
        ];
    }

    public function setAction()
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost()) {
            return $result;
        }
        return $this->applyMode((string)$this->request->getPost('mode'));
    }

    private function applyMode(string $mode): array
    {
        if (!in_array($mode, [NatObjects::MODE_CENTRAL, NatObjects::MODE_POLICY], true)) {
            return ['result' => 'failed', 'validations' => ['mode' => gettext('Unknown NAT mode.')]];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        if ((string)$mdl->general->nat_mode === $mode) {
            Config::getInstance()->unlock();
            return ['result' => 'saved', 'mode' => $mode];
        }
        $mdl->general->nat_mode = $mode;
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            if (strpos($msg->getField(), 'general.') !== false) {
                $validations['mode'] = $msg->getMessage();
            }
        }
        $conflicts = NatObjects::switchConflicts($mode);
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations, 'conflicts' => $conflicts];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved', 'mode' => $mode];
    }

    private function snatRuleCount(): int
    {
        $cnf = Config::getInstance()->object();
        $rules = $cnf->OPNsense->Policy->CentralSnat->rules ?? null;
        return $rules !== null ? count($rules->children()) : 0;
    }
}
