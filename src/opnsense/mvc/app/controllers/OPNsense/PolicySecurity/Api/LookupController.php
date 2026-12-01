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

namespace OPNsense\PolicySecurity\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicyDiag\Environment;
use OPNsense\PolicySecurity\Lookup;

/**
 * Security Profiles > Diagnostics (read only).
 *
 *   GET  options   interfaces, firewall policies, the requesting client address (form choices)
 *   POST run       lookup[target, source, srcintf, policy, mode (policy|all), port, sha256]: one card per engine with
 *                  its verdict and reason chain, and the final result (see OPNsense\PolicySecurity\Lookup)
 */
class LookupController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['options'];

    public function optionsAction()
    {
        $env = new Environment();
        $interfaces = [];
        foreach ($env->devices as $ifkey => $device) {
            $interfaces[] = ['value' => $ifkey, 'label' => $env->label($ifkey)];
        }
        $policies = [];
        $mdl = new \OPNsense\Policy\Policy();
        foreach ($mdl->policies->policy->iterateItems() as $uuid => $policy) {
            $policies[] = [
                'value' => $uuid, 'label' => sprintf('%s (#%s)', (string)$policy->name, (string)$policy->sequence),
                'sequence' => (int)(string)$policy->sequence, 'enabled' => !empty((string)$policy->enabled),
                'action' => (string)$policy->action, 'inspection' => (string)$policy->inspection_mode,
            ];
        }
        usort($policies, fn($a, $b) => $a['sequence'] <=> $b['sequence']);
        return ['status' => 'ok', 'interfaces' => $interfaces, 'policies' => $policies,
            'client' => (string)$this->request->getClientAddress()];
    }

    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $input = $this->request->getPost('lookup');
        $env = new Environment();
        [$query, $errors] = Lookup::input(is_array($input) ? $input : [], array_keys($env->devices));
        if (!empty($errors)) {
            $validations = [];
            foreach ($errors as $key => $msg) {
                $validations['lookup.' . $key] = $msg;
            }
            return ['status' => 'failed', 'validations' => $validations];
        }
        return (new Lookup())->run($query);
    }
}
