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
use OPNsense\PolicySecurity\Compatibility;
use OPNsense\PolicySecurity\Engines;
use OPNsense\PolicySecurity\LocalEndpoint;
use OPNsense\PolicySecurity\Profiles;

/**
 * Compatibility matrix (security profile type x inspection mode x policy action) and selection validation.
 * @package OPNsense\PolicySecurity
 */
class MatrixController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['resolve', 'validate'];

    /**
     * GET /api/policy_security/matrix/get
     * @return array Compatibility::describe() + engines (component status incl. running / memory)
     */
    public function getAction()
    {
        return Compatibility::describe() + ['engines' => Engines::status(false, true)];
    }

    /**
     * GET /api/policy_security/matrix/resolve?mode=flow|proxy&action=accept|deny
     * @return array type => [label, field, page, state, reason, available, unavailable_reason, install, (variants)]
     */
    public function resolveAction()
    {
        $mode = (string)$this->request->get('mode', null, 'flow');
        $action = (string)$this->request->get('action', null, 'accept');
        if (!Compatibility::isMode($mode) || !Compatibility::isAction($action)) {
            return ['status' => 'failed', 'message' => gettext('mode must be flow or proxy, action accept or deny')];
        }
        return ['mode' => $mode, 'action' => $action,
            'types' => Compatibility::resolveAll($mode, $action, Engines::status())];
    }

    /**
     * POST /api/policy_security/matrix/validate {mode, action, selections: {type: uuid}}
     * @return array ['result' => 'ok'|'failed', 'errors' => {field: message}, 'warnings' => [...]]
     */
    public function validateAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'errors' => ['request' => gettext('POST required')], 'warnings' => []];
        }
        $mode = (string)$this->request->getPost('mode', null, '');
        $action = (string)$this->request->getPost('action', null, '');
        $selections = $this->request->getPost('selections', null, []);
        if (!is_array($selections)) {
            $selections = [];
        }
        $profiles = Profiles::collect(LocalEndpoint::caller($this));
        /* types whose module is not installed stay missing: validation reports them as not installed */
        $known = array_filter($profiles, fn($rows) => $rows !== null);
        $errors = Compatibility::validateSelection($mode, $action, $selections, Engines::status(), $known);
        return [
            'result' => empty($errors) ? 'ok' : 'failed',
            'errors' => empty($errors) ? new \stdClass() : $errors,
            'warnings' => empty($errors) ? Compatibility::warnings($mode, $action, $selections, $known) : [],
        ];
    }
}
