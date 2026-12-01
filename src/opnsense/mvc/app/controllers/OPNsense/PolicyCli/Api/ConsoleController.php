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

namespace OPNsense\PolicyCli\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyCli\PolicyCli;

/**
 * Web CLI console sessions (a root shell: the OPNsense console menu).
 *
 * Needs the "page-policy-cli" privilege, POST with a valid CSRF token (ApiControllerBase) and a GUI
 * login session: API key calls are refused, the one-time URL belongs to the browser that asked for it.
 */
class ConsoleController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['sessions'];

    /**
     * @return array|null error response or null when the request may proceed
     */
    private function guiPostOnly()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Use POST.')];
        }
        if (!empty($this->request->getHeader('Authorization')) || !$this->session->has('Username')) {
            return ['status' => 'error', 'message' => gettext('The CLI console requires a GUI login session.')];
        }
        return null;
    }

    /**
     * start a console session for the logged in user, return its one-time URL
     * (single connection, must be used within 30 seconds)
     * @return array
     */
    public function openAction()
    {
        $error = $this->guiPostOnly();
        if ($error !== null) {
            return $error;
        }
        $model = new PolicyCli();
        if ((string)$model->general->enabled != '1') {
            return ['status' => 'error', 'message' => gettext('The CLI console is disabled.')];
        }
        $user = $this->getUserName();
        $address = $this->request->getClientAddress();
        $response = json_decode((new Backend())->configdpRun(
            'policy_cli open',
            [$user, $address, (string)$model->general->idle_timeout]
        ) ?? '', true);
        if (!is_array($response) || ($response['status'] ?? '') != 'ok') {
            $reason = is_array($response) && !empty($response['message']) ? $response['message'] : 'backend failure';
            $this->getLogger('audit')->notice(sprintf(
                '[CLI Console] user %s from %s could not open a console: %s',
                $user,
                $address,
                $reason
            ));
            return ['status' => 'error', 'message' => sprintf(gettext('Unable to open a console: %s'), $reason)];
        }
        return [
            'status' => 'ok',
            'id' => (int)$response['slot'],
            'token' => $response['token'],
            'url' => $response['path'],
            'idle' => (int)$response['idle'],
        ];
    }

    /**
     * end a session, the caller has to know its token
     * @return array
     */
    public function closeAction()
    {
        $error = $this->guiPostOnly();
        if ($error !== null) {
            return $error;
        }
        $slot = (string)$this->request->getPost('id');
        $token = (string)$this->request->getPost('token');
        if (!preg_match('/^[1-9]$/', $slot) || !preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
            return ['status' => 'error', 'message' => 'invalid session'];
        }
        $response = json_decode((new Backend())->configdpRun('policy_cli close', [$slot, $token]) ?? '', true);
        return is_array($response) ? $response : ['status' => 'error'];
    }

    /**
     * active sessions (without tokens)
     * @return array
     */
    public function sessionsAction()
    {
        $response = json_decode((new Backend())->configdRun('policy_cli list') ?? '', true);
        return is_array($response) ? $response : ['status' => 'error', 'sessions' => []];
    }
}
