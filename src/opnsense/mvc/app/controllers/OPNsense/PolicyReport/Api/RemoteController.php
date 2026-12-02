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

namespace OPNsense\PolicyReport\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;

/**
 * Log & Report > Settings: remote syslog servers (the system's syslog destinations, OPNsense\Syslog model).
 * Every change is applied right away (syslog-ng configuration rendered and reloaded), answers carry
 * {applied, apply_error} for OSPolicy.AutoApply.
 * @package OPNsense\PolicyReport
 */
class RemoteController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'server';
    protected static $internalModelClass = 'OPNsense\Syslog\Syslog';

    public function searchServerAction()
    {
        return $this->searchBase(
            'destinations.destination',
            ['enabled', 'description', 'hostname', 'port', 'transport', 'program', 'level', 'facility'],
            'description'
        );
    }

    public function getServerAction($uuid = null)
    {
        return $this->getBase('server', 'destinations.destination', $uuid);
    }

    public function addServerAction()
    {
        return $this->applied($this->addBase('server', 'destinations.destination'));
    }

    public function setServerAction($uuid)
    {
        return $this->applied($this->setBase('server', 'destinations.destination', $uuid));
    }

    public function delServerAction($uuid)
    {
        return $this->applied($this->delBase('destinations.destination', $uuid));
    }

    public function toggleServerAction($uuid, $enabled = null)
    {
        return $this->applied($this->toggleBase('destinations.destination', $uuid, $enabled));
    }

    /**
     * render and reload syslog-ng (retry of a failed apply)
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $error = $this->reload();
        return ['status' => $error === '' ? 'ok' : 'failed', 'applied' => $error === '', 'apply_error' => $error];
    }

    private function applied($result)
    {
        if (in_array($result['result'] ?? '', ['saved', 'deleted', 'Enabled', 'Disabled'])) {
            $error = $this->reload();
            $result['applied'] = $error === '';
            $result['apply_error'] = $error;
        }
        return $result;
    }

    /**
     * same steps as the stock syslog service reconfigure: template, then reload (start when not running)
     * @return string error message, empty when applied
     */
    private function reload()
    {
        $backend = new Backend();
        if (trim($backend->configdpRun('template reload', ['OPNsense/Syslog'])) !== 'OK') {
            return gettext('The syslog configuration could not be generated.');
        }
        $status = $backend->configdRun('syslog status');
        $action = str_contains((string)$status, 'is running') ? 'reload' : 'start';
        if (trim($backend->configdRun('syslog ' . $action)) !== 'OK') {
            return gettext('The syslog service could not be reloaded.');
        }
        return '';
    }
}
