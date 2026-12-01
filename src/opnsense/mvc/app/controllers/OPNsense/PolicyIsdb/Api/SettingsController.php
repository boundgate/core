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

namespace OPNsense\PolicyIsdb\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyIsdb\Catalog;

/**
 * Internet Service Database settings: automatic updates and the sources that are never downloaded
 * @package OPNsense\PolicyIsdb
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'isdb';
    protected static $internalModelClass = 'OPNsense\PolicyIsdb\PolicyIsdb';

    public function getAction()
    {
        $mdl = $this->getModel();
        return ['isdb' => ['general' => [
            'enabled' => (string)$mdl->general->enabled,
            'disabled_sources' => (string)$mdl->general->disabled_sources,
        ]]];
    }

    /**
     * only the general section, custom services and groups have their own actions
     */
    public function setAction()
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost()) {
            return $result;
        }
        $post = $this->request->getPost('isdb');
        $general = is_array($post) && is_array($post['general'] ?? null) ? $post['general'] : [];
        $mdl = $this->getModel();
        if (isset($general['enabled'])) {
            $mdl->general->enabled = $general['enabled'] === '1' ? '1' : '0';
        }
        if (isset($general['disabled_sources'])) {
            $ids = array_intersect(
                array_filter(explode(',', (string)$general['disabled_sources'])),
                array_keys(Catalog::sources())
            );
            $mdl->general->disabled_sources = implode(',', array_diff($ids, ['static']));
        }
        $result = $this->validate();
        if (empty($result['result'])) {
            $result = $this->save(false, true);
            $backend = new Backend();
            /* cron job follows "enabled", tables of disabled sources disappear */
            $backend->configdRun('cron restart');
            $backend->configdRun('policy_isdb build');
        }
        return $result;
    }
}
