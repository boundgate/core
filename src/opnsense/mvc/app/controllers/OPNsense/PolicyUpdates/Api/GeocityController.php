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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\GeoCity;

/**
 * Update Settings: city level locations (MaxMind GeoLite2 City), next to the GeoIP source.
 *   get   {enabled, account_id, key_set, geoip_key}   the licence key is never returned
 *   set   POST enabled, account_id, license_key (empty: keep the stored one), key_clear
 */
class GeocityController extends ApiControllerBase
{
    public function getAction()
    {
        $mdl = new GeoCity();
        return [
            'enabled' => (string)$mdl->enabled === '1',
            'account_id' => (string)$mdl->account_id,
            'key_set' => (string)$mdl->license_key !== '',
            'geoip_key' => GeoCity::geoipKey() !== '',
        ];
    }

    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $mdl = new GeoCity();
        $mdl->enabled = $this->request->getPost('enabled') === '1' ? '1' : '0';
        $mdl->account_id = trim((string)$this->request->getPost('account_id'));
        $key = trim((string)$this->request->getPost('license_key'));
        if ($this->request->getPost('key_clear') === '1') {
            $mdl->license_key = '';
        } elseif ($key !== '') {
            $mdl->license_key = $key;
        }
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $validations[$msg->getField()] = $msg->getMessage();
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }
}
