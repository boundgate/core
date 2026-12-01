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

namespace OPNsense\PolicyProxy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyProxy\PolicyProxy;

/**
 * AntiVirus database (System > Firmware & Updates > Update Settings): the MalwareBazaar hash feed of the shared malware
 * hash list (enable, Auth-Key, retention) and the status of both parts (virus signatures, hash list).
 * Stored in PolicyProxy general (av_feed, av_feed_key, av_feed_days); the Auth-Key is never sent back, only key_set.
 * @package OPNsense\PolicyProxy
 */
class AvdbController extends ApiControllerBase
{
    public function getAction()
    {
        $general = (new PolicyProxy())->general;
        return [
            'feed' => (string)$general->av_feed === '1',
            'key_set' => trim((string)$general->av_feed_key) !== '',
            'days' => (int)(string)$general->av_feed_days ?: 30,
            'status' => $this->status(),
        ];
    }

    /**
     * POST feed (1|0), key (keeps the stored one when empty), key_clear (1 removes it), days
     */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $key = trim((string)$this->request->getPost('key'));
        if ($key !== '' && !preg_match('/^[A-Za-z0-9_-]{8,128}$/', $key)) {
            return ['result' => 'failed', 'validations' => ['key' => gettext('Enter the Auth-Key as shown by the abuse.ch authentication portal.')]];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyProxy();
        $mdl->general->av_feed = (string)$this->request->getPost('feed') === '1' ? '1' : '0';
        $mdl->general->av_feed_days = (string)$this->request->getPost('days');
        if ($key !== '') {
            $mdl->general->av_feed_key = $key;
        } elseif ((string)$this->request->getPost('key_clear') === '1') {
            $mdl->general->av_feed_key = '';
        }
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = (string)$msg->getField();
            if (strpos($field, 'general.av_feed') === 0) {
                /* never echo the submitted value, only the message */
                $validations[$field === 'general.av_feed_days' ? 'days' : 'key'] = (string)$msg->getMessage();
            }
        }
        if ($validations) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    /**
     * update now: both parts through System > Updates (history, rate limits), the hash list alone without it
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        if (class_exists('\\OPNsense\\PolicyUpdates\\State')) {
            \OPNsense\PolicyUpdates\State::enqueue(['av'], 'manual', []);
            (new Backend())->configdRun('policy_updates worker', true);
        } else {
            (new Backend())->configdRun('policy_ips malware_update_bg');
        }
        return ['result' => 'queued'];
    }

    public function statusAction()
    {
        return ['status' => $this->status()];
    }

    private function status(): array
    {
        $result = [];
        if (class_exists('\\OPNsense\\PolicyUpdates\\Providers\\Antivirus')) {
            $result = (new \OPNsense\PolicyUpdates\Providers\Antivirus())->summary();
            $progress = \OPNsense\PolicyUpdates\State::read();
            $state = $progress['items']['av'] ?? [];
            $result['last_attempt'] = $state['last_attempt'] ?? null;
            $result['last_error'] = \OPNsense\PolicyUpdates\Util::redact((string)($state['last_error'] ?? ''));
            $result['running'] = ($progress['current']['id'] ?? null) === 'av' || in_array('av', array_map(fn($q) => $q[0], $progress['queue'] ?? []), true);
        } else {
            $data = json_decode((string)(new Backend())->configdRun('policy_ips malware_status'), true) ?: [];
            $result['hashes'] = ['installed' => true, 'builtin' => (int)($data['builtin'] ?? 0),
                'feed' => (int)($data['feed_entries'] ?? 0), 'learned' => (int)($data['learned_entries'] ?? 0),
                'updated' => $data['updated'] ?? null, 'error' => (string)($data['error'] ?? '')];
        }
        return $result;
    }
}
