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


namespace OPNsense\PolicyThreat\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;

/**
 * GeoIP database source, stored in the stock alias model (alias.geoip.url) so the stock
 * alias updater keeps using it. The provider token is never sent back to the browser.
 * @package OPNsense\PolicyThreat
 */
class GeoipController extends ApiControllerBase
{
    private const PROVIDERS = [
        'ipinfo' => 'https://ipinfo.io/data/ipinfo_lite.csv.gz?token=%s',
        'maxmind' => 'https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=%s&suffix=zip',
    ];

    /**
     * @return array [provider, token_set, custom_url (only without token), status]
     */
    public function getAction()
    {
        $url = (string)(new Alias())->geoip->url;
        $provider = $url === '' ? 'none' : 'custom';
        if (strpos($url, 'ipinfo.io/') !== false) {
            $provider = 'ipinfo';
        } elseif (strpos($url, 'maxmind.com/') !== false) {
            $provider = 'maxmind';
        }
        return [
            'provider' => $provider,
            'token_set' => $provider !== 'custom' && $provider !== 'none' && preg_match('/(token|license_key)=[^&]+/', $url) === 1,
            'custom_url' => $provider === 'custom' ? preg_replace('/(token|key|license_key)=[^&]+/i', '$1=…', $url) : '',
            'status' => $this->status(),
        ];
    }

    /**
     * POST provider (none|ipinfo|maxmind|custom), token (keeps the stored one when empty), custom_url
     */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $provider = (string)$this->request->getPost('provider');
        $token = trim((string)$this->request->getPost('token'));
        $custom = trim((string)$this->request->getPost('custom_url'));
        Config::getInstance()->lock();
        $mdl = new Alias();
        $current = (string)$mdl->geoip->url;
        if ($provider === 'none') {
            $url = '';
        } elseif (isset(self::PROVIDERS[$provider])) {
            if ($token === '' && preg_match('/(?:token|license_key)=([^&]+)/', $current, $m) &&
                    strpos($current, $provider === 'ipinfo' ? 'ipinfo.io/' : 'maxmind.com/') !== false) {
                $token = urldecode($m[1]);
            }
            if (!preg_match('/^[A-Za-z0-9_\-]{6,128}$/', $token)) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'validations' => ['token' => gettext('Enter the access token (letters, digits, - and _).')]];
            }
            $url = sprintf(self::PROVIDERS[$provider], rawurlencode($token));
        } elseif ($provider === 'custom') {
            if (!preg_match('#^https://[^\s"\'<>]+$#', $custom)) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'validations' => ['custom_url' => gettext('Enter an https:// URL.')]];
            }
            $url = $custom;
        } else {
            Config::getInstance()->unlock();
            return ['result' => 'failed'];
        }
        $mdl->geoip->url = $url;
        $errors = $mdl->performValidation();
        if (count($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => ['custom_url' => (string)$errors[0]->getMessage()]];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Filter');
        return ['result' => 'saved'];
    }

    /**
     * download the database now (also refreshes country aliases)
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $out = trim((new Backend())->configdRun('filter update geoip'));
        (new Backend())->configdRun('filter refresh_aliases', true);
        /* rebuild the address information database (country, AS, provider) used by the IP cards */
        (new Backend())->configdRun('policy_report ipinfo build', true);
        return ['result' => $out === 'OK' ? 'ok' : 'failed', 'status' => $this->status()];
    }

    private function status()
    {
        $stats = json_decode((new Backend())->configdRun('filter geoip stats') ?: '{}', true) ?: [];
        return [
            'address_count' => (int)($stats['address_count'] ?? 0),
            'file_count' => (int)($stats['file_count'] ?? 0),
            'timestamp' => $stats['timestamp'] ?? null,
        ];
    }
}
