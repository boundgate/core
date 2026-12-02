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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyProxy\Catalog;
use OPNsense\PolicyProxy\InspectionCa;
use OPNsense\PolicyProxy\Listeners;

/**
 * Engine settings, state and the listener API used by the policy integration.
 *
 * Contract for the policy compiler (all responses json):
 *   GET  capabilities            what can be offered (engines installed, memory, profiles per type)
 *   GET  listeners               [{uuid, key, webfilter, ssl, antivirus, http_port, https_port, mode, inspect_https, av, owner}]
 *   POST ensure_listener         {webfilter, ssl, antivirus, owner} => {status, listener}
 *   POST sync_listeners          {owner, combos: [[webfilter, ssl, antivirus], ...]} => {status, listeners: {key: listener}}
 *   POST release_listener/<uuid> {owner}
 *   POST apply                   write configuration, start / reconfigure / stop the engines
 *   GET  status
 * ACL: listener calls need "Security Profiles: Policy integration (listeners)", set_settings and the
 * category list address need "Security Profiles: Engine settings"; the AntiVirus page uses set_av_settings.
 * PHP callers use \OPNsense\PolicyProxy\Listeners directly (same semantics).
 * @package OPNsense\PolicyProxy
 */
class ServiceController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['listeners', 'capabilities'];

    protected static $internalModelName = 'proxy';
    protected static $internalModelClass = 'OPNsense\PolicyProxy\PolicyProxy';

    /* the malware hash feed (av_feed, av_feed_key, av_feed_days) is set in System > Firmware & Updates > Update Settings (AvdbController) */
    /* the AntiVirus engine (av_engine) is always on: not settable */
    private const SETTINGS = ['enabled', 'categories_url', 'categories_update', 'av_failopen', 'av_max_size',
        'fail_closed'];
    /* File Filter page: behaviour of the content inspection services when they are down */
    private const SERVICE_SETTINGS = ['fail_closed'];
    private const AV_SETTINGS = ['av_failopen', 'av_max_size'];
    private const AV_MIN_TOTAL_MB = 6144;
    private const APPLY_STATE = '/var/db/ospolicy_proxy/apply.json';

    private function memory(): array
    {
        $total = (int)trim(shell_exec('/sbin/sysctl -n hw.physmem'));
        $page = (int)trim(shell_exec('/sbin/sysctl -n hw.pagesize'));
        $free = (int)trim(shell_exec('/sbin/sysctl -n vm.stats.vm.v_free_count'));
        $inact = (int)trim(shell_exec('/sbin/sysctl -n vm.stats.vm.v_inactive_count'));
        return [
            'total_mb' => intdiv($total, 1048576),
            'free_mb' => intdiv(($free + $inact) * $page, 1048576),
            'av_recommended_mb' => self::AV_MIN_TOTAL_MB,
        ];
    }

    private function engineState(): array
    {
        $state = json_decode((string)(new Backend())->configdRun('policy_proxy status'), true);
        return is_array($state) ? $state : ['proxy' => false, 'icap' => false, 'clamd' => false];
    }

    public function getSettingsAction()
    {
        $nodes = $this->getModel()->general->getNodes();
        $settings = array_intersect_key($nodes, array_flip(self::SETTINGS));
        /* the feed key is a credential: never sent back, only whether one is set */
        $settings['av_feed_key_set'] = (string)$this->getModel()->general->av_feed_key !== '' ? '1' : '0';
        unset($settings['av_feed_key']);
        return ['settings' => $settings];
    }

    /**
     * all engine settings (including the category list address), engine settings privilege only
     */
    public function setSettingsAction()
    {
        return $this->storeSettings(self::SETTINGS);
    }

    /**
     * antivirus engine settings only, used by the AntiVirus page
     */
    public function setAvSettingsAction()
    {
        return $this->storeSettings(self::AV_SETTINGS);
    }

    /**
     * content inspection service settings (fail closed), used by the File Filter page
     */
    public function setServiceSettingsAction()
    {
        return $this->storeSettings(self::SERVICE_SETTINGS);
    }

    private function storeSettings(array $keys): array
    {
        if (!$this->request->isPost() || !$this->request->hasPost('settings')) {
            return ['result' => 'failed'];
        }
        $post = (array)$this->request->getPost('settings');
        /* an empty key keeps the stored one (it is never shown), "av_feed_key_clear" removes it */
        if (array_key_exists('av_feed_key', $post) && trim((string)$post['av_feed_key']) === '') {
            unset($post['av_feed_key']);
        }
        if (!empty($post['av_feed_key_clear']) && in_array('av_feed_key', $keys, true)) {
            $post['av_feed_key'] = '';
        }
        unset($post['av_feed_key_clear']);
        $rejected = array_values(array_diff(array_keys($post), $keys));
        if (!empty($rejected)) {
            return ['result' => 'failed', 'validations' => array_fill_keys(
                array_map(fn($k) => 'settings.' . $k, $rejected),
                gettext('This setting cannot be changed here.')
            )];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $mdl->general->setNodes(array_intersect_key($post, array_flip($keys)));
        $result = $this->validate($mdl->general, 'settings');
        if (!empty($result['validations'])) {
            $result['result'] = 'failed';
            return $result;
        }
        $this->save(false, true);
        return ['result' => 'saved'];
    }

    public function statusAction()
    {
        $mdl = $this->getModel();
        $ca = InspectionCa::current($mdl);
        $apply = json_decode((string)@file_get_contents(self::APPLY_STATE), true);
        return [
            'engines' => $this->engineState(),
            'installed' => $this->installed(),
            'enabled' => !empty((string)$mdl->general->enabled),
            'av_engine' => !empty((string)$mdl->general->av_engine),
            'listeners' => Listeners::rows($mdl),
            'categories' => Catalog::status(),
            'source' => Catalog::get()['source'] ?? [],
            'ca' => $ca !== null ? array_merge(['refid' => $ca['refid'], 'descr' => $ca['descr']], InspectionCa::info($ca['crt'])) : null,
            'memory' => $this->memory(),
            'last_apply' => is_array($apply) ? $apply : null,
            'signatures' => $this->signatures(),
            /* shared malware hash list of the AntiVirus database (PolicyIps malware.py), one-line status */
            'hashes' => json_decode((string)(new Backend())->configdRun('policy_ips malware_status'), true),
        ];
    }

    private function installed(): array
    {
        return [
            'proxy' => is_executable('/usr/local/sbin/squid'),
            'icap' => is_executable('/usr/local/bin/c-icap') && is_file('/usr/local/lib/c_icap/virus_scan.so'),
            'clamd' => is_executable('/usr/local/sbin/clamd'),
        ];
    }

    private function signatures(): array
    {
        $result = [];
        foreach (['main', 'daily', 'bytecode'] as $db) {
            foreach (['cvd', 'cld'] as $ext) {
                $file = "/var/db/clamav/{$db}.{$ext}";
                if (is_file($file)) {
                    $result[$db] = date('c', filemtime($file));
                }
            }
        }
        return $result;
    }

    /**
     * write the configuration and start / reconfigure / stop the engines
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $output = trim((string)(new Backend())->configdRun('policy_proxy apply'));
        $lines = explode("\n", $output);
        $json = null;
        foreach (array_reverse($lines) as $line) {
            $json = json_decode($line, true);
            if (is_array($json)) {
                break;
            }
        }
        $errors = array_values(array_filter($lines, fn($l) => $l !== '' && json_decode($l, true) === null));
        $result = [
            'status' => is_array($json) && empty($errors) ? 'ok' : 'failed',
            'warnings' => is_array($json) ? ($json['warnings'] ?? []) : [],
            'errors' => $errors,
            'time' => time(),
        ];
        @file_put_contents(self::APPLY_STATE, json_encode($result));
        return $result;
    }

    public function listenersAction()
    {
        return ['listeners' => Listeners::rows($this->getModel())];
    }

    private function owner(): string
    {
        $owner = (string)$this->request->getPost('owner', null, 'api');
        if (!preg_match('/^[a-z0-9_]{1,32}$/', $owner)) {
            throw new UserException(gettext('Invalid owner.'), gettext('Security Profiles'));
        }
        return $owner;
    }

    /**
     * find or create the listener of a profile combination, saves the configuration, does not apply
     */
    public function ensureListenerAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $owner = $this->owner();
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        try {
            $row = Listeners::ensure(
                $mdl,
                (string)$this->request->getPost('webfilter', null, ''),
                (string)$this->request->getPost('ssl', null, ''),
                (string)$this->request->getPost('antivirus', null, ''),
                $owner,
                (string)$this->request->getPost('ips', null, ''),
                (string)$this->request->getPost('filefilter', null, '')
            );
        } catch (\InvalidArgumentException $e) {
            throw new UserException($e->getMessage(), gettext('Security Profiles'));
        }
        $this->save(false, true);
        return ['status' => 'ok', 'listener' => $row];
    }

    /**
     * keep exactly the given profile combinations for an owner, saves, does not apply
     */
    public function syncListenersAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $owner = $this->owner();
        $combos = $this->request->getPost('combos');
        if (is_string($combos)) {
            $combos = json_decode($combos, true);
        }
        if (!is_array($combos)) {
            throw new UserException(gettext('combos must be a list of [webfilter, ssl, antivirus, ips].'), gettext('Security Profiles'));
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        try {
            $rows = Listeners::sync($mdl, $owner, $combos);
        } catch (\InvalidArgumentException $e) {
            throw new UserException($e->getMessage(), gettext('Security Profiles'));
        }
        $this->save(false, true);
        return ['status' => 'ok', 'listeners' => $rows];
    }

    public function releaseListenerAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['status' => 'failed'];
        }
        $owner = $this->owner();
        Config::getInstance()->lock();
        $removed = Listeners::release($this->getModel(), (string)$uuid, $owner);
        $this->save(false, true);
        return ['status' => 'ok', 'removed' => $removed];
    }

    /**
     * input for the policy editor (inspection mode / profile compatibility) and validation
     */
    public function capabilitiesAction()
    {
        $mdl = $this->getModel();
        $installed = $this->installed();
        $memory = $this->memory();
        $profiles = ['webfilter' => [], 'ssl' => [], 'antivirus' => []];
        foreach ($mdl->webfilters->webfilter->iterateItems() as $uuid => $node) {
            $profiles['webfilter'][] = ['uuid' => $uuid, 'name' => (string)$node->name];
        }
        foreach ($mdl->sslprofiles->ssl->iterateItems() as $uuid => $node) {
            $profiles['ssl'][] = ['uuid' => $uuid, 'name' => (string)$node->name, 'mode' => (string)$node->mode];
        }
        foreach ($mdl->antiviruses->antivirus->iterateItems() as $uuid => $node) {
            $profiles['antivirus'][] = ['uuid' => $uuid, 'name' => (string)$node->name, 'enabled' => !empty((string)$node->enabled)];
        }
        $av_available = $installed['icap'] && $installed['clamd'];
        return [
            'proxy' => [
                'available' => $installed['proxy'] && !empty((string)$mdl->general->enabled),
                'installed' => $installed['proxy'],
                'webfilter' => $installed['proxy'],
                'ssl_modes' => InspectionCa::current($mdl) !== null ? ['none', 'certificate', 'deep'] : ['none', 'certificate'],
                'antivirus' => $av_available && !empty((string)$mdl->general->av_engine),
                'antivirus_installed' => $av_available,
                'antivirus_hint' => $memory['total_mb'] < self::AV_MIN_TOTAL_MB
                    ? sprintf(gettext('The antivirus engine needs about 1.5 GB of memory, %d MB are installed (8 GB recommended).'), $memory['total_mb'])
                    : '',
                'ca' => InspectionCa::current($mdl) !== null,
                'categories' => Catalog::status()['installed'],
            ],
            'memory' => $memory,
            'profiles' => $profiles,
        ];
    }

    /**
     * download the category lists and rebuild the database in the background
     */
    public function updateCategoriesAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $force = $this->request->getPost('force') === '1' ? '--force' : '';
        (new Backend())->configdpRun('policy_proxy categories_bg', [$force]);
        return ['status' => 'started'];
    }

    /**
     * categories of a host or URL, optionally the verdict of a listener port
     */
    public function lookupAction()
    {
        $target = (string)$this->request->get('target', null, '');
        $port = (string)$this->request->get('port', null, '');
        if (!preg_match('/^[A-Za-z0-9.:\/_?=&%~+-]{1,512}$/', $target) || ($port !== '' && !ctype_digit($port))) {
            return ['status' => 'failed'];
        }
        $out = json_decode((string)(new Backend())->configdpRun('policy_proxy lookup', [$target, $port]), true);
        return is_array($out) ? $out : ['status' => 'failed'];
    }
}
