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

namespace OPNsense\PolicyDns\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyDns\PolicyDns;
use OPNsense\Unbound\Unbound;

/**
 * DNS query recording state for the warning banner of the DNS filter and Log & Report pages.
 *
 * The stock dnsbl module of Unbound only logs queries (blocked, monitored, "log all") while the Unbound
 * statistics (unbound.general.stats) are enabled, without them the DNS filter still filters but records nothing.
 * The URLs avoid words that content blockers match ("stats", "log", ...):
 *   GET  /api/policy_dns/status/query_recording    {stats_enabled, unbound_enabled, unbound_running,
 *                                                   dns_filter_in_use, log_options_in_use, can_enable}
 *   POST /api/policy_dns/status/enable_recording   enable the statistics (stock model + stock restart),
 *                                                   returns the new state
 * @package OPNsense\PolicyDns
 */
class StatusController extends ApiControllerBase
{
    public function queryRecordingAction()
    {
        return $this->recordingState();
    }

    public function enableRecordingAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => gettext('Use POST.')];
        }
        if (!$this->mayEnable()) {
            return ['status' => 'failed', 'message' => gettext('Changing the Unbound DNS settings is not permitted for this user.')];
        }
        $config = Config::getInstance();
        $config->lock();
        try {
            $mdl = new Unbound();
            $changed = (string)$mdl->general->stats !== '1';
            if ($changed) {
                $mdl->general->stats = '1';
                $mdl->serializeToConfig(false, true);
                $config->save();
            }
        } finally {
            $config->unlock();
        }
        $result = 'OK';
        if ($changed) {
            /* same as the stock Unbound reconfigure (forced restart): stop, then start when enabled */
            $backend = new Backend();
            $backend->configdRun('unbound stop');
            if ((string)(new Unbound())->general->enabled === '1') {
                $result = trim((string)$backend->configdRun('unbound start'));
            }
        }
        $state = $this->recordingState();
        $state['status'] = $result === 'OK' && $state['stats_enabled'] ? 'ok' : 'failed';
        $state['changed'] = $changed;
        if ($state['status'] !== 'ok') {
            $state['message'] = gettext('Unbound DNS could not be restarted, check Services > Unbound DNS.');
        }
        return $state;
    }

    private function recordingState(): array
    {
        $unbound = new Unbound();
        $enabled = (string)$unbound->general->enabled === '1';
        $status = $enabled ? strtolower((string)(new Backend())->configdRun('unbound status')) : '';
        $dns = new PolicyDns();
        $profiles = [];
        $logOptions = false;
        foreach ($dns->profiles->profile->iterateItems() as $uuid => $profile) {
            if ((string)$profile->enabled !== '1') {
                continue;
            }
            $profiles[$uuid] = true;
            if (
                (string)$profile->log_blocked === '1' || (string)$profile->log_all === '1' ||
                trim((string)$profile->monitor_categories) !== ''
            ) {
                $logOptions = true;
            }
        }
        $inUse = false;
        foreach ($dns->assignments->assignment->iterateItems() as $item) {
            if ((string)$item->enabled === '1' && !empty($profiles[(string)$item->profile])) {
                $inUse = true;
                break;
            }
        }
        if (!$inUse && class_exists('OPNsense\Policy\Policy')) {
            $policy = new \OPNsense\Policy\Policy();
            foreach ($policy->policies->policy->iterateItems() as $item) {
                if ((string)$item->enabled === '1' && !empty($profiles[(string)$item->dnsfilter_profile])) {
                    $inUse = true;
                    break;
                }
            }
        }
        return [
            'stats_enabled' => (string)$unbound->general->stats === '1',
            'unbound_enabled' => $enabled,
            'unbound_running' => $enabled && strpos($status, 'is running') !== false,
            'dns_filter_in_use' => $inUse,
            'log_options_in_use' => $logOptions,
            'can_enable' => $this->mayEnable(),
        ];
    }

    /* the action itself is ACL protected (DNS filter privilege), changing Unbound also needs its settings privilege */
    private function mayEnable(): bool
    {
        $acl = new ACL();
        $user = $this->getUserName();
        return $acl->isPageAccessible($user, '/api/policy_dns/status/enable_recording') &&
            $acl->isPageAccessible($user, '/api/unbound/settings/set');
    }
}
