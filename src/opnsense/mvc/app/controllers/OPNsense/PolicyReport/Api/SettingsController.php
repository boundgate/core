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
use OPNsense\Core\Config;
use OPNsense\Syslog\Syslog;

/**
 * Log & Report collector settings (get / set of the "general" section), plus the settings page
 * (get_page / set_page): the collector settings and the local retention of the system logs
 * (OPNsense\Syslog general) in one flat record, applied on save.
 * @package OPNsense\PolicyReport
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'policyreport';
    protected static $internalModelClass = 'OPNsense\PolicyReport\PolicyReport';

    /* page key => field of the general section of the collector model */
    private const REPORT_FIELDS = [
        'enabled', 'retention_days', 'max_size', 'flow_port', 'local_traffic', 'unlogged_flows',
        'events', 'events_debug', 'dns', 'suricata', 'geoip',
    ];

    /* page key => field of the general section of the syslog model */
    private const SYSLOG_FIELDS = [
        'system_days' => 'maxpreserve',
        'system_file_size' => 'maxfilesize',
    ];

    public function getPageAction($id = null)
    {
        $gen = $this->getModel()->general;
        $settings = [];
        foreach (self::REPORT_FIELDS as $key) {
            $settings[$key] = (string)$gen->$key;
        }
        $sys = (new Syslog())->general;
        foreach (self::SYSLOG_FIELDS as $key => $field) {
            $settings[$key] = (string)$sys->$field;
        }
        return ['settings' => $settings];
    }

    public function setPageAction($id = null)
    {
        if (!$this->request->isPost() || !is_array($post = $this->request->getPost('settings'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $mdl = $this->getModel();
        $syslog = new Syslog();
        $before = [json_encode($mdl->general->getNodes()), json_encode($syslog->general->getNodes())];
        foreach (self::REPORT_FIELDS as $key) {
            if (isset($post[$key]) && !is_array($post[$key])) {
                $mdl->general->$key = trim((string)$post[$key]);
            }
        }
        foreach (self::SYSLOG_FIELDS as $key => $field) {
            if (isset($post[$key]) && !is_array($post[$key])) {
                $syslog->general->$field = trim((string)$post[$key]);
            }
        }
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = substr((string)$msg->getField(), strlen('general.'));
            $validations['settings.' . $field] = $msg->getMessage();
        }
        foreach ($syslog->performValidation() as $msg) {
            $key = array_search(substr((string)$msg->getField(), strlen('general.')), self::SYSLOG_FIELDS, true);
            $validations['settings.' . ($key ?: 'system_days')] = $msg->getMessage();
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $reportChanged = json_encode($mdl->general->getNodes()) !== $before[0];
        $syslogChanged = json_encode($syslog->general->getNodes()) !== $before[1];
        if (!$reportChanged && !$syslogChanged) {
            return ['result' => 'saved', 'applied' => true, 'apply_error' => ''];
        }
        if ($reportChanged) {
            $mdl->serializeToConfig(false, true);
        }
        if ($syslogChanged) {
            /* retention of the system logs is read by the nightly log archive job, nothing to reload */
            $syslog->serializeToConfig(false, true);
        }
        Config::getInstance()->save();
        $error = $reportChanged ? $this->applyCollector() : '';
        return ['result' => 'saved', 'applied' => $error === '', 'apply_error' => $error];
    }

    /**
     * same steps as Api/ServiceController::reconfigureAction: (re)start or stop the collector, the retention
     * cron job and the flow export option of the policy rules
     * @return string error message, empty when applied
     */
    private function applyCollector()
    {
        $backend = new Backend();
        if ((string)$this->getModel()->general->enabled === '1') {
            $running = str_contains((string)$backend->configdRun('policylog status'), 'is running');
            $result = trim($backend->configdRun('policylog ' . ($running ? 'restart' : 'start')));
        } else {
            $result = trim($backend->configdRun('policylog stop'));
        }
        $backend->configdRun('cron restart');
        $backend->configdRun('filter reload skip_alias', true);
        return $result === 'OK' ? '' : gettext('The session collector could not be restarted.');
    }
}
