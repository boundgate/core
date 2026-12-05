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

/**
 * WiFi controller: scheduled channel planning (model OPNsense\PolicyWifi\PolicyWifi, general.plan_*), the daily
 * check of the access points' firmware and, when switched on, automatic firmware upgrades at the start of the
 * maintenance window (general.fw_*)
 * @return array cron jobs
 */
function policy_wifi_cron()
{
    $jobs = [];
    try {
        $mdl = new \OPNsense\PolicyWifi\PolicyWifi();
    } catch (\Throwable $e) {
        return $jobs;
    }
    if (count(iterator_to_array($mdl->aps->ap->iterateItems())) === 0) {
        return $jobs;
    }
    $cmd = '/usr/local/opnsense/scripts/policy_wifi/plan.php';
    $mode = (string)$mdl->general->plan_mode;
    if ($mode === 'daily') {
        [$hour, $minute] = array_map('intval', explode(':', (string)$mdl->general->plan_time . ':0'));
        $jobs[]['autocron'] = [$cmd, (string)$minute, (string)$hour];
    } elseif ($mode === 'interval') {
        $hours = max(1, min(24, (int)(string)$mdl->general->plan_hours));
        $jobs[]['autocron'] = [$cmd, '7', $hours === 24 ? '3' : '*/' . $hours];
    }
    $fw = '/usr/local/opnsense/scripts/policy_wifi/firmware.php';
    $jobs[]['autocron'] = [$fw . ' check', '41', '4'];
    if ((string)$mdl->general->fw_auto === '1') {
        [$hour, $minute] = array_map('intval', explode(':', (string)$mdl->general->fw_start . ':0'));
        $days = (string)$mdl->general->fw_days;
        $jobs[]['autocron'] = [$fw . ' auto', (string)$minute, (string)$hour, '*', '*', $days !== '' ? $days : '*'];
    }
    return $jobs;
}
