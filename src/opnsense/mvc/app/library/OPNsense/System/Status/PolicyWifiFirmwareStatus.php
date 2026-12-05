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
namespace OPNsense\System\Status;

use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * Notification (header bell) for the firmware of the managed access points: new OpenWrt releases found by the
 * daily check, and a failed upgrade. Reads only the state file of the WiFi controller
 * (scripts/policy_wifi/apfirmware.py), no access point is contacted on a page load.
 */
class PolicyWifiFirmwareStatus extends AbstractStatus
{
    private const STATE = '/var/db/ospolicy_wifi/firmware.json';
    private const DISMISSED = '/var/db/ospolicy_wifi/firmware.dismissed';

    public function __construct()
    {
        $this->internalPriority = 51;
        $this->internalTitle = gettext('Access Point Firmware');
        $this->internalLocation = '/ui/policy_updates#access-points';
    }

    /** @return array [available => [name => version], failed => [name => message]] */
    private function summary(): array
    {
        $data = json_decode((string)@file_get_contents(self::STATE), true);
        $result = ['available' => [], 'failed' => []];
        if (!is_array($data)) {
            return $result;
        }
        foreach ($data['aps'] ?? [] as $ap) {
            $name = (string)($ap['name'] ?? '');
            if (($ap['state'] ?? '') === 'available' && !empty($ap['available'])) {
                $result['available'][$name] = (string)$ap['available'];
            }
            if (($ap['upgrade']['state'] ?? '') === 'failed') {
                $result['failed'][$name] = (string)($ap['upgrade']['message'] ?? '');
            }
        }
        return $result;
    }

    private function key(array $s): string
    {
        return md5(json_encode($s));
    }

    public function collectStatus()
    {
        $s = $this->summary();
        if (empty($s['available']) && empty($s['failed'])) {
            return;
        }
        if (trim((string)@file_get_contents(self::DISMISSED)) === $this->key($s)) {
            return;
        }
        $parts = [];
        if (!empty($s['available'])) {
            $items = [];
            foreach (array_slice($s['available'], 0, 5, true) as $name => $version) {
                $items[] = sprintf('%s (OpenWrt %s)', $name, $version);
            }
            $parts[] = sprintf(gettext('Firmware update available for %s.'), implode(', ', $items));
            $this->internalStatus = SystemStatusCode::NOTICE;
        }
        if (!empty($s['failed'])) {
            $parts[] = sprintf(gettext('Upgrade failed: %s.'), implode(', ', array_slice(array_keys($s['failed']), 0, 5)));
            $this->internalStatus = SystemStatusCode::WARNING;
        }
        $this->internalMessage = implode(' ', $parts);
    }

    public function dismissStatus()
    {
        @file_put_contents(self::DISMISSED, $this->key($this->summary()));
    }
}
