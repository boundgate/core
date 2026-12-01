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
 * Notification (header bell) for System > Updates: failed or outdated security and data updates. Reads only the
 * summary file the update page and the update runner write (no status collection on every page load).
 */
class PolicyUpdatesStatus extends AbstractStatus
{
    private const SUMMARY = '/var/db/ospolicy/updates/summary.json';
    private const DISMISSED = '/var/db/ospolicy/updates/dismissed';

    public function __construct()
    {
        $this->internalPriority = 50;
        $this->internalTitle = gettext('Security & Data Updates');
        $this->internalLocation = '/ui/policy_updates#security';
    }

    private function summary(): array
    {
        $data = json_decode((string)@file_get_contents(self::SUMMARY), true);
        return is_array($data) ? $data : [];
    }

    private function key(array $s): string
    {
        return md5(json_encode([$s['failed'] ?? [], $s['outdated'] ?? []]));
    }

    public function collectStatus()
    {
        $s = $this->summary();
        if (empty($s['notify']) || (empty($s['failed']) && empty($s['outdated']))) {
            return;
        }
        if (trim((string)@file_get_contents(self::DISMISSED)) === $this->key($s)) {
            return;
        }
        $this->internalTimestamp = (int)($s['time'] ?? 0) ?: null;
        $parts = [];
        if (!empty($s['failed'])) {
            $parts[] = sprintf(gettext('Update failed: %s.'), implode(', ', array_slice($s['failed'], 0, 5)));
            $this->internalStatus = SystemStatusCode::WARNING;
        }
        if (!empty($s['outdated'])) {
            $parts[] = sprintf(gettext('Outdated: %s.'), implode(', ', array_slice($s['outdated'], 0, 5)));
            if ($this->internalStatus !== SystemStatusCode::WARNING) {
                $this->internalStatus = SystemStatusCode::NOTICE;
            }
        }
        $this->internalMessage = implode(' ', $parts);
    }

    public function dismissStatus()
    {
        $s = $this->summary();
        if ($s) {
            @file_put_contents(self::DISMISSED, $this->key($s));
        }
    }
}
