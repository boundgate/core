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
 * Notification (header bell) after a Local-In rollback (scripts/policy/localin_rollback.php): the changes were not
 * confirmed in time (or reverted) and the previous Local-In configuration was restored. Dismissing it also hides the
 * notice on the Local-In page.
 */
class PolicyLocalInRollbackStatus extends AbstractStatus
{
    private const NOTICE = '/var/db/ospolicy/localin-rolledback.json';

    public function __construct()
    {
        $this->internalPriority = 12;
        $this->internalTitle = gettext('Local-In Policy');
        $this->internalLocation = '/ui/policy/local_in';
    }

    public function collectStatus()
    {
        $notice = json_decode((string)@file_get_contents(self::NOTICE), true);
        if (!is_array($notice) || !empty($notice['dismissed'])) {
            return;
        }
        $this->internalStatus = SystemStatusCode::WARNING;
        $this->internalTimestamp = (int)($notice['time'] ?? 0) ?: null;
        $this->internalMessage = sprintf(
            ($notice['reason'] ?? '') === 'revert'
                ? gettext('Local-In changes from %s were reverted. Restored: %s')
                : gettext('Local-In changes from %s were rolled back because they were not confirmed. Restored: %s'),
            date('H:i', (int)($notice['since'] ?? $notice['time'] ?? time())),
            implode('; ', $notice['restored'] ?? []) ?: gettext('no difference')
        );
    }

    public function dismissStatus()
    {
        $notice = json_decode((string)@file_get_contents(self::NOTICE), true);
        if (is_array($notice)) {
            $notice['dismissed'] = true;
            @file_put_contents(self::NOTICE, json_encode($notice));
        }
    }
}
