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
 * Notification (header bell) when a Local-In policy restricts a former port of the web GUI or SSH, e.g. after
 * the GUI port was changed in System: Settings: Administration (that page can not be intercepted before it
 * saves), or a DNS over HTTPS listener collides with the GUI port. Persistent while the mismatch exists: it
 * goes away once the policy uses ADMIN-HTTPS / ADMIN-SSH or the port is changed back.
 */
class PolicyAdminPortsStatus extends AbstractStatus
{
    public function __construct()
    {
        $this->internalPriority = 10;
        $this->internalPersistent = true;
        $this->internalTitle = gettext('Local-In: management ports');
        $this->internalLocation = '/ui/policy/local_in';
    }

    public function collectStatus()
    {
        if (!class_exists('\OPNsense\Policy\AdminPorts')) {
            return;
        }
        try {
            $warnings = \OPNsense\Policy\AdminPorts::warnings();
        } catch (\Throwable $e) {
            return;
        }
        if (empty($warnings['messages'])) {
            return;
        }
        $this->internalStatus = !empty($warnings['mismatches']) ? SystemStatusCode::ERROR : SystemStatusCode::WARNING;
        $this->internalMessage = implode(' ', array_slice($warnings['messages'], 0, 4));
    }
}
