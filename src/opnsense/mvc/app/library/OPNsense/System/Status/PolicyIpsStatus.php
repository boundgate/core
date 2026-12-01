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
 * Notification (header bell) for inspection instances (PolicyIps) that are down: a fail open instance lets the
 * traffic of its policies pass uninspected, a fail closed one blocks it. Reads only the instance state file of
 * scripts/policy_ips/instances.py (down for more than its DOWN_REPORT seconds: "down_reported").
 */
class PolicyIpsStatus extends AbstractStatus
{
    private const STATE = '/var/run/policy_ips/state.json';
    private const DISMISSED = '/var/run/policy_ips/status.dismissed';

    public function __construct()
    {
        $this->internalPriority = 15;
        $this->internalTitle = gettext('Intrusion Prevention');
        $this->internalLocation = '/ui/policy_ips/ips';
    }

    /** @return array port => state entry of the instances reported down */
    private function down(): array
    {
        $state = json_decode((string)@file_get_contents(self::STATE), true);
        $result = [];
        foreach (is_array($state) ? $state : [] as $port => $entry) {
            if (is_array($entry) && !empty($entry['down_reported']) && empty($entry['divert'])) {
                $result[$port] = $entry;
            }
        }
        ksort($result);
        return $result;
    }

    private function key(array $down): string
    {
        return md5(json_encode(array_map(fn($e) => $e['down_since'] ?? 0, $down)));
    }

    public function collectStatus()
    {
        $down = $this->down();
        if (empty($down) || trim((string)@file_get_contents(self::DISMISSED)) === $this->key($down)) {
            return;
        }
        $parts = [];
        $since = null;
        foreach ($down as $port => $entry) {
            $since = $since === null ? (int)($entry['down_since'] ?? 0) : min($since, (int)($entry['down_since'] ?? 0));
            $parts[] = sprintf(
                ($entry['action'] ?? '') === 'block'
                    ? gettext('Inspection instance %s is down (%s): the traffic of its policies is blocked (fail closed).')
                    : gettext('Inspection instance %s is down (%s): the traffic of its policies passes uninspected (fail open), IPS and Application Control are not enforced.'),
                $port,
                (string)($entry['reason'] ?? 'down')
            );
        }
        $this->internalStatus = SystemStatusCode::ERROR;
        $this->internalTimestamp = $since ?: null;
        $this->internalMessage = implode(' ', $parts);
    }

    public function dismissStatus()
    {
        $down = $this->down();
        if ($down) {
            @file_put_contents(self::DISMISSED, $this->key($down));
        }
    }
}
