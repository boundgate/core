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

namespace OPNsense\PolicySdwan;

/**
 * Runtime state written by the health prober (scripts/policy_sdwan/policy_sdwand.py):
 *
 *   {"updated": unix time, "started": unix time,
 *    "members": {"<member uuid>": {"interface", "device", "addresses": {"inet": .., "inet6": ..},
 *                "state": {"inet": "alive|dead|unknown", "inet6": ..}, "since": {"inet": time, ..},
 *                "link": {"inet": bool (interface up, link, address of the family), "inet6": ..},
 *                "rx_bps", "tx_bps", "rx_bytes", "tx_bytes" (since the prober started)}},
 *    "checks": {"<check uuid>": {"name", "family", "protocol",
 *               "members": {"<member uuid>": {"state", "latency", "jitter", "loss", "samples", "sent",
 *                           "sla": {"1": true, ..}, "since", "server", "error"}}}}}
 *
 * Latency / jitter in milliseconds, loss in percent, rates in bit/s.
 */
class State
{
    const STATUS_FILE = '/var/run/policy_sdwan.json';
    const DECISIONS_FILE = '/var/run/policy_sdwan.decisions.json';
    /** the prober writes every second, older data means it is not running */
    const STALE_AFTER = 15;

    /**
     * @param string|null $file
     * @return array decoded state, empty structure when missing or stale ('stale' => true)
     */
    public static function read(?string $file = null): array
    {
        $file = $file ?? self::STATUS_FILE;
        $data = is_file($file) ? json_decode((string)@file_get_contents($file), true) : null;
        if (!is_array($data)) {
            return ['updated' => 0, 'members' => [], 'checks' => [], 'stale' => true];
        }
        $data['members'] = is_array($data['members'] ?? null) ? $data['members'] : [];
        $data['checks'] = is_array($data['checks'] ?? null) ? $data['checks'] : [];
        $data['stale'] = time() - (int)($data['updated'] ?? 0) > self::STALE_AFTER;
        return $data;
    }

    /**
     * @param array $state read() output
     * @param string $member member uuid
     * @param string $family inet / inet6
     * @return string alive / dead / unknown (no measurement, or the prober is not running)
     */
    public static function memberState(array $state, string $member, string $family): string
    {
        if (!empty($state['stale'])) {
            return 'unknown';
        }
        if (($state['members'][$member]['link'][$family] ?? true) === false) {
            /* interface down, disabled or without address of the family */
            return 'dead';
        }
        $value = $state['members'][$member]['state'][$family] ?? 'unknown';
        return in_array($value, ['alive', 'dead'], true) ? $value : 'unknown';
    }

    /**
     * @return array|null measurement of one member by one check, null when there is none
     */
    public static function measurement(array $state, string $check, string $member): ?array
    {
        if (!empty($state['stale'])) {
            return null;
        }
        $result = $state['checks'][$check]['members'][$member] ?? null;
        return is_array($result) ? $result : null;
    }

    /**
     * @return array|null live counters of a member: rx_bps, tx_bps (bit/s), rx_bytes, tx_bytes; null when unknown
     */
    public static function traffic(array $state, string $member): ?array
    {
        $m = empty($state['stale']) ? ($state['members'][$member] ?? null) : null;
        if (!is_array($m) || !isset($m['rx_bps']) || $m['rx_bps'] === null) {
            return null;
        }
        return [
            'rx_bps' => (float)$m['rx_bps'],
            'tx_bps' => (float)($m['tx_bps'] ?? 0),
            'rx_bytes' => (float)($m['rx_bytes'] ?? 0),
            'tx_bytes' => (float)($m['tx_bytes'] ?? 0),
        ];
    }

    /**
     * @return array rule uuid => [family => ['members' => [uuids], 'since' => time]] of the last decision run
     */
    public static function decisions(): array
    {
        $data = is_file(self::DECISIONS_FILE) ? json_decode((string)@file_get_contents(self::DECISIONS_FILE), true) : null;
        return is_array($data) ? $data : [];
    }
}
