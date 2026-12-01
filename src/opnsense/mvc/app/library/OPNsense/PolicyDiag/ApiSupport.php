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

namespace OPNsense\PolicyDiag;

use OPNsense\Core\Backend;
use OPNsense\Firewall\Util;

/**
 * Input checks and configd calls shared by the diagnostics API controllers. Every value that reaches a script is
 * checked here against a strict pattern and passed as a separate configd parameter (quoted by configd, argv of
 * the tool, never a shell).
 */
class ApiSupport
{
    const JOB_ID = '/^[a-z][0-9a-f]{12}$/';
    const PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmp6', 'esp', 'ah', 'gre', 'ospf', 'vrrp', 'carp', 'igmp', 'pim', 'sctp'];

    /**
     * @param string $action configd action below "policy_diag"
     * @param array $params parameters
     * @param int $timeout seconds
     * @return array decoded JSON answer, ['status' => 'error'] when unusable
     */
    public static function run(string $action, array $params = [], int $timeout = 60): array
    {
        $raw = (new Backend())->configdpRun('policy_diag ' . str_replace('.', ' ', $action), array_map('strval', $params), false, $timeout);
        $data = json_decode(trim((string)$raw), true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => gettext('The diagnostics service did not answer.')];
    }

    public static function validJob($id): bool
    {
        return is_string($id) && preg_match(self::JOB_ID, $id) === 1;
    }

    /**
     * @param string $value comma / space separated addresses or networks
     * @param int $limit
     * @return string|null normalised comma separated list, null when invalid
     */
    public static function hosts(string $value, int $limit = 8): ?string
    {
        $items = array_values(array_filter(preg_split('/[\s,]+/', trim($value)), 'strlen'));
        if (count($items) > $limit) {
            return null;
        }
        foreach ($items as $item) {
            if (!(Util::isIpAddress($item) || Util::isSubnet($item)) || strpos($item, '%') !== false) {
                return null;
            }
        }
        return implode(',', $items);
    }

    /**
     * @param string $value comma / space separated ports or ranges (a-b)
     * @return string|null
     */
    public static function ports(string $value, int $limit = 8): ?string
    {
        $items = array_values(array_filter(preg_split('/[\s,]+/', trim($value)), 'strlen'));
        if (count($items) > $limit) {
            return null;
        }
        foreach ($items as $item) {
            if (!preg_match('/^(\d{1,5})(?:-(\d{1,5}))?$/', $item, $m) || (int)$m[1] < 1 || (int)$m[1] > 65535 ||
                (isset($m[2]) && ((int)$m[2] < (int)$m[1] || (int)$m[2] > 65535))) {
                return null;
            }
        }
        return implode(',', $items);
    }

    /** @return string|null protocol keyword or number, '' for any */
    public static function protocol(string $value): ?string
    {
        $value = strtolower(trim($value));
        if ($value === '' || $value === 'any') {
            return '';
        }
        if (in_array($value, self::PROTOCOLS, true) || (ctype_digit($value) && (int)$value <= 255)) {
            return $value;
        }
        return null;
    }

    public static function intIn($value, int $low, int $high, int $default): ?int
    {
        $value = trim((string)$value);
        if ($value === '') {
            return $default;
        }
        if (!ctype_digit($value) || (int)$value < $low || (int)$value > $high) {
            return null;
        }
        return (int)$value;
    }

    /** host name or literal address for ping / traceroute / DNS */
    public static function target(string $value): ?string
    {
        $value = trim($value);
        if ((Util::isIpAddress($value) && strpos($value, '%') === false) ||
            (strlen($value) <= 253 && preg_match('/^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$/', $value))) {
            return $value;
        }
        return null;
    }

    /**
     * Ports of the firewall's administrative services, sessions of the requesting client to them are never ended.
     * @return array
     */
    public static function adminPorts(): array
    {
        $ports = \OPNsense\Policy\AdminPorts::current();
        $result = [$ports['https'], $ports['ssh'], $_SERVER['SERVER_PORT'] ?? ''];
        if (!empty($ports['http'])) {
            $result[] = $ports['http'];
        }
        return array_values(array_unique(array_filter(array_map('strval', $result), 'ctype_digit')));
    }
}
