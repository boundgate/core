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

namespace OPNsense\Policy;

use OPNsense\Core\Backend;

/**
 * Apply on save for the forwarding policy objects (policies, central SNAT, services): a debounced
 * "filter reload" behind a ruleset check, see scripts/policy/autoapply.php. Forwarding changes can not
 * lock out the management access (Local-In decides that and keeps its own confirmed apply), so no
 * rollback timer is involved.
 */
class AutoApply
{
    /**
     * Reload the filter for a saved change (coalesced with concurrent changes).
     * @param bool $aliases also refresh the alias tables (FQDN destinations, new aliases)
     * @return array ['applied' => bool, 'apply_error' => string (when not applied), 'apply_coalesced' => bool]
     */
    public static function filter(bool $aliases = true): array
    {
        $reply = (new Backend())->configdpRun('policy autoapply run', [$aliases ? 'filter' : 'skip_alias'], false, 300);
        return self::result(json_decode(trim((string)$reply), true), (string)$reply);
    }

    /**
     * Last auto apply result, for the pages to show a pending failure.
     * @return array ['applied' => bool, 'apply_error' => ..., 'time' => unix time] or ['applied' => null] (none yet)
     */
    public static function status(): array
    {
        $reply = (string)(new Backend())->configdRun('policy autoapply state');
        $state = json_decode(trim($reply), true);
        if (!is_array($state) || empty($state['last'])) {
            return ['applied' => null];
        }
        $result = self::result($state['last'], $reply);
        $result['time'] = (int)($state['last']['finished'] ?? 0);
        return $result;
    }

    /**
     * Run an engine reconfigure (configd action) as the apply of a saved change.
     * @param string $action configd action
     * @param int $timeout seconds
     * @param callable|null $check function(string $reply): ?string error, default: "error" / "fail" in the reply
     * @return array see filter()
     */
    public static function configd(string $action, int $timeout = 120, ?callable $check = null): array
    {
        $reply = trim((string)(new Backend())->configdRun($action, false, $timeout));
        $error = $check !== null ? $check($reply) :
            ($reply === '' || preg_match('/error|fail|not allowed/i', $reply) ? ($reply ?: 'no reply from ' . $action) : null);
        return $error === null ? ['applied' => true] : ['applied' => false, 'apply_error' => $error];
    }

    /**
     * @param mixed $data decoded script reply
     * @param string $raw raw reply
     * @return array
     */
    private static function result($data, string $raw): array
    {
        if (!is_array($data) || !isset($data['applied'])) {
            return ['applied' => false, 'apply_error' => trim($raw) !== '' ? trim($raw) : gettext('No reply from the apply.')];
        }
        $result = ['applied' => !empty($data['applied'])];
        if (!$result['applied']) {
            $result['apply_error'] = (string)($data['error'] ?? gettext('The changes could not be applied.'));
            $result['apply_stage'] = (string)($data['stage'] ?? '');
        }
        if (!empty($data['coalesced'])) {
            $result['apply_coalesced'] = true;
        }
        return $result;
    }
}
