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

namespace OPNsense\PolicyDns;

/**
 * Keyed source assignments without a controller (used by the firewall policy integration while the filter
 * is reloaded, see \OPNsense\Policy\Inspection). Same semantics as POST /api/policy_dns/profiles/sync:
 * every assignment whose key starts with the prefix is replaced by the given list.
 * @package OPNsense\PolicyDns
 */
class Assignments
{
    /**
     * @param PolicyDns $mdl model to change (not saved)
     * @param string $prefix key prefix, e.g. "policy:"
     * @param array $items list of ['key', 'profile', 'sources' (comma list), 'description']
     * @return bool true when the model changed
     */
    public static function sync(PolicyDns $mdl, string $prefix, array $items): bool
    {
        $wanted = [];
        foreach ($items as $item) {
            $key = (string)($item['key'] ?? '');
            if (strpos($key, $prefix) !== 0 || !preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/', $key)) {
                continue;
            }
            if ($mdl->getNodeByReference('profiles.profile.' . ($item['profile'] ?? '')) === null) {
                syslog(LOG_WARNING, sprintf('policy_dns: assignment %s references an unknown profile, skipped', $key));
                continue;
            }
            $wanted[$key] = [
                'enabled' => '1',
                'key' => $key,
                'profile' => (string)$item['profile'],
                'sources' => (string)$item['sources'],
                /* DescriptionField: single line */
                'description' => substr(preg_replace('/[\r\n]+/', ' ', (string)($item['description'] ?? '')), 0, 255),
            ];
        }
        $changed = false;
        foreach (iterator_to_array($mdl->assignments->assignment->iterateItems()) as $uuid => $node) {
            $key = (string)$node->key;
            if ($key === '' || strpos($key, $prefix) !== 0) {
                continue;
            }
            if (!isset($wanted[$key])) {
                $mdl->assignments->assignment->del($uuid);
                $changed = true;
                continue;
            }
            foreach ($wanted[$key] as $field => $value) {
                if ((string)$node->$field !== $value) {
                    $node->setNodes($wanted[$key]);
                    $changed = true;
                    break;
                }
            }
            unset($wanted[$key]);
        }
        foreach ($wanted as $values) {
            $mdl->assignments->assignment->Add()->setNodes($values);
            $changed = true;
        }
        return $changed;
    }
}
