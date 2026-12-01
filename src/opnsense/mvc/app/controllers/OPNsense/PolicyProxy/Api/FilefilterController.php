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

namespace OPNsense\PolicyProxy\Api;

use OPNsense\PolicyProxy\PolicyProxy;

/**
 * Security Profiles: File Filter (file type rules, flow-based and proxy-based)
 * Ref. = proxy listeners + inspection instances (flow-based policies) using the profile.
 * @package OPNsense\PolicyProxy
 */
class FilefilterController extends ProfileBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['types'];

    protected static $internalModelName = 'filefilter';

    protected function path(): string
    {
        return 'filefilters.filefilter';
    }

    protected function listenerField(): string
    {
        return 'filefilter';
    }

    protected function decorate(array $row, $node): array
    {
        $rules = PolicyProxy::parseFileRules((string)$node->rules);
        $row['rules_count'] = count($rules);
        $blocked = [];
        foreach ($rules as $rule) {
            if ($rule['action'] === 'block') {
                $blocked = array_merge($blocked, $rule['types']);
            }
        }
        $row['blocked_types'] = count(array_unique($blocked));
        if (!class_exists('OPNsense\\Policy\\References')) {
            /* the shared where-used index counts the policies themselves, the instances derive from them */
            $row['ref'] += self::flowRefs($row['uuid']);
        }
        return $row;
    }

    /**
     * @return int inspection instances of flow-based policies using the profile (module PolicyIps)
     */
    public static function flowRefs(string $uuid): int
    {
        if (!class_exists('OPNsense\\PolicyIps\\Engine')) {
            return 0;
        }
        try {
            $count = 0;
            foreach ((new \OPNsense\PolicyIps\PolicyIps())->instances->instance->iterateItems() as $node) {
                if ((isset($node->filefilter) && (string)$node->filefilter === $uuid) ||
                    (isset($node->av) && (string)$node->av === $uuid)) {
                    $count++;
                }
            }
            return $count;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * profiles for the policy integration (PolicySecurity list contract)
     */
    public function listAction()
    {
        $rows = [];
        foreach ($this->getModel()->filefilters->filefilter->iterateItems() as $uuid => $node) {
            $rows[] = ['uuid' => $uuid, 'name' => (string)$node->name, 'description' => (string)$node->description];
        }
        return ['rows' => $rows];
    }

    /**
     * @return array file type catalogue (groups, types: id, label, group, password) for the rule editor
     */
    public function typesAction()
    {
        $catalogue = PolicyProxy::fileTypes();
        return [
            'groups' => $catalogue['groups'] ?? [],
            'types' => array_map(fn($t) => [
                'id' => $t['id'], 'label' => $t['label'], 'group' => $t['group'], 'password' => !empty($t['password']),
            ], $catalogue['types'] ?? []),
            'protocols' => PolicyProxy::FILE_PROTOCOLS,
        ];
    }
}
