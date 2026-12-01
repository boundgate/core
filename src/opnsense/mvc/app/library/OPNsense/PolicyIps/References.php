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

namespace OPNsense\PolicyIps;

use OPNsense\Base\UserException;
use OPNsense\Core\Config;

/**
 * Where profiles are used: inspection instances (this model) and firewall policies (fields ips_profile /
 * ssl_profile of //OPNsense/Policy/Policy, once the policy integration adds them).
 * @package OPNsense\PolicyIps
 */
class References
{
    /**
     * @return array ['ips' => [uuid => name], 'cert' => [uuid => name]]
     */
    public static function profileNames(PolicyIps $mdl)
    {
        $result = ['ips' => [], 'cert' => []];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $node) {
            $result['ips'][$uuid] = (string)$node->name;
        }
        foreach ($mdl->certprofiles->profile->iterateItems() as $uuid => $node) {
            $result['cert'][$uuid] = (string)$node->name;
        }
        return $result;
    }

    /**
     * instances per profile with their runtime state
     * @return array ['ips' => [uuid => [[port, owner, state, rss_kb, rules]]], 'cert' => [...], 'app' => [...]]
     */
    public static function instanceStatus(PolicyIps $mdl)
    {
        $status = count(Engine::instances()) > 0 ? Engine::status() : [];
        $result = ['ips' => [], 'cert' => [], 'app' => []];
        foreach ($mdl->instances->instance->iterateItems() as $node) {
            $port = (string)$node->port;
            $entry = [
                'port' => (int)$port,
                'owner' => (string)$node->owner,
                'state' => $status[$port]['state'] ?? 'stopped',
                'rss_kb' => $status[$port]['rss_kb'] ?? 0,
                'rules' => $status[$port]['rules'] ?? 0,
            ];
            foreach (['ips' => (string)$node->ips, 'cert' => (string)$node->cert, 'app' => (string)$node->app] as $type => $uuid) {
                if ($uuid !== '') {
                    $result[$type][$uuid][] = $entry;
                }
            }
        }
        return $result;
    }

    /**
     * policies referencing profiles (read from the configuration, the policy model may not have the fields yet)
     * @param string $type ips | ssl
     * @return array uuid => [['name', 'uuid', 'url']]
     */
    public static function profileReferences($type)
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            return \OPNsense\Policy\References::rowsByKey($type === 'ips' ? 'ips' : 'certinspect');
        }
        $field = $type === 'ips' ? 'ips_profile' : 'ssl_profile';
        $result = [];
        $cfg = Config::getInstance()->object();
        $policies = $cfg->OPNsense->Policy->Policy->policies->policy ?? null;
        if ($policies === null) {
            return $result;
        }
        foreach ($policies as $policy) {
            $uuid = (string)($policy->$field ?? "");
            if ($uuid !== '') {
                $result[$uuid][] = [
                    'name' => (string)($policy->name ?? ''),
                    'uuid' => (string)$policy['uuid'],
                    'url' => '/ui/policy/policy_edit/' . (string)$policy['uuid'],
                ];
            }
        }
        return $result;
    }

    /**
     * refuse deleting a profile that a policy or an inspection instance still uses
     * @param string $type ips | ssl
     */
    public static function throwInUse($type, $uuid, PolicyIps $mdl)
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (policies and the other referencing objects) */
            \OPNsense\Policy\References::throwInUse(
                $type === 'ips' ? 'ips' : 'certinspect',
                (string)$uuid,
                gettext('Security Profiles'),
                gettext('The profile %1$s is used by: %2$s. Remove it there first.')
            );
        }
        $refs = self::profileReferences($type)[$uuid] ?? [];
        if (!empty($refs)) {
            throw new UserException(sprintf(
                gettext('This profile is used by the policies %s, remove it there first.'),
                implode(', ', array_map(fn($r) => $r['name'] !== '' ? $r['name'] : $r['uuid'], $refs))
            ), gettext('Security Profiles'));
        }
        $owners = Engine::usedBy($uuid, $mdl);
        if (!empty($owners)) {
            throw new UserException(sprintf(
                gettext('This profile runs in an inspection instance (used by: %s), it can not be deleted.'),
                implode(', ', $owners)
            ), gettext('Security Profiles'));
        }
    }
}
