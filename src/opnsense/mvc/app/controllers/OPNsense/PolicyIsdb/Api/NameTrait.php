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

namespace OPNsense\PolicyIsdb\Api;

use OPNsense\Base\UserException;

/**
 * Shared by the custom service and group controllers: unique copy names, references by groups
 * @package OPNsense\PolicyIsdb
 */
trait NameTrait
{
    /**
     * @return array name => [references] of the firewall policies using an internet service or group
     */
    protected function policyReferences(): array
    {
        return class_exists('OPNsense\\Policy\\Policy') ? \OPNsense\Policy\Policy::internetServiceReferences() : [];
    }

    /**
     * @return array member name => [references] of the internet service groups and the firewall policies
     */
    protected function groupReferences(): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index: policies, groups, SD-WAN rules, policy routes */
            return \OPNsense\Policy\References::rowsByKey('isdb');
        }
        $result = $this->policyReferences();
        foreach ($this->getModel()->groups->group->iterateItems() as $uuid => $grp) {
            foreach (array_filter(explode(',', (string)$grp->members)) as $member) {
                $result[$member][] = [
                    'kind' => gettext('Internet service group'),
                    'name' => (string)$grp->name,
                    'url' => '/ui/policy_isdb/database#edit-group=' . $uuid,
                ];
            }
        }
        return $result;
    }

    /**
     * refuse to rename or delete a custom service an internet service group or a policy still uses
     * @param string $name custom service name
     * @throws UserException
     */
    protected function throwInUse(string $name)
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index: policies, groups, SD-WAN rules, policy routes */
            \OPNsense\Policy\References::throwInUse('isdb', $name, gettext('Item in use'), gettext('%1$s is still used by: %2$s'));
        }
        $refs = $this->groupReferences()[$name] ?? [];
        if (!empty($refs)) {
            throw new UserException(
                sprintf(gettext('%s is still used by: %s'), $name, implode(', ', array_column($refs, 'name'))),
                gettext('Item in use')
            );
        }
    }

    /**
     * Suggest an unused name when cloning (names are unique over services and groups)
     * @param array $result getBase() result
     * @param string $key result root key
     * @return array
     */
    protected function copyName(array $result, string $key): array
    {
        if ($this->request->get('fetchmode') !== 'copy' || empty($result[$key]['name'])) {
            return $result;
        }
        $used = array_map('strtolower', array_keys(\OPNsense\PolicyIsdb\Catalog::services()));
        foreach ($this->getModel()->custom->service->iterateItems() as $node) {
            $used[] = strtolower((string)$node->name);
        }
        foreach ($this->getModel()->groups->group->iterateItems() as $node) {
            $used[] = strtolower((string)$node->name);
        }
        $base = substr($result[$key]['name'], 0, 56);
        for ($idx = 1; $idx < 100; $idx++) {
            $candidate = sprintf('%s_%d', $base, $idx);
            if (!in_array(strtolower($candidate), $used, true)) {
                $result[$key]['name'] = $candidate;
                break;
            }
        }
        return $result;
    }
}
