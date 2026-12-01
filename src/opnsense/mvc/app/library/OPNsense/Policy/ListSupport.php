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

use OPNsense\Base\UserException;
use OPNsense\Firewall\Alias;

/**
 * Helpers for the list pages (OSPolicy.List): object metadata for the chips and "move to the end",
 * which moveRuleBeforeBase() can not express. Used by API controllers of sequenced models.
 */
trait ListSupport
{
    /** @var array|null alias name => type */
    private $listAliasTypes = null;

    /** @var array|null service / group uuid => [name, type, summary] */
    private $listServiceMeta = null;

    /**
     * Add the alias type, display name, colour and family to the alias_meta_<field> entries of a search
     * result (for the chip icons and labels, see AddressNames).
     * getNetworks() already loaded the alias cache, this only reads it.
     * @param array $record search row, modified in place
     * @param array $fields address fields
     */
    protected function annotateAliasMeta(array &$record, array $fields)
    {
        if ($this->listAliasTypes === null) {
            $this->listAliasTypes = [];
            foreach (Alias::getCachedData()['aliases']['alias'] ?? [] as $alias) {
                if (isset($alias['name'])) {
                    $this->listAliasTypes[$alias['name']] = (string)($alias['type'] ?? '');
                }
            }
        }
        $addressNames = AddressNames::map();
        foreach ($fields as $field) {
            foreach (array_keys($record["alias_meta_{$field}"] ?? []) as $idx) {
                $item = &$record["alias_meta_{$field}"][$idx];
                if (!empty($item['isAlias'])) {
                    $item['aliasType'] = $this->listAliasTypes[$item['value']] ?? '';
                    /* display name (Addresses page) as chip label, the alias name stays in "value" */
                    $address = $addressNames[$item['value']] ?? null;
                    if ($address !== null) {
                        $item['%value'] = $address['name'];
                        $item['color'] = $address['color'];
                        $item['family'] = $address['family'];
                    }
                }
                unset($item);
            }
        }
    }

    /**
     * Service references of a row as [{uuid, name, type: service|group, summary}], for chips and tooltips.
     * @param string $refs comma separated uuids
     * @return array
     */
    protected function serviceMeta(string $refs): array
    {
        if ($this->listServiceMeta === null) {
            $this->listServiceMeta = [];
            $mdl = new Service();
            $names = [];
            foreach ($mdl->services->service->iterateItems() as $uuid => $node) {
                $names[$uuid] = (string)$node->name;
                $proto = (string)$node->protocol;
                $detail = $proto;
                if ((string)$node->dynamic !== '') {
                    /* built-in dynamic service: the port it resolves to now */
                    $detail .= ' ' . (AdminPorts::port((string)$node->dynamic) ?? '-') . ' (' . AdminPorts::note((string)$node->dynamic) . ')';
                } elseif (in_array($proto, ['TCP', 'UDP', 'TCP/UDP']) && (string)$node->dst_ports !== '') {
                    $detail .= ' ' . (string)$node->dst_ports;
                } elseif ($proto == 'IP' && (string)$node->ipproto !== '') {
                    $detail .= ' ' . (string)$node->ipproto;
                } elseif ((string)$node->icmptype !== '') {
                    $detail .= ' ' . (string)$node->icmptype;
                }
                $this->listServiceMeta[$uuid] = [
                    'uuid' => $uuid,
                    'name' => (string)$node->name,
                    'type' => 'service',
                    'category' => (string)$node->category,
                    'summary' => $detail,
                ];
            }
            foreach ($mdl->groups->group->iterateItems() as $uuid => $node) {
                $members = [];
                foreach (array_filter(explode(',', (string)$node->members)) as $member) {
                    $members[] = $names[$member] ?? $member;
                }
                $this->listServiceMeta[$uuid] = [
                    'uuid' => $uuid,
                    'name' => (string)$node->name,
                    'type' => 'group',
                    'summary' => implode(', ', $members),
                ];
            }
        }
        $result = [];
        foreach (array_filter(explode(',', $refs)) as $uuid) {
            $result[] = $this->listServiceMeta[$uuid] ?? ['uuid' => $uuid, 'name' => $uuid, 'type' => 'unknown', 'summary' => ''];
        }
        return $result;
    }

    /**
     * Move the selected items behind the last one, keeping their order as supplied.
     * @param string $selected_uuids comma separated
     * @param string $node_reference e.g. "policies.policy"
     * @param string $sort_key sequence field
     * @return array
     * @throws UserException
     */
    protected function moveToEndBase($selected_uuids, $node_reference, $sort_key = 'sequence')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $step = 50;
        $uuids = array_values(array_filter(explode(',', (string)$selected_uuids), 'strlen'));
        if (!count($uuids) || count($uuids) !== count(array_unique($uuids)) || count($uuids) > $step) {
            throw new UserException(gettext('Invalid rule selection.'));
        }
        $mdl = $this->getModel();
        $selected = [];
        foreach ($uuids as $uuid) {
            $node = $mdl->getNodeByReference($node_reference . '.' . $uuid);
            if ($node === null) {
                throw new UserException(gettext('Selected rule not found.'));
            }
            $selected[] = $node;
        }
        $max = 0;
        foreach ($mdl->getNodeByReference($node_reference)->iterateItems() as $uuid => $node) {
            if (!in_array($uuid, $uuids, true)) {
                $max = max($max, (int)(string)$node->$sort_key);
            }
        }
        if ($max + $step * count($selected) > 999999) {
            throw new UserException(gettext('No sequence numbers left at the end, move the item before another one instead.'));
        }
        foreach ($selected as $node) {
            $max += $step;
            $node->$sort_key = (string)$max;
        }
        $this->save();
        return ['status' => 'ok'];
    }
}
