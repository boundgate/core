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

namespace OPNsense\PolicySdwan\Api;

use OPNsense\Base\UserException;
use OPNsense\Core\Config;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Policy\ListSupport;
use OPNsense\PolicySdwan\ApiSupport;
use OPNsense\PolicySdwan\Compiler;
use OPNsense\PolicySdwan\Members;
use OPNsense\PolicySdwan\State;

/**
 * SD-WAN rules (first match, sequence order) and the implicit rule (load balancing algorithm).
 * Reuses the network selectors and move actions of the firewall rule pages.
 * @package OPNsense\PolicySdwan
 */
class RulesController extends FilterBaseController
{
    use ListSupport;
    use ApiSupport;

    protected static $internalModelName = 'sdwan';
    protected static $internalModelClass = 'OPNsense\PolicySdwan\PolicySdwan';

    public function searchRuleAction()
    {
        $result = $this->searchBase('rules.rule', null, 'sequence');
        $mdl = $this->getModel();
        $members = Members::resolve($mdl);
        $decisions = State::decisions();
        $state = State::read();
        $live = Compiler::decideAll($mdl, $members, $state, $decisions);
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            $this->annotateAliasMeta($record, ['source', 'destination']);
            $record['services_meta'] = $this->serviceMeta((string)($record['services'] ?? ''));
            /* raw lists in their stored order (interface preference) */
            $node = $mdl->getNodeByReference('rules.rule.' . $record['uuid']);
            $record['members_order'] = $node !== null ? \OPNsense\PolicySdwan\PolicySdwan::listOf((string)$node->members) : [];
            $record['selected'] = $live['rules'][$record['uuid']][$record['family'] ?? 'inet'] ?? null;
        }
        unset($record);
        $result['members'] = [];
        foreach ($members as $uuid => $member) {
            $result['members'][$uuid] = [
                'interface' => $member['interface'],
                'device' => $member['device'],
                'descr' => $member['descr'],
                'zone' => $member['zone'],
                'state' => ['inet' => State::memberState($state, $uuid, 'inet'), 'inet6' => State::memberState($state, $uuid, 'inet6')],
            ];
        }
        $result['implicit'] = [
            'load_balance' => (string)$mdl->general->load_balance,
            'decisions' => $live['implicit'],
            'checks' => array_values(array_map(fn($c) => (string)$c->name, iterator_to_array($mdl->checks->check->iterateItems()))),
        ];
        return $result;
    }

    public function getRuleAction($uuid = null)
    {
        $result = $this->setCopySequence($this->getBase('rule', 'rules.rule', $uuid));
        /* interface preference in its stored order (the option map of the field is in item order) */
        $node = $uuid !== null ? $this->getModel()->getNodeByReference('rules.rule.' . $uuid) : null;
        if (isset($result['rule'])) {
            $result['rule']['members_order'] = $node !== null ? \OPNsense\PolicySdwan\PolicySdwan::listOf((string)$node->members) : [];
            $result['rule']['zones_order'] = $node !== null ? \OPNsense\PolicySdwan\PolicySdwan::listOf((string)$node->zones) : [];
        }
        return $result;
    }

    public function addRuleAction()
    {
        /* new rules go to the end unless the request places them */
        $post = $this->request->getPost('rule');
        $overlay = [];
        if (!is_array($post) || (int)($post['sequence'] ?? 0) <= 1) {
            $max = 0;
            foreach ($this->getModel()->rules->rule->iterateItems() as $rule) {
                $max = max($max, (int)(string)$rule->sequence);
            }
            $overlay['sequence'] = (string)($max + 1);
        }
        return $this->addBase('rule', 'rules.rule', $overlay);
    }

    public function setRuleAction($uuid)
    {
        return $this->setBase('rule', 'rules.rule', $uuid);
    }

    public function delRuleAction($uuid)
    {
        return $this->delBase('rules.rule', $uuid);
    }

    public function toggleRuleAction($uuid, $enabled = null)
    {
        return $this->toggleBase('rules.rule', $uuid, $enabled);
    }

    public function moveRuleBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'rules.rule', 'sequence');
    }

    public function moveRuleEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'rules.rule', 'sequence');
    }

    /**
     * implicit rule (last, per zone): load balancing algorithm
     */
    public function getImplicitAction()
    {
        $node = $this->getModel()->general->load_balance;
        $options = [];
        foreach ($node->getNodeContent() as $key => $item) {
            $options[$key] = ['value' => $item['value'], 'selected' => $item['selected']];
        }
        return ['implicit' => ['load_balance' => $options]];
    }

    public function setImplicitAction()
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost()) {
            return $result;
        }
        $post = $this->request->getPost('implicit');
        $mdl = $this->getModel();
        $mdl->general->load_balance = is_array($post) ? (string)($post['load_balance'] ?? '') : '';
        $result = $this->validate($mdl->general, 'implicit');
        if (empty($result['result'])) {
            $this->save();
            return ['result' => 'saved'];
        }
        return $result;
    }

    /**
     * The inherited whole-model setter would bypass the item actions.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('SD-WAN'));
    }
}
