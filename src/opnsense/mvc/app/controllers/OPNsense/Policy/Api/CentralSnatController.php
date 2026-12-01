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

namespace OPNsense\Policy\Api;

use OPNsense\Core\Config;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\ListSupport;
use OPNsense\Policy\NatObjects;

/**
 * Central SNAT table, reuses the network selectors and move actions of the firewall rule pages.
 * Changes are applied on save (AutoApplyTrait).
 * @package OPNsense\Policy\Api
 */
class CentralSnatController extends FilterBaseController
{
    use ListSupport;
    /* saved changes are applied right away (filter reload, see AutoApply) */
    use AutoApplyTrait;

    protected static $internalModelName = 'centralsnat';
    protected static $internalModelClass = 'OPNsense\Policy\CentralSnat';

    public function searchRuleAction()
    {
        $result = $this->searchBase('rules.rule', null, 'sequence');
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination', 'target'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            $this->annotateAliasMeta($record, ['source', 'destination', 'target']);
            $record['services_meta'] = $this->serviceMeta((string)($record['services'] ?? ''));
        }
        unset($record);
        return $result;
    }

    public function getRuleAction($uuid = null)
    {
        return $this->setCopySequence($this->getBase('rule', 'rules.rule', $uuid));
    }

    public function addRuleAction()
    {
        return $this->addBase('rule', 'rules.rule');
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

    public function toggleRuleLogAction($uuid, $log)
    {
        return $this->toggleRuleLogBase($uuid, $log, 'rules.rule');
    }

    public function moveRuleBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'rules.rule', 'sequence');
    }

    /**
     * move the selected rules behind the last rule (drag and drop to the end of the list)
     */
    public function moveRuleEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'rules.rule', 'sequence');
    }

    /**
     * "Retry" of a failed auto apply, with the ruleset check of AutoApply
     */
    public function applyAction()
    {
        if ($this->request->isPost()) {
            $result = AutoApply::filter(false);
            return ['status' => $result['applied'] ? 'ok' : 'failed'] + $result;
        }
        return ['status' => 'error'];
    }

    /**
     * the rules hold no alias definitions, the alias tables stay as they are
     */
    protected function autoApplyRun(): array
    {
        return AutoApply::filter(false);
    }

    /**
     * report the settings this table depends on, so the page can warn about them
     * @return array
     */
    public function statusAction()
    {
        $cnf = Config::getInstance()->object();
        return [
            'policy_enabled' => !empty((string)($cnf->OPNsense->Policy->Policy->general->enabled ?? '')),
            'snat_mode' => (string)($cnf->nat->outbound->mode ?? '') ?: 'automatic',
            /* policy: policy-based NAT, this table is kept but not applied */
            'nat_mode' => NatObjects::mode(),
        ];
    }
}
