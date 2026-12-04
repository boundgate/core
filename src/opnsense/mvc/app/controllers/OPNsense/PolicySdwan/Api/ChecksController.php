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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\PolicySdwan\ApiSupport;
use OPNsense\PolicySdwan\PolicySdwan;
use OPNsense\PolicySdwan\State;

/**
 * Performance SLAs (health checks), search rows carry the live measurements per member.
 * @package OPNsense\PolicySdwan
 */
class ChecksController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['targets'];

    use ApiSupport;

    protected static $internalModelName = 'sdwan';
    protected static $internalModelClass = 'OPNsense\PolicySdwan\PolicySdwan';

    public function searchCheckAction()
    {
        $result = $this->searchBase('checks.check', null, 'name');
        $state = State::read();
        /* "System DNS" checks: the servers resolved at the last apply (prober configuration) */
        $prober = json_decode((string)@file_get_contents('/var/run/policy_sdwan.conf.json'), true);
        foreach ($result['rows'] as &$row) {
            $row['system_servers'] = $prober['checks'][$row['uuid']]['servers'] ?? [];
            $row['targets'] = array_values(PolicySdwan::parseTargets((string)$row['sla_targets']));
            $row['live'] = empty($state['stale']) ? ($state['checks'][$row['uuid']]['members'] ?? (object)[]) : (object)[];
        }
        return $result;
    }

    public function getCheckAction($uuid = null)
    {
        return $this->getBase('check', 'checks.check', $uuid);
    }

    public function addCheckAction()
    {
        return $this->addBase('check', 'checks.check');
    }

    public function setCheckAction($uuid)
    {
        return $this->setBase('check', 'checks.check', $uuid);
    }

    public function delCheckAction($uuid)
    {
        $this->refuseInUse((string)$uuid, gettext('Performance SLA'));
        return $this->delBase('checks.check', $uuid);
    }

    public function toggleCheckAction($uuid, $enabled = null)
    {
        return $this->toggleBase('checks.check', $uuid, $enabled);
    }

    /**
     * SLA targets of every check, for the "Required SLA target" picker of the rules
     * @return array ['rows' => [['value' => '<uuid>:<id>', 'label', 'description', 'family']]]
     */
    public function targetsAction()
    {
        $rows = [];
        foreach ($this->getModel()->checks->check->iterateItems() as $uuid => $check) {
            foreach (PolicySdwan::parseTargets((string)$check->sla_targets) as $id => $target) {
                $parts = [];
                if ($target['latency'] !== null) {
                    $parts[] = sprintf(gettext('latency %d ms'), $target['latency']);
                }
                if ($target['jitter'] !== null) {
                    $parts[] = sprintf(gettext('jitter %d ms'), $target['jitter']);
                }
                if ($target['loss'] !== null) {
                    $parts[] = sprintf(gettext('loss %s %%'), $target['loss']);
                }
                $rows[] = [
                    'value' => $uuid . ':' . $id,
                    'label' => (string)$check->name . ' #' . $id,
                    'description' => implode(', ', $parts),
                    'family' => (string)$check->family,
                    'type' => 'sla',
                ];
            }
        }
        return ['rows' => $rows];
    }
}
