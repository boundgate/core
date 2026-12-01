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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Policy\AutoApplyTrait;

/**
 * Internet service groups: named lists of predefined and custom internet services of one direction
 * @package OPNsense\PolicyIsdb
 */
class GroupController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;
    use NameTrait;

    protected static $internalModelName = 'group';
    protected static $internalModelClass = 'OPNsense\PolicyIsdb\PolicyIsdb';

    public function searchGroupAction()
    {
        $result = $this->searchBase('groups.group', null, 'name');
        $resolver = new \OPNsense\PolicyIsdb\Resolver();
        $refs = $this->policyReferences();
        foreach ($result['rows'] as &$row) {
            $tuples = $resolver->resolve((string)$row['name']);
            $row['protocols'] = \OPNsense\PolicyIsdb\Resolver::summary($tuples);
            $row['v4'] = 0;
            $row['v6'] = 0;
            foreach (array_filter(explode(',', (string)$row['members'])) as $member) {
                $svc = $resolver->services()[$member] ?? [];
                $row['v4'] += (int)($svc['v4'] ?? 0);
                $row['v6'] += (int)($svc['v6'] ?? 0);
            }
            $row['refs'] = $refs[(string)$row['name']] ?? [];
        }
        return $result;
    }

    public function getGroupAction($uuid = null)
    {
        return $this->copyName($this->getBase('group', 'groups.group', $uuid), 'group');
    }

    public function addGroupAction()
    {
        return $this->addBase('group', 'groups.group');
    }

    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Internet Service Database'));
    }

    public function setGroupAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('groups.group.' . $uuid);
        $posted = $this->request->getPost('group');
        if ($node !== null && is_array($posted) && isset($posted['name']) && (string)$posted['name'] !== (string)$node->name) {
            $this->throwInUse((string)$node->name);
        }
        return $this->setBase('group', 'groups.group', $uuid);
    }

    public function delGroupAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            $node = $this->getModel()->getNodeByReference('groups.group.' . $item);
            if ($node !== null) {
                $this->throwInUse((string)$node->name);
            }
        }
        return $this->delBase('groups.group', $uuid);
    }

    /**
     * groups are expanded when a policy is compiled: reload the filter when a policy uses internet services
     */
    protected function autoApplyRun(): array
    {
        if (empty($this->policyReferences())) {
            return ['applied' => true, 'apply_error' => ''];
        }
        return \OPNsense\Policy\AutoApply::filter(true);
    }
}
