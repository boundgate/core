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
use OPNsense\Core\Backend;
use OPNsense\Policy\AutoApplyTrait;

/**
 * Custom internet services (name, direction, tuples of protocol, ports and addresses).
 * Saving rebuilds the tables (isdb.py build), predefined data is not downloaded again.
 * @package OPNsense\PolicyIsdb
 */
class CustomController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;
    use NameTrait;

    protected static $internalModelName = 'custom';
    protected static $internalModelClass = 'OPNsense\PolicyIsdb\PolicyIsdb';

    public function searchServiceAction()
    {
        $result = $this->searchBase('custom.service', null, 'name');
        $resolver = new \OPNsense\PolicyIsdb\Resolver();
        $built = $resolver->services();
        $refs = $this->groupReferences();
        foreach ($result['rows'] as &$row) {
            $svc = $built[$row['name']] ?? null;
            $row['v4'] = (int)($svc['v4'] ?? 0);
            $row['v6'] = (int)($svc['v6'] ?? 0);
            $row['protocols'] = \OPNsense\PolicyIsdb\Resolver::summary($svc['tuples'] ?? []);
            $row['refs'] = $refs[$row['name']] ?? [];
        }
        return $result;
    }

    public function getServiceAction($uuid = null)
    {
        return $this->copyName($this->getBase('custom', 'custom.service', $uuid), 'custom');
    }

    public function addServiceAction()
    {
        return $this->addBase('custom', 'custom.service');
    }

    public function setServiceAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('custom.service.' . $uuid);
        $post = $this->request->getPost('custom');
        if ($node !== null && is_array($post) && isset($post['name']) && (string)$post['name'] !== (string)$node->name) {
            $this->throwInUse((string)$node->name);
        }
        return $this->setBase('custom', 'custom.service', $uuid);
    }

    public function delServiceAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            $node = $this->getModel()->getNodeByReference('custom.service.' . $item);
            if ($node !== null) {
                $this->throwInUse((string)$node->name);
            }
        }
        return $this->delBase('custom.service', $uuid);
    }

    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Internet Service Database'));
    }

    /**
     * rebuild and load the tables ("Retry" of the apply banner)
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $result = $this->autoApplyRun();
        return ['status' => $result['applied'] ? 'ok' : 'failed'] + $result;
    }

    /**
     * new tables for the changed custom services
     */
    protected function autoApplyRun(): array
    {
        $result = json_decode((string)(new Backend())->configdRun('policy_isdb build'), true);
        if (!is_array($result) || ($result['status'] ?? '') === 'error' || !empty($result['errors'])) {
            return ['applied' => false, 'apply_error' => implode("\n", $result['errors'] ?? [gettext('Building the tables failed.')])];
        }
        return ['applied' => true, 'apply_error' => ''];
    }
}
