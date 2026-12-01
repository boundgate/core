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

namespace OPNsense\PolicyThreat\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Core\Backend;
use OPNsense\Firewall\Alias;
use OPNsense\PolicyThreat\ManagedAliases;

/**
 * Geography objects: named country sets, each enabled one is published as geoip alias pol_geo_<name>
 * @package OPNsense\PolicyThreat
 */
class GeoController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['source'];

    /* saved changes are applied right away (managed aliases loaded into pf, see autoApplyRun()) */
    use AutoApplyTrait;

    protected static $internalModelName = 'set';
    protected static $internalModelClass = 'OPNsense\PolicyThreat\PolicyThreat';

    public function searchSetAction()
    {
        $result = $this->searchBase('geo.set', null, 'name');
        $result['rows'] = ManagedAliases::addTableState($result['rows'], ManagedAliases::GEO_PREFIX);
        return $result;
    }

    public function getSetAction($uuid = null)
    {
        return $this->getBase('set', 'geo.set', $uuid);
    }

    public function addSetAction()
    {
        return $this->addBase('set', 'geo.set');
    }

    public function setSetAction($uuid)
    {
        ManagedAliases::throwRenameInUse(
            ManagedAliases::GEO_PREFIX,
            $this->getModel()->getNodeByReference('geo.set.' . $uuid),
            $this->request->getPost('set')
        );
        return $this->setBase('set', 'geo.set', $uuid);
    }

    public function delSetAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            $node = $this->getModel()->getNodeByReference('geo.set.' . $item);
            if ($node !== null) {
                ManagedAliases::throwInUse(ManagedAliases::GEO_PREFIX . $node->name);
            }
        }
        return $this->delBase('geo.set', $uuid);
    }

    public function toggleSetAction($uuid, $enabled = null)
    {
        return $this->toggleBase('geo.set', $uuid, $enabled);
    }

    /**
     * GeoIP database state. The source URL itself is not returned, it usually carries a licence key.
     * @return array
     */
    public function sourceAction()
    {
        $stats = json_decode((new Backend())->configdRun('filter geoip stats'), true) ?? [];
        return [
            'configured' => !(new Alias())->geoip->url->isEmpty(),
            'address_count' => $stats['address_count'] ?? 0,
            'file_count' => $stats['file_count'] ?? 0,
            'timestamp' => $stats['timestamp'] ?? null,
        ];
    }

    /**
     * The inherited whole-model setter bypasses the per item overlays (catalogue identity, rename checks),
     * every change goes through the item actions instead.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Threat feeds'));
    }

    /**
     * load the changed aliases into pf
     */
    public function applyAction()
    {
        if ($this->request->isPost()) {
            return ['status' => ManagedAliases::apply()];
        }
        return ['status' => 'error'];
    }

    /**
     * apply on save: the managed aliases (and the filter) are loaded like applyAction() does
     * @return array
     */
    protected function autoApplyRun(): array
    {
        try {
            $status = ManagedAliases::apply();
        } catch (\Throwable $e) {
            return ['applied' => false, 'apply_error' => $e->getMessage()];
        }
        return $status === 'ok' ? ['applied' => true] : ['applied' => false, 'apply_error' => (string)$status];
    }

    /**
     * keep the managed aliases in sync with the geography objects before persisting
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        ManagedAliases::sync($this->getModel());
        return parent::save($validateFullModel, $disable_validation);
    }
}
