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

namespace OPNsense\PolicyNet\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicyNet\InterfaceInventory;
use OPNsense\PolicyNet\InterfaceManager;
use OPNsense\PolicyNet\InterfaceMeta;

/**
 * Interfaces page: one grid for all devices, one dialog that creates the device, assigns and addresses it.
 * Mutations are delegated to InterfaceManager, which uses the stock interface models.
 * @package OPNsense\PolicyNet\Api
 */
class InterfacesController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['names', 'references', 'access'];

    /**
     * @return array tree of interfaces (children in "_children")
     */
    public function searchItemAction()
    {
        $this->namePorts();
        $inventory = new InterfaceInventory();
        /* interface zones and SD-WAN zones as rows of their own, members listed in the Members column */
        $rows = array_merge($inventory->rows(), \OPNsense\PolicyNet\Zones::listRows($inventory, $inventory->linkStatus()));
        return $this->searchRecordsetBase($rows, null, 'sortkey');
    }

    /**
     * Public contract for other pages: display names of all assigned interfaces.
     * @return array {"lan": {"name": "port1", "alias": "LAN", "device": "vtnet0"}, ...}
     */
    public function namesAction()
    {
        $this->namePorts();
        return (new InterfaceInventory())->names();
    }

    /**
     * @param string $id interface identifier or device name
     * @return array ['references' => [human readable], 'entries' => [where-used entries], 'name' => .., 'device' => ..]
     */
    public function referencesAction($id)
    {
        $inventory = new InterfaceInventory();
        $found = $inventory->find($id);
        if ($found === null) {
            return ['references' => [], 'status' => 'not_found'];
        }
        return [
            'name' => $inventory->nameOf($found['device']),
            'device' => $found['device'],
            'references' => $inventory->references($found['identifier'], $found['device']),
            'entries' => $inventory->referenceEntries($found['identifier'], $found['device']),
        ];
    }

    /**
     * Live details for the editor side panel.
     * @param string $id interface identifier or device name
     */
    public function infoAction($id)
    {
        $inventory = new InterfaceInventory();
        $found = $inventory->find($id);
        if ($found === null) {
            return ['status' => 'not_found'];
        }
        $pending = $inventory->rows();
        while (!empty($pending)) {
            $item = array_shift($pending);
            $pending = array_merge($pending, $item['_children'] ?? []);
            if ($item['device'] === $found['device']) {
                unset($item['_children']);
                $item['reference_entries'] = $inventory->referenceEntries($found['identifier'], $found['device']);
                $item['references'] = \OPNsense\Policy\References::labels($item['reference_entries']);
                return ['status' => 'ok', 'interface' => $item];
            }
        }
        return ['status' => 'not_found'];
    }

    /**
     * Global settings, API only (no GUI on purpose, like the reference firewall's CLI-only allow-subnet-overlap).
     * GET returns them, POST {"allow_subnet_overlap": "0|1"} changes them.
     */
    public function settingsAction()
    {
        $meta = new InterfaceMeta();
        if ($this->request->isPost()) {
            $this->throwReadOnly();
            \OPNsense\Core\Config::getInstance()->lock();
            $meta = new InterfaceMeta();
            foreach (['allow_subnet_overlap'] as $field) {
                $value = $this->request->getPost($field);
                if ($value !== null) {
                    $meta->$field = $value === '1' ? '1' : '0';
                }
            }
            $meta->serializeToConfig(false, true);
            \OPNsense\Core\Config::getInstance()->save();
            return ['result' => 'saved'] + $this->settingsValues($meta);
        }
        return $this->settingsValues($meta);
    }

    private function settingsValues(InterfaceMeta $meta): array
    {
        return [
            'allow_subnet_overlap' => (string)$meta->allow_subnet_overlap,
        ];
    }

    /**
     * first sight of a physical port: give it its port name, persisted (skipped for read-only users)
     */
    private function namePorts()
    {
        try {
            $this->throwReadOnly();
            (new InterfaceManager())->ensurePortNames();
        } catch (\Exception $e) {
            /* names fall back to the device until a user with write access opens the page */
        }
    }

    /**
     * @param string|null $id interface identifier or unassigned device name, empty for a new interface
     * @return array dialog content
     */
    public function getItemAction($id = null)
    {
        return ['netif' => (new InterfaceManager())->getForm($id)];
    }

    public function addItemAction()
    {
        return $this->saveItem(null);
    }

    /**
     * @param string $id interface identifier or unassigned device name (assigns it)
     */
    public function setItemAction($id)
    {
        return $this->saveItem($id);
    }

    /**
     * unassign and remove the device in one step
     * @param string $id interface identifier or device name
     */
    public function delItemAction($id)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        return (new InterfaceManager())->delete($id);
    }

    /**
     * live link state and speed per device, polled by the grid
     */
    public function statusAction()
    {
        return ['devices' => (new InterfaceInventory())->linkStatus()];
    }

    /**
     * role and administrative access per interface, for the Local-In policy
     * @return array [ifkey => ['role' => .., 'admin_access' => [..]]]
     */
    public function accessAction()
    {
        return (new InterfaceMeta())->accessMap();
    }

    private function saveItem($id)
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('netif'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        return (new InterfaceManager())->save($id, $this->request->getPost('netif'));
    }
}
