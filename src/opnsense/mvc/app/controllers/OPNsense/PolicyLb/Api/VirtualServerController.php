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

namespace OPNsense\PolicyLb\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyLb\Addresses;
use OPNsense\PolicyLb\HaproxySync;
use OPNsense\PolicyLb\VirtualServers;

/**
 * Policy & Objects: Virtual Servers and Health Check. Saves apply right away (HAProxy objects, addresses, health
 * agent, then the filter for the client admission).
 *
 *   search_vserver / get_vserver / add_vserver / set_vserver / del_vserver / toggle_vserver     virtual servers
 *   search_monitor / get_monitor / add_monitor / set_monitor / del_monitor                      health checks
 *   apply (POST)                                                                                apply again
 *   addresses                                                                                   firewall addresses (picker)
 * A virtual server named by firewall policies can not be renamed or deleted; a health check used by a virtual
 * server can not be deleted.
 */
class VirtualServerController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['addresses'];

    use AutoApplyTrait;

    protected static $internalModelName = 'policy_lb';
    protected static $internalModelClass = 'OPNsense\PolicyLb\PolicyLb';

    protected function autoApplyRun(): array
    {
        return self::applyAll();
    }

    /**
     * @return array ['applied' => bool, 'apply_error' => text]
     */
    public static function applyAll(): array
    {
        $reply = json_decode(trim((string)(new Backend())->configdRun('policy_lb apply', false, 120)), true);
        $filter = AutoApply::filter(true);
        if (!is_array($reply) || empty($reply['applied'])) {
            return ['applied' => false, 'apply_error' => is_array($reply) && !empty($reply['error']) ? (string)$reply['error'] :
                gettext('The virtual servers could not be applied.')];
        }
        return $filter;
    }

    /**
     * Firewall policies naming a virtual server: name => [['uuid', 'name', 'sequence']]
     */
    private static function policyRefs(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('/opnsense/OPNsense/Policy/Policy/policies/policy') ?: [] as $node) {
            foreach (array_filter(explode(',', (string)$node->destination), 'strlen') as $entry) {
                $result[$entry][] = ['uuid' => (string)$node['uuid'], 'name' => (string)$node->name, 'sequence' => (string)$node->sequence];
            }
        }
        return $result;
    }

    public function searchVserverAction()
    {
        $refs = self::policyRefs();
        $monitors = [];
        foreach ($this->getModel()->monitors->monitor->iterateItems() as $uuid => $node) {
            $monitors[$uuid] = (string)$node->name;
        }
        $result = $this->searchBase('vservers.vserver', null, 'name');
        foreach ($result['rows'] as &$row) {
            $node = $this->getModel()->getNodeByReference('vservers.vserver.' . $row['uuid']);
            $servers = $node !== null ? (VirtualServers::realServers((string)$node->realservers) ?? []) : [];
            $row['realserver_list'] = $servers;
            $row['address_list'] = VirtualServers::addressList((string)($row['addresses'] ?? ''));
            $row['monitor_name'] = $monitors[(string)($node->monitor ?? '')] ?? '';
            $row['type_value'] = $node !== null ? (string)$node->type : '';
            $row['refs'] = $refs[$row['name']] ?? [];
            $row['family'] = implode(',', array_unique(array_map(fn($a) => VirtualServers::family($a), $row['address_list'])));
        }
        unset($row);
        $result['engine'] = HaproxySync::available();
        return $result;
    }

    public function getVserverAction($uuid = null)
    {
        return $this->getBase('vserver', 'vservers.vserver', $uuid);
    }

    public function addVserverAction()
    {
        return $this->addBase('vserver', 'vservers.vserver');
    }

    public function setVserverAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('vservers.vserver.' . $uuid);
        $post = $this->request->getPost('vserver');
        if ($node !== null && is_array($post) && isset($post['name']) && $post['name'] !== (string)$node->name &&
            !empty(self::policyRefs()[(string)$node->name] ?? [])) {
            return ['result' => 'failed', 'validations' => [
                'vserver.name' => gettext('The virtual server is used by firewall policies, it can not be renamed.')
            ]];
        }
        return $this->setBase('vserver', 'vservers.vserver', $uuid);
    }

    public function toggleVserverAction($uuid, $enabled = null)
    {
        return $this->toggleBase('vservers.vserver', $uuid, $enabled);
    }

    public function delVserverAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('vservers.vserver.' . $uuid);
        $refs = $node !== null ? (self::policyRefs()[(string)$node->name] ?? []) : [];
        if (!empty($refs)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('The virtual server is used by firewall policies: %s'),
                implode(', ', array_map(fn($r) => sprintf('%s (%s)', $r['name'], $r['sequence']), $refs))
            )];
        }
        return $this->delBase('vservers.vserver', $uuid);
    }

    public function searchMonitorAction()
    {
        $result = $this->searchBase('monitors.monitor', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['refs'] = $this->getModel()->monitorReferences($row['uuid']);
        }
        unset($row);
        return $result;
    }

    public function getMonitorAction($uuid = null)
    {
        return $this->getBase('monitor', 'monitors.monitor', $uuid);
    }

    public function addMonitorAction()
    {
        return $this->addBase('monitor', 'monitors.monitor');
    }

    public function setMonitorAction($uuid)
    {
        return $this->setBase('monitor', 'monitors.monitor', $uuid);
    }

    public function delMonitorAction($uuid)
    {
        $refs = $this->getModel()->monitorReferences((string)$uuid);
        if (!empty($refs)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('The health check is used by virtual servers: %s'),
                implode(', ', array_map(fn($r) => $r['name'], $refs))
            )];
        }
        return $this->delBase('monitors.monitor', $uuid);
    }

    /**
     * Addresses of the firewall for the address field: [['address', 'interface', 'kind']]
     */
    public function addressesAction()
    {
        $rows = [];
        foreach (Addresses::local() as $addr => $info) {
            if (str_starts_with($addr, 'fe80') || str_starts_with($addr, '127.') || $addr === '::1') {
                continue;
            }
            $rows[] = ['address' => $addr, 'interface' => $info['ifkey'], 'kind' => $info['owner']];
        }
        return ['rows' => $rows];
    }

    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        return array_merge(['result' => 'ok'], self::applyAll());
    }
}
