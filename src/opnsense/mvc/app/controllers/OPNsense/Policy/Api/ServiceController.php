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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Policy\AdminPorts;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\Service;

/**
 * Service objects and service groups
 * @package OPNsense\Policy
 */
class ServiceController extends ApiMutableModelControllerBase
{
    /* saved changes are applied right away (filter reload without aliases, see AutoApply) */
    use AutoApplyTrait;

    protected static $internalModelName = 'service';
    protected static $internalModelClass = 'OPNsense\Policy\Service';
    /* services and groups are referenced by uuid from groups, policies and central SNAT rules */
    protected static $internalModelUseSafeDelete = true;

    /**
     * Suggest an unused name when cloning, names must be unique
     * @param array $result getBase() result
     * @param string $key result root key
     * @return array
     */
    private function setCopyName(array $result, string $key): array
    {
        if ($this->request->get('fetchmode') !== 'copy' || empty($result[$key]['name'])) {
            return $result;
        }
        $used = [];
        foreach ($this->getModel()->services->service->iterateItems() as $node) {
            $used[] = (string)$node->name;
        }
        foreach ($this->getModel()->groups->group->iterateItems() as $node) {
            $used[] = (string)$node->name;
        }
        $base = substr($result[$key]['name'], 0, 26);
        for ($idx = 1; $idx < 100; $idx++) {
            $candidate = sprintf('%s_%d', $base, $idx);
            if (!in_array($candidate, $used, true)) {
                $result[$key]['name'] = $candidate;
                break;
            }
        }
        return $result;
    }

    /* fields of a predefined (built-in) service that never change; category and comments stay editable */
    private const LOCKED_FIELDS = ['name', 'protocol', 'dst_ports', 'src_ports', 'icmptype', 'ipproto', 'builtin', 'dynamic'];

    /**
     * @param string|null $uuid service uuid
     * @return object|null service node
     */
    private function serviceNode($uuid)
    {
        return $uuid !== null && $uuid !== '' ? $this->getModel()->getNodeByReference('services.service.' . $uuid) : null;
    }

    /**
     * @param string|null $uuid service uuid
     * @return string dynamic kind of a built-in service (ADMIN-HTTPS, ADMIN-HTTP, ADMIN-SSH), '' for others
     */
    private function dynamicKind($uuid): string
    {
        $node = $this->serviceNode($uuid);
        return $node !== null ? (string)$node->dynamic : '';
    }

    /**
     * @param string|null $uuid service uuid
     * @return bool predefined service (ALL, ALL_TCP, ALL_UDP, ALL_ICMP, ADMIN-*): not deletable, definition locked
     */
    private function isBuiltin($uuid): bool
    {
        $node = $this->serviceNode($uuid);
        return $node !== null && ((string)$node->builtin === '1' || (string)$node->dynamic !== '');
    }

    /**
     * @param string $text refusal
     * @return array refusal of a change to a predefined service
     */
    private function readOnly(string $text = ''): array
    {
        return [
            'result' => 'failed',
            'validations' => ['service.name' => $text !== '' ? $text :
                gettext('This is a predefined service, it can not be changed or deleted. Clone it for an editable copy.')],
        ];
    }

    /**
     * Refusal of a delete while the object is referenced (firewall policies, Local-In, central SNAT, groups).
     * @param string $kind service or service group
     * @param object $node the object
     * @param string $uuid its uuid
     * @return array|null refusal, null when unused
     */
    private function inUse(string $kind, $node, string $uuid): ?array
    {
        $refs = Service::references($uuid);
        if (empty($refs)) {
            return null;
        }
        return [
            'result' => 'failed',
            'in_use' => $refs,
            'message' => sprintf(gettext('Cannot delete %s %s. In use by: %s'), $kind, (string)$node->name, implode(', ', $refs)),
        ];
    }

    /**
     * Services, the predefined ones marked read only (builtin), the dynamic ones with the port they currently
     * resolve to ("follows the admin port: 443"), all with the references the delete check uses (refs).
     */
    public function searchServiceAction()
    {
        $result = $this->searchBase('services.service', null, 'name');
        foreach ($result['rows'] as &$row) {
            $uuid = $row['uuid'] ?? null;
            $kind = $this->dynamicKind($uuid);
            $row['builtin'] = $this->isBuiltin($uuid);
            $row['readonly'] = $kind !== '';
            $row['refs'] = $uuid !== null ? Service::references($uuid) : [];
            if ($kind !== '') {
                $row['dynamic_port'] = (string)AdminPorts::port($kind);
                $row['dynamic_note'] = AdminPorts::note($kind);
            }
        }
        unset($row);
        return $result;
    }

    public function getServiceAction($uuid = null)
    {
        $result = $this->setCopyName($this->getBase('service', 'services.service', $uuid), 'service');
        $kind = $this->dynamicKind($uuid);
        if (!empty($result['service']) && $this->isBuiltin($uuid)) {
            if ($this->request->get('fetchmode') === 'copy') {
                /* a copy is an ordinary service (dynamic ones get today's port) */
                if ($kind !== '') {
                    $result['service']['dst_ports'] = AdminPorts::port($kind) ?? '80';
                    $result['service']['category'] = '';
                }
            } else {
                $result['service']['builtin_locked'] = self::LOCKED_FIELDS;
                $result['service']['readonly'] = $kind !== '';
                if ($kind !== '') {
                    $result['service']['dynamic_note'] = AdminPorts::note($kind);
                }
            }
        }
        return $result;
    }

    public function addServiceAction()
    {
        $post = $this->request->getPost('service') ?? [];
        if (!empty($post['dynamic'] ?? '') || !empty($post['builtin'] ?? '')) {
            return $this->readOnly(gettext('Predefined services can not be created.'));
        }
        return $this->addBase('service', 'services.service');
    }

    public function setServiceAction($uuid)
    {
        $node = $this->serviceNode($uuid);
        $post = $this->request->getPost('service') ?? [];
        if ($node !== null && (string)$node->dynamic !== '') {
            return $this->readOnly(gettext('This is a built-in service, its port follows the management service. It can not be changed or deleted.'));
        }
        if ($node !== null && (string)$node->builtin === '1') {
            /* predefined: only category and comments may change */
            foreach (self::LOCKED_FIELDS as $field) {
                if (array_key_exists($field, $post) && (string)$post[$field] !== (string)$node->$field) {
                    return $this->readOnly(gettext('This is a predefined service: its name, protocol and ports can not be changed (category and comments can).'));
                }
            }
        } elseif (!empty($post['dynamic'] ?? '') || !empty($post['builtin'] ?? '')) {
            return $this->readOnly(gettext('A service can not be made predefined.'));
        }
        return $this->setBase('service', 'services.service', $uuid);
    }

    public function delServiceAction($uuid)
    {
        $node = $this->serviceNode($uuid);
        if ($node !== null && $this->isBuiltin($uuid)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('Cannot delete service %s: it is predefined.'),
                (string)$node->name
            )];
        }
        if ($node !== null && ($refused = $this->inUse(gettext('service'), $node, (string)$uuid)) !== null) {
            return $refused;
        }
        return $this->delBase('services.service', $uuid);
    }

    public function searchGroupAction()
    {
        $result = $this->searchBase('groups.group', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['refs'] = !empty($row['uuid']) ? Service::references($row['uuid']) : [];
        }
        unset($row);
        return $result;
    }

    public function getGroupAction($uuid = null)
    {
        return $this->setCopyName($this->getBase('group', 'groups.group', $uuid), 'group');
    }

    public function addGroupAction()
    {
        return $this->addBase('group', 'groups.group');
    }

    public function setGroupAction($uuid)
    {
        return $this->setBase('group', 'groups.group', $uuid);
    }

    public function delGroupAction($uuid)
    {
        $node = $uuid !== null && $uuid !== '' ? $this->getModel()->getNodeByReference('groups.group.' . $uuid) : null;
        if ($node !== null && ($refused = $this->inUse(gettext('service group'), $node, (string)$uuid)) !== null) {
            return $refused;
        }
        return $this->delBase('groups.group', $uuid);
    }

    /**
     * "Retry" of a failed auto apply: reload the filter, so changed services take effect in the policies and central SNAT rules using them
     */
    public function applyAction()
    {
        if ($this->request->isPost()) {
            $result = AutoApply::filter(false);
            return ['status' => $result['applied'] ? 'ok' : 'failed'] + $result;
        }
        return ['status' => 'error'];
    }

    protected function autoApplyRun(): array
    {
        return AutoApply::filter(false);
    }

    /**
     * List all services and service groups, used by policy and central SNAT selection pickers
     * @return array ['rows' => [['uuid', 'name', 'type' => service|group, 'description'], ...]]
     */
    public function listAllAction()
    {
        $rows = [];
        foreach (['service' => 'services.service', 'group' => 'groups.group'] as $type => $path) {
            foreach ($this->getModel()->getNodeByReference($path)->iterateItems() as $uuid => $node) {
                $rows[] = [
                    'uuid' => $uuid,
                    'name' => (string)$node->name,
                    'type' => $type,
                    'description' => $type == 'service' && (string)$node->dynamic !== '' ?
                        AdminPorts::note((string)$node->dynamic) : (string)$node->description,
                ];
            }
        }
        usort($rows, function ($left, $right) {
            return [$left['type'] == 'group' ? 0 : 1, strtolower($left['name'])] <=>
                [$right['type'] == 'group' ? 0 : 1, strtolower($right['name'])];
        });
        return ['rows' => $rows];
    }
}
