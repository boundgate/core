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

namespace OPNsense\PolicyShaper\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyShaper\PolicyShaper;
use OPNsense\PolicyShaper\ShapingCompiler;

/**
 * Policy & Objects: Traffic Shaping objects. Applied by a filter reload (auto apply).
 *
 *   search_shaper / get_shaper / add_shaper / set_shaper / del_shaper           shared shapers
 *   search_per_ip / get_per_ip / add_per_ip / set_per_ip / del_per_ip           per-IP shapers
 *   search_class / get_class / add_class / set_class / del_class                shaping classes (class ids)
 *   search_profile / get_profile / add_profile / set_profile / del_profile      class based shaping profiles
 *   interfaces                                                                  profiles and bandwidth per interface
 *   get_interface/<ifkey> / set_interface/<ifkey>                               egress / ingress profile of an interface
 *   reconfigure (POST)                                                          apply again
 * Deleting an object used by a shaping policy, profile or interface is refused (list of the references).
 */
class ObjectsController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['interfaces'];

    use AutoApplyTrait;

    protected static $internalModelName = 'policy_shaper';
    protected static $internalModelClass = 'OPNsense\PolicyShaper\PolicyShaper';

    /* ------------------------------------------------------------------ shared shapers */

    public function searchShaperAction()
    {
        $result = $this->searchBase('shapers.shaper', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['refs'] = count($this->getModel()->references('shaper', $row['uuid']));
            $row['type'] = 'shared';
        }
        return $result;
    }

    public function getShaperAction($uuid = null)
    {
        return $this->withRefs($this->getBase('shaper', 'shapers.shaper', $uuid), 'shaper', 'shaper', $uuid);
    }

    public function addShaperAction()
    {
        return $this->addBase('shaper', 'shapers.shaper');
    }

    public function setShaperAction($uuid)
    {
        return $this->setBase('shaper', 'shapers.shaper', $uuid);
    }

    public function delShaperAction($uuid)
    {
        $this->refuseInUse('shaper', $uuid);
        return $this->delBase('shapers.shaper', $uuid);
    }

    /* ------------------------------------------------------------------ per-IP shapers */

    public function searchPerIpAction()
    {
        $result = $this->searchBase('per_ip_shapers.shaper', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['refs'] = count($this->getModel()->references('per_ip', $row['uuid']));
            $row['type'] = 'per_ip';
        }
        return $result;
    }

    public function getPerIpAction($uuid = null)
    {
        return $this->withRefs($this->getBase('shaper', 'per_ip_shapers.shaper', $uuid), 'shaper', 'per_ip', $uuid);
    }

    public function addPerIpAction()
    {
        return $this->addBase('shaper', 'per_ip_shapers.shaper');
    }

    public function setPerIpAction($uuid)
    {
        return $this->setBase('shaper', 'per_ip_shapers.shaper', $uuid);
    }

    public function delPerIpAction($uuid)
    {
        $this->refuseInUse('per_ip', $uuid);
        return $this->delBase('per_ip_shapers.shaper', $uuid);
    }

    /* ------------------------------------------------------------------ classes */

    public function searchClassAction()
    {
        $result = $this->searchBase('classes.class', null, 'class_id');
        foreach ($result['rows'] as &$row) {
            $row['refs'] = count($this->getModel()->references('class', (string)$row['class_id']));
        }
        return $result;
    }

    public function getClassAction($uuid = null)
    {
        return $this->getBase('class', 'classes.class', $uuid);
    }

    public function addClassAction()
    {
        return $this->addBase('class', 'classes.class');
    }

    public function setClassAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('classes.class.' . $uuid);
        $post = $this->request->getPost('class');
        if ($node !== null && is_array($post) && isset($post['class_id']) && (string)$post['class_id'] !== (string)$node->class_id) {
            /* shaping policies and profiles refer to the class id */
            $this->refuseInUse('class', (string)$node->class_id);
        }
        return $this->setBase('class', 'classes.class', $uuid);
    }

    public function delClassAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('classes.class.' . $uuid);
        if ($node !== null) {
            $this->refuseInUse('class', (string)$node->class_id);
        }
        return $this->delBase('classes.class', $uuid);
    }

    /* ------------------------------------------------------------------ profiles */

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $names = $this->getModel()->classNames();
        $assigned = $this->assignments();
        foreach ($result['rows'] as &$row) {
            $entries = PolicyShaper::entries((string)($row['entries'] ?? '[]')) ?? [];
            foreach ($entries as &$entry) {
                $entry['name'] = $names[$entry['class_id']] ?? '';
            }
            unset($entry);
            $row['classes'] = $entries;
            $row['default_class_name'] = $names[(int)($row['default_class'] ?? 0)] ?? '';
            $row['interfaces'] = $assigned[$row['uuid']] ?? [];
            $row['refs'] = count($row['interfaces']);
        }
        return $result;
    }

    public function getProfileAction($uuid = null)
    {
        $result = $this->getBase('profile', 'profiles.profile', $uuid);
        $result['class_names'] = $this->getModel()->classNames();
        return $this->withRefs($result, 'profile', 'profile', $uuid);
    }

    public function addProfileAction()
    {
        return $this->addBase('profile', 'profiles.profile');
    }

    public function setProfileAction($uuid)
    {
        return $this->setBase('profile', 'profiles.profile', $uuid);
    }

    public function delProfileAction($uuid)
    {
        $this->refuseInUse('profile', $uuid);
        return $this->delBase('profiles.profile', $uuid);
    }

    /* ------------------------------------------------------------------ interfaces */

    /**
     * @return array {rows: [{ifkey, label, egress_profile, ingress_profile, bw_up, bw_down}], profiles: [{value, label}]}
     */
    public function interfacesAction()
    {
        $bandwidth = ShapingCompiler::interfaceBandwidth();
        $current = [];
        foreach ($this->getModel()->interfaces->interface->iterateItems() as $intf) {
            $current[(string)$intf->ifkey] = [(string)$intf->egress_profile, (string)$intf->ingress_profile];
        }
        $rows = [];
        foreach (\OPNsense\PolicyRoute\PolicyRoute::interfaces() as $key => $info) {
            $rows[] = [
                'ifkey' => $key,
                'label' => $info['descr'],
                'device' => $info['device'],
                'egress_profile' => $current[$key][0] ?? '',
                'ingress_profile' => $current[$key][1] ?? '',
                'bw_up' => $bandwidth[$key]['up'] ?? 0,
                'bw_down' => $bandwidth[$key]['down'] ?? 0,
            ];
        }
        $profiles = [];
        foreach ($this->getModel()->profiles->profile->iterateItems() as $uuid => $profile) {
            $profiles[] = ['value' => $uuid, 'label' => (string)$profile->name];
        }
        return ['rows' => $rows, 'profiles' => $profiles];
    }

    public function getInterfaceAction($ifkey = null)
    {
        foreach ($this->interfacesAction()['rows'] as $row) {
            if ($row['ifkey'] === $ifkey) {
                return $row;
            }
        }
        return [];
    }

    /**
     * POST interface[egress_profile], interface[ingress_profile] (uuid or empty)
     */
    public function setInterfaceAction($ifkey = null)
    {
        if (!$this->request->isPost() || !preg_match('/^[a-z0-9_]{1,32}$/i', (string)$ifkey)) {
            return ['result' => 'failed'];
        }
        $post = $this->request->getPost('interface');
        $post = is_array($post) ? $post : [];
        $mdl = $this->getModel();
        $node = null;
        foreach ($mdl->interfaces->interface->iterateItems() as $intf) {
            if ((string)$intf->ifkey === $ifkey) {
                $node = $intf;
            }
        }
        $egress = (string)($post['egress_profile'] ?? '');
        $ingress = (string)($post['ingress_profile'] ?? '');
        if ($node === null) {
            if ($egress === '' && $ingress === '') {
                return ['result' => 'saved'];
            }
            $node = $mdl->interfaces->interface->Add();
            $node->ifkey = $ifkey;
        }
        $node->egress_profile = $egress;
        $node->ingress_profile = $ingress;
        $result = $this->validate($node, 'interface');
        if (!empty($result['validations'])) {
            return $result + ['result' => 'failed'];
        }
        if ($egress === '' && $ingress === '') {
            $mdl->interfaces->interface->del($node->getAttribute('uuid'));
        }
        $this->save();
        return ['result' => 'saved'];
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        return \OPNsense\Policy\AutoApply::filter(false);
    }

    protected function autoApplyRun(): array
    {
        return \OPNsense\Policy\AutoApply::filter(false);
    }

    /**
     * The inherited whole-model setter would bypass the item actions.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Traffic Shaping'));
    }

    /* ------------------------------------------------------------------ helpers */

    /**
     * @return array profile uuid => list of "<interface> (egress|ingress)"
     */
    private function assignments(): array
    {
        $labels = [];
        foreach (\OPNsense\PolicyRoute\PolicyRoute::interfaces() as $key => $info) {
            $labels[$key] = $info['descr'];
        }
        $result = [];
        foreach ($this->getModel()->interfaces->interface->iterateItems() as $intf) {
            $key = (string)$intf->ifkey;
            foreach (['egress', 'ingress'] as $dir) {
                $uuid = (string)$intf->{$dir . '_profile'};
                if ($uuid !== '') {
                    $result[$uuid][] = ['ifkey' => $key, 'label' => $labels[$key] ?? $key, 'direction' => $dir];
                }
            }
        }
        return $result;
    }

    private function withRefs(array $result, string $key, string $kind, $uuid): array
    {
        $result['references'] = $uuid !== null ? $this->getModel()->references($kind, (string)$uuid) : [];
        return $result;
    }

    /**
     * @throws UserException when the object is in use
     */
    private function refuseInUse(string $kind, string $key): void
    {
        $refs = $this->getModel()->references($kind, $key);
        if (!empty($refs)) {
            $names = array_map(fn($r) => $r['kind'] . ' "' . $r['name'] . '"', array_slice($refs, 0, 5));
            throw new UserException(
                sprintf(gettext('This object is in use and can not be deleted: %s.'), implode(', ', $names) . (count($refs) > 5 ? ', ...' : '')),
                gettext('Traffic Shaping')
            );
        }
    }
}
