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

use OPNsense\Base\UserException;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\ListSupport;

/**
 * Policy & Objects: Traffic Shaping Policies (first match, sequence order). Applied by a filter reload.
 *
 *   search_policy                       rows with address / service metadata and the names of the shapers / class
 *   get_policy / add_policy / set_policy / del_policy / toggle_policy / move_policy_before / move_policy_end
 *   list_network_select_options         address picker (inherited)
 */
class PoliciesController extends FilterBaseController
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['test'];

    use AutoApplyTrait;
    use ListSupport;

    protected static $internalModelName = 'policy';
    protected static $internalModelClass = 'OPNsense\PolicyShaper\PolicyShaper';

    public function searchPolicyAction()
    {
        $result = $this->searchBase('policies.policy', null, 'sequence');
        $mdl = $this->getModel();
        $shapers = [];
        foreach ($mdl->shapers->shaper->iterateItems() as $uuid => $node) {
            $shapers[$uuid] = (string)$node->name;
        }
        $perIp = [];
        foreach ($mdl->per_ip_shapers->shaper->iterateItems() as $uuid => $node) {
            $perIp[$uuid] = (string)$node->name;
        }
        $classes = $mdl->classNames();
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            $this->annotateAliasMeta($record, ['source', 'destination']);
            $node = $mdl->getNodeByReference('policies.policy.' . $record['uuid']);
            if ($node !== null) {
                $record['services_meta'] = $this->serviceMeta((string)$node->services);
                $record['traffic_shaper_name'] = $shapers[(string)$node->traffic_shaper] ?? '';
                $record['traffic_shaper_reverse_name'] = $shapers[(string)$node->traffic_shaper_reverse] ?? '';
                $record['per_ip_shaper_name'] = $perIp[(string)$node->per_ip_shaper] ?? '';
                $record['class_name'] = $classes[(int)(string)$node->class_id] ?? '';
                $record['srcintf_values'] = array_values(array_filter($node->srcintf->getValues(), 'strlen'));
                $record['dstintf_values'] = array_values(array_filter($node->dstintf->getValues(), 'strlen'));
            }
        }
        unset($record);
        return $result;
    }

    public function getPolicyAction($uuid = null)
    {
        return $this->setCopySequence($this->getBase('policy', 'policies.policy', $uuid));
    }

    public function addPolicyAction()
    {
        $this->normalizePost();
        $post = $this->request->getPost('policy');
        $overlay = [];
        if (!is_array($post) || (int)($post['sequence'] ?? 0) <= 1) {
            $max = 0;
            foreach ($this->getModel()->policies->policy->iterateItems() as $node) {
                $max = max($max, (int)(string)$node->sequence);
            }
            $overlay['sequence'] = (string)($max + 1);
        }
        return $this->addBase('policy', 'policies.policy', $overlay);
    }

    public function setPolicyAction($uuid)
    {
        $this->normalizePost();
        return $this->setBase('policy', 'policies.policy', $uuid);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('policies.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policies.policy', $uuid, $enabled);
    }

    public function movePolicyBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'policies.policy', 'sequence');
    }

    public function movePolicyEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'policies.policy', 'sequence');
    }

    /**
     * internet services replace the destination addresses and the services; DSCP codes only when enabled
     */
    private function normalizePost()
    {
        $post = $this->request->getPost('policy');
        if (!is_array($post)) {
            return;
        }
        if (!empty($post['internet_service_dst'])) {
            $post['destination'] = 'any';
            $post['destination_not'] = '0';
            $post['services'] = '';
        }
        foreach (['forward', 'reverse'] as $dir) {
            $code = $dir === 'forward' ? 'diffservcode_forward' : 'diffservcode_rev';
            if (empty($post['diffserv_' . $dir]) && isset($post[$code]) && !preg_match('/^[01]{6}$/', (string)$post[$code])) {
                $post[$code] = '000000';
            }
        }
        $_POST['policy'] = $post;
    }

    /**
     * Traffic shaping policy tester (read only), GET: interfaces for the form; POST source, destination, protocol, destination_port, srcintf,
     * dstintf (optional), mode (auto | flow | proxy)
     */
    public function testAction()
    {
        if (!$this->request->isPost()) {
            /* GET: the interfaces for the form */
            $env = new \OPNsense\PolicyDiag\Environment();
            $rows = [];
            foreach (array_keys($env->devices) as $ifkey) {
                $rows[] = ['value' => $ifkey, 'label' => $env->label($ifkey)];
            }
            return ['status' => 'ok', 'interfaces' => $rows];
        }
        $input = [];
        foreach (['source', 'destination', 'protocol', 'destination_port', 'srcintf', 'dstintf', 'mode'] as $field) {
            $value = $this->request->getPost($field);
            $input[$field] = is_string($value) ? $value : '';
        }
        $input['mode'] = in_array($input['mode'], ['auto', 'flow', 'proxy'], true) ? $input['mode'] : 'auto';
        return \OPNsense\PolicyShaper\ShapingTester::run($input);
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

    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Traffic Shaping'));
    }
}
