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

namespace OPNsense\PolicyHa\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyHa\Cluster;
use OPNsense\PolicyHa\Local;
use OPNsense\PolicyHa\PolicyHa;

/**
 * System > High Availability.
 *
 *   GET  get                  {general: {...cluster settings, priority (this member, Local), password: '' (write only),
 *                             password_set, hb_ports: option map of the Ethernet ports not assigned to an interface}}
 *   POST set {general}        save; the HA password is turned into the derived key (never stored itself); changing
 *                             the group ID needs the password again (it is the salt). Applies right away: settings that
 *                             change the shared addresses (mode, group, priority, password) reload all services
 *   GET  status               cluster status (scripts/policy_ha/status.php)
 *   POST failover / failover_cancel   move the primary role away from this unit (maintenance demotion) / undo
 *   POST resync               send the configuration to every member again (primary)
 *   POST remove_member/<hostid>       forget a member (its keys); the unit itself has to be set to standalone
 */
class SettingsController extends ApiControllerBase
{
    private const GENERAL = ['mode', 'group_id', 'group_name', 'override', 'session_sync', 'hb_ports', 'hb_bundle', 'monitored',
        'linkmon_targets', 'linkmon_threshold', 'linkmon_flip'];

    private static function ports(array $selected): array
    {
        $assigned = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $node) {
            $assigned[(string)$node->if] = true;
        }
        $out = [];
        foreach (preg_split('/\s+/', trim((string)shell_exec('/sbin/ifconfig -l ether 2>/dev/null'))) as $dev) {
            if ($dev === '' || $dev === Cluster::HB_DEV || preg_match('/^(lagg|vlan|bridge|carp|wg|ovpn|tun|tap|gif|gre)/', $dev)) {
                continue;
            }
            if (!isset($assigned[$dev]) || in_array($dev, $selected, true)) {
                $out[] = ['value' => $dev, 'label' => $dev];
            }
        }
        foreach ($selected as $dev) {
            if (!in_array($dev, array_column($out, 'value'), true)) {
                $out[] = ['value' => $dev, 'label' => $dev];
            }
        }
        return $out;
    }

    public function getAction()
    {
        $mdl = new PolicyHa();
        $nodes = $mdl->general->getNodes();
        $general = [];
        foreach (self::GENERAL as $key) {
            $general[$key] = $nodes[$key] ?? '';
        }
        $general['password'] = '';
        $general['password_set'] = (string)$mdl->general->secret !== '' ? '1' : '0';
        $local = new Local();
        $general['priority'] = (string)$local->priority;
        $general['mgmt_interface'] = $local->getNodes()['mgmt_interface'];
        /* heartbeat ports as an option map: Ethernet ports not assigned to an interface */
        $selected = Cluster::settings()['hb_ports'];
        $general['hb_ports'] = [];
        foreach (self::ports($selected) as $port) {
            $general['hb_ports'][$port['value']] = ['value' => $port['label'], 'selected' => in_array($port['value'], $selected, true) ? 1 : 0];
        }
        return ['general' => $general];
    }

    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $post = $this->request->getPost('general');
        $post = is_array($post) ? $post : [];
        /* the priority is this member's own setting (Local), sent with the page's other fields */
        $postLocal = array_intersect_key($post, array_flip(['priority', 'mgmt_interface']));
        Config::getInstance()->lock();
        $mdl = new PolicyHa();
        $local = new Local();
        $before = Cluster::settings();
        $values = array_intersect_key($post, array_flip(self::GENERAL));
        foreach (['hb_ports', 'monitored', 'linkmon_targets'] as $list) {
            if (isset($values[$list]) && is_array($values[$list])) {
                $values[$list] = implode(',', $values[$list]);
            }
        }
        $mdl->general->setNodes($values);
        foreach ($postLocal as $key => $value) {
            $local->$key = (string)$value;
        }
        $validations = [];
        $password = (string)($post['password'] ?? '');
        $groupId = (int)(string)$mdl->general->group_id;
        if ($password !== '') {
            if (strlen($password) < 8 || strlen($password) > 128) {
                $validations['general.password'] = gettext('Enter 8 to 128 characters.');
            } else {
                $mdl->general->secret = Cluster::deriveSecret($password, $groupId);
            }
        } elseif ((string)$mdl->general->secret !== '' && $groupId !== $before['group_id']) {
            $validations['general.password'] = gettext('Enter the HA password again: the group ID is part of the key derived from it.');
        }
        foreach ($mdl->performValidation() as $msg) {
            $field = (string)$msg->getField();
            $validations['general.' . substr($field, strrpos($field, '.') + 1)] = (string)$msg->getMessage();
        }
        foreach ($local->performValidation() as $msg) {
            $field = (string)$msg->getField();
            $validations['general.' . substr($field, strrpos($field, '.') + 1)] = (string)$msg->getMessage();
        }
        $mgmt = (string)$local->mgmt_interface;
        if ($mgmt !== '' && in_array($mgmt, explode(',', (string)$mdl->general->monitored), true)) {
            $validations['general.mgmt_interface'] = gettext('The management interface can not be a monitored interface.');
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig(false, true);
        $local->serializeToConfig(false, true);
        Config::getInstance()->save();
        $after = Cluster::settings();
        $backend = new Backend();
        $reload = false;
        foreach (['mode', 'group_id', 'secret', 'priority', 'hb_ports', 'mgmt_interface'] as $key) {
            $reload = $reload || $before[$key] !== $after[$key];
        }
        if ($reload) {
            /* shared addresses change (CARP or plain, vhid, advskew, pass): every interface is configured again */
            $backend->configdRun('service reload all', true);
            return ['result' => 'saved', 'applied' => true, 'reload' => true];
        }
        $backend->configdRun('policy_ha apply');
        return ['result' => 'saved', 'applied' => true];
    }

    public function statusAction()
    {
        $data = json_decode((string)(new Backend())->configdRun('policy_ha status'), true);
        return is_array($data) ? $data : ['enabled' => false, 'error' => gettext('No status available.')];
    }

    public function failoverAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        (new Backend())->configdpRun('policy_ha demote', ['maintenance', '240']);
        return ['result' => 'ok'];
    }

    public function failoverCancelAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        (new Backend())->configdpRun('policy_ha demote', ['maintenance', '0']);
        return ['result' => 'ok'];
    }

    public function resyncAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        (new Backend())->configdRun('policy_ha push');
        return ['result' => 'ok'];
    }

    public function removeMemberAction($hostid = null)
    {
        if (!$this->request->isPost() || !preg_match('/^[0-9a-f-]{8,64}$/', (string)$hostid)) {
            return ['result' => 'failed'];
        }
        (new Backend())->configdpRun('policy_ha remove', [$hostid]);
        return ['result' => 'ok'];
    }
}
