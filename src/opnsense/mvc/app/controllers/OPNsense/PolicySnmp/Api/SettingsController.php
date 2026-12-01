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

namespace OPNsense\PolicySnmp\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicySnmp\PolicySnmp;
use OPNsense\PolicySnmp\Snmpd;

/**
 * System > SNMP. Saves apply right away (configd policy_snmp apply: agent configuration, plugin templates, snmpd).
 *
 *   GET  get_general                      system information, query port, events (event_<id> 0/1), agent switch,
 *                                         status (read only)
 *   POST set_general {general: {...}}     same (enabled: the plugin's agent switch)
 *   search_community / get_community / add_community / set_community / del_community / toggle_community
 *   search_user / get_user / add_user / set_user / del_user / toggle_user
 *                                         SNMPv3 users; passwords are write only: get_user returns them empty
 *                                         (auth_pass_set / priv_pass_set tell whether one is stored), an empty
 *                                         password on set_user keeps the stored one
 *   POST apply                            apply again
 */
class SettingsController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    protected static $internalModelName = 'policy_snmp';
    protected static $internalModelClass = 'OPNsense\PolicySnmp\PolicySnmp';

    private const SECRETS = ['auth_pass', 'priv_pass'];
    /* events as one switch each on the page (event_<id>), stored as general.events */
    private const EVENTS = ['cpu_high', 'mem_low', 'log_full', 'interface', 'auth_fail'];

    protected function autoApplyRun(): array
    {
        return self::applyAll();
    }

    /**
     * Adopt what the plugin's own page configured (see Snmpd::adoptStock()), then apply.
     * @return array ['applied' => bool, 'apply_error' => text]
     */
    public static function applyAll(): array
    {
        if (!Snmpd::installed()) {
            return ['applied' => false, 'apply_error' => gettext('The SNMP agent (os-net-snmp) is not installed.')];
        }
        $stock = Snmpd::stock();
        $stockUsers = class_exists('OPNsense\Netsnmp\User') ? new \OPNsense\Netsnmp\User() : null;
        $pending = (string)$stock->community !== '' || (string)$stock->syslocation !== '' || (string)$stock->syscontact !== '' ||
            (string)$stock->listen !== Snmpd::LISTEN ||
            ($stockUsers !== null && count(iterator_to_array($stockUsers->users->user->iterateItems())) > 0);
        if ($pending) {
            Config::getInstance()->lock();
            $own = new PolicySnmp();
            [$stock, $stockUsers] = Snmpd::adoptStock($own);
            $own->serializeToConfig(false, true);
            $stock->serializeToConfig(false, true);
            if ($stockUsers !== null) {
                $stockUsers->serializeToConfig(false, true);
            }
            Config::getInstance()->save();
        }
        $reply = Snmpd::restart();
        /* lldpd sub-agent: follows the agent switch, reconnects to the restarted master */
        \OPNsense\PolicyNet\LldpSync::syncAgentx();
        $backend = new Backend();
        /*
         * a changed query port: the administrative access "SNMP" rules and ADMIN-SNMP follow on the firewall
         * reload, states of queries to the former port are dropped (as for the other management ports)
         */
        $port = Snmpd::queryPort();
        $former = Snmpd::appliedPort();
        if ($port !== $former) {
            $backend->configdRun('filter reload');
            Snmpd::killStates($former);
            Snmpd::rememberPort($port);
        }
        if (!is_array($reply) || empty($reply['applied'])) {
            return ['applied' => false, 'apply_error' => is_array($reply) && !empty($reply['error']) ? (string)$reply['error'] :
                gettext('The SNMP agent could not be applied.')];
        }
        return ['applied' => true];
    }

    public function getGeneralAction($id = null)
    {
        $own = $this->getModel();
        $general = $own->general->getNodes();
        $stock = Snmpd::stock();
        $general['enabled'] = Snmpd::enabled() ? '1' : '0';
        $selected = array_filter(explode(',', (string)$own->general->events));
        foreach (self::EVENTS as $event) {
            $general['event_' . $event] = in_array($event, $selected, true) ? '1' : '0';
        }
        unset($general['events']);
        /* values the plugin's own page set and our page has not adopted yet */
        if ($stock !== null) {
            foreach (['syslocation' => 'location', 'syscontact' => 'contact'] as $from => $to) {
                if ((string)$general[$to] === '' && (string)$stock->$from !== '') {
                    $general[$to] = (string)$stock->$from;
                }
            }
        }
        $general['status'] = Snmpd::status();
        return ['general' => $general];
    }

    public function setGeneralAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        if (!Snmpd::installed()) {
            return ['result' => 'failed', 'validations' => ['general.enabled' => gettext('The SNMP agent (os-net-snmp) is not installed.')]];
        }
        $post = $this->request->getPost('general');
        $post = is_array($post) ? $post : [];
        Config::getInstance()->lock();
        $own = $this->getModel();
        $values = array_intersect_key($post, array_flip(['description', 'location', 'contact', 'query_port', 'cpu_threshold',
            'mem_threshold', 'log_threshold']));
        $selected = array_filter(explode(',', (string)$own->general->events));
        foreach (self::EVENTS as $event) {
            if (isset($post['event_' . $event])) {
                $selected = array_diff($selected, [$event]);
                if ((string)$post['event_' . $event] === '1') {
                    $selected[] = $event;
                }
            }
        }
        $values['events'] = implode(',', array_intersect(self::EVENTS, $selected));
        $own->general->setNodes($values);
        [$stock, $stockUsers] = Snmpd::adoptStock($own, isset($post['enabled']) ? (string)$post['enabled'] === '1' : null);
        $validations = [];
        foreach ($own->performValidation() as $msg) {
            $validations['general.' . substr((string)$msg->getField(), strrpos((string)$msg->getField(), '.') + 1)] = (string)$msg->getMessage();
        }
        foreach ($stock->performValidation() as $msg) {
            $validations['general.enabled'] = (string)$msg->getMessage();
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $own->serializeToConfig(false, true);
        $stock->serializeToConfig(false, true);
        if ($stockUsers !== null) {
            $stockUsers->serializeToConfig(false, true);
        }
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    /* ---------------- communities ---------------- */

    public function searchCommunityAction()
    {
        return $this->searchBase(
            'communities.community',
            ['enabled', 'name', 'hosts', 'hosts6', 'query_v1', 'query_v2c', 'trap_v1', 'trap_v2c', 'trap_port', 'read_access', 'read_areas'],
            'name'
        );
    }

    public function getCommunityAction($uuid = null)
    {
        return $this->getBase('community', 'communities.community', $uuid);
    }

    public function addCommunityAction()
    {
        return $this->addBase('community', 'communities.community');
    }

    public function setCommunityAction($uuid)
    {
        return $this->setBase('community', 'communities.community', $uuid);
    }

    public function delCommunityAction($uuid)
    {
        return $this->delBase('communities.community', $uuid);
    }

    public function toggleCommunityAction($uuid, $enabled = null)
    {
        return $this->toggleBase('communities.community', $uuid, $enabled);
    }

    /* ---------------- SNMPv3 users ---------------- */

    public function searchUserAction()
    {
        return $this->searchBase(
            'users.user',
            ['enabled', 'name', 'security_level', 'auth_proto', 'priv_proto', 'hosts', 'hosts6', 'queries', 'traps', 'trap_port',
                'read_access', 'read_areas'],
            'name'
        );
    }

    public function getUserAction($uuid = null)
    {
        $result = $this->getBase('user', 'users.user', $uuid);
        if (isset($result['user']) && is_array($result['user'])) {
            foreach (self::SECRETS as $field) {
                $result['user'][$field . '_set'] = (string)($result['user'][$field] ?? '') !== '' ? '1' : '0';
                $result['user'][$field] = '';
            }
        }
        return $result;
    }

    public function addUserAction()
    {
        foreach (self::SECRETS as $field) {
            unset($_POST['user'][$field . '_set']);
        }
        return $this->addBase('user', 'users.user');
    }

    public function setUserAction($uuid)
    {
        if ($this->request->isPost() && isset($_POST['user']) && is_array($_POST['user'])) {
            $node = $this->getModel()->getNodeByReference('users.user.' . $uuid);
            foreach (self::SECRETS as $field) {
                unset($_POST['user'][$field . '_set']);
                if ($node !== null && (string)($_POST['user'][$field] ?? '') === '') {
                    $_POST['user'][$field] = (string)$node->$field;
                }
            }
        }
        return $this->setBase('user', 'users.user', $uuid);
    }

    public function delUserAction($uuid)
    {
        return $this->delBase('users.user', $uuid);
    }

    public function toggleUserAction($uuid, $enabled = null)
    {
        return $this->toggleBase('users.user', $uuid, $enabled);
    }

    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        return array_merge(['result' => 'ok'], self::applyAll());
    }
}
