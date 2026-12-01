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

namespace OPNsense\PolicyIps\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyIps\Engine;
use OPNsense\PolicyIps\PolicyIps;
use OPNsense\PolicyIps\References;

/**
 * Inspection instances: apply, status (state, memory, divert port), signature updates, recent events and
 * the instance API of the policy integration (sync / resolve).
 * @package OPNsense\PolicyIps
 */
class ServiceController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['events', 'resolve'];

    /**
     * write the instance configuration, start / reload / stop instances (they start in the background)
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $result = Engine::apply();
        $result['status'] = ($result['status'] ?? '') === 'ok' ? 'ok' : 'error';
        return $result;
    }

    /**
     * per instance: port, profiles, state (running|starting|stopped|failed|memory), pid, rss_kb, rules, divert;
     * plus free memory and the signature catalogue version
     */
    public function statusAction()
    {
        $mdl = new PolicyIps();
        $names = References::profileNames($mdl);
        $rows = [];
        foreach (Engine::status() as $port => $inst) {
            $inst['ips_name'] = $names['ips'][$inst['ips']] ?? '';
            $inst['cert_name'] = $names['cert'][$inst['cert']] ?? '';
            $rows[] = $inst;
        }
        $free = 0;
        foreach (['v_free_count', 'v_inactive_count', 'v_laundry_count'] as $counter) {
            $free += (int)trim(shell_exec('/sbin/sysctl -n vm.stats.vm.' . $counter) ?? '0');
        }
        $pagesize = (int)trim(shell_exec('/sbin/sysctl -n vm.stats.vm.v_page_size') ?? '4096') ?: 4096;
        $catalog = Engine::catalog();
        return [
            'instances' => $rows,
            'memory' => [
                'free_kb' => intdiv($free * $pagesize, 1024),
                'total_kb' => intdiv((int)trim(shell_exec('/sbin/sysctl -n hw.physmem') ?? '0'), 1024),
                'reserve_kb' => 400 * 1024,
            ],
            'engine' => ['available' => is_executable('/usr/local/bin/suricata')],
            'signatures' => [
                'updated' => $catalog['updated'],
                'version' => $catalog['version'],
                'categories' => count($catalog['categories']),
                'rules' => array_sum(array_map(fn($c) => $c['rules']['enabled'] ?? 0, $catalog['categories'])),
                'errors' => $catalog['errors'],
            ],
        ];
    }

    /**
     * download the signature sources (background), instances reload afterwards
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        (new Backend())->configdRun('policy_ips update', true);
        return ['status' => 'ok'];
    }

    /**
     * restart one instance (status page button)
     * @param string $port divert port
     */
    public function restartAction($port = null)
    {
        if (!$this->request->isPost() || !ctype_digit((string)$port)) {
            return ['status' => 'error'];
        }
        $known = array_map(fn($i) => (string)$i['port'], Engine::instances());
        if (!in_array((string)$port, $known, true)) {
            return ['status' => 'error'];
        }
        (new Backend())->configdpRun('policy_ips restart', [(string)$port], true);
        return ['status' => 'ok'];
    }

    /**
     * recent alert / drop events: ?port=<port|all>&limit=<n>
     */
    public function eventsAction()
    {
        $port = (string)$this->request->get('port');
        $port = ctype_digit($port) ? $port : 'all';
        $limit = max(1, min(1000, (int)$this->request->get('limit') ?: 100));
        $data = json_decode((new Backend())->configdpRun('policy_ips events', [$port, (string)$limit]), true);
        return is_array($data) ? $data : ['rows' => []];
    }

    /**
     * Policy integration: replace the profile pairs of one owner.
     * POST {"owner": "policy", "pairs": [{"ips": uuid|"", "cert": uuid|""}, ...]}
     * @return array {status, ports: {"<ips>|<cert>": port}}; call reconfigure afterwards
     */
    public function syncAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $owner = (string)$this->request->getPost('owner');
        $pairs = $this->request->getPost('pairs');
        if (!preg_match('/^[a-z0-9_-]{1,32}$/', $owner) || !is_array($pairs ?? [])) {
            throw new UserException(gettext('owner and pairs are required.'), gettext('Intrusion Prevention'));
        }
        Config::getInstance()->lock();
        try {
            $ports = Engine::syncInstances($owner, $pairs ?? []);
        } catch (\InvalidArgumentException $e) {
            throw new UserException($e->getMessage(), gettext('Intrusion Prevention'));
        } finally {
            Config::getInstance()->unlock();
        }
        return ['status' => 'ok', 'ports' => (object)$ports];
    }

    /**
     * Policy integration: port of a profile pair. GET ?ips=<uuid>&cert=<uuid>
     * @return array {port: int|null (configured), action: divert|pass|block|none (what to emit now, see
     *               Engine::divertTarget()), divert: int|null (port when action is divert), fail_mode, reason}
     */
    public function resolveAction()
    {
        $ips = (string)$this->request->get('ips');
        $cert = (string)$this->request->get('cert');
        $target = Engine::divertTarget($ips, $cert, new PolicyIps());
        return [
            'port' => $target['port'],
            'action' => $target['action'],
            'divert' => $target['action'] == 'divert' ? $target['port'] : null,
            'fail_mode' => $target['fail_mode'],
            'reason' => $target['reason'],
        ];
    }

    /**
     * general settings (memory profile, protected networks)
     */
    public function getSettingsAction()
    {
        return ['general' => (new PolicyIps())->general->getNodes()];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('general'))) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyIps();
        $mdl->general->setNodes($this->request->getPost('general'));
        $result = ['result' => 'failed', 'validations' => []];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (strpos($field, 'general.') === 0) {
                $result['validations'][$field] = $msg->getMessage();
            }
        }
        if (empty($result['validations'])) {
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            $result = ['result' => 'saved'];
        } else {
            Config::getInstance()->unlock();
        }
        return $result;
    }
}
