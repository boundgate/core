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

namespace OPNsense\PolicyDns\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyDns\Catalog;

/**
 * DNS filter profiles (Security Profiles > DNS Filter) and the client networks they apply to.
 *
 * Integration contract (firewall policy compiler), all below /api/policy_dns/profiles/:
 *   GET  list                       [{uuid, name, description, enabled, categories, safesearch, action}]
 *   POST assign   {key, profile, sources[, description]}   upsert by key, empty profile removes it
 *   POST unassign {key}
 *   POST sync     {prefix, assignments: [{key, profile, sources, description}]}
 *                 replaces every keyed assignment starting with prefix (e.g. "policy:") in one save
 *   POST apply                      regenerate, reload the blocklists of Unbound (stock dnsbl action)
 *   GET  state                      applied networks per profile, overlaps, warnings, list sizes
 * @package OPNsense\PolicyDns
 */
class ProfilesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['options', 'catalog', 'state', 'blocked', 'test'];

    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyDns\PolicyDns';

    /* ---------------------------------------------------------------------------------------- */
    /* profiles                                                                                  */
    /* ---------------------------------------------------------------------------------------- */

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $refs = $this->assignmentIndex();
        foreach ($result['rows'] as &$row) {
            /* where used: policies, DNS services, manual assignments (shared index of the Ref. columns) */
            $row['ref'] = class_exists('OPNsense\\Policy\\References')
                ? \OPNsense\Policy\References::count('dnsfilter', $row['uuid']) : count($refs[$row['uuid']] ?? []);
            $row['assigned'] = $refs[$row['uuid']] ?? [];
        }
        return $result;
    }

    public function getProfileAction($uuid = null)
    {
        return $this->getBase('profile', 'profiles.profile', $uuid);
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
        $refs = $this->assignmentIndex();
        foreach (explode(',', (string)$uuid) as $item) {
            if (class_exists('OPNsense\\Policy\\References')) {
                \OPNsense\Policy\References::throwInUse(
                    'dnsfilter',
                    $item,
                    gettext('DNS Filter'),
                    gettext('Profile %1$s is still in use (%2$s), remove it there first.')
                );
            }
            if (!empty($refs[$item])) {
                $node = $this->getModel()->getNodeByReference('profiles.profile.' . $item);
                throw new UserException(
                    sprintf(
                        gettext('Profile %s is still in use (%s), remove it there first.'),
                        $node !== null ? (string)$node->name : $item,
                        implode(', ', array_map(function ($ref) {
                            if (str_starts_with($ref['key'], 'dnsservice:')) {
                                return sprintf(gettext('DNS service on %s'), $ref['label']);
                            }
                            if (str_starts_with($ref['key'], 'policy:')) {
                                return sprintf(gettext('firewall policy %s'), $ref['label']);
                            }
                            return $ref['label'];
                        }, $refs[$item]))
                    ),
                    gettext('DNS Filter')
                );
            }
        }
        return $this->delBase('profiles.profile', $uuid);
    }

    public function toggleProfileAction($uuid, $enabled = null)
    {
        return $this->toggleBase('profiles.profile', $uuid, $enabled);
    }

    /* ---------------------------------------------------------------------------------------- */
    /* assignments (manual, keyless ones are edited in the UI)                                    */
    /* ---------------------------------------------------------------------------------------- */

    public function searchAssignmentAction()
    {
        return $this->searchBase('assignments.assignment', null, 'description');
    }

    public function getAssignmentAction($uuid = null)
    {
        return $this->getBase('assignment', 'assignments.assignment', $uuid);
    }

    public function addAssignmentAction()
    {
        return $this->addBase('assignment', 'assignments.assignment');
    }

    public function setAssignmentAction($uuid)
    {
        return $this->setBase('assignment', 'assignments.assignment', $uuid);
    }

    public function delAssignmentAction($uuid)
    {
        return $this->delBase('assignments.assignment', $uuid);
    }

    public function toggleAssignmentAction($uuid, $enabled = null)
    {
        return $this->toggleBase('assignments.assignment', $uuid, $enabled);
    }

    /* ---------------------------------------------------------------------------------------- */
    /* integration API                                                                           */
    /* ---------------------------------------------------------------------------------------- */

    /**
     * @return array compact profile list, e.g. for the profile selector of a policy
     */
    public function listAction()
    {
        $rows = [];
        foreach ($this->getModel()->profiles->profile->iterateItems() as $uuid => $profile) {
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$profile->name,
                'description' => (string)$profile->description,
                'enabled' => (string)$profile->enabled,
                'categories' => array_values(array_filter(explode(',', (string)$profile->categories), 'strlen')),
                'safesearch' => (string)$profile->safesearch,
                'action' => (string)$profile->action,
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['rows' => $rows];
    }

    /**
     * @return array picker rows {value, label, description}
     */
    public function optionsAction()
    {
        return ['rows' => array_map(fn($r) => [
            'value' => $r['uuid'], 'label' => $r['name'], 'description' => $r['description'], 'type' => 'dnsfilter'
        ], $this->listAction()['rows'])];
    }

    /**
     * @return array grouped catalogue of categories with licence information
     */
    public function catalogAction()
    {
        return Catalog::load();
    }

    /**
     * upsert one keyed assignment: POST {key, profile, sources: "a,b" or [a, b], description}
     */
    public function assignAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $key = (string)$this->request->getPost('key');
        $result = $this->upsert($mdl, $key, $this->request->getPost('profile'), $this->request->getPost('sources'),
            $this->request->getPost('description'));
        if ($result['result'] === 'saved') {
            $this->save(false, true);
        }
        return $result;
    }

    /**
     * remove one keyed assignment: POST {key}
     */
    public function unassignAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $result = $this->upsert($this->getModel(), (string)$this->request->getPost('key'), '', '', '');
        if ($result['result'] === 'saved') {
            $this->save(false, true);
        }
        return $result;
    }

    /**
     * replace all keyed assignments below a prefix in one save:
     * POST {prefix: "policy:", assignments: [{key, profile, sources, description}]}
     */
    public function syncAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $prefix = (string)$this->request->getPost('prefix');
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,31}$/', $prefix)) {
            return ['result' => 'failed', 'validations' => ['prefix' => gettext('Invalid prefix.')]];
        }
        $items = $this->request->getPost('assignments');
        $items = is_array($items) ? $items : [];
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $wanted = [];
        $validations = [];
        foreach ($items as $idx => $item) {
            $key = (string)($item['key'] ?? '');
            if (strpos($key, $prefix) !== 0) {
                $validations["assignments.$idx.key"] = gettext('The key must start with the prefix.');
                continue;
            }
            $wanted[$key] = true;
            $res = $this->upsert($mdl, $key, $item['profile'] ?? '', $item['sources'] ?? '', $item['description'] ?? '');
            foreach ($res['validations'] ?? [] as $field => $msg) {
                $validations["assignments.$idx.$field"] = $msg;
            }
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $removed = 0;
        foreach (iterator_to_array($mdl->assignments->assignment->iterateItems()) as $uuid => $node) {
            $key = (string)$node->key;
            if ($key !== '' && strpos($key, $prefix) === 0 && empty($wanted[$key])) {
                $mdl->assignments->assignment->del($uuid);
                $removed++;
            }
        }
        $this->save(false, true);
        return ['result' => 'saved', 'count' => count($wanted), 'removed' => $removed];
    }

    /**
     * regenerate the handler configuration and reload the Unbound blocklists (downloads changed lists)
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $backend = new Backend();
        $output = trim((string)$backend->configdRun('policy_dns update', false, 600));
        $state = json_decode((string)$backend->configdRun('policy_dns state'), true) ?? [];
        $ok = strpos($output, 'OK') !== false;
        return [
            'status' => $ok ? 'ok' : 'error',
            'message' => $ok ? '' : $output,
            'state' => $state['applied'] ?? null,
        ];
    }

    /**
     * @return array applied state: per profile networks, unresolved sources, overlaps, list sizes, warnings
     */
    public function stateAction()
    {
        $state = json_decode((string)(new Backend())->configdRun('policy_dns state'), true) ?? [];
        $state['pending'] = $this->isPending($state['applied']['time'] ?? 0);
        return $state;
    }

    /**
     * @return array recent blocked queries of profiles with "log blocked queries"
     */
    public function blockedAction()
    {
        $limit = max(1, min(2000, (int)$this->request->get('limit', null, 200)));
        $profile = (string)$this->request->get('profile', null, '');
        if (!preg_match('/^[0-9a-f-]{36}$/', $profile)) {
            $profile = 'all';
        }
        $data = json_decode((string)(new Backend())->configdpRun('policy_dns blocked', [$limit, $profile]), true);
        return is_array($data) ? $data : ['rows' => [], 'enabled' => false];
    }

    /**
     * which policy answers a name for a client: POST {domain, client}
     */
    public function testAction()
    {
        $domain = strtolower(trim((string)$this->request->get('domain')));
        $client = trim((string)$this->request->get('client'));
        if (
            !preg_match('/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/', $domain) ||
            filter_var($client, FILTER_VALIDATE_IP) === false
        ) {
            return ['status' => 'error', 'message' => gettext('Enter a domain name and a client address.')];
        }
        $test = json_decode((string)(new Backend())->configdpRun('unbound domain test', [$domain, $client]), true);
        $match = is_array($test) && ($test['action'] ?? '') === 'Block' ? ($test['policy'] ?? null) : null;
        $result = ['status' => 'ok', 'domain' => $domain, 'client' => $client, 'blocked' => false];
        if (is_array($match) && !empty($match['id'])) {
            $state = json_decode((string)(new Backend())->configdRun('policy_dns state'), true) ?? [];
            $meta = $state['applied']['ids'][$match['id']] ?? null;
            $result['blocked'] = ($meta['kind'] ?? '') !== 'safesearch';
            $result['category'] = $match['bl'] ?? '';
            $result['kind'] = $meta['kind'] ?? 'other';
            $result['answer'] = ($match['address'] ?? '0.0.0.0');
            $profile = $meta !== null ? $this->getModel()->getNodeByReference('profiles.profile.' . $meta['profile']) : null;
            if ($profile !== null && $result['kind'] === 'filter' && (string)$profile->action === 'nxdomain') {
                $result['answer'] = 'NXDOMAIN';
            }
            $result['profile'] = $meta['profile'] ?? '';
            $result['profile_name'] = $meta !== null
                ? ($state['applied']['profiles'][$meta['profile']]['name'] ?? '') : (string)($match['description'] ?? '');
        }
        return $result;
    }

    /* ---------------------------------------------------------------------------------------- */
    /* helpers                                                                                   */
    /* ---------------------------------------------------------------------------------------- */

    /**
     * the inherited whole-model setter would bypass the item validation flow, refuse it
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('DNS Filter'));
    }

    private function upsert($mdl, string $key, $profile, $sources, $description): array
    {
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/', $key)) {
            return ['result' => 'failed', 'validations' => ['key' => gettext('Invalid key.')]];
        }
        if (is_array($sources)) {
            $sources = implode(',', array_map('trim', $sources));
        }
        $node = null;
        $uuid = null;
        foreach ($mdl->assignments->assignment->iterateItems() as $item_uuid => $item) {
            if ((string)$item->key === $key) {
                $node = $item;
                $uuid = $item_uuid;
                break;
            }
        }
        if ((string)$profile === '' || (string)$sources === '') {
            if ($node !== null) {
                $mdl->assignments->assignment->del($uuid);
            }
            return ['result' => 'saved', 'removed' => $node !== null];
        }
        if ($node === null) {
            $node = $mdl->assignments->assignment->Add();
        }
        $node->setNodes([
            'enabled' => '1',
            'key' => $key,
            'profile' => (string)$profile,
            'sources' => (string)$sources,
            'description' => (string)$description,
        ]);
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (strpos($field, $node->__reference . '.') === 0) {
                $validations[substr($field, strlen($node->__reference) + 1)] = $msg->getMessage();
            }
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        return ['result' => 'saved', 'uuid' => $node->getAttribute('uuid')];
    }

    /**
     * @return array profile uuid => [{uuid, key, label, sources, enabled}]
     */
    private function assignmentIndex(): array
    {
        $index = [];
        foreach ($this->getModel()->assignments->assignment->iterateItems() as $uuid => $item) {
            $key = (string)$item->key;
            $index[(string)$item->profile][] = [
                'uuid' => $uuid,
                'key' => $key,
                'label' => (string)$item->description !== '' ? (string)$item->description : ($key !== '' ? $key : $uuid),
                'sources' => (string)$item->sources,
                'enabled' => (string)$item->enabled,
            ];
        }
        return $index;
    }

    /**
     * @return bool saved after the last apply (the handler writes the apply time into its state)
     */
    private function isPending($applied): bool
    {
        $saved = @filemtime('/var/db/ospolicy_dns/saved');
        return $saved !== false && (!$applied || $saved > $applied);
    }

    /**
     * remember the save time, compared with the apply time for the "unapplied changes" state
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        $result = parent::save($validateFullModel, $disable_validation);
        @mkdir('/var/db/ospolicy_dns', 0750, true);
        @touch('/var/db/ospolicy_dns/saved');
        return $result;
    }
}
