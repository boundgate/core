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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\PolicyIps\Engine;
use OPNsense\PolicyIps\PolicyIps;
use OPNsense\PolicyIps\References;

/**
 * Security Profiles > Intrusion Prevention: IPS profiles (signature filters, signatures, botnet C&C)
 * @package OPNsense\PolicyIps
 */
class IpsController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['catalog', 'signatures'];

    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyIps\PolicyIps';

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $status = References::instanceStatus($this->getModel());
        $refs = References::profileReferences('ips');
        foreach ($result['rows'] as &$row) {
            $filters = PolicyIps::parseFilters($row['filters'] ?? '');
            $row['filter_count'] = count($filters);
            $row['filters_parsed'] = $filters;
            $row['override_count'] = count(PolicyIps::parseOverrides($row['overrides'] ?? ''));
            $row['instances'] = $status['ips'][$row['uuid']] ?? [];
            $row['references'] = $refs[$row['uuid']] ?? [];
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
        foreach (explode(',', (string)$uuid) as $item) {
            References::throwInUse('ips', $item, $this->getModel());
        }
        return $this->delBase('profiles.profile', $uuid);
    }

    /**
     * profiles for the policy editor (Security Profiles framework, PolicySecurity)
     */
    public function listAction()
    {
        return ['rows' => (new \OPNsense\PolicyIps\SecurityProfiles())->profiles('ips')];
    }

    /**
     * signature categories of the downloaded rulesets (rule counts per severity, source, licence)
     */
    public function catalogAction()
    {
        $catalog = Engine::catalog();
        $catalog['severities'] = PolicyIps::SEVERITIES;
        $catalog['actions'] = PolicyIps::ACTIONS;
        return $catalog;
    }

    /**
     * search signatures: ?query=<sid(s) or text>&category=<id>&limit=<n>
     */
    public function signaturesAction()
    {
        $query = substr(preg_replace('/[^\w .,:\/-]/u', ' ', (string)$this->request->get('query')), 0, 100);
        $category = (string)$this->request->get('category');
        $category = preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $category) ? $category : 'all';
        $limit = max(1, min(500, (int)$this->request->get('limit') ?: 50));
        $data = json_decode((new Backend())->configdpRun('policy_ips signatures', [
            trim($query) === '' ? '*' : trim($query), $category, (string)$limit
        ]), true);
        return is_array($data) ? $data : ['rows' => [], 'total' => 0];
    }

    /**
     * the inherited whole-model setter would bypass the item validation, change profiles one by one
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the profiles one by one.'), gettext('Intrusion Prevention'));
    }
}
