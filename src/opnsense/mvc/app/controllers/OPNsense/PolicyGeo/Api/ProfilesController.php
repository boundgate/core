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

namespace OPNsense\PolicyGeo\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\PolicyGeo\Filter;
use OPNsense\PolicyGeo\PolicyGeo;

/**
 * Security Profiles > Geo Blocking (boundgate/docs-internal/geoip-filter-design.md), below /api/policy_geo/profiles/:
 *   search_profile, get_profile, add_profile, set_profile, del_profile, toggle_profile   profiles (saving syncs the
 *                                                     managed aliases, the page posts "apply" afterwards)
 *   GET  list            [{uuid, name, description, enabled}] (policy editor, PolicySecurity)
 *   POST apply           aliases + filter reload (no service restarts)
 *   GET  stats           table sizes (blocked traffic: Log & Report and the Security dashboard)
 * @package OPNsense\PolicyGeo
 */
class ProfilesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['stats'];

    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyGeo\PolicyGeo';

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $stats = $this->statsAction();
        foreach ($result['rows'] as &$row) {
            $id = Filter::id($row['uuid']);
            $row['ref'] = class_exists('OPNsense\\Policy\\References')
                ? \OPNsense\Policy\References::count('geoip', $row['uuid']) : null;
            $row['entries'] = $stats['tables'][Filter::PREFIX . $id]['loaded'] ?? null;
            $row['limit'] = $stats['limit'] ?? 0;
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
            if (class_exists('OPNsense\\Policy\\References')) {
                \OPNsense\Policy\References::throwInUse(
                    'geoip',
                    $item,
                    gettext('Geo Blocking'),
                    gettext('Profile %1$s is still in use (%2$s), remove it there first.')
                );
            }
        }
        return $this->delBase('profiles.profile', $uuid);
    }

    public function toggleProfileAction($uuid, $enabled = null)
    {
        return $this->toggleBase('profiles.profile', $uuid, $enabled);
    }

    /**
     * The inherited whole-model setter bypasses the alias sync of the item actions.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the profiles one by one.'), gettext('Geo Blocking'));
    }

    /**
     * @return array compact profile list (policy editor, PolicySecurity list endpoint)
     */
    public function listAction()
    {
        $rows = [];
        foreach ($this->getModel()->profiles->profile->iterateItems() as $uuid => $node) {
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$node->name,
                'description' => (string)$node->description,
                'enabled' => (string)$node->enabled,
                'mode' => (string)$node->mode,
                'countries' => PolicyGeo::entries((string)$node->countries),
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['rows' => $rows];
    }

    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $result = Filter::apply();
        return $result + [
            'applied' => $result['status'] === 'ok',
            'apply_error' => implode("\n", $result['messages']),
        ];
    }

    public function statsAction()
    {
        $stats = json_decode((string)(new Backend())->configdRun('policy_geo stats'), true);
        return is_array($stats) ? $stats : ['limit' => 0, 'used' => 0, 'tables' => [], 'counters' => []];
    }

    /**
     * keep the managed aliases in sync with the profiles before persisting
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        Filter::sync($this->getModel());
        return parent::save($validateFullModel, $disable_validation);
    }
}
