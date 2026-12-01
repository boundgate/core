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

namespace OPNsense\PolicyAppControl\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\PolicyAppControl\PolicyAppControl;
use OPNsense\PolicyAppControl\References;
use OPNsense\PolicyAppControl\Service;

/**
 * Security Profiles > Application Control: profiles
 * @package OPNsense\PolicyAppControl
 */
class ProfilesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyAppControl\PolicyAppControl';

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $refs = References::policies();
        $instances = Service::instances();
        foreach ($result['rows'] as &$row) {
            $summary = [];
            foreach (PolicyAppControl::parsePairs((string)($row['categories'] ?? '')) as $action) {
                $summary[$action] = ($summary[$action] ?? 0) + 1;
            }
            $row['category_summary'] = (object)$summary;
            $row['override_count'] = count(PolicyAppControl::parsePairs((string)($row['overrides'] ?? '')));
            $row['filter_count'] = count(PolicyAppControl::parseFilters((string)($row['filters'] ?? '')));
            $row['references'] = $refs[$row['uuid']] ?? [];
            $row['instances'] = $instances[$row['uuid']] ?? [];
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
            References::throwInUse($item);
        }
        return $this->delBase('profiles.profile', $uuid);
    }

    /**
     * profiles for the policy editor (type "appcontrol")
     */
    public function listAction()
    {
        return ['rows' => (new \OPNsense\PolicyAppControl\SecurityProfiles())->profiles('appcontrol')];
    }

    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the profiles one by one.'), gettext('Application Control'));
    }
}
