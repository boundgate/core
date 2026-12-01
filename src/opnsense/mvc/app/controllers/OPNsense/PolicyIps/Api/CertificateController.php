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
use OPNsense\PolicyIps\References;

/**
 * Security Profiles > Certificate Inspection: server name (SNI) lists and certificate checks, flow based
 * @package OPNsense\PolicyIps
 */
class CertificateController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyIps\PolicyIps';

    public function searchProfileAction()
    {
        $result = $this->searchBase('certprofiles.profile', null, 'name');
        $status = References::instanceStatus($this->getModel());
        $refs = References::profileReferences('ssl');
        foreach ($result['rows'] as &$row) {
            foreach (['sni_block', 'sni_monitor', 'sni_exempt'] as $key) {
                $row[$key . '_count'] = count(array_filter(explode(',', (string)($row[$key] ?? ''))));
            }
            $row['instances'] = $status['cert'][$row['uuid']] ?? [];
            $row['references'] = $refs[$row['uuid']] ?? [];
        }
        return $result;
    }

    public function getProfileAction($uuid = null)
    {
        return $this->getBase('profile', 'certprofiles.profile', $uuid);
    }

    public function addProfileAction()
    {
        return $this->addBase('profile', 'certprofiles.profile');
    }

    public function setProfileAction($uuid)
    {
        return $this->setBase('profile', 'certprofiles.profile', $uuid);
    }

    public function delProfileAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            References::throwInUse('ssl', $item, $this->getModel());
        }
        return $this->delBase('certprofiles.profile', $uuid);
    }

    /**
     * profiles for the policy editor (type "ssl", variant "certificate")
     */
    public function listAction()
    {
        return ['rows' => (new \OPNsense\PolicyIps\SecurityProfiles())->profiles('ssl')];
    }

    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the profiles one by one.'), gettext('Certificate Inspection'));
    }
}
