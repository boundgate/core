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

namespace OPNsense\PolicyWifi\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyWifi\Controller;
use OPNsense\PolicyWifi\PolicyWifi;
use OPNsense\PolicyWifi\Regulatory;

/**
 * WiFi Controller: AP profiles (radio settings). Saved changes are pushed to the access points.
 * @package OPNsense\PolicyWifi
 */
class ProfilesController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    protected static $internalModelName = 'profile';
    protected static $internalModelClass = 'OPNsense\PolicyWifi\PolicyWifi';

    public function searchProfileAction()
    {
        $result = $this->searchBase('profiles.profile', null, 'name');
        $count = [];
        foreach ((new PolicyWifi())->aps->ap->iterateItems() as $ap) {
            $count[(string)$ap->profile] = ($count[(string)$ap->profile] ?? 0) + 1;
        }
        foreach ($result['rows'] as &$row) {
            $row['aps'] = $count[$row['uuid']] ?? 0;
        }
        return $result;
    }

    /**
     * countries (code, name) with their channels per band (wireless-regdb) and the default country (time zone)
     */
    public function regulatoryAction()
    {
        $names = Regulatory::names();
        return [
            'countries' => array_map(fn($code) => ['value' => $code, 'label' => $names[$code] . ' (' . $code . ')'], array_keys($names)),
            'default' => Regulatory::defaultCountry(),
            'channels' => Regulatory::countries(),
        ];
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
        if ($this->request->isPost()) {
            $users = [];
            foreach ((new PolicyWifi())->aps->ap->iterateItems() as $ap) {
                if ((string)$ap->profile === (string)$uuid) {
                    $users[] = (string)$ap->name;
                }
            }
            if (!empty($users)) {
                return ['result' => 'failed', 'message' => sprintf(
                    gettext('This AP profile is used by: %s. Assign another profile to these access points first.'),
                    implode(', ', $users)
                )];
            }
        }
        return $this->delBase('profiles.profile', $uuid);
    }

    protected function autoApplyRun(): array
    {
        return self::pushResult(Controller::push('all'));
    }

    /**
     * push answer in the AutoApplyTrait format (toast, or a banner with the failed access points)
     * @param array $result Controller::push()
     * @return array
     */
    public static function pushResult(array $result): array
    {
        $failed = [];
        $warnings = $result['warnings'] ?? [];
        foreach ($result['results'] ?? [] as $row) {
            if (($row['status'] ?? '') !== 'ok') {
                $failed[] = ($row['name'] ?? '?') . ': ' . ($row['message'] ?? '');
            }
            foreach ($row['warnings'] ?? [] as $warning) {
                $warnings[] = ($row['name'] ?? '') . ': ' . $warning;
            }
        }
        if (empty($failed) && ($result['status'] ?? '') !== 'ok' && empty($result['results'])) {
            $failed[] = (string)($result['message'] ?? gettext('the controller did not answer'));
        }
        if (!empty($failed)) {
            return ['applied' => false, 'apply_error' => implode('; ', $failed), 'apply_warnings' => $warnings];
        }
        return ['applied' => true, 'apply_warnings' => array_values($warnings)];
    }
}
