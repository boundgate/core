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

namespace OPNsense\PolicyAppControl;

use OPNsense\Base\UserException;
use OPNsense\Core\Config;

/**
 * Firewall policies using an Application Control profile (field appcontrol_profile of //OPNsense/Policy/Policy).
 * @package OPNsense\PolicyAppControl
 */
class References
{
    /**
     * @return array profile uuid => [['name', 'uuid', 'url']]
     */
    public static function policies(): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index: every referencing object, not only policies */
            return \OPNsense\Policy\References::rowsByKey('appcontrol');
        }
        $result = [];
        $policies = Config::getInstance()->object()->OPNsense->Policy->Policy->policies->policy ?? null;
        if ($policies === null) {
            return $result;
        }
        foreach ($policies as $policy) {
            $uuid = (string)($policy->appcontrol_profile ?? '');
            if ($uuid !== '') {
                $name = (string)($policy->name ?? '');
                $result[$uuid][] = [
                    'name' => $name !== '' ? $name : '#' . (string)($policy->sequence ?? ''),
                    'uuid' => (string)$policy['uuid'],
                    'url' => '/ui/policy/policy_edit/' . (string)$policy['uuid'],
                ];
            }
        }
        return $result;
    }

    public static function throwInUse(string $uuid): void
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (policies and the other referencing objects) */
            \OPNsense\Policy\References::throwInUse(
                'appcontrol',
                $uuid,
                gettext('Application Control'),
                gettext('The profile %1$s is used by: %2$s. Remove it there first.')
            );
        }
        $refs = self::policies()[$uuid] ?? [];
        if (!empty($refs)) {
            throw new UserException(sprintf(
                gettext('This profile is used by the policies %s, remove it there first.'),
                implode(', ', array_column($refs, 'name'))
            ), gettext('Application Control'));
        }
        if (class_exists('OPNsense\\PolicyIps\\Engine')) {
            $owners = \OPNsense\PolicyIps\Engine::usedBy($uuid);
            if (!empty($owners)) {
                throw new UserException(sprintf(
                    gettext('This profile runs in an inspection instance (used by: %s), it can not be deleted.'),
                    implode(', ', $owners)
                ), gettext('Application Control'));
            }
        }
    }
}
