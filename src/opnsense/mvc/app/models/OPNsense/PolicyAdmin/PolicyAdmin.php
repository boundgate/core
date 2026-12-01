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

namespace OPNsense\PolicyAdmin;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * System > Administrators / Admin Profiles. Runtime checks: library/OPNsense/PolicyAdmin/Access.php,
 * stock user / group writes: Sync.php, area to privilege mapping: Areas.php.
 */
class PolicyAdmin extends BaseModel
{
    /* built-in profiles: name => [comment, level of every area, shell] (reference defaults) */
    public const BUILTIN = [
        'super_admin' => ['Full access to everything, including administrators, configuration restore and the shell', 'rw', '1'],
        'prof_admin' => ['Read-Write on every area; no administrators, user management, restore or shell', 'rw', '0'],
        'read_only' => ['Read access to every area', 'read', '0'],
    ];

    public function getProfileByName(string $name)
    {
        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if ((string)$profile->name === $name) {
                return $profile;
            }
        }
        return null;
    }

    public function getAdminByName(string $name)
    {
        foreach ($this->admins->admin->iterateItems() as $admin) {
            if ((string)$admin->username === $name) {
                return $admin;
            }
        }
        return null;
    }

    /** @return bool the entry is an address, a network or a host / network address object */
    public static function validHost(string $entry): bool
    {
        if (Util::isIpAddress($entry) || Util::isSubnetStrict($entry)) {
            return true;
        }
        $cnf = Config::getInstance()->object();
        if (isset($cnf->OPNsense->Firewall->Alias->aliases->alias)) {
            foreach ($cnf->OPNsense->Firewall->Alias->aliases->alias as $alias) {
                if ((string)$alias->name === $entry) {
                    return in_array((string)$alias->type, ['host', 'network']);
                }
            }
        }
        return false;
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->admins->admin->iterateItems() as $admin) {
            if (!$validateFullModel && !$admin->isFieldChanged()) {
                continue;
            }
            $key = $admin->__reference;
            $entries = array_filter(array_map('trim', explode(',', (string)$admin->trusted_hosts)));
            foreach ($entries as $entry) {
                if (!self::validHost($entry)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('"%s" is not an address, a network or a host / network address object.'), $entry),
                        $key . '.trusted_hosts'
                    ));
                    break;
                }
            }
            if ((string)$admin->username === 'root' && (string)$admin->type === 'api') {
                $messages->appendMessage(new Message(
                    gettext('root can not be a REST API administrator.'),
                    $key . '.type'
                ));
            }
            if ((string)$admin->username === 'root' && !empty($entries)) {
                $messages->appendMessage(new Message(
                    gettext('root can not be restricted to trusted hosts (it must stay reachable).'),
                    $key . '.trusted_hosts'
                ));
            }
        }
        return $messages;
    }
}
