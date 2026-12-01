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

namespace OPNsense\Auth;

use OPNsense\Core\Config;

/**
 * os-policy (System > Administrators): GUI login of remote administrators ("Remote Administrators" server, type
 * policyadminremote, appended to the GUI server list after the configured ones by Services\WebGui, so local
 * administrators are always tried first and keep working when a remote server is down).
 *   - type remote ("match a user on a remote server group"): the administrator record of that name; the password
 *     is checked by the LDAP / RADIUS servers of its user group and the user must match the group's remote entries
 *   - type wildcard ("match all users in a remote server group"): for a name without any stock user, every
 *     enabled wildcard administrator is tried; on success a remote administrator record (via = the wildcard, same
 *     profile, trusted hosts and group) and its stock user (random password) are created, the profile applied
 * Never used for SSH / console (System service) or root.
 */
class PolicyRemoteAdmins extends Base implements IAuthConnector
{
    public static function getType()
    {
        return 'policyadminremote';
    }

    public function getDescription()
    {
        return gettext('Remote administrators (System: Administrators)');
    }

    public function setProperties($config)
    {
    }

    public function getLastAuthProperties()
    {
        return [];
    }

    /** stock user usable (exists, enabled, not expired) */
    private static function stockUserActive($user): bool
    {
        if ($user === null || !empty((string)$user->disabled)) {
            return false;
        }
        $expires = (string)$user->expires;
        return $expires === '' || strtotime('-1 day') <= strtotime(date('m/d/Y', strtotime($expires)));
    }

    protected function _authenticate($username, $password)
    {
        $username = (string)$username;
        if (
            $username === '' || $username === 'root' || !class_exists('OPNsense\\PolicyAdmin\\PolicyAdmin') ||
            !class_exists('OPNsense\\PolicyUser\\Authenticator')
        ) {
            return false;
        }
        $mdl = new \OPNsense\PolicyAdmin\PolicyAdmin();
        $auth = new \OPNsense\PolicyUser\Authenticator();
        $stock = $this->getUser($username);
        $admin = $mdl->getAdminByName($username);
        if ($admin !== null) {
            if ((string)$admin->type !== 'remote' || !self::stockUserActive($stock)) {
                return false;
            }
            if ((string)$admin->via !== '') {
                /* created by a wildcard: follows the wildcard (removed or disabled: no login) */
                $wild = $mdl->getNodeByReference('admins.admin.' . (string)$admin->via);
                $wildUser = $wild !== null ? $this->getUser((string)$wild->username) : null;
                if ($wild === null || (string)$wild->type !== 'wildcard' || !self::stockUserActive($wildUser)) {
                    return false;
                }
            }
            $result = $auth->authenticateInGroup($username, (string)$password, (string)$admin->remote_group);
            if ($result['ok']) {
                syslog(LOG_NOTICE, sprintf('policyadmin: remote administrator %s authenticated by %s', $username, $result['server']));
            }
            return $result['ok'];
        }
        if ($stock !== null) {
            /* a local account of that name exists: never shadowed by a remote server */
            return false;
        }
        foreach ($mdl->admins->admin->iterateItems() as $uuid => $wild) {
            if ((string)$wild->type !== 'wildcard' || !self::stockUserActive($this->getUser((string)$wild->username))) {
                continue;
            }
            $result = $auth->authenticateInGroup($username, (string)$password, (string)$wild->remote_group);
            if ($result['ok']) {
                if (!preg_match('/^[a-zA-Z0-9\.\-_]{1,32}$/', $username)) {
                    syslog(LOG_WARNING, sprintf('policyadmin: remote administrator name %s is not usable', $username));
                    return false;
                }
                $this->createFromWildcard($username, $uuid);
                syslog(LOG_NOTICE, sprintf('policyadmin: %s authenticated by %s as member of wildcard administrator %s',
                    $username, $result['server'], (string)$wild->username));
                return true;
            }
        }
        return false;
    }

    private function createFromWildcard(string $username, string $wildUuid): void
    {
        Config::getInstance()->lock();
        $mdl = new \OPNsense\PolicyAdmin\PolicyAdmin();
        $users = new User();
        $groups = new Group();
        $wild = $mdl->getNodeByReference('admins.admin.' . $wildUuid);
        if ($wild === null || $mdl->getAdminByName($username) !== null || $users->getUserByName($username) !== null) {
            Config::getInstance()->unlock();
            return;
        }
        $user = $users->user->Add();
        $user->scope = 'user';
        $user->name = $username;
        $user->password = $users->generatePasswordHash(base64_encode(random_bytes(48)));
        $user->descr = sprintf('remote administrator (via %s)', (string)$wild->username);
        $admin = $mdl->admins->admin->Add();
        $admin->username = $username;
        $admin->type = 'remote';
        $admin->profile = (string)$wild->profile;
        $admin->trusted_hosts = (string)$wild->trusted_hosts;
        $admin->remote_group = (string)$wild->remote_group;
        $admin->via = $wildUuid;
        $admin->shell = '0';
        \OPNsense\PolicyAdmin\Sync::profilePrivileges($mdl);
        $changed = \OPNsense\PolicyAdmin\Sync::apply($mdl, $users, $groups);
        $mdl->serializeToConfig(false, true);
        $users->serializeToConfig(false, true);
        $groups->serializeToConfig(false, true);
        Config::getInstance()->save();
        \OPNsense\PolicyAdmin\Access::reset();
        \OPNsense\PolicyAdmin\Sync::reloadBackend(array_merge($changed, [$username]));
    }
}
