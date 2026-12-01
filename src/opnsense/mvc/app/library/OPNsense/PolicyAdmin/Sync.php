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

use OPNsense\Auth\Group;
use OPNsense\Auth\User;
use OPNsense\Core\Backend;
use OPNsense\PolicyAdmin\PolicyAdmin;

/**
 * Writes administrators and admin profiles into the stock user database (the engine stays stock):
 *
 *   super_admin       member of the stock group "admins" (page-all), no own privileges
 *   other profiles    not in "admins"; user privileges = the profile's stock privileges (Areas::derive),
 *                     plus "user-config-readonly" when no area is Read-Write
 *   shell (profile)   stock login shell (/bin/csh unless one is set); super_admin is in wheel (stock), other
 *                     profiles join the stock group "shelladmins" which sshd allows next to wheel
 *                     (sshd_config.d/ospolicy-admins.conf, scripts/policyadmin/sync.php)
 *
 * root is never changed here. Callers serialize the models and save the configuration, then call
 * reloadBackend() with the changed user names.
 */
class Sync
{
    public const ADMIN_GROUP = 'admins';
    public const SHELL_GROUP = 'shelladmins';
    public const DEFAULT_SHELL = '/bin/csh';

    /** recompute the derived privileges of every profile */
    public static function profilePrivileges(PolicyAdmin $mdl): void
    {
        foreach ($mdl->profiles->profile->iterateItems() as $profile) {
            self::profileNodePrivileges($profile);
        }
    }

    public static function profileNodePrivileges($profile): void
    {
        if ((string)$profile->name === Access::SUPER) {
            $profile->privs_rw = '';
            $profile->privs_read = '';
            return;
        }
        $levels = [];
        foreach (array_keys(Areas::AREAS) as $area) {
            $levels[$area] = (string)$profile->$area;
        }
        $privs = Areas::derive($levels);
        $profile->privs_rw = implode(',', $privs['rw']);
        $profile->privs_read = implode(',', $privs['read']);
    }

    /** SSH / console shell: the profile permits it and the administrator has it */
    public static function shellOf($profile, $admin): bool
    {
        /* REST API administrators never get a shell */
        return (string)$profile->shell === '1' && (string)$admin->shell !== '0' && !in_array((string)$admin->type, ['api', 'remote', 'wildcard'], true);
    }

    /** @return bool profile grants Read-Write on no area */
    private static function readOnlyProfile($profile): bool
    {
        foreach (array_keys(Areas::AREAS) as $area) {
            if ((string)$profile->$area === 'rw') {
                return false;
            }
        }
        return true;
    }

    private static function groupNode(Group $groups, string $name, bool $create)
    {
        foreach ($groups->group->iterateItems() as $group) {
            if ((string)$group->name === $name) {
                return $group;
            }
        }
        if (!$create) {
            return null;
        }
        $group = $groups->group->Add();
        $group->name = $name;
        $group->description = 'Administrators with SSH / console shell (managed by System: Administrators)';
        return $group;
    }

    private static function setMember($group, string $uid, bool $member): bool
    {
        if ($group === null) {
            return false;
        }
        $members = array_values(array_filter(explode(',', (string)$group->member), fn($m) => $m !== ''));
        $has = in_array($uid, $members);
        if ($has === $member) {
            return false;
        }
        $members = $member ? array_merge($members, [$uid]) : array_values(array_diff($members, [$uid]));
        $group->member = implode(',', $members);
        return true;
    }

    /**
     * apply the profiles to the stock users of all administrators
     * @param array|null $why filled with user name => what differed (privileges, shell, group "admins", group
     *                        "shelladmins"), used by drift()
     * @return array user names whose stock record or group membership changed
     */
    public static function apply(PolicyAdmin $mdl, User $users, Group $groups, ?array &$why = null): array
    {
        $why = [];
        $profiles = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $profile) {
            $profiles[$uuid] = $profile;
        }
        $admins = [];
        foreach ($mdl->admins->admin->iterateItems() as $admin) {
            $admins[(string)$admin->username] = $admin;
        }
        $adminGroup = self::groupNode($groups, self::ADMIN_GROUP, false);
        $needShellGroup = false;
        foreach ($admins as $admin) {
            $p = $profiles[(string)$admin->profile] ?? null;
            if ($p !== null && self::shellOf($p, $admin) && (string)$p->name !== Access::SUPER) {
                $needShellGroup = true;
            }
        }
        $shellGroup = self::groupNode($groups, self::SHELL_GROUP, $needShellGroup);

        $changed = [];
        foreach ($users->user->iterateItems() as $user) {
            $name = (string)$user->name;
            if ($name === 'root' || !isset($admins[$name])) {
                continue;
            }
            $profile = $profiles[(string)$admins[$name]->profile] ?? null;
            $uid = (string)$user->uid;
            $super = $profile !== null && (string)$profile->name === Access::SUPER;
            $shell = $profile !== null && self::shellOf($profile, $admins[$name]);
            $did = false;

            $privs = '';
            if (!$super && $profile !== null) {
                $list = array_merge(
                    array_filter(explode(',', (string)$profile->privs_rw)),
                    array_filter(explode(',', (string)$profile->privs_read))
                );
                if (self::readOnlyProfile($profile)) {
                    $list[] = 'user-config-readonly';
                }
                $privs = implode(',', array_unique($list));
            }
            $reasons = [];
            if ((string)$user->priv !== $privs) {
                $user->priv = $privs;
                $reasons[] = gettext('privileges');
            }
            $wantShell = $shell ? ((string)$user->shell !== '' ? (string)$user->shell : self::DEFAULT_SHELL) : '';
            if ((string)$user->shell !== $wantShell) {
                $user->shell = $wantShell;
                $reasons[] = gettext('login shell');
            }
            if (self::setMember($adminGroup, $uid, $super)) {
                $reasons[] = sprintf(gettext('membership of group "%s"'), self::ADMIN_GROUP);
            }
            if (self::setMember($shellGroup, $uid, !$super && $shell)) {
                $reasons[] = sprintf(gettext('membership of group "%s"'), self::SHELL_GROUP);
            }
            if (!empty($reasons)) {
                $changed[] = $name;
                $why[$name] = $reasons;
            }
        }
        return $changed;
    }

    /**
     * Differences between the stock users / groups and System > Administrators / Admin Profiles, made on the stock
     * System > Access pages (kept in To Sort while Access::RETIRE_STOCK_ACCESS is off) or by plugins. Reads only.
     *
     *   fix true    what apply() rewrites: profile privileges out of date, user privileges, login shell,
     *               membership of "admins" / "shelladmins"; fixed by "Re-sync" (configctl policyadmin sync) or
     *               by the next save on System > Administrators / Admin Profiles
     *   fix false   needs a decision: administrator record without stock user (deleted or renamed there),
     *               administrator in another stock group that grants privileges (adds to the profile), stock
     *               user with privileges but no administrator record (no profile, trusted hosts or shell rules)
     *
     * @return array list of ['user' => name|'', 'text' => message, 'fix' => bool]
     */
    public static function drift(): array
    {
        $mdl = new PolicyAdmin();
        $users = new User();
        $groups = new Group();
        $notes = [];

        $stale = [];
        foreach ($mdl->profiles->profile->iterateItems() as $profile) {
            $before = (string)$profile->privs_rw . '|' . (string)$profile->privs_read;
            self::profileNodePrivileges($profile);
            if ($before !== (string)$profile->privs_rw . '|' . (string)$profile->privs_read) {
                $stale[] = (string)$profile->name;
            }
        }
        if (!empty($stale)) {
            $notes[] = ['user' => '', 'fix' => true, 'text' => sprintf(
                gettext('Admin profile privileges are out of date (pages were added or removed): %s.'),
                implode(', ', $stale)
            )];
        }

        $why = [];
        self::apply($mdl, $users, $groups, $why);
        foreach ($why as $name => $reasons) {
            $notes[] = ['user' => $name, 'fix' => true, 'text' => sprintf(
                gettext('%s: %s differ from the admin profile (changed on the legacy System: Access pages).'),
                $name,
                implode(', ', $reasons)
            )];
        }

        $admins = [];
        foreach ($mdl->admins->admin->iterateItems() as $admin) {
            $admins[(string)$admin->username] = true;
        }
        $byUid = [];
        foreach ($users->user->iterateItems() as $user) {
            $byUid[(string)$user->uid] = $user;
        }
        foreach (array_keys($admins) as $name) {
            if ($name !== 'root' && $users->getUserByName($name) === null) {
                $notes[] = ['user' => $name, 'fix' => false, 'text' => sprintf(
                    gettext('%s: the system user account is gone (deleted or renamed on System: Access: Users); delete or recreate the administrator.'),
                    $name
                )];
            }
        }

        /* privileges that reach a user outside its own record: stock groups other than "admins" */
        $viaGroups = [];
        $privGroup = [];
        foreach ($groups->group->iterateItems() as $group) {
            $gname = (string)$group->name;
            $privileged = trim((string)$group->priv) !== '';
            foreach (array_filter(explode(',', (string)$group->member)) as $uid) {
                if (!isset($byUid[$uid])) {
                    continue;
                }
                $uname = (string)$byUid[$uid]->name;
                if ($gname === self::ADMIN_GROUP || $privileged) {
                    $privGroup[$uname] = true;
                }
                if ($privileged && $gname !== self::ADMIN_GROUP) {
                    $viaGroups[$uname][] = $gname;
                }
            }
        }
        foreach ($viaGroups as $uname => $gnames) {
            if ($uname !== 'root' && isset($admins[$uname])) {
                $notes[] = ['user' => $uname, 'fix' => false, 'text' => sprintf(
                    gettext('%s: member of system group %s, which grants privileges beyond the admin profile; remove the membership on System: Access: Users.'),
                    $uname,
                    implode(', ', array_map(fn($g) => '"' . $g . '"', $gnames))
                )];
            }
        }
        foreach ($users->user->iterateItems() as $user) {
            $uname = (string)$user->name;
            if ($uname === 'root' || isset($admins[$uname])) {
                continue;
            }
            if (trim((string)$user->priv) !== '' || isset($privGroup[$uname])) {
                $notes[] = ['user' => $uname, 'fix' => false, 'text' => sprintf(
                    gettext('%s: system user account with GUI privileges but no administrator record (no admin profile, trusted hosts or shell rules); add it here or remove its privileges on System: Access: Users.'),
                    $uname
                )];
            }
        }
        return $notes;
    }

    /**
     * stock user / group sync (unix accounts, authorized keys) and our sshd include, after the save
     * @param array $usernames changed (or deleted) users
     */
    public static function reloadBackend(array $usernames): void
    {
        $backend = new Backend();
        foreach (array_unique($usernames) as $name) {
            $backend->configdpRun('auth sync user', [$name]);
        }
        foreach ([self::ADMIN_GROUP, self::SHELL_GROUP] as $group) {
            $backend->configdpRun('auth sync group', [$group]);
        }
        $backend->configdRun('policyadmin sync');
    }
}
