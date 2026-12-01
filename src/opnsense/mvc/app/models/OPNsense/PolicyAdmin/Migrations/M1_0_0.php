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

namespace OPNsense\PolicyAdmin\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\PolicyAdmin\Access;
use OPNsense\PolicyAdmin\PolicyAdmin;
use OPNsense\PolicyAdmin\Sync;

/**
 * Built-in admin profiles (super_admin, prof_admin, read_only) and the existing full administrators: root and
 * every user with page-all (the stock "admins" group or an own page-all privilege) become super_admin
 * administrators. Their shell stays as it is (shell flag = the user has a login shell, root always).
 * Other users stay firewall users with their stock privileges. Stock users / groups are only changed by
 * "configctl policyadmin sync" (scripts/policyadmin/sync.php), which applies the profiles.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof PolicyAdmin)) {
            return;
        }
        foreach (PolicyAdmin::BUILTIN as $name => [$comment, $level, $shell]) {
            if ($model->getProfileByName($name) !== null) {
                continue;
            }
            $node = $model->profiles->profile->Add();
            $node->name = $name;
            $node->comments = $comment;
            $node->builtin = '1';
            $node->shell = $shell;
            foreach (array_keys(\OPNsense\PolicyAdmin\Areas::AREAS) as $area) {
                $node->$area = $level;
            }
        }
        $super = $model->getProfileByName(Access::SUPER);
        $superUuid = $super->getAttributes()['uuid'];

        $cnf = Config::getInstance()->object();
        $adminUids = [];
        foreach ($cnf->system->group as $group) {
            if (in_array('page-all', explode(',', (string)$group->priv))) {
                $adminUids = array_merge($adminUids, explode(',', (string)$group->member));
            }
        }
        foreach ($cnf->system->user as $user) {
            $name = (string)$user->name;
            $full = $name === 'root' || in_array((string)$user->uid, $adminUids) ||
                in_array('page-all', explode(',', (string)$user->priv));
            if (!$full || $model->getAdminByName($name) !== null) {
                continue;
            }
            $admin = $model->admins->admin->Add();
            $admin->username = $name;
            $admin->profile = $superUuid;
            $admin->shell = ($name === 'root' || (string)$user->shell !== '') ? '1' : '0';
        }
        Sync::profilePrivileges($model);
    }
}
