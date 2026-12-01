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

namespace OPNsense\PolicyAdmin\Api;

use OPNsense\Auth\Group;
use OPNsense\Auth\User;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Config;
use OPNsense\PolicyAdmin\Access;
use OPNsense\PolicyAdmin\Areas;
use OPNsense\PolicyAdmin\PolicyAdmin;
use OPNsense\PolicyAdmin\Sync;

/**
 * System > Admin Profiles: None / Read / Read-Write per area (Areas::AREAS) and the SSH / console shell.
 * super_admin can not be changed, built-in profiles can not be renamed or deleted, a profile in use can not be
 * deleted. Saving recomputes the stock privileges of the profile and applies them to its administrators.
 *
 *   search          GET   list rows (with the number of administrators per profile)
 *   get/<uuid>      GET   editor record (without uuid: defaults, all Read-Write like the reference) + areas
 *   add, set/<uuid> POST  {profile: {name, comments, <area>: none|read|rw, shell}}
 *   del/<uuid>      POST
 */
class ProfilesController extends ApiControllerBase
{
    private const LEVELS = ['none', 'read', 'rw'];

    private function callerIsSuper(): bool
    {
        $user = $this->getUserName();
        if ($user === 'root') {
            return true;
        }
        $rec = Access::record($user);
        return $rec !== null ? $rec['super'] : (new ACL())->hasPrivilege($user, 'page-all');
    }

    private function requireSuper(): void
    {
        $this->throwReadOnly();
        if (!$this->callerIsSuper()) {
            throw new UserException(
                gettext('Only super_admin administrators can change administrators and admin profiles.'),
                gettext('Admin Profiles')
            );
        }
    }

    private static function refs(PolicyAdmin $mdl): array
    {
        $refs = [];
        foreach ($mdl->admins->admin->iterateItems() as $admin) {
            $refs[(string)$admin->profile][] = (string)$admin->username;
        }
        return $refs;
    }

    private static function record($p): array
    {
        $levels = [];
        foreach (array_keys(Areas::AREAS) as $area) {
            $levels[$area] = (string)$p->$area;
        }
        return array_merge([
            'name' => (string)$p->name,
            'comments' => (string)$p->comments,
            'builtin' => (string)$p->builtin === '1' ? '1' : '0',
            'shell' => (string)$p->shell === '1' ? '1' : '0',
            'super' => (string)$p->name === Access::SUPER ? '1' : '0',
        ], $levels);
    }

    public function searchAction()
    {
        $mdl = new PolicyAdmin();
        $refs = self::refs($mdl);
        $rows = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $p) {
            $rows[] = array_merge(['uuid' => $uuid, 'refs' => $refs[$uuid] ?? []], self::record($p));
        }
        usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        $areas = [];
        foreach (Areas::AREAS as $id => [$label]) {
            $areas[] = ['id' => $id, 'label' => gettext($label)];
        }
        return ['rows' => $rows, 'total' => count($rows), 'areas' => $areas, 'super' => $this->callerIsSuper()];
    }

    public function getAction($uuid = null)
    {
        $mdl = new PolicyAdmin();
        $describe = Areas::describe();
        $areas = [];
        foreach (Areas::AREAS as $id => [$label]) {
            $areas[] = ['id' => $id, 'label' => gettext($label), 'privileges' => array_map(fn($p) => $p[1], $describe[$id])];
        }
        $meta = ['areas' => $areas, 'super' => $this->callerIsSuper()];
        if ($uuid === null) {
            $record = ['name' => '', 'comments' => '', 'builtin' => '0', 'shell' => '0', 'super' => '0'];
            foreach (array_keys(Areas::AREAS) as $area) {
                $record[$area] = 'rw';
            }
            return ['profile' => $record, 'meta' => $meta];
        }
        $p = $mdl->getNodeByReference('profiles.profile.' . $uuid);
        if ($p === null) {
            return ['result' => 'failed', 'message' => gettext('The admin profile does not exist (anymore).')];
        }
        $refs = self::refs($mdl);
        return ['profile' => array_merge(self::record($p), ['refs' => $refs[$uuid] ?? []]), 'meta' => $meta];
    }

    public function addAction()
    {
        return $this->save(null);
    }

    public function setAction($uuid = null)
    {
        return empty($uuid) ? ['result' => 'failed'] : $this->save($uuid);
    }

    private function save(?string $uuid): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        $data = $this->request->getPost('profile');
        if (!is_array($data)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyAdmin();
        if ($uuid === null) {
            $p = $mdl->profiles->profile->Add();
        } else {
            $p = $mdl->getNodeByReference('profiles.profile.' . $uuid);
            if ($p === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'message' => gettext('The admin profile does not exist (anymore).')];
            }
            if ((string)$p->name === Access::SUPER) {
                Config::getInstance()->unlock();
                throw new UserException(gettext('The super_admin profile can not be changed.'), gettext('Admin Profiles'));
            }
        }
        $errors = [];
        $name = trim((string)($data['name'] ?? ''));
        if ((string)$p->builtin === '1' && $name !== (string)$p->name) {
            $errors['profile.name'] = gettext('A built-in profile can not be renamed.');
        } else {
            $p->name = $name;
        }
        $p->comments = trim((string)($data['comments'] ?? ''));
        foreach (array_keys(Areas::AREAS) as $area) {
            $level = (string)($data[$area] ?? 'none');
            if (!in_array($level, self::LEVELS)) {
                $errors['profile.' . $area] = gettext('Select None, Read or Read/Write.');
            } else {
                $p->$area = $level;
            }
        }
        $p->shell = ($data['shell'] ?? '0') === '1' ? '1' : '0';
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $p->__reference . '.')) {
                $errors['profile.' . substr($field, strlen($p->__reference) + 1)] ??= $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        Sync::profileNodePrivileges($p);
        $users = new User();
        $groups = new Group();
        $changed = Sync::apply($mdl, $users, $groups);
        $mdl->serializeToConfig(false, true);
        $users->serializeToConfig(false, true);
        $groups->serializeToConfig(false, true);
        Config::getInstance()->save();
        Access::reset();
        $this->getLogger('audit')->notice(sprintf(
            'admin profile "%s" %s by %s',
            $name,
            $uuid === null ? 'created' : 'changed',
            $this->getUserName()
        ));
        Sync::reloadBackend($changed);
        return ['result' => 'saved', 'uuid' => $p->getAttributes()['uuid']];
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        Config::getInstance()->lock();
        $mdl = new PolicyAdmin();
        $p = $mdl->getNodeByReference('profiles.profile.' . $uuid);
        if ($p === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $refs = self::refs($mdl)[$uuid] ?? [];
        if ((string)$p->builtin === '1' || !empty($refs)) {
            Config::getInstance()->unlock();
            throw new UserException(
                (string)$p->builtin === '1' ? gettext('A built-in profile can not be deleted.') :
                    sprintf(gettext('The profile is used by: %s'), implode(', ', $refs)),
                gettext('Admin Profiles')
            );
        }
        $name = (string)$p->name;
        $mdl->profiles->profile->del($uuid);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('admin profile "%s" deleted by %s', $name, $this->getUserName()));
        return ['result' => 'deleted'];
    }
}
