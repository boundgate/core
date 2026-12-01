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

namespace OPNsense\PolicyUser\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Config;
use OPNsense\PolicyUser\PolicyUser;

/**
 * User & Authentication > Guest Management: temporary accounts of guest groups (User Groups, type Guest).
 * Generated names / passwords follow the group's settings; the passwords are shown once (answer of add), the
 * configuration keeps their hash. Accounts expire guest_expire minutes after creation (expires_at).
 *
 *   groups               GET   guest groups [{value, label, settings}]
 *   search?group=<uuid>  GET   accounts of a guest group (all guest groups without group)
 *   add                  POST  {guest: {group, count, names (one per row), password, sponsor, company, email}}
 *                              => {result, accounts: [{name, password, expires_at}]}
 *   del/<uuid>           POST
 *   purge_expired        POST  delete the expired accounts
 */
class GuestsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['groups'];

    public static $ospWriteActions = ['purgeExpired'];

    private const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

    private static function random(int $len, string $alphabet = self::ALPHABET): string
    {
        $out = '';
        for ($i = 0; $i < $len; $i++) {
            $out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        }
        return $out;
    }

    public function groupsAction()
    {
        $rows = [];
        foreach ((new PolicyUser())->groups->group->iterateItems() as $uuid => $g) {
            if ((string)$g->type === 'guest') {
                $rows[] = ['value' => $uuid, 'label' => (string)$g->name, 'settings' => [
                    'user_id' => (string)$g->guest_user_id, 'password' => (string)$g->guest_password,
                    'expire' => (int)(string)$g->guest_expire, 'sponsor' => (string)$g->guest_sponsor,
                    'max' => (int)(string)$g->guest_max, 'prefix' => (string)$g->guest_prefix,
                ]];
            }
        }
        return ['rows' => $rows];
    }

    public function getAction()
    {
        return ['guest' => ['group' => (string)$this->request->get('group', null, ''), 'count' => '1', 'names' => '',
            'password' => '', 'sponsor' => '', 'company' => '', 'email' => '', 'comments' => '']];
    }

    public function searchAction()
    {
        $group = (string)$this->request->get('group', null, '');
        $mdl = new PolicyUser();
        $names = [];
        foreach ($mdl->groups->group->iterateItems() as $uuid => $g) {
            $names[$uuid] = (string)$g->name;
        }
        $rows = [];
        foreach ($mdl->users->user->iterateItems() as $uuid => $u) {
            $gid = (string)$u->guest_group;
            if ($gid === '' || ($group !== '' && $gid !== $group)) {
                continue;
            }
            $at = (int)(string)$u->expires_at;
            $rows[] = ['uuid' => $uuid, 'name' => (string)$u->name, 'group' => $names[$gid] ?? '?', 'email' => (string)$u->email,
                'sponsor' => (string)$u->sponsor, 'company' => (string)$u->company, 'created' => (int)(string)$u->created,
                'expires_at' => $at, 'expired' => $at > 0 && $at <= time() ? '1' : '0', 'enabled' => (string)$u->enabled,
                'comments' => (string)$u->comments];
        }
        usort($rows, fn($a, $b) => $b['created'] <=> $a['created']);
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    public function addAction()
    {
        $data = $this->request->getPost('guest');
        if (!$this->request->isPost() || !is_array($data)) {
            return ['result' => 'failed'];
        }
        $val = fn($key) => is_string($data[$key] ?? null) ? trim($data[$key]) : '';
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $group = $mdl->getNodeByReference('groups.group.' . $val('group'));
        $errors = [];
        if ($group === null || (string)$group->type !== 'guest') {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => ['guest.group' => gettext('Select a guest group.')]];
        }
        $gid = $val('group');
        $mode = (string)$group->guest_user_id;
        $names = array_values(array_filter(array_map('trim', preg_split('/[\r\n,]+/', $val('names'))), 'strlen'));
        $count = $mode === 'auto' ? (int)$val('count') : count($names);
        if ($count < 1 || $count > 500) {
            $errors[$mode === 'auto' ? 'guest.count' : 'guest.names'] = $mode === 'auto'
                ? gettext('Create between 1 and 500 accounts.') : gettext('Enter at least one name (at most 500).');
        }
        $existing = 0;
        foreach ($mdl->users->user->iterateItems() as $u) {
            if ((string)$u->guest_group === $gid) {
                $existing++;
            }
        }
        $max = (int)(string)$group->guest_max;
        if ($max > 0 && $existing + $count > $max) {
            $errors['guest.count'] = sprintf(gettext('The group allows %d accounts, %d exist.'), $max, $existing);
        }
        if ((string)$group->guest_sponsor === 'mandatory' && $val('sponsor') === '') {
            $errors['guest.sponsor'] = gettext('A sponsor is required.');
        }
        $password = is_string($data['password'] ?? null) ? $data['password'] : '';
        if ((string)$group->guest_password === 'specify' && strlen($password) < 4) {
            $errors['guest.password'] = gettext('Enter a password of at least 4 characters.');
        }
        foreach ($names as $n) {
            if ($mode === 'email' && !filter_var($n, FILTER_VALIDATE_EMAIL)) {
                $errors['guest.names'] = sprintf(gettext('Not an e-mail address: %s'), $n);
            } elseif (!preg_match('/^[a-zA-Z0-9._@-]{1,64}$/', $n)) {
                $errors['guest.names'] = sprintf(gettext('Invalid name: %s'), $n);
            } elseif ($mdl->getUserByName($n) !== null) {
                $errors['guest.names'] = sprintf(gettext('A user named %s exists.'), $n);
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        $now = time();
        $expires = $now + 60 * max(5, (int)(string)$group->guest_expire);
        $accounts = [];
        for ($i = 0; $i < $count; $i++) {
            if ($mode === 'auto') {
                do {
                    $name = (string)$group->guest_prefix . '-' . self::random(4);
                } while ($mdl->getUserByName($name) !== null);
            } else {
                $name = $names[$i];
            }
            $pw = (string)$group->guest_password === 'specify' ? $password : self::random(8, self::ALPHABET . 'ABCDEFGHJKLMNPQRSTUVWXYZ');
            $u = $mdl->users->user->Add();
            $u->name = $name;
            $u->type = 'local';
            $u->password = password_hash($pw, PASSWORD_ARGON2ID);
            $u->enabled = '1';
            $u->guest_group = $gid;
            $u->expires_at = (string)$expires;
            $u->created = (string)$now;
            $u->sponsor = substr($val('sponsor'), 0, 64);
            $u->company = substr($val('company'), 0, 64);
            $u->email = $mode === 'email' ? $name : $val('email');
            $u->comments = substr($val('comments'), 0, 255);
            $accounts[] = ['name' => $name, 'password' => $pw, 'expires_at' => $expires];
        }
        foreach ($mdl->performValidation() as $msg) {
            $errors['guest.' . basename(str_replace('.', '/', $msg->getField()))] ??= $msg->getMessage();
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('%d guest account(s) created in "%s" by %s: %s', count($accounts),
            (string)$group->name, $this->getUserName(), implode(', ', array_column($accounts, 'name'))));
        return ['result' => 'saved', 'accounts' => $accounts, 'group' => (string)$group->name];
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $u = $mdl->getNodeByReference('users.user.' . $uuid);
        if ($u === null || (string)$u->guest_group === '') {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $name = (string)$u->name;
        $mdl->users->user->del($uuid);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('guest account "%s" deleted by %s', $name, $this->getUserName()));
        return ['result' => 'deleted'];
    }

    public function purgeExpiredAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $gone = [];
        foreach (iterator_to_array($mdl->users->user->iterateItems()) as $uuid => $u) {
            $at = (int)(string)$u->expires_at;
            if ((string)$u->guest_group !== '' && $at > 0 && $at <= time()) {
                $gone[] = (string)$u->name;
                $mdl->users->user->del($uuid);
            }
        }
        if (!empty($gone)) {
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            $this->getLogger('audit')->notice(sprintf('expired guest accounts deleted by %s: %s', $this->getUserName(), implode(', ', $gone)));
        } else {
            Config::getInstance()->unlock();
        }
        return ['result' => 'deleted', 'count' => count($gone)];
    }
}
