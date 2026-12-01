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
use OPNsense\PolicyUser\Directory;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\PolicyUser\RadiusSeen;
use OPNsense\PolicyUser\Servers;

/**
 * User & Authentication > User Groups. Types: Firewall (members: users of User Definition, remote servers with
 * optional directory group names) and Guest (accounts of Guest Management). Groups are referenced by name (web
 * filter Authenticate / override): a referenced group can not be renamed or deleted.
 *
 *   search            GET   rows
 *   get[/<uuid>]      GET   {group: {...}, meta: {users, servers}}
 *   add, set/<uuid>   POST  {group: {...}}
 *   del/<uuid>        POST  (guest accounts of a guest group go with it)
 *   member_options    GET   picker rows of the users
 *   directory_groups  GET   ?server=<name>&q=<part of cn>&base=<dn>: group objects of an LDAP server (read only, the
 *                           server's own bind; at most Directory::LIMIT rows, truncated: refine the search)
 *   directory_tree    GET   ?server=<name>: containers below the base DN of an LDAP server
 *   radius_seen       GET   ?server=<name>: Class values seen in Access-Accepts of a RADIUS server (suggestions)
 */
class GroupsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['memberOptions', 'directoryGroups', 'directoryTree', 'radiusSeen'];

    private const FIELDS = ['name', 'type', 'comments', 'vpn_eap', 'guest_user_id', 'guest_password', 'guest_expire', 'guest_prefix',
        'guest_sponsor', 'guest_max'];

    private static function refs(): array
    {
        return class_exists('OPNsense\\Policy\\References') ? \OPNsense\Policy\References::rowsByKey('usergroup') : [];
    }

    public function searchAction()
    {
        $mdl = new PolicyUser();
        $names = [];
        $guests = [];
        foreach ($mdl->users->user->iterateItems() as $uuid => $user) {
            $names[$uuid] = (string)$user->name;
            if ((string)$user->guest_group !== '') {
                $guests[(string)$user->guest_group] = ($guests[(string)$user->guest_group] ?? 0) + 1;
            }
        }
        $refs = self::refs();
        $rows = [];
        foreach ($mdl->groups->group->iterateItems() as $uuid => $group) {
            $members = [];
            foreach (array_filter(explode(',', (string)$group->members)) as $m) {
                if (isset($names[$m])) {
                    $members[] = $names[$m];
                }
            }
            $remote = [];
            foreach (PolicyUser::parseRemote((string)$group->remote) as [$server, $name]) {
                $remote[] = ['server' => $server, 'group' => $name];
            }
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$group->name,
                'type' => (string)$group->type,
                'members' => $members,
                'remote' => $remote,
                'guests' => $guests[$uuid] ?? 0,
                'comments' => (string)$group->comments,
                'refs' => $refs[(string)$group->name] ?? [],
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    private function meta(PolicyUser $mdl): array
    {
        $servers = [];
        foreach (Servers::all() as $name => $props) {
            $servers[] = ['value' => $name, 'label' => $name, 'type' => $props['type']];
        }
        return ['servers' => $servers];
    }

    public function memberOptionsAction()
    {
        $rows = [];
        foreach ((new PolicyUser())->users->user->iterateItems() as $uuid => $user) {
            if ((string)$user->guest_group !== '') {
                continue;
            }
            $type = (string)$user->type;
            $rows[] = [
                'value' => $uuid,
                'label' => (string)$user->name,
                'type' => $type,
                'description' => $type === 'local' ? gettext('Local') : strtoupper($type) . ': ' . (string)$user->server,
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['label'], $b['label']));
        return ['rows' => $rows];
    }

    /** server properties by name, of the expected kind, or null */
    private function serverParam(string $type): ?array
    {
        $props = Servers::all()[(string)$this->request->get('server', null, '')] ?? null;
        return $props !== null && ($props['type'] ?? '') === $type ? $props : null;
    }

    public function directoryGroupsAction()
    {
        $props = $this->serverParam('ldap');
        if ($props === null) {
            return ['status' => 'failed', 'message' => gettext('Select an LDAP server.'), 'rows' => []];
        }
        $term = mb_substr(trim((string)$this->request->get('q', null, '')), 0, 128);
        $base = mb_substr(trim((string)$this->request->get('base', null, '')), 0, 1024);
        return Directory::groups($props, $term, $base);
    }

    public function directoryTreeAction()
    {
        $props = $this->serverParam('ldap');
        if ($props === null) {
            return ['status' => 'failed', 'message' => gettext('Select an LDAP server.'), 'rows' => []];
        }
        return Directory::containers($props);
    }

    public function radiusSeenAction()
    {
        $props = $this->serverParam('radius');
        if ($props === null) {
            return ['status' => 'failed', 'message' => gettext('Select a RADIUS server.'), 'rows' => []];
        }
        return ['status' => 'ok', 'rows' => RadiusSeen::values($props['name'])];
    }

    public function getAction($uuid = null)
    {
        $mdl = new PolicyUser();
        if ($uuid === null) {
            $node = $mdl->groups->group->Add();
            $rec = [];
            foreach (self::FIELDS as $f) {
                $rec[$f] = (string)$node->$f;
            }
            return ['group' => $rec + ['members' => [], 'remote' => []], 'meta' => $this->meta($mdl)];
        }
        $group = $mdl->getNodeByReference('groups.group.' . $uuid);
        if ($group === null) {
            return ['result' => 'failed', 'message' => gettext('The user group does not exist (anymore).')];
        }
        $rec = [];
        foreach (self::FIELDS as $f) {
            $rec[$f] = (string)$group->$f;
        }
        $rec['members'] = array_values(array_filter(explode(',', (string)$group->members)));
        $rec['remote'] = array_map(fn($r) => $r[0] . ($r[1] !== '' ? '|' . $r[1] : ''), PolicyUser::parseRemote((string)$group->remote));
        $rec['ref'] = count(self::refs()[(string)$group->name] ?? []);
        $rec['eap_missing'] = $this->eapMissing($mdl, $uuid);
        return ['group' => $rec, 'meta' => $this->meta($mdl)];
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
        $data = $this->request->getPost('group');
        if (!$this->request->isPost() || !is_array($data)) {
            return ['result' => 'failed'];
        }
        $val = fn($key) => is_string($data[$key] ?? null) ? trim($data[$key]) : '';
        $list = function ($key) use ($data) {
            $v = $data[$key] ?? [];
            if (is_string($v)) {
                $v = preg_split('/[\r\n,]+/', $v);
            }
            return array_values(array_filter(array_map('trim', is_array($v) ? $v : []), fn($x) => $x !== ''));
        };
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $errors = [];
        if ($uuid === null) {
            $group = $mdl->groups->group->Add();
        } else {
            $group = $mdl->getNodeByReference('groups.group.' . $uuid);
            if ($group === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'message' => gettext('The user group does not exist (anymore).')];
            }
        }
        $oldName = (string)$group->name;
        $oldType = (string)$group->type;
        foreach (self::FIELDS as $f) {
            if (array_key_exists($f, $data)) {
                $group->$f = $val($f);
            }
        }
        if ((string)$group->type === 'guest') {
            $group->members = '';
            $group->remote = '';
        } else {
            $group->members = implode(',', $list('members'));
            /* remote entries arrive one per row as "server|group" or "server" */
            $remote = $data['remote'] ?? [];
            $remote = is_array($remote) ? $remote : preg_split('/\r?\n/', (string)$remote);
            $group->remote = implode("\n", array_values(array_filter(array_map(
                fn($x) => is_string($x) ? trim($x) : '',
                $remote
            ), 'strlen')));
        }
        if ($uuid !== null && $oldName !== (string)$group->name && !empty(self::refs()[$oldName] ?? [])) {
            $errors['group.name'] = sprintf(gettext('%s is referenced by name (see Ref.): remove the references before renaming.'), $oldName);
        }
        if ($uuid !== null && $oldType === 'guest' && (string)$group->type !== 'guest') {
            foreach ($mdl->users->user->iterateItems() as $user) {
                if ((string)$user->guest_group === $uuid) {
                    $errors['group.type'] = gettext('The group has guest accounts: delete them in Guest Management first.');
                    break;
                }
            }
        }
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $group->__reference . '.')) {
                $errors['group.' . substr($field, strlen($group->__reference) + 1)] ??= $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        /* IPsec EAP: NT hashes are kept only for members of a group allowing it */
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            \OPNsense\PolicyVpn\Dialup::pruneNtHashes($mdl);
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            \OPNsense\PolicyVpn\Dialup::reloadCredentials();
        }
        $this->getLogger('audit')->notice(sprintf('user group "%s" %s by %s', (string)$group->name,
            $uuid === null ? 'created' : 'changed', $this->getUserName()));
        $saved = $group->getAttributes()['uuid'];
        return ['result' => 'saved', 'uuid' => $saved, 'eap_missing' => $this->eapMissing($mdl, $saved)];
    }

    /**
     * IPsec IKEv2 EAP: local members of the group (when it allows EAP) without the password hash EAP needs
     * @return array list of ['uuid', 'name']
     */
    private function eapMissing(PolicyUser $mdl, string $uuid): array
    {
        if (!class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            return [];
        }
        $result = [];
        foreach (\OPNsense\PolicyVpn\Dialup::eapMissing($mdl, $uuid) as $user => $name) {
            $result[] = ['uuid' => $user, 'name' => $name];
        }
        return $result;
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        $mdl = new PolicyUser();
        $group = $mdl->getNodeByReference('groups.group.' . $uuid);
        if ($group === null) {
            return ['result' => 'not found'];
        }
        $name = (string)$group->name;
        if (class_exists('OPNsense\\Policy\\References')) {
            \OPNsense\Policy\References::throwInUse('usergroup', $name, gettext('User Groups'),
                gettext('The user group %1$s is used by: %2$s. Remove it there first.'));
        }
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $removed = 0;
        foreach (iterator_to_array($mdl->users->user->iterateItems()) as $u => $user) {
            if ((string)$user->guest_group === $uuid) {
                $mdl->users->user->del($u);
                $removed++;
            }
        }
        $mdl->groups->group->del($uuid);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('user group "%s" deleted by %s%s', $name, $this->getUserName(),
            $removed ? sprintf(' with %d guest accounts', $removed) : ''));
        return ['result' => 'deleted'];
    }
}
