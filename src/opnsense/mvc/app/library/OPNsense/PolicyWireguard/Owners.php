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

namespace OPNsense\PolicyWireguard;

use OPNsense\PolicyUser\Authenticator;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\PolicyUser\Servers;

/**
 * Owner of a WireGuard peer: a local user record, an LDAP / AD account (state and groups read from the directory by
 * the collector, wgidentity.py, into DIRECTORY) or a RADIUS account (name only: without a login nothing about it can
 * be known; groups only through a user record of that name or a group listing the whole server).
 */
class Owners
{
    const DIRECTORY = '/var/db/ospolicy_wireguard/directory.json';
    const SEARCH_LIMIT = 20;

    /** @return array ['source' => local|ldap|radius, 'name', 'server', 'uuid' (local record), 'label'] */
    public static function of($peer, ?array $users = null): array
    {
        $source = (string)$peer->user_source ?: 'local';
        if ($source === 'local') {
            $uuid = (string)$peer->user;
            if ($uuid === '') {
                return ['source' => 'local', 'name' => '', 'server' => '', 'uuid' => '', 'label' => ''];
            }
            $users = $users ?? self::localUsers();
            $name = $users[$uuid] ?? null;
            return ['source' => 'local', 'name' => $name ?? '', 'server' => '', 'uuid' => $uuid,
                'label' => $name ?? gettext('(deleted user)')];
        }
        $name = (string)$peer->user_name;
        $server = (string)$peer->user_server;
        return ['source' => $source, 'name' => $name, 'server' => $server, 'uuid' => '',
            'label' => $name !== '' ? $name . ' (' . $server . ')' : ''];
    }

    /** @return array uuid => name of the local user records */
    public static function localUsers(): array
    {
        $result = [];
        foreach ((new PolicyUser())->users->user->iterateItems() as $uuid => $user) {
            $result[$uuid] = (string)$user->name;
        }
        return $result;
    }

    /** @return array name => ['name', 'type'] LDAP and RADIUS authentication servers */
    public static function servers(): array
    {
        $result = [];
        foreach (Servers::all() as $name => $props) {
            if (in_array($props['type'] ?? '', ['ldap', 'radius'], true)) {
                $result[$name] = ['name' => $name, 'type' => $props['type'],
                    'ad' => ($props['ldap_preset'] ?? '') === 'ad'];
            }
        }
        return $result;
    }

    /** @return array collector state of the directory accounts: "server|name" (lower case) => entry */
    public static function directory(): array
    {
        $data = is_file(self::DIRECTORY) ? json_decode((string)file_get_contents(self::DIRECTORY), true) : null;
        return is_array($data) ? ($data['accounts'] ?? []) : [];
    }

    public static function key(string $server, string $name): string
    {
        return strtolower($server . '|' . $name);
    }

    /**
     * user record of a remote account (User Definition, type ldap / radius, same server and name), if any
     * @return string|null uuid
     */
    public static function remoteRecord(string $type, string $server, string $name): ?string
    {
        foreach ((new PolicyUser())->users->user->iterateItems() as $uuid => $user) {
            $remote = (string)$user->remote_name !== '' ? (string)$user->remote_name : (string)$user->name;
            if ((string)$user->type === $type && (string)$user->server === $server && strcasecmp($remote, $name) === 0) {
                return $uuid;
            }
        }
        return null;
    }

    /**
     * state of a peer owner
     * @param array $allowedGroups group names (empty: any user)
     * @param string $previous current suspension reason (kept while the directory can not be asked)
     * @return array [reason ('' = fine), groups, note]
     */
    public static function state(array $owner, array $allowedGroups, string $previous = ''): array
    {
        $auth = new Authenticator();
        if ($owner['source'] === 'local') {
            [$reason, , $groups] = Apply::userState($owner['uuid'], $allowedGroups);
            return [$reason, $groups, ''];
        }
        $record = self::remoteRecord($owner['source'], $owner['server'], $owner['name']);
        if ($record !== null) {
            $user = (new PolicyUser())->getNodeByReference('users.user.' . $record);
            if ($user !== null && (empty((string)$user->enabled) || Authenticator::expired($user))) {
                return [gettext('user record disabled or expired'), [], ''];
            }
        }
        if (!isset(self::servers()[$owner['server']])) {
            return [gettext('authentication server deleted'), [], ''];
        }
        if ($owner['source'] === 'radius') {
            /* no directory: nothing about the account is knowable without a login */
            $groups = $auth->groupsOf($record, $owner['server'], []);
            if (!empty($allowedGroups) && empty(array_intersect($allowedGroups, $groups))) {
                return [gettext('not in an allowed user group'), $groups, ''];
            }
            return ['', $groups, gettext('RADIUS: account state unknown (no login)')];
        }
        $entry = self::directory()[self::key($owner['server'], $owner['name'])] ?? null;
        if ($entry === null || empty($entry['checked'])) {
            /* not read yet: keep what it was */
            return [$previous, $auth->groupsOf($record, $owner['server'], []), gettext('directory not read yet')];
        }
        $groups = array_values(array_unique(array_merge($auth->groupsOf($record, $owner['server'], $entry['memberof'] ?? []),
            $entry['groups'] ?? [])));
        $note = !empty($entry['error']) ? sprintf(gettext('directory unreachable since %s, last known state kept'),
            date('Y-m-d H:i', (int)($entry['error_since'] ?? time()))) : '';
        if (empty($entry['found'])) {
            return [gettext('account not found in the directory'), [], $note];
        }
        if (!empty($entry['disabled'])) {
            return [gettext('account disabled in the directory'), [], $note];
        }
        if (!empty($allowedGroups) && empty(array_intersect($allowedGroups, $groups))) {
            return [gettext('not in an allowed user group'), $groups, $note];
        }
        return ['', $groups, $note];
    }

    /**
     * type-ahead search of accounts on an LDAP server with its bind account (sAMAccountName / uid / cn / displayName)
     * @return array ['rows' => [{name, display, dn, disabled}], 'error' => string]
     */
    public static function search(string $server, string $query): array
    {
        $props = Servers::all()[$server] ?? null;
        if ($props === null || ($props['type'] ?? '') !== 'ldap' || !function_exists('ldap_search')) {
            return ['rows' => [], 'error' => gettext('Not an LDAP server.')];
        }
        $query = trim($query);
        if (strlen($query) < 1 || strlen($query) > 64) {
            return ['rows' => [], 'error' => ''];
        }
        $conn = Servers::connector($props);
        $bindDn = $props['ldap_binddn'] ?? '';
        if (!$conn->connect($conn->bindUrl(), $bindDn !== '' ? $bindDn : null, $bindDn !== '' ? ($props['ldap_bindpw'] ?? '') : null, 10)) {
            return ['rows' => [], 'error' => sprintf(gettext('Could not connect or bind to %s.'), $conn->bindUrl())];
        }
        $handle = \Closure::bind(function () {
            return $this->ldapHandle;
        }, $conn, \OPNsense\Auth\LDAP::class)();
        $attr = ($props['ldap_attr_user'] ?? '') !== '' ? $props['ldap_attr_user'] : 'sAMAccountName';
        $q = ldap_escape($query, '', LDAP_ESCAPE_FILTER);
        $filter = sprintf('(&(|(objectClass=user)(objectClass=person)(objectClass=inetOrgPerson))(|(%s=%s*)(cn=%s*)(displayName=%s*)))',
            $attr, $q, $q, $q);
        $res = @ldap_search($handle, $props['ldap_basedn'] ?? '', $filter, [$attr, 'displayName', 'cn', 'userAccountControl'], 0,
            self::SEARCH_LIMIT, 10);
        $entries = $res !== false ? @ldap_get_entries($handle, $res) : false;
        if (!is_array($entries)) {
            return ['rows' => [], 'error' => gettext('The search failed.')];
        }
        $rows = [];
        $lower = strtolower($attr);
        for ($i = 0; $i < ($entries['count'] ?? 0); $i++) {
            $e = $entries[$i];
            $name = $e[$lower][0] ?? null;
            if ($name === null) {
                continue;
            }
            $rows[] = ['name' => $name, 'display' => $e['displayname'][0] ?? ($e['cn'][0] ?? ''),
                'dn' => $e['dn'] ?? '', 'disabled' => ((int)($e['useraccountcontrol'][0] ?? 0) & 2) === 2];
        }
        usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        return ['rows' => $rows, 'error' => '', 'truncated' => count($rows) >= self::SEARCH_LIMIT];
    }
}
