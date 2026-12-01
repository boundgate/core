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

namespace OPNsense\PolicyUser;

/**
 * Read-only directory browsing for the remote entries of User Groups: list the group objects and the containers of
 * an LDAP server with the server's own bind settings (bind DN / password, transport, TLS verification and CA, via
 * the per-server connector). Nothing is written, the bind password never leaves this class.
 */
class Directory
{
    /** most groups / containers returned by one search */
    public const LIMIT = 500;

    /** member counts only for result sets up to this size (a second search that reads the member values) */
    private const COUNT_LIMIT = 100;

    private const GROUP_CLASSES = ['group', 'groupofnames', 'groupofuniquenames', 'posixgroup'];

    private const CONTAINER_FILTER = '(|(objectClass=organizationalUnit)(objectClass=container)' .
        '(objectClass=builtinDomain)(objectClass=organization)(objectClass=domain))';

    /**
     * Connect and bind like the authentication does.
     * @param array $props server properties (Servers::all())
     * @return array [handle|null, error message]
     */
    private static function bind(array $props): array
    {
        if (($props['type'] ?? '') !== 'ldap' || !function_exists('ldap_search')) {
            return [null, gettext('Not an LDAP server.')];
        }
        $conn = Servers::connector($props);
        $bindDn = $props['ldap_binddn'] ?? '';
        if (!$conn->connect($conn->bindUrl(), $bindDn !== '' ? $bindDn : null, $bindDn !== '' ? ($props['ldap_bindpw'] ?? '') : null, 10)) {
            $err = $conn->lastError();
            return [null, sprintf(gettext('Could not connect or bind to %s%s.'), $conn->bindUrl(), $err !== '' ? ' (' . $err . ')' : '')];
        }
        /* the handle is private to the stock connector; borrow it for the searches of this request */
        $handle = \Closure::bind(function () {
            return $this->ldapHandle;
        }, $conn, \OPNsense\Auth\LDAP::class)();
        if (!$handle) {
            return [null, gettext('No LDAP connection.')];
        }
        /* keep the connector (and so the connection) alive as long as the handle is used */
        return [[$handle, $conn], ''];
    }

    /**
     * @param array $props server properties
     * @param string $base requested search base: the server's base DN or a DN below it
     * @return string search base
     */
    private static function base(array $props, string $base): string
    {
        $root = trim($props['ldap_basedn'] ?? '');
        $base = trim($base);
        if ($base === '' || $root === '') {
            return $root;
        }
        $norm = fn($dn) => strtolower(preg_replace('/\s*,\s*/', ',', $dn));
        $b = $norm($base);
        $r = $norm($root);
        return ($b === $r || str_ends_with($b, ',' . $r)) ? $base : $root;
    }

    /**
     * @return array [entries, truncated]
     */
    private static function search($handle, string $base, string $filter, array $attrs, int $limit): array
    {
        $res = @ldap_search($handle, $base, $filter, $attrs, 0, $limit + 1, 15);
        if ($res === false) {
            return [false, false];
        }
        $entries = @ldap_get_entries($handle, $res);
        if (!is_array($entries)) {
            return [false, false];
        }
        $truncated = ($entries['count'] ?? 0) > $limit || ldap_errno($handle) === 4; /* LDAP_SIZELIMIT_EXCEEDED */
        unset($entries['count']);
        return [array_slice(array_values($entries), 0, $limit), $truncated];
    }

    /** RIDs of the AD groups that are primary groups (Domain Users, Guests, Computers, Controllers, RODCs) */
    private const PRIMARY_RIDS = [513, 514, 515, 516, 521];

    /** @return int relative identifier of an AD objectSid, 0 without one */
    private static function rid(array $entry): int
    {
        $sid = $entry['objectsid'][0] ?? '';
        return strlen($sid) >= 12 ? unpack('V', substr($sid, -4))[1] : 0;
    }

    private static function first(array $entry, string $attr): string
    {
        return isset($entry[$attr][0]) ? (string)$entry[$attr][0] : '';
    }

    /**
     * Group objects of an LDAP server.
     * @param array $props server properties
     * @param string $term part of the group name (cn), '' = all
     * @param string $base container to search in ('' = the server's base DN)
     * @return array {status, message, base, rows: [{dn, cn, description, kind, members, selectable, note}], truncated, limit}
     */
    public static function groups(array $props, string $term, string $base = ''): array
    {
        [$bound, $error] = self::bind($props);
        if ($bound === null) {
            return ['status' => 'failed', 'message' => $error, 'rows' => []];
        }
        $handle = $bound[0];
        $base = self::base($props, $base);
        $term = trim($term);
        $classes = '(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))';
        $filter = $term === '' ? $classes : '(&' . $classes . '(cn=*' . ldap_escape($term, '', LDAP_ESCAPE_FILTER) . '*))';
        [$entries, $truncated] = self::search($handle, $base, $filter, ['cn', 'description', 'objectclass', 'objectsid'], self::LIMIT);
        if ($entries === false) {
            return ['status' => 'failed', 'message' => sprintf(gettext('The search in %s failed: %s'), $base, ldap_error($handle)), 'rows' => []];
        }
        $counts = [];
        if (count($entries) <= self::COUNT_LIMIT && count($entries) > 0) {
            [$members] = self::search($handle, $base, $filter, ['member', 'uniquemember', 'memberuid'], self::LIMIT);
            foreach (is_array($members) ? $members : [] as $m) {
                $n = 0;
                $more = false;
                foreach ($m as $key => $val) {
                    if (!is_string($key) || !is_array($val)) {
                        continue;
                    }
                    if (in_array($key, ['member', 'uniquemember', 'memberuid'], true)) {
                        $n += (int)($val['count'] ?? 0);
                    } elseif (str_starts_with($key, 'member;range=')) {
                        /* Active Directory returns large groups in ranges (1500 values per range) */
                        $n += (int)($val['count'] ?? 0);
                        $more = true;
                    }
                }
                $counts[strtolower($m['dn'])] = $more ? $n . '+' : (string)$n;
            }
        }
        $rows = [];
        foreach ($entries as $e) {
            $oc = array_map('strtolower', array_filter($e['objectclass'] ?? [], 'is_int', ARRAY_FILTER_USE_KEY));
            $kinds = array_values(array_intersect(self::GROUP_CLASSES, $oc));
            $memberOf = array_diff($kinds, ['posixgroup']);
            $kind = in_array('group', $kinds, true) ? 'group' : ($kinds[0] ?? '');
            $label = ['group' => 'AD group', 'groupofnames' => 'groupOfNames', 'groupofuniquenames' => 'groupOfUniqueNames',
                'posixgroup' => 'posixGroup'][$kind] ?? $kind;
            $note = '';
            $rid = self::rid($e);
            if (in_array($rid, self::PRIMARY_RIDS, true)) {
                /* Domain Users / Computers / Controllers ...: members have it as primary group, never in memberOf */
                $memberOf = [];
                $note = gettext('Active Directory primary group: it is not listed in the users\' memberOf, so it can not be matched. Use "every user of the server" (empty group name) instead.');
            } elseif (empty($memberOf)) {
                $note = gettext('posixGroup (memberUid): its members do not carry it in memberOf, so it can not be matched. Use the groupOfNames group of the same name.');
            } elseif ($kind === 'groupofuniquenames') {
                $note = gettext('Matched only when the directory lists it in the users\' memberOf (memberOf overlay configured for uniqueMember).');
            }
            $cn = self::first($e, 'cn');
            $rows[] = [
                'dn' => (string)$e['dn'],
                'cn' => $cn !== '' ? $cn : (string)$e['dn'],
                'description' => self::first($e, 'description'),
                'kind' => $label,
                'members' => $counts[strtolower($e['dn'])] ?? null,
                'selectable' => !empty($memberOf),
                'note' => $note,
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['cn'], $b['cn']) ?: strcasecmp($a['dn'], $b['dn']));
        return ['status' => 'ok', 'base' => $base, 'rows' => $rows, 'truncated' => $truncated, 'limit' => self::LIMIT];
    }

    /**
     * Containers (OUs, AD containers) below the base DN, for "Search in".
     * @param array $props server properties
     * @return array {status, message, base, rows: [{dn, name, depth}], truncated}
     */
    public static function containers(array $props): array
    {
        [$bound, $error] = self::bind($props);
        if ($bound === null) {
            return ['status' => 'failed', 'message' => $error, 'rows' => []];
        }
        $handle = $bound[0];
        $base = self::base($props, '');
        [$entries, $truncated] = self::search($handle, $base, self::CONTAINER_FILTER, ['ou', 'cn', 'showinadvancedviewonly'], self::LIMIT);
        if ($entries === false) {
            return ['status' => 'failed', 'message' => sprintf(gettext('The search in %s failed: %s'), $base, ldap_error($handle)), 'rows' => []];
        }
        $baseDepth = count(ldap_explode_dn($base, 0) ?: [0]) - 1;
        /* AD system containers (CN=System, ...) are hidden like in "Active Directory Users and Computers" */
        $hidden = [];
        foreach ($entries as $e) {
            if (strtoupper($e['showinadvancedviewonly'][0] ?? '') === 'TRUE') {
                $hidden[] = ',' . strtolower((string)$e['dn']);
            }
        }
        $rows = [];
        foreach ($entries as $e) {
            $dn = ',' . strtolower((string)$e['dn']);
            foreach ($hidden as $h) {
                if (str_ends_with($dn, $h)) {
                    continue 2;
                }
            }
            $parts = ldap_explode_dn((string)$e['dn'], 0) ?: ['count' => 0];
            $depth = max(0, (int)$parts['count'] - $baseDepth);
            if (strcasecmp(trim((string)$e['dn']), $base) === 0) {
                continue;
            }
            $name = self::first($e, 'ou') ?: self::first($e, 'cn') ?: (string)$e['dn'];
            /* sort key: the path from the base down (reversed RDNs) */
            $rdns = array_reverse(array_filter($parts, 'is_int', ARRAY_FILTER_USE_KEY));
            $rows[] = ['dn' => (string)$e['dn'], 'name' => $name, 'depth' => $depth, 'key' => strtolower(implode(',', $rdns))];
        }
        usort($rows, fn($a, $b) => strnatcmp($a['key'], $b['key']));
        foreach ($rows as &$r) {
            unset($r['key']);
        }
        return ['status' => 'ok', 'base' => $base, 'rows' => $rows, 'truncated' => $truncated];
    }
}
