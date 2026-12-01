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

use OPNsense\Core\Config;

/**
 * LDAP and RADIUS servers of User & Authentication: the stock authentication servers (config system/authserver,
 * the records of System: Access: Servers), defined once and shared by the admin login, firewall users, VPN and the
 * captive portal. Our pages read and write the same records (field names of system_authservers.php).
 * LDAP + TOTP servers stay on the stock page (their code check needs a stock user, firewall users have none).
 */
class Servers
{
    /** stock types shown on our pages */
    public const TYPES = ['ldap', 'radius'];

    /**
     * @param string $type stock type
     * @return string ldap | radius | '' (other types)
     */
    public static function kind(string $type): string
    {
        return in_array($type, self::TYPES, true) ? $type : '';
    }

    /**
     * @return array name => properties (strings) of the LDAP and RADIUS servers, in configuration order
     */
    public static function all(): array
    {
        $result = [];
        $pos = 0;
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $node) {
            $props = ['_index' => $pos++];
            foreach ($node->children() as $key => $value) {
                $props[$key] = (string)$value;
            }
            if (!empty($props['name']) && in_array($props['type'] ?? '', self::TYPES, true)) {
                $result[$props['name']] = $props;
            }
        }
        return $result;
    }

    /**
     * @param string $id refid (or name of a record without refid)
     * @return array|null properties
     */
    public static function find(string $id): ?array
    {
        foreach (self::all() as $props) {
            if (($props['refid'] ?? '') === $id || (empty($props['refid']) && $props['name'] === $id)) {
                return $props;
            }
        }
        return null;
    }

    /**
     * @return string[] names of the servers selected for the administrator login (System: Settings, GUI / SSH)
     */
    public static function adminLoginServers(): array
    {
        $cfg = Config::getInstance()->object();
        $mode = (string)($cfg->system->webgui->authmode ?? '');
        return array_values(array_filter(array_map('trim', explode(',', $mode)), fn($x) => $x !== '' && $x !== 'Local Database'));
    }

    /**
     * Connector of a server for firewall users: the stock LDAP / RADIUS connector without the stock group
     * synchronisation (no stock users or group memberships are created or changed), memberOf / Class collected.
     * @param array $props server properties
     * @return Connectors\Ldap|Connectors\Radius|null
     */
    public static function connector(array $props)
    {
        $props = array_diff_key($props, array_flip([
            'ldap_sync_memberof', 'ldap_sync_memberof_constraint', 'ldap_sync_memberof_groups', 'ldap_sync_default_groups',
            'ldap_sync_create_local_users', 'sync_memberof', 'sync_memberof_groups', 'sync_default_groups',
            'sync_create_local_users',
        ]));
        if (($props['type'] ?? '') === 'ldap') {
            /* read the user's entry: its memberOf values are matched against the remote group names */
            $props['ldap_read_properties'] = '1';
            $props['ldap_sync_memberof'] = '1';
            $conn = new Connectors\Ldap();
        } elseif (($props['type'] ?? '') === 'radius') {
            /* Class attributes of the Access-Accept */
            $props['sync_memberof'] = '1';
            $conn = new Connectors\Radius();
        } else {
            return null;
        }
        $conn->setProperties($props);
        return $conn;
    }

    /**
     * Test the connection (and bind) of an LDAP server.
     * @param array $props server properties
     * @return array [ok, message, containers (when ok)]
     */
    public static function testLdap(array $props): array
    {
        $conn = self::connector($props);
        if ($conn === null) {
            return [false, gettext('Not an LDAP server.'), []];
        }
        $url = $conn->bindUrl();
        $bindDn = $props['ldap_binddn'] ?? '';
        if (!$conn->connect($url, $bindDn !== '' ? $bindDn : null, $bindDn !== '' ? ($props['ldap_bindpw'] ?? '') : null, 10)) {
            $err = function_exists('ldap_error') ? $conn->lastError() : '';
            return [false, sprintf(gettext('Could not connect or bind to %s%s.'), $url, $err !== '' ? ' (' . $err . ')' : ''), []];
        }
        $ous = $conn->listOUs();
        return [true, sprintf(gettext('Connected and bound to %s.'), $url), is_array($ous) ? $ous : []];
    }

    /**
     * Send one Access-Request with an unknown user: Accept or Reject proves that the server answers and that the
     * shared secret matches (the response authenticator is checked), a timeout or an authenticator error does not.
     * @param array $props server properties
     * @return array [ok, message]
     */
    public static function testRadius(array $props): array
    {
        if (!function_exists('radius_auth_open')) {
            return [false, gettext('The RADIUS extension of PHP is not available.')];
        }
        $radius = radius_auth_open();
        $port = (int)($props['radius_auth_port'] ?? 1812) ?: 1812;
        $timeout = max(1, min(30, (int)($props['radius_timeout'] ?? 5) ?: 5));
        if (
            !radius_add_server($radius, $props['host'] ?? '', $port, $props['radius_secret'] ?? '', $timeout, 1) ||
            !radius_create_request($radius, RADIUS_ACCESS_REQUEST, true) ||
            !radius_put_string($radius, RADIUS_USER_NAME, 'ospolicy-test-' . bin2hex(random_bytes(4))) ||
            !radius_put_string($radius, RADIUS_USER_PASSWORD, bin2hex(random_bytes(8))) ||
            !radius_put_string($radius, RADIUS_NAS_IDENTIFIER, $props['refid'] ?? 'local') ||
            !radius_put_int($radius, RADIUS_SERVICE_TYPE, RADIUS_LOGIN)
        ) {
            return [false, radius_strerror($radius)];
        }
        $answer = radius_send_request($radius);
        if ($answer === RADIUS_ACCESS_REJECT || $answer === RADIUS_ACCESS_ACCEPT || $answer === RADIUS_ACCESS_CHALLENGE) {
            return [true, sprintf(gettext('The server %s:%d answered, the shared secret matches.'), $props['host'] ?? '', $port)];
        }
        return [false, sprintf(gettext('No valid answer from %s:%d: %s'), $props['host'] ?? '', $port, radius_strerror($radius))];
    }
}
