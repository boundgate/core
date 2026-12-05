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

use OPNsense\Core\ACL;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Runtime checks of System > Administrators / Admin Profiles, called from small hooks in stock code:
 *
 *   ApiControllerBase::beforeExecuteRoute   apiDenied(): write actions of a Read area are refused (403)
 *   ControllerBase::beforeExecuteRoute      pageFlags(): the page is read only (layout sets html.osp-ro)
 *   write_config() (config.inc)             legacyWriteDenied(): legacy pages of a Read area do not save
 *   Auth\Services\WebGui::checkConstraints  addressAllowed(): login only from the trusted hosts
 *   Core\ACL::urlMasks / hasPrivilege       addressAllowed(): no privileges from other addresses (sessions, API keys)
 *   auth.inc local_user_set()               shellAllowed(): SSH / console shell for non super_admin profiles
 *   Auth\Services\WebGui / System            loginAllowed(): REST API administrators never log in (GUI, SSH, console)
 *   ApiControllerBase (API key accepted)    apiKeyUsed(): "last used" of the key for System > Administrators
 *
 * Every hook calls through class_exists(), so removing the plugin restores the stock behaviour. Users without
 * an administrator record (firewall users, API only users) and root are never affected.
 */
class Access
{
    public const SUPER = 'super_admin';

    /* last use per API key (sha256 of the key): "<unix time> <address>", written at most once a minute */
    public const KEY_USE_DIR = '/var/db/policyadmin/apikeys';

    /* first word of an action name (camelCase) that changes something */
    private const WRITE_VERBS = [
        'set', 'add', 'del', 'delete', 'remove', 'toggle', 'apply', 'move', 'reconfigure', 'update', 'upgrade',
        'install', 'uninstall', 'reinstall', 'lock', 'unlock', 'sync', 'assign', 'unassign', 'confirm', 'cancel',
        'revert', 'rollback', 'savepoint', 'disarm', 'arm', 'enable', 'disable', 'start', 'stop', 'restart',
        'reload', 'run', 'release', 'renew', 'reserve', 'revoke', 'generate', 'create', 'clone', 'paste', 'import',
        'upload', 'save', 'clear', 'flush', 'reset', 'kill', 'drop', 'end', 'close', 'open', 'use', 'convert',
        'ensure', 'mailtest', 'auto', 'interval', 'reboot', 'halt', 'poweroff', 'purge', 'rename',
        'restore', 'push', 'commit', 'register', 'unregister', 'new', 'edit', 'replace', 'rebuild', 'refresh',
    ];

    /* actions that read although their first word looks like a write (all controllers) */
    private const READ_ACTIONS = ['rollbackStatus', 'dismissStatus', 'newOtpSeed'];

    private static array $records = [];
    private static ?array $privPatterns = null;

    /** @return \SimpleXMLElement|null the //OPNsense/PolicyAdmin section */
    private static function section()
    {
        $cnf = Config::getInstance()->object();
        return isset($cnf->OPNsense->PolicyAdmin) ? $cnf->OPNsense->PolicyAdmin : null;
    }

    /**
     * administrator record of a user, null for users that are not administrators
     * @return array|null [username, profile, super, levels, rw, read, shell, trusted]
     */
    public static function record(?string $username): ?array
    {
        if ($username === null || $username === '') {
            return null;
        }
        if (array_key_exists($username, self::$records)) {
            return self::$records[$username];
        }
        $result = null;
        $sec = self::section();
        if ($sec !== null && isset($sec->admins->admin)) {
            foreach ($sec->admins->admin as $admin) {
                if ((string)$admin->username !== $username) {
                    continue;
                }
                $profile = null;
                foreach ($sec->profiles->profile as $node) {
                    if ((string)$node->attributes()['uuid'] === (string)$admin->profile) {
                        $profile = $node;
                        break;
                    }
                }
                $levels = [];
                foreach (array_keys(Areas::AREAS) as $area) {
                    $levels[$area] = $profile !== null ? ((string)$profile->$area ?: 'none') : 'none';
                }
                $name = $profile !== null ? (string)$profile->name : '';
                $result = [
                    'username' => $username,
                    'profile' => $name,
                    'super' => $name === self::SUPER,
                    'levels' => $levels,
                    'rw' => $profile !== null ? array_filter(explode(',', (string)$profile->privs_rw)) : [],
                    'read' => $profile !== null ? array_filter(explode(',', (string)$profile->privs_read)) : [],
                    'shell' => $profile !== null && (string)$profile->shell === '1' && (string)$admin->shell !== '0',
                    'trusted' => array_values(array_filter(array_map('trim', explode(',', (string)$admin->trusted_hosts)))),
                    'api' => (string)$admin->type === 'api',
                    'type' => (string)$admin->type ?: 'local',
                ];
                break;
            }
        }
        return self::$records[$username] = $result;
    }

    /** forget cached records (after a save in the same request) */
    public static function reset(): void
    {
        self::$records = [];
    }

    /** users whose rights a profile restricts: administrators that are not super_admin (root never) */
    private static function restricted(?string $username): ?array
    {
        if ($username === null || $username === '' || $username === 'root') {
            return null;
        }
        $rec = self::record($username);
        return $rec !== null && !$rec['super'] ? $rec : null;
    }

    private static function patterns(array $privs): array
    {
        if (self::$privPatterns === null) {
            self::$privPatterns = [];
            foreach ((new ACL())->getPrivList() as $key => $priv) {
                self::$privPatterns[$key] = $priv['match'] ?? [];
            }
        }
        $result = [];
        foreach ($privs as $priv) {
            foreach (self::$privPatterns[$priv] ?? [] as $pattern) {
                $result[] = $pattern;
            }
        }
        return $result;
    }

    /**
     * may the user change things through this url (a Read-Write area grants it)
     * @param string $username session or API key user
     * @param string $uri request uri
     */
    public static function writeAllowed(?string $username, string $uri): bool
    {
        $rec = self::restricted($username);
        if ($rec === null) {
            return true;
        }
        $acl = new ACL();
        foreach (self::patterns($rec['rw']) as $pattern) {
            if ($acl->urlMatch($uri, $pattern)) {
                return true;
            }
        }
        return false;
    }

    /* first words of actions that only read although clients POST them (searches, lookups, previews); used for
       the method rule of our own controllers below. Tests and other side effect free POST actions are declared
       per controller ($ospReadActions), not here. */
    private const READ_VERBS = [
        'search', 'get', 'list', 'lookup', 'find', 'match', 'preview', 'status', 'stats', 'show', 'info', 'query',
        'describe', 'count', 'export', 'download', 'view', 'read', 'detail', 'details', 'summary', 'overview',
        'where', 'usage', 'history', 'log', 'logs',
    ];

    /* namespaces of the os-policy controllers: every non-GET request there is a write unless declared a read */
    private const OWN_NAMESPACE = 'OPNsense\\Policy';

    /**
     * Write detection (first match wins):
     *   1. controller lists: public static $ospReadActions / $ospWriteActions (action names, camelCase)
     *   2. global read exceptions (READ_ACTIONS)
     *   3. first camelCase word is a write verb (WRITE_VERBS): write for every method (GET included)
     *   4. os-policy controllers (OPNsense\Policy*): every request that is not GET / HEAD is a write, unless the
     *      first word is a read verb (READ_VERBS)
     *   5. otherwise read (stock controllers keep the name rule only)
     * @param string $action action name as dispatched (camelCase, without "Action")
     * @param object|null $controller controller instance
     * @param string|null $method HTTP method of the request (default: the current request)
     */
    public static function isWriteAction(string $action, $controller = null, ?string $method = null): bool
    {
        $cls = $controller !== null ? get_class($controller) : '';
        if ($cls !== '') {
            if (property_exists($cls, 'ospReadActions') && in_array($action, $cls::$ospReadActions ?? [], true)) {
                return false;
            }
            if (property_exists($cls, 'ospWriteActions') && in_array($action, $cls::$ospWriteActions ?? [], true)) {
                return true;
            }
        }
        if (in_array($action, self::READ_ACTIONS, true)) {
            return false;
        }
        $first = strtolower(preg_split('/(?=[A-Z_])/', $action, 2)[0] ?? $action);
        if (in_array($first, self::WRITE_VERBS, true)) {
            return true;
        }
        $method = strtoupper($method ?? ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if (strpos($cls, self::OWN_NAMESPACE) === 0 && !in_array($method, ['GET', 'HEAD'], true)) {
            return !in_array($first, self::READ_VERBS, true);
        }
        return false;
    }

    /**
     * a write action that changes the configuration of another area (Dashboard monitors: Reserve / Revoke of the
     * DHCP monitor and Delete of the Detected Devices page change Network, Deauthenticate of the Firewall User
     * Monitor User & Authentication, the Load Balance Monitor states Policy & Objects, the Status firmware check
     * System) also needs Read-Write there: controller property $ospWriteAlso = [action => area key of
     * Areas::AREAS] (a value starting with "/" is a url that a Read-Write privilege must cover instead)
     * @return string|null the area (key or url) the profile lacks write access to, null when allowed
     */
    private static function writeAlsoMissing(?string $username, string $action, $controller): ?string
    {
        if ($controller === null || !property_exists(get_class($controller), 'ospWriteAlso')) {
            return null;
        }
        $also = get_class($controller)::$ospWriteAlso[$action] ?? null;
        if ($also === null) {
            return null;
        }
        $rec = self::restricted($username);
        if ($rec === null) {
            return null;
        }
        if ($also[0] === '/') {
            return self::writeAllowed($username, $also) ? null : $also;
        }
        return ($rec['levels'][$also] ?? 'none') === 'rw' ? null : $also;
    }

    /**
     * API hook: message when the request is a write of a read only area, null when allowed
     * @param string|null $username
     * @param string $uri
     * @param string $action
     * @param object|null $controller
     */
    public static function apiDenied(?string $username, string $uri, string $action, $controller = null): ?string
    {
        $retired = self::retiredDenied($action, $controller);
        if ($retired !== null) {
            return $retired;
        }
        $secondary = self::clusterSecondaryDenied($uri, $action, $controller);
        if ($secondary !== null) {
            return $secondary;
        }
        if (self::restricted($username) === null || !self::isWriteAction($action, $controller)) {
            return null;
        }
        $missing = self::writeAlsoMissing($username, $action, $controller);
        if ($missing !== null && isset(Areas::AREAS[$missing])) {
            $area = gettext(Areas::AREAS[$missing][0]);
            syslog(LOG_WARNING, sprintf('policyadmin: read only access, refused %s for %s (%s)', $uri, $username, $missing));
            return sprintf(
                gettext('Your administrator profile (%s) allows viewing this page, not this action: it changes %s and needs %s Read/Write.'),
                self::record($username)['profile'],
                $area,
                $area
            );
        }
        if ($missing === null && self::writeAllowed($username, $uri)) {
            return null;
        }
        syslog(LOG_WARNING, sprintf('policyadmin: read only access, refused %s for %s', $uri, $username));
        return sprintf(
            gettext('Your administrator profile (%s) allows viewing this page, not changing it.'),
            self::record($username)['profile']
        );
    }

    /*
     * Retirement switch of the stock System > Access > Users / Groups / Privileges pages (replaced by System >
     * Administrators, Admin Profiles and User & Authentication). false (now): the pages stay in To Sort marked
     * "(replaced)" and work, because OpenVPN per-user certificates and the "enforce group" options of OpenVPN /
     * captive portal still need stock users and groups; Sync::drift() reports what they change on our
     * administrators (System > Administrators note, "Re-sync"). true: removed from the menu (PolicyUi Menu.php),
     * their UI redirects to our pages (Auth\{User,Group,Priv}Controller) and their API writes answer 403 for
     * everyone (retiredDenied below).
     */
    public const RETIRE_STOCK_ACCESS = false;

    /* the stock API controllers of those pages: their write actions bypass the administrator records and profiles */
    private const RETIRED = [
        'OPNsense\\Auth\\Api\\UserController' => 'System > Administrators (administrators, REST API administrators, API keys) or User & Authentication > User Definition (firewall users)',
        'OPNsense\\Auth\\Api\\UserApiKeyController' => 'System > Administrators (REST API administrators)',
        'OPNsense\\Auth\\Api\\GroupController' => 'System > Admin Profiles or User & Authentication > User Groups',
        'OPNsense\\Auth\\Api\\PrivController' => 'System > Admin Profiles',
    ];

    /**
     * API hook: writes of the retired stock user / group / privilege pages, for every caller (super_admin too),
     * only while RETIRE_STOCK_ACCESS is on
     * @return string|null message when refused
     */
    public static function retiredDenied(string $action, $controller = null): ?string
    {
        if (!self::RETIRE_STOCK_ACCESS || $controller === null || !isset(self::RETIRED[get_class($controller)])) {
            return null;
        }
        if (!self::isWriteAction($action, $controller) && !in_array($action, ['upload'], true)) {
            return null;
        }
        syslog(LOG_WARNING, sprintf('policyadmin: retired legacy endpoint %s::%s refused', get_class($controller), $action));
        return sprintf(gettext('This legacy page is retired. Use %s.'), self::RETIRED[get_class($controller)]);
    }

    /**
     * legacy hook (write_config): refuse saving when the page of this request belongs to a read only area
     */
    public static function legacyWriteDenied(?string $username, string $uri): bool
    {
        if (self::restricted($username) === null || self::writeAllowed($username, $uri)) {
            return false;
        }
        syslog(LOG_WARNING, sprintf('policyadmin: read only access, configuration not saved for %s (%s)', $username, $uri));
        return true;
    }

    /**
     * page hook: flags for the layout (JSON for window.OSPolicyAccess)
     * @return array [readOnly, profile, areas]
     */
    /**
     * High Availability: a secondary takes its configuration from the primary, so its pages are read only (except
     * System > High Availability with this unit's own settings) and the API refuses writes (ha-design 3.6).
     */
    private static function clusterSecondary(string $uri): bool
    {
        return class_exists('OPNsense\\PolicyHa\\Cluster') && \OPNsense\PolicyHa\Cluster::isSecondary() &&
            !preg_match('#^/(ui|api)/policy_ha(/|$)#', $uri) && !preg_match('#^/api/core/(dashboard|system|menu)/#', $uri);
    }

    public static function clusterSecondaryDenied(string $uri, string $action, $controller = null): ?string
    {
        if (!self::clusterSecondary($uri) || !self::isWriteAction($action, $controller)) {
            return null;
        }
        $primary = \OPNsense\PolicyHa\Cluster::primaryName();
        return $primary !== '' ? sprintf(
            gettext('This unit is a secondary of a High Availability cluster: make changes on the primary (%s).'),
            $primary
        ) : gettext('This unit is a secondary of a High Availability cluster: make changes on the primary.');
    }

    public static function pageFlags(?string $username, string $uri): array
    {
        $assets = [];
        foreach (['/ui/css/ospolicy_readonly.css', '/ui/js/ospolicy/ospolicy_readonly.js'] as $url) {
            $file = '/usr/local/opnsense/www/' . substr($url, strlen('/ui/'));
            $assets[] = $url . '?v=' . (@filemtime($file) ?: '0');
        }
        if (self::clusterSecondary($uri)) {
            $plain = self::record($username);
            return ['readOnly' => true, 'profile' => $plain['profile'] ?? ($username === 'root' ? self::SUPER : ''),
                'areas' => null, 'assets' => $assets, 'cluster' => 'secondary'];
        }
        $rec = self::restricted($username);
        if ($rec === null) {
            $plain = self::record($username);
            return ['readOnly' => false, 'profile' => $plain['profile'] ?? ($username === 'root' ? self::SUPER : ''),
                'areas' => null, 'assets' => []];
        }
        return [
            'readOnly' => !self::writeAllowed($username, $uri),
            'profile' => $rec['profile'],
            'areas' => $rec['levels'],
            'assets' => $assets,
        ];
    }

    /**
     * landing page hook (ACL::getLandingPage, no own landing page set and "/" not reachable): the first page of
     * the menu, in menu order (Dashboard, Network, ..., To Sort), that the administrator may open; replaces the
     * stock choice (first pattern of the first privilege, e.g. a To Sort page). null for users without an
     * administrator record or when no page is reachable.
     * @param string $username
     * @param ACL $acl
     * @return string|null url without the leading slash
     */
    public static function landingPage(?string $username, $acl): ?string
    {
        if (self::record($username) === null) {
            return null;
        }
        try {
            $items = (new \OPNsense\Base\Menu\MenuSystem())->getItems('');
        } catch (\Throwable $e) {
            return null;
        }
        $walk = function (array $items) use (&$walk, $acl, $username) {
            foreach ($items as $item) {
                $url = (string)($item->Url ?? '');
                $url = explode('#', $url, 2)[0];
                if ($url !== '' && strpos($url, '*') === false && $acl->isPageAccessible($username, $url)) {
                    return ltrim($url, '/');
                }
                if (!empty($item->Children)) {
                    $hit = $walk($item->Children);
                    if ($hit !== null) {
                        return $hit;
                    }
                }
            }
            return null;
        };
        return $walk($items);
    }

    /**
     * trusted hosts as networks (address objects resolved, host names skipped)
     * @param array $entries addresses, networks and address object names
     * @return array CIDR strings
     */
    public static function resolveHosts(array $entries): array
    {
        $aliases = [];
        $cnf = Config::getInstance()->object();
        if (isset($cnf->OPNsense->Firewall->Alias->aliases->alias)) {
            foreach ($cnf->OPNsense->Firewall->Alias->aliases->alias as $alias) {
                if (in_array((string)$alias->type, ['host', 'network']) && (string)$alias->enabled !== '0') {
                    $aliases[(string)$alias->name] = preg_split('/[\s,]+/', trim((string)$alias->content));
                }
            }
        }
        $result = [];
        $walk = function (array $items, int $depth) use (&$walk, &$result, $aliases) {
            foreach ($items as $item) {
                $item = trim($item);
                if ($item === '') {
                    continue;
                }
                if (Util::isIpAddress($item)) {
                    $result[] = $item . (strpos($item, ':') !== false ? '/128' : '/32');
                } elseif (Util::isSubnet($item)) {
                    $result[] = $item;
                } elseif (isset($aliases[$item]) && $depth < 5) {
                    $walk($aliases[$item], $depth + 1);
                }
            }
        };
        $walk($entries, 0);
        return array_values(array_unique($result));
    }

    /**
     * login and request check: is the client address one of the administrator's trusted hosts
     * (no trusted hosts: any address; root and users without an administrator record: always)
     */
    public static function addressAllowed(?string $username, ?string $address): bool
    {
        if ($username === null || $username === 'root' || empty($address)) {
            return true;
        }
        $rec = self::record($username);
        if ($rec === null || empty($rec['trusted'])) {
            return true;
        }
        foreach (self::resolveHosts($rec['trusted']) as $net) {
            if (Util::isIPInCIDR($address, $net)) {
                return true;
            }
        }
        return false;
    }

    /** SSH / console shell for an administrator whose profile is not super_admin */
    public static function shellAllowed(?string $username): bool
    {
        $rec = self::restricted($username);
        return $rec !== null && $rec['shell'] && !$rec['api'];
    }

    /**
     * interactive login (GUI, SSH, console, su / sudo): refused for REST API administrators, they only use API keys
     */
    public static function loginAllowed(?string $username): bool
    {
        if ($username === null || $username === '' || $username === 'root') {
            return true;
        }
        $rec = self::record($username);
        if ($rec !== null && $rec['api']) {
            syslog(LOG_WARNING, sprintf('policyadmin: %s is a REST API administrator, interactive login refused', $username));
            return false;
        }
        if ($rec !== null && $rec['type'] === 'wildcard') {
            syslog(LOG_WARNING, sprintf('policyadmin: %s is a wildcard (remote group) administrator template, login refused', $username));
            return false;
        }
        /* firewall users (User & Authentication) and other names a server accepted are no administrators: an
           interactive login needs a stock user record (administrators, users created by a server's sync) */
        if (!self::stockUserExists($username)) {
            syslog(LOG_WARNING, sprintf('policyadmin: %s has no administrator account, interactive login refused', $username));
            return false;
        }
        return true;
    }

    private static function stockUserExists(string $username): bool
    {
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            if (strcasecmp((string)$user->name, $username) === 0) {
                return true;
            }
        }
        return false;
    }

    /** authentication server (config system/authserver) of the remote administrators, see Auth\PolicyRemoteAdmins */
    public const REMOTE_SERVER = 'Remote Administrators';

    /**
     * GUI login: the remote administrators server is tried after the configured servers (Local Database first),
     * when remote or wildcard administrators exist
     * @return string|null server name to append
     */
    public static function remoteLoginServer(): ?string
    {
        $sec = self::section();
        if ($sec === null || !isset($sec->admins->admin)) {
            return null;
        }
        foreach ($sec->admins->admin as $admin) {
            if (in_array((string)$admin->type, ['remote', 'wildcard'], true)) {
                foreach (Config::getInstance()->object()->system->authserver ?? [] as $srv) {
                    if ((string)$srv->type === 'policyadminremote') {
                        return (string)$srv->name;
                    }
                }
                return null;
            }
        }
        return null;
    }

    /** short public reference of an API key (list, revoke), never the key itself */
    public static function keyRef(string $key): string
    {
        return substr(hash('sha256', $key), 0, 16);
    }

    /** @return array|null [time, from] of the last request with this key */
    public static function keyLastUse(string $key): ?array
    {
        $raw = @file_get_contents(self::KEY_USE_DIR . '/' . hash('sha256', $key));
        if ($raw === false || !preg_match('/^(\d+) (\S*)/', $raw, $m)) {
            return null;
        }
        return ['time' => date('c', (int)$m[1]), 'from' => $m[2]];
    }

    /** forget the use record of a revoked key */
    public static function keyForget(string $key): void
    {
        @unlink(self::KEY_USE_DIR . '/' . hash('sha256', $key));
    }

    /**
     * API hook: an API key was accepted. Records the last use (at most once a minute, or when the address
     * changes) and writes an audit line when the key was not used for an hour (Log & Report: Events).
     */
    public static function apiKeyUsed(?string $username, string $key, ?string $address): void
    {
        if ($username === null || $key === '') {
            return;
        }
        $file = self::KEY_USE_DIR . '/' . hash('sha256', $key);
        $now = time();
        $address = (string)$address;
        $prev = @file_get_contents($file);
        $prevTime = 0;
        $prevAddr = '';
        if ($prev !== false && preg_match('/^(\d+) (\S*)/', $prev, $m)) {
            $prevTime = (int)$m[1];
            $prevAddr = $m[2];
        }
        if ($now - $prevTime < 60 && $prevAddr === $address) {
            return;
        }
        if (!is_dir(self::KEY_USE_DIR)) {
            @mkdir(self::KEY_USE_DIR, 0700, true);
        }
        @file_put_contents($file, $now . ' ' . $address . "\n");
        if ($now - $prevTime >= 3600 || $prevAddr !== $address) {
            openlog('audit', LOG_ODELAY, LOG_AUTH);
            syslog(LOG_NOTICE, sprintf(
                'policyadmin: API key %s... of %s used from %s',
                substr($key, 0, 8),
                $username,
                $address !== '' ? $address : '-'
            ));
        }
    }
}
