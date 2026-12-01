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
use OPNsense\PolicyUserLogon\PolicyUserLogon;

/**
 * Logged-on user detection (User & Authentication > LDAP Servers, Windows Active Directory servers, section
 * "Logged-on user detection"): agentless, the firewall reads the logon events of the domain controllers' Security
 * log over WinRM (scripts/policy_user/logon_ad.py, pywinrm with Kerberos or NTLM over HTTPS, or HTTP with message
 * encryption) and maps the users to their source
 * addresses in the identity store (source ad-logon, method eventlog). The LDAP server itself resolves the groups.
 *
 * Every LDAP server is one source (model PolicyUserLogon, by refid). Several sources may name the same domain
 * controller: the collector reads every host once (first source by name).
 *
 * export() writes the collector configuration (CONFIG, root only: it holds the WinRM and LDAP bind passwords) with
 * everything the collector needs resolved here: the LDAP connection of every source (with its CA file) and the user
 * groups / remote users that turn directory groups into firewall user groups (Authenticator::groupsOf()).
 */
class LogonDetection
{
    public const CONFIG = '/var/db/ospolicy_user/logon.json';
    public const TEST_CONFIG = '/var/db/ospolicy_user/logon_test.json';
    private const CA_DIR = '/var/db/ospolicy_user/ca';
    private const SYSTEM_CA = '/usr/local/etc/ssl/cert.pem';
    /* editor fields (record keys "logon_<field>") */
    public const FIELDS = ['enabled', 'dcs', 'credentials', 'username', 'password', 'auth', 'ntlm_fallback', 'protocol',
        'port', 'verify', 'caref',
        'poll_interval', 'idle_timeout', 'logon_history', 'ignore_users', 'ignore_addresses', 'multiuser_hosts',
        'member_servers', 'workstation_check', 'check_interval', 'unverified'];

    /** @return bool detection on for at least one Active Directory LDAP server */
    public static function enabled(): bool
    {
        $servers = Servers::all();
        foreach ((new PolicyUserLogon())->sources->source->iterateItems() as $src) {
            if (!empty((string)$src->enabled) && self::ldapByRefid($servers, (string)$src->server) !== null) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param string $name address object name
     * @return string|null the name when it is an address object (firewall alias of a network kind)
     */
    public static function addressObject(string $name): ?string
    {
        if (!preg_match('/^[a-zA-Z0-9_]{1,63}$/', $name) || !class_exists('OPNsense\\Policy\\Policy')) {
            return null;
        }
        return in_array($name, \OPNsense\Policy\Policy::knownNetworks(), true) && !in_array($name, ['any', '(self)'], true) ? $name : null;
    }

    /** @return array|null properties of the Active Directory LDAP server with this refid */
    private static function ldapByRefid(array $servers, string $refid): ?array
    {
        foreach ($servers as $p) {
            if (($p['refid'] ?? '') === $refid && $p['type'] === 'ldap' && ($p['ldap_preset'] ?? '') === 'ad') {
                return $p;
            }
        }
        return null;
    }

    /** @return string|null path of the PEM file of a CA of System > Trust */
    private static function caFile(string $refid): ?string
    {
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            if ((string)$ca->refid === $refid && (string)$ca->crt !== '') {
                if (!is_dir(self::CA_DIR)) {
                    @mkdir(self::CA_DIR, 0700, true);
                }
                $file = self::CA_DIR . '/' . preg_replace('/[^0-9a-zA-Z]/', '', $refid) . '.pem';
                $pem = base64_decode((string)$ca->crt);
                if (!is_file($file) || file_get_contents($file) !== $pem) {
                    file_put_contents($file . '.tmp', $pem);
                    chmod($file . '.tmp', 0600);
                    rename($file . '.tmp', $file);
                }
                return $file;
            }
        }
        return null;
    }

    /**
     * Kerberos realm of an Active Directory LDAP server: the upper-case DNS domain of its base DN
     * (DC=ad,DC=example,DC=com -> AD.EXAMPLE.COM), else the domain of its host name (dc1.ad.example.com)
     */
    public static function realm(array $p): string
    {
        preg_match_all('/(?:^|,)\s*DC=([^,]+)/i', (string)($p['ldap_basedn'] ?? ''), $m);
        $domain = implode('.', array_map('trim', $m[1]));
        $host = strtolower((string)($p['host'] ?? ''));
        if ($domain === '' && !filter_var($host, FILTER_VALIDATE_IP) && substr_count($host, '.') >= 2) {
            $domain = substr($host, strpos($host, '.') + 1);
        }
        return strtoupper($domain);
    }

    /** @return array LDAP parameters of a stock LDAP server for the group lookup (also VPN > WireGuard: groups of LDAP users) */
    public static function ldap(array $p): array
    {
        $type = $p['ldap_urltype'] ?? '';
        $secure = str_contains($type, 'StartTLS') ? 'starttls' : (str_contains($type, 'Standard') ? 'off' : 'ldaps');
        $verify = ($p['ldap_tls_verify'] ?? '1') !== '0';
        $ca = $verify && ($p['ldap_caref'] ?? '') !== '' ? self::caFile($p['ldap_caref']) : null;
        return [
            'name' => $p['name'],
            'host' => $p['host'] ?? '',
            'port' => (int)(($p['ldap_port'] ?? '') !== '' ? $p['ldap_port'] : ($secure === 'ldaps' ? 636 : 389)),
            'secure' => $secure,
            'verify' => $verify,
            'ca_file' => $ca ?? self::SYSTEM_CA,
            'base_dn' => $p['ldap_basedn'] ?? '',
            'bind_dn' => $p['ldap_binddn'] ?? '',
            'bind_pw' => $p['ldap_bindpw'] ?? '',
            'user_attr' => ($p['ldap_attr_user'] ?? '') !== '' ? $p['ldap_attr_user'] : 'sAMAccountName',
            'group_attr' => ($p['ldap_attr_memberof'] ?? '') !== '' ? $p['ldap_attr_memberof'] : 'memberOf',
        ];
    }

    /**
     * collector view of one source
     * @param array $p LDAP server properties (stock authserver)
     * @param array $v detection values (FIELDS, strings)
     */
    public static function source(array $p, array $v): array
    {
        $lines = fn($key) => PolicyUserLogon::lines(str_replace("\r", '', (string)($v[$key] ?? '')));
        $dcs = array_values(array_unique(array_map('strtolower', $lines('dcs'))));
        if (empty($dcs) && ($p['host'] ?? '') !== '') {
            $dcs = [strtolower($p['host'])];
        }
        $protocol = ($v['protocol'] ?? '') === 'http' ? 'http' : 'https';
        $port = (int)($v['port'] ?? 0);
        /* HTTP has no certificate to verify */
        $verify = $protocol === 'https' && ($v['verify'] ?? '1') !== '0';
        $ca = null;
        if ($verify) {
            $caref = ($v['caref'] ?? '') !== '' ? $v['caref'] : ($p['ldap_caref'] ?? '');
            $ca = $caref !== '' ? self::caFile($caref) : null;
        }
        $bind = ($v['credentials'] ?? 'separate') === 'bind';
        /* member servers: host names / addresses as they are, address objects as pf tables (expanded by the collector) */
        $members = [];
        $memberObjects = [];
        foreach ($lines('member_servers') as $entry) {
            if (self::addressObject($entry) !== null) {
                $memberObjects[] = $entry;
            } else {
                $members[] = strtolower($entry);
            }
        }
        return [
            'id' => $p['refid'] ?? '',
            'name' => $p['name'],
            'enabled' => ($v['enabled'] ?? '0') === '1',
            'dcs' => $dcs,
            'bind_account' => $bind,
            'username' => $bind ? ($p['ldap_binddn'] ?? '') : (string)($v['username'] ?? ''),
            'password' => $bind ? ($p['ldap_bindpw'] ?? '') : (string)($v['password'] ?? ''),
            /* kerberos: krb5.conf and ticket cache written by the collector (realm, KDCs: the domain controllers) */
            'auth' => ($v['auth'] ?? '') === 'kerberos' ? 'kerberos' : 'ntlm',
            'ntlm_fallback' => ($v['ntlm_fallback'] ?? '0') === '1',
            'realm' => self::realm($p),
            'protocol' => $protocol,
            'port' => $port > 0 ? $port : self::defaultPort($protocol),
            'verify' => $verify,
            'ca_file' => $ca ?? self::SYSTEM_CA,
            'poll_interval' => (int)($v['poll_interval'] ?? 10),
            'idle_timeout' => (int)($v['idle_timeout'] ?? 480) * 60,
            'logon_history' => (int)($v['logon_history'] ?? 8) * 3600,
            'ignore_users' => $lines('ignore_users'),
            'ignore_addresses' => $lines('ignore_addresses'),
            /* networks as they are, address objects as pf tables (expanded by the collector) */
            'multiuser_hosts' => $lines('multiuser_hosts'),
            'member_servers' => array_values(array_unique(array_diff($members, $dcs))),
            'member_server_objects' => array_values(array_unique($memberObjects)),
            'workstation_check' => ($v['workstation_check'] ?? '0') === '1',
            'check_interval' => max(1, (int)($v['check_interval'] ?? 5)) * 60,
            'unverified' => ($v['unverified'] ?? '') === 'drop' ? 'drop' : 'keep',
            'ldap' => self::ldap($p),
        ];
    }

    /** @return int WinRM port of a protocol when none is set */
    public static function defaultPort(string $protocol): int
    {
        return $protocol === 'http' ? 5985 : 5986;
    }

    /** @return array detection values of a model source (FIELDS) */
    public static function values($node): array
    {
        $result = [];
        foreach (self::FIELDS as $f) {
            $result[$f] = (string)$node->$f;
        }
        return $result;
    }

    /** @return array collector configuration (see class description) */
    public static function config(): array
    {
        $servers = Servers::all();
        $result = ['enabled' => false, 'multiuser_hosts' => [], 'sources' => [], 'groups' => [], 'remote_users' => []];
        foreach ((new PolicyUserLogon())->sources->source->iterateItems() as $node) {
            $p = self::ldapByRefid($servers, (string)$node->server);
            if ($p === null) {
                continue;
            }
            $src = self::source($p, self::values($node));
            $result['sources'][] = $src;
            if ($src['enabled']) {
                $result['enabled'] = true;
                $result['multiuser_hosts'] = array_values(array_unique(array_merge($result['multiuser_hosts'], $src['multiuser_hosts'])));
            }
        }
        usort($result['sources'], fn($a, $b) => strcasecmp($a['name'], $b['name']));
        $users = new PolicyUser();
        foreach ($users->users->user->iterateItems() as $uuid => $user) {
            if ((string)$user->type === 'ldap' && !empty((string)$user->enabled) && !Authenticator::expired($user)) {
                $result['remote_users'][] = ['uuid' => $uuid, 'server' => (string)$user->server,
                    'name' => (string)$user->remote_name !== '' ? (string)$user->remote_name : (string)$user->name];
            }
        }
        foreach ($users->groups->group->iterateItems() as $group) {
            $result['groups'][] = [
                'name' => (string)$group->name,
                'type' => (string)$group->type,
                'members' => array_values(array_filter(explode(',', (string)$group->members), 'strlen')),
                'remote' => PolicyUser::parseRemote((string)$group->remote),
            ];
        }
        return $result;
    }

    private static function write(string $path, array $data): void
    {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $old = umask(0077);
        file_put_contents($path . '.tmp', json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        umask($old);
        chmod($path . '.tmp', 0600);
        rename($path . '.tmp', $path);
    }

    /** write CONFIG (0600); @return bool collector needed */
    public static function export(): bool
    {
        $cfg = self::config();
        self::write(self::CONFIG, $cfg);
        return $cfg['enabled'];
    }

    /** write TEST_CONFIG (0600) with one source for the connection test of the editor */
    public static function exportTest(array $source): void
    {
        self::write(self::TEST_CONFIG, ['sources' => [$source]]);
    }
}
