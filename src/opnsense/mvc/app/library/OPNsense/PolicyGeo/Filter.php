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

namespace OPNsense\PolicyGeo;

use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Category;
use OPNsense\Firewall\Util;
use OPNsense\Policy\LocalIn;
use OPNsense\Policy\LocalInCompiler;

/**
 * Geo Blocking profiles (Security Profiles > Geo Blocking): tables (managed aliases) and pf rules, see
 * boundgate/docs-internal/geoip-filter-design.md.
 *
 * Tables per enabled profile (id = first 8 hex digits of its uuid):
 *   pol_gf_<id>   geoip alias, the listed countries
 *   pol_gfx_<id>  network alias, never blocked: private / special ranges + the profile's exceptions
 *   pol_gf_never  network alias, the "Never lock out" list (while Geo Blocking filters traffic to the firewall)
 * pf can not match a policy's addresses, a country table and an exemption table on one side of one rule, so the
 * conditions are chained with inline anchors: the outer anchor carries the match (a firewall policy, see
 * \OPNsense\Policy\PolicyCompiler::geoRules(); a Local-In policy, \OPNsense\Policy\LocalInCompiler; an interface of
 * the Local-In Geo Blocking setting, compileLocal()). Block rules carry the label "geo:<id>:..." (counters). The filter
 * log only names the innermost anchor of a logged rule, so that anchor names kind, profile and policy (anchorName()).
 * @package OPNsense\PolicyGeo
 */
class Filter
{
    const PREFIX = 'pol_gf_';
    const EXEMPT_PREFIX = 'pol_gfx_';
    const NEVER = 'pol_gf_never';
    const MARKER = '(managed automatically)';
    const CATEGORY = 'Policy & Objects';
    /* filter anchor of the Local-In Geo Blocking setting, referenced before "ospolicy" and "ospolicy_local" */
    const ANCHOR = 'ospolicy_geo';
    const TABLE_DIR = '/var/db/aliastables';
    /* never blocked: no country (private, special and multicast ranges); DHCPv6 / ND use link-local */
    const NEVER_BLOCKED = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
        '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8',
    ];

    /** @var array|null uuid => profile info, see profiles() */
    private static $cache = null;

    /**
     * @param string $uuid profile uuid
     * @return string id of the tables and labels (8 hex digits)
     */
    public static function id(string $uuid): string
    {
        return substr(str_replace('-', '', strtolower($uuid)), 0, 8);
    }

    /**
     * @param string $table alias name
     * @return bool the alias updater loaded entries (its content file is not empty)
     */
    public static function tableReady(string $table): bool
    {
        $file = self::TABLE_DIR . '/' . $table . '.txt';
        return is_file($file) && filesize($file) > 0;
    }

    /**
     * @return array entries of the "Never lock out" list (System > Settings > Login lockout)
     */
    public static function neverLockout(): array
    {
        $cfg = Config::getInstance()->object();
        $value = (string)($cfg->OPNsense->Policy->Lockout->whitelist ?? '');
        return PolicyGeo::entries($value);
    }

    /**
     * @param bool $refresh reload from the configuration
     * @return array uuid => [uuid, id, name, enabled, mode, direction, log, countries, exceptions, geo, exempt
     *               (table names), ready (country table loaded)]
     */
    public static function profiles(bool $refresh = false): array
    {
        if (self::$cache !== null && !$refresh) {
            return self::$cache;
        }
        self::$cache = [];
        foreach ((new PolicyGeo())->profiles->profile->iterateItems() as $uuid => $node) {
            $id = self::id($uuid);
            self::$cache[$uuid] = [
                'uuid' => $uuid,
                'id' => $id,
                'name' => (string)$node->name,
                'enabled' => !empty((string)$node->enabled),
                'mode' => (string)$node->mode === 'allow' ? 'allow' : 'block',
                'direction' => (string)$node->direction ?: 'source',
                'log' => !empty((string)$node->log),
                'countries' => PolicyGeo::entries((string)$node->countries),
                'exceptions' => PolicyGeo::entries((string)$node->exceptions),
                'geo' => self::PREFIX . $id,
                'exempt' => self::EXEMPT_PREFIX . $id,
                'ready' => self::tableReady(self::PREFIX . $id),
            ];
        }
        return self::$cache;
    }

    /**
     * Profile of a firewall or Local-In policy, for the compilers.
     * @param string $uuid profile uuid
     * @param bool $local traffic to the firewall (needs the "Never lock out" table as well)
     * @return array|null profiles() entry; null when none, missing, disabled, or a table the rules rely on is not
     *                    loaded yet (an empty Allow-list table would block everything: fail open until it is)
     */
    public static function forPolicy(string $uuid, bool $local = false): ?array
    {
        if ($uuid === '') {
            return null;
        }
        $info = self::profiles()[$uuid] ?? null;
        if ($info === null || !$info['enabled']) {
            return null;
        }
        if (!self::usable($info, $local)) {
            syslog(LOG_WARNING, sprintf('geo blocking: tables of profile %s not loaded yet, not applied', $info['name']));
            return null;
        }
        return $info;
    }

    /**
     * @param array $info profiles() entry
     * @param bool $local also the "Never lock out" table (traffic of the firewall itself)
     * @return bool every table the rules of the profile rely on is loaded
     */
    public static function usable(array $info, bool $local = false): bool
    {
        if ($info['mode'] === 'allow' && !$info['ready']) {
            return false;
        }
        if (!self::tableReady($info['exempt'])) {
            return false;
        }
        return !$local || empty(self::neverLockout()) || self::tableReady(self::NEVER);
    }

    /**
     * Name of the innermost anchor of a block rule. The filter log only reports that name (at most 15 characters),
     * so it identifies the block: "g" + kind (s / d: firewall policy, source / destination checked; i / o: to / from
     * the firewall) + the first 6 hex digits of the profile id + for policies (firewall or Local-In) the first 6 hex
     * digits of the policy uuid. Read by the Log & Report collector (scripts/policylog/lib/geoblock.py).
     * @param string $kind s | d | i | o
     * @param string $id profile id
     * @param string $policy policy uuid ('' for the Local-In Geo Blocking setting)
     * @return string
     */
    public static function anchorName(string $kind, string $id, string $policy = ''): string
    {
        return 'g' . $kind . substr($id, 0, 6) . ($policy !== '' ? substr(str_replace('-', '', strtolower($policy)), 0, 6) : '');
    }

    /**
     * Inner anchors and block rules of one profile (inside the anchor that carries the match).
     * @param array $info profiles() entry
     * @param string $dir in | out
     * @param array $sides list of source / destination (the address that is checked)
     * @param string $label rule label
     * @param string $indent indentation
     * @param string $policy policy uuid (anchor name, '' for the Local-In Geo Blocking setting)
     * @param bool $local traffic to / from the firewall (anchor kind i / o)
     * @return array pf lines
     */
    public static function blockLines(array $info, string $dir, array $sides, string $label, string $indent = '    ', string $policy = '', bool $local = false): array
    {
        $lines = [];
        $geo = ($info['mode'] === 'allow' ? '! ' : '') . '<' . $info['geo'] . '>';
        foreach ($sides as $side) {
            $kw = $side === 'destination' ? 'to' : 'from';
            $kind = $local ? ($dir === 'in' ? 'i' : 'o') : ($side === 'destination' ? 'd' : 's');
            $lines[] = sprintf('%sanchor "%s" %s ! <%s> {', $indent, self::anchorName($kind, $info['id'], $policy), $kw, $info['exempt']);
            $lines[] = sprintf(
                '%s    block %s %squick %s %s label "%s"',
                $indent,
                $dir,
                $info['log'] ? 'log ' : '',
                $kw,
                $geo,
                \OPNsense\Policy\PolicyCompiler::label($label)
            );
            $lines[] = $indent . '}';
        }
        return $lines;
    }

    /**
     * Rules of a Local-In policy with a Geo Blocking profile: in front of the policy, its own match ($head, the
     * opening of an inline anchor), the "Never lock out" list exempt, the source (the remote side) checked.
     * @param array $info profiles() entry (forPolicy($uuid, true))
     * @param string $head e.g. 'anchor "gl1" in inet proto tcp from any to any port 443 tagged ospolicy_local'
     * @param string $policy Local-In policy uuid
     * @return string multi-line anchor
     */
    public static function localPolicyAnchor(array $info, string $head, string $policy): string
    {
        $lines = [$head . ' {'];
        $indent = '    ';
        $never = !empty(self::neverLockout());
        if ($never) {
            $lines[] = sprintf('    anchor "m" from ! <%s> {', self::NEVER);
            $indent = '        ';
        }
        $lines = array_merge($lines, self::blockLines($info, 'in', ['source'], sprintf('geo:%s:%s', $info['id'], $policy), $indent, $policy, true));
        if ($never) {
            $lines[] = '    }';
        }
        $lines[] = '}';
        return implode("\n", $lines);
    }

    /**
     * @param array $info profiles() entry
     * @return array sides of a policy's traffic the profile checks
     */
    public static function sides(array $info): array
    {
        if ($info['direction'] === 'both') {
            return ['source', 'destination'];
        }
        return [$info['direction'] === 'destination' ? 'destination' : 'source'];
    }

    /**
     * Local-In model in effect: with unapplied Local-In changes (and no apply waiting for its confirmation) the last
     * confirmed one, like policy_firewall_local() compiles, so the Geo Blocking setting follows the Local-In apply
     * with its rollback timer.
     * @return LocalIn
     */
    public static function localInModel(): LocalIn
    {
        if (LocalInCompiler::pending() && !LocalInCompiler::rollbackArmed() && is_file(LocalInCompiler::CONFIRMED_FILE)) {
            $mdl = \OPNsense\Policy\ManagementListen::modelFromXml((string)file_get_contents(LocalInCompiler::CONFIRMED_FILE));
            if ($mdl !== null) {
                return $mdl;
            }
        }
        return new LocalIn();
    }

    /**
     * @param LocalIn|null $mdl Local-In model (default localInModel())
     * @return array ['profile' => uuid, 'interfaces' => [ifkey], 'out' => bool] of the Local-In Geo Blocking setting
     */
    public static function localSetting(?LocalIn $mdl = null): array
    {
        $mdl = $mdl ?? self::localInModel();
        $general = $mdl->general;
        return [
            'profile' => isset($general->geo_profile) ? (string)$general->geo_profile : '',
            'interfaces' => isset($general->geo_interfaces) ? PolicyGeo::entries((string)$general->geo_interfaces) : [],
            'out' => isset($general->geo_out) && !empty((string)$general->geo_out),
        ];
    }

    /**
     * Rules of the Local-In Geo Blocking setting (anchor ANCHOR, evaluated before the firewall and Local-In
     * policies, also while the Local-In policies are off): per selected interface, inbound to (self) (remote =
     * source) and, optionally, outbound from (self) (remote = destination). The connected networks of the interface
     * and the "Never lock out" list are always exempt.
     * The outbound check leaves out the connections of the web proxy (user PROXY_USER): they carry the clients'
     * forwarded web traffic (proxy-based policies, transparent redirect), which the firewall policies decide, not
     * traffic of the firewall itself. Checking them blocked proxied clients to every country outside an Allow-list
     * (connect error EACCES, proxy error page) although their policy allows the destination. ICMP / non-socket
     * packets have no user and still match (pf "user !=" matches an unknown user).
     * @param array $ifmap interface key => ['if' => device, ...]
     * @return string anchor text
     */
    public static function compileLocal(array $ifmap): string
    {
        $lines = ['# generated by Geo Blocking (Policy & Objects > Local-In Policy, Geo Blocking), do not edit'];
        $setting = self::localSetting();
        self::profiles(true);
        $info = $setting['profile'] !== '' && !empty($setting['interfaces']) ? self::forPolicy($setting['profile'], true) : null;
        if ($info === null) {
            if ($setting['profile'] !== '') {
                $lines[] = '# profile missing, disabled or its tables are not loaded yet';
            }
            return implode("\n", $lines) . "\n";
        }
        $never = !empty(self::neverLockout());
        $proxyUser = class_exists('OPNsense\\PolicyProxy\\ProxyConfig')
            ? ' user != ' . \OPNsense\PolicyProxy\ProxyConfig::PROXY_USER : '';
        foreach ($setting['interfaces'] as $ifkey) {
            $device = $ifmap[$ifkey]['if'] ?? '';
            if ($device === '' || !preg_match('/^[a-zA-Z0-9_.]+$/', $device)) {
                continue;
            }
            $lines[] = sprintf('# %s on %s', preg_replace('/[\r\n]+/', ' ', $info['name']), $ifkey);
            $lines[] = sprintf('anchor "l%s_%s" in on %s from ! (%s:network) to (self) {', $info['id'], $ifkey, $device, $device);
            $indent = '    ';
            if ($never) {
                $lines[] = sprintf('    anchor "m" from ! <%s> {', self::NEVER);
                $indent = '        ';
            }
            foreach (self::blockLines($info, 'in', ['source'], sprintf('geo:%s:in:%s', $info['id'], $ifkey), $indent, '', true) as $line) {
                $lines[] = $line;
            }
            if ($never) {
                $lines[] = '    }';
            }
            $lines[] = '}';
            if ($setting['out']) {
                $lines[] = sprintf('anchor "o%s_%s" out on %s from (self) to ! (%s:network)%s {', $info['id'], $ifkey, $device, $device, $proxyUser);
                foreach (self::blockLines($info, 'out', ['destination'], sprintf('geo:%s:out:%s', $info['id'], $ifkey), '    ', '', true) as $line) {
                    $lines[] = $line;
                }
                $lines[] = '}';
            }
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * Load the anchor of the Local-In Geo Blocking setting. Never fails closed: on an error the anchor is emptied
     * (the traffic is then decided by the Local-In / stock rules as without it).
     * @param array $ifmap interface mapping
     * @return string|null error
     */
    public static function loadLocal(array $ifmap): ?string
    {
        $text = self::compileLocal($ifmap);
        $file = tempnam('/tmp', 'ospolicy_geo');
        file_put_contents($file, $text);
        $output = [];
        exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg(self::ANCHOR), escapeshellarg($file)), $output, $rc);
        @unlink($file);
        if ($rc != 0) {
            exec(sprintf('/sbin/pfctl -a %s -F rules 2>&1', escapeshellarg(self::ANCHOR)));
            $error = implode(' ', array_slice($output, 0, 3));
            syslog(LOG_ERR, 'geo blocking: firewall rules refused, not filtered: ' . $error);
            return $error;
        }
        /* inline anchors of an earlier ruleset that are not referenced any more */
        preg_match_all('/^anchor "([^"]+)"/m', $text, $m);
        $children = [];
        exec(sprintf('/sbin/pfctl -a %s -sA 2>/dev/null', escapeshellarg(self::ANCHOR)), $children);
        foreach (array_reverse($children) as $child) {
            /* deepest first: an anchor goes away once it and its children are empty */
            $path = substr(trim($child), strlen(self::ANCHOR) + 1);
            $top = explode('/', $path)[0];
            if ($top !== '' && !in_array($top, $m[1], true)) {
                exec(sprintf('/sbin/pfctl -a %s -F rules 2>/dev/null', escapeshellarg(self::ANCHOR . '/' . $path)));
            }
        }
        return null;
    }

    /**
     * Would a profile on these interfaces block a client of the firewall (the administrator's own connection)?
     * Order as the rules: never-blocked ranges, exceptions, "Never lock out" list, the connected network of the
     * interface the connection arrives on, then the country.
     * @param string $profile profile uuid
     * @param array $interfaces interface keys the profile applies to (null: any, Local-In policies)
     * @param string $client client address
     * @param string $server address the client connected to
     * @return array {address, country, country_name, interface, affected, blocked, reason}
     */
    public static function checkClient(string $profile, ?array $interfaces, string $client, string $server): array
    {
        $result = ['address' => $client, 'country' => '', 'country_name' => '', 'interface' => '', 'affected' => false,
            'blocked' => false, 'reason' => ''];
        $info = self::profiles(true)[$profile] ?? null;
        if (!Util::isIpAddress($client) || $info === null) {
            $result['reason'] = $info === null ? 'no_profile' : 'unknown';
            return $result;
        }
        $ifkey = self::arrivalInterface($server, $client);
        $result['interface'] = $ifkey;
        $result['affected'] = $info['enabled'] && ($interfaces === null || ($ifkey !== '' && in_array($ifkey, $interfaces, true)));
        $never = self::neverLockout();
        $tables = [];
        foreach (array_merge($info['exceptions'], $never) as $entry) {
            if (!Util::isIpAddress($entry) && !Util::isSubnet($entry) && preg_match('/^[A-Za-z0-9_]{1,31}$/', $entry)) {
                $tables[] = $entry;
            }
        }
        $data = json_decode((string)(new Backend())->configdpRun('policy_geo check', [$client, implode(',', array_unique($tables)) ?: '-']), true);
        $data = is_array($data) ? $data : [];
        $result['country'] = (string)($data['country'] ?? '');
        $result['country_name'] = (string)($data['country_name'] ?? '');
        $matches = function (array $entries) use ($client, $data) {
            foreach ($entries as $entry) {
                if ($entry === $client || (Util::isSubnet($entry) && Util::isIPInCIDR($client, $entry)) || !empty($data['tables'][$entry])) {
                    return true;
                }
            }
            return false;
        };
        $private = false;
        foreach (self::NEVER_BLOCKED as $net) {
            $private = $private || Util::isIPInCIDR($client, $net);
        }
        $listed = in_array($result['country'], $info['countries'], true);
        if ($private) {
            $result['reason'] = 'private';
        } elseif ($matches($info['exceptions'])) {
            $result['reason'] = 'exception';
        } elseif ($matches($never)) {
            $result['reason'] = 'never_lockout';
        } elseif ($interfaces !== null && self::onConnectedNetwork($client, $ifkey)) {
            $result['reason'] = 'connected';
        } elseif ($info['mode'] === 'allow' ? !$listed : $listed) {
            $result['reason'] = $result['country'] === '' ? 'no_country' : 'country';
            $result['blocked'] = $result['affected'];
        } else {
            $result['reason'] = 'allowed';
        }
        return $result;
    }

    /**
     * @return string interface key a connection to $server from $client arrives on ('' when unknown)
     */
    private static function arrivalInterface(string $server, string $client): string
    {
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if ($server !== '' && ((string)$node->ipaddr === $server || (string)$node->ipaddrv6 === $server)) {
                return (string)$ifkey;
            }
        }
        $out = [];
        exec(sprintf('/sbin/route -n get %s %s 2>/dev/null', strpos($client, ':') !== false ? '-inet6' : '-inet', escapeshellarg($client)), $out);
        foreach ($out as $line) {
            if (preg_match('/^\s*interface:\s*(\S+)/', $line, $m)) {
                foreach ($cfg->interfaces->children() as $ifkey => $node) {
                    if ((string)$node->if === $m[1]) {
                        return (string)$ifkey;
                    }
                }
            }
        }
        return '';
    }

    /**
     * @return bool the client is on a connected network of the interface (always exempt)
     */
    private static function onConnectedNetwork(string $ip, string $ifkey): bool
    {
        if ($ifkey === '') {
            return false;
        }
        $node = Config::getInstance()->object()->interfaces->$ifkey ?? null;
        if ($node === null) {
            return false;
        }
        foreach ([[(string)$node->ipaddr, (string)$node->subnet], [(string)$node->ipaddrv6, (string)$node->subnetv6]] as [$addr, $bits]) {
            if (Util::isIpAddress($addr) && ctype_digit($bits) && Util::isIPInCIDR($ip, $addr . '/' . $bits)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return bool traffic to the firewall is geo blocked (Local-In setting or a Local-In policy with a profile)
     */
    private static function localUse(): bool
    {
        $cfg = Config::getInstance()->object();
        $localin = $cfg->OPNsense->Policy->LocalIn ?? null;
        if ($localin === null) {
            return false;
        }
        if (trim((string)($localin->general->geo_profile ?? '')) !== '') {
            return true;
        }
        foreach ($localin->policies->policy ?? [] as $policy) {
            if (trim((string)($policy->geoip_profile ?? '')) !== '') {
                return true;
            }
        }
        return false;
    }

    /* ------------------------------------------------------------------------------------------------ */
    /* managed aliases                                                                                   */
    /* ------------------------------------------------------------------------------------------------ */

    /**
     * @param \OPNsense\Base\FieldTypes\BaseField $alias alias node
     * @return bool alias is owned by this module
     */
    public static function isManaged($alias): bool
    {
        /* pol_gf_<id>, pol_gfx_<id>, pol_gf_never */
        return str_starts_with((string)$alias->name, 'pol_gf') && str_ends_with((string)$alias->description, self::MARKER);
    }

    /**
     * @param PolicyGeo $mdl
     * @return array alias name => alias fields, for every enabled profile
     */
    public static function wanted(PolicyGeo $mdl): array
    {
        $result = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $node) {
            if (empty((string)$node->enabled)) {
                continue;
            }
            $id = self::id($uuid);
            $result[self::PREFIX . $id] = [
                'type' => 'geoip',
                'content' => str_replace(',', "\n", (string)$node->countries),
                'proto' => 'IPv4,IPv6',
                'description' => sprintf('Geo Blocking %s: countries %s', (string)$node->name, self::MARKER),
            ];
            $result[self::EXEMPT_PREFIX . $id] = [
                'type' => 'network',
                'content' => implode("\n", array_merge(self::NEVER_BLOCKED, PolicyGeo::entries((string)$node->exceptions))),
                'proto' => '',
                'description' => sprintf('Geo Blocking %s: never blocked %s', (string)$node->name, self::MARKER),
            ];
        }
        $never = self::neverLockout();
        if (self::localUse() && !empty($never)) {
            $result[self::NEVER] = [
                'type' => 'network',
                'content' => implode("\n", $never),
                'proto' => '',
                'description' => sprintf('Geo Blocking: never lock out list %s', self::MARKER),
            ];
        }
        foreach ($result as &$fields) {
            $fields += ['path_expression' => '', 'updatefreq' => ''];
        }
        return $result;
    }

    /**
     * Bring the managed aliases in line with the profiles (in-memory config, the caller's save persists).
     * @param PolicyGeo $mdl
     * @throws UserException when an alias would be invalid
     */
    public static function sync(PolicyGeo $mdl): void
    {
        $wanted = self::wanted($mdl);
        $aliases = new Alias();
        $category = null;
        $changed = false;
        $obsolete = [];
        $seen = [];
        foreach ($aliases->aliases->alias->iterateItems() as $uuid => $alias) {
            $name = (string)$alias->name;
            if (!self::isManaged($alias)) {
                continue;
            } elseif (isset($wanted[$name]) && !isset($seen[$name])) {
                $seen[$name] = true;
                foreach ($wanted[$name] + ['enabled' => '1'] as $field => $value) {
                    if ((string)$alias->$field !== $value) {
                        $alias->$field = $value;
                        $changed = true;
                    }
                }
            } else {
                /* no longer wanted, or a duplicate */
                $obsolete[] = $uuid;
            }
        }
        foreach ($obsolete as $uuid) {
            $aliases->aliases->alias->del($uuid);
            $changed = true;
        }
        foreach (array_diff_key($wanted, $seen) as $name => $fields) {
            $category = $category ?? self::categoryUuid();
            $aliases->aliases->alias->Add()->setNodes($fields + ['enabled' => '1', 'name' => $name, 'categories' => $category]);
            $changed = true;
        }
        if (!$changed) {
            return;
        }
        $errors = [];
        foreach ($aliases->performValidation() as $msg) {
            if (!str_ends_with($msg->getField(), '.categories')) {
                $errors[] = $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            throw new UserException(implode("\n", array_unique($errors)), gettext('Geo Blocking'));
        }
        $aliases->serializeToConfig(false, true);
    }

    /**
     * uuid of the "Policy & Objects" alias category, created when missing
     */
    private static function categoryUuid(): string
    {
        $mdl = new Category();
        foreach ($mdl->categories->category->iterateItems() as $uuid => $category) {
            if ((string)$category->name == self::CATEGORY) {
                return $uuid;
            }
        }
        $node = $mdl->categories->category->Add();
        $node->name = self::CATEGORY;
        $mdl->serializeToConfig();
        return $node->getAttribute('uuid');
    }

    /**
     * Tables the enabled profiles need that are not loaded yet.
     * @return array alias names
     */
    public static function pendingTables(): array
    {
        $result = [];
        foreach (self::profiles(true) as $info) {
            if (!$info['enabled']) {
                continue;
            }
            foreach ([$info['geo'], $info['exempt']] as $table) {
                if (!self::tableReady($table)) {
                    $result[] = $table;
                }
            }
        }
        if (self::localUse() && !empty(self::neverLockout()) && !self::tableReady(self::NEVER)) {
            $result[] = self::NEVER;
        }
        return $result;
    }

    /**
     * Load the managed tables (alias updater). The updater runs only once at a time (a reload may have started one
     * in the background), so wait for the tables of the profiles, at most 45 seconds.
     * @return array|null answer of the updater
     */
    public static function fillTables(): ?array
    {
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Filter');
        $response = json_decode((string)$backend->configdRun('filter refresh_aliases'), true);
        for ($i = 0; $i < 45 && !empty(self::pendingTables()); $i++) {
            sleep(1);
            clearstatcache();
            if ($i == 10) {
                $backend->configdRun('filter refresh_aliases');
            }
        }
        return is_array($response) ? $response : null;
    }

    /**
     * Apply: load the aliases, the policies and the firewall rules (filter reload, no service restarts). Rules
     * that wait for a table are compiled once more after the alias updater filled it.
     * @return array ['status' => ok | error, 'messages' => [...], 'pending' => [tables still empty]]
     */
    public static function apply(): array
    {
        $backend = new Backend();
        $before = self::pendingTables();
        $backend->configdRun('filter reload skip_alias');
        $response = self::fillTables();
        $backend->configdRun('cron restart', true);
        $after = self::pendingTables();
        if (!empty(array_diff($before, $after))) {
            /* tables filled now: compile the rules that waited for them */
            $backend->configdRun('filter reload skip_alias');
        }
        $messages = is_array($response) && !empty($response['messages']) ? $response['messages'] : [];
        return ['status' => empty($messages) ? 'ok' : 'error', 'messages' => $messages, 'pending' => $after];
    }
}
