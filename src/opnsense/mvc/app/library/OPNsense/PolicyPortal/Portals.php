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

namespace OPNsense\PolicyPortal;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\PolicyCompiler;
use OPNsense\Policy\ServiceResolver;

/**
 * Captive portal per interface (Network > Interfaces, Security mode) on top of the stock captive portal engine.
 *
 * Every enabled interface entry of PolicyPortal is one stock zone (OPNsense/captiveportal) with:
 *  - the interface, authentication server "Firewall Users" (PolicyUser\Authenticator, our user groups decide, see
 *    authenticate()), idle / hard timeout, concurrent logins, accounting on (interim 60 s: identity store refresh),
 *  - allowed addresses / MAC addresses: the Network Exemptions without services whose source or destination are plain
 *    addresses (the stock zone table <__captiveportal_zone_N> then holds them), the external portal host when it is an
 *    address; exemptions with services are enforced by the policy anchor only (filterRules()),
 *  - its own login page template (stock template zip: our page, portal.json with the message / redirect settings),
 *  - CORS "listed" with the external portal's origin (the external page posts to the zone's logon API).
 * Zones and templates made here carry the description prefix MANAGED and are left out of the stock zone list.
 *
 * Firewall: the stock zone rules stay on (fallback while the policy engine is off). With the policy engine the anchors
 * at the head of the ruleset decide first, so the portal is repeated there (PolicyCompiler):
 *  - rdr-anchor: "no rdr" for HTTP / HTTPS to the firewall itself (GUI, never captured; unlike the stock zone, whose
 *    RFC 8908 redirect of HTTPS to the firewall would capture the GUI), then unauthenticated HTTP to the zone's
 *    redirect listener (9000 + zone), before the security profile redirects (first match wins),
 *  - filter: forwarded traffic of unauthenticated sources (tag pin_<if>) is re-tagged, Network Exemptions restore
 *    the admission tag, the rest is blocked; authenticated clients continue with the policies (the portal only
 *    authenticates, the policies still filter). Traffic to the firewall itself is never touched (Local-In decides).
 *  - Local-In: the portal listeners (8000 + zone, 9000 + zone) and DNS of the firewall as implicit system services
 *    of the interface (LocalInCompiler::environment()).
 */
class Portals
{
    const MANAGED = 'Interface portal ';
    const AUTH_SERVER = 'Firewall Users';
    const ACCT_INTERVAL = 60;
    const HTDOCS = '/usr/local/opnsense/scripts/policy_portal/htdocs';
    const SESSION_SCRIPT = '/usr/local/opnsense/scripts/policy_portal/session.py';
    const TAG_PREFIX = 'pcp_';

    /**
     * @return array ifkey => ['zoneid' => int, 'zone' => uuid, 'exemptions' => [...], 'descr' => name] of the enabled
     *               interface portals with a stock zone, read from the configuration (compilers, status)
     */
    public static function active(): array
    {
        $cfg = Config::getInstance()->object();
        $zones = [];
        foreach ($cfg->xpath('//OPNsense/captiveportal/zones/zone') ?: [] as $zone) {
            if ((string)$zone->enabled === '1') {
                $zones[(string)$zone['uuid']] = (int)$zone->zoneid;
            }
        }
        $result = [];
        foreach ($cfg->xpath('//OPNsense/PolicyPortal/portals/portal') ?: [] as $node) {
            $uuid = (string)$node->zone;
            if ((string)$node->enabled !== '1' || !isset($zones[$uuid])) {
                continue;
            }
            $ifkey = (string)$node->ifkey;
            $result[$ifkey] = [
                'zoneid' => $zones[$uuid],
                'zone' => $uuid,
                'exemptions' => PolicyPortal::exemptions($node),
                'descr' => self::interfaceName($ifkey),
                /* HTTPS login listener: a certificate is set on the stock zone */
                'https' => (string)$node->https === '1' && trim((string)($cfg->xpath(sprintf('//OPNsense/captiveportal/zones/zone[@uuid="%s"]/certificate', $uuid))[0] ?? '')) !== '' ? '1' : '0',
            ];
        }
        return $result;
    }

    /**
     * @return array stock zone uuids managed by the interface portals
     */
    public static function managedZones(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->xpath('//OPNsense/PolicyPortal/portals/portal') ?: [] as $node) {
            if ((string)$node->zone !== '') {
                $result[] = (string)$node->zone;
            }
        }
        return $result;
    }

    public static function interfaceName(string $ifkey): string
    {
        $node = Config::getInstance()->object()->interfaces->$ifkey ?? null;
        return $node !== null && (string)$node->descr !== '' ? (string)$node->descr : strtoupper($ifkey);
    }

    /* ------------------------------------------------------------------ stock zone mapping */

    /**
     * Bring the stock zones and templates in line with the interface portals (also removes zones of entries that were
     * disabled or whose interface is gone). Saves the configuration when something changed (unless $save is false: the
     * configuration in memory only, for dry runs).
     * @return array ['changed' => bool, 'errors' => [text], 'zones' => int enabled managed zones]
     */
    public static function sync(bool $save = true): array
    {
        $mdl = new PolicyPortal();
        $cp = new \OPNsense\CaptivePortal\CaptivePortal();
        $cfg = Config::getInstance()->object();
        $settings = $cfg->xpath('//OPNsense/PolicyUser/settings');
        $authTimeout = !empty($settings) ? max(1, (int)$settings[0]->auth_timeout) : 5;
        $timeoutType = !empty($settings) ? (string)$settings[0]->timeout_type : 'idle';
        $errors = [];
        $changed = false;
        $wanted = [];
        $count = 0;
        foreach ($mdl->portals->portal->iterateItems() as $uuid => $node) {
            $ifkey = (string)$node->ifkey;
            $ifnode = $cfg->interfaces->$ifkey ?? null;
            $usable = (string)$node->enabled === '1' && $ifnode !== null && !empty((string)$ifnode->enable) &&
                Util::isIpv4Address((string)$ifnode->ipaddr);
            if (!$usable) {
                if ((string)$node->enabled === '1') {
                    $errors[] = sprintf(gettext('Captive portal of %s not applied: the interface needs a manual IPv4 address.'), $ifkey);
                }
                continue;
            }
            /* zone */
            $zone = (string)$node->zone !== '' ? $cp->getNodeByReference('zones.zone.' . (string)$node->zone) : null;
            if ($zone === null) {
                $zone = $cp->zones->zone->Add();
                $node->zone = $zone->getAttribute('uuid');
                $changed = true;
            }
            $wanted[$zone->getAttribute('uuid')] = true;
            /* template */
            $tpl = (string)$node->template !== '' ? $cp->getNodeByReference('templates.template.' . (string)$node->template) : null;
            if ($tpl === null) {
                $tpl = $cp->templates->template->Add();
                $tpl->fileid = bin2hex(random_bytes(16));
                $node->template = $tpl->getAttribute('uuid');
                $changed = true;
            }
            $wanted['tpl:' . $tpl->getAttribute('uuid')] = true;
            $name = self::interfaceName($ifkey);
            [$addresses, $macs] = self::stockExemptions(PolicyPortal::exemptions($node));
            $external = (string)$node->auth_portal === 'external' ? (string)$node->external_url : '';
            $origin = '';
            if ($external !== '' && ($parts = parse_url($external)) && !empty($parts['host'])) {
                $origin = strtolower($parts['scheme'] ?? 'https') . '://' . strtolower($parts['host']) . (!empty($parts['port']) ? ':' . $parts['port'] : '');
                $host = trim($parts['host'], '[]');
                if (Util::isIpAddress($host)) {
                    $addresses[] = $host;
                }
            }
            if ((string)$node->timeout_mode === 'specify') {
                $idle = (int)(string)$node->idle_timeout;
                $hard = (int)(string)$node->hard_timeout;
            } else {
                $idle = $timeoutType === 'hard' ? 0 : $authTimeout;
                $hard = $timeoutType === 'hard' ? $authTimeout : 0;
            }
            $values = [
                'enabled' => '1',
                'interfaces' => $ifkey,
                'disableRules' => '0',
                'authservers' => self::AUTH_SERVER,
                'roaming' => '1',
                'alwaysSendAccountingReqs' => '1',
                'authEnforceGroup' => '',
                'idletimeout' => (string)$idle,
                'hardtimeout' => (string)$hard,
                'concurrentlogins' => (string)$node->concurrent === '1' ? '1' : '0',
                'certificate' => (string)$node->https === '1' ? self::certificate($node) : '',
                'servername' => (string)$node->hostname,
                'corsPolicy' => $origin !== '' ? 'listed' : 'same_origin',
                'corsOrigins' => $origin,
                'allowedAddresses' => implode(',', array_values(array_unique($addresses))),
                'allowedMACAddresses' => implode(',', array_values(array_unique($macs))),
                'extendedPreAuthData' => '0',
                'template' => $tpl->getAttribute('uuid'),
                'description' => self::MANAGED . $name,
            ];
            foreach ($values as $field => $value) {
                if ((string)$zone->$field !== $value) {
                    $zone->$field = $value;
                    $changed = true;
                }
            }
            $content = self::templateContent($node, $name);
            $tplName = self::MANAGED . preg_replace('/[^0-9a-zA-Z._ ]/', '_', $name);
            if ((string)$tpl->content !== $content || (string)$tpl->name !== $tplName) {
                $tpl->content = $content;
                $tpl->name = $tplName;
                $changed = true;
            }
            $count++;
        }
        /* managed zones / templates no longer wanted (portal off, interface gone) */
        $drop = [];
        foreach ($cp->zones->zone->iterateItems() as $uuid => $zone) {
            if (strpos((string)$zone->description, self::MANAGED) === 0 && !isset($wanted[$uuid])) {
                $drop[] = ['zones', $uuid];
            }
        }
        foreach ($cp->templates->template->iterateItems() as $uuid => $tpl) {
            if (strpos((string)$tpl->name, self::MANAGED) === 0 && !isset($wanted['tpl:' . $uuid])) {
                $drop[] = ['templates', $uuid];
            }
        }
        foreach ($drop as [$kind, $uuid]) {
            if ($kind === 'zones') {
                $cp->zones->zone->del($uuid);
            } else {
                $cp->templates->template->del($uuid);
            }
            $changed = true;
        }
        foreach ($mdl->portals->portal->iterateItems() as $node) {
            if ((string)$node->zone !== '' && !isset($wanted[(string)$node->zone])) {
                $node->zone = '';
                $changed = true;
            }
            if ((string)$node->template !== '' && !isset($wanted['tpl:' . (string)$node->template])) {
                $node->template = '';
                $changed = true;
            }
        }
        if ($changed) {
            $invalid = [];
            foreach ($cp->performValidation() as $msg) {
                $invalid[] = sprintf('captive portal %s: %s', $msg->getField(), $msg->getMessage());
            }
            if (!empty($invalid)) {
                return ['changed' => false, 'errors' => array_merge($errors, $invalid), 'zones' => $count];
            }
            $cp->serializeToConfig(false, true);
            $mdl->serializeToConfig(false, true);
            if ($save) {
                Config::getInstance()->save();
            }
        }
        return ['changed' => $changed, 'errors' => $errors, 'zones' => $count];
    }

    /**
     * sync() and, when something changed, the stock services (captive portal, its ipfw accounting) and the filter
     * (policy / Local-In anchors).
     * @param bool $force restart even without changes
     * @param bool $filter reload the filter even when the stock zone did not change (portal settings were saved)
     * @return array sync() result plus 'filter' (AutoApply::filter())
     */
    public static function apply(bool $force = false, bool $filter = false): array
    {
        $result = self::sync();
        $backend = new \OPNsense\Core\Backend();
        if (self::writeDhcpOptions() && (string)(Config::getInstance()->object()->dnsmasq->enable ?? '') === '1') {
            $backend->configdRun('dnsmasq restart');
        }
        if (!$result['changed'] && !$force) {
            if ($filter) {
                /* portal settings only the policy anchor uses (e.g. exemptions with services) */
                $result['filter'] = \OPNsense\Policy\AutoApply::filter();
            }
            return $result;
        }
        $backend->configdRun('template reload OPNsense/IPFW');
        $backend->configdRun('ipfw reload');
        $backend->configdRun('template reload OPNsense/Captiveportal');
        if ((new \OPNsense\CaptivePortal\CaptivePortal())->isEnabled()) {
            $backend->configdRun('captiveportal restart');
        } else {
            $backend->configdRun('captiveportal stop');
        }
        $result['filter'] = \OPNsense\Policy\AutoApply::filter();
        $backend->configdRun('policyportal sync');
        return $result;
    }

    /**
     * @return string certificate refid of the login page: the chosen one, else the GUI certificate
     */
    public static function certificate($node): string
    {
        if ((string)$node->certificate !== '') {
            return (string)$node->certificate;
        }
        $found = Config::getInstance()->object()->xpath('/opnsense/system/webgui/ssl-certref');
        return !empty($found) ? (string)$found[0] : '';
    }

    /**
     * @return array ifkey => ['page' => login page URL, 'api' => RFC 8908 API URL (HTTPS only, else ''), 'api6' => the same
     *               with the interface's IPv6 address when no host name is set] of the active portals
     */
    public static function urls(): array
    {
        $cfg = Config::getInstance()->object();
        $result = [];
        foreach (self::active() as $ifkey => $portal) {
            $node = null;
            foreach ($cfg->xpath('//OPNsense/PolicyPortal/portals/portal') ?: [] as $n) {
                if ((string)$n->ifkey === $ifkey) {
                    $node = $n;
                }
            }
            $ifnode = $cfg->interfaces->$ifkey ?? null;
            if ($node === null || $ifnode === null) {
                continue;
            }
            $https = (string)$node->https === '1' && self::certificate($node) !== '';
            $port = 8000 + $portal['zoneid'];
            $host = (string)$node->hostname !== '' ? (string)$node->hostname : (string)$ifnode->ipaddr;
            $host6 = (string)$node->hostname !== '' ? (string)$node->hostname :
                (Util::isIpv6Address((string)$ifnode->ipaddrv6) ? '[' . (string)$ifnode->ipaddrv6 . ']' : '');
            $base = ($https ? 'https' : 'http') . '://' . $host . ':' . $port;
            $result[$ifkey] = [
                'device' => (string)$ifnode->if,
                'page' => $base . '/index.html',
                'api' => $https ? $base . '/api/captiveportal/access/api' : '',
                'api6' => $https && $host6 !== '' ? 'https://' . $host6 . ':' . $port . '/api/captiveportal/access/api' : '',
            ];
        }
        return $result;
    }

    const DNSMASQ_FILE = '/usr/local/etc/dnsmasq.conf.d/ospolicy_portal.conf';

    /**
     * DHCP option 114 / DHCPv6 option 103 (RFC 8910, captive portal API URI) for the portal interfaces served by the
     * dnsmasq DHCP server; only with the HTTPS login page (the API must be HTTPS).
     * @return bool the file changed (dnsmasq has to be restarted)
     */
    public static function writeDhcpOptions(): bool
    {
        $lines = [];
        foreach (self::urls() as $ifkey => $url) {
            if ($url['api'] !== '') {
                $lines[] = sprintf('dhcp-option=tag:%s,114,"%s"', $url['device'], $url['api']);
            }
            if ($url['api6'] !== '') {
                $lines[] = sprintf('dhcp-option=tag:%s,option6:103,"%s"', $url['device'], $url['api6']);
            }
        }
        $content = empty($lines) ? '' : "# captive portal API (RFC 8910), interface portals of Network > Interfaces; generated\n" .
            implode("\n", $lines) . "\n";
        $current = is_file(self::DNSMASQ_FILE) ? (string)file_get_contents(self::DNSMASQ_FILE) : '';
        if ($content === $current) {
            return false;
        }
        if ($content === '') {
            @unlink(self::DNSMASQ_FILE);
        } elseif (is_dir(dirname(self::DNSMASQ_FILE))) {
            file_put_contents(self::DNSMASQ_FILE, $content);
        } else {
            return false;
        }
        return true;
    }

    /**
     * Network Exemptions the stock zone can hold: without services, one side "any" (or empty), the other side plain
     * addresses / networks (address objects of type host / network, literal addresses) or MAC address objects.
     * @return array [[addresses], [mac addresses]]
     */
    public static function stockExemptions(array $exemptions): array
    {
        $addresses = [];
        $macs = [];
        foreach ($exemptions as $ex) {
            if (!empty($ex['services'])) {
                continue;
            }
            $src = array_values(array_diff($ex['source'], ['any']));
            $dst = array_values(array_diff($ex['destination'], ['any']));
            if (!empty($src) && !empty($dst)) {
                continue;
            }
            foreach (array_merge($src, $dst) as $entry) {
                [$a, $m] = self::expandEntry($entry);
                $addresses = array_merge($addresses, $a);
                $macs = array_merge($macs, $m);
            }
        }
        return [array_values(array_unique($addresses)), array_values(array_unique($macs))];
    }

    /**
     * @return array [[addresses / networks], [MAC addresses]] of an address entry (literal or address object; nested
     *               objects one level deep, FQDNs and dynamic objects are left to the policy anchor)
     */
    private static function expandEntry(string $entry, int $depth = 0): array
    {
        if (Util::isIpAddress($entry) || Util::isSubnet($entry)) {
            return [[$entry], []];
        }
        if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $entry)) {
            return [[], [strtolower($entry)]];
        }
        $found = Config::getInstance()->object()->xpath(sprintf('//OPNsense/Firewall/Alias/aliases/alias[name="%s"]', addslashes($entry)));
        if (empty($found) || $depth > 2 || (string)$found[0]->enabled === '0') {
            return [[], []];
        }
        $alias = $found[0];
        $addresses = [];
        $macs = [];
        foreach (preg_split('/[\n,]/', (string)$alias->content) as $item) {
            $item = trim($item);
            if ($item === '') {
                continue;
            }
            if ((string)$alias->type === 'mac') {
                if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $item)) {
                    $macs[] = strtolower($item);
                }
            } elseif (in_array((string)$alias->type, ['host', 'network'], true)) {
                [$a, $m] = self::expandEntry($item, $depth + 1);
                $addresses = array_merge($addresses, $a);
                $macs = array_merge($macs, $m);
            }
        }
        return [$addresses, $macs];
    }

    /**
     * Login page of the zone: the static page of HTDOCS plus portal.json, as stock template (base64 zip).
     */
    public static function templateContent($node, string $name): string
    {
        $files = [];
        foreach (['index.html', 'portal.css', 'portal.js'] as $file) {
            $path = self::HTDOCS . '/' . $file;
            $files[$file] = is_file($path) ? (string)file_get_contents($path) : '';
        }
        $files['portal.json'] = json_encode([
            'title' => (string)$node->title !== '' ? (string)$node->title : $name,
            'message' => (string)$node->message,
            'disclaimer' => (string)$node->disclaimer === '1',
            'redirect' => (string)$node->redirect,
            'redirect_url' => (string)$node->redirect === 'specific' ? (string)$node->redirect_url : '',
            'portal' => (string)$node->auth_portal,
            'external_url' => (string)$node->auth_portal === 'external' ? (string)$node->external_url : '',
        ], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        return base64_encode(self::zip($files));
    }

    /**
     * minimal zip archive (stored entries), read by the stock overlay_template.py
     */
    private static function zip(array $files): string
    {
        $data = '';
        $dir = '';
        foreach ($files as $name => $content) {
            $crc = crc32($content);
            $len = strlen($content);
            $offset = strlen($data);
            $data .= pack('VvvvvvVVVvv', 0x04034b50, 20, 0, 0, 0, 0x21, $crc, $len, $len, strlen($name), 0) . $name . $content;
            $dir .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, 0, 0, 0, 0x21, $crc, $len, $len, strlen($name), 0, 0, 0, 0, 0, $offset) . $name;
        }
        return $data . $dir . pack('VvvvvVVv', 0x06054b50, 0, 0, count($files), count($files), strlen($dir), strlen($data), 0);
    }

    /* ------------------------------------------------------------------ policy anchor */

    /**
     * Translation rules for the rdr-anchor of the policy engine, in front of the security profile redirects.
     * @param array $devices ifkey => device
     * @param array $ifmap interface mapping
     * @param bool $ipv6 IPv6 allowed
     * @return array rules
     */
    public static function rdrRules(array $devices, array $ifmap, bool $ipv6, array $redirects = []): array
    {
        $lines = [];
        foreach (self::active() as $ifkey => $portal) {
            if (!isset($devices[$ifkey])) {
                continue;
            }
            $dev = $devices[$ifkey];
            $table = '<__captiveportal_zone_' . $portal['zoneid'] . '>';
            $http = 9000 + $portal['zoneid'];
            /* management of the firewall itself is never captured (GUI on 80 / 443) */
            $lines[] = sprintf('no rdr on %s proto tcp from any to (self) port { 80 443 }', $dev);
            /* exempted web traffic of unauthenticated clients takes the security profile redirects (proxy) like any
               other client: those redirects, limited to the exemption, ahead of the portal (see exemptionRedirects()) */
            foreach (self::exemptionRedirects($dev, $portal['exemptions'], $redirects) as $line) {
                $lines[] = $line;
            }
            /* exemptions with services that include web traffic: not redirected to the portal */
            foreach ($portal['exemptions'] as $ex) {
                if (empty($ex['services'])) {
                    continue;
                }
                foreach (self::exemptionSpecs($ex, ['tcp']) as $spec) {
                    if (preg_match('/^proto tcp /', $spec['hosts']) && self::coversPort($spec['hosts'], 80)) {
                        $lines[] = sprintf('no rdr on %s %s%s', $dev, $spec['family'] ? $spec['family'] . ' ' : '', $spec['hosts']);
                    }
                }
            }
            $lines[] = sprintf('rdr on %s inet proto tcp from ! %s to ! %s port 80 -> 127.0.0.1 port %d', $dev, $table, $table, $http);
            $v6 = (string)($ifmap[$ifkey]['ipaddrv6'] ?? '');
            if ($ipv6 && Util::isIpv6Address($v6)) {
                $lines[] = sprintf('rdr on %s inet6 proto tcp from ! %s to ! %s port 80 -> %s port %d', $dev, $table, $table, $v6, $http);
            }
            /* HTTPS of unauthenticated clients (like the reference firewall's HTTPS interception before authentication):
               to the HTTPS login listener, which answers with its certificate (the browser warns about the name) and a
               redirect to the login page; without an HTTPS login page left untranslated, the filter rejects it. Never
               handed to a proxy-based policy's redirect (its tagged pass would admit it before the portal block). */
            $https = (string)($portal['https'] ?? '') === '1';
            if ($https) {
                $lines[] = sprintf('rdr on %s inet proto tcp from ! %s to ! %s port 443 -> 127.0.0.1 port %d', $dev, $table, $table,
                    8000 + $portal['zoneid']);
                if ($ipv6 && Util::isIpv6Address($v6)) {
                    $lines[] = sprintf('rdr on %s inet6 proto tcp from ! %s to ! %s port 443 -> %s port %d', $dev, $table, $table, $v6,
                        8000 + $portal['zoneid']);
                }
            }
            $lines[] = sprintf('no rdr on %s proto tcp from ! %s to ! %s port 443', $dev, $table, $table);
        }
        return $lines;
    }

    /**
     * The security profile redirects of the interface (PolicyCompiler::redirectRules(): "no rdr" exemptions and "rdr ..
     * tag PSEC_n -> proxy" in policy order) repeated for the Network Exemptions that are not in the zone table (with
     * services, or with source and destination), limited to the exemption: source / destination intersected (one side
     * "any" or equal), per TCP port the exemption covers. A "no rdr" that can not be limited is kept as it is (the flow
     * is then not proxied and decided by the filter, fail closed); a redirect that can not be limited is left out.
     * @param string $dev device
     * @param array $exemptions exemptions of the portal
     * @param array $redirects translation rules of the policy anchor
     * @return array rules
     */
    private static function exemptionRedirects(string $dev, array $exemptions, array $redirects): array
    {
        $parsed = [];
        foreach ($redirects as $line) {
            if (preg_match('/^(no rdr|rdr) on (\S+) (inet6?) proto tcp from (\S+) to (\S+) port (\{[^}]*\}|\S+)(.*)$/', $line, $m) && $m[2] === $dev) {
                $ports = array_map('intval', array_filter(preg_split('/[\s{},]+/', $m[6]), 'ctype_digit'));
                $parsed[] = ['no' => $m[1] === 'no rdr', 'family' => $m[3], 'from' => $m[4], 'to' => $m[5], 'ports' => $ports, 'rest' => $m[7]];
            }
        }
        if (empty($parsed)) {
            return [];
        }
        $inter = function (string $a, string $b): ?string {
            if ($a === 'any') {
                return $b;
            }
            return $b === 'any' || $a === $b ? $a : null;
        };
        $lines = [];
        foreach ($exemptions as $ex) {
            $tableOnly = empty($ex['services']) && (empty(array_diff($ex['source'], ['any'])) || empty(array_diff($ex['destination'], ['any'])));
            if ($tableOnly) {
                continue;
            }
            foreach (self::exemptionSpecs($ex, ['tcp']) as $spec) {
                if (!preg_match('/^(?:proto (\S+|\{[^}]*\}) )?from (\S+) to (\S+)(?: port (\{[^}]*\}|\S+))?$/', $spec['hosts'], $m)) {
                    continue;
                }
                [$from, $to] = [$m[2], $m[3]];
                foreach ($parsed as $r) {
                    if (!empty($spec['family']) && $spec['family'] !== $r['family']) {
                        continue;
                    }
                    foreach ($r['ports'] as $port) {
                        if (!self::coversPort($spec['hosts'], $port)) {
                            continue;
                        }
                        $f = $inter($r['from'], $from);
                        $t = $inter($r['to'], $to);
                        if ($f === null || $t === null) {
                            if ($r['no']) {
                                $lines[] = sprintf('no rdr on %s %s proto tcp from %s to %s port %d', $dev, $r['family'], $r['from'], $r['to'], $port);
                            }
                            continue;
                        }
                        $lines[] = sprintf('%s on %s %s proto tcp from %s to %s port %d%s', $r['no'] ? 'no rdr' : 'rdr', $dev, $r['family'], $f, $t, $port, $r['rest']);
                    }
                }
            }
        }
        return array_values(array_unique($lines));
    }

    /**
     * @return bool the "port ..." of the destination in a pf host spec includes the port (no port: all ports)
     */
    private static function coversPort(string $hosts, int $port): bool
    {
        if (!preg_match('/ to \S+(?: port (\S+|\{[^}]*\}))?/', $hosts, $m) || empty($m[1])) {
            return true;
        }
        foreach (preg_split('/[\s{},]+/', $m[1]) as $item) {
            if ($item === '') {
                continue;
            }
            if (preg_match('/^(\d+):(\d+)$/', $item, $r) ? ($port >= (int)$r[1] && $port <= (int)$r[2]) : (int)$item === $port) {
                return true;
            }
        }
        return false;
    }

    /**
     * pf host specs of an exemption ("proto .. from .. to .. port .."), see PolicyCompiler::specs()
     */
    private static function exemptionSpecs(array $ex, ?array $protos = null): array
    {
        /* MAC addresses can not be matched by pf: they are in the zone table (allowed MAC addresses, all addresses of the
           device), entries with only MACs on a side are left to it */
        $isMac = fn($v) => preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $v) === 1;
        $srcList = array_values(array_filter($ex['source'], fn($v) => !$isMac($v)));
        $dstList = array_values(array_filter($ex['destination'], fn($v) => !$isMac($v)));
        if ((empty($srcList) && !empty($ex['source'])) || (empty($dstList) && !empty($ex['destination']))) {
            return [];
        }
        $src = PolicyCompiler::resolveAddresses($srcList ?: ['any'], false, false, 'captive portal exemption source');
        $dst = PolicyCompiler::resolveAddresses($dstList ?: ['any'], false, false, 'captive portal exemption destination');
        if ($src === null || $dst === null) {
            return [];
        }
        $services = !empty($ex['services']) ? ServiceResolver::expand($ex['services']) : [['protocol' => 'any']];
        if ($protos !== null) {
            $services = array_values(array_filter($services, fn($s) => in_array(strtolower($s['protocol'] ?? 'any'), array_merge($protos, ['any', 'tcp/udp']), true)));
        }
        return PolicyCompiler::specs($src[0], false, $dst[0], false, $services);
    }

    /**
     * Filter rules of an interface with a portal, after the admission tag "pin_<ifkey>" and the protections, before
     * the admission rules: unauthenticated forwarded traffic is re-tagged, exemptions restore the admission tag, the
     * rest is blocked.
     * @param string $ifkey interface
     * @param string $device device
     * @param string $admitTag admission tag of the interface (pin_<ifkey>)
     * @return array rules (empty without a portal on the interface)
     */
    public static function filterRules(string $ifkey, string $device, string $admitTag): array
    {
        $portal = self::active()[$ifkey] ?? null;
        if ($portal === null) {
            return [];
        }
        $table = '<__captiveportal_zone_' . $portal['zoneid'] . '>';
        $tag = self::TAG_PREFIX . $ifkey;
        $lines = [sprintf('match in on %s from ! %s to ! %s tagged %s tag %s', $device, $table, $table, $admitTag, $tag)];
        foreach ($portal['exemptions'] as $ex) {
            foreach (self::exemptionSpecs($ex) as $spec) {
                $lines[] = sprintf('match in on %s %s%s tagged %s tag %s', $device, $spec['family'] ? $spec['family'] . ' ' : '',
                    $spec['hosts'], $tag, $admitTag);
            }
        }
        /* reject (TCP reset / ICMP unreachable): browsers and the operating systems' captive portal detection fail fast
           instead of waiting for a timeout */
        $lines[] = sprintf('block return in log quick on %s all tagged %s label "%s"', $device, $tag,
            PolicyCompiler::label('ospolicy:portal:' . $ifkey));
        return $lines;
    }

    /**
     * Local-In implicit services of the portals (LocalInCompiler::environment(), key "vpn" style entries)
     * @param array $ifmap interface mapping
     * @return array [['interface', 'service', 'description', 'hosts', 'port', 'proto']]
     */
    public static function localInServices(array $ifmap): array
    {
        $result = [];
        foreach (self::active() as $ifkey => $portal) {
            if (!isset($ifmap[$ifkey])) {
                continue;
            }
            $ports = sprintf('%d %d', 8000 + $portal['zoneid'], 9000 + $portal['zoneid']);
            $result[] = ['interface' => $ifkey, 'service' => 'CAPTIVE-PORTAL',
                'description' => gettext('Captive portal login page'),
                /* (self): unauthenticated HTTP is redirected to 127.0.0.1, the login page is on the interface address */
                'hosts' => sprintf('proto tcp from any to (self) port { %s }', $ports),
                'port' => str_replace(' ', ', ', $ports), 'proto' => 'TCP'];
            $result[] = ['interface' => $ifkey, 'service' => 'CAPTIVE-PORTAL-DNS',
                'description' => gettext('Captive portal: DNS of the firewall before the login'),
                'hosts' => 'proto { tcp udp } from any to (%dev%) port 53', 'port' => '53', 'proto' => 'TCP/UDP'];
        }
        return $result;
    }

    /* ------------------------------------------------------------------ authentication */

    /**
     * @return string|null zone id when the current request is a captive portal logon (stock AccessController behind
     *                     the zone's lighttpd, header "zoneid")
     */
    public static function portalZone(): ?string
    {
        if (PHP_SAPI === 'cli' || !isset($_SERVER['HTTP_ZONEID'])) {
            return null;
        }
        if (strpos((string)($_SERVER['REQUEST_URI'] ?? ''), '/api/captiveportal/access/') !== 0) {
            return null;
        }
        return ctype_digit((string)$_SERVER['HTTP_ZONEID']) ? (string)$_SERVER['HTTP_ZONEID'] : null;
    }

    /**
     * @return array|null [portal node, interface key] of the interface portal behind a stock zone id
     */
    public static function byZone(string $zoneid): ?array
    {
        foreach (self::active() as $ifkey => $portal) {
            if ((string)$portal['zoneid'] === $zoneid) {
                $mdl = new PolicyPortal();
                $node = $mdl->byInterface($ifkey);
                return $node !== null ? [$node, $ifkey] : null;
            }
        }
        return null;
    }

    /**
     * Sign-in on the portal of an interface: "Allow all": any firewall user (local, remote users, the servers of the
     * user groups, PolicyUser\Authenticator::authenticate); "Restricted to Groups": a user record must end up in one of
     * the groups, otherwise the LDAP / RADIUS servers of each group's remote entries are asked in group order (the
     * logic of the VPN user group, PolicyOvpn\Session::authenticate).
     * @return array ['ok', 'user', 'groups', 'method', 'server', 'reason', 'interface']
     */
    public static function authenticate(string $zoneid, string $username, string $password): array
    {
        $found = self::byZone($zoneid);
        if ($found === null) {
            return ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '', 'interface' => '',
                'reason' => 'zone ' . $zoneid . ' is not an interface portal'];
        }
        [$node, $ifkey] = $found;
        $auth = new \OPNsense\PolicyUser\Authenticator();
        $mdl = new \OPNsense\PolicyUser\PolicyUser();
        $name = self::interfaceName($ifkey);
        if ((string)$node->user_access !== 'groups') {
            $result = $auth->authenticate($username, $password);
            return $result + ['interface' => $name];
        }
        $wanted = PolicyPortal::groupNames($node);
        $lower = array_map('strtolower', $wanted);
        if ($mdl->getUserByName($username) !== null) {
            $result = $auth->authenticate($username, $password);
            $result['matched'] = array_values(array_filter($result['groups'], fn($g) => in_array(strtolower($g), $lower, true)));
            if ($result['ok'] && empty($result['matched'])) {
                $result['ok'] = false;
                $result['reason'] = sprintf('not in the user groups of the portal (%s; groups: %s)', implode(', ', $wanted),
                    implode(', ', $result['groups']) ?: 'none');
            }
            return $result + ['interface' => $name];
        }
        $reason = 'no server of the portal\'s user groups accepted the credentials';
        foreach ($wanted as $gname) {
            $group = $mdl->getGroupByName($gname);
            if ($group === null) {
                continue;
            }
            $res = $auth->authenticateInGroup($username, $password, $group->getAttributes()['uuid']);
            if ($res['ok']) {
                $type = \OPNsense\PolicyUser\Servers::all()[$res['server']]['type'] ?? '';
                return ['ok' => true, 'user' => $username, 'groups' => $res['groups'], 'server' => $res['server'],
                    'matched' => array_values(array_filter($res['groups'], fn($g) => in_array(strtolower($g), $lower, true))),
                    'method' => \OPNsense\PolicyUser\Servers::kind($type), 'reason' => '', 'interface' => $name];
            }
            if ($res['server'] !== '') {
                $reason = sprintf('not in the user groups of the portal (%s; groups: %s)', implode(', ', $wanted),
                    implode(', ', $res['groups']) ?: 'none');
            }
        }
        usleep(random_int(1500000, 2300000));
        return ['ok' => false, 'user' => $username, 'groups' => [], 'method' => '', 'server' => '', 'reason' => $reason,
            'interface' => $name];
    }
}
