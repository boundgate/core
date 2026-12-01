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

namespace OPNsense\Policy;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Reference-firewall style administrative access for the listening sockets of the management services: the web GUI
 * (System: Settings: Administration "Listen Interfaces") and sshd ("SSH Listen Interfaces") listen on the
 * interfaces with the service ticked in their administrative access (IPv4 admin_access or IPv6 admin_access6,
 * PolicyNet). Nothing else: Local-In policies only restrict (DENY drops, ACCEPT only exempts from later
 * denies), they never open a service or add a listen interface, and the anti-lockout interface is not forced
 * (the anti-lockout follows the administrative access, see LocalInCompiler::antilockoutUnticked()).
 * Only managed while Local-In is enabled (administrative access is only enforced then); with Local-In
 * disabled the stock settings are left alone.
 *
 * Per service:
 *   https  system/webgui/interfaces (GUI port), at least one interface is required
 *   http   "HTTP (redirect to HTTPS)", requires HTTPS on the interface: the stock redirect is global
 *          (system/webgui/disablehttpredirect) and listens on the GUI's addresses, it is enabled when any
 *          interface has HTTP, disabled otherwise; the firewall decides which interfaces reach port 80
 *   ssh    system/ssh/interfaces; sshd is never stopped here: with no interface it listens on the loopback
 *          only ("lo0"); "enabled" stays as configured in System: Settings: Administration
 *   ping   firewall only; snmp: firewall only, the SNMP agent (System > SNMP, os-net-snmp) listens on all addresses
 *          on its query port (UDP, PolicySnmp general.query_port, the port of the admission rule and ADMIN-SNMP)
 * The daemons bind per interface address, the IPv4 / IPv6 distinction is enforced by the Local-In rules.
 *
 * Lockout protection (guard()): a change is refused when the current admin session (client -> server
 * address, GUI and SSH port) is accepted and listened to before but not after it (first match evaluation of
 * the Local-In policies with LocalInMatcher), and HTTPS has to remain reachable for the session.
 * @package OPNsense\Policy
 */
class ManagementListen
{
    const SERVICES = ['https', 'http', 'ssh'];
    const NO_INTERFACE = 'lo0';

    /**
     * @return array interface key => ['if' => device, 'descr' => name] (enabled, configured, but lo0)
     */
    public static function interfaces(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            if ($ifkey != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                $result[$ifkey] = ['if' => (string)$node->if, 'descr' => (string)$node->descr];
            }
        }
        return $result;
    }

    /**
     * @return array current stock settings: webgui, ssh (interface lists, '' = all), redirect (enabled),
     *               protocol, ssh_enabled, ports [https, ssh]
     */
    public static function settings(): array
    {
        $cfg = Config::getInstance()->object();
        $webgui = $cfg->system->webgui;
        $ssh = $cfg->system->ssh;
        $protocol = (string)$webgui->protocol == 'http' ? 'http' : 'https';
        return [
            'webgui' => (string)($webgui->interfaces ?? ''),
            'ssh' => (string)($ssh->interfaces ?? ''),
            'redirect' => $protocol == 'https' && !isset($webgui->disablehttpredirect),
            'protocol' => $protocol,
            'ssh_enabled' => !empty((string)($ssh->enabled ?? '')),
            /* one port source for the whole engine (dynamic services, compiler, DoH check) */
            'ports' => array_intersect_key(AdminPorts::current(), ['https' => true, 'ssh' => true]),
        ];
    }

    /**
     * Listen sets per service: the interfaces with the service ticked in their administrative access (IPv4 or
     * IPv6). Local-In policies never open a service, so they never add a listen interface.
     * @param array $access administrative access (InterfaceMeta::accessMap())
     * @param array $ifmap interfaces()
     * @return array service => ['any' => false, 'interfaces' => [ifkey => [reasons]]] (configuration order)
     */
    public static function compute(array $access, array $ifmap): array
    {
        $sets = [];
        foreach (self::SERVICES as $service) {
            $sets[$service] = ['any' => false, 'interfaces' => []];
        }
        foreach (array_keys($ifmap) as $ifkey) {
            foreach (['admin_access' => 'IPv4', 'admin_access6' => 'IPv6'] as $field => $family) {
                foreach ($access[$ifkey][$field] ?? [] as $service) {
                    if (isset($sets[$service])) {
                        $sets[$service]['interfaces'][$ifkey][] = sprintf(gettext('administrative access %s'), $family);
                    }
                }
            }
            /* secondary addresses: the daemons bind the addresses of the listed interfaces, aliases included */
            foreach ($access[$ifkey]['secondary'] ?? [] as $sec) {
                foreach ($sec['admin_access'] ?? [] as $service) {
                    if (isset($sets[$service])) {
                        $sets[$service]['interfaces'][$ifkey][] = sprintf(gettext('administrative access %s'), $sec['address']);
                    }
                }
            }
        }
        return $sets;
    }

    /**
     * @param array $set compute() entry
     * @return string stock interface list ('' = all)
     */
    private static function listValue(array $set): string
    {
        return $set['any'] ? '' : implode(',', array_keys($set['interfaces']));
    }

    /**
     * @param string $a interface list
     * @param string $b interface list
     * @return bool same set
     */
    private static function sameList(string $a, string $b): bool
    {
        $norm = function ($value) {
            $items = array_values(array_unique(array_filter(explode(',', $value))));
            sort($items);
            return $items;
        };
        return $norm($a) === $norm($b);
    }

    /**
     * Planned listen settings.
     * @param LocalIn|null $mdl Local-In model (default: the saved one)
     * @param array|null $access administrative access (default: saved)
     * @return array ['managed' => bool, 'sets', 'current' => settings(), 'target' => [webgui, ssh, redirect],
     *                'changes' => [webgui, ssh, redirect => bool], 'errors' => [..], 'notes' => [..]]
     */
    public static function plan(?LocalIn $mdl = null, ?array $access = null): array
    {
        $mdl = $mdl ?? new LocalIn();
        $access = $access ?? self::accessMap();
        $current = self::settings();
        $ifmap = self::interfaces();
        $sets = self::compute($access, $ifmap);
        $result = [
            'managed' => !empty((string)$mdl->general->enabled),
            'sets' => $sets,
            'current' => $current,
            'target' => ['webgui' => $current['webgui'], 'ssh' => $current['ssh'], 'redirect' => $current['redirect']],
            'changes' => ['webgui' => false, 'ssh' => false, 'redirect' => false],
            'errors' => [],
            'notes' => [],
        ];
        if (!$result['managed']) {
            $result['notes'][] = gettext('Local-In is disabled: the listen interfaces are left as configured.');
            return $result;
        }
        if (!$sets['https']['any'] && empty($sets['https']['interfaces'])) {
            $result['errors'][] = gettext('No interface would keep HTTPS administrative access: at least one interface is required.');
        } else {
            $result['target']['webgui'] = self::listValue($sets['https']);
        }
        $ssh = self::listValue($sets['ssh']);
        $result['target']['ssh'] = $ssh === '' && !$sets['ssh']['any'] ? self::NO_INTERFACE : $ssh;
        if ($result['target']['ssh'] === self::NO_INTERFACE) {
            $result['notes'][] = gettext('No interface has SSH: sshd keeps running on the loopback only.');
        }
        if (!$current['ssh_enabled']) {
            $result['notes'][] = gettext('Secure Shell is disabled in System: Settings: Administration, the SSH set is recorded only.');
        }
        if ($current['protocol'] == 'https') {
            $result['target']['redirect'] = $sets['http']['any'] || !empty($sets['http']['interfaces']);
        }
        $result['changes'] = [
            'webgui' => !self::sameList($result['target']['webgui'], $current['webgui']) ||
                ($result['target']['webgui'] === '') !== ($current['webgui'] === ''),
            'ssh' => !self::sameList($result['target']['ssh'], $current['ssh']) ||
                ($result['target']['ssh'] === '') !== ($current['ssh'] === ''),
            'redirect' => $result['target']['redirect'] !== $current['redirect'],
        ];
        return $result;
    }

    /**
     * @return array InterfaceMeta::accessMap() (empty without PolicyNet)
     */
    public static function accessMap(): array
    {
        if (!class_exists('\OPNsense\PolicyNet\InterfaceMeta')) {
            return [];
        }
        try {
            return (new \OPNsense\PolicyNet\InterfaceMeta())->accessMap();
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * A Local-In model holding the policies of a saved Local-In section (e.g. the confirmed snapshot), for
     * evaluation only (never saved).
     * @param string $xml Local-In section
     * @return LocalIn|null
     */
    public static function modelFromXml(string $xml): ?LocalIn
    {
        $node = @simplexml_load_string($xml);
        if ($node === false) {
            return null;
        }
        $mdl = new LocalIn();
        foreach (array_keys(iterator_to_array($mdl->policies->policy->iterateItems())) as $uuid) {
            $mdl->policies->policy->del($uuid);
        }
        $general = [];
        foreach ($node->general->children() ?? [] as $name => $value) {
            $general[$name] = (string)$value;
        }
        $mdl->general->setNodes($general);
        foreach ($node->policies->policy ?? [] as $policy) {
            $fields = [];
            foreach ($policy->children() as $name => $value) {
                $fields[$name] = (string)$value;
            }
            $mdl->policies->policy->add()->setNodes($fields);
        }
        return $mdl;
    }

    /**
     * @param string $ip address
     * @return string|null interface key owning this address
     */
    public static function addressOwner(string $ip): ?string
    {
        require_once('interfaces.lib.inc');
        $details = legacy_interfaces_details();
        $ip = strtolower(preg_replace('/%.*$/', '', $ip));
        foreach (self::interfaces() as $ifkey => $cfg) {
            foreach (['ipv4', 'ipv6'] as $proto) {
                foreach ($details[$cfg['if']][$proto] ?? [] as $addr) {
                    if (!empty($addr['ipaddr']) && strtolower(explode('%', $addr['ipaddr'])[0]) === $ip) {
                        return $ifkey;
                    }
                }
            }
        }
        return null;
    }

    /**
     * @param string $list stock interface list
     * @param string|null $ifkey interface
     * @return bool a daemon configured with this list listens on that interface's addresses
     */
    private static function listensOn(string $list, ?string $ifkey): bool
    {
        return $list === '' || ($ifkey !== null && in_array($ifkey, explode(',', $list), true));
    }

    /**
     * First match result of the Local-In policies for the session (fall through: the kept stock rules).
     * @return string accept|deny
     */
    private static function firewallAction(LocalIn $mdl, array $access, array $session, int $port): string
    {
        if (empty((string)$mdl->general->enabled)) {
            return 'accept'; /* stock rules, unchanged by this feature */
        }
        $ifmap = self::interfaces();
        $matcher = LocalInMatcher::live(array_map(fn($item) => $item['if'], $ifmap));
        $env = LocalInCompiler::environment($ifmap);
        $env['antilockout'] = LocalInCompiler::antilockout();
        $env['access'] = $access;
        $packet = [
            'interface' => $session['interface'],
            'family' => PolicyMatcher::family($session['client']),
            'protonum' => 6,
            'source' => $session['client'],
            'destination' => $session['server'],
            'source_port' => null,
            'destination_port' => $port,
            'icmptype' => null,
        ];
        $eval = $matcher->evaluateLocal($mdl, $packet, $env);
        if ($eval['action'] == 'fallthrough') {
            $takeover = new Takeover();
            [$action] = $takeover->evaluateStock($takeover->stockRules(), $packet, []);
            return $action == 'accept' ? 'accept' : 'deny';
        }
        return $eval['action'] == 'accept' ? 'accept' : 'deny';
    }

    /**
     * @param string $client client address of the admin session
     * @param string $server address the session reached the firewall at
     * @return array|null session ['client', 'server', 'interface' (arrives on), 'owner' (owns the address)]
     */
    public static function session(string $client, string $server): ?array
    {
        $client = preg_replace('/%.*$/', '', $client);
        $server = preg_replace('/%.*$/', '', $server);
        if (!filter_var($client, FILTER_VALIDATE_IP) || !filter_var($server, FILTER_VALIDATE_IP)) {
            return null;
        }
        $devices = array_map(fn($item) => $item['if'], self::interfaces());
        $ifkey = \OPNsense\Policy\Api\LocalInController::routeInterface($client, $devices);
        if ($ifkey === null) {
            return null; /* local (loopback) or unknown */
        }
        return ['client' => $client, 'server' => $server, 'interface' => $ifkey, 'owner' => self::addressOwner($server)];
    }

    /**
     * Lockout check of a change for the current admin session.
     * @param array $plan plan() of the new state
     * @param array|null $session session()
     * @param array $before ['model' => LocalIn, 'access' => [..], 'listen' => settings()] before the change
     * @param array $after ['model' => LocalIn, 'access' => [..]] after the change
     * @return array error messages (empty: allowed)
     */
    public static function guard(array $plan, ?array $session, array $before, array $after): array
    {
        $errors = $plan['errors'];
        if ($session === null) {
            return $errors;
        }
        $ports = $plan['current']['ports'];
        $lists = ['https' => ['webgui', $plan['target']['webgui'], $before['listen']['webgui']],
            'ssh' => ['ssh', $plan['target']['ssh'], $before['listen']['ssh']]];
        foreach ($lists as $service => [$key, $target, $current]) {
            if ($service == 'ssh' && !$plan['current']['ssh_enabled']) {
                continue;
            }
            $was = self::listensOn($current, $session['owner']) &&
                self::firewallAction($before['model'], $before['access'], $session, (int)$ports[$service]) == 'accept';
            $listens = self::listensOn($target, $session['owner']);
            $allowed = self::firewallAction($after['model'], $after['access'], $session, (int)$ports[$service]) == 'accept';
            /* the session itself is HTTPS: it has to stay reachable whatever the before state was */
            if (($was || $service == 'https') && (!$listens || !$allowed)) {
                $errors[] = sprintf(
                    gettext('%s from your session (%s to %s on %s) would %s: change refused to prevent a lockout.'),
                    strtoupper($service),
                    $session['client'],
                    $session['server'],
                    strtoupper($session['interface']),
                    !$allowed ? gettext('be blocked by the Local-In policy') : gettext('no longer be listened to')
                );
            }
        }
        return $errors;
    }

    /**
     * Write listen settings and restart the changed services (detached, like the stock settings page).
     * @param array $target ['webgui' => list, 'ssh' => list, 'redirect' => bool]
     * @param string $why log / revision note
     * @return array changed services (webgui, openssh)
     */
    public static function write(array $target, string $why): array
    {
        $current = self::settings();
        $webgui = !self::sameList($target['webgui'], $current['webgui']) || ($target['webgui'] === '') !== ($current['webgui'] === '') ||
            ($current['protocol'] == 'https' && $target['redirect'] !== $current['redirect']);
        $ssh = !self::sameList($target['ssh'], $current['ssh']) || ($target['ssh'] === '') !== ($current['ssh'] === '');
        if (!$webgui && !$ssh) {
            return [];
        }
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        $cfg->system->webgui->interfaces = $target['webgui'];
        if ($current['protocol'] == 'https') {
            if ($target['redirect']) {
                unset($cfg->system->webgui->disablehttpredirect);
            } elseif (!isset($cfg->system->webgui->disablehttpredirect)) {
                $cfg->system->webgui->addChild('disablehttpredirect', '1');
            }
        }
        if (!isset($cfg->system->ssh)) {
            $cfg->system->addChild('ssh');
        }
        $cfg->system->ssh->interfaces = $target['ssh'];
        Config::getInstance()->save(['description' => 'Management listen interfaces (' . $why . ')']);
        Config::getInstance()->unlock();
        $changed = [];
        $backend = new Backend();
        if ($ssh) {
            $backend->configdRun('openssh restart', true);
            $changed[] = 'openssh';
        }
        if ($webgui) {
            /* deferred like System: Settings: Administration, the running request can still answer */
            $backend->configdpRun('webgui restart', [3], true);
            $changed[] = 'webgui';
        }
        syslog(LOG_NOTICE, sprintf(
            'ospolicy: management listen interfaces (%s): webgui "%s" redirect %s, ssh "%s", restarted: %s',
            $why,
            $target['webgui'],
            $target['redirect'] ? 'on' : 'off',
            $target['ssh'],
            implode(' ', $changed)
        ));
        return $changed;
    }

    /**
     * The Local-In policies in effect: the last confirmed ones while saved changes are not applied yet (those
     * are only activated by the Local-In apply with its rollback timer).
     * @return LocalIn
     */
    public static function activeModel(): LocalIn
    {
        if (LocalInCompiler::pending() && is_file(LocalInCompiler::CONFIRMED_FILE)) {
            $mdl = self::modelFromXml((string)file_get_contents(LocalInCompiler::CONFIRMED_FILE));
            if ($mdl !== null) {
                return $mdl;
            }
        }
        return new LocalIn();
    }

    /**
     * Compute and apply the listen settings.
     * @param string $why log note
     * @param LocalIn|null $mdl Local-In policies (default: the saved ones)
     * @return array plan() plus 'restarted'
     */
    public static function apply(string $why, ?LocalIn $mdl = null): array
    {
        $plan = self::plan($mdl);
        $plan['restarted'] = [];
        if ($plan['managed'] && empty($plan['errors']) && in_array(true, $plan['changes'], true)) {
            $plan['restarted'] = self::write($plan['target'], $why);
        }
        return $plan;
    }
}
