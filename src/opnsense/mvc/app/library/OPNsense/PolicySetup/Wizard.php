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

namespace OPNsense\PolicySetup;

use OPNsense\Auth\User;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\PolicyNet\DhcpSync;
use OPNsense\PolicyNet\DnsUpstream;
use OPNsense\PolicyNet\InterfaceManager;
use OPNsense\PolicyNet\NetServices;
use OPNsense\Routing\Gateways;

/**
 * System > Setup Wizard: first boot setup (replaces the stock initial setup wizard) and re-runnable later.
 *
 * Every value is read from and written to the configuration the regular pages use:
 *   host name, domain, time zone, NTP   system.* (as System > Settings, Policy\Api\SystemSettingsController)
 *   administrator password              the stock user "root" (as the stock wizard)
 *   DNS servers                         OPNsense.PolicyNet.NetServices dns upstream / servers (Network > DNS)
 *   WAN / LAN addressing                PolicyNet\InterfaceManager (Network > Interfaces), static gateways as stock
 *                                       gateway entries (as the stock wizard), PPPoE as the stock wizard writes it
 *   LAN DHCP server                     the LAN scope of NetServices (the DHCP section of the interface editor)
 * Only sections whose values differ from the current configuration are written, so running the wizard again with
 * the shown values changes nothing. Host settings, password and DNS are applied in the request; WAN, LAN and DHCP
 * are applied by scripts/policy_setup/apply.php, detached and delayed, so the answer reaches the browser before an
 * address it is connected to changes.
 */
class Wizard
{
    const STATE_DIR = '/var/db/ospolicy';
    const JOB_FILE = self::STATE_DIR . '/setup-job.json';
    const STATUS_FILE = self::STATE_DIR . '/setup-status.json';
    const DEFAULT_TIMESERVERS = '0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org 3.pool.ntp.org';
    const PD_LENGTHS = ['none', '0', '4', '8', '16'];
    const DNS_KEYS = ['dns_mode', 'dns_servers', 'dns_proto_dns', 'dns_proto_dot', 'dns_proto_doh'];

    /**
     * DNS settings as Network > DNS saves them (dns section of NetServices): upstream mode, the servers and protocols
     * when specified (otherwise kept), the TLS server names of servers that stay in the list
     */
    private static function dnsNodes(array $new, NetServices $net): array
    {
        $nodes = ['upstream' => $new['dns_mode']];
        if ($new['dns_mode'] === 'custom') {
            $servers = array_values(array_filter(explode(',', $new['dns_servers']), 'strlen'));
            $nodes['servers'] = implode(',', $servers);
            $nodes['protocols'] = implode(',', array_keys(array_filter([
                'dns' => $new['dns_proto_dns'] === '1',
                'dot' => $new['dns_proto_dot'] === '1',
                'doh' => $new['dns_proto_doh'] === '1',
            ])));
            $names = [];
            foreach (array_filter(explode(',', (string)$net->dns->server_names)) as $pair) {
                [$addr] = explode('=', $pair, 2);
                if (in_array(strtolower($addr), array_map('strtolower', $servers), true)) {
                    $names[] = $pair;
                }
            }
            $nodes['server_names'] = implode(',', $names);
        }
        return $nodes;
    }

    /** @return bool true while the first boot marker of the installer is set */
    public static function firstBoot(): bool
    {
        return isset(Config::getInstance()->object()->trigger_initial_wizard);
    }

    /** remove the first boot marker (finished or skipped) */
    public static function clearFirstBoot(): void
    {
        $cfg = Config::getInstance();
        if (isset($cfg->object()->trigger_initial_wizard)) {
            $cfg->lock();
            unset($cfg->object()->trigger_initial_wizard);
            $cfg->save();
        }
    }

    private static function selected($value): string
    {
        if (is_array($value)) {
            foreach ($value as $key => $item) {
                if (is_array($item) && !empty($item['selected'])) {
                    return (string)$key;
                }
            }
            return '';
        }
        return (string)$value;
    }

    private static function timezones(): array
    {
        $list = json_decode((string)(new Backend())->configdRun('system list timezones'), true);
        return is_array($list) ? $list : [];
    }

    /** @return array|null the PPPoE link of WAN */
    private static function wanPpp()
    {
        $cfg = Config::getInstance()->object();
        $wanif = (string)($cfg->interfaces->wan->if ?? '');
        if (!str_starts_with($wanif, 'pppoe') || !isset($cfg->ppps)) {
            return null;
        }
        foreach ($cfg->ppps->children() as $ppp) {
            if ((string)$ppp->if === $wanif) {
                return $ppp;
            }
        }
        return null;
    }

    /** @return string address of the static WAN gateway of a family, '' when none */
    private static function wanGateway(string $family): string
    {
        foreach ((new Gateways())->gateway_item->iterateItems() as $gw) {
            if ((string)$gw->interface === 'wan' && (string)$gw->ipprotocol === $family &&
                Util::isIpAddress((string)$gw->gateway) && empty((string)$gw->disabled)) {
                return (string)$gw->gateway;
            }
        }
        return '';
    }

    private static function lanScope(NetServices $net)
    {
        foreach ($net->dhcp->scope->iterateItems() as $uuid => $scope) {
            if ((string)$scope->interface === 'lan') {
                return $scope;
            }
        }
        return null;
    }

    /**
     * @return array current values, flat; option lists for the selects in "options"
     */
    public static function current(): array
    {
        $cfg = Config::getInstance()->object();
        $sys = $cfg->system;
        $mgr = new InterfaceManager();
        $wan = isset($cfg->interfaces->wan) ? $mgr->getForm('wan') : [];
        $lan = isset($cfg->interfaces->lan) ? $mgr->getForm('lan') : [];

        $ppp = self::wanPpp();
        $wan4 = $ppp !== null ? 'pppoe' : self::selected($wan['ipv4_mode'] ?? 'none');
        $wan6 = self::selected($wan['ipv6_mode'] ?? 'none');
        $pd = self::selected($wan['ipv6_pd_len'] ?? 'none');

        /* the names the Interfaces page shows (port name and alias) of the interfaces this wizard configures */
        $names = (new \OPNsense\PolicyNet\InterfaceInventory())->names();
        $label = function (string $ifkey) use ($names): string {
            $n = $names[$ifkey] ?? null;
            if ($n === null) {
                return '';
            }
            return $n['alias'] !== '' && $n['alias'] !== $n['name'] ? sprintf('%s (%s)', $n['name'], $n['alias']) : (string)$n['name'];
        };

        $net = new NetServices();
        $scope = self::lanScope($net);
        $dhcp = ['enabled' => '0', 'start' => '', 'end' => '', 'v6' => 'off', 'v6_start' => '', 'v6_end' => ''];
        if ($scope !== null) {
            $dhcp = [
                'enabled' => (string)$scope->v4_enabled === '1' ? '1' : '0',
                'start' => (string)$scope->v4_start,
                'end' => (string)$scope->v4_end,
                'v6' => (string)$scope->v6_mode,
                'v6_start' => (string)$scope->v6_start,
                'v6_end' => (string)$scope->v6_end,
            ];
        } elseif (isset($cfg->dnsmasq->dhcp_ranges)) {
            /* not configured on our pages yet (factory configuration): the stock DHCPv4 range of LAN */
            foreach ($cfg->dnsmasq->dhcp_ranges as $range) {
                if ((string)$range->interface === 'lan' && Util::isIpv4Address((string)$range->start_addr)) {
                    $dhcp['enabled'] = empty((string)$cfg->dnsmasq->enable) ? '0' : '1';
                    $dhcp['start'] = (string)$range->start_addr;
                    $dhcp['end'] = (string)$range->end_addr;
                    break;
                }
            }
        }

        $protocols = array_values(array_filter(explode(',', (string)$net->dns->protocols)));
        if (empty($protocols)) {
            $protocols = ['dns'];
        }
        $servers = trim((string)($sys->timeservers ?? ''));
        $rootPassDefault = false;
        $root = (new User())->getUserByName('root');
        if ($root !== null && (password_verify('boundgate', (string)$root->password) || password_verify('opnsense', (string)$root->password))) {
            $rootPassDefault = true;
        }
        $domain = (string)$sys->domain;
        return [
            'hostname' => (string)$sys->hostname,
            'domain' => $domain === 'internal' ? '' : $domain,
            'timezone' => (string)$sys->timezone ?: 'Etc/UTC',
            'password_default' => $rootPassDefault ? '1' : '0',
            'wan_present' => isset($cfg->interfaces->wan) ? '1' : '0',
            'wan_label' => $label('wan'),
            'lan_label' => $label('lan'),
            'wan_v4' => $wan4,
            'wan_address' => $wan4 === 'static' ? (string)($wan['ipv4_address'] ?? '') : '',
            'wan_gateway' => $wan4 === 'static' ? self::wanGateway('inet') : '',
            'pppoe_username' => $ppp !== null ? (string)$ppp->username : '',
            'pppoe_password_set' => $ppp !== null && (string)$ppp->password !== '' ? '1' : '0',
            'wan_v6' => $wan6,
            'wan_address6' => $wan6 === 'static' ? (string)($wan['ipv6_address'] ?? '') : '',
            'wan_gateway6' => $wan6 === 'static' ? self::wanGateway('inet6') : '',
            'wan_pd_len' => in_array($pd, self::PD_LENGTHS, true) ? $pd : 'none',
            'lan_present' => isset($cfg->interfaces->lan) ? '1' : '0',
            'lan_v4' => self::selected($lan['ipv4_mode'] ?? 'none'),
            'lan_address' => self::selected($lan['ipv4_mode'] ?? '') === 'static' ? (string)($lan['ipv4_address'] ?? '') : '',
            'lan_v6' => self::selected($lan['ipv6_mode'] ?? 'none'),
            'lan_address6' => self::selected($lan['ipv6_mode'] ?? '') === 'static' ? (string)($lan['ipv6_address'] ?? '') : '',
            'dhcp_enabled' => $dhcp['enabled'],
            'dhcp_start' => $dhcp['start'],
            'dhcp_end' => $dhcp['end'],
            'dhcp6_mode' => $dhcp['v6'] ?: 'off',
            'dhcp6_start' => $dhcp['v6_start'],
            'dhcp6_end' => $dhcp['v6_end'],
            /* Network > DNS: Root servers (resolver) / ISP / WAN (isp) / Specify (custom; legacy "dot" shows as Specify) */
            'dns_mode' => in_array((string)$net->dns->upstream, ['custom', 'dot'], true) ? 'custom' :
                ((string)$net->dns->upstream ?: 'isp'),
            'dns_servers' => implode(',', array_filter(explode(',', (string)$net->dns->servers))),
            'dns_proto_dns' => in_array('dns', $protocols, true) ? '1' : '0',
            'dns_proto_dot' => in_array('dot', $protocols, true) ? '1' : '0',
            'dns_proto_doh' => in_array('doh', $protocols, true) ? '1' : '0',
            'dns_doh_available' => DnsUpstream::dohAvailable() ? '1' : '0',
            'ntp_mode' => $servers === '' || $servers === self::DEFAULT_TIMESERVERS ? 'default' : 'custom',
            'ntp_servers' => $servers === '' || $servers === self::DEFAULT_TIMESERVERS ? '' : str_replace(' ', ',', $servers),
            'first_boot' => self::firstBoot() ? '1' : '0',
        ];
    }

    /**
     * @param array $post posted values (strings, lists as arrays or comma separated)
     * @return array normalized wanted values, keys of current()
     */
    public static function wanted(array $post, array $cur): array
    {
        $new = $cur;
        foreach (array_keys($cur) as $key) {
            if (!array_key_exists($key, $post)) {
                continue;
            }
            $value = $post[$key];
            if (is_array($value)) {
                $value = implode(',', array_filter(array_map('trim', array_map('strval', $value)), 'strlen'));
            }
            $new[$key] = trim((string)$value);
        }
        foreach (['password', 'password_confirm', 'pppoe_password'] as $key) {
            $new[$key] = is_string($post[$key] ?? null) ? $post[$key] : '';
        }
        if ($new['lan_v6'] === 'none' && $new['dhcp6_mode'] === $cur['dhcp6_mode']) {
            $new['dhcp6_mode'] = 'off';
        }
        return $new;
    }

    private static function cidr(string $value, string $family, int $minPrefix, int $maxPrefix): bool
    {
        $parts = explode('/', $value);
        if (count($parts) != 2 || !ctype_digit($parts[1])) {
            return false;
        }
        $ok = $family === 'inet' ? Util::isIpv4Address($parts[0]) : Util::isIpv6Address($parts[0]);
        return $ok && (int)$parts[1] >= $minPrefix && (int)$parts[1] <= $maxPrefix;
    }

    /** @return array [network address, broadcast address] as integers of an IPv4 CIDR */
    private static function bounds4(string $cidr): array
    {
        [$addr, $len] = explode('/', $cidr);
        $mask = $len == 0 ? 0 : (~0 << (32 - (int)$len)) & 0xffffffff;
        $net = ip2long($addr) & $mask;
        return [$net, $net | (~$mask & 0xffffffff)];
    }

    private static function hostOk(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP) !== false ||
            preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i', $value);
    }

    /**
     * @return array validation messages, keys "setup.<field>"
     */
    public static function validate(array $new, array $cur): array
    {
        $v = [];
        $msg = function ($key, $text) use (&$v) {
            $v['setup.' . $key] = $text;
        };
        if (!preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i', $new['hostname'])) {
            $msg('hostname', gettext("The host name may only contain the characters a-z, 0-9 and '-'."));
        }
        if ($new['domain'] !== '' &&
            !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i', $new['domain'])) {
            $msg('domain', gettext("The domain may only contain the characters a-z, 0-9, '-' and '.'."));
        }
        if ($new['timezone'] !== $cur['timezone'] && !isset(self::timezones()[$new['timezone']])) {
            $msg('timezone', gettext('The selected time zone is invalid.'));
        }
        if ($new['password'] !== '') {
            if ($new['password'] !== $new['password_confirm']) {
                $msg('password_confirm', gettext('The passwords do not match.'));
            } elseif (in_array($new['password'], ['boundgate', 'opnsense'], true)) {
                $msg('password', gettext('Choose a password other than the factory default.'));
            }
        }

        /* WAN */
        $wanNet = null;
        if ($cur['wan_present'] === '1') {
            $modes4 = ['dhcp', 'static', 'pppoe', 'none'];
            if ($cur['wan_v4'] === 'keep') {
                $modes4[] = 'keep';
            }
            if (!in_array($new['wan_v4'], $modes4, true)) {
                $msg('wan_v4', gettext('Invalid choice.'));
            } elseif ($new['wan_v4'] === 'static') {
                if (!self::cidr($new['wan_address'], 'inet', 1, 32)) {
                    $msg('wan_address', gettext('Enter an address with prefix length, e.g. 192.0.2.10/24.'));
                } else {
                    $wanNet = $new['wan_address'];
                    if ($new['wan_gateway'] !== '' && (!Util::isIpv4Address($new['wan_gateway']) ||
                        !Util::isIPInCIDR($new['wan_gateway'], $new['wan_address']))) {
                        $msg('wan_gateway', gettext('The gateway must be an IPv4 address inside the WAN network.'));
                    }
                }
            } elseif ($new['wan_v4'] === 'pppoe') {
                if ($new['pppoe_username'] === '') {
                    $msg('pppoe_username', gettext('A user name is required.'));
                }
                if ($new['pppoe_password'] === '' && !($cur['wan_v4'] === 'pppoe' && $cur['pppoe_password_set'] === '1')) {
                    $msg('pppoe_password', gettext('A password is required.'));
                }
            }
            $modes6 = ['none', 'dhcp6', 'slaac', 'static'];
            if (in_array($cur['wan_v6'], ['keep', 'routed', 'track'], true)) {
                $modes6[] = $cur['wan_v6'];
            }
            if (!in_array($new['wan_v6'], $modes6, true)) {
                $msg('wan_v6', gettext('Invalid choice.'));
            } elseif ($new['wan_v6'] === 'static') {
                if (!self::cidr($new['wan_address6'], 'inet6', 1, 128)) {
                    $msg('wan_address6', gettext('Enter an address with prefix length, e.g. 2001:db8:1::2/64.'));
                }
                if ($new['wan_gateway6'] !== '' && !Util::isIpv6Address($new['wan_gateway6'])) {
                    $msg('wan_gateway6', gettext('Enter an IPv6 address.'));
                }
            }
            if (!in_array($new['wan_pd_len'], self::PD_LENGTHS, true)) {
                $msg('wan_pd_len', gettext('Invalid choice.'));
            }
        }

        /* LAN */
        if ($cur['lan_present'] === '1') {
            $modes4 = ['static'];
            if (in_array($cur['lan_v4'], ['keep', 'dhcp', 'none'], true)) {
                $modes4[] = $cur['lan_v4'];
            }
            if (!in_array($new['lan_v4'], $modes4, true)) {
                $msg('lan_v4', gettext('Invalid choice.'));
            } elseif ($new['lan_v4'] === 'static') {
                if (!self::cidr($new['lan_address'], 'inet', 8, 30)) {
                    $msg('lan_address', gettext('Enter an address with a prefix length from 8 to 30, e.g. 192.168.1.1/24.'));
                } else {
                    [$lo, $hi] = self::bounds4($new['lan_address']);
                    $ip = ip2long(explode('/', $new['lan_address'])[0]);
                    if ($ip === $lo || $ip === $hi) {
                        $msg('lan_address', gettext('The network or broadcast address cannot be the interface address.'));
                    } elseif ($wanNet !== null) {
                        [$wlo, $whi] = self::bounds4($wanNet);
                        if ($lo <= $whi && $wlo <= $hi) {
                            $msg('lan_address', gettext('The LAN network overlaps the WAN network.'));
                        }
                    }
                    if ($new['dhcp_enabled'] === '1') {
                        foreach (['dhcp_start', 'dhcp_end'] as $key) {
                            $addr = $new[$key];
                            $int = Util::isIpv4Address($addr) ? ip2long($addr) : null;
                            if ($int === null || $int <= $lo || $int >= $hi) {
                                $msg($key, sprintf(gettext('Enter an address inside the LAN network %s.'), $new['lan_address']));
                            } elseif ($int === $ip) {
                                $msg($key, gettext('The range cannot contain the LAN interface address.'));
                            }
                        }
                        if (!isset($v['setup.dhcp_start']) && !isset($v['setup.dhcp_end'])) {
                            $s = ip2long($new['dhcp_start']);
                            $e = ip2long($new['dhcp_end']);
                            if ($s > $e) {
                                $msg('dhcp_end', gettext('The last address must not be lower than the first one.'));
                            } elseif ($ip >= $s && $ip <= $e) {
                                $msg('dhcp_end', gettext('The range cannot contain the LAN interface address.'));
                            }
                        }
                    }
                }
            }
            $modes6 = ['none', 'track', 'static'];
            if (in_array($cur['lan_v6'], ['keep', 'routed', 'slaac', 'dhcp6'], true)) {
                $modes6[] = $cur['lan_v6'];
            }
            if (!in_array($new['lan_v6'], $modes6, true)) {
                $msg('lan_v6', gettext('Invalid choice.'));
            } elseif ($new['lan_v6'] === 'static' && !self::cidr($new['lan_address6'], 'inet6', 1, 128)) {
                $msg('lan_address6', gettext('Enter an address with prefix length, e.g. 2001:db8:1::1/64.'));
            } elseif ($new['lan_v6'] === 'track' && ($new['wan_v6'] !== 'dhcp6' || $new['wan_pd_len'] === 'none')) {
                $msg('lan_v6', gettext('A delegated prefix needs WAN IPv6 = DHCPv6 with a requested prefix (WAN step).'));
            }
            if (!in_array($new['dhcp6_mode'], ['off', 'slaac', 'slaac_dns', 'managed'], true)) {
                $msg('dhcp6_mode', gettext('Invalid choice.'));
            } elseif ($new['dhcp6_mode'] !== 'off' && $new['lan_v6'] === 'none') {
                /* only a choice the user made: an unchanged setting without a LAN IPv6 address just turns off */
                if ($new['dhcp6_mode'] !== $cur['dhcp6_mode']) {
                    $msg('dhcp6_mode', gettext('IPv6 for clients needs an IPv6 address on LAN.'));
                }
            } elseif ($new['dhcp6_mode'] === 'managed') {
                foreach (['dhcp6_start', 'dhcp6_end'] as $key) {
                    if (!preg_match('/^::[0-9a-f:]{1,37}$/i', $new[$key])) {
                        $msg($key, gettext('Enter the host part of an address, e.g. ::1000.'));
                    }
                }
            }
        }

        /* DNS and NTP */
        if (!in_array($new['dns_mode'], ['resolver', 'isp', 'custom'], true)) {
            $msg('dns_mode', gettext('Invalid choice.'));
        } elseif ($new['dns_mode'] === 'custom' && self::changed($new, $cur, self::DNS_KEYS)) {
            /* the checks of Network > DNS (NetServices model) */
            $net = new NetServices();
            $net->dns->setNodes(self::dnsNodes($new, $net));
            foreach ($net->performValidation() as $m) {
                $field = $m->getField();
                if (str_starts_with($field, 'dns.')) {
                    $key = ['dns.servers' => 'dns_servers', 'dns.protocols' => 'dns_proto_dns'][$field] ?? 'dns_mode';
                    $msg($key, $m->getMessage());
                }
            }
            if (empty(array_filter(explode(',', $new['dns_servers']), 'strlen'))) {
                $msg('dns_servers', gettext('Enter at least one DNS server.'));
            }
            if ($new['dns_proto_dns'] !== '1' && $new['dns_proto_dot'] !== '1' && $new['dns_proto_doh'] !== '1') {
                $msg('dns_proto_dns', gettext('Select at least one protocol.'));
            }
        }
        if (!in_array($new['ntp_mode'], ['default', 'custom'], true)) {
            $msg('ntp_mode', gettext('Invalid choice.'));
        } elseif ($new['ntp_mode'] === 'custom') {
            $list = array_filter(explode(',', $new['ntp_servers']), 'strlen');
            if (empty($list)) {
                $msg('ntp_servers', gettext('Enter at least one NTP server.'));
            }
            foreach ($list as $item) {
                if (!self::hostOk($item)) {
                    $msg('ntp_servers', sprintf(gettext('%s is no valid host name or IP address.'), $item));
                }
            }
        }
        return $v;
    }

    private static function changed(array $new, array $cur, array $keys): bool
    {
        foreach ($keys as $key) {
            if ((string)$new[$key] !== (string)$cur[$key]) {
                return true;
            }
        }
        return false;
    }

    /**
     * Write and apply host settings, password and DNS now; hand WAN / LAN / DHCP to the detached apply script.
     * @return array ['applied' => [..], 'network' => bool (background job started), 'lan_changed' => bool]
     */
    public static function apply(array $new, array $cur): array
    {
        $cfg = Config::getInstance();
        $cfg->lock();
        $obj = $cfg->object();
        $backend = new Backend();
        $done = [];

        $hostChanged = self::changed($new, $cur, ['hostname', 'domain']);
        $tzChanged = self::changed($new, $cur, ['timezone']);
        $ntpChanged = self::changed($new, $cur, ['ntp_mode', 'ntp_servers']);
        if ($hostChanged || $tzChanged || $ntpChanged) {
            $obj->system->hostname = $new['hostname'];
            /* empty keeps the special-use default "internal", like System > Settings */
            $obj->system->domain = $new['domain'] !== '' ? $new['domain'] : 'internal';
            $obj->system->timezone = $new['timezone'];
            if ($ntpChanged) {
                $obj->system->timeservers = $new['ntp_mode'] === 'custom' ?
                    implode(' ', array_filter(explode(',', $new['ntp_servers']), 'strlen')) : self::DEFAULT_TIMESERVERS;
            }
        }
        if ($new['password'] !== '') {
            $users = new User();
            $root = $users->getUserByName('root');
            if ($root !== null) {
                $hash = $users->generatePasswordHash($new['password']);
                if ($hash !== false && strpos($hash, '$') === 0) {
                    $root->password = $hash;
                    $root->pwd_changed_at = microtime(true);
                    $users->serializeToConfig(false, true);
                    $done[] = 'password';
                }
            }
        }
        $dnsChanged = self::changed($new, $cur, self::DNS_KEYS);
        if ($dnsChanged) {
            $net = new NetServices();
            $net->dns->setNodes(self::dnsNodes($new, $net));
            $net->serializeToConfig(false, true);
        }
        $cfg->save();

        if ($tzChanged) {
            $backend->configdRun('service restart timezone');
            $done[] = 'timezone';
        }
        if ($hostChanged) {
            $backend->configdRun('service restart hostname');
            $backend->configdRun('dns reload');
            $backend->configdRun('plugins configure dns');
            $backend->configdRun('plugins configure dhcp');
            $done[] = 'hostname';
        }
        if ($ntpChanged) {
            $backend->configdRun('service restart ntpd');
            $done[] = 'ntp';
        }
        if ($dnsChanged) {
            $result = DhcpSync::apply();
            $backend->configdRun('policy_net dns_upstream recheck', true);
            $done[] = 'dns: ' . ($result['status'] ?? 'failed');
        }

        /* network: only what changed, in the background */
        $job = [];
        if ($cur['wan_present'] === '1' && (self::changed($new, $cur, ['wan_v4', 'wan_address', 'wan_gateway',
            'pppoe_username', 'wan_v6', 'wan_address6', 'wan_gateway6', 'wan_pd_len']) || $new['pppoe_password'] !== '')) {
            $job['wan'] = array_intersect_key($new, array_flip(['wan_v4', 'wan_address', 'wan_gateway', 'pppoe_username',
                'pppoe_password', 'wan_v6', 'wan_address6', 'wan_gateway6', 'wan_pd_len']));
            $job['wan_before'] = ['wan_v4' => $cur['wan_v4']];
        }
        if ($cur['lan_present'] === '1' && self::changed($new, $cur, ['lan_v4', 'lan_address', 'lan_v6', 'lan_address6'])) {
            $job['lan'] = array_intersect_key($new, array_flip(['lan_v4', 'lan_address', 'lan_v6', 'lan_address6']));
        }
        if ($cur['lan_present'] === '1' && (isset($job['lan']) || self::changed($new, $cur,
            ['dhcp_enabled', 'dhcp_start', 'dhcp_end', 'dhcp6_mode', 'dhcp6_start', 'dhcp6_end']))) {
            $job['dhcp'] = array_intersect_key($new, array_flip(['dhcp_enabled', 'dhcp_start', 'dhcp_end', 'dhcp6_mode',
                'dhcp6_start', 'dhcp6_end']));
        }
        $network = !empty($job);
        if ($network) {
            if (!is_dir(self::STATE_DIR)) {
                mkdir(self::STATE_DIR, 0700, true);
            }
            self::writeStatus(['state' => 'pending', 'time' => time(), 'steps' => [], 'errors' => []]);
            /* holds the PPPoE password: root only, removed by the script once read */
            $tmp = self::JOB_FILE . '.tmp';
            file_put_contents($tmp, json_encode($job));
            chmod($tmp, 0600);
            rename($tmp, self::JOB_FILE);
            $backend->configdRun('policy_setup apply', true);
        }
        return [
            'applied' => $done,
            'network' => $network,
            'lan_changed' => isset($job['lan']) && $new['lan_address'] !== $cur['lan_address'],
        ];
    }

    public static function writeStatus(array $status): void
    {
        $tmp = self::STATUS_FILE . '.tmp';
        file_put_contents($tmp, json_encode($status));
        chmod($tmp, 0600);
        rename($tmp, self::STATUS_FILE);
    }

    public static function status(): array
    {
        $data = is_file(self::STATUS_FILE) ? json_decode((string)file_get_contents(self::STATUS_FILE), true) : null;
        return is_array($data) ? $data : ['state' => 'none'];
    }

    /* ---------- network apply (scripts/policy_setup/apply.php, runs as root without a web session) ---------- */

    /**
     * @param array $job ['wan' => [...], 'lan' => [...], 'dhcp' => [...]]
     * @return array ['steps' => [..], 'errors' => [..]]
     */
    public static function applyNetwork(array $job): array
    {
        $steps = [];
        $errors = [];
        $flatten = function ($result) {
            $out = [];
            foreach ($result['validations'] ?? [] as $key => $list) {
                foreach ((array)$list as $m) {
                    $out[] = $key . ': ' . $m;
                }
            }
            return $out ?: [(string)($result['result'] ?? 'failed')];
        };
        $run = function (string $name, callable $fn) use (&$steps, &$errors) {
            try {
                $fn();
                $steps[] = $name;
            } catch (\Throwable $e) {
                $errors[] = $name . ': ' . $e->getMessage();
            }
        };

        if (isset($job['wan'])) {
            $run('wan', function () use ($job, $flatten) {
                self::applyWan($job['wan'], $job['wan_before']['wan_v4'] ?? '', $flatten);
            });
        }
        if (isset($job['lan'])) {
            $run('lan', function () use ($job, $flatten) {
                $w = $job['lan'];
                $input = [];
                if ($w['lan_v4'] === 'static') {
                    $input += ['ipv4_mode' => 'static', 'ipv4_address' => $w['lan_address']];
                }
                switch ($w['lan_v6']) {
                    case 'static':
                        $input += ['ipv6_mode' => 'static', 'ipv6_address' => $w['lan_address6']];
                        break;
                    case 'track':
                        $input += ['ipv6_mode' => 'track', 'ipv6_track_interface' => 'wan', 'ipv6_prefix_id' => '0x0'];
                        break;
                    case 'none':
                        $input += ['ipv6_mode' => 'none'];
                        break;
                }
                if (!empty($input)) {
                    $result = (new InterfaceManager())->save('lan', $input);
                    if (($result['result'] ?? '') !== 'saved') {
                        throw new \RuntimeException(implode('; ', $flatten($result)));
                    }
                }
            });
        }
        if (isset($job['dhcp'])) {
            $run('dhcp', function () use ($job) {
                self::applyDhcp($job['dhcp']);
            });
        }
        return ['steps' => $steps, 'errors' => $errors];
    }

    private static function applyWan(array $w, string $before, callable $flatten): void
    {
        $cfg = Config::getInstance();
        $backend = new Backend();
        $mode = $w['wan_v4'];
        if ($mode === 'pppoe' || $before === 'pppoe') {
            /* PPPoE as the stock wizard writes it (Core\InitialSetup), plus the way back to the port */
            $cfg->lock();
            $obj = $cfg->object();
            $wan = $obj->interfaces->wan;
            $ppp = self::wanPpp();
            if ($mode === 'pppoe') {
                if ($ppp === null) {
                    if (!isset($obj->ppps)) {
                        $obj->addChild('ppps');
                    }
                    $max = 0;
                    foreach ($obj->ppps->children() as $item) {
                        $max = max($max, (int)(string)$item->ptpid);
                    }
                    $ppp = $obj->ppps->addChild('ppp');
                    $ppp->addChild('ports', (string)$wan->if);
                    $ppp->addChild('ptpid', (string)($max + 1));
                    $ppp->addChild('if', 'pppoe' . ($max + 1));
                    $wan->if = (string)$ppp->if;
                }
                $ppp->type = 'pppoe';
                $ppp->username = $w['pppoe_username'];
                if ($w['pppoe_password'] !== '') {
                    $ppp->password = base64_encode($w['pppoe_password']);
                }
                $wan->ipaddr = 'pppoe';
                $wan->subnet = '';
            } else {
                if ($ppp !== null) {
                    $wan->if = explode(',', (string)$ppp->ports)[0];
                    $ptp = (string)$ppp->ptpid;
                    foreach ($obj->ppps->ppp as $idx => $item) {
                        if ((string)$item->ptpid === $ptp) {
                            $dom = dom_import_simplexml($item);
                            $dom->parentNode->removeChild($dom);
                            break;
                        }
                    }
                }
                if ($mode === 'static') {
                    [$addr, $len] = explode('/', $w['wan_address']);
                    $wan->ipaddr = $addr;
                    $wan->subnet = $len;
                } else {
                    $wan->ipaddr = $mode === 'dhcp' ? 'dhcp' : '';
                    $wan->subnet = '';
                }
            }
            $cfg->save();
            $backend->configdRun('interface reconfigure wan');
            /* the IPv6 part below goes through the interface editor (keeps the PPPoE IPv4 as it is) */
            $mode = 'keep';
        }

        $input = [];
        if (in_array($mode, ['dhcp', 'static', 'none'], true)) {
            $input['ipv4_mode'] = $mode;
            if ($mode === 'static') {
                $input['ipv4_address'] = $w['wan_address'];
            }
        }
        switch ($w['wan_v6']) {
            case 'static':
                $input += ['ipv6_mode' => 'static', 'ipv6_address' => $w['wan_address6']];
                break;
            case 'dhcp6':
                $input += ['ipv6_mode' => 'dhcp6', 'ipv6_pd_len' => $w['wan_pd_len']];
                break;
            case 'slaac':
            case 'none':
                $input += ['ipv6_mode' => $w['wan_v6']];
                break;
        }
        if (!empty($input)) {
            $result = (new InterfaceManager())->save('wan', $input);
            if (($result['result'] ?? '') !== 'saved') {
                throw new \RuntimeException(implode('; ', $flatten($result)));
            }
        }

        /* static gateways (stock gateway entries, as the stock wizard); the default route keeps choosing them */
        $gwChanged = false;
        foreach ([['inet', $mode === 'static' ? $w['wan_gateway'] : '', 'WAN_GW'],
                  ['inet6', $w['wan_v6'] === 'static' ? $w['wan_gateway6'] : '', 'WAN_GWv6']] as [$family, $address, $name]) {
            if ($address === '') {
                continue;
            }
            $cfg->lock();
            $gws = new Gateways();
            $uuid = null;
            foreach ($gws->gateway_item->iterateItems() as $id => $gw) {
                if ((string)$gw->interface === 'wan' && (string)$gw->ipprotocol === $family) {
                    $uuid = $id;
                    break;
                }
            }
            if ($uuid !== null) {
                $gws->createOrUpdateGateway(['gateway' => $address, 'disabled' => '0'], $uuid);
            } else {
                $gws->createOrUpdateGateway([
                    'interface' => 'wan', 'ipprotocol' => $family, 'gateway' => $address, 'name' => $name,
                    'weight' => '1', 'monitor_disable' => '1', 'descr' => 'WAN Gateway', 'defaultgw' => '1',
                ]);
            }
            $cfg->save();
            $gwChanged = true;
        }
        if ($gwChanged) {
            if (class_exists('OPNsense\\PolicyRoute\\Sync')) {
                \OPNsense\PolicyRoute\Sync::apply();
            }
            $backend->configdRun('interface routes configure');
            $backend->configdRun('filter reload');
        }
    }

    private static function applyDhcp(array $d): void
    {
        $cfg = Config::getInstance();
        $cfg->lock();
        $net = new NetServices();
        $scope = self::lanScope($net);
        if ($scope === null) {
            $scope = $net->dhcp->scope->Add();
            $scope->interface = 'lan';
        }
        $scope->v4_enabled = $d['dhcp_enabled'] === '1' ? '1' : '0';
        if ($d['dhcp_enabled'] === '1') {
            $scope->v4_start = $d['dhcp_start'];
            $scope->v4_end = $d['dhcp_end'];
        }
        $scope->v6_mode = $d['dhcp6_mode'];
        if ($d['dhcp6_mode'] === 'managed') {
            $scope->v6_start = $d['dhcp6_start'];
            $scope->v6_end = $d['dhcp6_end'];
        }
        $messages = [];
        foreach ($net->performValidation() as $m) {
            if (str_starts_with($m->getField(), $scope->__reference . '.')) {
                $messages[] = $m->getMessage();
            }
        }
        if (!empty($messages)) {
            $cfg->unlock();
            throw new \RuntimeException(implode('; ', $messages));
        }
        $net->serializeToConfig(false, true);
        /* the factory DHCPv4 range of LAN (stock, not ours) would hand out a second, possibly old range */
        $obj = $cfg->object();
        if (isset($obj->dnsmasq->dhcp_ranges)) {
            $remove = [];
            foreach ($obj->dnsmasq->dhcp_ranges as $range) {
                if ((string)$range->interface === 'lan' && Util::isIpv4Address((string)$range->start_addr) &&
                    !str_starts_with((string)$range->description, DhcpSync::MARKER)) {
                    $remove[] = dom_import_simplexml($range);
                }
            }
            foreach ($remove as $dom) {
                $dom->parentNode->removeChild($dom);
            }
        }
        $cfg->save();
        $result = DhcpSync::apply();
        if (($result['status'] ?? '') !== 'ok') {
            throw new \RuntimeException((string)($result['status_msg'] ?? 'DHCP apply failed'));
        }
    }
}
