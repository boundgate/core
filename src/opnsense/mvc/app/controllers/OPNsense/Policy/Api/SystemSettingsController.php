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

namespace OPNsense\Policy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\IpInput;
use OPNsense\Policy\IpVersions;
use OPNsense\Policy\Lockout;
use OPNsense\Policy\ManagementListen;
use OPNsense\Policy\NatObjects;
use OPNsense\Policy\Policy;

/**
 * System > Settings (layout of the reference's System Settings page), every field backed by the stock configuration:
 *   host name / domain              system.hostname, system.domain              (stock System: Settings: General)
 *   time zone                       system.timezone
 *   set time: NTP / manual          system.timeservers (+ ntpd.prefer/iburst/ispool kept), manual: timeservers
 *                                   removed (ntpd off) and the clock set once (configd "policy settime")
 *   local NTP server, interfaces    ntpd.policy_serve (none / all / chosen, Local-In NTP rules) and
 *                                   ntpd.interface (bound: uplinks + chosen, see uplinks()) (stock Network Time)
 *   HTTPS port, redirect, cert,     system.webgui.port, .disablehttpredirect, .ssl-certref, .session_timeout,
 *   idle timeout, SSH port          system.ssh.port                             (stock System: Settings: Administration)
 *   post-quantum key exchange       on (default): HTTPS offers the hybrid TLS 1.3 groups (webgui.inc, X25519MLKEM768
 *                                   first), SSH keeps OpenSSH's default KEX list (mlkem768x25519-sha256 first); off:
 *                                   system.webgui.classical_kex = 1 and system.ssh.kex = KEX_CLASSICAL
 *                                   (boundgate/docs-internal/pqc-design.md)
 *   language, theme                 system.language, theme (configuration root)
 *   Central SNAT                    OPNsense.Policy.Policy.general.nat_mode     (see NatObjects)
 *   IP versions                     OPNsense.Interfaces.settings disableipv6 (stock "Allow IPv6", inverted), disableipv4,
 *                                   ipversions_keep (see IpVersions, boundgate/docs-internal/ip-versions-design.md); DNS64
 *                                   (OPNsense.PolicyNet.NetServices.dns dns64 / dns64prefix, Network > DNS). A changed
 *                                   mode or kept interface list is refused when it would end this session or leave an
 *                                   interface without administrative access, and applied with the Local-In rollback
 *                                   timer (scripts/policy/localin_rollback.php, scope "ipversions"): unconfirmed after
 *                                   ROLLBACK_SECONDS the previous IP versions are restored
 *   Email Service                   OPNsense.monit.general mailserver, port, username, password, ssl, sslverify
 *                                   (Monit is the only mail path; Monit itself and its alerts are not changed)
 *   mailtest                        POST to=<address>: test mail with the saved settings (configd policy mailtest)
 *   LLDP                            OPNsense.PolicyNet.InterfaceMeta lldp_rx_global / lldp_tx_global
 *   Device Detection                OPNsense.PolicyAssets.general (Detected Devices: passive detection,
 *                                   list window, retention, optional SNMP probe); SNMP secrets are write only
 *   ACME / Let's Encrypt            OPNsense.PolicyCert.acme (module PolicyCert, os-acme-client): HTTP-01 interfaces,
 *                                   account e-mail, CA (production / staging), renewal window, default key type;
 *                                   saved and applied by PolicyCert\Acme::saveSettings(); absent without PolicyCert
 *   Login lockout                   system.no_sshlockout (stock: the automatic block rules of <sshlockout>), and
 *                                   OPNsense.Policy.Lockout attempts / window / duration / whitelist, enforced by the
 *                                   stock lockout handler and scripts/policy/lockout.py (sweep: cron every minute)
 *   lockout_list                    GET: the locked-out addresses (pf table sshlockout) with the handler's details
 *   unlock / unlock_all             POST addresses[]=...: remove from the table (the failed login count restarts);
 *                                   no states to kill: the handler killed them when it locked the address out and
 *                                   blocked packets create none
 * Saving applies only what changed, in the stock order (time zone, host name, NTP, firewall so the ADMIN-* services
 * follow a port, then SSH and the web GUI). The SSH service itself and the management listen interfaces are not
 * offered here (switching them off could cut management access).
 *   get/<id>   {settings: {...}} (selects as option maps)
 *   set/<id>   POST settings[...]
 * @package OPNsense\Policy\Api
 */
class SystemSettingsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['lockoutList'];

    const DEFAULT_TIMESERVERS = '0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org 3.pool.ntp.org';
    /* SSH key exchange without the post-quantum hybrids: OpenSSH 10's default list minus mlkem / sntrup */
    const KEX_CLASSICAL = 'curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521';
    /* IP versions: confirmation window of a change (the Local-In rollback timer) */
    const ROLLBACK_SECONDS = 60;
    /* IP versions: rollback deadline while the change is being applied (the timer's maximum) */
    const APPLY_SECONDS = 600;

    private function backendJson(string $action): array
    {
        $data = json_decode((string)(new Backend())->configdRun($action), true);
        return is_array($data) ? $data : [];
    }

    private static function optionMap(array $options, string $selected, bool $multi = false): array
    {
        $chosen = $multi ? array_filter(explode(',', $selected)) : [$selected];
        $result = [];
        foreach ($options as $key => $label) {
            $result[$key] = ['value' => $label, 'selected' => in_array((string)$key, $chosen, true) ? 1 : 0];
        }
        return $result;
    }

    private function themes(): array
    {
        $result = [];
        foreach (glob('/usr/local/opnsense/www/themes/*', GLOB_ONLYDIR) ?: [] as $dir) {
            $result[basename($dir)] = basename($dir);
        }
        return $result;
    }

    private function certificates(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
            if (!empty((string)$cert->prv) && !empty((string)$cert->refid)) {
                $result[(string)$cert->refid] = (string)$cert->descr ?: (string)$cert->refid;
            }
        }
        return $result;
    }

    private function interfaceOptions(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            if (!empty((string)$node->enable) || $key == 'lan' || $key == 'wan') {
                $result[$key] = (string)$node->descr ?: strtoupper($key);
            }
        }
        return $result;
    }

    /**
     * Interfaces facing the NTP servers (with a gateway): ntpd sends from the addresses it listens on, so these
     * always stay bound, else it can not synchronize (observed: listening on LAN only, or "noserve", which this
     * ntpd also applies to the replies of its own servers, stop the synchronization).
     * @return array interface keys
     */
    private function uplinks(): array
    {
        $cfg = Config::getInstance()->object();
        $result = [];
        foreach ($cfg->interfaces->children() as $key => $node) {
            if (!empty((string)$node->gateway) || !empty((string)$node->gatewayv6)) {
                $result[$key] = true;
            }
        }
        foreach ($cfg->OPNsense->Gateways->gateway_item ?? [] as $gw) {
            if (empty((string)$gw->disabled) && (string)$gw->interface !== '') {
                $result[(string)$gw->interface] = true;
            }
        }
        $result = array_keys($result);
        sort($result);
        return $result;
    }

    /**
     * @return array current values (plain strings / comma lists)
     */
    private function current(): array
    {
        $cfg = Config::getInstance()->object();
        $sys = $cfg->system;
        $ntpd = $cfg->ntpd ?? null;
        $servers = trim((string)($sys->timeservers ?? ''));
        /*
         * local NTP server: ntpd.policy_serve keeps the choice ("none", "all" = the internal interfaces, or the chosen
         * interfaces, WAN-role ones only when chosen explicitly), read by LocalInCompiler for the NTP pass rules;
         * ntpd.interface (what ntpd binds) additionally holds the uplinks, which ntpd needs to synchronize.
         * Without policy_serve (stock configuration) the choice is derived from ntpd.interface.
         */
        $serve = $ntpd !== null ? trim((string)$ntpd->policy_serve) : '';
        $uplinks = $this->uplinks();
        if ($serve !== '') {
            $serverOff = $serve === 'none';
            $listen = in_array($serve, ['none', 'all'], true) ? [] : array_values(array_filter(explode(',', $serve)));
        } else {
            $stored = array_values(array_filter(explode(',', $ntpd !== null ? (string)$ntpd->interface : '')));
            sort($stored);
            $serverOff = ($ntpd !== null && !empty((string)$ntpd->noserve)) || (!empty($uplinks) && $stored === $uplinks);
            $listen = $serverOff ? [] : array_values(array_diff($stored, $uplinks));
        }
        $webgui = $sys->webgui;
        return [
            'hostname' => (string)$sys->hostname,
            'domain' => (string)$sys->domain,
            'timezone' => (string)$sys->timezone ?: 'Etc/UTC',
            'time_mode' => $servers === '' ? 'manual' : 'ntp',
            'ntp_select' => $servers === '' || $servers === self::DEFAULT_TIMESERVERS ? 'default' : 'custom',
            'ntp_servers' => str_replace(' ', ',', $servers === '' ? self::DEFAULT_TIMESERVERS : $servers),
            'ntp_server' => $serverOff ? '0' : '1',
            'ntp_interfaces' => implode(',', $listen),
            'https_port' => trim((string)$webgui->port) ?: '443',
            'http_redirect' => isset($webgui->disablehttpredirect) && (string)$webgui->disablehttpredirect !== '' ? '0' : '1',
            'https_cert' => (string)$webgui->{'ssl-certref'},
            'idle_timeout' => trim((string)$webgui->session_timeout) ?: '240',
            'ssh_port' => trim((string)($sys->ssh->port ?? '')) ?: '22',
            'pq_kex' => empty((string)($webgui->classical_kex ?? '')) ? '1' : '0',
            'language' => (string)$sys->language ?: 'en_US',
            /* the theme lives at the configuration root */
            'theme' => (string)$cfg->theme ?: 'slate',
            'central_snat' => NatObjects::mode() === NatObjects::MODE_CENTRAL ? '1' : '0',
        ] + $this->ipVersionsCurrent() + $this->mailCurrent() + $this->lldpCurrent() + $this->assetsCurrent() + $this->lockoutCurrent() +
            $this->acmeCurrent() + $this->guestAgentCurrent();
    }

    /**
     * Hypervisor guest agent (OPNsense.Policy.GuestAgent, applied by scripts/policy/guest_agent.php)
     */
    private function guestAgentCurrent(): array
    {
        return ['guest_agent' => (string)(new \OPNsense\Policy\GuestAgent())->mode];
    }

    /**
     * IP versions (IpVersions) and the DNS64 settings of the DNS service (absent without the PolicyNet module)
     */
    private function ipVersionsCurrent(): array
    {
        $s = IpVersions::settings();
        $mode = IpVersions::mode($s);
        $result = ['ip_versions' => $mode, 'ipv_keep' => $mode === 'dual' ? '' : implode(',', $s['keep'])];
        $dns = Config::getInstance()->object()->OPNsense->PolicyNet->NetServices->dns ?? null;
        if (class_exists('OPNsense\\PolicyNet\\NetServices')) {
            $result['ipv_dns64'] = $dns !== null && (string)$dns->dns64 === '1' ? '1' : '0';
            $result['ipv_dns64prefix'] = $dns !== null ? (string)$dns->dns64prefix : '';
        }
        return $result;
    }

    /**
     * Interfaces that can keep a turned off IP version: assigned interfaces with an address configuration (not the
     * loopback, interface groups or the IPsec / OpenVPN / WireGuard group entries)
     */
    private function keepOptions(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            if ($key === 'lo0' || (string)$node->type === 'group' || (string)$node->if === '' || in_array($key, ['enc0', 'openvpn', 'wireguard'], true)) {
                continue;
            }
            if (!empty((string)$node->enable) || $key == 'lan' || $key == 'wan') {
                $result[$key] = (string)$node->descr ?: strtoupper($key);
            }
        }
        return $result;
    }

    /**
     * @return int enabled NAT64 policies (IPv6 clients to IPv4 servers, Firewall Policy)
     */
    private static function nat64Policies(): int
    {
        $count = 0;
        foreach ((new Policy())->policies->policy->iterateItems() as $policy) {
            if ((string)$policy->enabled === '1' && (string)$policy->action === 'accept' && (string)$policy->nat_af === 'nat64') {
                $count++;
            }
        }
        return $count;
    }

    /**
     * @return array|null ManagementListen::session() of this request
     */
    private function adminSession(): ?array
    {
        try {
            return ManagementListen::session((string)$this->request->getClientAddress(), (string)($_SERVER['SERVER_ADDR'] ?? ''));
        } catch (\Throwable $e) {
            return null;
        }
    }

    /** ACME / Let's Encrypt: form field => PolicyCert acme field */
    private const ACME_FIELDS = [
        'acme_interfaces' => 'interfaces', 'acme_email' => 'email', 'acme_ca' => 'ca', 'acme_renew_days' => 'renew_days',
        'acme_key_type' => 'key_type',
    ];

    private static function acmeAvailable(): bool
    {
        return class_exists('OPNsense\\PolicyCert\\Acme');
    }

    /** ACME / Let's Encrypt settings of System > Certificates; absent without the PolicyCert module */
    private function acmeCurrent(): array
    {
        if (!self::acmeAvailable()) {
            return [];
        }
        $st = \OPNsense\PolicyCert\Acme::settings();
        return [
            'acme_interfaces' => implode(',', $st['interfaces']),
            'acme_email' => $st['email'],
            'acme_ca' => $st['ca'],
            'acme_renew_days' => $st['renew_days'],
            'acme_key_type' => $st['key_type'],
        ];
    }

    /**
     * Login lockout: the stock switch (System: Settings: Firewall "Disable sshlockout", inverted) and the settings
     * of OPNsense.Policy.Lockout (defaults: the stock behaviour, empty never-lock-out list)
     */
    private function lockoutCurrent(): array
    {
        $mdl = new Lockout();
        return [
            'lockout_enabled' => empty((string)(Config::getInstance()->object()->system->no_sshlockout ?? '')) ? '1' : '0',
            'lockout_attempts' => (string)$mdl->attempts,
            'lockout_window' => (string)$mdl->window,
            'lockout_duration' => (string)$mdl->duration,
            'lockout_whitelist' => (string)$mdl->whitelist,
        ];
    }

    /**
     * @return string error for one never-lock-out entry, '' when it is an address, a network or an address object
     */
    private static function lockoutEntryError(string $item): string
    {
        if (($error = IpInput::error($item, 'network')) !== null) {
            return $error;
        }
        if (Util::isIpAddress($item) || Util::isSubnet($item)) {
            return '';
        }
        $alias = preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $item) ? (new \OPNsense\Firewall\Alias())->getByName($item) : null;
        if ($alias === null) {
            return sprintf(gettext('%s is no address object, address or network.'), $item);
        }
        if ($item === 'sshlockout') {
            return gettext('The lockout table itself can not be excluded from the lockout.');
        }
        if (in_array((string)$alias->type, ['port', 'mac'], true)) {
            return sprintf(gettext('%s holds no IP addresses.'), $item);
        }
        return '';
    }

    private function backendLockout(string $action, array $params = []): array
    {
        $out = trim((string)(new Backend())->configdpRun($action, $params));
        $data = json_decode(substr($out, (int)strpos($out, '{')), true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => gettext('The lockout state could not be read.')];
    }

    private function sessionUser(): string
    {
        $user = $this->session !== null && $this->session->has('Username') ? (string)$this->session->get('Username') : '';
        $user = preg_replace('/[^A-Za-z0-9@._-]/', '', $user);
        return $user !== '' ? $user : 'api';
    }

    /**
     * Locked-out addresses: {status, rows: [{address, since, service, attempts, users, expires, whitelisted}], settings}
     */
    public function lockoutListAction()
    {
        return $this->backendLockout('policy lockout list');
    }

    /**
     * Unlock the posted addresses (addresses[] or a comma separated "addresses")
     */
    public function unlockAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        $posted = $this->request->getPost('addresses');
        $posted = is_array($posted) ? $posted : explode(',', (string)$posted);
        $addresses = [];
        foreach ($posted as $item) {
            $item = trim((string)$item);
            if ($item !== '' && (Util::isIpAddress($item) || Util::isSubnet($item))) {
                $addresses[] = $item;
            }
        }
        if (empty($addresses)) {
            return ['status' => 'error', 'message' => gettext('Select at least one address.')];
        }
        return $this->backendLockout('policy lockout unlock', [implode(',', array_unique($addresses)), $this->sessionUser()]);
    }

    public function unlockAllAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        return $this->backendLockout('policy lockout unlock_all', [$this->sessionUser()]);
    }

    /**
     * LLDP reception / transmission defaults (reference: VDOM settings), used by interfaces set to "Use global
     * setting" (PolicyNet InterfaceMeta, applied by LldpSync); absent without the PolicyNet module
     */
    private function lldpCurrent(): array
    {
        if (!class_exists('OPNsense\\PolicyNet\\InterfaceMeta')) {
            return [];
        }
        $meta = new \OPNsense\PolicyNet\InterfaceMeta();
        return [
            'lldp_rx' => (string)$meta->lldp_rx_global === '1' ? '1' : '0',
            'lldp_tx' => (string)$meta->lldp_tx_global === '1' ? '1' : '0',
        ];
    }

    /** Device Detection: form field => PolicyAssets general field */
    private const ASSET_FIELDS = [
        'asset_enabled' => 'enabled', 'asset_tcp' => 'tcp', 'asset_logs' => 'logs',
        'asset_history_hours' => 'history_hours', 'asset_forget_days' => 'forget_days',
        'asset_snmp_probe' => 'snmp_probe', 'asset_snmp_version' => 'snmp_version', 'asset_snmp_community' => 'snmp_community',
        'asset_snmp_user' => 'snmp_user', 'asset_snmp_level' => 'snmp_level', 'asset_snmp_auth_proto' => 'snmp_auth_proto',
        'asset_snmp_auth_pass' => 'snmp_auth_pass', 'asset_snmp_priv_proto' => 'snmp_priv_proto', 'asset_snmp_priv_pass' => 'snmp_priv_pass',
    ];
    /** SNMP credentials: never returned ('' = keep the stored value) */
    private const ASSET_SECRETS = ['asset_snmp_community', 'asset_snmp_auth_pass', 'asset_snmp_priv_pass'];
    private const ASSET_OPTIONS = ['asset_snmp_version', 'asset_snmp_level', 'asset_snmp_auth_proto', 'asset_snmp_priv_proto'];

    /**
     * Device Detection: the global settings of the Detected Devices page (OPNsense.PolicyAssets), used on the
     * interfaces with device detection; absent without the PolicyAssets module
     */
    private function assetsCurrent(): array
    {
        if (!class_exists('OPNsense\\PolicyAssets\\PolicyAssets')) {
            return [];
        }
        $gen = (new \OPNsense\PolicyAssets\PolicyAssets())->general;
        $result = [];
        foreach (self::ASSET_FIELDS as $key => $field) {
            $result[$key] = in_array($key, self::ASSET_SECRETS, true) ? '' : (string)$gen->$field;
        }
        return $result;
    }

    /**
     * Email Service: the mail server of Monit (OPNsense.monit.general), the only mail path of the system.
     * The password is never returned ('' = keep the stored one).
     */
    private function mailCurrent(): array
    {
        $gen = Config::getInstance()->object()->OPNsense->monit->general ?? null;
        $user = $gen !== null ? (string)$gen->username : '';
        return [
            'mail_server' => $gen !== null ? (string)$gen->mailserver : '127.0.0.1',
            'mail_port' => $gen !== null ? (string)$gen->port : '25',
            'mail_auth' => $user !== '' ? '1' : '0',
            'mail_username' => $user,
            'mail_password' => '',
            'mail_security' => $gen !== null && (string)$gen->ssl === '1' ? 'smtps' : 'starttls',
            'mail_verify' => $gen !== null && (string)$gen->sslverify === '0' ? '0' : '1',
        ];
    }

    /**
     * Send a test email with the saved mail settings: POST to=<address>
     */
    public function mailtestAction()
    {
        $to = trim((string)$this->request->getPost('to'));
        if (!$this->request->isPost() || !preg_match('/^[^@\s"\'<>,;]{1,64}@[A-Za-z0-9.-]{1,253}$/', $to)) {
            return ['status' => 'error', 'message' => gettext('Enter a valid recipient address.')];
        }
        $out = trim((string)(new Backend())->configdpRun('policy mailtest', [$to], false, 60));
        $data = json_decode(substr($out, (int)strpos($out, '{')), true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => gettext('The test could not be run.')];
    }

    public function getAction($id = null)
    {
        $cur = $this->current();
        exec('/bin/date "+%Y/%m/%d %H:%M:%S"', $out);
        $settings = $cur;
        /* the default "internal" shows as an empty field (the domain is optional, see setAction) */
        if ($settings['domain'] === 'internal') {
            $settings['domain'] = '';
        }
        $settings['current_time'] = $out[0] ?? '';
        $settings['manual_date'] = date('Y-m-d');
        $settings['manual_time'] = date('H:i:s');
        $settings['timezone'] = self::optionMap($this->backendJson('system list timezones'), $cur['timezone']);
        $settings['language'] = self::optionMap($this->backendJson('system list locales'), $cur['language']);
        $settings['theme'] = self::optionMap($this->themes(), $cur['theme']);
        $settings['https_cert'] = self::optionMap($this->certificates(), $cur['https_cert']);
        $settings['ntp_interfaces'] = self::optionMap($this->interfaceOptions(), $cur['ntp_interfaces'], true);
        $settings['ip_versions'] = self::optionMap(
            ['dual' => gettext('IPv4 + IPv6'), 'ipv6' => gettext('IPv6 only'), 'ipv4' => gettext('IPv4 only')],
            $cur['ip_versions']
        );
        /* kept interfaces that are no choice any more stay listed (by key) until unselected */
        $kept = array_values(array_filter(explode(',', $cur['ipv_keep'])));
        $settings['ipv_keep'] = self::optionMap($this->keepOptions() + array_combine($kept, $kept), $cur['ipv_keep'], true);
        /* information for the editor: NAT64 policies, the IP version / interface of this session */
        $settings['ipv_nat64'] = (string)self::nat64Policies();
        $session = $this->adminSession();
        $settings['ipv_session_family'] = $session === null ? '' : (str_contains((string)$session['server'], ':') ? 'inet6' : 'inet');
        $settings['ipv_session_interface'] = $session === null ? '' : (string)$session['interface'];
        /* WAN-role interfaces: the editor warns when one is chosen (NTP answered for any source there) */
        $settings['ntp_uplinks'] = implode(',', $this->uplinks());
        if (isset($cur['asset_enabled'])) {
            $gen = (new \OPNsense\PolicyAssets\PolicyAssets())->general;
            foreach (self::ASSET_OPTIONS as $key) {
                $settings[$key] = $gen->{self::ASSET_FIELDS[$key]}->getNodeData();
            }
            /* stored secrets: the editor shows "stored, leave empty to keep" */
            foreach (self::ASSET_SECRETS as $key) {
                $settings[$key . '_set'] = (string)$gen->{self::ASSET_FIELDS[$key]} !== '' ? '1' : '0';
            }
        }
        if (isset($cur['acme_ca'])) {
            $st = \OPNsense\PolicyCert\Acme::settings();
            $ifs = [];
            foreach ($st['interface_options'] as $o) {
                $ifs[$o['value']] = $o['label'];
            }
            $settings['acme_interfaces'] = self::optionMap($ifs, $cur['acme_interfaces'], true);
            $mdl = new \OPNsense\PolicyCert\PolicyCert();
            $settings['acme_ca'] = $mdl->acme->ca->getNodeData();
            $settings['acme_key_type'] = $mdl->acme->key_type->getNodeData();
            $settings['acme_installed'] = $st['installed'] ? '1' : '0';
            $settings['acme_challenge_port'] = $st['challenge_port'];
        }
        $settings['guest_agent'] = (new \OPNsense\Policy\GuestAgent())->mode->getNodeData();
        return ['settings' => $settings, 'nat_conflicts' => NatObjects::switchConflicts(NatObjects::MODE_CENTRAL)];
    }

    private static function validPort($value): bool
    {
        return ctype_digit((string)$value) && (int)$value >= 1 && (int)$value <= 65535;
    }

    public function setAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $post = $this->request->getPost('settings');
        if (!is_array($post)) {
            return ['result' => 'failed'];
        }
        $cur = $this->current();
        $new = $cur;
        foreach (array_keys($cur) as $key) {
            if (isset($post[$key]) && !is_array($post[$key])) {
                $new[$key] = trim((string)$post[$key]);
            } elseif (isset($post[$key]) && is_array($post[$key])) {
                $new[$key] = implode(',', array_map('trim', $post[$key]));
            }
        }
        $manualDate = trim((string)($post['manual_date'] ?? ''));
        $manualTime = trim((string)($post['manual_time'] ?? ''));

        /* the domain is optional like on the reference firewall; the base system builds the firewall's FQDN
           (hosts file, local DNS zone, DHCP default domain, GUI certificate, syslog) from it, so empty keeps the
           special-use default "internal" */
        if ($new['domain'] === '') {
            $new['domain'] = 'internal';
        }
        /* validation, messages keyed like the form fields */
        $v = [];
        if (!preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i', $new['hostname'])) {
            $v['settings.hostname'] = gettext("The host name may only contain the characters a-z, 0-9 and '-'.");
        }
        if (!preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i', $new['domain'])) {
            $v['settings.domain'] = gettext("The domain may only contain the characters a-z, 0-9, '-' and '.'.");
        }
        if ($new['timezone'] !== $cur['timezone'] && !isset($this->backendJson('system list timezones')[$new['timezone']])) {
            $v['settings.timezone'] = gettext('The selected time zone is invalid.');
        }
        if (!in_array($new['time_mode'], ['ntp', 'manual'], true)) {
            $v['settings.time_mode'] = gettext('Invalid choice.');
        }
        if ($new['time_mode'] == 'ntp') {
            if ($new['ntp_select'] == 'default') {
                $new['ntp_servers'] = str_replace(' ', ',', self::DEFAULT_TIMESERVERS);
            }
            /* addresses only: "a.b.c.d m.m.m.m" is one entry with a mask (refused), not two servers */
            $servers = [];
            foreach (explode(',', $new['ntp_servers']) as $item) {
                if (($error = IpInput::error($item, 'host')) !== null) {
                    $v['settings.ntp_servers'] = $error;
                    continue;
                }
                foreach (preg_split('/\s+/', trim(IpInput::normalize($item, 'host'))) as $server) {
                    if ($server !== '') {
                        $servers[] = $server;
                    }
                }
            }
            if (empty($servers) && !isset($v['settings.ntp_servers'])) {
                $v['settings.ntp_servers'] = gettext('Enter at least one NTP server.');
            }
            foreach ($servers as $server) {
                if (!filter_var($server, FILTER_VALIDATE_IP) &&
                    !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i', $server)) {
                    $v['settings.ntp_servers'] = sprintf(gettext('%s is no valid host name or IP address.'), $server);
                }
            }
            $new['ntp_servers'] = implode(',', $servers);
        } elseif ($manualDate !== '' || $manualTime !== '') {
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $manualDate) || !preg_match('/^\d{2}:\d{2}(:\d{2})?$/', $manualTime) ||
                strtotime("{$manualDate} {$manualTime}") === false) {
                $v['settings.manual_time'] = gettext('Enter a valid date and time.');
            }
        }
        $ifs = $this->interfaceOptions();
        foreach (array_filter(explode(',', $new['ntp_interfaces'])) as $if) {
            if (!isset($ifs[$if])) {
                $v['settings.ntp_interfaces'] = gettext('Unknown interface.');
            }
        }
        foreach (['https_port', 'ssh_port'] as $field) {
            if (!self::validPort($new[$field])) {
                $v["settings.{$field}"] = gettext('Enter a port between 1 and 65535.');
            }
        }
        if (empty($v['settings.https_port']) && $new['https_port'] === $new['ssh_port']) {
            $v['settings.ssh_port'] = gettext('The SSH port must differ from the HTTPS port.');
        }
        if ($new['http_redirect'] === '1' && $new['https_port'] === '80') {
            $v['settings.http_redirect'] = gettext('The HTTP redirect uses port 80, which is the HTTPS port.');
        }
        $new['pq_kex'] = $new['pq_kex'] === '0' ? '0' : '1';
        if (!ctype_digit($new['idle_timeout']) || (int)$new['idle_timeout'] < 1 || (int)$new['idle_timeout'] > 1440) {
            $v['settings.idle_timeout'] = gettext('Enter a value between 1 and 1440 minutes.');
        }
        if ($new['https_cert'] !== $cur['https_cert'] && !isset($this->certificates()[$new['https_cert']])) {
            $v['settings.https_cert'] = gettext('Select a certificate with a private key.');
        }
        if ($new['language'] !== $cur['language'] && !isset($this->backendJson('system list locales')[$new['language']])) {
            $v['settings.language'] = gettext('Unknown language.');
        }
        if ($new['theme'] !== $cur['theme'] && !isset($this->themes()[$new['theme']])) {
            $v['settings.theme'] = gettext('Unknown theme.');
        }
        $natMode = $new['central_snat'] === '0' ? NatObjects::MODE_POLICY : NatObjects::MODE_CENTRAL;
        if ($new['central_snat'] !== $cur['central_snat'] && !empty(NatObjects::switchConflicts($natMode))) {
            $items = array_map(fn($r) => sprintf('%s (%s): %s', $r['name'], $r['sequence'], implode(', ', array_merge($r['vips'], $r['pools']))),
                NatObjects::switchConflicts($natMode));
            $v['settings.central_snat'] = sprintf(
                gettext('Central NAT can not be enabled while firewall policies use virtual IPs or IP pools. Remove them from these policies first: %s'),
                implode('; ', $items)
            );
        }
        /* IP versions: one mode, kept interfaces only while a version is off, lockout check of this session */
        if (!isset(IpVersions::MODES[$new['ip_versions']])) {
            $v['settings.ip_versions'] = gettext('Invalid choice.');
            $new['ip_versions'] = $cur['ip_versions'];
        }
        $keep = $new['ip_versions'] === 'dual' ? [] : array_values(array_unique(array_filter(explode(',', $new['ipv_keep']))));
        $keepOptions = $this->keepOptions();
        foreach ($keep as $if) {
            if (!isset($keepOptions[$if]) && !in_array($if, IpVersions::settings()['keep'], true)) {
                $v['settings.ipv_keep'] = gettext('Unknown interface.');
            }
        }
        sort($keep);
        $new['ipv_keep'] = implode(',', $keep);
        $ipOld = IpVersions::settings();
        $ipNew = IpVersions::fromMode($new['ip_versions'], $keep);
        $ipOldCmp = $ipOld;
        sort($ipOldCmp['keep']);
        $ipChanged = $ipNew != $ipOldCmp;
        if ($ipChanged && empty($v['settings.ip_versions'])) {
            $names = $this->interfaceOptions();
            $errors = IpVersions::guard($ipOld, $ipNew, $this->adminSession(), ManagementListen::accessMap(),
                IpVersions::configuredFamilies(), $names);
            if (!empty($errors)) {
                $v['settings.ip_versions'] = implode(' ', $errors);
            }
        }
        if (isset($cur['ipv_dns64'])) {
            $new['ipv_dns64'] = $new['ipv_dns64'] === '1' ? '1' : '0';
            if ($new['ipv_dns64prefix'] !== '') {
                $prefix = \OPNsense\Policy\NatObjects::parsePrefix($new['ipv_dns64prefix']);
                if ($prefix === null || $prefix[2] !== 'inet6' || !in_array($prefix[1], \OPNsense\Policy\NatObjects::NAT64_LENGTHS, true)) {
                    $v['settings.ipv_dns64prefix'] = gettext('Enter an IPv6 prefix of length 32, 40, 48, 56, 64 or 96, e.g. 64:ff9b::/96.');
                } else {
                    $new['ipv_dns64prefix'] = $prefix[0] . '/' . $prefix[1];
                }
            }
        }
        if (!preg_match('/^[a-z0-9.:-]{1,253}$/i', $new['mail_server'])) {
            $v['settings.mail_server'] = gettext('Enter a host name or an IP address.');
        }
        if (!self::validPort($new['mail_port'])) {
            $v['settings.mail_port'] = gettext('Enter a port between 1 and 65535.');
        }
        if (!in_array($new['mail_security'], ['starttls', 'smtps'], true)) {
            $v['settings.mail_security'] = gettext('Invalid choice.');
        }
        if ($new['mail_auth'] === '1' && $new['mail_username'] === '') {
            $v['settings.mail_username'] = gettext('Enter the user name.');
        }
        $whitelist = array_values(array_unique(array_filter(array_map(
            fn($item) => trim(IpInput::normalize($item, 'network')),
            explode(',', $new['lockout_whitelist'])
        ))));
        foreach ($whitelist as $item) {
            if (($error = self::lockoutEntryError($item)) !== '') {
                $v['settings.lockout_whitelist'] = $error;
            }
        }
        $new['lockout_whitelist'] = implode(',', $whitelist);
        $new['lockout_enabled'] = $new['lockout_enabled'] === '0' ? '0' : '1';
        $lockout = new Lockout();
        $lockout->attempts = $new['lockout_attempts'];
        $lockout->window = $new['lockout_window'];
        $lockout->duration = $new['lockout_duration'];
        $lockout->whitelist = $new['lockout_whitelist'];
        foreach ($lockout->performValidation() as $msg) {
            $v['settings.lockout_' . $msg->getField()] = $v['settings.lockout_' . $msg->getField()] ?? $msg->getMessage();
        }
        $assets = null;
        if (isset($cur['asset_enabled'])) {
            $assets = new \OPNsense\PolicyAssets\PolicyAssets();
            foreach (self::ASSET_FIELDS as $key => $field) {
                if (in_array($key, self::ASSET_SECRETS, true) && $new[$key] === '') {
                    continue;
                }
                $assets->general->$field = $new[$key];
            }
            $fields = array_flip(self::ASSET_FIELDS);
            foreach ($assets->performValidation() as $msg) {
                $path = explode('.', (string)$msg->getField());
                $field = end($path);
                $key = 'settings.' . ($fields[$field] ?? 'asset_enabled');
                $v[$key] = $v[$key] ?? $msg->getMessage();
            }
        }
        $acmeKeys = isset($cur['acme_ca']) ? array_values(array_intersect(array_keys(array_diff_assoc($new, $cur)), array_keys(self::ACME_FIELDS))) : [];
        $acmeChanged = !empty($acmeKeys);
        $acmePost = [];
        if ($acmeChanged) {
            foreach (self::ACME_FIELDS as $key => $field) {
                $acmePost[$field] = $new[$key];
            }
            foreach (\OPNsense\PolicyCert\Acme::validateSettings($acmePost) as $field => $msg) {
                $key = 'settings.' . (array_search($field, self::ACME_FIELDS, true) ?: 'acme_ca');
                $v[$key] = $v[$key] ?? $msg;
            }
        }
        $guestAgent = new \OPNsense\Policy\GuestAgent();
        $guestAgent->mode = $new['guest_agent'];
        foreach ($guestAgent->performValidation() as $msg) {
            $v['settings.guest_agent'] = $msg->getMessage();
        }
        if (!empty($v)) {
            return ['result' => 'failed', 'validations' => $v];
        }

        /* write the stock configuration */
        $changed = array_keys(array_diff_assoc($new, $cur));
        /* manual date / time and an unchanged (empty) password are no changes */
        $setTime = $new['time_mode'] == 'manual' && $manualDate !== '' && $manualTime !== '';
        if ($acmeChanged) {
            /* own model and apply (ACME client objects, challenge responder), before the rest */
            $res = \OPNsense\PolicyCert\Acme::saveSettings($acmePost);
            if (($res['result'] ?? '') !== 'saved') {
                $vals = [];
                foreach ($res['validations'] ?? [] as $field => $msg) {
                    $vals['settings.' . (array_search($field, self::ACME_FIELDS, true) ?: 'acme_ca')] = $msg;
                }
                return ['result' => 'failed', 'validations' => $vals];
            }
            $changed = array_values(array_diff($changed, array_keys(self::ACME_FIELDS)));
            if (empty($changed) && !$setTime) {
                return ['result' => 'saved', 'changed' => $acmeKeys, 'applied' => ['acme']];
            }
        }
        if (empty($changed) && !$setTime) {
            return ['result' => 'saved', 'changed' => []];
        }
        /*
         * IP versions: the rollback timer is armed before anything is written, it records the settings to restore
         * (scripts/policy/localin_rollback.php, scope "ipversions"). Armed with APPLY_SECONDS first (reconfiguring the
         * interfaces, DHCP / DNS and IPsec can take longer than the confirmation window, a rollback must not run
         * during the apply), then armed again with ROLLBACK_SECONDS once everything is applied (same restore point).
         */
        $rollback = null;
        if ($ipChanged) {
            $token = bin2hex(random_bytes(16));
            $armed = json_decode(trim((string)(new Backend())->configdpRun('policy localin arm_ipversions', [self::APPLY_SECONDS, $token])), true);
            if (($armed['status'] ?? '') !== 'ok') {
                return ['result' => 'failed', 'validations' => [
                    'settings.ip_versions' => $armed['message'] ?? gettext('The rollback timer could not be armed, nothing was saved.'),
                ]];
            }
            $rollback = ['token' => $token, 'seconds' => self::ROLLBACK_SECONDS, 'deadline' => $armed['deadline'] ?? (time() + self::ROLLBACK_SECONDS)];
        }
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        $sys = $cfg->system;
        foreach (['hostname', 'domain', 'timezone', 'language'] as $key) {
            if (in_array($key, $changed, true)) {
                $sys->$key = $new[$key];
            }
        }
        if (in_array('theme', $changed, true)) {
            $cfg->theme = $new['theme'];
        }
        /* NTP: only when one of its fields changed (ntpd nodes are read with empty(), timeservers with isset()) */
        if (!empty(array_intersect($changed, ['time_mode', 'ntp_select', 'ntp_servers', 'ntp_server', 'ntp_interfaces']))) {
            if ($new['time_mode'] == 'ntp') {
                $sys->timeservers = str_replace(',', ' ', $new['ntp_servers']);
            } elseif (isset($sys->timeservers)) {
                unset($sys->timeservers);
            }
            if (!isset($cfg->ntpd)) {
                $cfg->addChild('ntpd');
            }
            /* "noserve" also blocks the replies of the NTP servers (see uplinks()): never set, cleared when found */
            unset($cfg->ntpd->noserve);
            $uplinks = $this->uplinks();
            $chosen = array_values(array_filter(explode(',', $new['ntp_interfaces'])));
            if ($new['ntp_server'] === '0') {
                $listen = $uplinks;
                $cfg->ntpd->policy_serve = 'none';
            } else {
                $listen = empty($chosen) ? [] : array_values(array_unique(array_merge($chosen, $uplinks)));
                $cfg->ntpd->policy_serve = empty($chosen) ? 'all' : implode(',', $chosen);
            }
            if (!empty($listen)) {
                $cfg->ntpd->interface = implode(',', $listen);
            } else {
                unset($cfg->ntpd->interface);
            }
        }
        /*
         * Only changed fields are written, and a default is written the way the stock pages do (stock code reads some
         * nodes with isset(): an empty node is not the default there):
         *   webgui port       '' for 443 (stock admin page; readers use empty() / != '')
         *   session_timeout   removed for the default 240 (stock admin page unsets it)
         *   ssh port          removed for 22 (openssh_configure_do() writes "Port <value>" whenever the node exists)
         */
        $webgui = $sys->webgui;
        $did = fn($key) => in_array($key, $changed, true);
        if ($did('https_port')) {
            $webgui->port = $new['https_port'] === '443' ? '' : $new['https_port'];
        }
        if ($did('http_redirect')) {
            if ($new['http_redirect'] === '1') {
                unset($webgui->disablehttpredirect);
            } else {
                $webgui->disablehttpredirect = '1';
            }
        }
        if ($did('https_cert')) {
            $webgui->{'ssl-certref'} = $new['https_cert'];
        }
        if ($did('idle_timeout')) {
            if ($new['idle_timeout'] === '240') {
                unset($webgui->session_timeout);
            } else {
                $webgui->session_timeout = $new['idle_timeout'];
            }
        }
        if ($did('ssh_port')) {
            if ($new['ssh_port'] === '22') {
                unset($sys->ssh->port);
            } else {
                $sys->ssh->port = $new['ssh_port'];
            }
        }
        if ($did('pq_kex')) {
            if ($new['pq_kex'] === '0') {
                $webgui->classical_kex = '1';
                $sys->ssh->kex = self::KEX_CLASSICAL;
            } else {
                unset($webgui->classical_kex);
                /* empty: OpenSSH's defaults, hybrid first */
                unset($sys->ssh->kex);
            }
        }
        $mailChanged = !empty(array_intersect(array_keys(array_diff_assoc($new, $cur)), [
            'mail_server', 'mail_port', 'mail_auth', 'mail_username', 'mail_password', 'mail_security', 'mail_verify'
        ]));
        if ($mailChanged) {
            $monit = new \OPNsense\Monit\Monit();
            $gen = $monit->general;
            $gen->mailserver = $new['mail_server'];
            $gen->port = $new['mail_port'];
            $gen->ssl = $new['mail_security'] === 'smtps' ? '1' : '0';
            $gen->sslverify = $new['mail_verify'] === '0' ? '0' : '1';
            if ($new['mail_auth'] === '1') {
                $gen->username = $new['mail_username'];
                if ($new['mail_password'] !== '') {
                    $gen->password = $new['mail_password'];
                }
            } else {
                $gen->username = '';
                $gen->password = '';
            }
            foreach ($monit->performValidation() as $msg) {
                if (strpos($msg->getField(), 'general.') !== false) {
                    Config::getInstance()->unlock();
                    return ['result' => 'failed', 'validations' => ['settings.mail_server' => $msg->getMessage()]];
                }
            }
            $monit->serializeToConfig(false, true);
        }
        $lldpChanged = !empty(array_intersect($changed, ['lldp_rx', 'lldp_tx']));
        if ($lldpChanged) {
            $meta = new \OPNsense\PolicyNet\InterfaceMeta();
            $meta->lldp_rx_global = $new['lldp_rx'] === '1' ? '1' : '0';
            $meta->lldp_tx_global = $new['lldp_tx'] === '1' ? '1' : '0';
            $meta->serializeToConfig(false, true);
        }
        $assetsChanged = $assets !== null && !empty(array_intersect($changed, array_keys(self::ASSET_FIELDS)));
        if ($assetsChanged) {
            $assets->serializeToConfig(false, true);
        }
        $lockoutKeys = ['lockout_attempts', 'lockout_window', 'lockout_duration', 'lockout_whitelist'];
        $lockoutChanged = !empty(array_intersect($changed, $lockoutKeys));
        if ($lockoutChanged) {
            $lockout->serializeToConfig(false, true);
        }
        if (in_array('lockout_enabled', $changed, true)) {
            if ($new['lockout_enabled'] === '1') {
                unset($sys->no_sshlockout);
            } else {
                $sys->no_sshlockout = '1';
            }
        }
        if ($new['central_snat'] !== $cur['central_snat']) {
            $mdl = new Policy();
            $mdl->general->nat_mode = $natMode;
            $mdl->serializeToConfig(false, true);
        }
        if ($ipChanged) {
            IpVersions::write($ipNew);
        }
        $guestAgentChanged = in_array('guest_agent', $changed, true);
        if ($guestAgentChanged) {
            $guestAgent->serializeToConfig(false, true);
        }
        $dns64Changed = isset($cur['ipv_dns64']) && !empty(array_intersect($changed, ['ipv_dns64', 'ipv_dns64prefix']));
        if ($dns64Changed) {
            $net = new \OPNsense\PolicyNet\NetServices();
            $net->dns->dns64 = $new['ipv_dns64'];
            $net->dns->dns64prefix = $new['ipv_dns64prefix'];
            $net->serializeToConfig(false, true);
        }
        Config::getInstance()->save();

        /* apply what changed, stock order */
        $backend = new Backend();
        $ran = [];
        $run = function (string $action, bool $detach = false) use ($backend, &$ran) {
            $backend->configdRun($action, $detach);
            $ran[] = $action;
        };
        $any = fn(array $keys) => !empty(array_intersect($keys, $changed));
        if ($any(['timezone'])) {
            $run('service restart timezone');
        }
        if ($setTime) {
            /* validated above: YYYY-MM-DD and HH:MM[:SS], no spaces or quotes reach configd */
            $run(sprintf('policy settime %sT%s', $manualDate, strlen($manualTime) == 5 ? $manualTime . ':00' : $manualTime));
        }
        if ($any(['hostname', 'domain'])) {
            $run('service restart hostname');
            $run('dns reload');
            $run('plugins configure dns');
            $run('plugins configure dhcp');
        }
        if ($any(['time_mode', 'ntp_select', 'ntp_servers', 'ntp_server', 'ntp_interfaces'])) {
            $run('service restart ntpd');
            $run('cron restart');
        }
        /* the ADMIN-HTTPS / ADMIN-SSH services of Local-In follow the ports on the firewall reload */
        /* ... and the Local-In NTP pass rules follow the local NTP server choice */
        if ($any(['central_snat', 'https_port', 'ssh_port', 'http_redirect', 'hostname', 'domain',
            'time_mode', 'ntp_server', 'ntp_interfaces', 'lockout_enabled'])) {
            $run('filter reload');
        }
        if ($mailChanged) {
            /* Monit itself is not enabled here: its configuration is only rendered (and reloaded while it runs) */
            $run('template reload OPNsense/Monit');
            if (!empty((string)(Config::getInstance()->object()->OPNsense->monit->general->enabled ?? ''))) {
                $run('monit reload');
            }
        }
        /* the handler reads the settings on its next event; never-lock-out entries and the duration apply now */
        if ($lockoutChanged) {
            $run('policy lockout sweep');
        }
        if ($any(['ssh_port', 'pq_kex'])) {
            $run('openssh restart');
        }
        if ($lldpChanged) {
            \OPNsense\PolicyNet\LldpSync::apply();
            $ran[] = 'lldpd';
        }
        if ($assetsChanged) {
            /* as the Detected Devices page did: list window of the MAC address objects, detection daemon, aliases */
            \OPNsense\PolicyAssets\PolicyAssets::writeWindow();
            $run((string)(new \OPNsense\PolicyAssets\PolicyAssets())->general->enabled === '1' ? 'policy_assets restart' : 'policy_assets stop');
            $run('filter refresh_aliases', true);
        }
        if ($guestAgentChanged) {
            $run('policy guestagent apply');
        }
        if ($ipChanged) {
            /* interfaces, DHCP / DNS (also DNS64), IPsec, firewall; reverted by the timer unless confirmed */
            foreach (IpVersions::apply($ipOld, $ipNew) as $action) {
                $ran[] = $action;
            }
            /* the confirmation window starts now */
            $token = bin2hex(random_bytes(16));
            $armed = json_decode(trim((string)$backend->configdpRun('policy localin arm_ipversions', [self::ROLLBACK_SECONDS, $token])), true);
            $rollback = ['token' => $token, 'seconds' => self::ROLLBACK_SECONDS,
                'deadline' => $armed['deadline'] ?? (time() + self::ROLLBACK_SECONDS)];
        } elseif ($dns64Changed) {
            $res = \OPNsense\PolicyNet\DhcpSync::apply();
            $ran[] = 'dhcp/dns: ' . ($res['status'] ?? 'failed');
        }
        $guiRestart = $any(['https_port', 'http_redirect', 'https_cert', 'pq_kex']);
        if ($guiRestart) {
            /* detached and delayed, like the stock page: this response still reaches the browser */
            $run('webgui restart 3', true);
        }
        return [
            'result' => 'saved',
            'changed' => array_merge($changed, $acmeKeys),
            'applied' => $acmeChanged ? array_merge(['acme'], $ran) : $ran,
            'redirect' => $guiRestart && $any(['https_port']) ? $new['https_port'] : null,
            'rollback' => $rollback,
        ];
    }
}
