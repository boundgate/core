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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Policy\ListSupport;
use OPNsense\Policy\LocalIn;
use OPNsense\Policy\LocalInCompiler;
use OPNsense\Policy\LocalInMatcher;
use OPNsense\Policy\ManagementListen;
use OPNsense\Policy\PolicyCompiler;
use OPNsense\Policy\AdminPorts;
use OPNsense\Firewall\Util;
use OPNsense\Policy\PolicyMatcher;

/**
 * Local-In policies (traffic to the firewall itself).
 *   get / set                          general settings (enabled, implicit_deny, implicit_deny_log)
 *   search_policy, get_policy, add_policy, set_policy, del_policy, toggle_policy, toggle_policy_log,
 *   move_policy_before, move_policy_end
 *   implicit                           read-only rows grouped admin / network / other / default (anti-lockout,
 *                                      administrative access, system services, implicit deny), with counters
 *   stats                              counters per Local-In policy uuid
 *   apply (POST)                       reload with a 60 s rollback timer, returns the confirm token; also sets the
 *                                      management listen interfaces (ManagementListen), refused on a lockout
 *   confirm (POST token)               keep the change (only when this client would still be let in)
 *   rollback_status                    timer state (armed, remaining, since, notice of the last rollback)
 *   revert (POST)                      roll the unconfirmed changes back now
 *   rollback_dismiss (POST)            hide the rollback notice
 *   takeover_report                    /var/db/ospolicy/takeover-report.json
 *   admin_services (GET / POST uuids)  convert policies to ADMIN-HTTPS / ADMIN-SSH (dry run / save)
 *   scan_blocked                       Scan protection: blocked sources (remaining time), daemon state, whether
 *                                      this client is exempt (scripts/policy/scanwatch.py list)
 *   scan_unblock (POST addresses), scan_unblock_all (POST)
 * @package OPNsense\Policy\Api
 */
class LocalInController extends FilterBaseController
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['implicit', 'geoCheck'];

    use ListSupport;

    const ROLLBACK_SECONDS = 60;
    const REPORT_FILE = '/var/db/ospolicy/takeover-report.json';

    protected static $internalModelName = 'localin';
    protected static $internalModelClass = 'OPNsense\Policy\LocalIn';

    public function getAction()
    {
        return [self::$internalModelName => ['general' => $this->getModel()->general->getNodes()]];
    }

    /**
     * Geo Blocking profiles (module PolicyGeo) for the settings and the Local-In policy editor.
     * @return array {available, profiles: [{uuid, name, enabled, mode, countries}]}
     */
    public function geoAction()
    {
        if (!class_exists('OPNsense\\PolicyGeo\\Filter')) {
            return ['available' => false, 'profiles' => []];
        }
        $rows = [];
        foreach (\OPNsense\PolicyGeo\Filter::profiles(true) as $info) {
            $rows[] = ['uuid' => $info['uuid'], 'name' => $info['name'], 'enabled' => $info['enabled'],
                'mode' => $info['mode'], 'countries' => $info['countries']];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['available' => true, 'profiles' => $rows];
    }

    /**
     * Would Geo Blocking with this profile on these interfaces block the administrator's own connection?
     * POST {profile, interfaces} (read only), see \OPNsense\PolicyGeo\Filter::checkClient()
     */
    public function geoCheckAction()
    {
        $profile = (string)$this->request->getPost('profile');
        $interfaces = $this->request->getPost('interfaces');
        $interfaces = is_array($interfaces) ? array_map('strval', $interfaces) : LocalIn::entries((string)$interfaces);
        if ($profile === '' || !class_exists('OPNsense\\PolicyGeo\\Filter')) {
            return ['blocked' => false, 'affected' => false, 'reason' => 'off'];
        }
        return \OPNsense\PolicyGeo\Filter::checkClient(
            $profile,
            $interfaces,
            (string)$this->request->getClientAddress(),
            (string)($_SERVER['SERVER_ADDR'] ?? '')
        );
    }

    /**
     * Geo Blocking: the profiles' managed tables include the "Never lock out" list while traffic to the firewall is
     * geo blocked, keep them in sync with the Local-In settings and policies
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        if (class_exists('OPNsense\\PolicyGeo\\Filter')) {
            $result = parent::save($validateFullModel, $disable_validation);
            \OPNsense\PolicyGeo\Filter::sync(new \OPNsense\PolicyGeo\PolicyGeo());
            Config::getInstance()->save();
            return $result;
        }
        return parent::save($validateFullModel, $disable_validation);
    }

    public function setAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $mdl = $this->getModel();
            $mdl->general->setNodes($this->request->getPost(self::$internalModelName)['general'] ?? []);
            $result = $this->validate($mdl->general, self::$internalModelName . '.general');
            if (empty($result['result'])) {
                return $this->save(false, true);
            }
        }
        return $result;
    }

    public function searchPolicyAction()
    {
        $result = $this->searchBase('policies.policy', null, 'sequence');
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            $this->annotateAliasMeta($record, ['source', 'destination']);
            $record['services_meta'] = $this->serviceMeta((string)($record['services'] ?? ''));
        }
        unset($record);
        return $result;
    }

    public function getPolicyAction($uuid = null)
    {
        $result = $this->getBase('policy', 'policies.policy', $uuid);
        if ($this->request->get('fetchmode') === 'copy' && !empty($result['policy'])) {
            $result['policy']['sequence'] = (int)$result['policy']['sequence'] + 1;
        }
        return $result;
    }

    public function addPolicyAction()
    {
        return $this->addBase('policy', 'policies.policy');
    }

    public function setPolicyAction($uuid)
    {
        return $this->setBase('policy', 'policies.policy', $uuid);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('policies.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policies.policy', $uuid, $enabled);
    }

    public function togglePolicyLogAction($uuid, $log)
    {
        return $this->toggleRuleLogBase($uuid, $log, 'policies.policy');
    }

    public function movePolicyBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'policies.policy', 'sequence');
    }

    public function movePolicyEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'policies.policy', 'sequence');
    }

    /**
     * @return array interface key => ['if' => device], enabled configured interfaces
     */
    private function interfaceMap(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifname => $node) {
            if ($ifname != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                $result[$ifname] = ['if' => (string)$node->if, 'descr' => (string)$node->descr];
            }
        }
        return $result;
    }

    /**
     * @return array environment as policy_firewall_local() builds it
     */
    private function environment(array $ifmap): array
    {
        $env = LocalInCompiler::environment($ifmap);
        $env['antilockout'] = LocalInCompiler::antilockout();
        return $env;
    }

    /**
     * Read-only rows shown around the Local-In policies, with pf counters by label. Each row carries its
     * display group ("Implicit - <group>" sections):
     *   admin    administrative access of the interfaces (IPv4 and IPv6), anti-lockout ports not ticked there (blocked)
     *   network  services the firewall provides to the networks (DHCP, DNS, NTP, ICMPv6 ND / RA)
     *   other    protections, sshlockout, VPN listeners, high availability, redirects
     *   default  the implicit deny (strict) or the fall through to the system default deny (system)
     * Rows are listed in evaluation order within the response; `early` rows are evaluated before the
     * Local-In policies. Fields: group, section, interface, interface_name, family, service, port, proto,
     * description, action, early, label, stats.
     * @return array
     */
    public function implicitAction()
    {
        $ifmap = $this->interfaceMap();
        $env = $this->environment($ifmap);
        $stats = PolicyCompiler::stats(false, LocalInCompiler::ANCHOR);
        $names = [];
        foreach ($ifmap as $ifkey => $ifcfg) {
            $names[$ifkey] = !empty($ifcfg['descr']) ? $ifcfg['descr'] : strtoupper($ifkey);
        }
        $ifname = fn($ifkey) => $ifkey === '' ? gettext('any') : ($names[$ifkey] ?? $ifkey);
        $rows = [];
        $row = function (array $fields) use ($ifname) {
            $fields['interface'] = $fields['interface'] ?? '';
            return array_merge([
                'group' => 'other',
                'section' => 'system',
                'interface_name' => $ifname($fields['interface']),
                'family' => '',
                'service' => 'ALL',
                'port' => 'Any',
                'proto' => '',
                'description' => '',
                'action' => 'accept',
                'early' => false,
                'label' => '',
            ], $fields);
        };
        /* protections precede everything else like in the stock ruleset */
        $protections = [gettext('port 0'), gettext('virusprot table'),
            gettext('bogon and private networks where blocked on the interface')];
        $rows[] = $row([
            'section' => 'protection',
            'description' => gettext('Protections (system settings): ') . implode(', ', $protections),
            'action' => 'deny',
            'early' => true,
        ]);
        if (!empty($env['sshlockout'])) {
            $ports = array_values(array_unique($env['sshlockout']));
            $rows[] = $row([
                'section' => 'protection',
                'service' => 'sshlockout',
                'port' => implode(', ', $ports),
                'proto' => 'TCP',
                'description' => gettext('Hosts locked out after failed logins (sshlockout table): GUI and SSH ports'),
                'action' => 'deny',
                'early' => true,
                'label' => LocalInCompiler::ANCHOR . ':sshlockout',
            ]);
        }
        $implicit = LocalInCompiler::implicitRules($ifmap, $env);
        $network = ['ICMPv6-ND', 'DHCP', 'DHCPv6', 'DNS', 'NTP'];
        $mapped = [];
        foreach ($implicit as $rule) {
            $mapped[] = $row([
                'group' => $rule['section'] == 'admin' ? 'admin' : (in_array($rule['service'], $network, true) ? 'network' : 'other'),
                'section' => $rule['section'],
                'interface' => $rule['interface'],
                'family' => $rule['family'],
                'service' => $rule['service'],
                'port' => $rule['port'] !== '' ? $rule['port'] : 'Any',
                'proto' => $rule['proto'],
                'description' => $rule['description'],
                'early' => !empty($rule['early']),
                'label' => $rule['label'],
            ]);
        }
        /* evaluation order: early system services, (policies), the remaining implicit rules */
        foreach ($mapped as $item) {
            if ($item['early']) {
                $rows[] = $item;
            }
        }
        foreach ($mapped as $item) {
            if (!$item['early']) {
                $rows[] = $item;
            }
        }
        /*
         * The anti-lockout opens nothing by itself any more (the administrative access does): its ports whose
         * service is not ticked in the administrative access of its interface are blocked after the
         * administrative access rules, so the stock anti-lockout rule can not pass them (display only, see
         * LocalInCompiler::antilockoutUnticked()). Nothing to show when every port is ticked.
         */
        foreach (LocalInCompiler::antilockoutUnticked($env) as $ifkey => $families) {
            foreach ($families as $family => $ports) {
                if (!isset($ifmap[$ifkey]) || empty($ports)) {
                    continue;
                }
                $rows[] = $row([
                    'group' => 'admin',
                    'section' => 'antilockout',
                    'interface' => $ifkey,
                    'family' => $family,
                    'service' => 'anti-lockout',
                    'port' => implode(', ', $ports),
                    'proto' => 'TCP',
                    'description' => gettext('Anti-lockout ports not ticked in the Administrative Access of the interface: blocked'),
                    'action' => 'deny',
                    'label' => LocalInCompiler::ANCHOR . ':antilockout',
                ]);
            }
        }
        $strict = (string)$this->getModel()->general->implicit_deny == 'strict';
        $rows[] = $row([
            'group' => 'default',
            'section' => 'implicit_deny',
            'description' => $strict ? gettext('Implicit deny (strict)') :
                gettext('Implicit deny: the automatic system rules, then the system default deny'),
            'action' => 'deny',
            'label' => $strict ? LocalInCompiler::IMPLICIT_DENY_LABEL : '',
        ]);
        foreach ($rows as &$item) {
            $item['stats'] = $item['label'] !== '' ? ($stats[$item['label']] ?? null) : null;
        }
        unset($item);
        return [
            'status' => 'ok',
            'enabled' => !empty((string)$this->getModel()->general->enabled),
            'implicit_deny' => $strict ? 'strict' : 'system',
            'pending' => LocalInCompiler::pending(),
            'rows' => $rows,
            /* Local-In policies pinned to a former GUI / SSH port, DoH on the GUI port (AdminPorts) */
            'admin_ports' => AdminPorts::warnings(),
        ];
    }

    /**
     * Built-in dynamic services for the management ports (ADMIN-HTTPS, ADMIN-SSH):
     *   GET   the Local-In policies that would be converted from the static HTTPS / SSH services
     *   POST  convert them (uuids: comma separated policies reported as stale, converted from their former
     *         port without the purpose check) and save; the page then applies with the rollback timer
     * @return array ['status', 'converted' => [..], 'warnings' => AdminPorts::warnings()]
     */
    public function adminServicesAction()
    {
        $stale = array_values(array_filter(explode(',', (string)$this->request->getPost('uuids'))));
        if (!$this->request->isPost()) {
            $mdl = new LocalIn();
            $stale = array_column(AdminPorts::mismatches($mdl), 'uuid');
            return ['status' => 'ok', 'converted' => AdminPorts::convertLocalIn($mdl, null, $stale, true),
                'warnings' => AdminPorts::warnings()];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $converted = AdminPorts::convertLocalIn($mdl, null, $stale, true);
        if (empty($converted)) {
            Config::getInstance()->unlock();
            return ['status' => 'ok', 'converted' => []];
        }
        $result = $this->validate();
        if (!empty($result['result'])) {
            Config::getInstance()->unlock();
            return ['status' => 'failed'] + $result;
        }
        $this->save(false, true);
        return ['status' => 'ok', 'converted' => $converted];
    }

    /**
     * pf counters of the Local-In anchor per policy uuid
     */
    public function statsAction()
    {
        $all = PolicyCompiler::stats($this->request->isPost() && !empty($this->request->getPost('flush')), LocalInCompiler::ANCHOR);
        $result = ['status' => 'ok', 'stats' => []];
        foreach ($this->getModel()->policies->policy->iterateItems() as $uuid => $policy) {
            if (isset($all[$uuid])) {
                $result['stats'][$uuid] = $all[$uuid];
            }
        }
        return $result;
    }

    /**
     * Reload the firewall with a rollback timer: the change has to be confirmed (confirmAction()) within
     * ROLLBACK_SECONDS from a session that still reaches the firewall, otherwise the previous Local-In
     * configuration is restored.
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        /* management listen interfaces follow the policies: refuse what would lock this session out */
        $listen = ManagementListen::plan();
        $errors = $this->listenGuard($listen);
        if (!empty($errors)) {
            return ['status' => 'refused', 'message' => implode(' ', $errors), 'listen' => $listen];
        }
        $backend = new Backend();
        $token = bin2hex(random_bytes(16));
        /* the rollback also restores the listen settings recorded when it is armed */
        $armed = json_decode(trim($backend->configdpRun('policy localin arm', [self::ROLLBACK_SECONDS, $token])), true);
        if (($armed['status'] ?? '') != 'ok') {
            return [
                'status' => 'error',
                'message' => $armed['message'] ?? gettext('The rollback timer could not be armed, nothing was applied.'),
            ];
        }
        if (class_exists('OPNsense\\PolicyGeo\\Filter') && !empty(\OPNsense\PolicyGeo\Filter::pendingTables())) {
            /* Geo Blocking tables not loaded yet: fill them first, rules waiting for a table are left out (fail open) */
            \OPNsense\PolicyGeo\Filter::fillTables();
        }
        $status = trim($backend->configdRun('filter reload'));
        $listen = ManagementListen::apply('Local-In apply');
        return [
            'status' => 'ok',
            'reload' => $status,
            'listen' => ['target' => $listen['target'], 'restarted' => $listen['restarted'], 'notes' => $listen['notes']],
            'token' => $token,
            'seconds' => self::ROLLBACK_SECONDS,
            'deadline' => $armed['deadline'] ?? (time() + self::ROLLBACK_SECONDS),
        ];
    }

    /**
     * Lockout check of an apply for this session: before = the last confirmed Local-In policies (none: Local-In
     * was off) with the current listen settings, after = the saved policies with the planned listen settings.
     * @param array $plan ManagementListen::plan()
     * @return array error messages
     */
    private function listenGuard(array $plan): array
    {
        $after = $this->getModel();
        $before = is_file(LocalInCompiler::CONFIRMED_FILE) ?
            ManagementListen::modelFromXml((string)file_get_contents(LocalInCompiler::CONFIRMED_FILE)) : null;
        if ($before === null) {
            $before = new LocalIn();
            $before->general->enabled = '0';
        }
        $access = ManagementListen::accessMap();
        return ManagementListen::guard(
            $plan,
            ManagementListen::session((string)$this->request->getClientAddress(), (string)($_SERVER['SERVER_ADDR'] ?? '')),
            ['model' => $before, 'access' => $access, 'listen' => $plan['current']],
            ['model' => $after, 'access' => $access]
        );
    }

    /**
     * Confirm an apply. Before confirming, the client of this request is checked against the applied
     * Local-In policies: an established connection survives a reload, so the request alone does not prove
     * that a new connection from this client would still be accepted.
     */
    public function confirmAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        /* "current": the armed timer, confirmed from any Local-In page (list, editor, settings) of this administrator */
        $token = (string)$this->request->getPost('token');
        if ($token !== 'current' && !preg_match('/^[a-f0-9]{32}$/', $token)) {
            return ['status' => 'error', 'message' => gettext('Invalid token')];
        }
        $check = $this->clientCheck();
        $geo = $this->geoClientCheck();
        if ($geo !== null && !empty($geo['blocked'])) {
            return [
                'status' => 'refused',
                'message' => sprintf(
                    gettext('Your session (%s, %s) would be blocked by Geo Blocking, the change will be rolled back.'),
                    $geo['address'],
                    $geo['country'] ?: gettext('no country')
                ),
                'check' => $check,
                'geo' => $geo,
            ];
        }
        if ($check['action'] == 'deny') {
            return [
                'status' => 'refused',
                'message' => sprintf(
                    gettext('Your session (%s) would be blocked by %s, the change will be rolled back.'),
                    $check['client'],
                    $check['name']
                ),
                'check' => $check,
            ];
        }
        $result = json_decode(trim((new Backend())->configdpRun('policy localin confirm', [$token])), true);
        return is_array($result) ? $result + ['check' => $check] : ['status' => 'error'];
    }

    /**
     * Geo Blocking of the applied Local-In setting against this session (null: not configured)
     * @return array|null see \OPNsense\PolicyGeo\Filter::checkClient()
     */
    private function geoClientCheck(): ?array
    {
        if (!class_exists('OPNsense\\PolicyGeo\\Filter')) {
            return null;
        }
        $setting = \OPNsense\PolicyGeo\Filter::localSetting($this->getModel());
        if ($setting['profile'] === '') {
            return null;
        }
        return \OPNsense\PolicyGeo\Filter::checkClient(
            $setting['profile'],
            $setting['interfaces'],
            (string)$this->request->getClientAddress(),
            (string)($_SERVER['SERVER_ADDR'] ?? '')
        );
    }

    /**
     * Scan protection: {status, rows: [{address, since, until, remaining, proto, ports, sample, interface, loaded}],
     * enabled, running, client: {address, exempt}}
     */
    public function scanBlockedAction()
    {
        $client = (string)$this->request->getClientAddress();
        return $this->backendScan('policy scan list', [Util::isIpAddress($client) ? $client : '']);
    }

    public function scanUnblockAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        $posted = $this->request->getPost('addresses');
        $posted = is_array($posted) ? $posted : explode(',', (string)$posted);
        $addresses = [];
        foreach ($posted as $item) {
            $item = trim((string)$item);
            if ($item !== '' && Util::isIpAddress($item)) {
                $addresses[] = $item;
            }
        }
        if (empty($addresses)) {
            return ['status' => 'error', 'message' => gettext('Select at least one address.')];
        }
        return $this->backendScan('policy scan unblock', [implode(',', array_unique($addresses)), $this->sessionUser()]);
    }

    public function scanUnblockAllAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        return $this->backendScan('policy scan unblock_all', [$this->sessionUser()]);
    }

    private function backendScan(string $action, array $params = []): array
    {
        $out = trim((string)(new Backend())->configdpRun($action, $params));
        $data = json_decode(substr($out, (int)strpos($out, '{')), true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => gettext('The scan protection state could not be read.')];
    }

    private function sessionUser(): string
    {
        $user = $this->session !== null && $this->session->has('Username') ? (string)$this->session->get('Username') : '';
        $user = preg_replace('/[^A-Za-z0-9@._-]/', '', $user);
        return $user !== '' ? $user : 'api';
    }

    /**
     * Roll the unconfirmed Local-In changes back now (the armed timer)
     */
    public function revertAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        $result = json_decode(trim((new Backend())->configdRun('policy localin revert')), true);
        return is_array($result) ? $result : ['status' => 'error'];
    }

    /**
     * Hide the notice of the last rollback (page and notification)
     */
    public function rollbackDismissAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('POST required.')];
        }
        $result = json_decode(trim((new Backend())->configdRun('policy localin dismiss')), true);
        return is_array($result) ? $result : ['status' => 'error'];
    }

    public function rollbackStatusAction()
    {
        $result = json_decode(trim((new Backend())->configdRun('policy localin status')), true);
        return (is_array($result) ? $result : ['armed' => false]) + ['pending' => LocalInCompiler::pending()];
    }

    /**
     * Evaluate the current client (REMOTE_ADDR -> SERVER_ADDR:SERVER_PORT, tcp) against the Local-In model.
     * @return array
     */
    private function clientCheck(): array
    {
        $client = (string)$this->request->getClientAddress();
        $server = (string)($_SERVER['SERVER_ADDR'] ?? '');
        $port = (int)($_SERVER['SERVER_PORT'] ?? 443);
        $result = ['client' => $client, 'server' => $server, 'port' => $port, 'action' => 'unknown', 'name' => ''];
        if (!filter_var($client, FILTER_VALIDATE_IP) || !filter_var($server, FILTER_VALIDATE_IP)) {
            return $result;
        }
        $matcher = LocalInMatcher::live();
        $ifkey = self::routeInterface($client, $matcher->devices());
        if ($ifkey === null) {
            return $result;
        }
        $mdl = $this->getModel();
        if (empty((string)$mdl->general->enabled)) {
            return $result + ['action' => 'accept', 'name' => 'Local-In disabled'];
        }
        $eval = $matcher->evaluateLocal($mdl, [
            'interface' => $ifkey,
            'family' => PolicyMatcher::family($client),
            'protonum' => 6,
            'source' => $client,
            'destination' => $server,
            'source_port' => null,
            'destination_port' => $port,
            'icmptype' => null,
        ], $this->environment($this->interfaceMap()));
        if ($eval['action'] == 'fallthrough') {
            /* decided by the stock rules that follow: after the takeover only kept (unconverted) rules can pass */
            $takeover = new \OPNsense\Policy\Takeover();
            [$action, $by] = $takeover->evaluateStock($takeover->stockRules(), [
                'interface' => $ifkey, 'family' => PolicyMatcher::family($client), 'protonum' => 6, 'source' => $client,
                'destination' => $server, 'source_port' => null, 'destination_port' => $port, 'icmptype' => null,
            ], []);
            $eval['action'] = $action;
            $eval['name'] .= ' / stock rule: ' . $by;
        }
        return array_merge($result, $eval, ['interface' => $ifkey]);
    }

    /**
     * @param string $address client address
     * @param array $devices interface key => device
     * @return string|null interface the traffic from this address arrives on (route back to it)
     */
    public static function routeInterface(string $address, array $devices): ?string
    {
        $output = [];
        exec(sprintf(
            '/sbin/route -n get %s %s 2>/dev/null',
            strpos($address, ':') === false ? '-inet' : '-inet6',
            escapeshellarg($address)
        ), $output);
        foreach ($output as $line) {
            if (preg_match('/^\s*interface:\s*(\S+)/', $line, $m)) {
                $key = array_search($m[1], $devices, true);
                return $key === false ? null : $key;
            }
        }
        return null;
    }

    /**
     * Report of the install time takeover of the stock filter rules (takeover.php).
     */
    public function takeoverReportAction()
    {
        if (!is_file(self::REPORT_FILE)) {
            return ['status' => 'none'];
        }
        $report = json_decode((string)file_get_contents(self::REPORT_FILE), true);
        return is_array($report) ? ['status' => 'ok', 'report' => $report] : ['status' => 'error'];
    }
}
