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

namespace OPNsense\PolicyWifi\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\DeviceDiscovery;
use OPNsense\PolicyWifi\Controller;
use OPNsense\PolicyWifi\PolicyWifi;

/**
 * WiFi Controller: managed access points (discover, adopt, configure, status)
 * @package OPNsense\PolicyWifi
 */
class ApsController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    /* read only actions clients may POST */
    public static $ospReadActions = ['discover', 'hostkey', 'status', 'planning', 'firmware', 'firmwareCheck'];

    protected static $internalModelName = 'ap';
    protected static $internalModelClass = 'OPNsense\PolicyWifi\PolicyWifi';

    /**
     * access points with their live status (online, model, firmware, radios, clients)
     */
    public function searchApAction()
    {
        $status = Controller::status((int)$this->request->get('max_age', 'int', 15));
        $plan = Controller::plan();
        $firmware = Controller::firmware();
        $fwRunning = !empty($firmware['job']['running']) ? (string)($firmware['job']['current']['uuid'] ?? '') : '';
        $result = $this->searchBase('aps.ap', null, 'name');
        foreach ($result['rows'] as &$row) {
            $s = Controller::apStatus($status, $row['uuid']);
            $row['online'] = $s === null ? '' : ($s['online'] ? '1' : '0');
            $row['model'] = $s['model'] ?? '';
            $row['firmware'] = isset($s['release']) ? 'OpenWrt ' . $s['release'] : '';
            $fw = $firmware['aps'][$row['uuid']] ?? [];
            $row['fw_state'] = (string)($fw['state'] ?? '');
            $row['fw_available'] = (string)($fw['available'] ?? '');
            $row['fw_reason'] = (string)($fw['reason'] ?? '');
            $row['fw_upgrade'] = $fw['upgrade'] ?? null;
            $row['fw_running'] = $fwRunning === $row['uuid'];
            $row['clients'] = $s === null ? '' : (string)count($s['clients'] ?? []);
            $row['uptime'] = $s['uptime'] ?? '';
            $row['status_message'] = $s['message'] ?? '';
            $channels = [];
            $row['radios'] = [];
            foreach ($s['radios'] ?? [] as $radio) {
                if (!empty($radio['up']) && !empty($radio['channel'])) {
                    $channels[] = (['2g' => '2.4', '5g' => '5', '6g' => '6'][$radio['band']] ?? '?') . ' GHz: ' . $radio['channel'];
                }
                $planned = $plan['aps'][$row['uuid']][$radio['band'] ?? ''] ?? null;
                $row['radios'][] = [
                    'planned' => $planned !== null && (string)($planned['channel'] ?? '') === (string)($radio['channel'] ?? ''),
                    'radio' => $radio['radio'], 'band' => $radio['band'] ?? '', 'up' => !empty($radio['up']),
                    'channel' => $radio['channel'] ?? null, 'txpower' => $radio['txpower'] ?? null,
                    'htmode' => $radio['htmode'] ?? '',
                    'clients' => count(array_filter($s['clients'] ?? [], fn($c) => ($c['radio'] ?? '') === $radio['radio'])),
                ];
            }
            $row['channels'] = implode(', ', $channels);
            unset($row['hostkey']);
        }
        return $result;
    }

    public function getApAction($uuid = null)
    {
        $result = $this->getBase('ap', 'aps.ap', $uuid);
        $node = $uuid ? $this->getModel()->getNodeByReference('aps.ap.' . $uuid) : null;
        if ($node !== null && (string)$node->hostkey !== '') {
            $parts = explode(' ', (string)$node->hostkey);
            $result['ap']['fingerprint'] = 'SHA256:' . rtrim(base64_encode(hash('sha256', base64_decode($parts[1] ?? ''), true)), '=');
            /* live information for the editor's info rows */
            $st = Controller::apStatus(Controller::status(60), (string)$uuid);
            $result['ap']['live'] = $st === null ? null : [
                'online' => !empty($st['online']), 'model' => $st['model'] ?? '', 'release' => $st['release'] ?? '',
                'revision' => $st['revision'] ?? '', 'target' => $st['target'] ?? '', 'uptime' => $st['uptime'] ?? null,
                'radios' => $st['radios'] ?? [], 'clients' => count($st['clients'] ?? []), 'message' => $st['message'] ?? '',
            ];
        }
        return $result;
    }

    public function setApAction($uuid)
    {
        /* adoption fields are not editable */
        $post = $this->request->getPost('ap');
        if (is_array($post)) {
            foreach (['hostkey', 'adopted', 'uplink', 'mac'] as $field) {
                unset($post[$field]);
            }
            $_POST['ap'] = $post;
        }
        return $this->setBase('ap', 'aps.ap', $uuid);
    }

    public function delApAction($uuid)
    {
        return $this->delBase('aps.ap', $uuid);
    }

    public function toggleApAction($uuid, $enabled = null)
    {
        return $this->toggleBase('aps.ap', $uuid, $enabled);
    }

    protected function autoApplyPattern(): string
    {
        return '/^(set(?!Planning|Firmware)|toggle)/i';
    }

    protected function autoApplyRun(): array
    {
        return ProfilesController::pushResult(Controller::push('all'));
    }

    /**
     * OpenWrt devices on the networks of the firewall that are not managed yet: online neighbours (device
     * detection, ARP / NDP) answering SSH with dropbear (OpenWrt's SSH server). ?address= probes one address.
     */
    public function discoverAction()
    {
        $managed = [];
        $managedAddr = [];
        foreach ((new PolicyWifi())->aps->ap->iterateItems() as $ap) {
            $managed[strtolower((string)$ap->mac)] = true;
            $managedAddr[(string)$ap->address] = true;
        }
        $candidates = [];
        $manual = trim((string)$this->request->get('address', 'string', ''));
        if ($manual !== '') {
            if (!Util::isIpAddress($manual)) {
                return ['rows' => [], 'message' => gettext('Enter an IP address.')];
            }
            $candidates[$manual] = ['address' => $manual, 'mac' => '', 'vendor' => '', 'hostname' => '', 'interface' => ''];
        } else {
            foreach (DeviceDiscovery::devices('', true) as $dev) {
                $address = '';
                foreach ($dev['current'] ?? [] as $a) {
                    if (Util::isIpv4Address($a)) {
                        $address = $a;
                        break;
                    }
                }
                if ($address === '' || isset($managed[strtolower($dev['mac'])])) {
                    continue;
                }
                $candidates[$address] = [
                    'address' => $address, 'mac' => strtolower($dev['mac']), 'vendor' => $dev['vendor'] ?? '',
                    'hostname' => $dev['hostname'] ?? '', 'interface' => $dev['if_descr'] ?? '',
                ];
            }
        }
        if (empty($candidates)) {
            return ['rows' => []];
        }
        $probe = Controller::backend('probe', [implode(',', array_keys($candidates))], 60);
        $rows = [];
        foreach ($probe['rows'] ?? [] as $p) {
            if (empty($p['openwrt']) && $manual === '') {
                continue;
            }
            $row = $candidates[$p['address']] ?? null;
            if ($row === null) {
                continue;
            }
            if ($row['mac'] === '') {
                foreach (DeviceDiscovery::neighbours() as $address => $n) {
                    if ((string)$address === $row['address']) {
                        $row['mac'] = strtolower($n['mac']);
                    }
                }
            }
            $row['ssh'] = !empty($p['ssh']);
            $row['openwrt'] = !empty($p['openwrt']);
            $row['banner'] = $p['banner'] ?? '';
            $row['managed'] = isset($managedAddr[$row['address']]) || isset($managed[$row['mac']]);
            $rows[] = $row;
        }
        return ['rows' => $rows];
    }

    /**
     * SSH host key of a candidate, shown to the administrator for confirmation before the adoption
     */
    public function hostkeyAction()
    {
        $address = trim((string)$this->request->get('address', 'string', ''));
        if (!Util::isIpAddress($address)) {
            return ['status' => 'failed', 'message' => gettext('Enter an IP address.')];
        }
        return Controller::backend('hostkey', [$address], 30);
    }

    /**
     * adopt an access point: POST address, mac, hostkey (confirmed), password (current root password of the
     * access point, empty for a new OpenWrt installation), name, profile.
     * The firewall logs in once with the password, installs its key, switches password logins and the access
     * point's web interface off, then manages it with the key only. Saved only when that worked.
     */
    public function adoptAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $address = trim((string)$this->request->getPost('address', 'string', ''));
        $hostkey = trim((string)$this->request->getPost('hostkey', 'string', ''));
        $password = (string)$this->request->getPost('password');
        $mdl = $this->getModel();
        $node = $mdl->aps->ap->Add();
        $node->setNodes([
            'name' => (string)$this->request->getPost('name', 'string', ''),
            'address' => $address,
            'mac' => strtolower((string)$this->request->getPost('mac', 'string', '')),
            'hostkey' => $hostkey,
            'profile' => (string)$this->request->getPost('profile', 'string', ''),
        ]);
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $node->__reference . '.')) {
                $validations['ap.' . substr($field, strlen($node->__reference) + 1)] = $msg->getMessage();
            }
        }
        if ($hostkey === '') {
            $validations['ap.hostkey'] = gettext('Confirm the host key of the access point.');
        }
        if (!empty($validations)) {
            return ['status' => 'failed', 'validations' => $validations];
        }
        $uuid = $node->getAttribute('uuid');
        if (!is_dir(Controller::ADOPT_DIR)) {
            @mkdir(Controller::ADOPT_DIR, 0700, true);
        }
        $file = Controller::ADOPT_DIR . '/' . $uuid . '.json';
        $old = umask(0077);
        file_put_contents($file, json_encode(['address' => $address, 'hostkey' => $hostkey, 'password' => $password]));
        umask($old);
        $result = Controller::backend('adopt', [$uuid], 90);
        @unlink($file);
        if (($result['status'] ?? '') !== 'ok') {
            return ['status' => 'failed', 'message' => (string)($result['message'] ?? gettext('adoption failed'))];
        }
        $facts = $result['facts'] ?? [];
        $node->uplink = preg_match('/^[A-Za-z0-9_.\-]{1,15}$/', (string)($facts['uplink'] ?? '')) ? $facts['uplink'] : '';
        $node->adopted = date('Y-m-d H:i');
        if ((string)$node->mac === '' && !empty($facts['mac'])) {
            $node->mac = strtolower($facts['mac']);
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        $push = Controller::push($uuid, $mdl);
        return ['status' => 'ok', 'uuid' => $uuid, 'facts' => [
            'model' => $facts['model'] ?? '', 'release' => $facts['release'] ?? '', 'uplink' => $facts['uplink'] ?? '',
            'radios' => count($facts['radios'] ?? []),
        ], 'push' => ProfilesController::pushResult($push)];
    }

    /**
     * push the configuration again (one access point or all)
     */
    public function pushAction($uuid = 'all')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $which = preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ? (string)$uuid : 'all';
        $result = ProfilesController::pushResult(Controller::push($which));
        return array_merge(['status' => $result['applied'] ? 'ok' : 'failed'], $result);
    }

    /**
     * channel planning settings and the result of the last run
     */
    public function planningAction()
    {
        $mdl = $this->getModel();
        $plan = Controller::plan();
        return [
            'general' => [
                'plan_mode' => (string)$mdl->general->plan_mode, 'plan_time' => (string)$mdl->general->plan_time,
                'plan_hours' => (string)$mdl->general->plan_hours,
            ],
            'last' => empty($plan) ? null : [
                'time' => $plan['time'] ?? null, 'trigger' => $plan['trigger'] ?? '',
                'planned' => array_sum(array_map('count', $plan['aps'] ?? [])), 'unreachable' => $plan['unreachable'] ?? [],
            ],
        ];
    }

    /**
     * save the channel planning schedule (POST general[plan_mode|plan_time|plan_hours])
     */
    public function setPlanningAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $mdl = $this->getModel();
        $post = $this->request->getPost('general');
        $mdl->general->setNodes(array_intersect_key(is_array($post) ? $post : [], array_flip(['plan_mode', 'plan_time', 'plan_hours'])));
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            if (str_starts_with($msg->getField(), 'general.')) {
                $validations[$msg->getField()] = $msg->getMessage();
            }
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        (new \OPNsense\Core\Backend())->configdRun('cron restart');
        return ['result' => 'saved'];
    }

    /**
     * run the channel planning now ("Optimise channels")
     */
    public function planAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        return Controller::planNow();
    }

    /**
     * access point firmware: per access point the installed and available OpenWrt release, how it is upgraded,
     * the last check, the running or last upgrade run, recent events and the firmware settings
     */
    public function firmwareAction()
    {
        $mdl = $this->getModel();
        $data = Controller::firmware();
        $names = [];
        foreach ($mdl->aps->ap->iterateItems() as $uuid => $ap) {
            $names[$uuid] = ['name' => (string)$ap->name, 'address' => (string)$ap->address,
                'enabled' => (string)$ap->enabled, 'adopted' => (string)$ap->hostkey !== ''];
        }
        $rows = [];
        foreach ($names as $uuid => $ap) {
            $fw = $data['aps'][$uuid] ?? [];
            $rows[] = array_merge($ap, [
                'uuid' => $uuid, 'state' => (string)($fw['state'] ?? ''), 'reason' => (string)($fw['reason'] ?? ''),
                'current' => (string)($fw['current'] ?? ''), 'available' => (string)($fw['available'] ?? ''),
                'newest' => (string)($fw['newest'] ?? ''), 'owut' => !empty($fw['owut']),
                'model' => (string)($fw['model'] ?? ''), 'target' => (string)($fw['target'] ?? ''),
                'checked' => $fw['checked'] ?? null, 'reachable' => $fw['reachable'] ?? null,
                'upgrade' => $fw['upgrade'] ?? null,
            ]);
        }
        $general = $mdl->general;
        return [
            'rows' => $rows, 'checked' => $data['checked'] ?? null, 'error' => (string)($data['error'] ?? ''),
            'releases' => $data['releases'] ?? (object)[], 'job' => empty($data['job']) ? null : $data['job'],
            'events' => array_reverse(array_slice($data['events'] ?? [], -50)),
            'available' => count(array_filter($rows, fn($r) => $r['state'] === 'available' && $r['enabled'] === '1')),
            'settings' => [
                'fw_series' => (string)$general->fw_series, 'fw_auto' => (string)$general->fw_auto,
                'fw_days' => (string)$general->fw_days, 'fw_start' => (string)$general->fw_start,
                'fw_end' => (string)$general->fw_end,
            ],
        ];
    }

    /**
     * check the firmware of all (or one) access points now
     */
    public function firmwareCheckAction($uuid = 'all')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $which = preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ? (string)$uuid : 'all';
        return Controller::firmwareCheck($which, $this->getModel());
    }

    /**
     * upgrade one access point, or all with an available release one after the other ("all"), in the
     * background; the progress is in firmware
     */
    public function upgradeAction($uuid = 'all')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $which = preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ? (string)$uuid : 'all';
        if ($which !== 'all' && $this->getModel()->getNodeByReference('aps.ap.' . $which) === null) {
            return ['status' => 'failed', 'message' => gettext('Unknown access point.')];
        }
        $result = Controller::firmwareUpgrade($which, 'manual', '', $this->getModel());
        if (($result['status'] ?? '') === 'busy') {
            $result['message'] = gettext('An access point upgrade is already running.');
        }
        return $result;
    }

    /**
     * firmware settings: release series and automatic upgrades in a maintenance window
     * (POST general[fw_series|fw_auto|fw_days|fw_start|fw_end])
     */
    public function setFirmwareAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $mdl = $this->getModel();
        $post = $this->request->getPost('general');
        $fields = ['fw_series', 'fw_auto', 'fw_days', 'fw_start', 'fw_end'];
        $mdl->general->setNodes(array_intersect_key(is_array($post) ? $post : [], array_flip($fields)));
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            if (str_starts_with($msg->getField(), 'general.')) {
                $validations[$msg->getField()] = $msg->getMessage();
            }
        }
        if ((string)$mdl->general->fw_auto === '1' && (string)$mdl->general->fw_start === (string)$mdl->general->fw_end) {
            $validations['general.fw_end'] = gettext('The window must end after it starts.');
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        (new \OPNsense\Core\Backend())->configdRun('cron restart');
        return ['result' => 'saved'];
    }

    /**
     * live status of all access points (refreshed now)
     */
    public function statusAction()
    {
        return Controller::status(0);
    }
}
