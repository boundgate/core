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

namespace OPNsense\PolicyAssets\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\References;
use OPNsense\PolicyNet\DeviceDiscovery;
use OPNsense\PolicyNet\Devices;
use OPNsense\PolicyNet\DhcpSync;

/**
 * Asset Identity Center: one device with everything known about it (identity, detection evidence, addresses,
 * DHCP, objects and policies referencing it, traffic and security of the last hours from the Log & Report database)
 * @package OPNsense\PolicyAssets
 */
class AssetsController extends ApiControllerBase
{
    /* Delete removes detected devices (Network device data): a writable Asset Identity Center (Dashboard) is not
       enough, it needs Network Read-Write */
    public static $ospWriteAlso = ['delete' => 'network'];

    /**
     * GET ?mac=..&hours=24
     * @return array
     */
    public function detailAction()
    {
        $mac = strtolower(trim((string)$this->request->get('mac', 'string', '')));
        if (!preg_match('/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/', $mac)) {
            return ['status' => 'failed', 'message' => gettext('Invalid MAC address.')];
        }
        $hours = max(1, min(168, (int)$this->request->get('hours', 'int', 24)));
        $device = null;
        foreach (DeviceDiscovery::devices('', true) as $row) {
            if ($row['mac'] === $mac) {
                $device = $row;
                break;
            }
        }
        if ($device === null) {
            return ['status' => 'notfound', 'message' => gettext('This device is not known (any more).')];
        }
        $backend = new Backend();
        $detection = json_decode($backend->configdpRun('policy_assets asset', [$mac]), true) ?: [];
        $request = base64_encode(json_encode(['mac' => $mac, 'addresses' => $device['addresses'], 'hours' => $hours]));
        $traffic = json_decode($backend->configdpRun('policy_assets detail', [$request]), true) ?: ['status' => 'error'];
        /* capture device -> interface, for "connected to our port" of LLDP / CDP neighbours */
        $interfaces = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $ifcfg) {
            if ((string)$ifcfg->if !== '') {
                $interfaces[(string)$ifcfg->if] = ['interface' => $ifkey, 'descr' => (string)$ifcfg->descr ?: strtoupper($ifkey)];
            }
        }
        return [
            'status' => 'ok',
            'device' => $device,
            'interfaces' => $interfaces,
            'detection' => $detection['asset'] ?? null,
            'observations' => $this->observations($detection['observations'] ?? []),
            'references' => $this->references($device),
            'traffic' => $traffic,
        ];
    }

    /**
     * POST macs[]=..: delete the identity data (detection observations and result) of devices and hide them until
     * they are seen again. Devices with a DHCP reservation are refused: their reservation is deleted first.
     * @return array {status, deleted: [mac], refused: [{mac, name, address}]}
     */
    public function deleteAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => gettext('Use POST.')];
        }
        $macs = $this->request->getPost('macs');
        $macs = is_array($macs) ? $macs : preg_split('/[\s,]+/', (string)$macs);
        $wanted = [];
        foreach ($macs as $mac) {
            $mac = strtolower(trim((string)$mac));
            if ($mac === '') {
                continue;
            }
            if (!preg_match('/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/', $mac)) {
                return ['status' => 'failed', 'message' => gettext('Invalid MAC address.')];
            }
            $wanted[$mac] = true;
        }
        if (empty($wanted) || count($wanted) > 1000) {
            return ['status' => 'failed', 'message' => gettext('Select the devices to delete.')];
        }
        /* reservations (Network > Devices) keep their device: deleting the reservation comes first */
        $refused = [];
        foreach ((new Devices())->devices->device->iterateItems() as $device) {
            $mac = strtolower((string)$device->mac);
            if (isset($wanted[$mac]) && DhcpSync::isReservation($device)) {
                $refused[] = ['mac' => $mac, 'name' => (string)$device->name, 'address' => (string)$device->ipv4];
                unset($wanted[$mac]);
            }
        }
        $deleted = [];
        if (!empty($wanted)) {
            $names = [];
            foreach (DeviceDiscovery::devices('', true) as $row) {
                if (isset($wanted[$row['mac']])) {
                    $names[$row['mac']] = $row['hostname'] ?: ($row['names'][0] ?? '');
                }
            }
            $out = json_decode((new Backend())->configdpRun('policy_assets forget', [implode(',', array_keys($wanted))]), true);
            if (($out['status'] ?? '') !== 'ok') {
                return ['status' => 'failed', 'message' => (string)($out['message'] ?? gettext('The devices could not be deleted.')),
                    'refused' => $refused];
            }
            $deleted = array_values($out['forgotten'] ?? []);
            DeviceDiscovery::flushDetections();
            /* Log & Report > Events (configuration change, from the audit log) */
            $user = Config::getInstance()->getRevisionContext()['username'] ?? '(unknown)';
            $labels = array_map(fn($m) => !empty($names[$m]) ? sprintf('%s (%s)', $m, $names[$m]) : $m, $deleted);
            openlog('audit', LOG_ODELAY, LOG_AUTH);
            syslog(LOG_NOTICE, sprintf(
                'user %s changed configuration: Asset Identity Center deleted the identity data of %s',
                $user,
                implode(', ', $labels)
            ));
            closelog();
        }
        return ['status' => 'ok', 'deleted' => $deleted, 'refused' => $refused];
    }

    /**
     * raw observations for the DHCP / fingerprint section (values as recorded, time stamps as ISO)
     */
    private function observations(array $rows): array
    {
        $result = [];
        foreach ($rows as $row) {
            $result[] = [
                'source' => (string)($row['source'] ?? ''),
                'key' => (string)($row['key'] ?? ''),
                'value' => $row['value'] ?? [],
                'count' => (int)($row['count'] ?? 0),
                'first' => gmdate('Y-m-d\TH:i:s\Z', (int)($row['first'] ?? 0)),
                'last' => gmdate('Y-m-d\TH:i:s\Z', (int)($row['last'] ?? 0)),
            ];
        }
        return $result;
    }

    /**
     * address objects containing the device (MAC or one of its addresses), its reservation and what uses them
     */
    private function references(array $device): array
    {
        $objects = [];
        $mac = $device['mac'];
        $addresses = $device['addresses'];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->xpath('//OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
            $type = (string)$alias->type;
            if (!in_array($type, ['host', 'network', 'mac'], true) || (string)$alias->enabled === '0') {
                continue;
            }
            $matched = [];
            foreach (preg_split('/[\n,]+/', (string)$alias->content) as $entry) {
                $entry = trim($entry);
                if ($entry === '') {
                    continue;
                }
                if ($type === 'mac') {
                    if (str_starts_with($mac, strtolower($entry))) {
                        $matched[] = $entry;
                    }
                    continue;
                }
                foreach ($addresses as $a) {
                    if ($entry === $a || (strpos($entry, '/') !== false && Util::isSubnet($entry) && Util::isIPInCIDR($a, $entry))) {
                        $matched[] = $entry;
                        break;
                    }
                }
            }
            if (empty($matched)) {
                continue;
            }
            $uuid = (string)$alias['uuid'];
            $usedBy = [];
            foreach (References::find('address', $uuid) as $e) {
                if (empty($e['implicit'])) {
                    $usedBy[] = ['type' => $e['type'], 'name' => $e['name'], 'url' => $e['url'], 'disabled' => !empty($e['disabled'])];
                }
            }
            $objects[] = [
                'uuid' => $uuid,
                'name' => References::displayName('address', $uuid),
                'type' => $type,
                'matched' => array_values(array_unique($matched)),
                'url' => '/ui/policy/address?' . http_build_query(['highlight' => $uuid]),
                'used_by' => $usedBy,
                'reservation' => $device['alias'] !== '' && (string)$alias->name === $device['alias'],
                'networks' => $type === 'network' && empty(array_filter($matched, fn($m) => strpos($m, '/') === false)),
            ];
        }
        /* where the device (reservation) itself is used */
        $deviceRefs = [];
        if (!empty($device['device_uuid'])) {
            foreach (References::find('device', $device['device_uuid']) as $e) {
                if (empty($e['implicit'])) {
                    $deviceRefs[] = ['type' => $e['type'], 'name' => $e['name'], 'url' => $e['url']];
                }
            }
        }
        /* specific objects first, wide networks last */
        usort($objects, fn($a, $b) => [(int)$a['networks'], $a['name']] <=> [(int)$b['networks'], $b['name']]);
        return ['objects' => $objects, 'device' => $deviceRefs];
    }
}
