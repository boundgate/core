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

namespace OPNsense\PolicyWifi;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Desired state of the managed access points and the calls into the controller backend
 * (scripts/policy_wifi/wifictl.py via configd: policywifi ...).
 * @package OPNsense\PolicyWifi
 */
class Controller
{
    const STATE_DIR = '/var/db/ospolicy_wifi';
    const DESIRED = '/var/db/ospolicy_wifi/desired.json';
    const STATUS = '/var/db/ospolicy_wifi/status.json';
    const ADOPT_DIR = '/var/db/ospolicy_wifi/adopt';
    const BANDS = ['2g' => 'r2', '5g' => 'r5', '6g' => 'r6'];

    /**
     * section id of an SSID on the access points (uci section names: letters, digits, _)
     * @param string $uuid SSID uuid
     * @return string
     */
    public static function ssidId(string $uuid): string
    {
        return substr(str_replace('-', '', $uuid), 0, 12);
    }

    /**
     * firewall interfaces: key => [device, network (IPv4 CIDR or null), vlan parent device, vlan tag]
     * @return array
     */
    public static function interfaces(): array
    {
        $cfg = Config::getInstance()->object();
        $vlans = [];
        if (isset($cfg->vlans)) {
            foreach ($cfg->vlans->children() as $vlan) {
                if ((string)$vlan->vlanif !== '') {
                    $vlans[(string)$vlan->vlanif] = ['parent' => (string)$vlan->if, 'tag' => (int)(string)$vlan->tag];
                }
            }
        }
        $result = [];
        foreach ($cfg->interfaces->children() as $key => $ifcfg) {
            $device = (string)$ifcfg->if;
            $network = null;
            if (Util::isIpv4Address((string)$ifcfg->ipaddr) && (string)$ifcfg->subnet !== '') {
                /* interface address with its prefix length: isIPInCIDR() masks the host bits */
                $network = (string)$ifcfg->ipaddr . '/' . (string)$ifcfg->subnet;
            }
            $result[$key] = [
                'descr' => (string)$ifcfg->descr ?: strtoupper($key),
                'device' => $device,
                'network' => $network,
                'parent' => $vlans[$device]['parent'] ?? null,
                'tag' => $vlans[$device]['tag'] ?? 0,
            ];
        }
        return $result;
    }

    /**
     * firewall interface an access point is connected to: the one whose IPv4 network holds its address
     * @param string $address management address
     * @param array $interfaces interfaces()
     * @return string|null interface key
     */
    public static function apInterface(string $address, array $interfaces): ?string
    {
        foreach ($interfaces as $key => $if) {
            if ($if['network'] !== null && Util::isIPInCIDR($address, $if['network'])) {
                return $key;
            }
        }
        return null;
    }

    /**
     * VLAN of an SSID on an access point: 0 = the access point's own network (untagged), a tag for a VLAN of
     * that network, null when the SSID's interface can not be reached from the access point
     * @return int|null
     */
    public static function ssidVlan(string $ssidIf, ?string $apIf, array $interfaces): ?int
    {
        if ($apIf === null || !isset($interfaces[$ssidIf])) {
            return null;
        }
        if ($ssidIf === $apIf) {
            return 0;
        }
        $if = $interfaces[$ssidIf];
        if ($if['parent'] !== null && $if['parent'] === $interfaces[$apIf]['device'] && $if['tag'] > 0) {
            return $if['tag'];
        }
        return null;
    }

    /**
     * radio settings of a band for an access point: profile, then the access point's overrides
     */
    private static function radio($profile, $ap, string $prefix): array
    {
        $radio = [
            'enabled' => (string)$profile->{$prefix . '_enabled'} === '1',
            /* one channel: fixed, several: channel planning, none: automatic selection of the access point */
            'channels' => array_values(array_filter(explode(',', (string)$profile->{$prefix . '_channels'}))),
            /* per access point: '' = profile, 'auto' or a fixed channel */
            'override' => (string)$ap->{$prefix . '_channel'},
            'width' => (int)substr((string)$profile->{$prefix . '_width'}, 1),
            'txpower' => (string)$profile->{$prefix . '_txpower'},
            'max_clients' => (int)(string)$profile->{$prefix . '_max_clients'},
            'density' => (int)substr((string)$profile->{$prefix . '_density'}, 1),
        ];
        $state = (string)$ap->{$prefix . '_state'};
        if ($state !== '') {
            $radio['enabled'] = $state === 'on';
        }
        if ((string)$ap->{$prefix . '_txpower'} !== '') {
            $radio['txpower'] = (string)$ap->{$prefix . '_txpower'};
        }
        return $radio;
    }

    /**
     * desired state of every adopted, enabled access point
     * @return array [aps => [...], warnings => [...]]
     */
    public static function desired(?PolicyWifi $mdl = null): array
    {
        $mdl = $mdl ?? new PolicyWifi();
        $interfaces = self::interfaces();
        $profiles = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $profile) {
            $profiles[$uuid] = $profile;
        }
        $ssids = [];
        foreach ($mdl->ssids->ssid->iterateItems() as $uuid => $ssid) {
            if ((string)$ssid->enabled === '1') {
                $ssids[$uuid] = $ssid;
            }
        }
        $aps = [];
        $warnings = [];
        foreach ($mdl->aps->ap->iterateItems() as $uuid => $ap) {
            if ((string)$ap->enabled !== '1' || (string)$ap->hostkey === '' || !isset($profiles[(string)$ap->profile])) {
                continue;
            }
            $profile = $profiles[(string)$ap->profile];
            $apIf = self::apInterface((string)$ap->address, $interfaces);
            $selected = array_filter(explode(',', (string)$ap->ssids));
            $entry = [
                'uuid' => $uuid, 'name' => (string)$ap->name, 'address' => (string)$ap->address,
                'hostkey' => (string)$ap->hostkey, 'uplink' => (string)$ap->uplink,
                'country' => (string)$profile->country, 'radios' => [], 'ssids' => [],
            ];
            foreach (self::BANDS as $band => $prefix) {
                $entry['radios'][$band] = self::radio($profile, $ap, $prefix);
            }
            foreach ($ssids as $suuid => $ssid) {
                if ((string)$ap->ssid_mode === 'selected' && !in_array($suuid, $selected, true)) {
                    continue;
                }
                $vlan = self::ssidVlan((string)$ssid->interface, $apIf, $interfaces);
                if ($vlan === null) {
                    $warnings[] = sprintf(
                        gettext('%s: SSID %s is not sent, its interface is neither the access point\'s network nor one of its VLANs.'),
                        (string)$ap->name,
                        (string)$ssid->name
                    );
                    continue;
                }
                $entry['ssids'][] = [
                    'id' => self::ssidId($suuid), 'uuid' => $suuid, 'name' => (string)$ssid->name,
                    'ssid' => (string)$ssid->ssid, 'security' => (string)$ssid->security,
                    'passphrase' => (string)$ssid->passphrase, 'pmf' => (string)$ssid->pmf, 'vlan' => $vlan,
                    'interface' => (string)$ssid->interface,
                    'bands' => array_values(array_filter(explode(',', (string)$ssid->bands))),
                    'broadcast' => (string)$ssid->broadcast === '1', 'isolate' => (string)$ssid->isolate === '1',
                    'max_clients' => (int)(string)$ssid->max_clients,
                    'fast_roaming' => (string)$ssid->fast_roaming === '1',
                    /* same mobility domain on every access point of the SSID */
                    'mobility_domain' => substr(md5('ospolicy-wifi-' . $suuid), 0, 4),
                    'neighbor_report' => (string)$ssid->neighbor_report === '1',
                    'bss_transition' => (string)$ssid->bss_transition === '1',
                ];
            }
            $aps[] = $entry;
        }
        return ['aps' => $aps, 'warnings' => $warnings];
    }

    /**
     * write the desired state for the backend (root only, holds the passphrases)
     * @return array warnings
     */
    public static function export(?PolicyWifi $mdl = null): array
    {
        $desired = self::desired($mdl);
        if (!is_dir(self::STATE_DIR)) {
            @mkdir(self::STATE_DIR, 0700, true);
        }
        $tmp = self::DESIRED . '.tmp';
        $old = umask(0077);
        file_put_contents($tmp, json_encode(['aps' => $desired['aps']]));
        umask($old);
        chmod($tmp, 0600);
        rename($tmp, self::DESIRED);
        return $desired['warnings'];
    }

    /**
     * run a backend command, JSON answer
     * @param string $action configd action below "policywifi"
     * @param array $params parameters
     * @param int $timeout seconds
     * @return array
     */
    public static function backend(string $action, array $params = [], int $timeout = 120): array
    {
        $raw = (new Backend())->configdpRun('policywifi ' . $action, $params, false, $timeout);
        $data = json_decode(trim((string)$raw), true);
        return is_array($data) ? $data : ['status' => 'failed', 'message' => trim((string)$raw)];
    }

    /**
     * export and push the configuration to one or all access points
     * @param string $which access point uuid or "all"
     * @return array [status, results, warnings]
     */
    public static function push(string $which = 'all', ?PolicyWifi $mdl = null): array
    {
        $warnings = self::export($mdl);
        $result = self::backend('push', [$which], 300);
        $result['warnings'] = $warnings;
        return $result;
    }

    /**
     * status of the access points with their clients, refreshed when older than $maxAge seconds
     * @param int $maxAge seconds
     * @return array
     */
    public static function status(int $maxAge = 15): array
    {
        $data = is_file(self::STATUS) ? json_decode((string)@file_get_contents(self::STATUS), true) : null;
        if (!is_array($data) || time() - (int)($data['time'] ?? 0) > $maxAge) {
            self::export();
            $data = self::backend('status', [], 60);
        }
        return is_array($data) ? $data : ['aps' => []];
    }

    const PLAN = '/var/db/ospolicy_wifi/plan.json';

    /**
     * last channel planning: {time, trigger, aps: {uuid: {band: {channel, cost, neighbours, networks}}}, unreachable}
     */
    public static function plan(): array
    {
        $data = is_file(self::PLAN) ? json_decode((string)@file_get_contents(self::PLAN), true) : null;
        return is_array($data) ? $data : [];
    }

    /**
     * run the channel planning now (scan, assign, push the access points whose channel changes)
     */
    public static function planNow(): array
    {
        self::export();
        return self::backend('plan', ['manual'], 600);
    }

    /**
     * access point firmware: installed / available release per access point, last check, upgrade run, events
     * (scripts/policy_wifi/apfirmware.py)
     * @return array
     */
    public static function firmware(): array
    {
        $data = self::backend('fwstatus', [], 30);
        return isset($data['status']) && $data['status'] === 'failed' ? ['aps' => [], 'error' => $data['message'] ?? ''] : $data;
    }

    /**
     * check the access points' firmware now (installed release over SSH, available releases from the OpenWrt
     * upgrade server)
     * @param string $which access point uuid or "all"
     */
    public static function firmwareCheck(string $which = 'all', ?PolicyWifi $mdl = null): array
    {
        $mdl = $mdl ?? new PolicyWifi();
        self::export($mdl);
        return self::backend('fwcheck', [$which, (string)$mdl->general->fw_series], 180);
    }

    /**
     * start an upgrade run in the background (one access point, or rolling over all with an available release)
     * @param string $which access point uuid or "all"
     * @param string $trigger manual | schedule
     * @param string $until end of the maintenance window (HH:MM) or ''
     */
    public static function firmwareUpgrade(string $which, string $trigger = 'manual', string $until = '', ?PolicyWifi $mdl = null): array
    {
        $mdl = $mdl ?? new PolicyWifi();
        self::export($mdl);
        return self::backend('fwupgrade', [$which, $trigger, (string)$mdl->general->fw_series, $until], 60);
    }

    /**
     * status row of an access point by uuid
     */
    public static function apStatus(array $status, string $uuid): ?array
    {
        foreach ($status['aps'] ?? [] as $row) {
            if (($row['uuid'] ?? '') === $uuid) {
                return $row;
            }
        }
        return null;
    }
}
