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

namespace OPNsense\PolicyNet\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\Devices;
use OPNsense\PolicyNet\DnsServer;
use OPNsense\PolicyNet\DnsSync;
use OPNsense\PolicyNet\NetServices;

/**
 * DNS database: zones with their entries (one payload per zone, like the zone editor shows them).
 * Saved changes are applied by restarting Unbound, its start hook writes the include (DnsServer::write()).
 * @package OPNsense\PolicyNet
 */
class DnsDatabaseController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['dynamic'];

    use AutoApplyTrait;

    protected static $internalModelName = 'dnsdatabase';
    protected static $internalModelClass = 'OPNsense\PolicyNet\DnsDatabase';

    private const ENTRY_FIELDS = ['enabled', 'type', 'hostname', 'ip', 'target', 'preference', 'weight', 'port', 'text',
        'ttl', 'ptr', 'description'];

    protected function autoApplyPattern(): string
    {
        return '/^(add_?zone|set_?zone|del_?zone|toggle_?zone)$/i';
    }

    protected function autoApplyRun(): array
    {
        $result = AutoApply::configd('unbound restart', 120, fn($reply) => null);
        $status = DnsServer::status();
        if ($status['ok'] === false) {
            return ['applied' => false, 'apply_error' => implode("\n", $status['errors'] ?? [])];
        }
        return $result;
    }

    /**
     * @return array [zone uuid => entry count]
     */
    private function entryCounts(): array
    {
        $counts = [];
        foreach ($this->getModel()->entries->entry->iterateItems() as $entry) {
            $counts[(string)$entry->zone] = ($counts[(string)$entry->zone] ?? 0) + 1;
        }
        return $counts;
    }

    public function searchZoneAction()
    {
        $counts = $this->entryCounts();
        $dynamic = DnsServer::dynamicDomains();
        $rows = [];
        foreach ($this->getModel()->zones->zone->iterateItems() as $uuid => $zone) {
            $rows[] = [
                'uuid' => $uuid,
                'enabled' => (string)$zone->enabled,
                'name' => (string)$zone->name,
                'domain' => (string)$zone->domain,
                'view' => (string)$zone->view,
                'authoritative' => (string)$zone->authoritative,
                'local' => in_array(rtrim(strtolower((string)$zone->domain), '.'), $dynamic, true) ? '1' : '0',
                'ttl' => (string)$zone->ttl,
                'forwarder' => (string)$zone->forwarder,
                'entries' => $counts[$uuid] ?? 0,
                'description' => (string)$zone->description,
            ];
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    /**
     * @return array flat entries of a zone, configuration order
     */
    private function zoneEntries(string $uuid): array
    {
        $result = [];
        foreach ($this->getModel()->entries->entry->iterateItems() as $euuid => $entry) {
            if ((string)$entry->zone !== $uuid) {
                continue;
            }
            $row = ['uuid' => $euuid];
            foreach (self::ENTRY_FIELDS as $field) {
                $row[$field] = (string)$entry->$field;
            }
            $result[] = $row;
        }
        return $result;
    }

    public function getZoneAction($uuid = null)
    {
        $result = $this->getBase('zone', 'zones.zone', $uuid);
        if (isset($result['zone'])) {
            $result['zone']['entries'] = $uuid !== null && $this->request->get('fetchmode') !== 'copy' ?
                $this->zoneEntries((string)$uuid) : ($uuid !== null ? array_map(function ($e) {
                    unset($e['uuid']);
                    return $e;
                }, $this->zoneEntries((string)$uuid)) : []);
        }
        $types = [];
        foreach ($this->getModel()->entries->entry->Add()->type->getNodeData() as $key => $opt) {
            $types[] = ['value' => $key, 'label' => $opt['value']];
        }
        $result['entry_types'] = $types;
        return $result;
    }

    /**
     * Save a zone and its complete entry list
     * @param string|null $uuid zone, null for a new one
     */
    private function saveZone(?string $uuid): array
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('zone'))) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $post = $this->request->getPost('zone');
        $entries = is_array($post['entries'] ?? null) ? array_values($post['entries']) : [];
        unset($post['entries']);

        if ($uuid !== null) {
            $zone = $mdl->getNodeByReference('zones.zone.' . $uuid);
            if ($zone === null) {
                return ['result' => 'failed'];
            }
        } else {
            $zone = $mdl->zones->zone->Add();
        }
        $zone->setNodes($post);
        $zuuid = $zone->getAttribute('uuid');

        $existing = [];
        foreach ($mdl->entries->entry->iterateItems() as $euuid => $entry) {
            if ((string)$entry->zone === $zuuid) {
                $existing[$euuid] = $entry;
            }
        }
        $refs = [];
        foreach ($entries as $idx => $data) {
            if (!is_array($data)) {
                continue;
            }
            $euuid = (string)($data['uuid'] ?? '');
            $values = array_intersect_key($data, array_flip(self::ENTRY_FIELDS));
            if ($euuid !== '' && isset($existing[$euuid])) {
                $node = $existing[$euuid];
                unset($existing[$euuid]);
            } else {
                $node = $mdl->entries->entry->Add();
            }
            $node->setNodes(array_map('strval', $values));
            $node->zone = $zuuid;
            $refs[$node->__reference] = $idx;
        }
        foreach (array_keys($existing) as $euuid) {
            $mdl->entries->entry->del($euuid);
        }

        $validations = [];
        $entryErrors = [];
        foreach ($mdl->performValidation(true) as $msg) {
            $field = $msg->getField();
            $key = null;
            if (str_starts_with($field, $zone->__reference . '.')) {
                $key = 'zone.' . substr($field, strlen($zone->__reference) + 1);
            } else {
                foreach ($refs as $ref => $idx) {
                    if (str_starts_with($field, $ref . '.')) {
                        $data = $entries[$idx];
                        $label = trim((string)($data['hostname'] ?? '')) ?: '@';
                        $entryErrors[] = sprintf('%s (%s): %s', $label, (string)($data['type'] ?? ''), $msg->getMessage());
                        break;
                    }
                }
            }
            if ($key !== null && !isset($validations[$key])) {
                $validations[$key] = $msg->getMessage();
            }
        }
        if (!empty($entryErrors)) {
            $validations['zone.entries'] = implode('; ', array_unique($entryErrors));
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $this->save(false, true);
        return ['result' => 'saved', 'uuid' => $zuuid];
    }

    public function addZoneAction()
    {
        return $this->saveZone(null);
    }

    public function setZoneAction($uuid)
    {
        return $this->saveZone((string)$uuid);
    }

    public function delZoneAction($uuid)
    {
        $result = ['result' => 'failed'];
        if (!$this->request->isPost()) {
            return $result;
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        foreach (array_filter(explode(',', (string)$uuid)) as $zuuid) {
            if ($mdl->zones->zone->del($zuuid)) {
                $result['result'] = 'deleted';
                foreach (iterator_to_array($mdl->entries->entry->iterateItems()) as $euuid => $entry) {
                    if ((string)$entry->zone === $zuuid) {
                        $mdl->entries->entry->del($euuid);
                    }
                }
            }
        }
        if ($result['result'] == 'deleted') {
            $this->save(false, true);
        } else {
            Config::getInstance()->unlock();
        }
        return $result;
    }

    public function toggleZoneAction($uuid, $enabled = null)
    {
        return $this->toggleBase('zones.zone', $uuid, $enabled);
    }

    /**
     * Names registered automatically (read only in the DNS database): the firewall, devices and DHCP leases.
     * @return array ['rows' => [[domain, hostname, type, value, source]]]
     */
    public function dynamicAction()
    {
        $cfg = Config::getInstance()->object();
        $net = new NetServices();
        $domain = DnsSync::localDomain($net);
        $rows = [];
        $backend = new Backend();
        $ifconfig = json_decode($backend->configdRun('interface list ifconfig'), true) ?? [];

        $hostname = (string)$cfg->system->hostname;
        $sysdomain = (string)$cfg->system->domain;
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if ($ifkey == 'lo0' || empty((string)$node->enable)) {
                continue;
            }
            $dev = (string)$node->if;
            foreach ($ifconfig[$dev]['ipv4'] ?? [] as $addr) {
                $rows[] = [$sysdomain, $hostname, 'A', $addr['ipaddr'], 'firewall'];
            }
            foreach ($ifconfig[$dev]['ipv6'] ?? [] as $addr) {
                if (empty($addr['link-local']) && empty($addr['deprecated'])) {
                    $rows[] = [$sysdomain, $hostname, 'AAAA', $addr['ipaddr'], 'firewall'];
                }
            }
        }

        if (!$net->dns->register->isEmpty()) {
            foreach ((new Devices())->devices->device->iterateItems() as $device) {
                if ($device->dns_name->isEmpty()) {
                    continue;
                }
                $name = strtolower((string)$device->dns_name);
                if (!$device->ipv4->isEmpty()) {
                    $rows[] = [$domain, $name, 'A', (string)$device->ipv4, 'device'];
                }
                $ipv6 = (string)$device->ipv6;
                if ($ipv6 !== '' && Devices::isHostPart($ipv6)) {
                    $ipv6 = DnsSync::hostAddress($ipv6, (string)$device->interface, $ifconfig) ?? '';
                }
                if ($ipv6 !== '') {
                    $rows[] = [$domain, $name, 'AAAA', $ipv6, 'device'];
                }
            }
            $scopeDomains = [];
            foreach ($net->dhcp->scope->iterateItems() as $scope) {
                if ((string)$scope->domain !== '') {
                    $scopeDomains[(string)$scope->interface] = (string)$scope->domain;
                }
            }
            $ifmap = [];
            foreach ($cfg->interfaces->children() as $ifkey => $node) {
                $ifmap[(string)$node->if] = $ifkey;
            }
            $leases = json_decode($backend->configdRun('dnsmasq list leases'), true)['records'] ?? [];
            foreach ($leases as $lease) {
                $name = (string)($lease['hostname'] ?? '*');
                $address = (string)($lease['address'] ?? '');
                if ($name === '*' || $name === '' || $address === '') {
                    continue;
                }
                $ifkey = $ifmap[$lease['if'] ?? ''] ?? '';
                $rows[] = [$scopeDomains[$ifkey] ?? $domain, strtolower($name),
                    str_contains($address, ':') ? 'AAAA' : 'A', $address, 'lease'];
            }
        }

        $seen = [];
        $result = [];
        foreach ($rows as [$zone, $host, $type, $value, $source]) {
            $key = "$zone|$host|$type|$value";
            if (isset($seen[$key]) || $host === '') {
                continue;
            }
            $seen[$key] = true;
            $result[] = ['domain' => $zone, 'hostname' => $host, 'type' => $type, 'value' => $value, 'source' => $source];
        }
        return ['rows' => $result, 'domain' => $domain];
    }
}
