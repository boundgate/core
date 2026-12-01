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

namespace OPNsense\PolicyIsdb\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\PolicyIsdb\Catalog;
use OPNsense\PolicyIsdb\PolicyIsdb;
use OPNsense\PolicyIsdb\Resolver;

/**
 * Internet Service Database: predefined services, lookup, sources and the picker list for policies.
 * Read only, apart from update (download now).
 * @package OPNsense\PolicyIsdb
 */
class CatalogController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['picker', 'sources'];

    /**
     * @return array service name => [references]: groups now, policies once they use internet services
     */
    private function references(): array
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index: policies, groups, SD-WAN rules, policy routes */
            return \OPNsense\Policy\References::rowsByKey('isdb');
        }
        $result = class_exists('OPNsense\\Policy\\Policy') ? \OPNsense\Policy\Policy::internetServiceReferences() : [];
        foreach ((new PolicyIsdb())->groups->group->iterateItems() as $uuid => $grp) {
            foreach (array_filter(explode(',', (string)$grp->members)) as $member) {
                $result[$member][] = [
                    'kind' => gettext('Internet service group'),
                    'name' => (string)$grp->name,
                    'url' => '/ui/policy_isdb/database#edit-group=' . $uuid,
                ];
            }
        }
        return $result;
    }

    /**
     * @return array configd status of the database (sources, tables, running)
     */
    private function backendStatus(): array
    {
        $status = json_decode((string)(new Backend())->configdRun('policy_isdb status'), true);
        return is_array($status) ? $status : ['running' => false, 'built' => 0, 'sources' => [], 'tables' => 0, 'entries' => 0, 'loaded' => 0];
    }

    /**
     * Row of the service list
     */
    private function row(string $name, array $def, ?array $built, array $refs, array $sourceState): array
    {
        $sources = Catalog::serviceSources($def);
        $status = $built['status'] ?? 'nodata';
        foreach ($sources as $sid) {
            if (($sourceState[$sid]['status'] ?? '') === 'disabled') {
                $status = 'disabled';
            }
        }
        $origins = [];
        foreach ($def['tuples'] as $tuple) {
            $origins[isset($tuple['addr']['src']) ? 'vendor' : 'curated'] = true;
        }
        return [
            'uuid' => $name,
            'name' => $name,
            'vendor' => $def['vendor'] ?? '',
            'direction' => $def['direction'] ?? 'destination',
            'description' => $def['description'] ?? '',
            'protocols' => Resolver::summary($built['tuples'] ?? []),
            'v4' => (int)($built['v4'] ?? 0),
            'v6' => (int)($built['v6'] ?? 0),
            'origin' => count($origins) > 1 ? 'mixed' : (string)array_key_first($origins),
            'sources' => $sources,
            'status' => $status,
            'updated' => (int)($built['updated'] ?? 0),
            'refs' => $refs[$name] ?? [],
        ];
    }

    /**
     * predefined internet services with their table state
     */
    public function searchServiceAction()
    {
        $resolver = new Resolver();
        $built = $resolver->services();
        $refs = $this->references();
        $state = $this->backendStatus()['sources'] ?? [];
        $rows = [];
        foreach (Catalog::services() as $name => $def) {
            $rows[] = $this->row($name, $def, $built[$name] ?? null, $refs, $state);
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1, 'built' => $resolver->built()];
    }

    /**
     * Details of one service (predefined or custom) or group: tuples, sources with their terms
     * @param string $name
     */
    public function getServiceAction($name = null)
    {
        $name = (string)($name ?? $this->request->get('name'));
        $resolver = new Resolver();
        if (!$resolver->exists($name)) {
            return ['status' => 'not_found'];
        }
        $def = Catalog::service($name);
        $built = $resolver->services()[$name] ?? null;
        $sources = [];
        $state = $this->backendStatus()['sources'] ?? [];
        foreach ($def !== null ? Catalog::serviceSources($def) : [] as $sid) {
            $src = Catalog::sources()[$sid] ?? null;
            if ($src === null) {
                continue;
            }
            $sources[] = [
                'id' => $sid,
                'name' => $src['name'],
                'vendor' => $src['vendor'],
                'terms' => $src['terms'],
                'status' => $state[$sid]['status'] ?? 'pending',
                'changed' => $state[$sid]['changed'] ?? 0,
                'error' => $state[$sid]['error'] ?? '',
            ];
        }
        $tuples = $resolver->resolve($name);
        return [
            'status' => 'ok',
            'name' => $name,
            'group' => $resolver->isGroup($name),
            'members' => $resolver->isGroup($name) ? $resolver->groups()[$name]['members'] : [],
            'direction' => $resolver->direction($name),
            'state' => $resolver->status($name),
            'vendor' => $def['vendor'] ?? '',
            'description' => $def['description'] ?? ($built['description'] ?? ''),
            'custom' => $def === null && !$resolver->isGroup($name),
            'docs' => $def !== null ? Catalog::curatedDocs($def) : [],
            'sources' => $sources,
            'v4' => (int)($built['v4'] ?? 0),
            'v6' => (int)($built['v6'] ?? 0),
            'updated' => (int)($built['updated'] ?? 0),
            'tuples' => $tuples,
        ];
    }

    /**
     * Flat list for "Select Entries" pickers (policy source / destination), shape of the picker endpoints:
     *   {rows: [{value, label, type, kind, vendor, direction, family, status, origin, description, protocols}]}
     * origin: 'vendor' | 'curated' | 'mixed' | 'custom' | '' (groups)
     * kind: 'service' | 'custom' | 'group'; family: 'inet' | 'inet6' | 'both' | '' (no data)
     * optional ?direction=destination|source keeps the services usable in that position (and 'both')
     */
    public function pickerAction()
    {
        $want = (string)$this->request->get('direction');
        $resolver = new Resolver();
        $built = $resolver->services();
        $rows = [];
        $family = function (string $name) use ($resolver) {
            $families = array_unique(array_column($resolver->resolve($name), 'family'));
            return count($families) > 1 ? 'both' : (string)($families[0] ?? '');
        };
        $origin = function (string $name, string $kind) use ($built) {
            if ($kind !== 'service') {
                return $kind === 'custom' ? 'custom' : '';
            }
            if (!empty($built[$name]['origin'])) {
                return $built[$name]['origin'];
            }
            $origins = [];
            foreach (Catalog::service($name)['tuples'] ?? [] as $tuple) {
                $origins[isset($tuple['addr']['src']) ? 'vendor' : 'curated'] = true;
            }
            return count($origins) > 1 ? 'mixed' : (string)array_key_first($origins);
        };
        $add = function (string $name, string $kind, string $vendor, string $direction, string $description) use (&$rows, $want, $resolver, $family, $origin) {
            if (in_array($want, ['destination', 'source'], true) && !in_array($direction, [$want, 'both'], true)) {
                return;
            }
            $protocols = Resolver::summary($resolver->resolve($name));
            $rows[] = [
                'value' => $name,
                'label' => $name,
                'type' => $kind === 'group' ? gettext('Internet Service Group') : ($kind === 'custom' ? gettext('Custom Internet Service') : $vendor),
                'kind' => $kind,
                'vendor' => $vendor,
                'direction' => $direction,
                'family' => $family($name),
                'status' => $resolver->status($name),
                'origin' => $origin($name, $kind),
                'protocols' => $protocols,
                'description' => $protocols ? implode(' ', $protocols) : ($description !== '' ? $description : ucfirst($direction)),
            ];
        };
        foreach (Catalog::services() as $name => $def) {
            $add($name, 'service', $def['vendor'], $def['direction'], $def['description'] ?? '');
        }
        foreach ($built as $name => $svc) {
            if (!empty($svc['custom'])) {
                $add($name, 'custom', '', $svc['direction'], $svc['description'] ?? '');
            }
        }
        foreach ($resolver->groups() as $name => $grp) {
            $add($name, 'group', '', $grp['direction'], $grp['description']);
        }
        return ['rows' => $rows];
    }

    /**
     * IP Address Lookup: services whose address sets contain the address, with the matching tuples, and its AS
     */
    public function lookupAction()
    {
        $address = trim((string)($this->request->getPost('address') ?? $this->request->get('address')));
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            return ['status' => 'error', 'message' => gettext('Enter an IPv4 or IPv6 address.')];
        }
        $result = json_decode((string)(new Backend())->configdpRun('policy_isdb lookup', [$address]), true);
        if (!is_array($result)) {
            return ['status' => 'error', 'message' => gettext('The lookup failed.')];
        }
        if (isset($result['services']) && is_array($result['services'])) {
            foreach ($result['services'] as &$svc) {
                $svc['protocols'] = Resolver::summary($svc['tuples'] ?? []);
            }
        }
        return $result;
    }

    /**
     * Sources with their terms, cadence and download state
     */
    public function sourcesAction()
    {
        $status = $this->backendStatus();
        $usage = [];
        foreach (Catalog::services() as $name => $def) {
            foreach (Catalog::serviceSources($def) as $sid) {
                $usage[$sid][] = $name;
            }
        }
        $disabled = array_filter(explode(',', (string)(new PolicyIsdb())->general->disabled_sources));
        $rows = [];
        foreach (Catalog::sources() as $sid => $src) {
            $st = $status['sources'][$sid] ?? [];
            $rows[] = [
                'uuid' => $sid,
                'id' => $sid,
                'name' => $src['name'],
                'vendor' => $src['vendor'],
                'urls' => array_map(fn($u) => preg_replace('/\?.*$/', '', $u), $src['urls']),
                'terms' => $src['terms'],
                'interval' => (int)$src['interval'],
                'status' => in_array($sid, $disabled, true) ? 'disabled' : ($st['status'] ?? 'pending'),
                'checked' => (int)($st['checked'] ?? 0),
                'changed' => (int)($st['changed'] ?? 0),
                'records' => (int)($st['records'] ?? 0),
                'version' => (string)($st['version'] ?? ''),
                'error' => (string)($st['error'] ?? ''),
                'enabled' => in_array($sid, $disabled, true) ? '0' : '1',
                'services' => $usage[$sid] ?? [],
            ];
        }
        return [
            'rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1,
            'running' => !empty($status['running']), 'built' => (int)($status['built'] ?? 0),
            'tables' => (int)($status['tables'] ?? 0), 'entries' => (int)($status['entries'] ?? 0),
            'loaded' => (int)($status['loaded'] ?? 0),
            'automatic' => (string)(new PolicyIsdb())->general->enabled,
        ];
    }

    /**
     * @return array running state and table counts
     */
    public function statusAction()
    {
        $status = $this->backendStatus();
        unset($status['sources']);
        return $status;
    }

    /**
     * Download now (all due sources, or every source with force=1), in the background
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            throw new UserException(gettext('Use POST.'), gettext('Internet Service Database'));
        }
        $force = $this->request->getPost('force') === '1' ? 'force' : '';
        (new Backend())->configdpRun('policy_isdb update', [$force], true);
        return ['status' => 'started'];
    }
}
