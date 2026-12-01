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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\IpVersions;
use OPNsense\Policy\NatObjects;

/**
 * IP pools (policy-based NAT), changes are applied right away (filter reload, see AutoApply)
 *   search_pool / get_pool / add_pool / set_pool / del_pool    CRUD, rows with "family" and "refs" (policies)
 *   fixed_ports/<uuid>                                          internal address => external address / port block
 * @package OPNsense\Policy\Api
 */
class IpPoolController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['fixedPorts'];

    use AutoApplyTrait;

    protected static $internalModelName = 'ippool';
    protected static $internalModelClass = 'OPNsense\Policy\IpPool';

    public function searchPoolAction()
    {
        $refs = NatObjects::poolReferences();
        $result = $this->searchBase('pools.pool', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['family'] = NatObjects::poolFamily($row) ?? '';
            $row['refs'] = $refs[$row['uuid']] ?? [];
        }
        unset($row);
        return $result;
    }

    public function getPoolAction($uuid = null)
    {
        return $this->getBase('pool', 'pools.pool', $uuid);
    }

    public function addPoolAction()
    {
        /* IP versions (System > Settings): no new pools of a turned off version, except IPv4 pools for NAT64 (the
           translated source of IPv6-only clients) */
        $post = $this->request->getPost('pool');
        if (is_array($post) && !(($post['nat64'] ?? '') === '1' && IpVersions::settings()['inet6'])) {
            $error = IpVersions::newObjectError([(string)($post['startip'] ?? ''), (string)($post['endip'] ?? ''),
                (string)($post['internal_prefix'] ?? ''), (string)($post['external_prefix'] ?? '')]);
            if ($error !== null) {
                return ['result' => 'failed', 'validations' => ['pool.startip' => $error]];
            }
        }
        return $this->addBase('pool', 'pools.pool');
    }

    public function setPoolAction($uuid)
    {
        return $this->setBase('pool', 'pools.pool', $uuid);
    }

    public function delPoolAction($uuid)
    {
        $refs = NatObjects::poolReferences()[$uuid] ?? [];
        if (!empty($refs)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('The IP pool is used by firewall policies: %s'),
                implode(', ', array_map(fn($r) => sprintf('%s (%s)', $r['name'], $r['sequence']), $refs))
            )];
        }
        $snat = NatObjects::snatPoolReferences()[$uuid] ?? [];
        if (!empty($snat)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('The IP pool is used by central SNAT rules: %s'),
                implode(', ', array_map(fn($r) => sprintf('%s (%s)', $r['name'], $r['sequence']), $snat))
            )];
        }
        /* everything else (shared where-used index) */
        if (($refused = \OPNsense\Policy\References::refusal('ippool', (string)$uuid)) !== null) {
            return $refused;
        }
        return $this->delBase('pools.pool', $uuid);
    }

    public function fixedPortsAction($uuid = null)
    {
        $pool = NatObjects::pools()[(string)$uuid] ?? null;
        if ($pool === null || ($pool['type'] ?? '') !== 'fixed-port-range') {
            return ['rows' => []];
        }
        return ['rows' => array_map(fn($r) => ['internal' => $r[0], 'external' => $r[1], 'ports' => $r[2] . '-' . $r[3]], NatObjects::fixedPortTable($pool))];
    }
}
