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

namespace OPNsense\PolicyOvpn\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;

/**
 * VPN > OpenVPN, tab Client Overrides: per user, user group (remote access) or certificate common name (site to
 * site peers) of server instances. User / group overrides are read at every sign-in; common name overrides are stock
 * client specific overrides written by the apply, so every save applies.
 *
 *   search_override / get_override / add_override / set_override / del_override / toggle_override
 */
class OverridesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'override';
    protected static $internalModelClass = 'OPNsense\PolicyOvpn\PolicyOvpn';

    private function apply(array $result): array
    {
        if (in_array($result['result'] ?? '', ['saved', 'deleted'], true) || isset($result['changed'])) {
            (new Backend())->configdRun('policy_ovpn apply', false, 120);
        }
        return $result;
    }

    public function searchOverrideAction()
    {
        $mdl = $this->getModel();
        $names = [];
        foreach ($mdl->instancesByUuid() as $uuid => $n) {
            $names[$uuid] = (string)$n->name;
        }
        $rows = [];
        foreach ($mdl->overrides->override->iterateItems() as $uuid => $o) {
            $rows[] = [
                'uuid' => $uuid,
                'enabled' => (string)$o->enabled,
                'target_type' => (string)$o->target_type,
                'target' => (string)$o->target,
                'servers' => array_values(array_map(fn($s) => $names[$s] ?? $s, array_filter(explode(',', (string)$o->servers)))),
                'block' => (string)$o->block,
                'networks' => array_values(array_filter(explode(',', (string)$o->networks))),
                'remote_networks' => array_values(array_filter(explode(',', (string)$o->remote_networks))),
                'dns_mode' => (string)$o->dns_mode,
                'dns_servers' => array_values(array_filter(explode(',', (string)$o->dns_servers))),
                'address4' => (string)$o->address4,
                'address6' => (string)$o->address6,
                'description' => (string)$o->description,
            ];
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    public function getOverrideAction($uuid = null)
    {
        return $this->getBase('override', 'overrides.override', $uuid);
    }

    public function addOverrideAction()
    {
        return $this->apply($this->addBase('override', 'overrides.override'));
    }

    public function setOverrideAction($uuid)
    {
        return $this->apply($this->setBase('override', 'overrides.override', $uuid));
    }

    public function toggleOverrideAction($uuid, $enabled = null)
    {
        return $this->apply($this->toggleBase('overrides.override', $uuid, $enabled));
    }

    public function delOverrideAction($uuid)
    {
        return $this->apply($this->delBase('overrides.override', $uuid));
    }
}
