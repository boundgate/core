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
namespace OPNsense\PolicyObjects\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Policy\References;

/**
 * Where used (OPNsense\Policy\References), read only.
 *
 *   GET /api/policy_objects/references/<kind>/<id>     {kind, id, key, name, count, references: [entries]}
 *   GET /api/policy_objects/references/list/<kind>/<id> the same
 *   GET /api/policy_objects/references/counts/<kinds>  {counts: {kind: {key: n}}} for comma separated kinds
 *   GET /api/policy_objects/references/kinds           kind => label
 *
 * Kinds: see References::kinds(). Names are accepted where the configuration references by name (addresses,
 * virtual IPs, SD-WAN zones), the result carries the resolved key.
 * @package OPNsense\PolicyObjects
 */
class ReferencesController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = [
        'kinds', 'counts', 'address', 'service', 'schedule', 'interface', 'netdev', 'zone', 'member', 'sla',
        'antivirus', 'webfilter', 'dnsfilter', 'appcontrol', 'ips', 'filefilter', 'ssl', 'certinspect', 'ippool',
        'vip', 'isdb', 'feed', 'geo', 'device', 'cert', 'usergroup',
    ];

    public function kindsAction()
    {
        return References::kinds();
    }

    public function listAction($kind = null, $id = null)
    {
        /* path parameters arrive URL encoded (names with spaces, interface keys with ":") */
        $kind = rawurldecode((string)$kind);
        $id = rawurldecode((string)$id);
        if (!isset(References::kinds()[$kind]) || $id === '') {
            return ['status' => 'error', 'message' => gettext('Unknown object kind or id.'), 'references' => [], 'count' => 0];
        }
        $refs = References::find($kind, $id);
        return [
            'status' => 'ok',
            'kind' => $kind,
            'id' => $id,
            'key' => References::resolve($kind, $id),
            'name' => References::displayName($kind, $id),
            'count' => count($refs),
            'references' => $refs,
        ];
    }

    public function countsAction($kinds = null)
    {
        $result = [];
        foreach (array_filter(explode(',', rawurldecode((string)$kinds))) as $kind) {
            if (isset(References::kinds()[$kind])) {
                $result[$kind] = (object)References::counts($kind);
            }
        }
        return ['status' => 'ok', 'counts' => (object)$result];
    }

    /* one action per kind: /api/policy_objects/references/<kind>/<id> */
    public function addressAction($id = null)
    {
        return $this->listAction('address', $id);
    }

    public function serviceAction($id = null)
    {
        return $this->listAction('service', $id);
    }

    public function scheduleAction($id = null)
    {
        return $this->listAction('schedule', $id);
    }

    public function interfaceAction($id = null)
    {
        return $this->listAction('interface', $id);
    }

    public function netdevAction($id = null)
    {
        return $this->listAction('netdev', $id);
    }

    public function zoneAction($id = null)
    {
        return $this->listAction('zone', $id);
    }

    public function memberAction($id = null)
    {
        return $this->listAction('member', $id);
    }

    public function slaAction($id = null)
    {
        return $this->listAction('sla', $id);
    }

    public function antivirusAction($id = null)
    {
        return $this->listAction('antivirus', $id);
    }

    public function webfilterAction($id = null)
    {
        return $this->listAction('webfilter', $id);
    }

    public function dnsfilterAction($id = null)
    {
        return $this->listAction('dnsfilter', $id);
    }

    public function appcontrolAction($id = null)
    {
        return $this->listAction('appcontrol', $id);
    }

    public function ipsAction($id = null)
    {
        return $this->listAction('ips', $id);
    }

    public function filefilterAction($id = null)
    {
        return $this->listAction('filefilter', $id);
    }

    public function sslAction($id = null)
    {
        return $this->listAction('ssl', $id);
    }

    public function certinspectAction($id = null)
    {
        return $this->listAction('certinspect', $id);
    }

    public function ippoolAction($id = null)
    {
        return $this->listAction('ippool', $id);
    }

    public function vipAction($id = null)
    {
        return $this->listAction('vip', $id);
    }

    public function isdbAction($id = null)
    {
        return $this->listAction('isdb', $id);
    }

    public function feedAction($id = null)
    {
        return $this->listAction('feed', $id);
    }

    public function geoAction($id = null)
    {
        return $this->listAction('geo', $id);
    }

    public function deviceAction($id = null)
    {
        return $this->listAction('device', $id);
    }

    public function certAction($id = null)
    {
        return $this->listAction('cert', $id);
    }

    public function usergroupAction($id = null)
    {
        return $this->listAction('usergroup', $id);
    }
}
