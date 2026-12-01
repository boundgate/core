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

namespace OPNsense\PolicySecurity\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicySecurity\Compatibility;
use OPNsense\PolicySecurity\Engines;
use OPNsense\PolicySecurity\LocalEndpoint;
use OPNsense\PolicySecurity\Profiles;

/**
 * Security profiles of all engines for the policy editor.
 * @package OPNsense\PolicySecurity
 */
class ProfilesController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['options'];

    /**
     * @return array [mode, action] from the query, defaults flow / accept
     */
    private function modeAction()
    {
        $mode = (string)$this->request->get('mode', null, 'flow');
        $action = (string)$this->request->get('action', null, 'accept');
        return [$mode, $action];
    }

    /**
     * GET /api/policy_security/profiles/list?mode=flow|proxy[&action=accept|deny]
     * @return array type => [['uuid', 'name', 'description', 'available', 'reason', ('variant')]], types hidden
     *               for this mode / action are left out (deny: [])
     */
    public function listAction()
    {
        [$mode, $action] = $this->modeAction();
        if (!Compatibility::isMode($mode) || !Compatibility::isAction($action)) {
            return ['status' => 'failed', 'message' => gettext('mode must be flow or proxy, action accept or deny')];
        }
        $profiles = Profiles::collect(LocalEndpoint::caller($this));
        $result = Profiles::listFor($mode, $action, Engines::status(), $profiles);
        return $result; /* deny: [] (the response must be an array, an empty one encodes as a JSON list) */
    }

    /**
     * GET /api/policy_security/profiles/options?mode=flow|proxy[&action=accept|deny]
     * Everything the policy editor needs to render the Security Profiles section in one call.
     * @return array ['mode', 'action', 'notes' => [...], 'types' => [type => [label, field, page, state, reason,
     *               available, unavailable_reason, install, (variants), profiles => [...]]]]
     */
    public function optionsAction()
    {
        [$mode, $action] = $this->modeAction();
        if (!Compatibility::isMode($mode) || !Compatibility::isAction($action)) {
            return ['status' => 'failed', 'message' => gettext('mode must be flow or proxy, action accept or deny')];
        }
        $engines = Engines::status();
        $collected = Profiles::collect(LocalEndpoint::caller($this));
        $lists = Profiles::listFor($mode, $action, $engines, $collected);
        $types = Compatibility::resolveAll($mode, $action, $engines);
        foreach ($types as $type => &$entry) {
            unset($entry['requires']);
            $entry['installed'] = $collected[$type] !== null;
            $entry['profiles'] = $lists[$type] ?? [];
        }
        unset($entry);
        $notes = Compatibility::notes();
        return [
            'mode' => $mode,
            'action' => $action,
            'notes' => $action === 'deny' ? [$notes['deny']] :
                ($mode === 'proxy' ? [$notes['proxy'], $notes['proxy_nonweb']] : [$notes['flow']]),
            'types' => $types,
        ];
    }
}
