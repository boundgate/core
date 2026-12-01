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

namespace OPNsense\PolicyOvpn\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;

/**
 * 1.0.x (one server "settings", SSL-VPN style portals and a group -> portal mapping) -> 1.1.0 (instances and client
 * overrides): the server becomes the remote access instance "OpenVPN" (same stock instance and interface, so policies
 * keep working); every mapping row becomes a group override with the portal's routes; the default portal's routes
 * become the instance's networks and the mapped groups its allowed groups (none when a default portal existed). A
 * full tunnel portal makes the instance full tunnel. Logged to syslog.
 */
class M1_1_0 extends BaseModelMigration
{
    public function run($model)
    {
        $old = Config::getInstance()->object()->OPNsense->PolicyOvpn ?? null;
        if ($old === null || !isset($old->settings) || (string)$old->settings->instance === '') {
            return;
        }
        $s = $old->settings;
        $portals = [];
        foreach ($old->portals->portal ?? [] as $p) {
            $portals[(string)$p['uuid']] = $p;
        }
        $routes = function ($p) {
            return implode(',', array_filter(array_merge(explode(',', (string)$p->routes),
                !empty((string)$p->ipv6) ? explode(',', (string)$p->routes6) : [])));
        };
        $n = $model->instances->instance->Add();
        $n->enabled = (string)$s->enabled === '1' ? '1' : '0';
        $n->name = 'OpenVPN';
        $n->role = 'server';
        $n->type = 'remote_access';
        $n->device = 'tun';
        foreach (['interfaces', 'protocol', 'port', 'hostname', 'server_cert', 'require_client_cert', 'idle_timeout',
                'auth_timeout', 'login_attempt_limit', 'login_block_time', 'one_session', 'pool4', 'pool6',
                'dns_servers', 'dns_suffix'] as $f) {
            if ((string)$s->$f !== '') {
                $n->$f = (string)$s->$f;
            }
        }
        $n->remote = (string)$s->hostname;
        $n->dns_mode = ['system' => 'none', 'firewall' => 'firewall', 'specify' => 'specify'][(string)$s->dns_mode] ?? 'firewall';
        $n->stock = (string)$s->instance;
        $n->ifkey = (string)$s->ifkey;
        $full = false;
        $default = (string)$s->default_portal;
        if ($default !== '' && isset($portals[$default])) {
            $n->networks = $routes($portals[$default]);
            $full = (string)$portals[$default]->split_tunnel === '0';
        }
        $groups = [];
        foreach ($old->rules->rule ?? [] as $rule) {
            $p = $portals[(string)$rule->portal] ?? null;
            foreach (array_filter(explode(',', (string)$rule->groups)) as $g) {
                $groups[] = $g;
                if ($p === null) {
                    continue;
                }
                $full = $full || (string)$p->split_tunnel === '0';
                $o = $model->overrides->override->Add();
                $o->target_type = 'group';
                $o->target = $g;
                $o->networks = $routes($p);
                $o->description = sprintf('Migrated from portal %s', (string)$p->name);
            }
        }
        /* one user group per instance (1.1.1): the only mapped group, else selected by the administrator */
        $unique = array_values(array_unique($groups));
        $n->user_group = count($unique) === 1 ? $unique[0] : '';
        $n->tunnel_mode = $full ? 'full' : 'split';
        /* the apply state: the stock instance is ours */
        $state = '/var/db/ospolicy_ovpn/applied.json';
        $data = is_file($state) ? (json_decode((string)file_get_contents($state), true) ?: []) : [];
        $data['stock'] = [(string)$s->instance];
        $data['ifs'] = [(string)$s->ifkey];
        @file_put_contents($state, json_encode($data));
        syslog(LOG_NOTICE, sprintf('OpenVPN migration: server -> instance OpenVPN, %d mapping rows -> client overrides', count($groups)));
    }
}
