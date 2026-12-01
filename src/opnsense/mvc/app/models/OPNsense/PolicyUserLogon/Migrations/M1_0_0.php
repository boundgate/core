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

namespace OPNsense\PolicyUserLogon\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\PolicyUserLogon\PolicyUserLogon;

/**
 * The domain controllers of the former separate page (//OPNsense/PolicyUserSso: general settings + a list of
 * domain controllers, each naming an LDAP server for the groups) move onto their LDAP server: one source per LDAP
 * server, its domain controllers as the list of hosts, account / certificate check of the first one, the general
 * settings copied. A domain controller without an LDAP server goes to the only Active Directory LDAP server, if
 * there is exactly one. Detection stays switched off unless it was on before (and that domain controller enabled).
 * The old node is removed. What was done is logged (syslog) and appended to /var/db/ospolicy_user/migration.log.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof PolicyUserLogon)) {
            return;
        }
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->OPNsense->PolicyUserSso)) {
            return;
        }
        $old = $cfg->OPNsense->PolicyUserSso;
        $report = [];
        $servers = [];      // name => [refid, preset, caref]
        $adServers = [];
        foreach ($cfg->system->authserver ?? [] as $srv) {
            if ((string)$srv->type !== 'ldap') {
                continue;
            }
            if ((string)$srv->refid === '') {
                $srv->refid = uniqid();
            }
            $servers[(string)$srv->name] = [(string)$srv->refid, (string)$srv->ldap_preset, (string)$srv->ldap_caref];
            if ((string)$srv->ldap_preset === 'ad') {
                $adServers[] = (string)$srv->name;
            }
        }
        $g = $old->general;
        $globallyOn = !empty((string)($g->enabled ?? ''));
        $groups = [];
        foreach ($old->servers->server ?? [] as $dc) {
            $ldap = (string)$dc->ldap_server;
            if ($ldap === '' && count($adServers) === 1) {
                $ldap = $adServers[0];
            }
            if (!isset($servers[$ldap])) {
                $report[] = sprintf('domain controller %s (%s): no LDAP server to move it to, dropped', (string)$dc->name, (string)$dc->host);
                continue;
            }
            $groups[$ldap][] = $dc;
        }
        foreach ($groups as $ldap => $dcs) {
            [$refid, $preset, $ldapCa] = $servers[$ldap];
            if ($model->sourceOf($refid) !== null) {
                $report[] = sprintf('LDAP server %s has detection settings already, old domain controllers not moved', $ldap);
                continue;
            }
            $first = $dcs[0];
            $src = $model->sources->source->Add();
            $src->server = $refid;
            $hosts = [];
            $on = false;
            foreach ($dcs as $dc) {
                $hosts[] = (string)$dc->host;
                $on = $on || !empty((string)$dc->enabled);
                if ((string)$dc->transport === 'http' || (string)$dc->port !== '') {
                    $report[] = sprintf('domain controller %s: only WinRM over HTTPS (5986) is supported now, connection settings not kept', (string)$dc->name);
                }
            }
            $src->dcs = implode("\n", array_unique($hosts));
            $src->enabled = $globallyOn && $on && $preset === 'ad' ? '1' : '0';
            $src->credentials = 'separate';
            $src->username = (string)$first->username;
            $src->password = (string)$first->password;
            $src->verify = empty((string)$first->verify) ? '0' : '1';
            $src->caref = (string)$first->caref !== $ldapCa ? (string)$first->caref : '';
            foreach (['poll_interval', 'idle_timeout', 'logon_history', 'ignore_users', 'ignore_addresses'] as $f) {
                if (isset($g->$f)) {
                    $src->$f = (string)$g->$f;
                }
            }
            $src->multiuser_hosts = implode("\n", array_filter(array_map('trim', explode(',', (string)($g->multiuser_hosts ?? ''))), 'strlen'));
            $report[] = sprintf('domain controllers %s moved to LDAP server %s, detection %s', implode(', ', $hosts), $ldap,
                (string)$src->enabled === '1' ? 'on' : 'off');
        }
        $dom = dom_import_simplexml($old);
        $dom->parentNode->removeChild($dom);
        $report[] = 'old domain controller settings (PolicyUserSso) removed';
        foreach ($report as $line) {
            syslog(LOG_NOTICE, 'policyuser migration: ' . $line);
        }
        @mkdir('/var/db/ospolicy_user', 0750, true);
        @file_put_contents('/var/db/ospolicy_user/migration.log', date('c') . ' ' . implode("\n" . date('c') . ' ', $report) . "\n", FILE_APPEND);
    }
}
