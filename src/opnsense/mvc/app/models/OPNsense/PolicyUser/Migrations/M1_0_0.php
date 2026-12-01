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

namespace OPNsense\PolicyUser\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\PolicyUser\PolicyUser;

/**
 * Defaults like the reference firewall: local user "guest" (random password nobody knows: set one to use it) and
 * group "Guest-group" (type Firewall, member guest). Neither is protected: deletable when not referenced.
 *
 * Authentication server "Firewall Users" (type policyuser, Auth\PolicyUsers): OpenVPN, captive portal and IPsec can
 * select it to check firewall users (stock services choose servers by name).
 *
 * Web filter migration: the Authenticate / override groups of the web filter profiles named stock groups
 * (System: Access: Groups). For every such name a firewall user group of the same name is created (the profiles keep
 * referencing the name). Members: the stock group's users that are not administrators (no page-all, not in a
 * page-all group), copied as local users with their password hash (both stores use password_hash()), e-mail,
 * comment, expiry, disabled state and TOTP seed. Administrators are not copied: firewall users and administrators are
 * separate. What was done is logged (syslog, policyuser) and kept in /var/db/ospolicy_user/migration.log.
 */
class M1_0_0 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof PolicyUser)) {
            return;
        }
        $report = [];
        if ($model->getUserByName('guest') === null && $model->getGroupByName('Guest-group') === null) {
            $guest = $model->users->user->Add();
            $guest->name = 'guest';
            $guest->type = 'local';
            $guest->password = password_hash(bin2hex(random_bytes(24)), PASSWORD_ARGON2ID);
            $guest->enabled = '1';
            $guest->comments = 'Default local user (set a password to use it)';
            $group = $model->groups->group->Add();
            $group->name = 'Guest-group';
            $group->type = 'firewall';
            $group->members = $guest->getAttributes()['uuid'];
            $report[] = 'created default user guest and group Guest-group';
        }

        $cfg = Config::getInstance()->object();
        /* firewall users as an authentication server for stock services (OpenVPN, captive portal, IPsec) */
        $known = false;
        foreach ($cfg->system->authserver ?? [] as $srv) {
            $known = $known || (string)$srv->type === 'policyuser';
        }
        if (!$known) {
            $srv = $cfg->system->addChild('authserver');
            $srv->addChild('refid', uniqid());
            $srv->addChild('type', 'policyuser');
            $srv->addChild('name', 'Firewall Users');
            $report[] = 'created authentication server "Firewall Users" (type policyuser) for stock services';
        }
        $names = [];
        foreach ($cfg->OPNsense->PolicyProxy->webfilters->webfilter ?? [] as $wf) {
            foreach (explode(',', (string)$wf->auth_category_groups) as $pair) {
                foreach (explode('|', explode('=', $pair, 2)[1] ?? '') as $g) {
                    $names[trim($g)] = true;
                }
            }
            foreach (explode(',', (string)$wf->auth_groups . ',' . (string)$wf->override_groups) as $g) {
                $names[trim($g)] = true;
            }
        }
        unset($names['']);
        if (empty($names)) {
            $this->writeReport($report);
            return;
        }
        $adminUids = [];
        $stockGroups = [];
        foreach ($cfg->system->group ?? [] as $g) {
            $members = self::values($g->member);
            $stockGroups[(string)$g->name] = $members;
            if (in_array('page-all', self::values($g->priv), true)) {
                $adminUids = array_merge($adminUids, $members);
            }
        }
        $stockUsers = [];
        foreach ($cfg->system->user ?? [] as $u) {
            $stockUsers[(string)$u->uid] = $u;
            if (in_array('page-all', self::values($u->priv), true)) {
                $adminUids[] = (string)$u->uid;
            }
        }
        foreach (array_keys($names) as $name) {
            if ($model->getGroupByName($name) !== null) {
                $report[] = sprintf('web filter group "%s": a user group of this name exists, kept', $name);
                continue;
            }
            if (!preg_match('/^[A-Za-z0-9._ -]{1,64}$/', $name)) {
                $report[] = sprintf('web filter group "%s": name not valid for a user group, not migrated', $name);
                continue;
            }
            $group = $model->groups->group->Add();
            $group->name = $name;
            $group->type = 'firewall';
            $group->comments = 'Migrated from the stock group used by the web filter';
            $members = [];
            $copied = [];
            $skipped = [];
            foreach ($stockGroups[$name] ?? [] as $uid) {
                $su = $stockUsers[$uid] ?? null;
                if ($su === null) {
                    continue;
                }
                $uname = (string)$su->name;
                if ($uname === 'root' || in_array($uid, $adminUids, true) || !empty((string)$su->apikeys)) {
                    $skipped[] = $uname;
                    continue;
                }
                $user = $model->getUserByName($uname);
                if ($user === null) {
                    if (!preg_match('/^[a-zA-Z0-9._@-]{1,64}$/', $uname)) {
                        $skipped[] = $uname;
                        continue;
                    }
                    $user = $model->users->user->Add();
                    $user->name = $uname;
                    $user->type = 'local';
                    $user->password = (string)$su->password;
                    $user->enabled = empty((string)$su->disabled) ? '1' : '0';
                    $expires = (string)$su->expires;
                    $user->expires = $expires !== '' && strtotime($expires) ? date('Y-m-d', strtotime($expires)) : '';
                    if (preg_match('/^[A-Z2-7=]{1,128}$/', (string)$su->otp_seed)) {
                        $user->otp_seed = (string)$su->otp_seed;
                    }
                    if (filter_var((string)$su->email, FILTER_VALIDATE_EMAIL)) {
                        $user->email = (string)$su->email;
                    }
                    $user->comments = substr(str_replace(["\r", "\n"], ' ', (string)$su->descr), 0, 255);
                }
                $members[] = $user->getAttributes()['uuid'];
                $copied[] = $uname;
            }
            $group->members = implode(',', $members);
            $report[] = sprintf(
                'web filter group "%s": user group created, members copied: %s; not copied (administrators): %s',
                $name,
                implode(', ', $copied) ?: '-',
                implode(', ', $skipped) ?: '-'
            );
        }
        $this->writeReport($report);
    }

    /** values of repeated / comma separated elements */
    private static function values($nodes): array
    {
        $result = [];
        foreach ($nodes ?? [] as $node) {
            foreach (explode(',', (string)$node) as $v) {
                if (trim($v) !== '') {
                    $result[] = trim($v);
                }
            }
        }
        return $result;
    }

    private function writeReport(array $lines): void
    {
        foreach ($lines as $line) {
            syslog(LOG_NOTICE, 'policyuser migration: ' . $line);
        }
        if (!empty($lines)) {
            @mkdir('/var/db/ospolicy_user', 0750, true);
            @file_put_contents('/var/db/ospolicy_user/migration.log', date('c') . ' ' . implode("\n" . date('c') . ' ', $lines) . "\n", FILE_APPEND);
        }
    }
}
