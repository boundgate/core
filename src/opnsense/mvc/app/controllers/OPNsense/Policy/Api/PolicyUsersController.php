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

use OPNsense\Base\ApiControllerBase;

/**
 * Firewall Policy editor: the "User" tab of the source picker (users and user groups of User & Authentication),
 * readable with the Firewall Policy privilege (the User & Authentication pages need their own).
 *
 *   picker   GET   {rows: [{value: "group:<name>" | "user:<name>", label, kind, description}]}
 */
class PolicyUsersController extends ApiControllerBase
{
    public function pickerAction()
    {
        $rows = [];
        if (!class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            return ['rows' => $rows];
        }
        $mdl = new \OPNsense\PolicyUser\PolicyUser();
        foreach ($mdl->groups->group->iterateItems() as $group) {
            $remote = array_map(fn($r) => $r[0] . ($r[1] !== '' ? ': ' . $r[1] : ''), \OPNsense\PolicyUser\PolicyUser::parseRemote((string)$group->remote));
            $rows[] = ['value' => 'group:' . (string)$group->name, 'label' => (string)$group->name, 'kind' => 'group',
                'description' => implode(', ', $remote)];
        }
        foreach ($mdl->users->user->iterateItems() as $user) {
            $rows[] = ['value' => 'user:' . (string)$user->name, 'label' => (string)$user->name, 'kind' => 'user',
                'description' => (string)$user->type === 'local' ? gettext('Local user') : sprintf(gettext('Remote user (%s)'), (string)$user->server)];
        }
        return ['rows' => $rows];
    }
}
