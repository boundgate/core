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
namespace OPNsense\PolicyAdmin\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\ACL;
use OPNsense\PolicyAdmin\Access;

/**
 * The calling administrator's own access, for the header menus of the theme (every administrator: privilege
 * page-policyadmin-self in Areas::ALWAYS).
 *
 *   menu    GET   {items: {key: bool}}: entries of the user / host menu the caller may use. Pages that only act
 *                 (Reboot, Shutdown) need write access to their API (a Read profile only views).
 */
class SelfController extends ApiControllerBase
{
    /* key => [page, API action that the page runs (null: viewing is enough)] */
    private const MENU = [
        'reboot' => ['/ui/core/reboot', '/api/core/system/reboot'],
        'halt' => ['/ui/core/halt', '/api/core/system/halt'],
        'general' => ['/system_general.php', null],
        'firmware' => ['/ui/policy_updates', null],
        'activity' => ['/ui/diagnostics/activity', null],
        'backup' => ['/ui/policy_config/backup', null],
        'history' => ['/ui/policy_config/revisions', null],
    ];

    public function menuAction()
    {
        $user = $this->getUserName();
        $acl = new ACL();
        $items = [];
        foreach (self::MENU as $key => [$page, $api]) {
            $ok = $user === 'root' || $acl->isPageAccessible($user, $page);
            if ($ok && $api !== null && $user !== 'root') {
                $ok = $acl->isPageAccessible($user, $api) && Access::writeAllowed($user, $api);
            }
            $items[$key] = $ok;
        }
        return ['items' => $items];
    }
}
