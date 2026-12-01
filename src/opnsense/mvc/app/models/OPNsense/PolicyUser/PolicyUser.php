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

namespace OPNsense\PolicyUser;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * User & Authentication: firewall users and user groups. They are not stock users: they never get a GUI, SSH or
 * console login (the stock Local Database does not know them). Authentication of firewall users:
 * library/OPNsense/PolicyUser/Authenticator.php; LDAP / RADIUS servers: the stock system authservers (Servers.php).
 */
class PolicyUser extends BaseModel
{
    public function getUserByName(string $name)
    {
        foreach ($this->users->user->iterateItems() as $user) {
            if ((string)$user->name === $name) {
                return $user;
            }
        }
        return null;
    }

    public function getGroupByName(string $name)
    {
        foreach ($this->groups->group->iterateItems() as $group) {
            if ((string)$group->name === $name) {
                return $group;
            }
        }
        return null;
    }

    /**
     * @param string $text remote field of a group
     * @return array list of [server, group] ("" = every user of the server)
     */
    public static function parseRemote(string $text): array
    {
        $result = [];
        foreach (preg_split('/\r?\n/', $text) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $parts = explode('|', $line, 2);
            $result[] = [trim($parts[0]), trim($parts[1] ?? '')];
        }
        return $result;
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $servers = Servers::all();
        foreach ($this->users->user->iterateItems() as $user) {
            if (!$validateFullModel && !$user->isFieldChanged()) {
                continue;
            }
            $type = (string)$user->type;
            if ($type === 'local') {
                continue;
            }
            $server = (string)$user->server;
            if ($server === '') {
                $messages->appendMessage(new Message(gettext('Select the server of the remote user.'), $user->server->__reference));
            } elseif (!isset($servers[$server]) || Servers::kind($servers[$server]['type']) !== $type) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('There is no %s server "%s".'), $type === 'ldap' ? 'LDAP' : 'RADIUS', $server),
                    $user->server->__reference
                ));
            }
        }
        foreach ($this->groups->group->iterateItems() as $group) {
            if (!$validateFullModel && !$group->isFieldChanged()) {
                continue;
            }
            $seen = [];
            foreach (self::parseRemote((string)$group->remote) as [$server, $name]) {
                if (!isset($servers[$server])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('There is no LDAP or RADIUS server "%s".'), $server),
                        $group->remote->__reference
                    ));
                } elseif (strlen($name) > 512) {
                    $messages->appendMessage(new Message(gettext('A remote group name has at most 512 characters.'), $group->remote->__reference));
                }
                $key = strtolower($server . '|' . $name);
                if (isset($seen[$key])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The remote entry %s is listed twice.'), $server . ($name !== '' ? ' / ' . $name : '')),
                        $group->remote->__reference
                    ));
                }
                $seen[$key] = true;
            }
            if ((string)$group->type === 'guest' && trim((string)$group->remote) !== '') {
                $messages->appendMessage(new Message(gettext('A guest group has no remote servers.'), $group->remote->__reference));
            }
        }
        return $messages;
    }
}
