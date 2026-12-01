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

namespace OPNsense\PolicyUserLogon;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Logged-on user detection of the Windows Active Directory LDAP servers (User & Authentication > LDAP Servers,
 * section "Logged-on user detection"): one source per LDAP server (refid), read by
 * scripts/policy_user/logon_ad.py (configuration written by \OPNsense\PolicyUser\LogonDetection::export()).
 */
class PolicyUserLogon extends BaseModel
{
    /** @return \OPNsense\Base\FieldTypes\ArrayField|null source of an LDAP server refid */
    public function sourceOf(string $refid)
    {
        foreach ($this->sources->source->iterateItems() as $node) {
            if ((string)$node->server === $refid) {
                return $node;
            }
        }
        return null;
    }

    /** non-empty lines of a newline separated field */
    public static function lines(string $text): array
    {
        return array_values(array_filter(array_map('trim', explode("\n", $text)), 'strlen'));
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->sources->source->iterateItems() as $src) {
            if (!$validateFullModel && !$src->isFieldChanged()) {
                continue;
            }
            foreach (self::lines((string)$src->dcs) as $host) {
                if (!preg_match('/^[a-zA-Z0-9._-]{1,253}$/', $host) && filter_var($host, FILTER_VALIDATE_IP) === false) {
                    $messages->appendMessage(new Message(sprintf(gettext('"%s" is not a host name or address.'), $host), $src->dcs->__reference));
                }
            }
            if (!empty((string)$src->enabled) && (string)$src->credentials === 'separate') {
                if ((string)$src->username === '') {
                    $messages->appendMessage(new Message(gettext('Enter the account that reads the logon events.'), $src->username->__reference));
                }
                if ((string)$src->password === '') {
                    $messages->appendMessage(new Message(gettext('Enter the password of the account.'), $src->password->__reference));
                }
            }
            foreach (self::lines((string)$src->ignore_users) as $line) {
                if (@preg_match('/^(?:' . str_replace('/', '\/', $line) . ')$/i', '') === false) {
                    $messages->appendMessage(new Message(sprintf(gettext('"%s" is not a valid regular expression.'), $line), $src->ignore_users->__reference));
                }
            }
            foreach (self::lines((string)$src->ignore_addresses) as $line) {
                if (!\OPNsense\Firewall\Util::isIpAddress($line) && !\OPNsense\Firewall\Util::isSubnet($line)) {
                    $messages->appendMessage(new Message(sprintf(gettext('"%s" is not an address or network.'), $line), $src->ignore_addresses->__reference));
                }
            }
            foreach (self::lines((string)$src->member_servers) as $host) {
                if (!preg_match('/^[a-zA-Z0-9._-]{1,253}$/', $host) && filter_var($host, FILTER_VALIDATE_IP) === false) {
                    $messages->appendMessage(new Message(sprintf(gettext('"%s" is not a host name, address or address object.'), $host), $src->member_servers->__reference));
                }
            }
            foreach (self::lines((string)$src->multiuser_hosts) as $entry) {
                if (!\OPNsense\Firewall\Util::isIpAddress($entry) && !\OPNsense\Firewall\Util::isSubnet($entry) &&
                    \OPNsense\PolicyUser\LogonDetection::addressObject($entry) === null) {
                    $messages->appendMessage(new Message(sprintf(gettext('"%s" is neither a network nor an address object.'), $entry), $src->multiuser_hosts->__reference));
                }
            }
        }
        return $messages;
    }
}
