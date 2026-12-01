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

namespace OPNsense\PolicyUser\Connectors;

/**
 * Stock LDAP connector for firewall users: memberOf values of the user are collected instead of being synchronised
 * into stock groups (no stock users are created, no stock group membership changes).
 */
class Ldap extends \OPNsense\Auth\LDAP
{
    /** @var string[] memberOf values (group DNs) of the last successful authentication */
    public array $memberships = [];

    private string $url = '';

    public function setProperties($config)
    {
        parent::setProperties($config);
        $type = (string)($config['ldap_urltype'] ?? '');
        $scheme = str_contains($type, 'Standard') || str_contains($type, 'StartTLS') ? 'ldap://' : 'ldaps://';
        $host = (string)($config['host'] ?? '');
        $this->url = $scheme . (str_contains($host, ':') ? '[' . $host . ']' : $host) .
            (!empty($config['ldap_port']) ? ':' . $config['ldap_port'] : '');
    }

    public function bindUrl(): string
    {
        return $this->url;
    }

    public function lastError(): string
    {
        return implode('; ', array_map('strval', $this->getLastAuthErrors()));
    }

    protected function setGroupMembership($username, $memberof, $scope = [], $createuser = false, $default_groups = [])
    {
        $this->memberships = array_values(array_filter(array_map('trim', explode("\n", (string)$memberof)), 'strlen'));
    }

    protected function _authenticate($username, $password)
    {
        $this->memberships = [];
        return parent::_authenticate($username, $password);
    }

    /**
     * Credentials check without the stock 2 s padding of a failure (Base::authenticate): the Authenticator tries
     * several servers and pads a failed login once (padding per server added 2 s for every server tried).
     */
    public function check(string $username, string $password): bool
    {
        $this->lastAuthErrors = [];
        return $this->_authenticate($username, $password);
    }

    /** @return string reason of the last failed check, for logs */
    public function failReason(): string
    {
        $err = $this->getLastAuthErrors();
        $ldap = (string)($err['ldap_error'] ?? '');
        if (stripos($ldap, "can't contact") !== false || stripos($ldap, 'timed out') !== false) {
            return 'unreachable (' . $ldap . ')';
        }
        if (($err['error'] ?? '') === 'User DN not found') {
            return 'user not found';
        }
        return 'rejected' . ($ldap !== '' ? ' (' . $ldap . ')' : '');
    }
}
