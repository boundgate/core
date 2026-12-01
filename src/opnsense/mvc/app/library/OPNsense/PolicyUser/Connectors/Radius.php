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
 * Stock RADIUS connector for firewall users: the Class attributes of the Access-Accept are collected instead of
 * being synchronised into stock groups.
 */
class Radius extends \OPNsense\Auth\Radius
{
    /** @var string[] Class values of the last successful authentication */
    public array $memberships = [];

    protected function setGroupMembership($username, $memberof, $scope = [], $createuser = false, $default_groups = [])
    {
        /* text values only: servers add binary Class values of their own (NPS: session / accounting Class) */
        $values = $this->getLastAuthProperties()['class_values'] ?? explode("\n", (string)$memberof);
        $this->memberships = array_values(array_filter(array_map('trim', $values), fn($v) => $v !== '' &&
            mb_check_encoding($v, 'UTF-8') && !preg_match('/[\x00-\x1f\x7f]/', $v)));
        /* suggestions for the remote entries of User Groups (RADIUS can not list its groups) */
        try {
            \OPNsense\PolicyUser\RadiusSeen::record($this->serverName, $this->memberships);
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, 'policyuser: could not record RADIUS Class values: ' . $e->getMessage());
        }
    }

    /** @var string server name (key of the seen Class values) */
    private string $serverName = '';

    /** @var int seconds per try (stock default 10), for the failure reason */
    private int $tryTimeout = 10;

    /** @var float duration of the last check */
    private float $elapsed = 0.0;

    public function setProperties($config)
    {
        parent::setProperties($config);
        $this->serverName = (string)($config['name'] ?? '');
        if (!empty($config['radius_timeout'])) {
            $this->tryTimeout = (int)$config['radius_timeout'];
        }
    }

    protected function _authenticate($username, $password)
    {
        $this->memberships = [];
        return parent::_authenticate($username, $password);
    }

    /**
     * Credentials check without the stock 2 s padding of a failure (Base::authenticate): the Authenticator tries
     * several servers and pads a failed login once.
     */
    public function check(string $username, string $password): bool
    {
        $start = microtime(true);
        $ok = $this->_authenticate($username, $password);
        $this->elapsed = microtime(true) - $start;
        return $ok;
    }

    /** @return string reason of the last failed check, for logs (the stock connector only logs "RadiusError") */
    public function failReason(): string
    {
        return $this->elapsed >= $this->tryTimeout - 0.5
            ? sprintf('no answer (timeout %d s per try)', $this->tryTimeout) : 'rejected';
    }
}
