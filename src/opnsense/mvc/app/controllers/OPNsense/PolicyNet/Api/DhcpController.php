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

namespace OPNsense\PolicyNet\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\DhcpSync;

/**
 * Per interface DHCP scopes
 * @package OPNsense\PolicyNet
 */
class DhcpController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['system', 'conflicts'];

    /* saved changes are applied right away (see autoApplyRun()) */
    use AutoApplyTrait;

    protected static $internalModelName = 'netservices';
    protected static $internalModelClass = 'OPNsense\PolicyNet\NetServices';

    /**
     * search scopes, optionally only for one interface (?interface=lan)
     */
    public function searchScopeAction()
    {
        $interface = (string)$this->request->get('interface', 'string', '');
        return $this->searchBase('dhcp.scope', null, 'interface', function ($node) use ($interface) {
            return $interface === '' || (string)$node->interface === $interface;
        });
    }

    public function getScopeAction($uuid = null)
    {
        return $this->getBase('scope', 'dhcp.scope', $uuid);
    }

    public function addScopeAction()
    {
        return $this->addBase('scope', 'dhcp.scope');
    }

    public function setScopeAction($uuid)
    {
        return $this->setBase('scope', 'dhcp.scope', $uuid);
    }

    public function delScopeAction($uuid)
    {
        return $this->delBase('dhcp.scope', $uuid);
    }

    /**
     * The inherited whole-model setter would also change the DNS settings (separate privilege), scopes are
     * changed one by one instead.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the scopes one by one.'), gettext('DHCP'));
    }

    /**
     * values the interface editor shows next to the "same as system" choices
     * @return array ['dns' => [IPv4 DNS servers of the system]]
     */
    public function systemAction()
    {
        return ['dns' => DhcpSync::systemDns4(), 'dns6' => DhcpSync::systemDns6()];
    }

    /**
     * Global DHCP settings of the DHCP monitor: GET {authoritative: 0|1}; POST {authoritative: 0|1} writes the
     * dnsmasq setting and restarts it. Authoritative: requests for unknown or revoked leases get a NAK at once
     * (clients ask for a new lease immediately); only when this firewall is the only DHCP server on a segment.
     */
    public function settingsAction()
    {
        $dnsmasq = new \OPNsense\Dnsmasq\Dnsmasq();
        if (!$this->request->isPost()) {
            return ['authoritative' => (string)$dnsmasq->dhcp->authoritative === '1' ? '1' : '0'];
        }
        $this->throwReadOnly();
        \OPNsense\Core\Config::getInstance()->lock();
        $dnsmasq = new \OPNsense\Dnsmasq\Dnsmasq();
        $dnsmasq->dhcp->authoritative = $this->request->getPost('authoritative') === '1' ? '1' : '0';
        $dnsmasq->serializeToConfig(false, true);
        \OPNsense\Core\Config::getInstance()->save();
        (new \OPNsense\Core\Backend())->configdRun('dnsmasq restart');
        return ['result' => 'saved', 'authoritative' => (string)$dnsmasq->dhcp->authoritative];
    }

    /**
     * other DHCP / router advertisement services active per interface
     * @return array ['conflicts' => [interface => [message, ...]]]
     */
    public function conflictsAction()
    {
        return ['conflicts' => DhcpSync::conflicts()];
    }

    /**
     * write only the DHCP scopes into dnsmasq and restart it (interface editor), DNS stays untouched
     */
    public function applyDhcpAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        return DhcpSync::applyDhcp();
    }

    /**
     * write DHCP, DNS and devices into dnsmasq, Unbound and aliases and reconfigure them
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        return DhcpSync::apply();
    }

    /**
     * apply on save: write DHCP, DNS and devices into dnsmasq, Unbound and aliases (as applyAction())
     * @return array
     */
    protected function autoApplyRun(): array
    {
        try {
            $result = DhcpSync::apply();
        } catch (\Throwable $e) {
            return ['applied' => false, 'apply_error' => $e->getMessage()];
        }
        if (($result['status'] ?? '') !== 'ok') {
            return ['applied' => false, 'apply_error' => (string)($result['status_msg'] ?? $result['status'] ?? '')];
        }
        return ['applied' => true, 'apply_warnings' => array_values($result['warnings'] ?? [])];
    }
}
