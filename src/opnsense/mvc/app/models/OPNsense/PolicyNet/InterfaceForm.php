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

namespace OPNsense\PolicyNet;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * In-memory model behind the interface dialog. Only validates the input on its own,
 * checks against the running configuration live in InterfaceManager.
 * @package OPNsense\PolicyNet
 */
class InterfaceForm extends BaseModel
{
    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $required = [];
        switch ((string)$this->kind) {
            case 'vlan':
                $required = ['vlan_parent', 'vlan_tag'];
                break;
            case 'lagg':
                $required = ['lagg_members'];
                break;
            case 'bridge':
                $required = ['bridge_members'];
                break;
        }
        if ($this->ipv4_mode->isEqual('static')) {
            $required[] = 'ipv4_address';
        }
        switch ((string)$this->ipv6_mode) {
            case 'static':
                $required[] = 'ipv6_address';
                break;
            case 'routed':
                $required = array_merge($required, ['ipv6_routed_prefix', 'ipv6_host']);
                break;
            case 'track':
                $required = array_merge($required, ['ipv6_track_interface', 'ipv6_prefix_id']);
                break;
        }
        /* a loopback has no link: no DHCP / SLAAC / DHCPv6 client and no delegated prefix (reference: manual only);
           a host from a routed prefix is a LAN concept, a loopback takes a static address (e.g. a /128) instead */
        if ($this->kind->isEqual('loopback')) {
            if (!in_array((string)$this->ipv4_mode, ['none', 'static', 'keep'], true)) {
                $messages->appendMessage(new Message(
                    gettext('A loopback interface has no link: IPv4 addressing can only be None or Manual (no DHCP client).'),
                    'ipv4_mode'
                ));
            }
            if (!in_array((string)$this->ipv6_mode, ['none', 'static', 'keep'], true)) {
                $messages->appendMessage(new Message(
                    gettext('A loopback interface has no link: IPv6 addressing can only be None or Static ' .
                        '(no SLAAC, DHCPv6 client, delegated or routed prefix).'),
                    'ipv6_mode'
                ));
            }
        }
        foreach ($required as $field) {
            if ($this->$field->isEmpty()) {
                $messages->appendMessage(new Message(gettext('A value is required.'), $field));
            }
        }

        if (
            $this->ipv6_mode->isEqual('routed') && !$this->ipv6_routed_prefix->isEmpty() &&
            !$this->ipv6_host->isEmpty() && $this->routedAddress() === null
        ) {
            $messages->appendMessage(new Message(
                gettext('The host part must fit in the bits after the prefix length, e.g. ::1 for a /64.'),
                'ipv6_host'
            ));
        }

        return $messages;
    }

    /**
     * Combine the routed prefix and the host part into one address.
     * @return string|null address with prefix length (2001:db8:5000::1/64), null when the parts do not fit
     */
    public function routedAddress()
    {
        $parts = explode('/', (string)$this->ipv6_routed_prefix);
        $network = @inet_pton($parts[0]);
        $host = @inet_pton((string)$this->ipv6_host);
        $bits = (int)($parts[1] ?? -1);
        if ($network === false || $host === false || strlen($network) != 16 || strlen($host) != 16) {
            return null;
        } elseif ($bits < 1 || $bits > 127 || trim($host, "\0") === '') {
            return null; /* an all-zero host part is the subnet-router anycast address */
        }
        $address = '';
        for ($i = 0; $i < 16; $i++) {
            $prefix_bits = max(0, min(8, $bits - $i * 8));
            $mask = (0xff << (8 - $prefix_bits)) & 0xff;
            if (ord($host[$i]) & $mask) {
                return null; /* host part reaches into the prefix */
            }
            $address .= chr((ord($network[$i]) & $mask) | ord($host[$i]));
        }
        return inet_ntop($address) . '/' . $bits;
    }

    /**
     * @return string prefix id in the "0x" notation the stock assignment model expects
     */
    public function prefixIdHex()
    {
        return sprintf('0x%x', hexdec(preg_replace('/^0x/i', '', (string)$this->ipv6_prefix_id)));
    }
}
