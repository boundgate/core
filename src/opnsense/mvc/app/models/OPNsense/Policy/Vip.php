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

namespace OPNsense\Policy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Virtual IPs (static destination NAT), see NatObjects
 * @package OPNsense\Policy
 */
class Vip extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = null;
        foreach ($this->vips->vip->iterateItems() as $vip) {
            if (!$validateFullModel && !$vip->isFieldChanged()) {
                continue;
            }
            /* used as policy destination next to addresses: never the name of an address object */
            $known = $known ?? Policy::knownNetworks();
            if (in_array((string)$vip->name, $known, true)) {
                $messages->appendMessage(new Message(
                    gettext('An address, alias or interface with this name exists, choose another name.'),
                    $vip->name->__reference
                ));
            }
            $ext = NatObjects::parseRange((string)$vip->extip);
            $mappedText = (string)$vip->mappedip;
            $altText = (string)$vip->mappedip_alt;
            $mapped = $mappedText !== '' ? NatObjects::parseRange($mappedText) : null;
            $alt = $altText !== '' ? NatObjects::parseRange($altText) : null;
            $extPrefix = NatObjects::parsePrefix((string)$vip->extip);
            if ($ext === null) {
                $messages->appendMessage(new Message(gettext('Enter an IP address, a range (first-last) or a network.'), $vip->extip->__reference));
            }
            if ($mappedText === '' && $altText === '') {
                $messages->appendMessage(new Message(gettext('Enter the mapped address.'), $vip->mappedip->__reference));
            }
            if ($mappedText !== '' && $mapped === null) {
                $messages->appendMessage(new Message(gettext('Enter an IP address, a range (first-last) or a network.'), $vip->mappedip->__reference));
            }
            if ($altText !== '' && $alt === null) {
                $messages->appendMessage(new Message(gettext('Enter an IP address or a range (first-last).'), $vip->mappedip_alt->__reference));
            }
            if ($ext !== null && $mapped !== null) {
                $extSize = NatObjects::rangeSize($ext[0], $ext[1]);
                $mapSize = NatObjects::rangeSize($mapped[0], $mapped[1]);
                $mapPrefix = NatObjects::parsePrefix($mappedText);
                if (NatObjects::family($ext[0]) !== NatObjects::family($mapped[0])) {
                    $messages->appendMessage(new Message(
                        gettext('External and mapped address must be of the same IP version.'),
                        $vip->mappedip->__reference
                    ));
                } elseif ($extPrefix !== null || $mapPrefix !== null) {
                    if ($extPrefix === null || $mapPrefix === null || $extPrefix[1] !== $mapPrefix[1]) {
                        $messages->appendMessage(new Message(
                            gettext('A network maps to a network of the same length (the host bits are kept).'),
                            $vip->mappedip->__reference
                        ));
                    }
                } elseif ($extSize > NatObjects::MAX_EXPAND) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The external range can hold at most %d addresses.'), NatObjects::MAX_EXPAND),
                        $vip->extip->__reference
                    ));
                } elseif ($extSize > 1 && $extSize !== $mapSize) {
                    $messages->appendMessage(new Message(
                        gettext('An external range needs a mapped range of the same size.'),
                        $vip->mappedip->__reference
                    ));
                }
            }
            if ($ext !== null && $alt !== null) {
                $extSize = NatObjects::rangeSize($ext[0], $ext[1]);
                if (NatObjects::family($ext[0]) === NatObjects::family($alt[0])) {
                    $messages->appendMessage(new Message(
                        gettext('This mapping is of the other IP version (NAT46 / NAT64).'),
                        $vip->mappedip_alt->__reference
                    ));
                } elseif ($extPrefix !== null && $extSize > 1) {
                    $messages->appendMessage(new Message(
                        gettext('NAT46 / NAT64 maps an address or a range, not a network.'),
                        $vip->extip->__reference
                    ));
                } elseif ($extSize > NatObjects::MAX_EXPAND || ($extSize > 1 && $extSize !== NatObjects::rangeSize($alt[0], $alt[1]))) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('An external range needs a mapped range of the same size (at most %d addresses).'), NatObjects::MAX_EXPAND),
                        $vip->mappedip_alt->__reference
                    ));
                }
                if (!empty((string)$vip->portforward) && (string)$vip->mappedport !== '' && (string)$vip->mappedport !== (string)$vip->extport) {
                    $messages->appendMessage(new Message(
                        gettext('NAT46 / NAT64 keeps the port: the mapped port must be empty or equal to the external port.'),
                        $vip->mappedport->__reference
                    ));
                }
            }
            if (!empty((string)$vip->portforward)) {
                $ep = explode('-', (string)$vip->extport);
                $mp = explode('-', (string)$vip->mappedport);
                $valid = fn($p) => ctype_digit($p) && (int)$p >= 1 && (int)$p <= 65535;
                if ((string)$vip->extport === '' || !$valid($ep[0]) || (isset($ep[1]) && (!$valid($ep[1]) || (int)$ep[1] < (int)$ep[0]))) {
                    $messages->appendMessage(new Message(gettext('Enter the external service port or range.'), $vip->extport->__reference));
                }
                if ((string)$vip->mappedport !== '' && (!$valid($mp[0]) || (isset($mp[1]) && (!$valid($mp[1]) || (int)$mp[1] < (int)$mp[0])))) {
                    $messages->appendMessage(new Message(gettext('Enter a valid mapped port or range.'), $vip->mappedport->__reference));
                } elseif ((string)$vip->mappedport !== '' && isset($ep[1]) && $valid($ep[0]) && $valid($ep[1])) {
                    $span = (int)$ep[1] - (int)$ep[0];
                    if (isset($mp[1]) && (int)$mp[1] - (int)$mp[0] !== $span) {
                        $messages->appendMessage(new Message(gettext('The mapped port range must be as long as the external one.'), $vip->mappedport->__reference));
                    }
                }
            }
        }
        return $messages;
    }
}
