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
 * IP pools (policy-based NAT mode), see NatObjects
 * @package OPNsense\Policy
 */
class IpPool extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->pools->pool->iterateItems() as $pool) {
            if (!$validateFullModel && !$pool->isFieldChanged()) {
                continue;
            }
            $type = (string)$pool->type;
            if ($type === 'nptv6') {
                $this->validateNpt($pool, $messages);
                continue;
            }
            $start = (string)$pool->startip;
            $end = (string)$pool->endip;
            $range = NatObjects::parseRange("{$start}-{$end}");
            $family = NatObjects::family($start);
            if ($start === '') {
                $messages->appendMessage(new Message(gettext('Enter the first address of the range.'), $pool->startip->__reference));
            } elseif ($end === '') {
                $messages->appendMessage(new Message(gettext('Enter the last address of the range.'), $pool->endip->__reference));
            } elseif ($family === null) {
                $messages->appendMessage(new Message(gettext('Enter a valid IP address.'), $pool->startip->__reference));
            } elseif (NatObjects::family($end) === null) {
                $messages->appendMessage(new Message(gettext('Enter a valid IP address.'), $pool->endip->__reference));
            } elseif ($range === null) {
                $messages->appendMessage(new Message(
                    gettext('The range must end at or after its first address, both of the same IP version.'),
                    $pool->endip->__reference
                ));
            } elseif ($family === 'inet' && NatObjects::rangeSize($start, $end) > 65536) {
                /* IPv6 ranges may be whole networks (a /96 of a NAT46 pool embeds the IPv4 client) */
                $messages->appendMessage(new Message(gettext('A pool can hold at most 65536 addresses.'), $pool->endip->__reference));
            }
            if ($family === 'inet6' && in_array($type, ['one-to-one', 'fixed-port-range', 'port-block-allocation'], true)) {
                $messages->appendMessage(new Message(
                    gettext('IPv6 IP pools are of type Overload or NPTv6.'),
                    $pool->type->__reference
                ));
            }
            if (!empty((string)$pool->nat64) && $family !== 'inet') {
                $messages->appendMessage(new Message(gettext('NAT64 applies to IPv4 pools (the IPv4 source of translated IPv6 clients).'), $pool->nat64->__reference));
            }
            if (!empty((string)$pool->nat46) && $family !== 'inet6') {
                $messages->appendMessage(new Message(gettext('NAT46 applies to IPv6 pools (the IPv6 source of translated IPv4 clients).'), $pool->nat46->__reference));
            }
            if ((!empty((string)$pool->nat64) || !empty((string)$pool->nat46)) && !in_array($type, ['overload', 'one-to-one'], true)) {
                $messages->appendMessage(new Message(gettext('NAT64 / NAT46 pools are of type Overload or One-to-One.'), $pool->type->__reference));
            }
            if ($type == 'port-block-allocation') {
                $messages->appendMessage(new Message(
                    gettext('Port block allocation is not supported by the packet filter of this firewall (ports can not be allocated in blocks on demand). Use Fixed Port Range for a deterministic port layout.'),
                    $pool->type->__reference
                ));
            }
            if (in_array($type, ['fixed-port-range', 'port-block-allocation']) && (int)(string)$pool->startport > (int)(string)$pool->endport) {
                $messages->appendMessage(new Message(gettext('The end port must not be lower than the start port.'), $pool->endport->__reference));
            }
            if ($type == 'fixed-port-range') {
                $sstart = (string)$pool->source_startip;
                $send = (string)$pool->source_endip;
                $internal = NatObjects::parseRange("{$sstart}-{$send}");
                if ($sstart === '' || NatObjects::family($sstart) === null) {
                    $messages->appendMessage(new Message(gettext('Enter the first internal address.'), $pool->source_startip->__reference));
                } elseif ($send === '' || $internal === null) {
                    $messages->appendMessage(new Message(
                        gettext('Enter the last internal address (at or after the first one, same IP version).'),
                        $pool->source_endip->__reference
                    ));
                } elseif ($range !== null && NatObjects::family($sstart) !== NatObjects::family($start)) {
                    $messages->appendMessage(new Message(gettext('Internal and external range must be of the same IP version.'), $pool->source_startip->__reference));
                } elseif (NatObjects::rangeSize($sstart, $send) > NatObjects::MAX_EXPAND) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The internal range can hold at most %d addresses (one translation rule each).'), NatObjects::MAX_EXPAND),
                        $pool->source_endip->__reference
                    ));
                } elseif ($range !== null) {
                    $hosts = (int)NatObjects::rangeSize($sstart, $send);
                    $ext = max(1, min((int)NatObjects::rangeSize($start, $end), NatObjects::MAX_EXPAND));
                    $per = (int)ceil($hosts / $ext);
                    $ports = (int)(string)$pool->endport - (int)(string)$pool->startport + 1;
                    if ($per > 0 && intdiv($ports, $per) < 1) {
                        $messages->appendMessage(new Message(
                            gettext('The port range is too small for the internal addresses per external address.'),
                            $pool->endport->__reference
                        ));
                    }
                }
            }
        }
        return $messages;
    }

    /**
     * IPv6 one-to-one (type nptv6): internal and external address / range / network, same size, at most
     * NatObjects::MAX_BLOCKS aligned blocks
     */
    private function validateNpt($pool, $messages): void
    {
        $internal = NatObjects::parseRange((string)$pool->internal_prefix);
        $external = NatObjects::parseRange((string)$pool->external_prefix);
        $ok = true;
        if ($internal === null || NatObjects::family($internal[0]) !== 'inet6') {
            $messages->appendMessage(new Message(gettext('Enter the internal IPv6 address, range (first-last) or network.'), $pool->internal_prefix->__reference));
            $ok = false;
        }
        if ($external === null || NatObjects::family($external[0]) !== 'inet6') {
            $messages->appendMessage(new Message(gettext('Enter the external IPv6 address, range (first-last) or network.'), $pool->external_prefix->__reference));
            $ok = false;
        }
        if ($ok && NatObjects::offsetBlocks($internal[0], $internal[1], $external[0], $external[1]) === null) {
            $messages->appendMessage(new Message(
                NatObjects::offsetBlocks($internal[0], $internal[1], $internal[0], $internal[1]) === null
                    ? sprintf(gettext('The internal range is too fragmented: it needs more than %d translation rules.'), NatObjects::MAX_BLOCKS)
                    : sprintf(gettext('Internal and external side must be of the same size (address, range or network), and their offsets must allow at most %d translation rules.'), NatObjects::MAX_BLOCKS),
                $pool->external_prefix->__reference
            ));
        }
        if (!empty((string)$pool->nat64) || !empty((string)$pool->nat46)) {
            $messages->appendMessage(new Message(gettext('One-to-One (1:1) pools translate IPv6 to IPv6, NAT64 / NAT46 do not apply.'), $pool->type->__reference));
        }
    }
}
