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

namespace OPNsense\PolicyLb;

/**
 * Validation of firewall policies naming a virtual server as destination (hook of \OPNsense\Policy\Policy).
 * @package OPNsense\PolicyLb
 */
class PolicyCheck
{
    /**
     * @param object $policy policy node
     * @param string $entry destination entry (virtual server name)
     * @param string $natMode central | policy
     * @return array messages
     */
    public static function destination($policy, string $entry, string $natMode): array
    {
        $vs = VirtualServers::byName($entry);
        $result = [];
        if ($vs === null) {
            return $result;
        }
        if ($natMode !== 'policy') {
            /* the reference firewall: with central NAT a virtual server applies on its own */
            $result[] = sprintf(
                gettext('Virtual server %s can only be used as destination in policy-based NAT mode. In central NAT mode enabled virtual servers apply on their own: use the real server addresses as destination (outgoing interface towards them, service of the virtual server port).'),
                $entry
            );
            return $result;
        }
        if (!$policy->destination_not->isEmpty()) {
            $result[] = gettext('A virtual server can not be negated.');
        }
        if ((string)$policy->nat_af !== '') {
            $result[] = sprintf(gettext('Virtual server %s can not be used with NAT46 / NAT64.'), $entry);
        }
        $family = (string)$policy->ipprotocol;
        if (in_array($family, ['inet', 'inet6'], true) &&
            empty(array_filter($vs['addresses'], fn($a) => VirtualServers::family($a) === $family))) {
            $result[] = sprintf(gettext('Virtual server %s has no address of the IP version of the policy.'), $entry);
        }
        return $result;
    }
}
