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
use OPNsense\Firewall\Util;

/**
 * Class CentralSnat, central source NAT table
 * @package OPNsense\Policy
 */
class CentralSnat extends BaseModel
{
    /**
     * @inheritDoc
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->rules->rule->iterateItems() as $rule) {
            if (!$validateFullModel && !$rule->isFieldChanged()) {
                continue;
            }
            $mode = (string)$rule->mode;
            $target = (string)$rule->target;
            $ref = $rule->target->__reference;
            $family = (string)$rule->ipprotocol;
            $af = !empty((string)$rule->af_translate);
            /* family of the translated (source) address: the other one for NAT46 / NAT64 */
            $natFamily = $af ? ($family === 'inet6' ? 'inet' : 'inet6') : $family;
            if ($af && $mode === 'none') {
                $messages->appendMessage(new Message(
                    gettext('NAT46 / NAT64 always translates: select the outgoing interface address, an address, a network or an IP pool.'),
                    $rule->mode->__reference
                ));
            }
            if ($mode === 'ippool') {
                $pool = NatObjects::pools()[(string)$rule->ippool] ?? null;
                if ($pool === null) {
                    $messages->appendMessage(new Message(gettext('Select an IP pool.'), $rule->ippool->__reference));
                } elseif ($pool['family'] !== $natFamily) {
                    $messages->appendMessage(new Message(
                        $natFamily === 'inet6' ? gettext('Select an IPv6 IP pool.') : gettext('Select an IPv4 IP pool.'),
                        $rule->ippool->__reference
                    ));
                } elseif (($pool['type'] ?? '') === 'port-block-allocation') {
                    $messages->appendMessage(new Message(gettext('Port block allocation is not supported.'), $rule->ippool->__reference));
                } elseif ($af && empty($pool[$family === 'inet6' ? 'nat64' : 'nat46'])) {
                    $messages->appendMessage(new Message(
                        $family === 'inet6' ? gettext('Select an IPv4 pool with NAT64 enabled.') : gettext('Select an IPv6 pool with NAT46 enabled.'),
                        $rule->ippool->__reference
                    ));
                }
            }
            if ($mode === 'pool' && (string)$rule->poolopts === 'bitmask' && !Util::isSubnet($target)) {
                $messages->appendMessage(new Message(
                    gettext('Prefix translation needs a network (CIDR), e.g. 2001:db8:2::/64.'),
                    $rule->poolopts->__reference
                ));
            }

            foreach (['srcintf', 'dstintf'] as $field) {
                if (Policy::anyCombined($rule->$field->getValues())) {
                    $messages->appendMessage(new Message(
                        gettext('Interface "any" can not be combined with other interfaces.'),
                        $rule->$field->__reference
                    ));
                }
            }
            /* pfctl refuses the whole ruleset on a nat rule mixing address families */
            foreach (['source', 'destination'] as $field) {
                $entries = $rule->$field->getValues();
                if (count($entries) > 1 && in_array('any', $entries, true)) {
                    $messages->appendMessage(new Message(
                        gettext('Any can not be combined with other entries.'),
                        $rule->$field->__reference
                    ));
                }
                foreach ($entries as $entry) {
                    /* NAT64: IPv4 destinations stand for their address embedded in the NAT64 prefix */
                    if ($af && $field === 'destination' && $family === 'inet6' && self::addressFamily($entry) === 'inet') {
                        continue;
                    }
                    if (self::addressFamily($entry) !== null && self::addressFamily($entry) != $family) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('%s does not match the selected IP version.'), $entry),
                            $rule->$field->__reference
                        ));
                    }
                }
            }
            $target_family = self::addressFamily($target);
            if (in_array($mode, ['ip', 'pool']) && $target_family !== null && $target_family != $natFamily) {
                $messages->appendMessage(new Message(
                    gettext('The translated address does not match the selected IP version.'),
                    $ref
                ));
            }

            if (!in_array($mode, ['ip', 'pool'])) {
                continue;
            }
            if ($target === '' || in_array($target, ['any', '(self)'])) {
                $messages->appendMessage(new Message(
                    gettext('A translated address is required for this translation mode.'),
                    $ref
                ));
            } elseif (strpos($target, ',') !== false) {
                $messages->appendMessage(new Message(
                    gettext('Only one translated address, network or alias can be selected.'),
                    $ref
                ));
            } elseif ($mode == 'ip' && !Util::isIpAddress($target)) {
                $messages->appendMessage(new Message(
                    gettext('Translation mode "IP address" requires a single IP address.'),
                    $ref
                ));
            } elseif ($mode == 'pool' && !Util::isSubnet($target) && !Util::isAlias($target)) {
                $messages->appendMessage(new Message(
                    gettext('Translation mode "IP pool" requires a network (CIDR) or an alias.'),
                    $ref
                ));
            } elseif ($mode == 'pool' && Util::isAlias($target) && (string)$rule->poolopts == 'source-hash') {
                $messages->appendMessage(new Message(
                    gettext('Source hash can only be used with a network, not with an alias.'),
                    $rule->poolopts->__reference
                ));
            }
        }

        return $messages;
    }

    /**
     * @param string $address address, network or name
     * @return string|null inet / inet6 for literal addresses and networks, null otherwise (any, aliases)
     */
    private static function addressFamily(string $address): ?string
    {
        if (Util::isIpAddress($address) || Util::isSubnet($address)) {
            return strpos($address, ':') === false ? 'inet' : 'inet6';
        }
        return null;
    }
}
