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
use OPNsense\Firewall\Util;

/**
 * Known devices. Each device becomes a dnsmasq DHCP reservation, Unbound A/AAAA records and
 * a firewall MAC alias (all of its IPv4 and IPv6 addresses as seen via ARP/NDP).
 * @package OPNsense\PolicyNet
 */
class Devices extends BaseModel
{
    /**
     * Firewall alias name for a device, e.g. "My-Laptop" becomes "dev_my_laptop"
     * @param string $name device name
     * @return string
     */
    public static function aliasName(string $name): string
    {
        return 'dev_' . strtolower(str_replace('-', '_', $name));
    }

    /**
     * An IPv6 reservation starting with "::" is a host part, relative to the interface prefix
     * @param string $address reservation
     * @return bool
     */
    public static function isHostPart(string $address): bool
    {
        return str_starts_with($address, '::');
    }

    /**
     * Static IPv6 prefix of an interface as "address/len", null when not statically configured
     * @param string $interface interface key
     * @return string|null
     */
    public static function staticPrefix6(string $interface): ?string
    {
        $interfaces = \OPNsense\Core\Config::getInstance()->object()->interfaces;
        if ($interface === '' || !isset($interfaces->$interface)) {
            return null;
        }
        $ifcfg = $interfaces->$interface;
        if (!Util::isIpv6Address((string)$ifcfg->ipaddrv6) || (string)$ifcfg->subnetv6 === '') {
            return null;
        }
        return (string)$ifcfg->ipaddrv6 . '/' . (string)$ifcfg->subnetv6;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        $alias_names = [];
        foreach ($this->devices->device->iterateItems() as $device) {
            $alias = self::aliasName((string)$device->name);
            $alias_names[$alias] = ($alias_names[$alias] ?? 0) + 1;
        }

        foreach ($this->devices->device->iterateItems() as $device) {
            if (!$validateFullModel && !$device->isFieldChanged()) {
                continue;
            }
            $key = $device->__reference;

            if ($device->mac->isEmpty() && $device->duid->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Enter a MAC address or a DUID.'),
                    "$key.mac"
                ));
            } elseif ($device->mac->isEmpty() && !$device->ipv4->isEmpty()) {
                /* DHCPv4 clients do not send the DUID as is, a reservation by DUID only works for DHCPv6 */
                $messages->appendMessage(new Message(
                    gettext('An IPv4 reservation needs a MAC address.'),
                    "$key.mac"
                ));
            }

            if ($alias_names[self::aliasName((string)$device->name)] > 1) {
                $messages->appendMessage(new Message(
                    gettext('This name differs from another device name only in "-" and "_", please choose another.'),
                    "$key.name"
                ));
            }

            $ipv6 = (string)$device->ipv6;
            if ($ipv6 !== '') {
                if (!Util::isIpv6Address($ipv6) || Util::isLinkLocal($ipv6)) {
                    $messages->appendMessage(new Message(
                        gettext('Enter a full IPv6 address or a host part like ::50.'),
                        "$key.ipv6"
                    ));
                } elseif (self::isHostPart($ipv6) && $device->interface->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('A host part needs an interface to take the prefix from.'),
                        "$key.interface"
                    ));
                } elseif (self::isHostPart($ipv6) && substr(inet_pton($ipv6), 0, 8) !== str_repeat("\0", 8)) {
                    $messages->appendMessage(new Message(
                        gettext('A host part may only use the last 64 bits, e.g. ::1178.'),
                        "$key.ipv6"
                    ));
                } elseif (!self::isHostPart($ipv6) && ($prefix = self::staticPrefix6((string)$device->interface)) !== null &&
                    !Util::isIPInCIDR($ipv6, $prefix)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The address must be inside the interface prefix %s.'), $prefix),
                        "$key.ipv6"
                    ));
                } else {
                    foreach ($this->devices->device->iterateItems() as $other) {
                        if ($other !== $device && (string)$other->ipv6 !== '' && Util::isIpv6Address((string)$other->ipv6) &&
                            inet_pton((string)$other->ipv6) === inet_pton($ipv6) &&
                            (self::isHostPart($ipv6) ? (string)$other->interface === (string)$device->interface : true)) {
                            $messages->appendMessage(new Message(
                                gettext('This IPv6 address is already reserved for another device.'),
                                "$key.ipv6"
                            ));
                            break;
                        }
                    }
                }
            }

            if ((string)$device->dhcp_action == 'block' && $device->mac->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Blocking a client needs its MAC address.'),
                    "$key.mac"
                ));
            }

            $network = NetServices::staticNetwork4((string)$device->interface);
            if (!$device->ipv4->isEmpty() && $network !== null && !Util::isIPInCIDR((string)$device->ipv4, $network)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('The address must be inside the interface network %s.'), $network),
                    "$key.ipv4"
                ));
            } elseif (
                !$device->ipv4->isEmpty() && $network !== null &&
                ($why = NetServices::unusableAddress4((string)$device->ipv4, $network)) !== null
            ) {
                $messages->appendMessage(new Message($why, "$key.ipv4"));
            }
        }

        return $messages;
    }
}
