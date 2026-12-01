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

namespace OPNsense\PolicyIsdb;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Util;

/**
 * Internet Service Database: settings, custom internet services and internet service groups.
 * The predefined services come from the catalogue (Catalog), their addresses from the vendor lists the firewall
 * downloads itself (scripts/policy_isdb/isdb.py).
 * @package OPNsense\PolicyIsdb
 */
class PolicyIsdb extends BaseModel
{
    public const MAX_ENTRIES = 64;
    public const PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'icmp', '-'];

    /**
     * Parse the tuples of a custom service, one per line: "<proto|-> <ports|-> <address>[,<address>...]"
     * @param string $text entries field
     * @return array [[proto, ports, [addresses]], ...] (proto and ports '' for "-")
     */
    public static function parseEntries(string $text): array
    {
        $result = [];
        foreach (preg_split('/\r?\n/', $text) as $line) {
            $parts = preg_split('/\s+/', trim($line), 3);
            if (count($parts) < 3) {
                if (trim($line) !== '') {
                    $result[] = [null, null, []];
                }
                continue;
            }
            /* "10.0.0.0 255.0.0.0" is one network (stored 10.0.0.0/8), other blanks separate addresses */
            $addresses = [];
            foreach (explode(',', $parts[2]) as $piece) {
                $ip = \OPNsense\Policy\IpInput::parse($piece);
                if ($ip !== null && $ip['error'] === null) {
                    $addresses[] = trim(\OPNsense\Policy\IpInput::normalize($piece, 'network'));
                } else {
                    $addresses = array_merge($addresses, preg_split('/\s+/', $piece, -1, PREG_SPLIT_NO_EMPTY));
                }
            }
            $result[] = [$parts[0] === '-' ? '' : strtolower($parts[0]), $parts[1] === '-' ? '' : $parts[1], $addresses];
        }
        return $result;
    }

    /**
     * @param string $ports comma separated ports or ranges (80,443,8000-8080)
     * @return bool
     */
    public static function validPorts(string $ports): bool
    {
        foreach (explode(',', $ports) as $item) {
            if (!preg_match('/^([0-9]{1,5})(?:-([0-9]{1,5}))?$/', $item, $m)) {
                return false;
            }
            $lo = (int)$m[1];
            $hi = isset($m[2]) ? (int)$m[2] : $lo;
            if ($lo < 1 || $hi > 65535 || $lo > $hi) {
                return false;
            }
        }
        return true;
    }

    /**
     * @return array name => direction of every internet service (catalogue and custom)
     */
    public function serviceDirections(): array
    {
        $result = [];
        foreach (Catalog::services() as $name => $svc) {
            $result[$name] = $svc['direction'];
        }
        foreach ($this->custom->service->iterateItems() as $svc) {
            $result[(string)$svc->name] = (string)$svc->direction;
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $catalog = Catalog::services();
        $names = [];
        foreach ($this->custom->service->iterateItems() as $uuid => $svc) {
            $names[strtolower((string)$svc->name)][] = $uuid;
        }
        foreach ($this->groups->group->iterateItems() as $uuid => $grp) {
            $names[strtolower((string)$grp->name)][] = $uuid;
        }
        $lowerCatalog = array_change_key_case(array_flip(array_keys($catalog)));

        foreach ($this->custom->service->iterateItems() as $svc) {
            if (!$validateFullModel && !$svc->isFieldChanged()) {
                continue;
            }
            $this->checkName($messages, $svc, $names, $lowerCatalog);
            $entries = self::parseEntries((string)$svc->entries);
            $direction = (string)$svc->direction;
            $error = null;
            if (count($entries) > self::MAX_ENTRIES) {
                $error = sprintf(gettext('A custom service may hold up to %d entries.'), self::MAX_ENTRIES);
            }
            foreach ($entries as $i => [$proto, $ports, $addresses]) {
                if ($error !== null) {
                    break;
                }
                $line = sprintf(gettext('Entry %d: '), $i + 1);
                if ($proto === null) {
                    $error = $line . gettext('expected protocol, ports and addresses.');
                } elseif (!in_array($proto === '' ? '-' : $proto, self::PROTOCOLS, true)) {
                    $error = $line . gettext('the protocol must be TCP, UDP, TCP/UDP or ICMP.');
                } elseif ($proto === '' && $direction !== 'source') {
                    $error = $line . gettext('only source services may leave the protocol to the policy.');
                } elseif (in_array($proto, ['tcp', 'udp', 'tcp/udp'], true) && $ports === '') {
                    $error = $line . gettext('enter the destination ports, an internet service never allows any port.');
                } elseif (in_array($proto, ['', 'icmp'], true) && $ports !== '') {
                    $error = $line . gettext('ports require TCP or UDP.');
                } elseif ($ports !== '' && !self::validPorts($ports)) {
                    $error = $line . gettext('ports are numbers or ranges between 1 and 65535, e.g. 80,443,8000-8080.');
                } elseif (empty($addresses)) {
                    $error = $line . gettext('add at least one address.');
                } elseif (count($addresses) > 1024) {
                    $error = $line . gettext('up to 1024 addresses per entry.');
                } else {
                    foreach ($addresses as $address) {
                        if (!Util::isIpAddress($address) && !Util::isSubnet($address)) {
                            $error = $line . sprintf(gettext('%s is not an IP address or network.'), $address);
                            break;
                        }
                    }
                }
            }
            if ($error !== null) {
                $messages->appendMessage(new Message($error, $svc->entries->__reference));
            }
        }

        $directions = null;
        foreach ($this->groups->group->iterateItems() as $grp) {
            if (!$validateFullModel && !$grp->isFieldChanged()) {
                continue;
            }
            $this->checkName($messages, $grp, $names, $lowerCatalog);
            $directions = $directions ?? $this->serviceDirections();
            $direction = (string)$grp->direction;
            foreach (array_filter(explode(',', (string)$grp->members)) as $member) {
                if (!isset($directions[$member])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is not an internet service.'), $member),
                        $grp->members->__reference
                    ));
                } elseif ($direction !== 'both' && !in_array($directions[$member], [$direction, 'both'], true)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is a %s service, the group direction is %s.'), $member, $directions[$member], $direction),
                        $grp->members->__reference
                    ));
                }
            }
        }
        return $messages;
    }

    /**
     * names are unique over predefined services, custom services and groups (case insensitive)
     */
    private function checkName($messages, $node, array $names, array $catalog)
    {
        $name = strtolower((string)$node->name);
        if ($name === '') {
            return;
        }
        if (isset($catalog[$name])) {
            $messages->appendMessage(new Message(
                gettext('A predefined internet service with this name exists.'),
                $node->name->__reference
            ));
        } elseif (count($names[$name] ?? []) > 1) {
            $messages->appendMessage(new Message(
                gettext('An internet service or group with this name already exists.'),
                $node->name->__reference
            ));
        }
    }
}
