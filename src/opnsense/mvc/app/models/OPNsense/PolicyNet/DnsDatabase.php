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
 * DNS database: zones (domain, view, authoritative or split DNS) and their entries. DnsServer renders them
 * into an Unbound include file, see DnsServer::render().
 * @package OPNsense\PolicyNet
 */
class DnsDatabase extends BaseModel
{
    /** field names per entry type that hold the record data */
    public const DATA_FIELDS = [
        'A' => ['ip'],
        'AAAA' => ['ip'],
        'CNAME' => ['target'],
        'MX' => ['target', 'preference'],
        'NS' => ['target'],
        'PTR' => ['ip'],
        'TXT' => ['text'],
        'SRV' => ['target', 'preference', 'weight', 'port'],
    ];

    /**
     * Fully qualified owner name of an entry (with trailing dot)
     * @param string $hostname relative name, '' or '@' for the domain itself
     * @param string $domain zone domain
     * @return string
     */
    public static function ownerName(string $hostname, string $domain): string
    {
        $domain = rtrim(strtolower($domain), '.');
        $hostname = strtolower(trim($hostname));
        return ($hostname === '' || $hostname === '@' ? $domain : $hostname . '.' . $domain) . '.';
    }

    /**
     * Fully qualified target name: names ending with a dot are absolute, names with a dot are taken as fully
     * qualified as well (e.g. "www.example.com"), single labels are relative to the zone.
     * @return string with trailing dot
     */
    public static function targetName(string $target, string $domain): string
    {
        $target = strtolower(trim($target));
        if (str_ends_with($target, '.')) {
            return $target;
        }
        if (str_contains($target, '.')) {
            return $target . '.';
        }
        return $target . '.' . rtrim(strtolower($domain), '.') . '.';
    }

    /**
     * @return array [zone uuid => zone node]
     */
    public function zoneMap(): array
    {
        $result = [];
        foreach ($this->zones->zone->iterateItems() as $uuid => $zone) {
            $result[$uuid] = $zone;
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $zones = $this->zoneMap();

        /* one zone per domain and view */
        $seen = [];
        foreach ($zones as $uuid => $zone) {
            $key = rtrim(strtolower((string)$zone->domain), '.') . '|' . (string)$zone->view;
            if (isset($seen[$key]) && ($validateFullModel || $zone->isFieldChanged())) {
                $messages->appendMessage(new Message(
                    gettext('A zone for this domain and view already exists.'),
                    $zone->domain->__reference
                ));
            }
            $seen[$key] = true;
        }

        /* owner names per zone and the record types they hold, for the CNAME checks */
        $owners = [];
        foreach ($this->entries->entry->iterateItems() as $entry) {
            $zone = $zones[(string)$entry->zone] ?? null;
            if ($zone !== null) {
                $owners[(string)$entry->zone][self::ownerName((string)$entry->hostname, (string)$zone->domain)][] =
                    (string)$entry->type;
            }
        }

        foreach ($this->entries->entry->iterateItems() as $entry) {
            if (!$validateFullModel && !$entry->isFieldChanged()) {
                continue;
            }
            $ref = $entry->__reference;
            $type = (string)$entry->type;
            $zone = $zones[(string)$entry->zone] ?? null;
            if ($zone === null) {
                $messages->appendMessage(new Message(gettext('The DNS zone of this entry does not exist.'), "$ref.zone"));
                continue;
            }
            $hostname = trim((string)$entry->hostname);
            $apex = $hostname === '' || $hostname === '@';
            $ip = (string)$entry->ip;
            $required = function ($field, $message) use ($entry, $messages, $ref) {
                if ($entry->$field->isEmpty()) {
                    $messages->appendMessage(new Message($message, "$ref.$field"));
                }
            };
            switch ($type) {
                case 'A':
                    if (!Util::isIpv4Address($ip)) {
                        $messages->appendMessage(new Message(gettext('Enter an IPv4 address.'), "$ref.ip"));
                    }
                    break;
                case 'AAAA':
                    if (!Util::isIpv6Address($ip)) {
                        $messages->appendMessage(new Message(gettext('Enter an IPv6 address.'), "$ref.ip"));
                    }
                    break;
                case 'PTR':
                    if (!Util::isIpAddress($ip)) {
                        $messages->appendMessage(new Message(gettext('Enter the IPv4 or IPv6 address this name answers for.'), "$ref.ip"));
                    }
                    break;
                case 'CNAME':
                    $required('target', gettext('Enter the canonical name.'));
                    if ($apex) {
                        $messages->appendMessage(new Message(
                            gettext('A CNAME needs a host name, the domain itself can not be an alias.'),
                            "$ref.hostname"
                        ));
                    } elseif (count($owners[(string)$entry->zone][self::ownerName($hostname, (string)$zone->domain)] ?? []) > 1) {
                        $messages->appendMessage(new Message(
                            gettext('A name with a CNAME entry can not have other entries.'),
                            "$ref.hostname"
                        ));
                    }
                    break;
                case 'MX':
                    $required('target', gettext('Enter the mail server.'));
                    $required('preference', gettext('Enter the preference.'));
                    break;
                case 'NS':
                    $required('target', gettext('Enter the name server.'));
                    break;
                case 'TXT':
                    $required('text', gettext('Enter the text.'));
                    break;
                case 'SRV':
                    $required('target', gettext('Enter the target host.'));
                    $required('port', gettext('Enter the port.'));
                    $required('preference', gettext('Enter the priority.'));
                    if (!str_starts_with($hostname, '_')) {
                        $messages->appendMessage(new Message(
                            gettext('A service name starts with an underscore, e.g. _sip._tcp.'),
                            "$ref.hostname"
                        ));
                    }
                    break;
            }
            if ($type === 'PTR' && $apex) {
                $messages->appendMessage(new Message(gettext('Enter the host name the address points to.'), "$ref.hostname"));
            }
        }

        return $messages;
    }
}
