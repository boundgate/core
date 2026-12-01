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

namespace OPNsense\PolicyDns;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Util;

/**
 * DNS filter profiles and their client assignments.
 * @package OPNsense\PolicyDns
 */
class PolicyDns extends BaseModel
{
    /* "example.com" or "*.example.com" */
    private const DOMAIN_PATTERN = '/^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/i';

    /**
     * @param string $value comma separated domain list as stored
     * @return array entries
     */
    public static function domainList(string $value): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $value)), 'strlen'));
    }

    public static function isDomainPattern(string $value): bool
    {
        return strlen($value) <= 253 && preg_match(self::DOMAIN_PATTERN, $value) === 1;
    }

    /**
     * @param string $source one assignment source entry
     * @return bool valid: "any", address, network, interface network or an existing firewall alias;
     *              GeoIP aliases are internet ranges (thousands of networks), not DNS clients
     */
    public static function isSource(string $source): bool
    {
        if ($source === 'any' || Util::isIpAddress($source) || Util::isSubnet($source)) {
            return true;
        }
        $interfaces = \OPNsense\Core\Config::getInstance()->object()->interfaces;
        if (!empty($interfaces) && isset($interfaces->$source) && preg_match('/^[a-z0-9_]+$/', $source)) {
            /* interface network, e.g. "lan" */
            return true;
        }
        static $aliases = null;
        $aliases = $aliases ?? new Alias();
        $alias = $aliases->getByName($source);
        return $alias !== null && !in_array((string)$alias->type, ['port', 'mac', 'asn', 'geoip'], true);
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            foreach (['domain_block', 'domain_allow'] as $field) {
                $invalid = [];
                $entries = self::domainList((string)$profile->$field);
                foreach ($entries as $entry) {
                    if (!self::isDomainPattern($entry)) {
                        $invalid[] = $entry;
                    }
                }
                if (!empty($invalid)) {
                    $messages->appendMessage(new Message(
                        sprintf(
                            gettext('Invalid domain(s): %s. Use example.com, or *.example.com to include all subdomains.'),
                            implode(', ', array_slice($invalid, 0, 5))
                        ),
                        $profile->$field->__reference
                    ));
                } elseif (count($entries) > 5000) {
                    $messages->appendMessage(new Message(
                        gettext('At most 5000 domains, use a category for larger lists.'),
                        $profile->$field->__reference
                    ));
                }
            }
            $needs_ack = [];
            foreach (explode(',', (string)$profile->categories) as $category) {
                if ($category !== '' && Catalog::requiresAck($category)) {
                    $needs_ack[] = Catalog::get($category)['name'];
                }
            }
            if (!empty($needs_ack) && empty((string)$profile->licence_ack)) {
                $messages->appendMessage(new Message(
                    sprintf(
                        gettext('%s may only be used non-commercially, acknowledge its licence terms or deselect it.'),
                        implode(', ', $needs_ack)
                    ),
                    $profile->licence_ack->__reference
                ));
            }
            if ((string)$profile->action === 'redirect' && (string)$profile->redirect_address === '') {
                $messages->appendMessage(new Message(
                    gettext('Enter the address of the block page.'),
                    $profile->redirect_address->__reference
                ));
            }
        }

        foreach ($this->assignments->assignment->iterateItems() as $assignment) {
            if (!$validateFullModel && !$assignment->isFieldChanged()) {
                continue;
            }
            $invalid = [];
            foreach (explode(',', (string)$assignment->sources) as $source) {
                if ($source !== '' && !self::isSource($source)) {
                    $invalid[] = $source;
                }
            }
            if (!empty($invalid)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Not an address, network or host/network alias: %s'), implode(', ', array_slice($invalid, 0, 5))),
                    $assignment->sources->__reference
                ));
            }
        }

        return $messages;
    }
}
