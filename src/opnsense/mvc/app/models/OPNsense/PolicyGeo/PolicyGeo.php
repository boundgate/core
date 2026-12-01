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

namespace OPNsense\PolicyGeo;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Util;
use OPNsense\Policy\Policy;

/**
 * Geo Blocking profiles, see boundgate/docs-internal/geoip-filter-design.md
 * @package OPNsense\PolicyGeo
 */
class PolicyGeo extends BaseModel
{
    /**
     * @param string $value comma separated list as stored
     * @return array entries
     */
    public static function entries(string $value): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $value)), 'strlen'));
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = null;
        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            $ref = $profile->__reference;
            $known = $known ?? array_flip(Policy::knownNetworks());
            foreach (self::entries((string)$profile->exceptions) as $entry) {
                if (in_array($entry, ['any', '(self)'], true)) {
                    $messages->appendMessage(new Message(
                        gettext('An exception must be a specific address, network or address object.'),
                        $ref . '.exceptions'
                    ));
                } elseif (!Util::isIpAddress($entry) && !Util::isSubnet($entry) && !isset($known[$entry])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Unknown address object "%s".'), $entry),
                        $ref . '.exceptions'
                    ));
                }
            }
        }
        return $messages;
    }
}
