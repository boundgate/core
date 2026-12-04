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
 * Local-In policies: traffic to the firewall itself, compiled by LocalInCompiler.
 * @package OPNsense\Policy
 */
class LocalIn extends BaseModel
{
    const SELF = '(self)';

    /**
     * @param string $value comma separated list
     * @return array entries
     */
    /**
     * @param string $uuid Geo Blocking profile uuid (module PolicyGeo)
     * @return bool the profile exists
     */
    public static function geoProfileExists(string $uuid): bool
    {
        if (!class_exists('OPNsense\\PolicyGeo\\PolicyGeo')) {
            return false;
        }
        return (new \OPNsense\PolicyGeo\PolicyGeo())->getNodeByReference('profiles.profile.' . $uuid) !== null;
    }

    public static function entries(string $value): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $value)), 'strlen'));
    }

    /**
     * The Local-In policy is always on: no caller can store it switched off.
     * {@inheritdoc}
     */
    public function serializeToConfig($validateFullModel = false, $disable_validation = false)
    {
        $this->general->enabled = '1';
        return parent::serializeToConfig($validateFullModel, $disable_validation);
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = Policy::knownNetworks();
        foreach ($this->policies->policy->iterateItems() as $policy) {
            if (!$validateFullModel && !$policy->isFieldChanged()) {
                continue;
            }
            if (Policy::anyCombined($policy->interface->getValues())) {
                $messages->appendMessage(new Message(
                    gettext('Interface "any" can not be combined with other interfaces.'),
                    $policy->interface->__reference
                ));
            }
            foreach (['source', 'destination'] as $field) {
                $entries = self::entries((string)$policy->$field);
                foreach ($entries as $entry) {
                    if (!in_array($entry, $known, true) && !Util::isIpAddress($entry) && !Util::isSubnet($entry)) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('%s is not a valid network, host or alias.'), $entry),
                            $policy->$field->__reference
                        ));
                    }
                }
                $special = $field == 'source' ? 'any' : self::SELF;
                if (count($entries) > 1 && in_array($special, $entries, true)) {
                    $messages->appendMessage(new Message(
                        $field == 'source' ? gettext('Any can not be combined with other entries.') :
                            gettext('This firewall can not be combined with other entries.'),
                        $policy->$field->__reference
                    ));
                }
                $not_field = $field . '_not';
                if (count($entries) > 1 && !$policy->$not_field->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Negation is only allowed for a single entry to avoid mis-interpretations.'),
                        $policy->$not_field->__reference
                    ));
                }
            }
            if (in_array('any', self::entries((string)$policy->destination), true)) {
                $messages->appendMessage(new Message(
                    gettext('Select this firewall or specific firewall addresses as destination.'),
                    $policy->destination->__reference
                ));
            }
            if (!$policy->geoip_profile->isEmpty()) {
                if ((string)$policy->action != 'accept') {
                    $messages->appendMessage(new Message(
                        gettext('Geo Blocking applies to ACCEPT policies only, a DENY policy already drops the traffic.'),
                        $policy->geoip_profile->__reference
                    ));
                } elseif (!self::geoProfileExists((string)$policy->geoip_profile)) {
                    $messages->appendMessage(new Message(gettext('Geo Blocking profile not found.'), $policy->geoip_profile->__reference));
                }
            }
        }
        /* Geo Blocking of the traffic to the firewall (settings) */
        $general = $this->general;
        if ($validateFullModel || $general->geo_profile->isFieldChanged() || $general->geo_interfaces->isFieldChanged()) {
            if (!$general->geo_profile->isEmpty() && !self::geoProfileExists((string)$general->geo_profile)) {
                $messages->appendMessage(new Message(gettext('Geo Blocking profile not found.'), $general->geo_profile->__reference));
            } elseif (!$general->geo_profile->isEmpty() && $general->geo_interfaces->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select the interfaces whose traffic to this firewall is geo blocked.'),
                    $general->geo_interfaces->__reference
                ));
            }
        }
        /* Scan protection */
        if ($validateFullModel || $general->scan_enabled->isFieldChanged() || $general->scan_interfaces->isFieldChanged()) {
            if (!$general->scan_enabled->isEmpty() && $general->scan_interfaces->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select the interfaces whose scanners are blocked.'),
                    $general->scan_interfaces->__reference
                ));
            }
        }
        if ($validateFullModel || $general->scan_exceptions->isFieldChanged()) {
            foreach (self::entries((string)$general->scan_exceptions) as $entry) {
                if (!in_array($entry, $known, true) && !Util::isIpAddress($entry) && !Util::isSubnet($entry)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is not a valid network, host or alias.'), $entry),
                        $general->scan_exceptions->__reference
                    ));
                }
            }
        }
        return $messages;
    }
}
