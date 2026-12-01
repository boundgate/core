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

namespace OPNsense\PolicyWifi;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * WiFi controller (reference firewall: WiFi controller). Access points run OpenWrt and are managed entirely by
 * the firewall through OpenWrt's own interfaces (SSH with a key installed at adoption, uci, ubus, hostapd);
 * see boundgate/docs-internal/wifi-controller-design.md.
 *
 * - profiles: radio settings per band (2.4 / 5 / 6 GHz) shared by access points (AP profile)
 * - ssids: wireless networks, each bridged to a firewall interface (the access points' network untagged, or a
 *   VLAN of it), so policies, zones, DHCP, identities and the captive portal of that interface apply
 * - aps: adopted access points with their pinned SSH host key, profile, SSIDs and per-radio overrides
 * @package OPNsense\PolicyWifi
 */
class PolicyWifi extends BaseModel
{
    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->ssids->ssid->iterateItems() as $ssid) {
            if (!$validateFullModel && !$ssid->isFieldChanged()) {
                continue;
            }
            $key = $ssid->__reference;
            if ((string)$ssid->security !== 'open' && $ssid->passphrase->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter a passphrase.'), "$key.passphrase"));
            }
            if ((string)$ssid->security === 'wpa3' && (string)$ssid->pmf === 'disabled') {
                $messages->appendMessage(new Message(
                    gettext('WPA3 requires protected management frames.'),
                    "$key.pmf"
                ));
            }
            if (strpos((string)$ssid->bands, '6g') !== false && (string)$ssid->security !== 'wpa3') {
                $messages->appendMessage(new Message(
                    gettext('The 6 GHz band only allows WPA3 (SAE): choose WPA3 Personal or remove 6 GHz.'),
                    "$key.bands"
                ));
            }
        }
        $regdb = Regulatory::countries();
        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            $key = $profile->__reference;
            $country = (string)$profile->country;
            if (!empty($regdb) && !isset($regdb[$country])) {
                $messages->appendMessage(new Message(gettext('Select a country from the list.'), "$key.country"));
                continue;
            }
            foreach (['r2' => '2g', 'r5' => '5g', 'r6' => '6g'] as $prefix => $band) {
                $allowed = Regulatory::channels($country, $band);
                $wrong = array_diff(array_filter(explode(',', (string)$profile->{$prefix . '_channels'})), $allowed);
                if (!empty($regdb) && !empty($wrong)) {
                    $messages->appendMessage(new Message(sprintf(
                        gettext('Not allowed in %s: channel %s. Remove it or choose another country.'),
                        $country,
                        implode(', ', $wrong)
                    ), "$key.{$prefix}_channels"));
                }
            }
        }
        foreach ($this->aps->ap->iterateItems() as $ap) {
            if (!$validateFullModel && !$ap->isFieldChanged()) {
                continue;
            }
            if ((string)$ap->ssid_mode === 'selected' && $ap->ssids->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select at least one SSID.'),
                    $ap->__reference . '.ssids'
                ));
            }
        }
        return $messages;
    }
}
