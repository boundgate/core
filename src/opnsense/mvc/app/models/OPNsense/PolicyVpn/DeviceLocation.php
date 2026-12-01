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

namespace OPNsense\PolicyVpn;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Location of this firewall (reference firewall: device latitude / longitude in the system settings), shown on
 * VPN > VPN Location Map. Mode "auto": the country of the firewall's public address (local IP database).
 */
class DeviceLocation extends BaseModel
{
    const OSM_URL = 'https://tile.openstreetmap.org/{z}/{x}/{y}.png';
    const OSM_ATTRIBUTION = '© OpenStreetMap contributors';

    /**
     * @return array {mode: osm|custom|offline, url, attribution, csp: img-src source of the tile host or ''}
     */
    public function tiles(): array
    {
        $mode = (string)$this->tiles;
        if ($mode === 'custom' && (string)$this->tile_url !== '') {
            $url = (string)$this->tile_url;
            $attribution = (string)$this->tile_attribution;
        } elseif ($mode === 'offline') {
            return ['mode' => 'offline', 'url' => '', 'attribution' => '', 'csp' => ''];
        } else {
            $mode = 'osm';
            $url = self::OSM_URL;
            $attribution = self::OSM_ATTRIBUTION;
        }
        /* img-src source: scheme + host (+ port); a {s} subdomain placeholder becomes a wildcard */
        $csp = '';
        if (preg_match('#^(https://)([A-Za-z0-9.{}-]+)(:[0-9]{1,5})?/#', $url, $m)) {
            $host = preg_replace('/^\{s\}\./', '*.', $m[2]);
            if (preg_match('/^(\*\.)?[A-Za-z0-9.-]+$/', $host)) {
                $csp = $m[1] . $host . ($m[3] ?? '');
            }
        }
        return ['mode' => $mode, 'url' => $url, 'attribution' => $attribution, 'csp' => $csp];
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->mode === 'manual') {
            foreach (['latitude', 'longitude'] as $field) {
                if (trim((string)$this->$field) === '') {
                    $messages->appendMessage(new Message(gettext('Enter the latitude and the longitude.'), $field));
                }
            }
        }
        if ((string)$this->tiles === 'custom') {
            $url = (string)$this->tile_url;
            if ($url === '') {
                $messages->appendMessage(new Message(gettext('Enter the tile server URL.'), 'tile_url'));
            } elseif (strpos($url, '{z}') === false || strpos($url, '{x}') === false || strpos($url, '{y}') === false) {
                $messages->appendMessage(new Message(gettext('The URL needs the placeholders {z}, {x} and {y}.'), 'tile_url'));
            }
            if (trim((string)$this->tile_attribution) === '') {
                $messages->appendMessage(new Message(gettext('Enter the attribution the tile provider requires.'), 'tile_attribution'));
            }
        }
        return $messages;
    }
}
