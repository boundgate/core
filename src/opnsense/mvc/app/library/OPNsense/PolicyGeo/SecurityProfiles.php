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

use OPNsense\PolicySecurity\SecurityProfilesProvider;

/**
 * Provider for the Security Profiles framework (module PolicySecurity): Geo Blocking profiles (type "geoip")
 * and the "geoip" component (the GeoIP country database of the firewall aliases).
 * @package OPNsense\PolicyGeo
 */
class SecurityProfiles implements SecurityProfilesProvider
{
    const STATS = '/usr/local/share/GeoIP/alias.stats';

    /**
     * {@inheritdoc}
     */
    public function profiles($type)
    {
        $rows = [];
        if ($type === 'geoip') {
            foreach ((new PolicyGeo())->profiles->profile->iterateItems() as $uuid => $node) {
                $rows[] = [
                    'uuid' => $uuid,
                    'name' => (string)$node->name,
                    'description' => (string)$node->description,
                    'enabled' => (string)$node->enabled,
                ];
            }
            usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        }
        return $rows;
    }

    /**
     * {@inheritdoc}
     */
    public function status()
    {
        $stats = is_file(self::STATS) ? json_decode((string)file_get_contents(self::STATS), true) : null;
        $available = !empty($stats['address_count']);
        return ['geoip' => [
            'available' => $available,
            'reason' => $available ? '' : gettext('No GeoIP database is loaded: set a GeoIP source under System > Firmware & Updates > Update Settings.'),
            'install' => '',
        ]];
    }
}
