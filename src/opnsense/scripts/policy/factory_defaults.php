#!/usr/local/bin/php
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


/*
 * Factory defaults of the product that need a running system (package install step and every boot, see
 * firstboot.sh). Every step only fills in what is not there yet, settings the administrator made stay:
 *
 *   inspection CA   the CA of SSL/SSH inspection ("Boundgate Inspection CA"), created when no inspection CA was
 *                   ever selected or generated (PolicyProxy general.ca empty)
 *   GeoIP           country database of Geo Blocking: loaded from the database the package ships when no
 *                   country data is loaded yet and no other GeoIP source is configured
 *
 * Prints one line per step.
 */

require_once('script/load_phalcon.php');
require_once('config.inc');
require_once('util.inc');

use OPNsense\Core\Config;

const GEOIP_STATS = '/usr/local/share/GeoIP/alias.stats';
const GEOIP_BUNDLED = '/usr/local/share/boundgate/geoip-country-lite.csv.gz';

$failed = 0;

/* inspection CA */
if (class_exists('\OPNsense\PolicyProxy\InspectionCa')) {
    try {
        Config::getInstance()->lock();
        $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
        if ((string)$proxy->general->ca === '') {
            $ca = \OPNsense\PolicyProxy\InspectionCa::create($proxy);
            echo "inspection CA: created \"{$ca['descr']}\" ({$ca['refid']})\n";
        } else {
            echo "inspection CA: set\n";
        }
        Config::getInstance()->unlock();
    } catch (\Throwable $e) {
        Config::getInstance()->unlock();
        echo 'inspection CA: failed: ' . $e->getMessage() . "\n";
        $failed++;
    }
}

/* GeoIP country data */
$stats = is_file(GEOIP_STATS) ? json_decode((string)file_get_contents(GEOIP_STATS), true) : null;
$url = (string)(new \OPNsense\Firewall\Alias())->geoip->url;
if (!empty($stats['address_count'])) {
    echo "GeoIP: loaded ({$stats['address_count']} networks)\n";
} elseif ($url !== '' || !is_file(GEOIP_BUNDLED)) {
    echo "GeoIP: not loaded, " . ($url !== '' ? 'a GeoIP source is configured' : 'no database shipped') . "\n";
} else {
    /* the updater reads its source from the rendered template (default: the shipped database) */
    exec('/usr/local/sbin/configctl template reload OPNsense/Filter 2>&1');
    exec('/usr/local/opnsense/scripts/filter/download_geoip.py 2>&1', $out, $rc);
    $stats = is_file(GEOIP_STATS) ? json_decode((string)file_get_contents(GEOIP_STATS), true) : null;
    if ($rc === 0 && !empty($stats['address_count'])) {
        echo "GeoIP: loaded the shipped database ({$stats['address_count']} networks)\n";
        exec('/usr/local/sbin/configctl filter refresh_aliases 2>&1');
    } else {
        echo 'GeoIP: loading the shipped database failed: ' . implode(' ', $out ?? []) . "\n";
        $failed++;
    }
}

exit($failed > 0 ? 1 : 0);
