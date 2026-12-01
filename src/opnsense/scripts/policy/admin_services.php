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
 */

/*
 * Built-in dynamic services ADMIN-HTTPS / ADMIN-SSH (ports follow System: Settings: Administration):
 *   admin_services.php --status          ports, dynamic services, stale Local-In policies (JSON)
 *   admin_services.php --dry-run         Local-In policies that would be converted (JSON), nothing saved
 *   admin_services.php --convert         convert them and save; the change is pending until the Local-In
 *                                        apply (rollback timer) activates it
 * Run by the package install after the model migrations (MS1_0_1 seeds the services).
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\Policy\AdminPorts;
use OPNsense\Policy\LocalIn;

$mode = $argv[1] ?? '--status';
$result = ['ports' => AdminPorts::current(), 'services' => AdminPorts::serviceUuids()];

if ($mode == '--status') {
    $result['mismatches'] = AdminPorts::mismatches();
} elseif ($mode == '--dry-run' || $mode == '--convert') {
    if ($mode == '--convert') {
        Config::getInstance()->lock();
    }
    $mdl = new LocalIn();
    /* policies pinned to a former GUI / SSH port are converted too, when their purpose is administrative */
    $result['converted'] = AdminPorts::convertLocalIn($mdl, null, array_column(AdminPorts::mismatches($mdl), 'uuid'));
    if ($mode == '--convert' && !empty($result['converted'])) {
        $messages = $mdl->performValidation();
        if ($messages->count() > 0) {
            $result['errors'] = [];
            foreach ($messages as $msg) {
                $result['errors'][] = $msg->getField() . ': ' . $msg->getMessage();
            }
            Config::getInstance()->unlock();
            echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
            exit(1);
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save(['description' => 'Local-In admin services follow the management ports']);
        syslog(LOG_NOTICE, 'ospolicy: Local-In policies converted to ADMIN-* services: ' .
            implode(', ', array_column($result['converted'], 'sequence')));
    }
    if ($mode == '--convert') {
        Config::getInstance()->unlock();
    }
} else {
    fwrite(STDERR, "usage: admin_services.php --status|--dry-run|--convert\n");
    exit(2);
}
echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
