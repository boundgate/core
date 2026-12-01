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
 * System > Certificates, ACME runs (root, via configd actions_policy_cert.conf):
 *   acme.php issue <uuid>      request / renew now (forced), HTTP-01 redirect only while it runs
 *   acme.php renew_due         scheduled renewals (System > Updates, item "acme")
 *   acme.php gui <uuid>        switch the admin GUI to the issued certificate (restores the old one on failure)
 *   acme.php disarm            remove the HTTP-01 redirect (left over by an aborted run)
 *   acme.php status            state as JSON
 * Output: JSON {status, message}.
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\PolicyCert\Acme;

$mode = $argv[1] ?? '';
$uuid = $argv[2] ?? '';
$valid = preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $uuid) === 1;
openlog('policy_cert', LOG_ODELAY, LOG_USER);

switch ($mode) {
    case 'issue':
        $out = $valid ? Acme::run($uuid, true, 'manual') : ['status' => 'error', 'message' => 'invalid certificate id'];
        break;
    case 'renew_due':
        $out = Acme::renewDue();
        break;
    case 'gui':
        $out = ['status' => 'error', 'message' => 'invalid certificate id'];
        if ($valid && Acme::installed()) {
            $cert = Acme::plugin()->getNodeByReference('certificates.certificate.' . $uuid);
            $out = $cert !== null && (string)$cert->certRefId !== '' ? Acme::switchGui((string)$cert->certRefId)
                : ['status' => 'error', 'message' => 'the certificate was not issued yet'];
            Acme::writeState(function ($st) use ($uuid, $out) {
                $st['gui'] = ['uuid' => $uuid, 'time' => time()] + $out;
                return $st;
            });
        }
        break;
    case 'disarm':
        /* never while a run holds the lock (it removes the redirect itself) */
        $lock = fopen(Acme::LOCK_FILE, 'c');
        if ($lock && flock($lock, LOCK_EX | LOCK_NB)) {
            if (Acme::armed()) {
                Acme::disarm();
            }
            flock($lock, LOCK_UN);
            $out = ['status' => 'ok', 'message' => ''];
        } else {
            $out = ['status' => 'busy', 'message' => 'a request is running'];
        }
        break;
    case 'status':
        $out = Acme::state();
        $out['armed'] = Acme::armed();
        break;
    default:
        $out = ['status' => 'error', 'message' => 'usage: acme.php issue|renew_due|gui|disarm|status [uuid]'];
}
echo json_encode($out, JSON_UNESCAPED_SLASHES) . PHP_EOL;
