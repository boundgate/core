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
 * IPsec tunnels apply (configd "policy_vpn apply"): JSON {applied, reset}, see library PolicyVpn\Apply.
 * "apply.php creds" (configd "policy_vpn creds"): only the credentials again (EAP users after a password or user
 * change), connected clients stay.
 */

require_once('script/load_phalcon.php');

$fp = fopen('/tmp/ospolicy_vpn.lock', 'c');
flock($fp, LOCK_EX);
try {
    echo json_encode(($argv[1] ?? '') === 'creds' ? \OPNsense\PolicyVpn\Apply::credentials() : \OPNsense\PolicyVpn\Apply::run()) . "\n";
} catch (\Throwable $e) {
    echo json_encode(['applied' => false, 'error' => $e->getMessage()]) . "\n";
}
flock($fp, LOCK_UN);
