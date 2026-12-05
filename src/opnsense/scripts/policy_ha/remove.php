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

/* remove.php <hostid>: forget a cluster member (its keys); configd: policy_ha remove <hostid> */
require_once 'config.inc';
require_once 'util.inc';

use OPNsense\PolicyHa\Cluster;
use OPNsense\PolicyHa\Runtime;

$hostid = $argv[1] ?? '';
$file = Cluster::STATE_DIR . '/members.json';
$members = is_file($file) ? (json_decode(file_get_contents($file), true) ?: []) : [];
if (isset($members[$hostid])) {
    $name = $members[$hostid]['hostname'] ?? $hostid;
    unset($members[$hostid]);
    file_put_contents($file . '.tmp', json_encode($members));
    chmod($file . '.tmp', 0600);
    rename($file . '.tmp', $file);
    Runtime::log(sprintf('HA: member %s removed', $name), LOG_WARNING);
    if (is_file(Runtime::CHILD_PID)) {
        mwexecf('/bin/pkill -HUP -F %s', [Runtime::CHILD_PID]);
    }
}
echo "OK\n";
