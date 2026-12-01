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
 * Last GUI and SSH login per user from the audit log of the last 7 days (stock "authenticated successfully for
 * WebGui|sshd" lines and the sshd "Accepted <method> for" lines). Prints JSON {user: {gui|ssh: {time, from}}}.
 */

$files = glob('/var/log/audit/audit_*.log') ?: [];
rsort($files);
$files = array_slice($files, 0, 7);
$result = [];
if (!empty($files)) {
    /* fixed strings: the BSD grep regex engine needs ~10 s for a day of audit log, -F a few ms (the exact
       patterns are matched below) */
    $cmd = 'grep -h -F -e ' . escapeshellarg('authenticated successfully for WebGui') . ' -e ' .
        escapeshellarg('authenticated successfully for sshd') . ' -e ' . escapeshellarg('Accepted ') . ' ' .
        implode(' ', array_map('escapeshellarg', array_reverse($files)));
    $fp = popen($cmd, 'r');
    while ($fp && ($line = fgets($fp)) !== false) {
        if (!preg_match('/^<\d+>1 (\S+) /', $line, $m)) {
            continue;
        }
        $time = $m[1];
        if (preg_match('/ user (\S+) authenticated successfully for (WebGui|sshd) .* at (\S+)/', $line, $m)) {
            $result[$m[1]][$m[2] === 'WebGui' ? 'gui' : 'ssh'] = ['time' => $time, 'from' => trim($m[3])];
        } elseif (preg_match('/ Accepted [a-z-]+ for (\S+) from (\S+)/', $line, $m)) {
            $result[$m[1]]['ssh'] = ['time' => $time, 'from' => $m[2]];
        }
    }
    if ($fp) {
        pclose($fp);
    }
}
echo json_encode((object)$result) . "\n";
