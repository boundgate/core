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
 * Configuration from the primary (configd: policy_ha receive). The cluster account's dispatcher stored it in
 * /var/db/policyha/incoming/config.xml: first line "BGHA1 <sender host> <core version> <sha256 of the XML>", then the
 * primary's config.xml. Checks, keeps this member's own sections (Cluster::LOCAL_SECTIONS), saves it as a revision
 * and reloads every service in the background (a secondary carries no traffic in active-passive).
 * Prints JSON {"result": "ok" | "error", "message": ...}
 */
require_once 'config.inc';
require_once 'util.inc';

use OPNsense\PolicyHa\Cluster;
use OPNsense\PolicyHa\Runtime;

function reply($ok, $msg)
{
    file_put_contents(Cluster::STATE_DIR . '/receive_status.json', json_encode(['result' => $ok ? 'ok' : 'error',
        'message' => $msg, 'time' => time()]));
    if (!$ok) {
        Runtime::log('HA: configuration from the primary refused: ' . $msg, LOG_ERR);
    }
    echo json_encode(['result' => $ok ? 'ok' : 'error', 'message' => $msg]) . "\n";
    exit($ok ? 0 : 1);
}

$file = Cluster::STATE_DIR . '/incoming/config.xml';
$lock = fopen(Cluster::RUN_DIR . '/receive.lock', 'c');
flock($lock, LOCK_EX);
$raw = @file_get_contents($file);
@unlink($file);
if ($raw === false || ($nl = strpos($raw, "\n")) === false) {
    reply(false, 'nothing received');
}
$head = explode(' ', trim(substr($raw, 0, $nl)));
$xml = substr($raw, $nl + 1);
if (count($head) !== 4 || $head[0] !== 'BGHA1') {
    reply(false, 'unknown format');
}
[, $sender, $version, $sum] = $head;
if (!hash_equals($sum, hash('sha256', $xml))) {
    reply(false, 'checksum mismatch');
}
$ours = trim(shell_exec('/usr/local/sbin/opnsense-version -v core 2>/dev/null') ?? '');
if ($version !== $ours) {
    reply(false, sprintf('version %s of %s differs from ours (%s): synchronisation paused', $version, $sender, $ours));
}
if (Runtime::role() === 'primary') {
    reply(false, sprintf('%s sent a configuration but this unit is the primary', $sender));
}
$doc = new DOMDocument();
if (!@$doc->loadXML($xml) || $doc->documentElement->nodeName !== 'opnsense') {
    reply(false, 'not a configuration');
}
/* keep this member's own sections */
$local = new DOMDocument();
$local->load('/conf/config.xml');
$xpIn = new DOMXPath($doc);
$xpLocal = new DOMXPath($local);
/* this unit's reserved management interface (own address and gateway) is not shared either */
$sections = Cluster::LOCAL_SECTIONS;
$mgmt = Cluster::settings()['mgmt_interface'];
if ($mgmt !== '' && preg_match('/^[a-z0-9_]+$/', $mgmt)) {
    $sections[] = 'interfaces/' . $mgmt;
}
foreach ($sections as $path) {
    $mine = $xpLocal->query('/opnsense/' . $path)->item(0);
    $theirs = $xpIn->query('/opnsense/' . $path)->item(0);
    if ($theirs !== null) {
        $theirs->parentNode->removeChild($theirs);
    }
    if ($mine !== null) {
        $parts = explode('/', $path);
        array_pop($parts);
        $parent = $doc->documentElement;
        foreach ($parts as $part) {
            $next = $xpIn->query($part, $parent)->item(0);
            if ($next === null) {
                $next = $parent->appendChild($doc->createElement($part));
            }
            $parent = $next;
        }
        $parent->appendChild($doc->importNode($mine, true));
    }
}
$tmp = tempnam('/tmp', 'policyha');
$doc->save($tmp);
$cfg = \OPNsense\Core\Config::getInstance();
if (!$cfg->restoreBackup($tmp)) {
    @unlink($tmp);
    reply(false, 'configuration could not be loaded');
}
@unlink($tmp);
/* the config syshook must not push it back (only the primary pushes, this flag is extra safety) */
touch(Cluster::RUN_DIR . '/received');
$cfg->save(['description' => sprintf('High Availability: configuration from %s', $sender)]);
file_put_contents(Cluster::STATE_DIR . '/received.sha256', $sum);
if (!is_file(Cluster::STATE_DIR . '/joined')) {
    touch(Cluster::STATE_DIR . '/joined');
    Runtime::log(sprintf('HA: joined the cluster, configuration of %s taken over', $sender), LOG_WARNING);
}
Runtime::demote('fresh', 0);
Runtime::log(sprintf('HA: configuration from %s applied', $sender), LOG_NOTICE);
/* the lock must not be inherited by the services the reload starts (PHP opens files without close-on-exec) */
flock($lock, LOCK_UN);
fclose($lock);
/* configd actions can not call configd: reload directly, in the background */
/* rc.reload_all does not run the dhcp / dns plugin hooks (Kea, dnsmasq): run them after it */
mwexecfb('/bin/sh -c %s', ['/usr/local/etc/rc.reload_all; /usr/local/sbin/pluginctl -c dhcp; /usr/local/sbin/pluginctl -c dns']);
reply(true, 'applied');
