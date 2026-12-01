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
 * Write the configuration of the proxy-based inspection engines (see \OPNsense\PolicyProxy\ProxyConfig),
 * prepare directories, the placeholder certificate and the certificate cache.
 * Prints json: {proxy, av, changed: [squid|icap|clamd|ca], warnings, listeners}
 */

require_once('script/load_phalcon.php');

use OPNsense\PolicyProxy\PolicyProxy;
use OPNsense\PolicyProxy\ProxyConfig;

const OWNERS = [
    ProxyConfig::ETC => ['root', 'wheel', 0755],
    ProxyConfig::ETC . '/ca' => ['root', 'squid', 0750],
    ProxyConfig::RUN => ['root', 'wheel', 0755],
    ProxyConfig::RUN . '/icap' => ['c_icap', 'c_icap', 0755],
    ProxyConfig::RUN . '/clamd' => ['c_icap', 'c_icap', 0755],
    ProxyConfig::LOG => ['squid', 'proxy', 0755],
    ProxyConfig::LOG . '/icap' => ['c_icap', 'c_icap', 0755],
    ProxyConfig::LOG . '/clamd' => ['c_icap', 'clamav', 0775],
    ProxyConfig::DB => ['root', 'wheel', 0755],
    /* tokens, grants and quotas of Warning / Authenticate (urlcheck.py user helper, portal.py), see ospx_state.py */
    ProxyConfig::STATE => ['squid', 'squid', 0750],
];

foreach (OWNERS as $dir => [$user, $group, $mode]) {
    if (!is_dir($dir)) {
        @mkdir($dir, $mode, true);
    }
    @chmod($dir, $mode);
    @chown($dir, $user);
    @chgrp($dir, $group);
}

$mdl = new PolicyProxy();
$result = ProxyConfig::render($mdl);
$changed = [];
$kinds = [
    'squid.conf' => 'squid', 'profiles.json' => 'profiles', 'settings.json' => 'settings',
    'c-icap.conf' => 'icap', 'clamd.conf' => 'clamd', 'freshclam.conf' => 'clamd', 'portal.json' => 'portal',
];

foreach ($result['files'] as $path => [$content, $mode, $owner]) {
    $current = @file_get_contents($path);
    if ($current !== $content) {
        $tmp = $path . '.tmp';
        file_put_contents($tmp, $content);
        rename($tmp, $path);
        $changed[] = $kinds[basename($path)] ?? 'ca';
    }
    @chmod($path, $mode);
    [$user, $group] = explode(':', $owner);
    @chown($path, $user);
    @chgrp($path, $group);
}

/* error pages: the stock templates plus the block, warning, login and quota pages (deny_info only takes names from error_directory) */
$errors = ProxyConfig::ETC . '/errors';
@mkdir($errors, 0755);
$pages = array_merge(
    glob('/usr/local/etc/squid/errors/templates/*'),
    array_map(fn($name) => ProxyConfig::SCRIPTS . '/pages/' . $name, ProxyConfig::PAGES)
);
foreach ($pages as $src) {
    $dst = $errors . '/' . basename($src);
    if (is_file($src) && @file_get_contents($dst) !== file_get_contents($src)) {
        copy($src, $dst);
        @chmod($dst, 0644);
        $changed[] = 'squid';
    }
}

/* CA files no longer referenced */
foreach (glob(ProxyConfig::ETC . '/ca/*.pem') as $file) {
    $name = basename($file);
    if ($name !== ProxyConfig::PLACEHOLDER . '.pem' && !isset($result['files'][$file])) {
        @unlink($file);
        $changed[] = 'ca';
    }
}

/* self-signed placeholder for https ports that never decrypt (certificate inspection) */
$placeholder = ProxyConfig::ETC . '/ca/' . ProxyConfig::PLACEHOLDER . '.pem';
if (!is_file($placeholder)) {
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => 'Policy Inspection (no decryption)'], $key, ['digest_alg' => 'sha256']);
    $crt = openssl_csr_sign($csr, null, $key, 3650, ['digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX));
    openssl_x509_export($crt, $crt_pem);
    openssl_pkey_export($key, $key_pem);
    file_put_contents($placeholder, $crt_pem . $key_pem);
    chmod($placeholder, 0640);
    chgrp($placeholder, 'squid');
    $changed[] = 'ca';
}

/* generated host certificates are signed by the CAs in use, drop the cache when they change */
$ssl_db = ProxyConfig::DB . '/ssl_db';
$stamp_file = ProxyConfig::DB . '/ssl_db.cas';
$stamp = '';
foreach (glob(ProxyConfig::ETC . '/ca/*.pem') as $file) {
    $stamp .= basename($file) . ':' . md5_file($file) . "\n";
}
if (@file_get_contents($stamp_file) !== $stamp && is_dir($ssl_db)) {
    exec('/bin/rm -rf ' . escapeshellarg($ssl_db));
    $changed[] = 'ca';
}
if (!is_dir($ssl_db)) {
    exec('/usr/local/libexec/squid/security_file_certgen -c -s ' . escapeshellarg($ssl_db) . ' -M 16MB 2>&1');
    exec('/usr/sbin/chown -R squid:squid ' . escapeshellarg($ssl_db));
}
file_put_contents($stamp_file, $stamp);

/* log rotation (squid reopens its logs on SIGUSR1 = 30 with logfile_rotate 0) */
$newsyslog = "# generated by Security Profiles (proxy-based inspection)\n" .
    "/var/log/ospolicy_proxy/access.log squid:proxy 644 7 20480 * JC /var/run/ospolicy_proxy/squid.pid 30\n" .
    "/var/log/ospolicy_proxy/cache.log squid:proxy 644 3 2048 * JC /var/run/ospolicy_proxy/squid.pid 30\n" .
    "/var/log/ospolicy_proxy/ipshop.log squid:proxy 644 7 10240 * JCN\n" .
    "/var/log/ospolicy_proxy/icap/server.log c_icap:c_icap 644 3 2048 * JCN\n" .
    "/var/log/ospolicy_proxy/icap/access.log c_icap:c_icap 644 3 10240 * JCN\n" .
    "/var/log/ospolicy_proxy/clamd/clamd.log c_icap:clamav 644 3 2048 * JCN\n" .
    "/var/log/ospolicy_proxy/clamd/freshclam.log clamav:clamav 664 3 1024 * JCN\n";
if (@file_get_contents('/etc/newsyslog.conf.d/ospolicy_proxy.conf') !== $newsyslog) {
    @file_put_contents('/etc/newsyslog.conf.d/ospolicy_proxy.conf', $newsyslog);
}

echo json_encode([
    'proxy' => $result['proxy'],
    'av' => $result['av'],
    'changed' => array_values(array_unique($changed)),
    'warnings' => $result['warnings'],
    'listeners' => count($result['listeners']),
]) . "\n";
