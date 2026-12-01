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
 * client-connect of single sign-on instances (VPN > OpenVPN, PolicyOvpn\Sso; set by PolicyOvpn\Apply::extraOptions):
 * the identity provider already signed the user in (openvpn-auth-oauth2 plugin, user name from the provider,
 * validate.groups = the instance's user group). Here: policy check, client overrides and the instance's networks /
 * DNS (written to the dynamic client config file of OpenVPN), the sign-in record for the identity store (method sso).
 *   sso_connect.php <stock instance uuid> [<dynamic config file>]
 * Exit 1 refuses the connection.
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once('plugins.inc.d/openvpn.inc');
require_once('script/load_phalcon.php');

openlog('openvpn', LOG_ODELAY, LOG_AUTH);
$stock = $argv[1] ?? '';
$file = $argv[2] ?? (getenv('config_file') ?: '');
$found = (new \OPNsense\PolicyOvpn\PolicyOvpn())->byStock($stock);
if ($found === null || (string)$found[1]->auth_method !== 'sso') {
    exit(0);
}
[$uuid, $n] = $found;
$user = (string)(getenv('username') ?: getenv('common_name'));
if ($user === '' || $user === 'UNDEF') {
    syslog(LOG_WARNING, sprintf('OpenVPN %s: single sign-on connection without user name refused', (string)$n->name));
    exit(1);
}
$issuer = parse_url((string)$n->sso_issuer, PHP_URL_HOST) ?: 'SSO';
$grant = \OPNsense\PolicyOvpn\Session::authorize($user, ['user' => $user, 'groups' => [(string)$n->user_group],
    'method' => 'sso', 'server' => $issuer], $found);
if (!$grant['ok']) {
    syslog(LOG_WARNING, 'OpenVPN: single sign-on connection refused, ' . $grant['reason']);
    exit(1);
}
$server = (new \OPNsense\OpenVPN\OpenVPN())->getInstanceById($stock);
if ($server !== null && $file !== '') {
    openvpn_csc_conf_write(array_merge($grant['cso'], ['common_name' => $user]), $server, $file);
}
syslog(LOG_NOTICE, sprintf('OpenVPN: user %s signed in to %s by single sign-on (%s)', $user, (string)$n->name, $issuer));
exit(0);
