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

namespace OPNsense\Auth;

/**
 * os-policy: firewall users of User & Authentication as an authentication server ("Firewall Users", type
 * policyuser) for stock services that select servers by name (OpenVPN instances, captive portal zones, IPsec).
 * Same check as the web filter sign-in (OPNsense\PolicyUser\Authenticator: local users, remote users, the LDAP /
 * RADIUS servers of the user groups). Never an administrator login: the WebGui / System services refuse users
 * without a stock user record (PolicyAdmin\Access::loginAllowed).
 */
class PolicyUsers extends Base implements IAuthConnector
{
    private array $lastAuthProperties = [];

    public static function getType()
    {
        return 'policyuser';
    }

    public function getDescription()
    {
        return gettext('Firewall users (User & Authentication)');
    }

    public function setProperties($config)
    {
    }

    public function getLastAuthProperties()
    {
        return $this->lastAuthProperties;
    }

    protected function _authenticate($username, $password)
    {
        $this->lastAuthProperties = [];
        if (!class_exists('OPNsense\\PolicyUser\\Authenticator')) {
            return false;
        }
        /* captive portal of an interface (Network > Interfaces, Security mode; stock zone logon): its user access decides */
        if (class_exists('OPNsense\\PolicyPortal\\Portals') && ($zone = \OPNsense\PolicyPortal\Portals::portalZone()) !== null) {
            $result = \OPNsense\PolicyPortal\Portals::authenticate($zone, (string)$username, (string)$password);
            if ($result['ok']) {
                syslog(LOG_NOTICE, sprintf('policyuser: firewall user %s authenticated (captive portal %s, %s%s), groups: %s%s',
                    $username, $result['interface'], $result['method'], $result['server'] !== '' ? ' ' . $result['server'] : '',
                    implode(', ', $result['groups']) ?: 'none',
                    isset($result['matched']) ? '; user access granted by group ' . implode(', ', $result['matched']) : '; user access: allow all'));
                $this->lastAuthProperties = ['policyuser_groups' => $result['groups'], 'policyuser_method' => $result['method'],
                    'policyuser_server' => $result['server'], 'policyuser_interface' => $result['interface'],
                    'class' => implode("\n", $result['groups']), 'Acct-Interim-Interval' => \OPNsense\PolicyPortal\Portals::ACCT_INTERVAL];
            } else {
                syslog(LOG_WARNING, sprintf('policyuser: firewall user %s not authenticated: captive portal %s, %s', $username,
                    $result['interface'], $result['reason']));
            }
            return $result['ok'];
        }
        /* VPN > IPsec Tunnels, dial-up XAuth (PAM service "ipsec", Auth\Services\IPsec): the user group and policies of
           the IKEv1 XAuth tunnels decide (PolicyVpn\Dialup) */
        if (class_exists('OPNsense\\PolicyVpn\\Dialup') && \OPNsense\PolicyVpn\Dialup::$pam) {
            $result = \OPNsense\PolicyVpn\Dialup::xauthAuthenticate((string)$username, (string)$password);
            syslog($result['ok'] ? LOG_NOTICE : LOG_WARNING, $result['ok']
                ? sprintf('IPsec XAuth: user %s accepted (%s)', $username, implode(', ', $result['groups']))
                : sprintf('IPsec XAuth: sign-in of %s refused, %s', $username, $result['reason'] ?? ''));
            return $result['ok'];
        }
        /* VPN > OpenVPN (managed remote access instance): login lockout per client address, user sources, groups,
           client overrides */
        $ovpn = class_exists('OPNsense\\PolicyOvpn\\Session') ? \OPNsense\PolicyOvpn\Session::active() : null;
        $client = $ovpn ? \OPNsense\PolicyOvpn\Session::clientAddress() : '';
        if ($ovpn && ($wait = \OPNsense\PolicyOvpn\Session::blockedFor($client)) > 0) {
            syslog(LOG_WARNING, sprintf('OpenVPN: sign-in of %s from %s refused, address blocked for %d s', $username, $client, $wait));
            return false;
        }
        $result = $ovpn ? \OPNsense\PolicyOvpn\Session::authenticate((string)$username, (string)$password, $ovpn)
            : (new \OPNsense\PolicyUser\Authenticator())->authenticate((string)$username, (string)$password);
        if (!$result['ok'] && $ovpn) {
            syslog(LOG_WARNING, sprintf('OpenVPN: sign-in of %s from %s refused, %s', $username, $client, $result['reason'] ?? ''));
        }
        if ($result['ok'] && $ovpn) {
            $grant = \OPNsense\PolicyOvpn\Session::authorize((string)$username, $result, $ovpn);
            if (!$grant['ok']) {
                syslog(LOG_WARNING, sprintf('OpenVPN: sign-in of %s from %s refused, %s', $username, $client, $grant['reason']));
                \OPNsense\PolicyOvpn\Session::failed($client, (string)$username, $ovpn[1]);
                return false;
            }
            \OPNsense\PolicyOvpn\Session::succeeded($client);
            /* client specific settings (user_pass_verify.php merges them into the client config) */
            $this->lastAuthProperties['ovpn_cso'] = $grant['cso'];
            syslog(LOG_NOTICE, sprintf('OpenVPN: user %s signed in to %s from %s', $username, $grant['instance'], $client));
        } elseif ($ovpn) {
            \OPNsense\PolicyOvpn\Session::failed($client, (string)$username, $ovpn[1]);
        }
        if ($result['ok']) {
            /* user groups for consumers that read them (one per line, like LDAP memberOf / RADIUS class) */
            $this->lastAuthProperties['class'] = implode("\n", $result['groups']);
            $this->lastAuthProperties['policyuser_groups'] = $result['groups'];
        }
        return $result['ok'];
    }

    /**
     * Captive portal (stock AccessController, after "captiveportal allow"): the session and the user groups of this
     * sign-in to the identity store (configd policyportal login, verified against the portal database there).
     */
    public function sessionStarted($zoneid, $sessionId)
    {
        $props = $this->lastAuthProperties;
        if (!isset($props['policyuser_groups'])) {
            return;
        }
        (new \OPNsense\Core\Backend())->configdpRun('policyportal login', [(string)$zoneid, (string)$sessionId,
            implode(',', $props['policyuser_groups']), (string)($props['policyuser_method'] ?? ''),
            (string)($props['policyuser_server'] ?? ''), (string)($props['policyuser_interface'] ?? '')]);
    }

    /* captive portal accounting (background process, process_accounting_messages.php): keep the identity store in step
       with the portal sessions (start, interim refresh, stop = sign-out, timeout, deauthentication); once per run */
    private static $portalSynced = false;

    private static function portalSync()
    {
        if (!self::$portalSynced && is_executable('/usr/local/opnsense/scripts/policy_portal/session.py')) {
            self::$portalSynced = true;
            exec('/usr/local/opnsense/scripts/policy_portal/session.py sync > /dev/null 2>&1');
        }
    }

    public function startAccounting($username, $sessionid)
    {
        self::portalSync();
    }

    public function updateAccounting($username, $sessionid, $session_time, $bytes_in = 0, $bytes_out = 0, $ip_address = null)
    {
        self::portalSync();
    }

    public function stopAccounting($username, $sessionid, $session_time, $bytes_in = 0, $bytes_out = 0, $ip_address = null, $reason = null)
    {
        self::portalSync();
    }
}
