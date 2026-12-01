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


/**
 * IPsec tunnels (VPN > IPsec Tunnels, model PolicyVpn).
 *
 * Decrypted packets of route-based tunnels pass enc0 before they appear on their tunnel interface (ipsec<reqid>,
 * stock sysctl net.enc.in.ipsec_filter_mask = 2); the firewall policies filter them on the tunnel interface, enc0
 * lets them through without state. Outgoing tunnel traffic is filtered on the tunnel interface as well.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_vpn_firewall(\OPNsense\Firewall\Plugin $fw)
{
    if (!class_exists('OPNsense\\PolicyVpn\\Vti')) {
        return;
    }
    /*
     * Dial-up tunnels (policy-based, interface "vpn:<tunnel>"): decrypted client traffic passes enc0 only. The policy
     * anchor admits what the firewall policies allow (with state) and the Local-In anchor what reaches the firewall
     * itself (e.g. DNS); anything else from the client address ranges ends here, before the stateless pass below.
     */
    $pools = [];
    foreach (\OPNsense\PolicyVpn\Dialup::interfaces() as $info) {
        if ($info['enabled']) {
            foreach (array_merge($info['pools']['inet'], $info['pools']['inet6']) as $cidr) {
                $pools[$cidr] = $info['name'];
            }
        }
    }
    foreach ($pools as $cidr => $name) {
        $fw->registerFilterRule(
            1,
            [
                'interface' => 'enc0',
                'direction' => 'in',
                'ipprotocol' => strpos($cidr, ':') !== false ? 'inet6' : 'inet',
                'from' => $cidr,
                'quick' => true,
                'log' => true,
                '#ref' => 'ui/policy_vpn',
                'descr' => sprintf('IPsec dial-up %s: client traffic no policy admitted', $name),
            ],
            ['type' => 'block', 'disablereplyto' => 1]
        );
    }
    if (empty(\OPNsense\PolicyVpn\Vti::devices())) {
        return;
    }
    foreach (['inet', 'inet6'] as $family) {
        $fw->registerFilterRule(
            1,
            [
                'interface' => 'enc0',
                'direction' => 'in',
                'ipprotocol' => $family,
                'statetype' => 'none',
                'quick' => true,
                '#ref' => 'ui/policy_vpn',
                'descr' => 'IPsec tunnels: decrypted traffic is filtered on its tunnel interface',
            ],
            ['type' => 'pass', 'log' => false, 'disablereplyto' => 1]
        );
    }
}

/**
 * IPsec dial-up users: identity rows follow the connected clients (missed down events)
 */
function policy_vpn_cron()
{
    $jobs = [];
    if (class_exists('OPNsense\\PolicyVpn\\Dialup') && !empty(\OPNsense\PolicyVpn\Dialup::tunnels())) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_vpn dialup sync', '*'];
    }
    return $jobs;
}
