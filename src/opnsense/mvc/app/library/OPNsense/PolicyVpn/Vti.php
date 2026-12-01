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

namespace OPNsense\PolicyVpn;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Tunnel interfaces of the IPsec tunnels: one FreeBSD if_ipsec device (VTI) "ipsec<reqid>" per tunnel.
 *
 * The stock IPsec plugin creates, configures and destroys VTIs (ipsec_configure_vti()) from
 * OPNsense\IPsec\Swanctl::getVtiDevices(), which asks devices() here (small hook in the stock model). Our devices
 * may have no inner addresses (the reference allows a tunnel interface without IP); the outer endpoints are set
 * here when known and corrected by the updown hook (scripts/policy_vpn/updown.sh) when the SA comes up.
 */
class Vti
{
    /**
     * @return array device => [reqid, local, remote, descr, networks: [[inet, tunnel_local, tunnel_remote, mask]]]
     *               in the format of Swanctl::getVtiDevices(), enabled tunnels only
     */
    public static function devices(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\PolicyVpn\\PolicyVpn')) {
            return $result;
        }
        try {
            $mdl = new PolicyVpn();
        } catch (\Throwable $e) {
            return $result;
        }
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            if (empty((string)$tunnel->enabled) || (string)$tunnel->reqid === '') {
                continue;
            }
            $device = PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid;
            $networks = [];
            foreach ([['tunnel_ip', 'tunnel_remote', 'inet'], ['tunnel_ip6', 'tunnel_remote6', 'inet6']] as [$lf, $rf, $fam]) {
                $local = trim((string)$tunnel->$lf);
                if ($local === '') {
                    continue;
                }
                [$addr, $bits] = array_pad(explode('/', $local, 2), 2, null);
                $remote = explode('/', trim((string)$tunnel->$rf))[0];
                if ($remote === '') {
                    /* no peer address: a host route to the own address, the stock code needs a remote */
                    $remote = $addr;
                }
                $mask = $bits !== null && ctype_digit($bits) ? (int)$bits : null;
                if ($mask === null) {
                    /* reference "Remote IP/Netmask": the mask of the remote IP field, else the smallest common net */
                    $rbits = explode('/', trim((string)$tunnel->$rf))[1] ?? null;
                    $mask = $rbits !== null && ctype_digit($rbits) ? (int)$rbits : (int)Util::smallestCIDR([$addr, $remote], $fam);
                }
                $networks[] = ['inet' => $fam, 'tunnel_local' => $addr, 'tunnel_remote' => $remote, 'mask' => $mask];
            }
            $result[$device] = [
                'reqid' => (string)$tunnel->reqid,
                'local' => self::localAddress($tunnel) ?? '',
                'remote' => self::remoteAddress($tunnel) ?? '',
                'descr' => (string)$tunnel->name,
                'networks' => $networks,
            ];
        }
        return $result;
    }

    /**
     * Tunnel interfaces for other modules (static routes, interface list, pickers).
     * @return array ifkey => [name, uuid, device, parent (ifkey of the outgoing interface), remote (IPv4 remote tunnel
     *               IP or ''), remote6, enabled]
     */
    public static function tunnelInterfaces(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\PolicyVpn\\PolicyVpn')) {
            return $result;
        }
        try {
            $mdl = new PolicyVpn();
        } catch (\Throwable $e) {
            return $result;
        }
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $ifkey = (string)$tunnel->ifkey;
            if ($ifkey === '') {
                continue;
            }
            $result[$ifkey] = [
                'name' => (string)$tunnel->name,
                'uuid' => $uuid,
                'device' => PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid,
                'parent' => (string)$tunnel->interface,
                'remote' => explode('/', trim((string)$tunnel->tunnel_remote))[0],
                'remote6' => explode('/', trim((string)$tunnel->tunnel_remote6))[0],
                'local' => trim((string)$tunnel->tunnel_ip),
                'local6' => trim((string)$tunnel->tunnel_ip6),
                'enabled' => !empty((string)$tunnel->enabled),
            ];
        }
        return $result;
    }

    /**
     * @param object $tunnel tunnel node
     * @return string|null outer local address (specified or the current address of the outgoing interface)
     */
    public static function localAddress($tunnel): ?string
    {
        $family = (string)$tunnel->family;
        if ((string)$tunnel->local_gateway_mode === 'specify' && trim((string)$tunnel->local_gateway) !== '') {
            return trim((string)$tunnel->local_gateway);
        }
        return self::interfaceAddress((string)$tunnel->interface, $family);
    }

    /**
     * @return string|null outer remote address (static, or the DNS name resolved now)
     */
    public static function remoteAddress($tunnel): ?string
    {
        $family = (string)$tunnel->family;
        if ((string)$tunnel->type === 'static') {
            $gw = trim((string)$tunnel->remote_gateway);
            return Util::isIpAddress($gw) ? $gw : null;
        }
        $name = trim((string)$tunnel->remote_fqdn);
        if ($name === '') {
            return null;
        }
        $records = @dns_get_record($name, $family === 'inet6' ? DNS_AAAA : DNS_A) ?: [];
        foreach ($records as $rec) {
            $ip = $rec[$family === 'inet6' ? 'ipv6' : 'ip'] ?? '';
            if (Util::isIpAddress($ip)) {
                return $ip;
            }
        }
        return null;
    }

    /**
     * @param string $ifkey interface identifier
     * @param string $family inet / inet6
     * @return string|null configured static address, else the first (global) address on the device
     */
    public static function interfaceAddress(string $ifkey, string $family): ?string
    {
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->interfaces->$ifkey)) {
            return null;
        }
        $node = $cfg->interfaces->$ifkey;
        $static = $family === 'inet' ? (string)$node->ipaddr : (string)$node->ipaddrv6;
        if ($family === 'inet' ? Util::isIpv4Address($static) : Util::isIpv6Address($static)) {
            return $static;
        }
        $device = (string)$node->if;
        if (!preg_match('/^[a-z0-9_.]+$/i', $device)) {
            return null;
        }
        $out = [];
        exec('/sbin/ifconfig ' . escapeshellarg($device) . ' 2>/dev/null', $out);
        foreach ($out as $line) {
            if ($family === 'inet' && preg_match('/^\s+inet ([0-9.]+) /', $line, $m)) {
                return $m[1];
            }
            if ($family === 'inet6' && preg_match('/^\s+inet6 ([0-9a-f:]+) /i', $line, $m) && !str_starts_with(strtolower($m[1]), 'fe80')) {
                return $m[1];
            }
        }
        return null;
    }
}
