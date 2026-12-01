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

namespace OPNsense\PolicyNet;

use OPNsense\Core\Backend;

/**
 * Upstream DNS of the specified servers with several protocols (DNS, DNS over TLS, DNS over HTTPS). The settings
 * are handed to scripts/policy_net/dns_upstream.py, which probes every server / protocol, selects the one in use
 * the way the reference firewall does (failover: per server DNS -> TLS -> HTTPS; least RTT: fastest protocol)
 * and switches the forward of the running Unbound. DNS over HTTPS goes through a private dnscrypt-proxy instance
 * on 127.0.0.1:PROXY_PORT (package dnscrypt-proxy2), Unbound forwards to it in clear text over loopback.
 * @package OPNsense\PolicyNet
 */
class DnsUpstream
{
    public const SETTINGS_FILE = '/var/etc/ospolicy_dns_upstream.json';
    public const PROXY_PORT = 53054;
    public const PROXY_BIN = '/usr/local/sbin/dnscrypt-proxy';
    public const SCRIPT = '/usr/local/opnsense/scripts/policy_net/dns_upstream.py';

    /**
     * @return array [address => hostname] from "address=hostname,..."
     */
    public static function parseNames(string $value): array
    {
        $result = [];
        foreach (array_filter(explode(',', $value)) as $pair) {
            [$addr, $name] = array_pad(explode('=', $pair, 2), 2, '');
            if ($addr !== '' && $name !== '') {
                $result[strtolower($addr)] = strtolower($name);
            }
        }
        return $result;
    }

    /**
     * @return array settings as written for the script
     */
    public static function settings(?NetServices $net = null): array
    {
        $net = $net ?? new NetServices();
        $dns = $net->dns;
        $names = self::parseNames((string)$dns->server_names);
        $servers = [];
        foreach ($dns->servers->getValues() as $addr) {
            $addr = trim($addr);
            if ($addr !== '') {
                $servers[] = ['addr' => $addr, 'name' => $names[strtolower($addr)] ?? ''];
            }
        }
        $protocols = array_values(array_filter(explode(',', (string)$dns->protocols)));
        return [
            'enabled' => (string)$dns->upstream === 'custom' && !empty($servers),
            'servers' => $servers,
            'protocols' => $protocols ?: ['dns'],
            'method' => (string)$dns->select_method ?: 'least_rtt',
            'timeout' => (int)(string)$dns->timeout ?: 5,
            'retry' => (int)(string)$dns->retry ?: 2,
            'proxy_port' => self::PROXY_PORT,
        ];
    }

    /**
     * DNS over HTTPS needs the dnscrypt-proxy binary
     */
    public static function dohAvailable(): bool
    {
        return is_executable(self::PROXY_BIN);
    }

    /**
     * the GUI plugin of the same proxy (independent instance, own config and port)
     */
    public static function proxyPluginInstalled(): bool
    {
        return is_file('/usr/local/opnsense/mvc/app/models/OPNsense/Dnscryptproxy/General.xml');
    }

    /**
     * Write the settings and render the Unbound include and proxy configuration (root, Unbound start hook).
     * @return array script result
     */
    public static function render(?NetServices $net = null): array
    {
        $json = json_encode(self::settings($net), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        if (@file_get_contents(self::SETTINGS_FILE) !== $json) {
            file_put_contents(self::SETTINGS_FILE . '.new', $json);
            chmod(self::SETTINGS_FILE . '.new', 0644);
            rename(self::SETTINGS_FILE . '.new', self::SETTINGS_FILE);
        }
        $out = [];
        exec(escapeshellarg(self::SCRIPT) . ' render 2>&1', $out);
        return json_decode(implode("\n", $out), true) ?? ['status' => 'error', 'error' => implode(' ', $out)];
    }

    /**
     * @return array state of the last check (configd, GUI)
     */
    public static function status(): array
    {
        $data = json_decode((string)(new Backend())->configdRun('policy_net dns_upstream status'), true);
        return is_array($data) ? $data : [];
    }
}
