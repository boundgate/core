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

namespace OPNsense\PolicyOvpn;

use OPNsense\Core\Config;

/**
 * Single sign-on (OIDC) of remote access instances: openvpn-auth-oauth2 (package openvpn-auth-oauth2, built by
 * boundgate/ports/openvpn-auth-oauth2) in plugin mode. Per SSO instance:
 *   - OpenVPN loads the plugin (Apply::extraOptions): plugin listens on 127.0.0.1:<19000 + vpnid> for the daemon
 *   - one daemon (daemon(8), syslog tag openvpn-auth-oauth2) with /var/etc/openvpn-auth-oauth2/<stock>/config.yaml:
 *     the identity provider (issuer, client id, client secret from a 0600 file, scopes, groups claim), the HTTPS
 *     callback listener (sign-in port, the instance's server certificate), the shared plugin password, the user name
 *     from the identity provider as OpenVPN user name, and validate.groups = the instance's user group (the IdP must
 *     put the group's name into the groups claim)
 *   - client specific settings, the policy check and the identity row: client-connect script (scripts/policy_ovpn/
 *     sso_connect.php) and learn-address, like password users (method "sso"); the user's groups on the firewall are
 *     the instance's user group (the identity provider vouched for it), so group overrides / policies of that group
 *     apply
 * Secrets (client secret, plugin password, cookie secret) live only in the 0600 files and the configuration; the API
 * never returns the client secret.
 */
class Sso
{
    const DIR = '/var/etc/openvpn-auth-oauth2';
    const BIN = '/usr/local/sbin/openvpn-auth-oauth2';
    const PLUGIN = '/usr/local/lib/openvpn/plugins/openvpn-auth-oauth2.so';

    /** SSO instances of the last Apply::syncConfig() ([stock, vpnid, node]) */
    public static array $pending = [];

    public static function installed(): bool
    {
        return is_executable(self::BIN) && is_file(self::PLUGIN);
    }

    public static function pluginAddress(string $vpnid): string
    {
        return '127.0.0.1:' . (19000 + (int)$vpnid);
    }

    public static function dir(string $stock): string
    {
        return self::DIR . '/' . $stock;
    }

    private static function pidfile(string $stock): string
    {
        return '/var/run/openvpn-auth-oauth2-' . $stock . '.pid';
    }

    private static function write(string $file, string $content, int $mode = 0600): void
    {
        $tmp = $file . '.tmp';
        file_put_contents($tmp, $content);
        chmod($tmp, $mode);
        rename($tmp, $file);
    }

    private static function secret(string $file, int $len): void
    {
        if (!is_file($file) || strlen(trim((string)file_get_contents($file))) !== $len) {
            self::write($file, substr(bin2hex(random_bytes($len)), 0, $len) . "\n");
        }
    }

    private static function yaml($value): string
    {
        return json_encode((string)$value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /** callback base URL of an instance (server address or first listen interface address) */
    public static function baseUrl($n): string
    {
        $host = trim(explode(',', (string)$n->remote)[0]);
        if ($host === '') {
            $cfg = Config::getInstance()->object();
            foreach (array_filter(explode(',', (string)$n->interfaces)) as $ifkey) {
                $addr = (string)($cfg->interfaces->$ifkey->ipaddr ?? '');
                if (filter_var($addr, FILTER_VALIDATE_IP)) {
                    $host = $addr;
                    break;
                }
            }
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $host = '[' . $host . ']';
        }
        return 'https://' . $host . ':' . (string)$n->sso_port;
    }

    /**
     * write the daemon configurations of the SSO instances, start / restart / stop the daemons
     * @param array $instances [[stock uuid, vpnid, instance node]] of the enabled SSO instances
     */
    public static function sync(array $instances): void
    {
        @mkdir(self::DIR, 0700, true);
        $keep = [];
        foreach ($instances as [$stock, $vpnid, $n]) {
            $keep[$stock] = true;
            $dir = self::dir($stock);
            @mkdir($dir, 0700, true);
            self::secret($dir . '/plugin.pass', 64);
            self::secret($dir . '/http.secret', 32);
            if ((string)$n->sso_client_secret !== '') {
                self::write($dir . '/client.secret', (string)$n->sso_client_secret . "\n");
            }
            /* HTTPS listener: the instance's server certificate and key */
            foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
                if ((string)$cert->refid === (string)$n->server_cert) {
                    $chain = base64_decode((string)$cert->crt);
                    foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
                        if ((string)$ca->refid === (string)$cert->caref) {
                            $chain .= "\n" . base64_decode((string)$ca->crt);
                        }
                    }
                    self::write($dir . '/tls.crt', $chain);
                    self::write($dir . '/tls.key', base64_decode((string)$cert->prv));
                }
            }
            $scopes = array_values(array_filter(array_map('trim', explode(',', (string)$n->sso_scopes))));
            $secretRev = is_file($dir . '/client.secret') ? substr(hash('sha256', 'rev' . file_get_contents($dir . '/client.secret')), 0, 8) : '-';
            $yaml = "# generated by VPN > OpenVPN (instance " . (string)$n->name . "), do not edit; secret rev " . $secretRev . "\n" .
                "log:\n  format: console\n  level: info\n" .
                "http:\n  listen: " . self::yaml(':' . (string)$n->sso_port) . "\n  baseurl: " . self::yaml(self::baseUrl($n)) . "\n" .
                "  secret: " . self::yaml('file://' . $dir . '/http.secret') . "\n  tls: true\n" .
                "  cert: " . self::yaml($dir . '/tls.crt') . "\n  key: " . self::yaml($dir . '/tls.key') . "\n" .
                "openvpn:\n  addr: " . self::yaml('tcp://' . self::pluginAddress($vpnid)) . "\n" .
                "  password: " . self::yaml('file://' . $dir . '/plugin.pass') . "\n  override-username: true\n" .
                "oauth2:\n  issuer: " . self::yaml((string)$n->sso_issuer) . "\n" .
                "  client:\n    id: " . self::yaml((string)$n->sso_client_id) . "\n" .
                "    secret: " . self::yaml('file://' . $dir . '/client.secret') . "\n" .
                "  scopes:\n" . implode('', array_map(fn($s) => '    - ' . self::yaml($s) . "\n", $scopes)) .
                "  groups-claim: " . self::yaml((string)$n->sso_groups_claim) . "\n" .
                "  validate:\n    groups:\n      - " . self::yaml((string)$n->user_group) . "\n";
            $old = is_file($dir . '/config.yaml') ? sha1_file($dir . '/config.yaml') : '';
            self::write($dir . '/config.yaml', $yaml);
            $running = self::running($stock);
            if ($running && $old === sha1($yaml)) {
                continue;
            }
            self::stop($stock);
            if (self::installed()) {
                exec(sprintf('/usr/sbin/daemon -f -S -T openvpn-auth-oauth2 -P %s -R 5 %s --config %s',
                    escapeshellarg(self::pidfile($stock)), escapeshellarg(self::BIN), escapeshellarg($dir . '/config.yaml')));
            }
        }
        /* daemons of instances that are gone or no longer SSO */
        foreach (glob(self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
            $stock = basename($dir);
            if (!isset($keep[$stock])) {
                self::stop($stock);
                exec('/bin/rm -rf ' . escapeshellarg($dir));
            }
        }
    }

    /** daemons of all enabled SSO instances from the configuration (boot) */
    public static function syncFromConfig(): void
    {
        $vpnids = [];
        foreach ((new \OPNsense\OpenVPN\OpenVPN())->Instances->Instance->iterateItems() as $uuid => $inst) {
            $vpnids[$uuid] = (string)$inst->vpnid;
        }
        $list = [];
        foreach ((new PolicyOvpn())->instancesByUuid() as $n) {
            if (!empty((string)$n->enabled) && (string)$n->role === 'server' && (string)$n->type === 'remote_access' &&
                (string)$n->auth_method === 'sso' && isset($vpnids[(string)$n->stock])) {
                $list[] = [(string)$n->stock, $vpnids[(string)$n->stock], $n];
            }
        }
        self::sync($list);
    }

    public static function running(string $stock): bool
    {
        $pid = is_file(self::pidfile($stock)) ? (int)trim((string)file_get_contents(self::pidfile($stock))) : 0;
        return $pid > 0 && posix_kill($pid, 0);
    }

    public static function stop(string $stock): void
    {
        $file = self::pidfile($stock);
        if (is_file($file)) {
            $pid = (int)trim((string)file_get_contents($file));
            if ($pid > 0) {
                posix_kill($pid, SIGTERM);
            }
            @unlink($file);
        }
    }
}
