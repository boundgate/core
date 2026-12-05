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
use OPNsense\OpenVPN\OpenVPN;

/**
 * Apply of VPN > OpenVPN (configd "policy_ovpn apply", scripts/policy_ovpn/apply.php). Per instance of PolicyOvpn:
 *   1. one managed stock OpenVPN instance (//OPNsense/OpenVPN/Instances, description = instance name):
 *      - remote access server: authentication through "Firewall Users" (sources, groups, lockout and the pushed
 *        networks / DNS are decided per user at sign-in: PolicyOvpn\Session), username as common name
 *      - site to site server: client certificates of the server's CA required, local networks pushed, remote networks
 *        routed here; the peer (peer common name) and common name overrides become managed stock client specific
 *        overrides (iroute of the networks behind each peer)
 *      - client: remote server(s), client certificate, remote networks routed here
 *      - TUN: tunnel networks; TAP: server-bridge with the firewall address and a client range (or bridged: no pool)
 *   2. its device (ovpns<vpnid> / ovpnc<vpnid>) assigned as interface named after the instance (TAP with an address:
 *      static address on the interface)
 *   3. instances, interfaces and stock overrides that are no longer ours are removed (state file)
 *   4. stock OpenVPN configure, interface registration, interface / filter / route reload when needed
 * Managed stock instances stay visible on the stock pages (To Sort); changes there are overwritten here.
 */
class Apply
{
    const STATE = '/var/db/ospolicy_ovpn/applied.json';

    public static function run(): array
    {
        $old = is_file(self::STATE) ? (json_decode((string)file_get_contents(self::STATE), true) ?: []) : [];
        $state = self::syncConfig($old, $changed);
        /* single sign-on: files the plugins read at start (password) before the instances start; the daemons retry
           until their plugin listens */
        Sso::sync(Sso::$pending);
        self::exec('/usr/local/sbin/configctl openvpn configure');
        $state['sso'] = array_map(fn($i) => $i[0], Sso::$pending);
        if ($changed) {
            self::exec('/usr/local/sbin/configctl interface invoke registration');
            foreach ($state['tap_ifs'] as $ifkey) {
                self::exec('/usr/local/sbin/configctl interface reconfigure ' . escapeshellarg($ifkey));
            }
        }
        if ($changed || ($old['listen'] ?? null) !== $state['listen']) {
            self::exec('/usr/local/sbin/configctl filter reload skip_alias');
            self::exec('/usr/local/sbin/configctl interface routes configure');
        }
        @mkdir(dirname(self::STATE), 0750, true);
        file_put_contents(self::STATE, json_encode($state));
        return ['applied' => true, 'instances' => $state['instances']];
    }

    private static function csv(array $items): string
    {
        return implode(',', array_values(array_unique(array_filter($items))));
    }

    /**
     * @param array $old previous state (stock instance uuids, overwrite uuids, interface keys we manage)
     * @param bool $changed set when the configuration changed
     * @return array new state
     */
    public static function syncConfig(array $old, &$changed = false): array
    {
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        $before = $cfg->asXML();
        $mdl = new PolicyOvpn();
        $ovpn = new OpenVPN();
        $auth = PolicyOvpn::authServerName();
        $keepStock = [];
        $keepOverwrites = [];
        $keepIfs = [];
        $tapIfs = [];
        $listen = [];
        $info = [];
        $wanRoles = [];
        $ssoInstances = [];
        $providerIfs = [];

        foreach ($mdl->instancesByUuid() as $uuid => $n) {
            $server = (string)$n->role === 'server';
            $ra = $server && (string)$n->type === 'remote_access';
            $sso = $ra && (string)$n->auth_method === 'sso';
            $tap = (string)$n->device === 'tap';
            $enabled = !empty((string)$n->enabled);
            $node = (string)$n->stock !== '' ? $ovpn->getNodeByReference('Instances.Instance.' . (string)$n->stock) : null;
            if ($node === null) {
                $node = $ovpn->Instances->Instance->Add();
                $node->vpnid = '';
            }
            $stock = $node->getAttributes()['uuid'];
            $n->stock = $stock;
            $keepStock[] = $stock;

            $local = PolicyOvpn::resolveNetworks((string)$n->networks);
            $remote = PolicyOvpn::resolveNetworks((string)$n->remote_networks);
            $routes = array_merge($remote['inet'], $remote['inet6']);
            $values = [
                'enabled' => $enabled ? '1' : '0',
                'description' => (string)$n->name,
                'role' => $server ? 'server' : 'client',
                'dev_type' => $tap ? 'tap' : 'tun',
                'proto' => (string)$n->protocol,
                'local' => '',
                'verb' => '3',
                'ca' => $server ? '' : (string)$n->ca,
                'tls_key' => $server ? '' : (string)$n->tls_key,
                'data-ciphers' => $server ? (string)$node->{'data-ciphers'} : self::csv(array_intersect(
                    explode(',', (string)$n->data_ciphers), array_keys(self::optionValues($node->{'data-ciphers'})))),
                'auth' => $server ? (string)$node->auth : (isset(self::optionValues($node->auth)[(string)$n->auth_digest]) ? (string)$n->auth_digest : ''),
                'redirect_gateway' => '',
                'push_route' => '',
                'dns_servers' => '',
                'dns_domain' => '',
                'register_dns' => '0',
            ];
            if ($server) {
                $values = array_merge($values, [
                    'port' => (string)$n->port,
                    'topology' => 'subnet',
                    'cert' => (string)$n->server_cert,
                    'server' => $tap ? '' : (string)$n->pool4,
                    'server_ipv6' => $tap ? '' : (string)$n->pool6,
                    'bridge_gateway' => $tap ? (string)$n->tap_address : '',
                    'bridge_pool' => $tap ? (string)$n->tap_pool : '',
                    'remote_cert_tls' => $ra ? '0' : '1',
                    'push_inactive' => (int)(string)$n->idle_timeout > 0 ? (string)$n->idle_timeout : '',
                    'remote' => '',
                    'username' => '',
                    'password' => '',
                ]);
                $flags = array_values(array_filter(explode(',', (string)$node->various_flags),
                    fn($f) => $f !== '' && !in_array($f, ['duplicate-cn', 'route-nopull'], true)));
                if ($ra) {
                    if (empty((string)$n->one_session)) {
                        $flags[] = 'duplicate-cn';
                    }
                    if ($sso && $enabled) {
                        $ssoInstances[] = [$stock, (string)$node->vpnid, $n];
                    }
                    $values = array_merge($values, [
                        'verify_client_cert' => !empty((string)$n->require_client_cert) ? 'require' : 'none',
                        /* single sign-on: the plugin authenticates (Apply::extraOptions), no password script */
                        'authmode' => $sso ? '' : $auth,
                        'username_as_common_name' => $sso ? '0' : '1',
                        'auth-gen-token' => (string)$n->auth_timeout,
                        'route' => '',
                    ]);
                } else {
                    /* site to site: peers with certificates; networks behind peers are routed here */
                    foreach ($mdl->overrides->override->iterateItems() as $oid => $o) {
                        $srv = array_filter(explode(',', (string)$o->servers));
                        if ((string)$o->target_type === 'cn' && !empty((string)$o->enabled) && (empty($srv) || in_array($uuid, $srv, true))) {
                            $r = PolicyOvpn::resolveNetworks((string)$o->remote_networks);
                            $routes = array_merge($routes, $r['inet'], $r['inet6']);
                        }
                    }
                    $values = array_merge($values, [
                        'verify_client_cert' => 'require',
                        'authmode' => '',
                        'username_as_common_name' => '0',
                        'auth-gen-token' => '',
                        'push_route' => self::csv(array_merge($local['inet'], $local['inet6'])),
                        'route' => self::csv($routes),
                        'push_inactive' => '',
                    ]);
                }
                $values['various_flags'] = implode(',', $flags);
                if ($enabled) {
                    foreach (array_filter(explode(',', (string)$n->interfaces)) as $ifkey) {
                        $listen[] = [$ifkey, (string)$n->protocol, (string)$n->port];
                    }
                }
            } else {
                $remotes = [];
                foreach (array_filter(array_map('trim', preg_split('/[,\n]+/', (string)$n->remote))) as $r) {
                    /* host, host:port, IPv6, [IPv6]:port -> host:port / [IPv6]:port (stock remote host field) */
                    if (preg_match('/^\[[0-9a-fA-F:]+\]:\d+$/', $r) || (substr_count($r, ':') === 1 && preg_match('/:\d+$/', $r))) {
                        $remotes[] = $r;
                    } elseif (substr_count($r, ':') > 1) {
                        $remotes[] = '[' . trim($r, '[]') . ']:' . (string)$n->port;
                    } else {
                        $remotes[] = $r . ':' . (string)$n->port;
                    }
                }
                $values = array_merge($values, [
                    'port' => '',
                    'remote' => implode(',', $remotes),
                    'cert' => (string)$n->client_cert,
                    'remote_cert_tls' => '1',
                    'authmode' => '',
                    'verify_client_cert' => 'require',
                    'server' => '',
                    'server_ipv6' => '',
                    'bridge_gateway' => '',
                    'bridge_pool' => '',
                    'route' => self::csv($routes),
                    'push_inactive' => '',
                    'username_as_common_name' => '0',
                    'auth-gen-token' => '',
                    'username' => (string)$n->username,
                    'password' => (string)$n->password,
                    /* providers: nothing they push changes the routing table: pull-filter (extraOptions), not
                       route-nopull, so the tunnel's gateway address (route-gateway) still arrives for the gateway */
                    'various_flags' => '',
                ]);
                if ((string)$n->type === 'provider') {
                    $providerIfs[] = true;
                }
            }
            foreach ($values as $field => $value) {
                if ((string)$node->$field !== $value) {
                    $node->$field = $value;
                }
            }

            /* site to site server: the peer as managed stock client specific override */
            $overwriteDefs = [];
            if ($server && !$ra && trim((string)$n->peer_cn) !== '') {
                /* the server pushes its local networks itself (push_route) */
                $overwriteDefs[] = [$n, 'overwrite', trim((string)$n->peer_cn), $remote, ['inet' => [], 'inet6' => []], ''];
            }
            if ($server && !$ra) {
                foreach ($mdl->overrides->override->iterateItems() as $oid => $o) {
                    $srv = array_filter(explode(',', (string)$o->servers));
                    if ((string)$o->target_type === 'cn' && (empty($srv) || in_array($uuid, $srv, true))) {
                        $extra = PolicyOvpn::resolveNetworks((string)$o->networks);
                        $overwriteDefs[] = [$o, 'stock', (string)$o->target, PolicyOvpn::resolveNetworks((string)$o->remote_networks), $extra,
                            (string)$o->address4 !== '' && (string)$n->pool4 !== '' ? (string)$o->address4 . '/' . explode('/', (string)$n->pool4)[1] : '',
                            !empty((string)$o->enabled), !empty((string)$o->block)];
                    }
                }
            }
            foreach ($overwriteDefs as $def) {
                [$owner, $field, $cn, $rnets, $lnets, $fixed] = $def;
                $ovEnabled = $def[6] ?? true;
                $ovBlock = $def[7] ?? false;
                $ow = (string)$owner->$field !== '' ? $ovpn->getNodeByReference('Overwrites.Overwrite.' . (string)$owner->$field) : null;
                if ($ow === null) {
                    $ow = $ovpn->Overwrites->Overwrite->Add();
                }
                $owUuid = $ow->getAttributes()['uuid'];
                $owner->$field = $owUuid;
                $keepOverwrites[] = $owUuid;
                $set = [
                    'enabled' => $ovEnabled ? '1' : '0',
                    'servers' => $stock,
                    'common_name' => $cn,
                    'block' => $ovBlock ? '1' : '0',
                    'remote_networks' => self::csv(array_merge($rnets['inet'], $rnets['inet6'])),
                    'local_networks' => self::csv(array_merge($lnets['inet'], $lnets['inet6'])),
                    'tunnel_network' => $fixed,
                    'description' => sprintf('VPN > OpenVPN: %s', (string)$n->name),
                ];
                foreach ($set as $f => $v) {
                    if ((string)$ow->$f !== $v) {
                        $ow->$f = $v;
                    }
                }
            }
            if (!($server && !$ra && trim((string)$n->peer_cn) !== '')) {
                $n->overwrite = '';
            }

            /* interface assignment */
            $device = 'ovpn' . ($server ? 's' : 'c') . (string)$node->vpnid;
            $ifkey = (string)$n->ifkey;
            if ($ifkey === '' || !isset($cfg->interfaces->$ifkey) || (string)$cfg->interfaces->$ifkey->if !== $device) {
                $ifkey = '';
                foreach ($cfg->interfaces->children() as $key => $ifnode) {
                    if ((string)$ifnode->if === $device) {
                        $ifkey = $key;
                        break;
                    }
                }
            }
            if ($ifkey === '') {
                for ($i = 1; isset($cfg->interfaces->{'opt' . $i}); $i++) {
                }
                $ifkey = 'opt' . $i;
                $ifnode = $cfg->interfaces->addChild($ifkey);
                $ifnode->addChild('if', $device);
            }
            $ifnode = $cfg->interfaces->$ifkey;
            /* stock-safe description (letters, digits, "_"); our pages show the instance name */
            $ifnode->descr = self::ifDescr((string)$n->name);
            if ($enabled) {
                $ifnode->enable = '1';
            } else {
                unset($ifnode->enable);
            }
            if ($tap && $server && (string)$n->tap_address !== '') {
                [$ip, $bits] = explode('/', (string)$n->tap_address);
                $ifnode->ipaddr = $ip;
                $ifnode->subnet = $bits;
                $tapIfs[] = $ifkey;
            } elseif ($tap && isset($ifnode->ipaddr) && (string)$ifnode->ipaddr !== 'dhcp') {
                unset($ifnode->ipaddr, $ifnode->subnet);
            }
            $n->ifkey = $ifkey;
            $keepIfs[] = $ifkey;
            if (!$server && (string)$n->type === 'provider') {
                $wanRoles[] = $ifkey;
            }
            $info[] = ['name' => (string)$n->name, 'stock' => $stock, 'ifkey' => $ifkey, 'device' => $device];
        }

        /* overrides that lost their site to site server, and objects we no longer manage */
        foreach ($mdl->overrides->override->iterateItems() as $oid => $o) {
            if ((string)$o->stock !== '' && !in_array((string)$o->stock, $keepOverwrites, true)) {
                $o->stock = '';
            }
        }
        foreach ($old['stock'] ?? [] as $stock) {
            if (!in_array($stock, $keepStock, true)) {
                $ovpn->Instances->Instance->del($stock);
            }
        }
        foreach ($old['overwrites'] ?? [] as $ow) {
            if (!in_array($ow, $keepOverwrites, true)) {
                $ovpn->Overwrites->Overwrite->del($ow);
            }
        }
        foreach ($old['ifs'] ?? [] as $ifkey) {
            if (!in_array($ifkey, $keepIfs, true) && isset($cfg->interfaces->$ifkey) &&
                str_starts_with((string)$cfg->interfaces->$ifkey->if, 'ovpn')) {
                unset($cfg->interfaces->$ifkey);
            }
        }

        /* VPN provider interfaces carry the WAN role (Network > Interfaces; device detection off, WAN in pickers) */
        if (!empty($wanRoles) && class_exists('OPNsense\\PolicyNet\\InterfaceMeta')) {
            $meta = new \OPNsense\PolicyNet\InterfaceMeta();
            foreach ($wanRoles as $ifkey) {
                $found = null;
                foreach ($meta->interface->iterateItems() as $item) {
                    if ((string)$item->ifkey === $ifkey) {
                        $found = $item;
                    }
                }
                if ($found === null) {
                    $found = $meta->interface->Add();
                    $found->ifkey = $ifkey;
                }
                if ((string)$found->role !== 'wan') {
                    $found->role = 'wan';
                }
            }
            $meta->serializeToConfig(false, true);
        }
        $ovpn->serializeToConfig(false, true);
        $mdl->serializeToConfig(false, true);
        $changed = Config::getInstance()->object()->asXML() !== $before;
        if ($changed) {
            Config::getInstance()->save();
        } else {
            Config::getInstance()->unlock();
        }
        Sso::$pending = $ssoInstances;
        return ['stock' => $keepStock, 'overwrites' => $keepOverwrites, 'ifs' => $keepIfs, 'tap_ifs' => $tapIfs,
            'listen' => $listen, 'instances' => $info, 'time' => time()];
    }

    /*
     * tls_groups setting => OpenVPN tls-groups (OpenSSL 3.5 syntax): hybrid ML-KEM groups first, the classical ones as
     * fallback; "/" separates preference tuples, "*" sends a key share for the group (a client offers X25519MLKEM768
     * and X25519 at once, so a classical server needs no extra round trip)
     */
    const TLS_GROUPS = [
        'hybrid' => '*X25519MLKEM768:SecP256r1MLKEM768/*X25519:secp256r1:secp384r1',
        'classical' => 'X25519:secp256r1:secp384r1',
    ];

    /**
     * Extra options of a managed stock instance, called by the stock OpenVPN::generateInstanceConfig() before the
     * configuration file is written. VPN provider clients (routes not accepted): pull-filter drops pushed routes,
     * redirect-gateway, DNS options and block-outside-dns, keeps ifconfig / route-gateway (the gateway address of the
     * interface's <NAME>_VPNV4 gateway).
     * @param string $stockUuid stock instance uuid
     * @param array $options options as generated by the stock code
     * @return array options
     */
    public static function extraOptions(string $stockUuid, array $options): array
    {
        $found = (new PolicyOvpn())->byStock($stockUuid);
        if ($found === null) {
            return $options;
        }
        $n = $found[1];
        /* control channel key exchange (TLS 1.3 groups, OpenSSL 3.5 names); never written into client profiles:
           an OpenSSL < 3.5 client fails on the hybrid names */
        $options['tls-groups'] = self::TLS_GROUPS[(string)$n->tls_groups] ?? self::TLS_GROUPS['hybrid'];
        if ((string)$n->role === 'server' && (string)$n->type === 'remote_access' && (string)$n->auth_method === 'sso') {
            $vpnid = (string)($options['dev'] ?? '');
            $vpnid = preg_replace('/^ovpns/', '', $vpnid);
            $dir = Sso::dir($stockUuid);
            $options['plugin'] = sprintf('%s "tcp://%s" "%s"', Sso::PLUGIN, Sso::pluginAddress($vpnid), $dir . '/plugin.pass');
            $options['auth-user-pass-optional'] = null;
            /* policy check, client specific settings and the sign-in record (scripts/policy_ovpn/sso_connect.php) */
            $options['client-connect'] = sprintf('"/usr/local/opnsense/scripts/policy_ovpn/sso_connect.php \'%s\'"', $stockUuid);
            $options['learn-address'] = sprintf('"/usr/local/opnsense/scripts/openvpn/ovpn_event.py \'%s\'"', $vpnid);
            /* the plugin needs the session id of OpenVPN's auth tokens; external-auth: renewals go to the plugin */
            $options['auth-gen-token'] = sprintf('%d 0 external-auth', max(60, (int)(string)$n->auth_timeout));
            /* the plugin is a Go library: its threads do not survive OpenVPN's daemon fork, so the instance runs in
               the foreground under daemon(8) (stock ovpn_service_control.php) and logs to syslog itself */
            if (isset($options['daemon'])) {
                $options['syslog'] = $options['daemon'];
                unset($options['daemon']);
            }
        }
        if ((string)$n->role === 'client' && (string)$n->type === 'provider' && empty((string)$n->pull_routes)) {
            $options['pull-filter'] = ['ignore "redirect-gateway"', 'ignore "route "', 'ignore "route-ipv6"',
                'ignore "dhcp-option"', 'ignore "block-outside-dns"', 'ignore "dns "'];
        }
        return $options;
    }

    /** interface description the stock pages accept: letters, digits and "_" (at most 32) */
    public static function ifDescr(string $name): string
    {
        return substr(preg_replace('/[^A-Za-z0-9_]/', '_', $name), 0, 32);
    }

    /** option keys of a stock option field (option groups flattened) */
    private static function optionValues($field): array
    {
        $result = [];
        foreach ($field->getNodeData() as $key => $item) {
            if (isset($item['value'])) {
                $result[$key] = true;
            } elseif (is_array($item)) {
                foreach ($item as $k => $sub) {
                    $result[$k] = true;
                }
            }
        }
        return $result;
    }

    private static function exec(string $cmd): void
    {
        $out = [];
        $rc = 0;
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            syslog(LOG_WARNING, sprintf('policy_ovpn apply: "%s" failed (%d): %s', $cmd, $rc, implode(' ', $out)));
        }
    }
}
