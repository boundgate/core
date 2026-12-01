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
 * Apply of the IPsec tunnels (configd "policy_vpn apply", scripts/policy_vpn/apply.php):
 *   1. reqid per tunnel (1000 upward, stable), tunnel interface assignment (optN, description = tunnel name,
 *      enabled with the tunnel, "dynamic gateway policy" so routes to it need no gateway address); the IPsec
 *      service is switched on while tunnels exist
 *   2. strongSwan configuration (SwanctlConfig) and the certificates it uses
 *   3. gateway hints of the tunnel interfaces (remote tunnel IP as router, read by the stock gateway list)
 *   4. stock IPsec reconfigure (creates / removes the VTIs, loads the configuration), changed tunnels are reset
 *   5. filter and routes when tunnel interfaces came or went
 */
class Apply
{
    const STATE = '/var/db/ospolicy/vpn-applied.json';

    /**
     * @return array ['applied' => bool, 'error' => string]
     */
    public static function run(): array
    {
        $cfgChanged = self::syncConfig($ifsChanged);
        $mdl = new PolicyVpn();
        $rendered = SwanctlConfig::render($mdl);
        self::writeCerts($rendered['certs']);
        $old = is_file(self::STATE) ? (json_decode((string)file_get_contents(self::STATE), true) ?: []) : [];
        $oldConns = $old['conns'] ?? [];
        $dir = dirname(SwanctlConfig::FILE);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (empty($rendered['conns'])) {
            @unlink(SwanctlConfig::FILE);
        } else {
            $tmp = SwanctlConfig::FILE . '.tmp';
            file_put_contents($tmp, $rendered['text']);
            chmod($tmp, 0600);
            rename($tmp, SwanctlConfig::FILE);
        }
        self::writeRouters($mdl);
        /* read by the stock reload below (strongswan.conf includes strongswan.opnsense.d, swanctl --reload-settings) */
        self::writeSettings($mdl);

        /* tunnels that changed or went: reset before the new configuration is loaded */
        $running = is_file('/var/run/charon.pid');
        $reset = [];
        foreach ($oldConns as $name => $hash) {
            if (($rendered['conns'][$name] ?? null) !== $hash) {
                $reset[] = $name;
                if ($running) {
                    self::exec('/usr/local/sbin/swanctl --terminate --ike ' . escapeshellarg($name) . ' --timeout 3 --force');
                }
            }
        }
        self::exec('/usr/local/sbin/pluginctl -c ipsec');
        /* enc0 is registered as interface by the stock IPsec plugin (interface registration): needed by the filter
           rule letting decrypted tunnel traffic through enc0 (policy_vpn.inc) */
        $cfg = Config::getInstance()->object();
        if (!empty($rendered['conns']) && !isset($cfg->interfaces->enc0)) {
            self::exec('/usr/local/sbin/pluginctl -i');
            Config::getInstance()->forceReload();
            $ifsChanged = true;
        }
        $addresses = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            $addresses[(string)$tunnel->ifkey] = [(string)$tunnel->enabled, (string)$tunnel->tunnel_ip, (string)$tunnel->tunnel_remote,
                (string)$tunnel->tunnel_ip6, (string)$tunnel->tunnel_remote6];
        }
        if ($ifsChanged || $cfgChanged || ($old['addresses'] ?? null) !== $addresses) {
            self::exec('/usr/local/sbin/configctl filter reload skip_alias');
            self::exec('/usr/local/sbin/configctl interface routes configure');
        }
        @mkdir(dirname(self::STATE), 0750, true);
        file_put_contents(self::STATE, json_encode(['conns' => $rendered['conns'], 'addresses' => $addresses, 'time' => time()]));
        return ['applied' => true, 'reset' => $reset];
    }

    /**
     * Credentials only (EAP users of dial-up tunnels after a password, user or group change): the configuration file
     * is written again and strongSwan reloads its secrets; connections and connected clients are not touched.
     * @return array ['applied' => bool]
     */
    public static function credentials(): array
    {
        $mdl = new PolicyVpn();
        $rendered = SwanctlConfig::render($mdl);
        if (empty($rendered['conns']) || !is_file(SwanctlConfig::FILE)) {
            return ['applied' => true];
        }
        $tmp = SwanctlConfig::FILE . '.tmp';
        @unlink($tmp);
        touch($tmp);
        chmod($tmp, 0600);
        file_put_contents($tmp, $rendered['text']);
        rename($tmp, SwanctlConfig::FILE);
        if (is_file('/var/run/charon.pid')) {
            self::exec('/usr/local/sbin/swanctl --load-creds --clear --noprompt');
        }
        return ['applied' => true];
    }

    /**
     * reqids, interface assignments and the IPsec service switch, saved in one configuration write
     * @param bool $ifsChanged set to true when an interface was added or removed
     * @return bool configuration changed
     */
    public static function syncConfig(&$ifsChanged = false): bool
    {
        $ifsChanged = false;
        Config::getInstance()->lock();
        $mdl = new PolicyVpn();
        $cfg = Config::getInstance()->object();
        $before = $cfg->asXML();

        /* reqids */
        $used = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->reqid !== '') {
                $used[(int)(string)$tunnel->reqid] = true;
            }
        }
        /* reqids of stock VTIs / connections are not ours to take */
        foreach ($cfg->xpath('//OPNsense/Swanctl/VTIs/VTI/reqid | //OPNsense/Swanctl/children/child/reqid') ?: [] as $node) {
            $used[(int)(string)$node] = true;
        }
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->type === 'dialup') {
                /* dial-up tunnels are policy-based (enc0, interface "vpn:<name>"): no tunnel interface */
                $tunnel->reqid = '';
                $tunnel->ifkey = '';
                continue;
            }
            if ((string)$tunnel->reqid === '') {
                $id = PolicyVpn::REQID_FIRST;
                while (isset($used[$id])) {
                    $id++;
                }
                $used[$id] = true;
                $tunnel->reqid = (string)$id;
            }
        }

        /* interface assignments */
        $managed = array_values(array_filter(explode(',', (string)$mdl->general->managed_ifs)));
        $keep = [];
        $dialups = 0;
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->type === 'dialup') {
                $dialups++;
                continue;
            }
            $device = PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid;
            $ifkey = (string)$tunnel->ifkey;
            if ($ifkey === '' || !isset($cfg->interfaces->$ifkey) || (string)$cfg->interfaces->$ifkey->if !== $device) {
                $ifkey = '';
                foreach ($cfg->interfaces->children() as $key => $node) {
                    if ((string)$node->if === $device) {
                        $ifkey = $key;
                        break;
                    }
                }
            }
            if ($ifkey === '') {
                for ($i = 1; isset($cfg->interfaces->{'opt' . $i}); $i++) {
                }
                $ifkey = 'opt' . $i;
                $node = $cfg->interfaces->addChild($ifkey);
                $node->addChild('if', $device);
                $ifsChanged = true;
            }
            $node = $cfg->interfaces->$ifkey;
            /* stock interface descriptions allow letters, digits and "_" only; the GUI shows the tunnel name */
            $node->descr = substr(preg_replace('/[^A-Za-z0-9_]/', '_', (string)$tunnel->name), 0, 32);
            $node->enable = !empty((string)$tunnel->enabled) ? '1' : '';
            if (empty((string)$tunnel->enabled)) {
                unset($node->enable);
            }
            $node->gateway_interface = '1';
            $tunnel->ifkey = $ifkey;
            $keep[$ifkey] = true;
        }
        foreach ($managed as $ifkey) {
            if (!isset($keep[$ifkey]) && isset($cfg->interfaces->$ifkey) &&
                str_starts_with((string)$cfg->interfaces->$ifkey->if, PolicyVpn::DEVICE_PREFIX)) {
                unset($cfg->interfaces->$ifkey);
                $ifsChanged = true;
            }
        }
        $mdl->general->managed_ifs = implode(',', array_keys($keep));

        /* the IPsec service runs while tunnels exist (and stays when stock connections need it) */
        $have = count($keep) > 0 || $dialups > 0;
        $stockEnabled = !empty((string)($cfg->ipsec->enable ?? ''));
        if ($have && !$stockEnabled) {
            if (!isset($cfg->ipsec)) {
                $cfg->addChild('ipsec');
            }
            $cfg->ipsec->enable = '1';
            $mdl->general->ipsec_enabled_by_us = '1';
        } elseif (!$have && $stockEnabled && !empty((string)$mdl->general->ipsec_enabled_by_us)) {
            $stockConns = false;
            foreach ($cfg->xpath('//OPNsense/Swanctl/Connections/Connection/enabled') ?: [] as $en) {
                $stockConns = $stockConns || (string)$en === '1';
            }
            if (!$stockConns) {
                unset($cfg->ipsec->enable);
            }
            $mdl->general->ipsec_enabled_by_us = '0';
        }
        $mdl->serializeToConfig(false, true);
        $changed = Config::getInstance()->object()->asXML() !== $before;
        if ($changed) {
            Config::getInstance()->save();
        } else {
            Config::getInstance()->unlock();
        }
        return $changed;
    }

    /**
     * certificate + key of the tunnels using signature authentication (x509/ and private/, 0600)
     */
    private static function writeCerts(array $refids): void
    {
        $cfg = Config::getInstance()->object();
        $wanted = [];
        foreach ($refids as $refid) {
            foreach ($cfg->cert ?? [] as $cert) {
                if ((string)$cert->refid !== $refid || !preg_match('/^[0-9a-zA-Z]+$/', $refid)) {
                    continue;
                }
                $crt = '/usr/local/etc/swanctl/x509/' . SwanctlConfig::CERT_PREFIX . $refid . '.crt';
                $key = '/usr/local/etc/swanctl/private/' . SwanctlConfig::CERT_PREFIX . $refid . '.key';
                foreach ([[$crt, (string)$cert->crt], [$key, (string)$cert->prv]] as [$file, $data]) {
                    @touch($file);
                    @chmod($file, 0600);
                    file_put_contents($file, base64_decode($data));
                    $wanted[] = $file;
                }
            }
        }
        foreach (array_merge(glob('/usr/local/etc/swanctl/x509/' . SwanctlConfig::CERT_PREFIX . '*') ?: [],
            glob('/usr/local/etc/swanctl/private/' . SwanctlConfig::CERT_PREFIX . '*') ?: []) as $file) {
            if (!in_array($file, $wanted, true)) {
                @unlink($file);
            }
        }
    }

    /**
     * remote tunnel IP = router of the tunnel interface (stock dynamic gateway "<NAME>_TUNNELV4/6")
     */
    private static function writeRouters(PolicyVpn $mdl): void
    {
        $seen = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->reqid === '') {
                continue;
            }
            $device = PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid;
            foreach (['' => 'tunnel_remote', 'v6' => 'tunnel_remote6'] as $suffix => $field) {
                $file = "/tmp/{$device}_router{$suffix}";
                $addr = explode('/', trim((string)$tunnel->$field))[0];
                $seen[$file] = true;
                if (Util::isIpAddress($addr) && !empty((string)$tunnel->enabled)) {
                    file_put_contents($file, $addr . "\n");
                } else {
                    @unlink($file);
                }
            }
        }
        foreach (glob('/tmp/' . PolicyVpn::DEVICE_PREFIX . '[0-9]*_router*') ?: [] as $file) {
            if (!isset($seen[$file]) && preg_match('#/tmp/ipsec([0-9]+)_router#', $file, $m) && (int)$m[1] >= PolicyVpn::REQID_FIRST) {
                @unlink($file);
            }
        }
    }

    /**
     * Global charon settings the tunnels need, in the stock include directory of strongswan.conf
     * (SwanctlConfig::SETTINGS, removed when nothing is needed):
     *   - IKEv1 aggressive mode with a pre-shared key: strongSwan refuses it as responder unless
     *     charon.i_dont_care_about_security_and_use_aggressive_mode_psk is set
     *   - dead peer detection: strongSwan IKEv2 declares a peer dead when its retransmissions of the DPD
     *     request run out (stock: 5 retries with exponential backoff, about 165 s). The reference declares it dead
     *     after retry count x retry interval. The retransmission timers are global, so they are derived from the
     *     IKEv2 tunnel with DPD that asks for the fastest detection: timeout = its retry interval (2 to 60 s),
     *     base 1 (no backoff), tries = retry count - 1, i.e. dead after count x interval of no answer. Not written
     *     when the stock IPsec advanced settings set any retransmission value (the administrator's choice wins).
     *     The values apply to IKE SAs negotiated after the change.
     */
    private static function writeSettings(PolicyVpn $mdl): void
    {
        $settings = SwanctlConfig::globalSettings($mdl);
        $cfg = Config::getInstance()->object();
        $stock = $cfg->OPNsense->IPsec->charon ?? null;
        if ($stock !== null) {
            foreach (['retransmit_tries', 'retransmit_timeout', 'retransmit_base'] as $f) {
                if (trim((string)($stock->$f ?? '')) !== '') {
                    unset($settings['retransmit_tries'], $settings['retransmit_timeout'], $settings['retransmit_base']);
                    break;
                }
            }
        }
        $file = SwanctlConfig::SETTINGS;
        if (empty($settings)) {
            @unlink($file);
            return;
        }
        /* may hold RADIUS secrets (eap-radius of dial-up tunnels): readable by root only */
        $text = "# Generated by the IPsec tunnels page (VPN > IPsec Tunnels). Do not edit.\n" . SwanctlConfig::format(['charon' => $settings]);
        if (!is_dir(dirname($file))) {
            @mkdir(dirname($file), 0755, true);
        }
        if (!is_file($file) || file_get_contents($file) !== $text) {
            @unlink($file . '.tmp');
            touch($file . '.tmp');
            chmod($file . '.tmp', 0600);
            file_put_contents($file . '.tmp', $text);
            rename($file . '.tmp', $file);
        }
        @chmod($file, 0600);
    }

    private static function exec(string $cmd): void
    {
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            syslog(LOG_NOTICE, 'policy_vpn: ' . $cmd . ' exited with ' . $rc . ': ' . implode(' ', array_slice($out, -3)));
        }
    }
}
