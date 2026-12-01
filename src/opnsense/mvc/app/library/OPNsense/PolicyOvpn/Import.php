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
 * Import of a VPN provider's client profile (.ovpn) as a "VPN provider (WAN)" client instance (disabled, the user
 * name / password of the account are entered afterwards): remote(s), proto, port, dev, cipher / auth, inline
 * <ca> (trust store authority), <cert> + <key> (trust store certificate), <tls-auth> (+ key-direction) / <tls-crypt>
 * (stock static key). Not supported (reported): external files (ca / cert / key / pkcs12 paths), <tls-crypt-v2>,
 * compression. Imported objects are named after the instance.
 */
class Import
{
    /**
     * @return array ['result' => 'ok', 'uuid' => instance uuid, 'warnings' => [...]] or ['result' => 'failed', 'message']
     */
    public static function profile(string $name, string $text, string $ifkey): array
    {
        if (!preg_match('/^[A-Za-z][A-Za-z0-9_-]{0,15}$/', $name)) {
            return ['result' => 'failed', 'message' => gettext('Enter a name: up to 16 letters, digits, dashes and underscores, starting with a letter.')];
        }
        $blocks = [];
        $text = str_replace("\r", '', $text);
        $text = preg_replace_callback('/^<([a-z0-9-]+)>\n(.*?)\n<\/\1>\s*$/ms', function ($m) use (&$blocks) {
            $blocks[$m[1]] = trim($m[2]) . "\n";
            return '';
        }, $text);
        $warnings = [];
        $remotes = [];
        $opt = ['proto' => 'udp', 'port' => '1194', 'dev' => 'tun', 'auth-user-pass' => false, 'key-direction' => ''];
        $ciphers = [];
        $digest = '';
        foreach (explode("\n", $text) as $line) {
            $line = trim(preg_replace('/\s*[#;].*$/', '', $line));
            if ($line === '') {
                continue;
            }
            $p = preg_split('/\s+/', $line);
            switch (strtolower($p[0])) {
                case 'remote':
                    if (!empty($p[1]) && preg_match('/^[A-Za-z0-9.:_-]+$/', $p[1])) {
                        $host = substr_count($p[1], ':') > 1 ? '[' . $p[1] . ']' : $p[1];
                        $remotes[] = $host . (!empty($p[2]) && ctype_digit($p[2]) ? ':' . $p[2] : '');
                        if (!empty($p[3])) {
                            $opt['proto'] = strtolower($p[3]);
                        }
                    }
                    break;
                case 'proto':
                    $opt['proto'] = strtolower($p[1] ?? 'udp');
                    break;
                case 'port':
                case 'rport':
                    $opt['port'] = ctype_digit($p[1] ?? '') ? $p[1] : $opt['port'];
                    break;
                case 'dev':
                    $opt['dev'] = str_starts_with(strtolower($p[1] ?? 'tun'), 'tap') ? 'tap' : 'tun';
                    break;
                case 'auth-user-pass':
                    $opt['auth-user-pass'] = true;
                    if (!empty($p[1])) {
                        $warnings[] = gettext('The profile names a credentials file: enter the user name and password in the instance.');
                    }
                    break;
                case 'key-direction':
                    $opt['key-direction'] = $p[1] ?? '';
                    break;
                case 'cipher':
                case 'data-ciphers':
                case 'data-ciphers-fallback':
                    $ciphers = array_merge($ciphers, preg_split('/[:,]/', strtoupper($p[1] ?? '')));
                    break;
                case 'auth':
                    $digest = strtoupper($p[1] ?? '');
                    break;
                case 'ca':
                case 'cert':
                case 'key':
                case 'pkcs12':
                case 'tls-auth':
                case 'tls-crypt':
                    if (!empty($p[1]) && $p[1] !== '[inline]') {
                        $warnings[] = sprintf(gettext('"%s" refers to a file: paste the profile with the file contents inline.'), $p[0]);
                    }
                    break;
                case 'tls-crypt-v2':
                case 'comp-lzo':
                case 'compress':
                    $warnings[] = sprintf(gettext('"%s" is not supported and was left out.'), $p[0]);
                    break;
            }
        }
        if (isset($blocks['tls-crypt-v2'])) {
            $warnings[] = gettext('tls-crypt-v2 client keys are not supported and were left out.');
        }
        if (empty($remotes)) {
            return ['result' => 'failed', 'message' => gettext('The profile has no "remote" line.')];
        }
        if (empty($blocks['ca'])) {
            return ['result' => 'failed', 'message' => gettext('The profile has no inline <ca> certificate.')];
        }
        $proto = str_starts_with($opt['proto'], 'tcp') ? 'tcp' : 'udp';

        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        /* certificate authority (first certificate of the block; the rest of a chain is kept in the same entry) */
        $caref = self::newRefid();
        if (openssl_x509_parse($blocks['ca']) === false) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'message' => gettext('The <ca> block is not a certificate.')];
        }
        $ca = $cfg->addChild('ca');
        $ca->addAttribute('uuid', self::uuid());
        $ca->addChild('refid', $caref);
        $ca->addChild('descr', sprintf('%s provider CA (imported)', $name));
        $ca->addChild('crt', base64_encode($blocks['ca']));
        $ca->addChild('serial', '0');
        $certref = '';
        if (!empty($blocks['cert']) && !empty($blocks['key'])) {
            if (openssl_x509_check_private_key($blocks['cert'], $blocks['key']) === false) {
                $warnings[] = gettext('The client certificate and key do not match: left out.');
            } else {
                $certref = self::newRefid();
                $cert = $cfg->addChild('cert');
                $cert->addAttribute('uuid', self::uuid());
                $cert->addChild('refid', $certref);
                $cert->addChild('descr', sprintf('%s provider client certificate (imported)', $name));
                $cert->addChild('caref', $caref);
                $cert->addChild('crt', base64_encode($blocks['cert']));
                $cert->addChild('prv', base64_encode($blocks['key']));
            }
        }
        $ovpn = new OpenVPN();
        $keyUuid = '';
        foreach (['tls-crypt' => 'crypt', 'tls-auth' => 'auth'] as $tag => $mode) {
            if (!empty($blocks[$tag]) && $keyUuid === '') {
                $key = $ovpn->StaticKeys->StaticKey->Add();
                $key->mode = $mode;
                $key->key = $blocks[$tag];
                $key->description = sprintf('%s provider %s key (imported)', $name, $tag);
                $keyUuid = $key->getAttributes()['uuid'];
                if ($mode === 'auth' && $opt['key-direction'] !== '' && $opt['key-direction'] !== '1') {
                    $warnings[] = gettext('The profile uses key-direction other than 1 for tls-auth; the stock client uses 1.');
                }
            }
        }
        $mdl = new PolicyOvpn();
        $n = $mdl->instances->instance->Add();
        $n->enabled = '0';
        $n->name = $name;
        $n->role = 'client';
        $n->type = 'provider';
        $n->device = $opt['dev'];
        $n->protocol = $proto;
        $n->port = $opt['port'];
        $n->remote = implode(',', $remotes);
        $n->interfaces = $ifkey;
        $n->ca = $caref;
        $n->client_cert = $certref;
        $n->tls_key = $keyUuid;
        $n->data_ciphers = implode(',', array_unique(array_filter($ciphers)));
        $n->auth_digest = $digest;
        $n->pull_routes = '0';
        $n->description = 'Imported VPN provider profile';
        $uuid = $n->getAttributes()['uuid'];
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            if (str_contains($msg->getField(), $uuid) && !str_ends_with($msg->getField(), '.username')) {
                $errors[] = $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'message' => implode(' ', array_unique($errors))];
        }
        $ovpn->serializeToConfig(false, true);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        if (!$opt['auth-user-pass'] && $certref === '') {
            $warnings[] = gettext('The profile has neither a client certificate nor user name / password authentication.');
        }
        return ['result' => 'ok', 'uuid' => $uuid, 'warnings' => $warnings];
    }

    private static function newRefid(): string
    {
        return substr(bin2hex(random_bytes(8)), 0, 13);
    }

    private static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }
}
