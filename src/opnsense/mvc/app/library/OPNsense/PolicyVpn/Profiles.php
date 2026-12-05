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
 * Client profiles of dial-up tunnels for the clients built into the operating systems:
 *   windows      PowerShell script (Add-VpnConnection, IKEv2; gateway certificate + EAP-MSCHAPv2, or machine
 *                certificate when the tunnel has no EAP; IPsec parameters and split tunnel routes of the tunnel)
 *   apple        .mobileconfig, IKEv2 (pre-shared key or certificate, EAP)
 *   apple_ikev1  .mobileconfig, IKEv1 "Cisco IPSec" (group pre-shared key + XAuth)
 * Unsigned, and never with the pre-shared key: it is entered on the device (placeholder in the Apple profile).
 */
class Profiles
{
    /* Windows names: IKE cipher, ESP cipher, ESP integrity (AuthenticationTransformConstants) */
    const WIN_IKE_CIPHER = ['aes128' => 'AES128', 'aes192' => 'AES192', 'aes256' => 'AES256', '3des' => 'DES3', 'des' => 'DES',
        'aes128gcm' => 'GCMAES128', 'aes256gcm' => 'GCMAES256'];
    const WIN_IKE_INTEGRITY = ['md5' => 'MD5', 'sha1' => 'SHA1', 'sha256' => 'SHA256', 'sha384' => 'SHA384',
        'prfsha256' => 'SHA256', 'prfsha384' => 'SHA384', 'prfsha1' => 'SHA1'];
    const WIN_ESP_CIPHER = ['aes128' => 'AES128', 'aes192' => 'AES192', 'aes256' => 'AES256', 'aes128gcm' => 'GCMAES128', 'aes256gcm' => 'GCMAES256'];
    const WIN_ESP_INTEGRITY = ['sha1' => 'SHA196', 'sha256' => 'SHA256128'];
    const WIN_DH = [2 => 'Group2', 14 => 'Group14', 19 => 'ECP256', 20 => 'ECP384'];
    const WIN_PFS = [2 => 'PFS2', 14 => 'PFS2048', 19 => 'ECP256', 20 => 'ECP384'];
    /* Apple names */
    const APPLE_CIPHER = ['des' => 'DES', '3des' => '3DES', 'aes128' => 'AES-128', 'aes256' => 'AES-256', 'aes128gcm' => 'AES-128-GCM',
        'aes256gcm' => 'AES-256-GCM', 'chacha20poly1305' => 'ChaCha20Poly1305'];
    const APPLE_INTEGRITY = ['sha1' => 'SHA1-96', 'sha256' => 'SHA2-256', 'sha384' => 'SHA2-384', 'sha512' => 'SHA2-512',
        'prfsha1' => 'SHA1-96', 'prfsha256' => 'SHA2-256', 'prfsha384' => 'SHA2-384', 'prfsha512' => 'SHA2-512'];
    const APPLE_DH = [1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 31];

    /**
     * @return array ['name', 'type', 'content'] or ['error' => text]
     */
    public static function build(PolicyVpn $mdl, string $uuid, string $kind, string $server): array
    {
        $tunnel = $mdl->getNodeByReference('tunnels.tunnel.' . $uuid);
        if ($tunnel === null || (string)$tunnel->type !== 'dialup') {
            return ['error' => gettext('Not a dial-up tunnel.')];
        }
        $server = $server !== '' ? $server : self::serverAddress($tunnel);
        if ($server === '') {
            return ['error' => gettext('Enter the name or address the clients connect to.')];
        }
        $sels = $mdl->selectorsOf($uuid);
        $sel = reset($sels);
        $file = preg_replace('/[^A-Za-z0-9_-]/', '_', (string)$tunnel->name);
        /* the operating systems' built-in clients have no ML-KEM: a required post-quantum key exchange locks them out */
        if ((string)$tunnel->ike_version === '2' && (Algorithms::pq((string)$tunnel->pq_ke)[1] ||
            ($sel !== false && !empty((string)$sel->pfs) && Algorithms::pq((string)$sel->pq_ke)[1]))) {
            return ['error' => gettext('The built-in clients of Windows and Apple devices have no post-quantum key exchange: set the tunnel\'s post-quantum key exchange to "classical fallback" for them.')];
        }
        switch ($kind) {
            case 'windows':
                return self::windows($tunnel, $sel, $server, $file);
            case 'apple':
            case 'apple_ikev1':
                return self::apple($tunnel, $sel, $server, $file, $kind === 'apple_ikev1');
        }
        return ['error' => gettext('Unknown profile type.')];
    }

    /**
     * Name the clients dial: the first DNS name of the gateway certificate, else the local ID when it is a name or an
     * address, else the outgoing interface's address
     */
    public static function serverAddress($tunnel): string
    {
        if ((string)$tunnel->auth_method === 'signature') {
            $names = self::certNames((string)$tunnel->certificate);
            if (!empty($names)) {
                return $names[0];
            }
        }
        $id = trim((string)$tunnel->local_id);
        if ($id !== '' && (Util::isIpAddress($id) || preg_match('/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/', $id))) {
            return $id;
        }
        return (string)(Vti::localAddress($tunnel) ?? '');
    }

    /**
     * @return array DNS names of a certificate of the trust store (SAN, else CN)
     */
    public static function certNames(string $refid): array
    {
        foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
            if ((string)$cert->refid !== $refid) {
                continue;
            }
            $info = @openssl_x509_parse(base64_decode((string)$cert->crt));
            $names = [];
            foreach (explode(',', (string)($info['extensions']['subjectAltName'] ?? '')) as $alt) {
                $alt = trim($alt);
                if (str_starts_with($alt, 'DNS:')) {
                    $names[] = substr($alt, 4);
                }
            }
            if (empty($names) && !empty($info['subject']['CN'])) {
                $names[] = (string)$info['subject']['CN'];
            }
            return $names;
        }
        return [];
    }

    /**
     * first phase 1 / phase 2 proposal and DH group the client supports
     * @return array [ike cipher, ike integrity, dh, esp cipher, esp integrity, pfs group|null] in our token names
     */
    private static function pick($tunnel, $sel, array $ikeCiphers, array $ikeInteg, array $espCiphers, array $espInteg, array $dh, array $pfs): ?array
    {
        $ike = null;
        foreach (Algorithms::tokens((string)$tunnel->proposals) as $tok) {
            [$c, $i] = array_pad(explode('-', $tok, 2), 2, '');
            if (isset($ikeCiphers[$c]) && isset($ikeInteg[$i])) {
                $ike = [$c, $i];
                break;
            }
        }
        $group = null;
        foreach (Algorithms::tokens((string)$tunnel->dh_groups) as $g) {
            if (in_array((int)$g, $dh, true)) {
                $group = (int)$g;
                break;
            }
        }
        $esp = null;
        foreach (Algorithms::tokens((string)$sel->proposals) as $tok) {
            [$c, $i] = array_pad(explode('-', $tok, 2), 2, '');
            $aead = in_array($c, Algorithms::AEAD, true);
            if (isset($espCiphers[$c]) && ($aead || isset($espInteg[$i]))) {
                $esp = [$c, $aead ? '' : $i];
                break;
            }
        }
        $pfsGroup = null;
        if (!empty((string)$sel->pfs)) {
            foreach (Algorithms::tokens((string)$sel->dh_groups) as $g) {
                if (in_array((int)$g, $pfs, true)) {
                    $pfsGroup = (int)$g;
                    break;
                }
            }
            if ($pfsGroup === null) {
                return null;
            }
        }
        return $ike === null || $group === null || $esp === null ? null : [$ike[0], $ike[1], $group, $esp[0], $esp[1], $pfsGroup];
    }

    private static function windows($tunnel, $sel, string $server, string $file): array
    {
        if ((string)$tunnel->ike_version !== '2') {
            return ['error' => gettext('The Windows client uses IKEv2: this tunnel uses IKE version 1.')];
        }
        $eap = !empty((string)$tunnel->eap);
        if ((string)$tunnel->auth_method !== 'signature') {
            return ['error' => gettext('The Windows client needs a gateway certificate (authentication method Signature): Windows can not combine a pre-shared key with EAP.')];
        }
        $p = self::pick($tunnel, $sel, self::WIN_IKE_CIPHER, self::WIN_IKE_INTEGRITY, self::WIN_ESP_CIPHER, self::WIN_ESP_INTEGRITY,
            array_keys(self::WIN_DH), array_keys(self::WIN_PFS));
        $name = 'IPsec ' . (string)$tunnel->name;
        $q = fn($v) => "'" . str_replace("'", "''", $v) . "'";
        $lines = [
            '# IPsec remote access "' . (string)$tunnel->name . '" for the Windows built-in VPN client (IKEv2).',
            '# Generated by the firewall. Run in PowerShell as the user who connects (add -AllUserConnection as administrator).',
            '# The gateway certificate must be issued for ' . $server . ' and its CA trusted (Local Computer > Trusted Root',
            '# Certification Authorities).' . ($eap ? ' Users sign in with user name and password (EAP-MSCHAPv2).' : ''),
            '$Name = ' . $q($name),
            '$Server = ' . $q($server),
            'Add-VpnConnection -Name $Name -ServerAddress $Server -TunnelType Ikev2 -EncryptionLevel Required `',
            '  -AuthenticationMethod ' . ($eap ? 'Eap -RememberCredential' : 'MachineCertificate') .
                (!empty((string)$tunnel->split_tunnel) ? ' -SplitTunneling' : '') . ' -Force -PassThru',
        ];
        if ($p === null) {
            $lines[] = '# None of the tunnel\'s phase 1 / phase 2 proposals and Diffie-Hellman groups is offered by Windows';
            $lines[] = '# (AES / AES-GCM with SHA1 / SHA256 / SHA384, DH 2, 14, 19, 20): add one to the tunnel.';
        } else {
            [$ic, $ii, $dh, $ec, $ei, $pfs] = $p;
            $aead = in_array($ec, Algorithms::AEAD, true);
            $lines[] = 'Set-VpnConnectionIPsecConfiguration -ConnectionName $Name `';
            $lines[] = '  -EncryptionMethod ' . self::WIN_IKE_CIPHER[$ic] . ' -IntegrityCheckMethod ' . self::WIN_IKE_INTEGRITY[$ii] .
                ' -DHGroup ' . self::WIN_DH[$dh] . ' `';
            $lines[] = '  -CipherTransformConstants ' . self::WIN_ESP_CIPHER[$ec] . ' -AuthenticationTransformConstants ' .
                ($aead ? self::WIN_ESP_CIPHER[$ec] : self::WIN_ESP_INTEGRITY[$ei]) . ' -PfsGroup ' .
                ($pfs !== null ? self::WIN_PFS[$pfs] : 'None') . ' -Force';
        }
        if (!empty((string)$tunnel->split_tunnel)) {
            $nets = Dialup::splitNetworks($tunnel)['cidrs'];
            /* never the gateway itself: IKE / ESP to it must not enter the tunnel */
            $serverHost = Util::isIpAddress($server) ? inet_ntop(inet_pton($server)) : null;
            $routes = array_merge($nets['inet'], $nets['inet6']);
            if ((string)$tunnel->dns_mode === 'firewall') {
                foreach (array_merge(...array_values(Dialup::dnsServers($tunnel))) as $dns) {
                    $routes[] = $dns . (str_contains($dns, ':') ? '/128' : '/32');
                }
            }
            foreach (array_values(array_unique($routes)) as $cidr) {
                if ($serverHost !== null && Util::isIPInCIDR($serverHost, $cidr)) {
                    $lines[] = '# ' . $cidr . ' left out: it contains the gateway address ' . $server;
                    continue;
                }
                $lines[] = 'Add-VpnConnectionRoute -ConnectionName $Name -DestinationPrefix ' . $cidr;
            }
        }
        $lines[] = '# Connect: rasdial "' . $name . '" (asks for user name and password) or the network menu.';
        return ['name' => $file . '-windows.ps1', 'type' => 'text/plain', 'content' => implode("\r\n", $lines) . "\r\n"];
    }

    private static function apple($tunnel, $sel, string $server, string $file, bool $ikev1): array
    {
        $esc = fn($v) => htmlspecialchars((string)$v, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $uuid = fn() => strtoupper(sprintf('%04x%04x-%04x-4%03x-%04x-%04x%04x%04x', random_int(0, 0xffff), random_int(0, 0xffff),
            random_int(0, 0xffff), random_int(0, 0xfff), random_int(0x8000, 0xbfff), random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff)));
        $psk = (string)$tunnel->auth_method === 'psk';
        $name = 'IPsec ' . (string)$tunnel->name;
        $dict = '';
        if ($ikev1) {
            if ((string)$tunnel->ike_version !== '1' || !$psk || (string)$tunnel->xauth === 'disable') {
                return ['error' => gettext('The IKEv1 profile ("Cisco IPSec") needs a tunnel with IKE version 1, a pre-shared key and XAuth.')];
            }
            /* group name = the accepted peer ID (strongSwan "keyid:<group>" matches the KeyID Apple sends) */
            $group = preg_replace('/^keyid:/i', '', trim((string)$tunnel->peer_id));
            $dict = "\t\t\t<key>IPSec</key>\n\t\t\t<dict>\n" .
                "\t\t\t\t<key>AuthenticationMethod</key><string>SharedSecret</string>\n" .
                ($group !== '' ? "\t\t\t\t<key>LocalIdentifier</key><string>" . $esc($group) . "</string>\n\t\t\t\t<key>LocalIdentifierType</key><string>KeyID</string>\n" : '') .
                "\t\t\t\t<key>RemoteAddress</key><string>" . $esc($server) . "</string>\n" .
                "\t\t\t\t<!-- enter the pre-shared key of the tunnel here (never part of a download) -->\n" .
                "\t\t\t\t<key>SharedSecret</key><string>ENTER-THE-PRE-SHARED-KEY</string>\n" .
                "\t\t\t\t<key>XAuthEnabled</key><integer>1</integer>\n" .
                "\t\t\t\t<key>PromptForVPNPIN</key><false/>\n" .
                "\t\t\t</dict>\n";
            $type = 'IPSec';
        } else {
            if ((string)$tunnel->ike_version !== '2') {
                return ['error' => gettext('The IKEv2 profile needs a tunnel with IKE version 2.')];
            }
            $p = self::pick($tunnel, $sel, self::APPLE_CIPHER, self::APPLE_INTEGRITY, self::APPLE_CIPHER, self::APPLE_INTEGRITY,
                self::APPLE_DH, self::APPLE_DH);
            if ($p === null) {
                return ['error' => gettext('None of the tunnel\'s proposals / Diffie-Hellman groups is offered by Apple devices.')];
            }
            [$ic, $ii, $dh, $ec, $ei, $pfs] = $p;
            $remoteId = trim((string)$tunnel->local_id) !== '' ? trim((string)$tunnel->local_id) : $server;
            $localId = trim((string)$tunnel->peer_id);
            $sa = function ($c, $i, $g, $life) use ($esc) {
                $aead = in_array($c, Algorithms::AEAD, true);
                return "\t\t\t\t<dict>\n\t\t\t\t\t<key>EncryptionAlgorithm</key><string>" . $esc(self::APPLE_CIPHER[$c]) . "</string>\n" .
                    ($aead && !str_starts_with($i, 'prf') ? '' : "\t\t\t\t\t<key>IntegrityAlgorithm</key><string>" . $esc(self::APPLE_INTEGRITY[$i] ?? 'SHA2-256') . "</string>\n") .
                    "\t\t\t\t\t<key>DiffieHellmanGroup</key><integer>" . (int)$g . "</integer>\n" .
                    "\t\t\t\t\t<key>LifeTimeInMinutes</key><integer>" . max(10, (int)($life / 60)) . "</integer>\n\t\t\t\t</dict>\n";
            };
            $childLife = (string)$sel->keylife_type === 'kbytes' ? 1440 * 60 : (int)(string)$sel->keylife_seconds;
            $dict = "\t\t\t<key>IKEv2</key>\n\t\t\t<dict>\n" .
                "\t\t\t\t<key>RemoteAddress</key><string>" . $esc($server) . "</string>\n" .
                "\t\t\t\t<key>RemoteIdentifier</key><string>" . $esc($remoteId) . "</string>\n" .
                "\t\t\t\t<key>LocalIdentifier</key><string>" . $esc($localId) . "</string>\n" .
                "\t\t\t\t<key>AuthenticationMethod</key><string>" . ($psk ? 'SharedSecret' : 'None') . "</string>\n" .
                ($psk ? "\t\t\t\t<!-- enter the pre-shared key of the tunnel here (never part of a download) -->\n\t\t\t\t<key>SharedSecret</key><string>ENTER-THE-PRE-SHARED-KEY</string>\n" : '') .
                "\t\t\t\t<key>ExtendedAuthEnabled</key><integer>" . (!empty((string)$tunnel->eap) ? 1 : 0) . "</integer>\n" .
                "\t\t\t\t<key>EnablePFS</key><integer>" . ($pfs !== null ? 1 : 0) . "</integer>\n" .
                "\t\t\t\t<key>DeadPeerDetectionRate</key><string>Medium</string>\n" .
                "\t\t\t\t<key>IKESecurityAssociationParameters</key>\n" . str_replace("\t\t\t\t<dict>", "\t\t\t\t<dict>", $sa($ic, $ii, $dh, (int)(string)$tunnel->keylife)) .
                "\t\t\t\t<key>ChildSecurityAssociationParameters</key>\n" . $sa($ec, $ei !== '' ? $ei : $ii, $pfs ?? $dh, $childLife) .
                "\t\t\t</dict>\n";
            $type = 'IKEv2';
        }
        $id = 'firewall.ipsec.' . preg_replace('/[^A-Za-z0-9-]/', '-', (string)$tunnel->name);
        $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" .
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" .
            "<plist version=\"1.0\">\n<dict>\n" .
            "\t<key>PayloadContent</key>\n\t<array>\n\t\t<dict>\n" .
            "\t\t\t<key>PayloadType</key><string>com.apple.vpn.managed</string>\n" .
            "\t\t\t<key>PayloadIdentifier</key><string>" . $esc($id) . ".vpn</string>\n" .
            "\t\t\t<key>PayloadUUID</key><string>" . $uuid() . "</string>\n" .
            "\t\t\t<key>PayloadVersion</key><integer>1</integer>\n" .
            "\t\t\t<key>PayloadDisplayName</key><string>" . $esc($name) . "</string>\n" .
            "\t\t\t<key>UserDefinedName</key><string>" . $esc($name) . "</string>\n" .
            "\t\t\t<key>VPNType</key><string>" . $type . "</string>\n" . $dict .
            "\t\t</dict>\n\t</array>\n" .
            "\t<key>PayloadDisplayName</key><string>" . $esc($name) . "</string>\n" .
            "\t<key>PayloadIdentifier</key><string>" . $esc($id) . "</string>\n" .
            "\t<key>PayloadType</key><string>Configuration</string>\n" .
            "\t<key>PayloadUUID</key><string>" . $uuid() . "</string>\n" .
            "\t<key>PayloadVersion</key><integer>1</integer>\n" .
            "</dict>\n</plist>\n";
        return ['name' => $file . ($ikev1 ? '-ikev1' : '') . '.mobileconfig', 'type' => 'application/x-apple-aspen-config', 'content' => $xml];
    }
}
