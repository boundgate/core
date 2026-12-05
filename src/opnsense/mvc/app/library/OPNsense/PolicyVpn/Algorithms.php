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

/**
 * IPsec algorithms: the names the GUI shows (the reference firewall's short names) and their strongSwan spelling.
 *
 * Only what strongSwan 6 (IKE, OpenSSL with the legacy provider) and the FreeBSD kernel (ESP) can do is listed,
 * verified on the lab box (phase 0, 2026-11-30, every entry negotiated against strongSwan 5.9 on Linux):
 *   - IKE: DES, 3DES, AES128/192/256 (CBC), AES128GCM / AES256GCM, CHACHA20POLY1305; MD5, SHA1, SHA256/384/512;
 *     PRFSHA1/256/384/512 with the AEAD ciphers; DH 1 2 5 14-21 27-32 all work.
 *   - ESP: AES128/192/256 with NULL (no integrity), SHA1, SHA256/384/512; AES128GCM, AES256GCM, CHACHA20POLY1305.
 *     Not possible (kernel refuses or lacks them, not listed): DES, 3DES, MD5 and NULL encryption.
 *   - ARIA and SEED: no strongSwan transform, not listed.
 *
 * Stored tokens use the reference spelling in lower case: phase 1 "aes256-sha256", "aes256gcm-prfsha384";
 * phase 2 "aes256-sha256", "aes128-null", "aes256gcm".
 *
 * Post-quantum key exchange (IKEv2 only, RFC 9370 additional key exchange, strongSwan 6 "ke1_" keywords, ML-KEM from
 * the "ml" / "openssl" plugins): the classical DH groups stay in IKE_SA_INIT, ML-KEM runs as additional key exchange
 * 1. A peer without RFC 9370 must reject a proposal with the unknown transform type, so the classical fallback is a
 * second set of proposals without "ke1_" (not "ke1_none"). Design: docs/pqc-design.md.
 */
class Algorithms
{
    /* GUI token => strongSwan */
    const P1_CIPHERS = [
        'des' => 'des', '3des' => '3des', 'aes128' => 'aes128', 'aes192' => 'aes192', 'aes256' => 'aes256',
        'aes128gcm' => 'aes128gcm16', 'aes256gcm' => 'aes256gcm16', 'chacha20poly1305' => 'chacha20poly1305',
    ];
    const P2_CIPHERS = [
        'aes128' => 'aes128', 'aes192' => 'aes192', 'aes256' => 'aes256',
        'aes128gcm' => 'aes128gcm16', 'aes256gcm' => 'aes256gcm16', 'chacha20poly1305' => 'chacha20poly1305',
    ];
    /* authenticated encryption: no separate integrity (phase 1 takes a PRF instead) */
    const AEAD = ['aes128gcm', 'aes256gcm', 'chacha20poly1305'];
    /*
     * IKEv1 (verified against strongSwan 5.9, phase 2 interop 2026-11-30): no authenticated encryption for the IKE SA
     * (AES-GCM / CHACHA20POLY1305 in phase 1: no proposal chosen), and CHACHA20POLY1305 has no IKEv1 ESP transform
     * (quick mode: no proposal chosen). AES-GCM in phase 2 and every DH group work with IKEv1.
     */
    const P2_NOT_IKEV1 = ['chacha20poly1305'];
    const P1_INTEGRITY = ['md5' => 'md5', 'sha1' => 'sha1', 'sha256' => 'sha256', 'sha384' => 'sha384', 'sha512' => 'sha512'];
    const P1_PRF = ['prfsha1' => 'prfsha1', 'prfsha256' => 'prfsha256', 'prfsha384' => 'prfsha384', 'prfsha512' => 'prfsha512'];
    /* "null": encryption without integrity (strongSwan proposal without an integrity algorithm) */
    const P2_INTEGRITY = ['null' => '', 'sha1' => 'sha1', 'sha256' => 'sha256', 'sha384' => 'sha384', 'sha512' => 'sha512'];
    const DH_GROUPS = [
        1 => 'modp768', 2 => 'modp1024', 5 => 'modp1536', 14 => 'modp2048', 15 => 'modp3072', 16 => 'modp4096',
        17 => 'modp6144', 18 => 'modp8192', 19 => 'ecp256', 20 => 'ecp384', 21 => 'ecp521', 27 => 'ecp224bp',
        28 => 'ecp256bp', 29 => 'ecp384bp', 30 => 'ecp512bp', 31 => 'curve25519', 32 => 'curve448',
    ];

    /* reference defaults (licensed unit) and the recommended preset */
    const P1_DEFAULT = 'aes128-sha256,aes256-sha256,aes128gcm-prfsha256,aes256gcm-prfsha384,chacha20poly1305-prfsha256';
    const P1_DH_DEFAULT = '20,21';
    const P2_DEFAULT = 'aes128-sha1,aes256-sha1,aes128-sha256,aes256-sha256,aes128gcm,aes256gcm,chacha20poly1305';
    const P2_DH_DEFAULT = '20';
    const RECOMMENDED = ['proposals' => 'aes256-sha256', 'dh_groups' => '20'];

    /* post-quantum setting => [strongSwan key exchange method, required]; "off": classical only */
    const PQ_KE = [
        'off' => null,
        'mlkem768' => ['mlkem768', false],
        'mlkem768_req' => ['mlkem768', true],
        'mlkem1024' => ['mlkem1024', false],
        'mlkem1024_req' => ['mlkem1024', true],
    ];
    const PQ_DEFAULT = 'mlkem768';

    /**
     * @param string $setting stored post-quantum setting (unknown values count as off)
     * @return array [method or null, required]
     */
    public static function pq(string $setting): array
    {
        $pq = self::PQ_KE[$setting] ?? null;
        return $pq === null ? [null, false] : $pq;
    }

    /**
     * proposal list with the additional key exchange: the hybrid proposals first, then (not required) the same
     * proposals without it as classical fallback
     */
    private static function withPq(array $proposals, string $pq): array
    {
        [$method, $required] = self::pq($pq);
        if ($method === null || empty($proposals)) {
            return $proposals;
        }
        $hybrid = array_map(fn($p) => $p . '-ke1_' . $method, $proposals);
        return $required ? $hybrid : array_merge($hybrid, $proposals);
    }

    /**
     * @param string $token phase 1 token
     * @return string|null strongSwan proposal part without groups, null when not offered
     */
    public static function ike(string $token): ?string
    {
        $parts = explode('-', strtolower(trim($token)));
        if (count($parts) !== 2 || !isset(self::P1_CIPHERS[$parts[0]])) {
            return null;
        }
        [$cipher, $second] = $parts;
        if (in_array($cipher, self::AEAD, true)) {
            return isset(self::P1_PRF[$second]) ? self::P1_CIPHERS[$cipher] . '-' . self::P1_PRF[$second] : null;
        }
        return isset(self::P1_INTEGRITY[$second]) ? self::P1_CIPHERS[$cipher] . '-' . self::P1_INTEGRITY[$second] : null;
    }

    /**
     * @param string $token phase 2 token
     * @return string|null strongSwan ESP proposal part without groups
     */
    public static function esp(string $token): ?string
    {
        $parts = explode('-', strtolower(trim($token)));
        if (!isset(self::P2_CIPHERS[$parts[0]])) {
            return null;
        }
        if (in_array($parts[0], self::AEAD, true)) {
            return count($parts) === 1 ? self::P2_CIPHERS[$parts[0]] : null;
        }
        if (count($parts) !== 2 || !array_key_exists($parts[1], self::P2_INTEGRITY)) {
            return null;
        }
        $integ = self::P2_INTEGRITY[$parts[1]];
        return self::P2_CIPHERS[$parts[0]] . ($integ !== '' ? '-' . $integ : '');
    }

    /**
     * @param string $list comma separated tokens
     * @return array tokens (trimmed, lower case, unique)
     */
    public static function tokens(string $list): array
    {
        return array_values(array_unique(array_filter(array_map(fn($t) => strtolower(trim($t)), explode(',', $list)), 'strlen')));
    }

    /**
     * @param string $list comma separated DH group numbers
     * @return array strongSwan names in the order of the list, unknown groups dropped
     */
    public static function groups(string $list): array
    {
        $result = [];
        foreach (self::tokens($list) as $num) {
            if (ctype_digit($num) && isset(self::DH_GROUPS[(int)$num])) {
                $result[] = self::DH_GROUPS[(int)$num];
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * IKE proposals: one strongSwan proposal per row with all groups, e.g. aes256-sha256-ecp384-ecp521
     */
    public static function ikeProposals(string $proposals, string $groups, string $pq = 'off'): string
    {
        $dh = self::groups($groups);
        $result = [];
        foreach (self::tokens($proposals) as $token) {
            $base = self::ike($token);
            if ($base !== null) {
                $result[] = implode('-', array_merge([$base], $dh));
            }
        }
        return implode(',', self::withPq($result, $pq));
    }

    /**
     * ESP proposals; PFS adds the groups (a peer without PFS is not accepted, like the reference) and the
     * post-quantum additional key exchange (used when the CHILD SA is rekeyed)
     */
    public static function espProposals(string $proposals, bool $pfs, string $groups, string $pq = 'off'): string
    {
        $dh = $pfs ? self::groups($groups) : [];
        $result = [];
        foreach (self::tokens($proposals) as $token) {
            $base = self::esp($token);
            if ($base !== null) {
                $result[] = implode('-', array_merge([$base], $dh));
            }
        }
        return implode(',', $pfs ? self::withPq($result, $pq) : $result);
    }

    /**
     * @return array options for the editor: GUI labels only (upper case, as on the reference)
     */
    public static function catalog(): array
    {
        $label = fn($k) => strtoupper($k);
        $opts = fn(array $keys) => array_map(fn($k) => ['value' => $k, 'label' => $label($k)], $keys);
        return [
            'p1_ciphers' => $opts(array_keys(self::P1_CIPHERS)),
            'p1_integrity' => $opts(array_keys(self::P1_INTEGRITY)),
            'p1_prf' => $opts(array_keys(self::P1_PRF)),
            'p2_ciphers' => $opts(array_keys(self::P2_CIPHERS)),
            'p2_integrity' => $opts(array_keys(self::P2_INTEGRITY)),
            'aead' => self::AEAD,
            'p2_not_ikev1' => self::P2_NOT_IKEV1,
            'dh_groups' => array_keys(self::DH_GROUPS),
            'defaults' => [
                'p1' => self::P1_DEFAULT, 'p1_dh' => self::P1_DH_DEFAULT, 'p2' => self::P2_DEFAULT, 'p2_dh' => self::P2_DH_DEFAULT,
            ],
            'recommended' => self::RECOMMENDED,
            'pq' => [
                ['value' => 'off', 'label' => gettext('Off (classical key exchange only)')],
                ['value' => 'mlkem768', 'label' => gettext('ML-KEM-768 hybrid, classical fallback')],
                ['value' => 'mlkem768_req', 'label' => gettext('ML-KEM-768 hybrid, required')],
                ['value' => 'mlkem1024', 'label' => gettext('ML-KEM-1024 hybrid, classical fallback')],
                ['value' => 'mlkem1024_req', 'label' => gettext('ML-KEM-1024 hybrid, required')],
            ],
            'pq_default' => self::PQ_DEFAULT,
        ];
    }
}
