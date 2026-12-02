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

namespace OPNsense\PolicyProxy;

use OPNsense\Core\Config;
use OPNsense\Trust\Ca;
use OPNsense\Trust\Store;

/**
 * Certificate authority used for full SSL inspection. It lives in the stock trust store
 * (System > Trust > Authorities), the plugin only remembers its refid in general.ca.
 * @package OPNsense\PolicyProxy
 */
class InspectionCa
{
    /**
     * @param PolicyProxy $mdl
     * @return array|null {refid, descr, crt, prv} of the plugin CA when it (still) exists
     */
    public static function current(PolicyProxy $mdl): ?array
    {
        return self::byRef((string)$mdl->general->ca);
    }

    /**
     * @param string $refid trust store reference
     * @return array|null {refid, descr, crt, prv}, null when missing or without private key
     */
    public static function byRef(string $refid): ?array
    {
        if ($refid === '') {
            return null;
        }
        foreach ((new Ca())->ca->iterateItems() as $ca) {
            if ((string)$ca->refid === $refid) {
                $crt = base64_decode((string)$ca->crt);
                $prv = base64_decode((string)$ca->prv);
                return [
                    'refid' => $refid,
                    'descr' => (string)$ca->descr,
                    'crt' => $crt,
                    'prv' => $prv,
                    'usable' => $crt !== '' && $prv !== '',
                ];
            }
        }
        return null;
    }

    /**
     * @return array [refid => description] of all CAs with a private key (selectable for inspection)
     */
    public static function options(): array
    {
        $result = [];
        foreach ((new Ca())->ca->iterateItems() as $ca) {
            if (!empty((string)$ca->prv) && !empty((string)$ca->crt)) {
                $result[(string)$ca->refid] = (string)$ca->descr;
            }
        }
        return $result;
    }

    /**
     * Create the plugin CA in the trust store (RSA 2048, 10 years, SHA-256) and remember it.
     * Saves the configuration.
     * @param PolicyProxy $mdl
     * @return array {refid, descr, crt, prv}
     * @throws \Exception when the certificate can not be generated
     */
    public static function create(PolicyProxy $mdl): array
    {
        $existing = self::current($mdl);
        if ($existing !== null) {
            return $existing;
        }
        /* e.g. "Boundgate Inspection CA" (trust store name and common name, also the downloaded file name) */
        $descr = self::productName() . ' Inspection CA';
        $data = Store::createCert(
            '2048',
            3650,
            [
                'commonName' => $descr,
                'organizationName' => self::productName() . ' TLS Inspection',
            ],
            'sha256',
            null,
            'v3_ca'
        );
        if (empty($data['crt']) || empty($data['prv'])) {
            throw new \Exception('unable to generate the inspection CA: ' . ($data['error'] ?? 'unknown error'));
        }
        $trust = new Ca();
        $node = $trust->ca->Add();
        $refid = uniqid();
        $node->refid = $refid;
        $node->descr = $descr;
        $node->crt = base64_encode($data['crt']);
        $node->prv = base64_encode($data['prv']);
        $node->serial = '0';
        $trust->serializeToConfig(false, true);
        $mdl->general->ca = $refid;
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['refid' => $refid, 'descr' => $descr, 'crt' => $data['crt'], 'prv' => $data['prv'], 'usable' => true];
    }

    /**
     * @param string $crt PEM
     * @return array {subject, fingerprint (sha256), valid_to}
     */
    public static function info(string $crt): array
    {
        $x509 = @openssl_x509_parse($crt);
        return [
            'subject' => $x509['subject']['CN'] ?? '',
            'fingerprint' => strtoupper(implode(':', str_split((string)@openssl_x509_fingerprint($crt, 'sha256'), 2))),
            'valid_to' => isset($x509['validTo_time_t']) ? date('Y-m-d', $x509['validTo_time_t']) : '',
        ];
    }

    /** product name from the version file (organisation of the generated CA) */
    private static function productName(): string
    {
        $core = json_decode((string)@file_get_contents('/usr/local/opnsense/version/core'), true);
        return is_array($core) && !empty($core['product_name']) ? (string)$core['product_name'] : 'Firewall';
    }
}
