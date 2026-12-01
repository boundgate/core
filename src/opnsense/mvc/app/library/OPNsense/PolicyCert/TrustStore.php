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

namespace OPNsense\PolicyCert;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * System > Certificates: the parts of the trust store (stock System > Trust data: /ca, /cert, /crl) the
 * certificate page shows and changes besides what the stock Trust API does: signing requests and revocation
 * lists as list rows, details, public downloads, rename and the delete with the "where used" check.
 *
 * Creating, importing, signing, reissuing, CRL editing, private key / PKCS#12 export and the trust settings
 * go through the stock API controllers (OPNsense\Trust\Api\*), so every service that references certificates
 * (GUI, OpenVPN, IPsec, inspection CA, LDAP, captive portal, ...) keeps seeing the same records.
 * @package OPNsense\PolicyCert
 */
class TrustStore
{
    /** @var array refid patterns of the trust store */
    private const REFID = '/^[0-9a-f]{13}$/';

    /**
     * Short description for the Comments column (the stock records have no comment field).
     * @param string $kind local_ca | remote_ca | cert
     * @param array|null $x Acme::x509() result
     * @param bool $acme issued by the ACME client
     */
    public static function comments(string $kind, ?array $x, bool $acme): string
    {
        if ($x === null) {
            return gettext('The certificate data can not be parsed.');
        }
        $parts = [];
        if ($kind !== 'cert') {
            $parts[] = $x['self_signed'] ? gettext('Root CA') : gettext('Intermediate CA');
        } else {
            $p = strtolower($x['purpose']);
            $server = strpos($p, 'server') !== false;
            $client = strpos($p, 'client') !== false;
            if ($server && $client) {
                $parts[] = gettext('Server and client certificate');
            } elseif ($server) {
                $parts[] = gettext('Server certificate');
            } elseif ($client) {
                $parts[] = gettext('Client certificate');
            } elseif ($x['is_ca']) {
                $parts[] = gettext('CA certificate');
            }
            if ($acme) {
                $parts[] = gettext('ACME');
            }
        }
        if ($x['key'] !== '') {
            $parts[] = $x['key'];
        }
        return implode(' · ', $parts);
    }

    /**
     * A certificate signing request (cert record without certificate): Local Certificate, status Pending.
     */
    public static function csrRow($node, array $usage): array
    {
        $pem = base64_decode((string)$node->csr);
        $subject = $pem ? @openssl_csr_get_subject($pem, false) : false;
        $cn = is_array($subject) ? (string)(is_array($subject['commonName'] ?? null) ? implode(', ', $subject['commonName']) : ($subject['commonName'] ?? '')) : '';
        $dn = [];
        foreach (is_array($subject) ? $subject : [] as $k => $v) {
            foreach ((array)$v as $one) {
                $dn[] = self::shortDn($k) . '=' . $one;
            }
        }
        $key = '';
        $pub = $pem ? @openssl_csr_get_public_key($pem) : false;
        if ($pub) {
            $det = openssl_pkey_get_details($pub);
            $key = (($det['type'] ?? -1) === OPENSSL_KEYTYPE_EC ? 'EC ' : 'RSA ') . ($det['bits'] ?? '');
        }
        $refid = (string)$node->refid;
        return [
            'id' => 'csr:' . $refid,
            'kind' => 'csr',
            'group' => 'local_cert',
            'uuid' => (string)($node['uuid'] ?? ''),
            'caref' => '',
            'ca_name' => '',
            'comments' => trim(gettext('Signing request, waiting for the signed certificate') . ($key !== '' ? ' · ' . $key : '')),
            'refid' => $refid,
            'name' => (string)$node->descr,
            'descr' => (string)$node->descr,
            'cn' => $cn,
            'subject' => implode(', ', $dn),
            'sans' => [],
            'issuer' => '',
            'issuer_dn' => '',
            'from' => null,
            'expires' => null,
            'days_left' => null,
            'state' => 'csr',
            'source' => 'csr',
            'has_key' => (string)$node->prv !== '',
            'key' => $key,
            'serial' => '',
            'fingerprint' => '',
            'used_by' => $usage[$refid] ?? [],
            'acme' => null,
        ];
    }

    private static function shortDn(string $k): string
    {
        $map = [
            'countryName' => 'C', 'stateOrProvinceName' => 'ST', 'localityName' => 'L', 'organizationName' => 'O',
            'organizationalUnitName' => 'OU', 'commonName' => 'CN', 'emailAddress' => 'emailAddress',
        ];
        return $map[$k] ?? $k;
    }

    /**
     * openssl crl -text of a PEM CRL: last / next update and the number of revoked serials
     * @return array|null [from, to, revoked, issuer]
     */
    public static function parseCrl(string $pem): ?array
    {
        if (trim($pem) === '') {
            return null;
        }
        $proc = proc_open(
            ['/usr/bin/openssl', 'crl', '-noout', '-text'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            return null;
        }
        fwrite($pipes[0], $pem);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($proc) !== 0) {
            return null;
        }
        $from = preg_match('/Last Update:\s*(.+)/', $out, $m) ? strtotime(trim($m[1])) : false;
        $to = preg_match('/Next Update:\s*(.+)/', $out, $m) ? strtotime(trim($m[1])) : false;
        $issuer = preg_match('/Issuer:\s*(.+)/', $out, $m) ? trim($m[1]) : '';
        return [
            'from' => $from ?: null,
            'to' => $to ?: null,
            'revoked' => preg_match_all('/Serial Number:/', $out),
            'issuer' => $issuer,
            'text' => $out,
        ];
    }

    /**
     * Revocation lists (one per CA): group CRL
     * @param array $cas refid => CA name
     */
    public static function crlRows(array $cas, array $usage): array
    {
        $rows = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->crl ?? [] as $crl) {
            $refid = (string)$crl->refid;
            $pem = (string)$crl->text !== '' ? (string)base64_decode((string)$crl->text) : '';
            $info = self::parseCrl($pem);
            $count = $info['revoked'] ?? 0;
            if ((string)$crl->crlmethod !== 'existing') {
                $count = count($crl->cert ?? []);
            }
            $now = time();
            $to = $info['to'] ?? null;
            if ($pem === '' || $info === null) {
                $state = 'invalid';
            } elseif ($to !== null && $to < $now) {
                $state = 'expired';
            } else {
                $state = 'valid';
            }
            $caName = $cas[(string)$crl->caref] ?? '';
            $rows[] = [
                'id' => 'crl:' . $refid,
                'kind' => 'crl',
                'group' => 'crl',
                'uuid' => '',
                'caref' => (string)$crl->caref,
                'ca_name' => $caName,
                'comments' => sprintf(gettext('%d revoked'), $count) . ' · ' .
                    ((string)$crl->crlmethod === 'existing' ? gettext('Imported') : gettext('Maintained here')),
                'refid' => $refid,
                'name' => (string)$crl->descr,
                'descr' => (string)$crl->descr,
                'cn' => '',
                'subject' => $info['issuer'] ?? '',
                'sans' => [],
                'issuer' => $caName !== '' ? $caName : ($info['issuer'] ?? ''),
                'issuer_dn' => $info['issuer'] ?? '',
                'from' => $info['from'] ?? null,
                'expires' => $to,
                'days_left' => $to ? (int)floor(($to - $now) / 86400) : null,
                'state' => $state,
                'source' => (string)$crl->crlmethod === 'existing' ? 'imported' : 'internal_ca',
                'has_key' => false,
                'key' => '',
                'serial' => (string)$crl->serial,
                'fingerprint' => '',
                'used_by' => $usage[$refid] ?? [],
                'acme' => null,
                'revoked' => $count,
                'crlmethod' => (string)$crl->crlmethod,
            ];
        }
        return $rows;
    }

    /**
     * Certificates offered by other packages (configd "system trust ext_sources"), read only.
     */
    public static function externalRows(): array
    {
        $rows = [];
        $data = json_decode((string)(new Backend())->configdRun('system trust ext_sources'), true);
        foreach (is_array($data) ? $data : [] as $item) {
            if (empty($item['id']) || empty($item['cert'])) {
                continue;
            }
            $x = Acme::x509(base64_encode((string)$item['cert']));
            if ($x === null) {
                continue;
            }
            $now = time();
            $rows[] = [
                'id' => 'ext:' . $item['id'],
                'kind' => 'cert',
                'group' => 'local_cert',
                'uuid' => '',
                'caref' => '',
                'ca_name' => '',
                'comments' => gettext('Managed by another package (read only)'),
                'refid' => (string)$item['id'],
                'name' => (string)($item['descr'] ?? $item['id']),
                'descr' => (string)($item['descr'] ?? ''),
                'cn' => $x['cn'],
                'subject' => $x['subject'],
                'sans' => $x['sans'],
                'issuer' => $x['issuer'],
                'issuer_dn' => $x['issuer_dn'],
                'from' => $x['from'],
                'expires' => $x['to'] ?: null,
                'days_left' => $x['to'] ? (int)floor(($x['to'] - $now) / 86400) : null,
                'state' => $x['to'] < $now ? 'expired' : 'valid',
                'source' => 'external',
                'has_key' => true,
                'key' => $x['key'],
                'serial' => $x['serial'],
                'fingerprint' => $x['fingerprint'],
                'used_by' => [],
                'acme' => null,
                'external' => true,
            ];
        }
        return $rows;
    }

    /** the operating system trust bundle (OS roots plus the CAs of this page, installed by "system trust configure") */
    public const SYSTEM_BUNDLE = '/usr/local/etc/ssl/cert.pem';

    /**
     * Read only view of the system trust store: not part of the list (the list only holds what was added here).
     * @return array rows [name, organization, expires, fingerprint, local (one of the CAs of this page)]
     */
    public static function systemStore(): array
    {
        $pem = (string)@file_get_contents(self::SYSTEM_BUNDLE);
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $pem, $m);
        $local = [];
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            $fp = @openssl_x509_fingerprint((string)base64_decode((string)$ca->crt), 'sha256');
            if ($fp) {
                $local[$fp] = (string)$ca->descr;
            }
        }
        $rows = [];
        foreach ($m[0] as $one) {
            $x = @openssl_x509_parse($one);
            if (!$x) {
                continue;
            }
            $fp = (string)@openssl_x509_fingerprint($one, 'sha256');
            $cn = $x['subject']['CN'] ?? ($x['subject']['OU'] ?? ($x['subject']['O'] ?? ''));
            $org = $x['subject']['O'] ?? '';
            $rows[] = [
                'name' => is_array($cn) ? implode(', ', $cn) : (string)$cn,
                'organization' => is_array($org) ? implode(', ', $org) : (string)$org,
                'expires' => (int)($x['validTo_time_t'] ?? 0) ?: null,
                'fingerprint' => $fp,
                'local' => $local[$fp] ?? '',
            ];
        }
        usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
        return $rows;
    }

    /* ---------------------------------------------------------------------------------- lookups */

    /**
     * @return array|null [kind (ca|cert|crl), node] of a trust store record by refid
     */
    public static function find(string $refid): ?array
    {
        if (!preg_match(self::REFID, $refid)) {
            return null;
        }
        $cfg = Config::getInstance()->object();
        foreach (['ca', 'cert', 'crl'] as $kind) {
            foreach ($cfg->$kind ?? [] as $node) {
                if ((string)$node->refid === $refid) {
                    return [$kind, $node];
                }
            }
        }
        return null;
    }

    /**
     * Details of one record for the "Certificate Details" panel (no private key).
     */
    public static function details(string $refid): ?array
    {
        $hit = self::find($refid);
        if ($hit === null) {
            return null;
        }
        [$kind, $node] = $hit;
        $result = ['kind' => $kind, 'refid' => $refid, 'name' => (string)$node->descr, 'has_key' => (string)($node->prv ?? '') !== ''];
        if ($kind === 'crl') {
            $pem = (string)$node->text !== '' ? (string)base64_decode((string)$node->text) : '';
            $info = self::parseCrl($pem);
            $revoked = [];
            foreach ($node->cert ?? [] as $c) {
                $revoked[] = [
                    'name' => (string)$c->descr,
                    'refid' => (string)$c->refid,
                    'reason' => (string)$c->reason,
                    'time' => (int)(string)$c->revoke_time ?: null,
                ];
            }
            $result += [
                'from' => $info['from'] ?? null,
                'expires' => $info['to'] ?? null,
                'issuer_dn' => $info['issuer'] ?? '',
                'serial' => (string)$node->serial,
                'method' => (string)$node->crlmethod,
                'lifetime' => (string)$node->lifetime,
                'revoked' => $revoked,
                'revoked_count' => $info['revoked'] ?? count($revoked),
                'dump' => $info['text'] ?? '',
            ];
            return $result;
        }
        if ((string)$node->crt === '' && (string)($node->csr ?? '') !== '') {
            $pem = (string)base64_decode((string)$node->csr);
            $result['csr'] = true;
            $result['dump'] = self::run(['/usr/bin/openssl', 'req', '-noout', '-text'], $pem);
            return $result;
        }
        $x = Acme::x509((string)$node->crt);
        $result += [
            'version' => $x['version'] ?? null,
            'serial' => $x['serial'] ?? '',
            'subject_parts' => $x['subject_parts'] ?? [],
            'issuer_parts' => $x['issuer_parts'] ?? [],
            'sans' => $x['sans'] ?? [],
            'from' => $x['from'] ?? null,
            'expires' => $x['to'] ?? null,
            'fingerprint' => $x['fingerprint'] ?? '',
            'sha1' => (string)(@openssl_x509_fingerprint((string)base64_decode((string)$node->crt), 'sha1') ?: ''),
            'key' => $x['key'] ?? '',
            'purpose' => $x['purpose'] ?? '',
            'is_ca' => $x['is_ca'] ?? false,
            'dump' => self::run(['/usr/bin/openssl', 'x509', '-noout', '-text'], (string)base64_decode((string)$node->crt)),
        ];
        return $result;
    }

    private static function run(array $cmd, string $stdin): string
    {
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            return '';
        }
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);
        return (string)$out;
    }

    /**
     * Public parts as PEM: certificate (crt), CA chain (chain), signing request (csr), CRL (crl).
     * @return array|null [filename, payload]
     */
    public static function download(string $refid, string $type): ?array
    {
        $hit = self::find($refid);
        if ($hit === null) {
            return null;
        }
        [$kind, $node] = $hit;
        $base = preg_replace('/[^A-Za-z0-9._-]+/', '_', (string)$node->descr) ?: $refid;
        if ($kind === 'crl') {
            $pem = (string)$node->text !== '' ? (string)base64_decode((string)$node->text) : '';
            return $pem !== '' ? [$base . '.crl', $pem] : null;
        }
        if ($type === 'csr') {
            $pem = (string)($node->csr ?? '') !== '' ? (string)base64_decode((string)$node->csr) : '';
            return $pem !== '' ? [$base . '.csr', $pem] : null;
        }
        $pem = (string)$node->crt !== '' ? (string)base64_decode((string)$node->crt) : '';
        if ($pem === '') {
            return null;
        }
        if ($type === 'chain') {
            /* certificate and its issuers in the trust store, leaf first */
            $seen = [$refid => true];
            $caref = (string)($node->caref ?? '');
            while ($caref !== '' && !isset($seen[$caref])) {
                $seen[$caref] = true;
                $ca = self::find($caref);
                if ($ca === null || $ca[0] !== 'ca') {
                    break;
                }
                $pem = rtrim($pem) . "\n" . (string)base64_decode((string)$ca[1]->crt);
                $caref = (string)($ca[1]->caref ?? '');
            }
            return [$base . '_chain.pem', rtrim($pem) . "\n"];
        }
        return [$base . '.crt', $pem];
    }

    /* ---------------------------------------------------------------------------------- changes */

    /**
     * Rename (description) of a CA, certificate, signing request or CRL; the caller saves the configuration.
     */
    public static function rename(string $refid, string $name): ?string
    {
        $name = trim($name);
        if ($name === '' || strlen($name) > 255 || preg_match('/[\x00-\x1f]/', $name)) {
            return gettext('Enter a name of 1 to 255 characters.');
        }
        $hit = self::find($refid);
        if ($hit === null) {
            return gettext('The item does not exist (anymore).');
        }
        $hit[1]->descr = $name;
        return null;
    }

    /**
     * Where a record is used besides the shared index: CRLs of a CA (the CRL records point at their CA).
     * @return array entries in the References format
     */
    public static function crlsOf(string $caref): array
    {
        $out = [];
        foreach (Config::getInstance()->object()->crl ?? [] as $crl) {
            if ((string)$crl->caref === $caref) {
                $out[] = ['type' => gettext('Certificate revocation list'), 'name' => (string)$crl->descr, 'label' =>
                    sprintf(gettext("Certificate revocation list '%s'"), (string)$crl->descr)];
            }
        }
        return $out;
    }

    /**
     * Remove a record; refused while it is referenced (shared index incl. other trust store records, CRLs
     * of a CA, revocation lists that list a certificate are updated). The caller saves the configuration.
     * @return array ['result' => 'deleted'|'failed', 'message', 'references', 'kind']
     */
    public static function remove(string $refid): array
    {
        $hit = self::find($refid);
        if ($hit === null) {
            return ['result' => 'failed', 'message' => gettext('The item does not exist (anymore).')];
        }
        [$kind, $node] = $hit;
        if (class_exists('\OPNsense\Policy\References')) {
            \OPNsense\Policy\References::flush();
            $refusal = \OPNsense\Policy\References::refusal('cert', $refid);
            if ($refusal !== null) {
                $refusal['message'] = str_replace($refid, '"' . (string)$node->descr . '"', (string)$refusal['message']);
                return $refusal + ['kind' => $kind];
            }
        }
        if ($kind === 'ca' && !empty($crls = self::crlsOf($refid))) {
            return [
                'result' => 'failed', 'kind' => $kind, 'references' => $crls,
                'message' => sprintf(
                    gettext('%1$s is still used by: %2$s. Remove these references first.'),
                    '"' . (string)$node->descr . '"',
                    implode('; ', array_column($crls, 'label'))
                ),
            ];
        }
        /* a revoked certificate is copied into its CRL record: the copy stays (the serial stays revoked) */
        $dom = dom_import_simplexml($node);
        $dom->parentNode->removeChild($dom);
        return ['result' => 'deleted', 'kind' => $kind];
    }
}
