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

namespace OPNsense\PolicyUpdates\Providers;

use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\Provider;

/**
 * Expiry of a certificate the firewall depends on (information only): the web GUI certificate and the
 * inspection CA of the proxy-based SSL inspection.
 * @package OPNsense\PolicyUpdates
 */
class Certificate extends Provider
{
    private $kind;

    /** @param string $kind webgui | inspection */
    public function __construct(string $kind)
    {
        $this->kind = $kind;
    }

    public function id(): string
    {
        return $this->kind === 'webgui' ? 'webgui_cert' : 'inspection_ca';
    }

    public function name(): string
    {
        return $this->kind === 'webgui' ? gettext('Web GUI certificate') : gettext('SSL inspection CA');
    }

    public function category(): string
    {
        return self::SYSTEM;
    }

    public function description(): string
    {
        return $this->kind === 'webgui'
            ? gettext('Certificate of this management interface. Renew it before it expires.')
            : gettext('Certificate authority that signs the certificates of inspected HTTPS connections; the clients trust it.');
    }

    public function installed(): bool
    {
        return $this->kind === 'webgui' || class_exists('\OPNsense\PolicyProxy\InspectionCa');
    }

    public function installHint(): string
    {
        return gettext('Needs the proxy-based inspection module.');
    }

    public function updatable(): bool
    {
        return false;
    }

    public function scheduling(): string
    {
        return 'none';
    }

    /** @return string|null PEM certificate */
    private function pem(): ?string
    {
        if ($this->kind === 'inspection') {
            $ca = \OPNsense\PolicyProxy\InspectionCa::current(new \OPNsense\PolicyProxy\PolicyProxy());
            return $ca['crt'] ?? null;
        }
        $ref = (string)(Config::getInstance()->object()->system->webgui->{'ssl-certref'} ?? '');
        if ($ref === '' || !class_exists('\OPNsense\Trust\Cert')) {
            return null;
        }
        foreach ((new \OPNsense\Trust\Cert())->cert->iterateItems() as $cert) {
            if ((string)$cert->refid === $ref) {
                return base64_decode((string)$cert->crt);
            }
        }
        return null;
    }

    public function enabled(): bool
    {
        return $this->pem() !== null;
    }

    public function disabledReason(): string
    {
        return $this->kind === 'webgui' ? gettext('No certificate configured.') : gettext('SSL inspection has no CA yet.');
    }

    public function status(): array
    {
        $pem = $this->pem();
        $x509 = $pem ? @openssl_x509_parse($pem) : false;
        if (!$x509) {
            return ['version' => '', 'error' => '', 'note' => $this->disabledReason()];
        }
        $to = (int)($x509['validTo_time_t'] ?? 0);
        $days = (int)floor(($to - time()) / 86400);
        $error = $to && $to < time() ? gettext('The certificate has expired.') : '';
        return [
            'version' => (string)($x509['subject']['CN'] ?? ''),
            'content_date' => (int)($x509['validFrom_time_t'] ?? 0) ?: null,
            'entries' => null,
            'size' => null,
            'last_check' => null,
            'last_success' => null,
            'expires' => $to ?: null,
            'error' => $error,
            'warning' => $error === '' && $days < 30 ? sprintf(gettext('Expires in %d days.'), $days) : '',
            'note' => $error === '' && $days >= 30 ? sprintf(gettext('Valid for %d more days.'), $days) : '',
            'extra' => [
                [gettext('Issuer'), (string)($x509['issuer']['CN'] ?? '')],
                [gettext('Valid from'), date('Y-m-d', (int)($x509['validFrom_time_t'] ?? 0))],
                [gettext('Valid until'), $to ? date('Y-m-d', $to) : ''],
            ],
        ];
    }

    public function link(): string
    {
        return $this->kind === 'webgui' ? '/ui/trust/cert' : '/ui/policy_proxy/ssl';
    }

    public function linkLabel(): string
    {
        return $this->kind === 'webgui' ? gettext('System: Trust: Certificates') : gettext('Security Profiles: SSL/SSH Inspection');
    }
}
