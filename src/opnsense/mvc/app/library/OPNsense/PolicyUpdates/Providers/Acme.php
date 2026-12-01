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

use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * ACME certificates (Let's Encrypt, System > Certificates). The engine is the os-acme-client plugin; this
 * scheduler owns the renewals (one owner, no double scheduling): System > Certificates switches the plugin's
 * own auto renewal off and removes its cron job (\OPNsense\PolicyCert\Acme::ensureBase()), and this item runs
 * "policy_cert renew_due", which renews the certificates inside their renewal window and arms the temporary
 * HTTP-01 redirect for them. Per certificate "Renew now" (details) runs "policy_cert issue <uuid>".
 * @package OPNsense\PolicyUpdates
 */
class Acme extends Provider
{
    public function id(): string
    {
        return 'acme';
    }

    public function name(): string
    {
        return gettext('ACME certificates (Let\'s Encrypt)');
    }

    public function category(): string
    {
        return self::SYSTEM;
    }

    public function description(): string
    {
        return gettext('Let\'s Encrypt certificates for the admin GUI, DNS over TLS / HTTPS and VPN, renewed before they expire.');
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\AcmeClient\AcmeClient') && class_exists('\OPNsense\PolicyCert\Acme');
    }

    public function installHint(): string
    {
        return gettext('Install the os-acme-client plugin (System: Firmware & Updates: Firmware, Plugins).');
    }

    /** @return array ACME certificate rows of System > Certificates */
    private function certs(): array
    {
        static $rows = null;
        if ($rows === null) {
            $rows = array_values(array_filter(\OPNsense\PolicyCert\Acme::rows(), fn($r) => $r['acme'] !== null));
        }
        return $rows;
    }

    public function enabled(): bool
    {
        return !empty(array_filter($this->certs(), fn($r) => $r['acme']['enabled']));
    }

    public function disabledReason(): string
    {
        return gettext('No Let\'s Encrypt certificates yet (System > Certificates).');
    }

    public function updatable(): bool
    {
        return true;
    }

    public function scheduling(): string
    {
        return 'scheduler';
    }

    public function recommendedInterval(): int
    {
        return 43200;
    }

    /** "Update all now" must not request certificates that are not due */
    public function inUpdateAll(): bool
    {
        return false;
    }

    public function status(): array
    {
        $rows = $this->certs();
        $issued = array_filter($rows, fn($r) => !empty($r['expires']));
        $failed = [];
        $expiring = [];
        $last = null;
        $next = null;
        foreach ($rows as $r) {
            $a = $r['acme'];
            $res = $a['result'] ?? null;
            if ($res && !empty($res['time'])) {
                $last = max((int)$last, (int)$res['time']);
            }
            if ($res && empty($res['ok']) && ($res['status'] ?? '') !== 'skipped') {
                $failed[] = ($a['domains'][0] ?? $r['name']) . ': ' . (string)($res['message'] ?? '');
            }
            if (in_array($r['state'], ['expiring', 'expired'], true)) {
                $expiring[] = sprintf('%s (%s)', $a['domains'][0] ?? $r['name'], $r['state'] === 'expired' ? gettext('expired')
                    : sprintf(gettext('%d days left'), (int)$r['days_left']));
            }
            if (!empty($a['next_renewal'])) {
                $next = $next === null ? (int)$a['next_renewal'] : min($next, (int)$a['next_renewal']);
            }
        }
        $earliest = null;
        foreach ($issued as $r) {
            $earliest = $earliest === null ? (int)$r['expires'] : min($earliest, (int)$r['expires']);
        }
        return [
            'version' => '',
            'entries' => count($rows),
            'last_check' => $last,
            'last_success' => null,
            'expires' => $earliest,
            'error' => Util::redact(implode('; ', $failed)),
            'warning' => !empty($expiring) ? gettext('Renewal due: ') . implode(', ', $expiring) : '',
            'note' => sprintf(gettext('%d of %d certificate(s) issued'), count($issued), count($rows)) .
                ($next ? ' · ' . sprintf(gettext('next renewal %s'), date('Y-m-d', $next)) : ''),
            'extra' => [
                [gettext('Renewed by'), gettext('this scheduler (the ACME client\'s own cron job is off)')],
                [gettext('Renewal window'), sprintf(gettext('%d days before expiry'), (int)(string)(new \OPNsense\PolicyCert\PolicyCert())->acme->renew_days)],
            ],
        ];
    }

    private static function sourceId(string $uuid): string
    {
        return 'c' . str_replace('-', '', $uuid);
    }

    public function details(): array
    {
        $out = [];
        foreach ($this->certs() as $r) {
            $a = $r['acme'];
            $res = $a['result'] ?? null;
            $status = $a['running'] ? 'running' : (!$a['enabled'] ? 'disabled' : ($res && empty($res['ok']) && ($res['status'] ?? '') !== 'skipped'
                ? 'failed' : (empty($r['expires']) ? 'pending' : $r['state'])));
            $out[] = [
                'id' => self::sourceId($a['uuid']),
                'name' => implode(', ', $a['domains']),
                'source' => ($a['challenge'] === 'dns01' ? 'DNS-01 ' . $a['provider_label'] : 'HTTP-01') .
                    ($a['ca'] === 'letsencrypt_test' ? ' (' . gettext('staging') . ')' : ''),
                'version' => $a['ca_label'],
                'date' => $r['expires'] ?: null,
                'renewal' => !empty($a['next_renewal']) ? date('Y-m-d', (int)$a['next_renewal']) : ($a['auto_renew'] ? '' : gettext('off')),
                'checked' => $res['time'] ?? null,
                'status' => $status,
                'error' => Util::redact((string)($res && empty($res['ok']) ? ($res['message'] ?? '') : '')),
                'update' => $a['enabled'] && !$a['running'],
            ];
        }
        return ['columns' => [
            ['name', gettext('Domains')], ['source', gettext('Challenge')], ['date', gettext('Expires')],
            ['status', gettext('Status')],
        ], 'rows' => $out, 'item_action' => 'source'];
    }

    /**
     * scheduled: renew the certificates in their renewal window; manual with a source: request that certificate now
     */
    public function update(bool $manual, array $args = []): array
    {
        $source = (string)($args['source'] ?? '');
        if ($source !== '') {
            foreach ($this->certs() as $r) {
                if (self::sourceId($r['acme']['uuid']) === $source) {
                    return $this->runResult($this->configd('policy_cert issue', [$r['acme']['uuid']], 1800));
                }
            }
            return ['ok' => false, 'message' => 'unknown certificate'];
        }
        $out = $this->configd('policy_cert renew_due', [], 3600);
        $data = json_decode($out, true);
        if (is_array($data) && ($data['status'] ?? '') === 'ok' && empty($data['renewed'])) {
            return ['ok' => true, 'skipped' => true, 'message' => gettext('No certificate is due for renewal.')];
        }
        return $this->runResult($out);
    }

    /** @param string $out JSON of scripts/policy_cert/acme.php ({status, message}) */
    private function runResult(string $out): array
    {
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => false, 'message' => $out === '' ? 'no response (the action failed or timed out)' : Util::redact(substr($out, 0, 500))];
        }
        $status = (string)($data['status'] ?? 'error');
        if ($status === 'busy') {
            return ['ok' => false, 'message' => gettext('Another certificate request is running.')];
        }
        return ['ok' => $status === 'ok', 'skipped' => $status === 'skipped', 'message' => Util::redact((string)($data['message'] ?? ''))];
    }

    /** renewal status and "Renew now" are on System > Certificates; the scheduler keeps renewing */
    public function listed(): bool
    {
        return false;
    }

    public function link(): string
    {
        return $this->installed() ? '/ui/policy_cert' : '/ui/policy_updates#firmware-plugins';
    }

    public function linkLabel(): string
    {
        return $this->installed() ? gettext('System: Certificates') : gettext('System: Firmware & Updates: Firmware');
    }
}
