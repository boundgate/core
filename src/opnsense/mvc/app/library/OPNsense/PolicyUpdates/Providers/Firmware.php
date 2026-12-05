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

use OPNsense\Core\Backend;
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * Firmware: version and "updates available" from the stock firmware status (configd firmware product).
 * "Check now" runs the stock update check (configd firmware probe), upgrades stay on the firmware page.
 * @package OPNsense\PolicyUpdates
 */
class Firmware extends Provider
{
    private $product = null;

    public function id(): string
    {
        return 'firmware';
    }

    public function name(): string
    {
        return gettext('Firmware and packages');
    }

    public function category(): string
    {
        return self::SYSTEM;
    }

    public function description(): string
    {
        return gettext('Operating system, the firewall software and installed packages. Updates are installed on the Firmware tab, never by Update all.');
    }

    public function source(): array
    {
        $p = $this->product();
        return [
            'name' => sprintf(gettext('%s package repository'), $p['product_name'] ?? 'OPNsense'),
            'home' => (string)($p['product_website'] ?? ''),
            'url' => (string)($p['CORE_PACKAGESITE'] ?? ''),
            'licence' => gettext('BSD 2-Clause and the licences of the individual packages'),
            'licence_url' => '/ui/core/license',
            'commercial' => 'yes',
        ];
    }

    private function product(bool $fresh = false): array
    {
        if ($this->product === null || $fresh) {
            $this->product = json_decode(trim((string)(new Backend())->configdRun('firmware product')), true) ?: [];
        }
        return $this->product;
    }

    /** @return array [count of updates, text] */
    private function updates(array $check): array
    {
        $n = count($check['upgrade_packages'] ?? []) + count($check['new_packages'] ?? []) +
            count($check['reinstall_packages'] ?? []) + count($check['downgrade_packages'] ?? []) +
            count($check['remove_packages'] ?? []) + count($check['upgrade_sets'] ?? []);
        if (!empty($check['upgrade_major_version'])) {
            return [$n + 1, sprintf(gettext('Upgrade to %s available'), $check['upgrade_major_version'])];
        }
        return [$n, $n ? sprintf(gettext('%d package update(s) available'), $n) : gettext('Up to date')];
    }

    public function status(): array
    {
        $p = $this->product();
        $check = $p['product_check'] ?? null;
        $version = trim(($p['product_display_version'] ?? $p['product_version'] ?? '') . ' ' . ($p['product_nickname'] ?? ''));
        if (!is_array($check)) {
            return [
                'version' => $version, 'content_date' => null, 'entries' => null, 'size' => null,
                'last_check' => null, 'last_success' => null, 'error' => '',
                'note' => gettext('No update check yet.'),
            ];
        }
        [$count, $text] = $this->updates($check);
        $last = Util::time($check['last_check'] ?? null);
        $error = '';
        if (($check['connection'] ?? 'ok') !== 'ok' || ($check['repository'] ?? 'ok') !== 'ok') {
            $error = sprintf(gettext('Update check failed (connection: %s, repository: %s).'), $check['connection'] ?? '?', $check['repository'] ?? '?');
            /* the pkg error lines name the mirror and the cause (explained by Diagnose in the list) */
            $lines = \OPNsense\PolicyUpdates\Diagnose::firmwareErrors((string)($p['product_mirror'] ?? ''), false);
            if ($lines !== '') {
                $error .= "\n" . $lines;
            }
        }
        return [
            'version' => $version,
            'content_date' => null,
            'entries' => null,
            'size' => null,
            'last_check' => $last,
            'last_success' => $error === '' ? $last : null,
            'error' => $error,
            'warning' => $count > 0 ? $text : '',
            'note' => $count > 0 ? '' : $text,
            'extra' => [
                [gettext('Operating system'), (string)($check['os_version'] ?? '')],
                [gettext('Reboot required'), !empty($check['needs_reboot']) && $check['needs_reboot'] !== '0' ? gettext('yes') : gettext('no')],
                [gettext('Download size'), (string)($check['download_size'] ?? '')],
            ],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $before = (string)($this->product(true)['product_check']['last_check'] ?? '');
        $out = $this->configd('firmware probe', [], 900);
        /* the stock check finishes in the background: wait for its result (new last_check) */
        $deadline = time() + 600;
        do {
            sleep(3);
            $check = $this->product(true)['product_check'] ?? null;
            $now = is_array($check) ? (string)($check['last_check'] ?? '') : '';
        } while (($now === '' || $now === $before) && time() < $deadline);
        if ($now === '' || $now === $before) {
            return ['ok' => false, 'message' => $out === 'OK' ? gettext('The update check did not finish in time (the firmware page may be busy).')
                : gettext('The update check could not be started (the firmware page may be busy).')];
        }
        $status = $this->status();
        if (!empty($status['error'])) {
            return ['ok' => false, 'message' => $status['error']];
        }
        return ['ok' => true, 'message' => (string)($status['warning'] ?: ($status['note'] ?? ''))];
    }

    public function scheduling(): string
    {
        return 'manual';
    }

    /** shown on the Firmware tab and the Overview card, not in the Security Updates list */
    public function listed(): bool
    {
        return false;
    }

    /** "Update all" is security and data only: the firmware check (and any install) stays on the Firmware tab */
    public function inUpdateAll(): bool
    {
        return false;
    }

    public function link(): string
    {
        return '/ui/policy_updates#firmware';
    }

    public function linkLabel(): string
    {
        return gettext('Firmware tab');
    }
}
