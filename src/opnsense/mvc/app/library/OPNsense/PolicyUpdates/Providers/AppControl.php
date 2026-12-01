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

/**
 * Application Control catalogue (scripts/policy_appcontrol/appctl.py via configd policy_appcontrol update): the
 * catalogue ships with the plugin; with a catalogue URL configured a newer valid catalogue is downloaded. The
 * update also checks which referenced ET Open signatures the downloaded rule sets provide, and the inspection
 * instances are regenerated so a new catalogue takes effect.
 * @package OPNsense\PolicyUpdates
 */
class AppControl extends Provider
{
    public function id(): string
    {
        return 'appcontrol';
    }

    public function name(): string
    {
        return gettext('Application signatures');
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return gettext('Application catalogue of the Application Control profiles: server names, protocols, signature references and address lists per application.');
    }

    public function source(): array
    {
        return [
            'name' => gettext('Curated catalogue shipped with the plugin (vendor-published server names), ET Open signature references, Internet Service Database'),
            'licence' => gettext('Catalogue: BSD-2-Clause like the plugin; referenced ET Open signatures: GPLv2 / BSD, downloaded by this firewall.'),
            'commercial' => 'yes',
        ];
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\PolicyAppControl\Service') && is_file('/usr/local/opnsense/scripts/policy_appcontrol/appctl.py');
    }

    public function installHint(): string
    {
        return gettext('Needs the Application Control module.');
    }

    public function enabled(): bool
    {
        return count(\OPNsense\PolicyAppControl\Service::instances()) > 0;
    }

    public function disabledReason(): string
    {
        return gettext('No Application Control profile is attached to a firewall policy.');
    }

    public function status(): array
    {
        $st = \OPNsense\PolicyAppControl\Service::status();
        $sig = $st['signatures'] ?? [];
        return [
            'version' => (string)($st['version'] ?? ''),
            'content_date' => !empty($st['updated']) ? (int)$st['updated'] : null,
            'entries' => isset($st['apps']) ? (int)$st['apps'] : null,
            'last_check' => !empty($st['checked']) ? (int)$st['checked'] : null,
            'last_success' => empty($st['error']) && !empty($st['checked']) ? (int)$st['checked'] : null,
            'error' => (string)($st['error'] ?? ''),
            'note' => ($st['origin'] ?? '') === 'update' ? gettext('downloaded catalogue') : gettext('shipped catalogue'),
            'extra' => [
                [gettext('Categories'), (int)($st['categories'] ?? 0)],
                [gettext('Referenced signatures available'), sprintf('%d / %d', (int)($sig['available'] ?? 0), (int)($sig['referenced'] ?? 0))],
            ],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        \OPNsense\PolicyAppControl\Service::exportSettings();
        $res = $this->jsonResult($this->configd('policy_appcontrol update', [$manual ? 'force' : ''], 600), 'Application catalogue');
        if ($res['ok'] && $this->enabled()) {
            \OPNsense\PolicyAppControl\Service::apply();
        }
        return $res;
    }

    public function recommendedInterval(): int
    {
        return 86400;
    }

    public function maxAge(): int
    {
        return 30 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_appcontrol/signatures';
    }

    public function linkLabel(): string
    {
        return gettext('Security Profiles: Application Signatures');
    }
}
