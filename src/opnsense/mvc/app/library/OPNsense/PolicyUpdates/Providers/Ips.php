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
 * IPS signatures of the intrusion prevention profiles (scripts/policy_ips/update_rules.py via configd policy_ips update)
 * @package OPNsense\PolicyUpdates
 */
class Ips extends Provider
{
    private const DIR = '/var/db/policy_ips';

    public function id(): string
    {
        return 'ips';
    }

    public function name(): string
    {
        return gettext('IPS signatures');
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return gettext('Rule sets of the intrusion prevention profiles. Rule sets that are not free for commercial use are only used when a profile selects them explicitly.');
    }

    public function source(): array
    {
        return [
            'name' => 'Emerging Threats Open, abuse.ch',
            'home' => 'https://rules.emergingthreats.net/',
            'url' => 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz',
            'licence' => gettext('ET Open: GPLv2 / BSD; abuse.ch: CC0. Some rule sets are non-commercial or state no licence (opt-in, see details).'),
            'licence_url' => 'https://rules.emergingthreats.net/OPEN_download_instructions.html',
            'commercial' => 'yes',
        ];
    }

    public function installed(): bool
    {
        return class_exists('\OPNsense\PolicyIps\Engine') && is_file('/usr/local/opnsense/scripts/policy_ips/update_rules.py');
    }

    public function installHint(): string
    {
        return gettext('Needs the intrusion prevention module (Suricata).');
    }

    public function enabled(): bool
    {
        return count(\OPNsense\PolicyIps\Engine::instances()) > 0;
    }

    public function disabledReason(): string
    {
        return gettext('No IPS profile is attached to a firewall policy.');
    }

    private function catalog(): array
    {
        return Util::json(self::DIR . '/catalog.json');
    }

    public function status(): array
    {
        $cat = $this->catalog();
        $total = 0;
        $enabled = 0;
        foreach ($cat['categories'] ?? [] as $c) {
            $total += (int)($c['rules']['total'] ?? 0);
            $enabled += (int)($c['rules']['enabled'] ?? 0);
        }
        $errors = array_map('strval', $cat['errors'] ?? []);
        $versionFile = self::DIR . '/et_version.txt';
        return [
            'version' => (string)($cat['version'] ?? ''),
            'content_date' => Util::mtime($versionFile),
            'entries' => $cat ? $total : null,
            'size' => Util::globSize(self::DIR . '/source/rules/*.rules'),
            'last_check' => isset($cat['updated']) ? (int)$cat['updated'] : null,
            'last_success' => !$errors && isset($cat['updated']) ? (int)$cat['updated'] : Util::mtime($versionFile),
            'error' => Util::redact(implode('; ', $errors)),
            'extra' => [
                [gettext('Rule sets'), count($cat['categories'] ?? [])],
                [gettext('Rules enabled by default'), $enabled],
            ],
        ];
    }

    public function details(): array
    {
        $rows = [];
        foreach ($this->catalog()['categories'] ?? [] as $c) {
            $rows[] = [
                'name' => (string)$c['title'],
                'group' => (string)($c['group'] ?? ''),
                'source' => (string)($c['source'] ?? ''),
                'licence' => (string)($c['licence'] ?? ''),
                'opt_in' => !empty($c['opt_in']),
                'entries' => (int)($c['rules']['total'] ?? 0),
            ];
        }
        usort($rows, fn($a, $b) => [$b['opt_in'], $a['group'], $a['name']] <=> [$a['opt_in'], $b['group'], $b['name']]);
        return ['columns' => [
            ['name', gettext('Rule set')], ['group', gettext('Group')], ['source', gettext('Source')],
            ['licence', gettext('Licence')], ['opt_in', gettext('Opt-in')], ['entries', gettext('Rules')],
        ], 'rows' => $rows];
    }

    public function update(bool $manual, array $args = []): array
    {
        return $this->jsonResult($this->configd('policy_ips update', [], 3600), 'IPS rules');
    }

    public function maxAge(): int
    {
        return 4 * 86400;
    }

    public function link(): string
    {
        return '/ui/policy_ips/ips';
    }

    public function linkLabel(): string
    {
        return gettext('Security Profiles: Intrusion Prevention');
    }
}
