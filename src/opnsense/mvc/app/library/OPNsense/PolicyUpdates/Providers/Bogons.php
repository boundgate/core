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
use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\Provider;
use OPNsense\PolicyUpdates\Util;

/**
 * Bogon networks (stock: configd filter update bogons, cron by system.bogons.interval)
 * @package OPNsense\PolicyUpdates
 */
class Bogons extends Provider
{
    private const V4 = '/usr/local/etc/bogons';
    private const V6 = '/usr/local/etc/bogonsv6';
    private const PUBLIC_RANGES = '/usr/local/opnsense/scripts/policy/public_ranges.py';
    private const INTERVALS = ['daily' => 86400, 'weekly' => 604800, 'monthly' => 2592000];

    public function id(): string
    {
        return 'bogons';
    }

    public function name(): string
    {
        return gettext('Bogon networks');
    }

    public function category(): string
    {
        return self::OBJECTS;
    }

    public function description(): string
    {
        return gettext('Unallocated and reserved address ranges, blocked on interfaces with "Block bogon networks".');
    }

    public function source(): array
    {
        return [
            'name' => gettext('OPNsense package mirror (signed set)'),
            'home' => 'https://opnsense.org/',
            'licence' => gettext('Full bogon lists of Team Cymru (free of charge), distributed as a signed set by the OPNsense project.'),
            'licence_url' => 'https://www.team-cymru.com/bogon-networks',
            'commercial' => 'yes',
        ];
    }

    public function status(): array
    {
        $v4 = Util::countLines(self::V4);
        $v6 = Util::countLines(self::V6);
        $mtime = max((int)Util::mtime(self::V4), (int)Util::mtime(self::V6)) ?: null;
        return [
            'version' => '',
            'content_date' => $mtime,
            'entries' => $v4 === null && $v6 === null ? null : (int)$v4 + (int)$v6,
            'size' => (int)Util::size(self::V4) + (int)Util::size(self::V6),
            'last_check' => $mtime,
            'last_success' => $mtime,
            'error' => '',
            'extra' => [[gettext('IPv4 ranges'), (int)$v4], [gettext('IPv6 ranges'), (int)$v6]],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $before = Util::mtime(self::V4);
        $out = $this->configd('filter update bogons', [], 900);
        clearstatcache();
        if (Util::mtime(self::V4) !== $before && is_executable(self::PUBLIC_RANGES)) {
            /* predefined address object Public_IPv4_Ranges follows the list (also checked hourly) */
            exec(self::PUBLIC_RANGES . ' ensure > /dev/null 2>&1');
        }
        if ($out !== 'OK') {
            return ['ok' => false, 'message' => gettext('The bogons update failed (download, signature or firmware lock), see the system log.')];
        }
        return Util::mtime(self::V4) !== $before ? ['ok' => true, 'message' => '']
            : ['ok' => true, 'message' => gettext('Checked, no newer list was installed.')];
    }

    private function interval(): string
    {
        $value = (string)(Config::getInstance()->object()->system->bogons->interval ?? 'monthly');
        return isset(self::INTERVALS[$value]) ? $value : 'monthly';
    }

    public function scheduling(): string
    {
        return 'stock';
    }

    public function nativeInterval(): ?int
    {
        return self::INTERVALS[$this->interval()];
    }

    public function nativeChoices(): array
    {
        return [86400 => gettext('Daily'), 604800 => gettext('Weekly'), 2592000 => gettext('Monthly')];
    }

    public function setNativeInterval(int $seconds): void
    {
        $value = array_search($seconds, self::INTERVALS, true);
        if ($value === false) {
            throw new \InvalidArgumentException('unsupported interval');
        }
        $config = Config::getInstance()->object();
        if (!isset($config->system->bogons)) {
            $config->system->addChild('bogons');
        }
        $config->system->bogons->interval = $value;
        Config::getInstance()->save();
        (new Backend())->configdRun('cron restart');
    }

    public function stockSchedule(): string
    {
        return [
            'daily' => gettext('Daily at 03:01 (built-in)'),
            'weekly' => gettext('Weekly, Sunday 03:01 (built-in)'),
            'monthly' => gettext('Monthly, 1st at 03:01 (built-in)'),
        ][$this->interval()];
    }

    public function stockNext(): ?int
    {
        $t = strtotime('today 03:01');
        switch ($this->interval()) {
            case 'daily':
                return $t > time() ? $t : strtotime('tomorrow 03:01');
            case 'weekly':
                $s = strtotime('sunday 03:01');
                return $s > time() ? $s : strtotime('next sunday 03:01');
            default:
                $m = strtotime(date('Y-m-01') . ' 03:01');
                return $m > time() ? $m : strtotime(date('Y-m-01', strtotime('first day of next month')) . ' 03:01');
        }
    }

    public function maxAge(): int
    {
        return 0;
    }

    public function link(): string
    {
        return '/system_advanced_firewall.php';
    }

    public function linkLabel(): string
    {
        return gettext('Firewall: Settings: Advanced');
    }
}
