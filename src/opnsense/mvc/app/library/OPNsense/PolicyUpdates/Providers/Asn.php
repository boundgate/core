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
 * AS number to prefix table of the stock ASN aliases (/usr/local/share/bgp/asn.csv). The stock code downloads it
 * at most once a day, when an ASN alias is resolved or the Internet Service Database updates its "asn" source.
 * @package OPNsense\PolicyUpdates
 */
class Asn extends Provider
{
    private const FILE = '/usr/local/share/bgp/asn.csv';

    public function id(): string
    {
        return 'asn';
    }

    public function name(): string
    {
        return gettext('ASN database');
    }

    public function category(): string
    {
        return self::NETWORK;
    }

    public function description(): string
    {
        return gettext('Prefixes announced by each autonomous system, used by ASN aliases and ASN based internet services.');
    }

    public function source(): array
    {
        return [
            'name' => gettext('OPNsense rulesets mirror'),
            'home' => 'https://rulesets.opnsense.org/',
            'url' => 'https://rulesets.opnsense.org/alias/asn.gz',
            'licence' => gettext('Provided by the OPNsense project for its ASN aliases; no separate licence is published.'),
            'licence_url' => '',
            'commercial' => 'unknown',
        ];
    }

    private function asnAliases(): int
    {
        $count = 0;
        if (class_exists('\OPNsense\Firewall\Alias')) {
            foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $alias) {
                $count += (string)$alias->type === 'asn' && (string)$alias->enabled !== '0' ? 1 : 0;
            }
        }
        return $count;
    }

    private function isdb(): bool
    {
        return class_exists('\OPNsense\PolicyIsdb\Catalog') && isset(\OPNsense\PolicyIsdb\Catalog::sources()['asn']);
    }

    public function enabled(): bool
    {
        return $this->asnAliases() > 0 || $this->isdb() || is_file(self::FILE);
    }

    public function disabledReason(): string
    {
        return gettext('No ASN alias uses it.');
    }

    public function status(): array
    {
        $mtime = Util::mtime(self::FILE);
        return [
            'version' => $mtime ? date('Y-m-d', $mtime) : '',
            'content_date' => $mtime,
            'entries' => Util::countLines(self::FILE),
            'size' => Util::size(self::FILE),
            'last_check' => $mtime,
            'last_success' => $mtime,
            'error' => '',
            'extra' => [[gettext('ASN aliases'), $this->asnAliases()]],
        ];
    }

    public function update(bool $manual, array $args = []): array
    {
        $before = Util::mtime(self::FILE);
        if ($this->isdb()) {
            $res = $this->jsonResult($this->configd('policy_isdb update', ['force', 'asn'], 1800), 'ASN');
        } else {
            $out = $this->configd('filter refresh_aliases', [], 1800);
            $res = $this->jsonResult($out, 'aliases');
        }
        clearstatcache();
        $after = Util::mtime(self::FILE);
        if ($res['ok'] && $after === $before && $after !== null && time() - $after < 86400) {
            return ['ok' => true, 'skipped' => true, 'message' => gettext('Up to date: the stock updater downloads this table at most once a day.')];
        }
        if (!$res['ok'] && $after === null) {
            return $res;
        }
        return $after !== null && $after !== $before ? ['ok' => true, 'message' => ''] : $res;
    }

    public function scheduling(): string
    {
        return 'stock';
    }

    public function stockSchedule(): string
    {
        return gettext('Daily (stock ASN alias updater / Internet Service Database)');
    }

    public function stockNext(): ?int
    {
        $mtime = Util::mtime(self::FILE);
        return $mtime ? max(time() + 60, $mtime + 86400) : null;
    }

    public function maxAge(): int
    {
        return 7 * 86400;
    }

    public function link(): string
    {
        return '/ui/firewall/alias';
    }

    public function linkLabel(): string
    {
        return gettext('Firewall: Aliases');
    }
}
