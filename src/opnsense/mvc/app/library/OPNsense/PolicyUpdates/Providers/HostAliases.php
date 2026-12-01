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
use OPNsense\PolicyUpdates\Util;

/**
 * FQDN host aliases: hostnames in host aliases are resolved by the stock alias updater every
 * "aliasesresolveinterval" seconds (default 300). "Update now" re-resolves all of them.
 * @package OPNsense\PolicyUpdates
 */
class HostAliases extends Provider
{
    private $aliases = null;

    public function id(): string
    {
        return 'hosts';
    }

    public function name(): string
    {
        return gettext('FQDN addresses');
    }

    public function category(): string
    {
        return self::OBJECTS;
    }

    public function description(): string
    {
        return gettext('Host aliases with hostnames, resolved to addresses by the firewall.');
    }

    public function source(): array
    {
        return ['name' => gettext('DNS (the firewall\'s resolver)'), 'licence' => '-'];
    }

    /** @return array name => [hostnames, enabled] */
    private function aliases(): array
    {
        if ($this->aliases === null) {
            $this->aliases = [];
            if (class_exists('\OPNsense\Firewall\Alias')) {
                foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $alias) {
                    if ((string)$alias->type !== 'host' || (string)$alias->enabled === '0') {
                        continue;
                    }
                    $hosts = array_values(array_filter(
                        preg_split('/[\s,]+/', (string)$alias->content, -1, PREG_SPLIT_NO_EMPTY),
                        fn($v) => filter_var(explode('/', $v)[0], FILTER_VALIDATE_IP) === false && preg_match('/[a-z]/i', $v)
                    ));
                    if ($hosts) {
                        $this->aliases[(string)$alias->name] = $hosts;
                    }
                }
            }
        }
        return $this->aliases;
    }

    public function enabled(): bool
    {
        return count($this->aliases()) > 0;
    }

    public function disabledReason(): string
    {
        return gettext('No host alias contains a hostname.');
    }

    public function updatable(): bool
    {
        return $this->enabled();
    }

    private function interval(): int
    {
        $v = (int)(string)(Config::getInstance()->object()->system->aliasesresolveinterval ?? 0);
        return $v > 0 ? $v : 300;
    }

    public function status(): array
    {
        $checked = null;
        $entries = 0;
        $errors = [];
        $logErrors = AliasTable::logErrors();
        foreach ($this->aliases() as $name => $hosts) {
            $c = Util::mtime(AliasTable::TABLES . '/' . $name . '.md5.txt');
            $checked = $c !== null ? max((int)$checked, $c) : $checked;
            $n = (int)Util::countLines(AliasTable::TABLES . '/' . $name . '.txt');
            $entries += $n;
            if (isset($logErrors[$name]) && ($c === null || $logErrors[$name][0] >= $c - 5)) {
                $errors[] = $name . ': ' . $logErrors[$name][1];
            } elseif ($c !== null && $n === 0) {
                $errors[] = sprintf(gettext('%s: no address resolved'), $name);
            }
        }
        return [
            'version' => '',
            'content_date' => $checked,
            'entries' => $this->enabled() ? $entries : null,
            'size' => null,
            'last_check' => $checked,
            'last_success' => $checked,
            'error' => implode('; ', $errors),
            'extra' => [[gettext('Host aliases with hostnames'), count($this->aliases())]],
        ];
    }

    public function details(): array
    {
        $rows = [];
        foreach ($this->aliases() as $name => $hosts) {
            $file = AliasTable::TABLES . '/' . $name . '.txt';
            $addrs = array_values(array_filter(array_map('trim', explode("\n", (string)@file_get_contents($file)))));
            $rows[] = [
                'name' => $name,
                'hosts' => implode(', ', $hosts),
                'addresses' => implode(', ', array_slice($addrs, 0, 12)) . (count($addrs) > 12 ? ', …' : ''),
                'entries' => count($addrs),
                'checked' => Util::mtime(AliasTable::TABLES . '/' . $name . '.md5.txt'),
                'status' => count($addrs) ? 'ok' : 'failed',
            ];
        }
        return ['columns' => [
            ['name', gettext('Alias')], ['hosts', gettext('Hostnames')], ['addresses', gettext('Addresses')],
            ['checked', gettext('Resolved')], ['status', gettext('Status')],
        ], 'rows' => $rows];
    }

    public function update(bool $manual, array $args = []): array
    {
        $names = array_keys($this->aliases());
        if (!$names) {
            return ['ok' => true, 'skipped' => true, 'message' => $this->disabledReason()];
        }
        $data = json_decode($this->configd('policy_updates alias', [implode(',', $names)], 1800), true);
        if (!is_array($data)) {
            return ['ok' => false, 'message' => gettext('The alias updater did not answer.')];
        }
        $failed = [];
        $total = 0;
        foreach ($data['aliases'] ?? [] as $name => $a) {
            $total += (int)($a['entries'] ?? 0);
            if (!empty($a['error']) || empty($a['entries'])) {
                $failed[] = $name . ': ' . (!empty($a['error']) ? $a['error'] : gettext('no address resolved'));
            }
        }
        return $failed
            ? ['ok' => false, 'message' => Util::redact(implode('; ', $failed))]
            : ['ok' => true, 'message' => sprintf(gettext('%d addresses resolved.'), $total)];
    }

    public function scheduling(): string
    {
        return 'stock';
    }

    public function stockSchedule(): string
    {
        return sprintf(gettext('Every %d seconds (stock alias updater, Firewall: Settings: Advanced)'), $this->interval());
    }

    public function stockNext(): ?int
    {
        $status = $this->status();
        return $this->enabled() ? max(time() + 60, (int)$status['last_check'] + $this->interval() + 60) : null;
    }

    public function maxAge(): int
    {
        return $this->enabled() ? max(3600, 4 * $this->interval()) : 0;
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
