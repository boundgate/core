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

use OPNsense\PolicyUpdates\Util;

/**
 * A user made URL table / URL JSON / URL alias (Firewall: Aliases). Aliases managed by the policy modules
 * (threat feeds, geography, internet services) are listed by their own items.
 * @package OPNsense\PolicyUpdates
 */
class UrlAlias extends AliasTable
{
    private const MANAGED = ['pol_rep_', 'pol_geo_', '__isdb', '__'];
    private $uuid;
    private $alias;

    public function __construct(string $uuid, array $alias)
    {
        $this->uuid = $uuid;
        $this->alias = $alias;
    }

    /** @return UrlAlias[] */
    public static function all(): array
    {
        $result = [];
        if (!class_exists('\OPNsense\Firewall\Alias')) {
            return $result;
        }
        foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $uuid => $alias) {
            $type = (string)$alias->type;
            $name = (string)$alias->name;
            if (!in_array($type, ['url', 'urltable', 'urljson'], true)) {
                continue;
            }
            foreach (self::MANAGED as $prefix) {
                if (strpos($name, $prefix) === 0) {
                    continue 2;
                }
            }
            $result[] = new self($uuid, [
                'name' => $name,
                'type' => $type,
                'enabled' => (string)$alias->enabled !== '0',
                'updatefreq' => (string)$alias->updatefreq,
                'description' => (string)$alias->description,
                'urls' => preg_split('/[\s,]+/', (string)$alias->content, -1, PREG_SPLIT_NO_EMPTY),
            ]);
        }
        return $result;
    }

    public function id(): string
    {
        return 'alias_' . substr(preg_replace('/[^a-z0-9_]/', '_', strtolower($this->alias['name'])), 0, 26);
    }

    public function name(): string
    {
        return sprintf(gettext('URL table: %s'), $this->alias['name']);
    }

    public function category(): string
    {
        return self::OBJECTS;
    }

    public function description(): string
    {
        $types = ['url' => gettext('URL (IPs)'), 'urltable' => gettext('URL Table (IPs)'), 'urljson' => gettext('URL Table in JSON format (IPs)')];
        return trim(($types[$this->alias['type']] ?? $this->alias['type']) . '. ' . $this->alias['description']);
    }

    protected function aliasName(): string
    {
        return $this->alias['name'];
    }

    protected function updatefreq(): string
    {
        return $this->alias['type'] === 'url' ? '' : $this->alias['updatefreq'];
    }

    protected function urls(): array
    {
        return $this->alias['urls'];
    }

    public function enabled(): bool
    {
        return $this->alias['enabled'];
    }

    public function disabledReason(): string
    {
        return gettext('The alias is disabled.');
    }

    public function source(): array
    {
        return parent::source() + ['licence' => gettext('Your own source: check its terms.')];
    }

    public function nativeChoices(): array
    {
        /* plain URL aliases have no refresh frequency */
        return $this->alias['type'] === 'url' ? [] : parent::nativeChoices();
    }

    public function setNativeInterval(int $seconds): void
    {
        if (!isset($this->nativeChoices()[$seconds])) {
            throw new \InvalidArgumentException('unsupported interval');
        }
        $mdl = new \OPNsense\Firewall\Alias();
        $node = $mdl->getNodeByReference('aliases.alias.' . $this->uuid);
        if ($node === null) {
            throw new \InvalidArgumentException('alias not found');
        }
        $node->updatefreq = self::days($seconds);
        foreach ($mdl->performValidation() as $msg) {
            throw new \InvalidArgumentException((string)$msg->getMessage());
        }
        $mdl->serializeToConfig(false, true);
        $this->reloadTables();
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
