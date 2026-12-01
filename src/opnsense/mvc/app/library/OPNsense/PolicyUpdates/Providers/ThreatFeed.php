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

use OPNsense\PolicyThreat\FeedCatalog;
use OPNsense\PolicyThreat\ManagedAliases;
use OPNsense\PolicyUpdates\Util;

/**
 * One threat feed (IP reputation list) of Policy & Objects: Threat Feeds, a managed URL table alias pol_rep_<name>.
 * The refresh frequency is the feed setting (days, the catalogue sets a minimum per feed).
 * @package OPNsense\PolicyUpdates
 */
class ThreatFeed extends AliasTable
{
    private $uuid;
    private $feed;

    /**
     * @param string $uuid feed uuid
     * @param array $feed name, builtin, enabled, updatefreq, description, url
     */
    public function __construct(string $uuid, array $feed)
    {
        $this->uuid = $uuid;
        $this->feed = $feed;
    }

    /**
     * @return ThreatFeed[] one provider per feed of the PolicyThreat model (enabled ones first)
     */
    public static function all(): array
    {
        $result = [];
        if (!class_exists('\OPNsense\PolicyThreat\PolicyThreat')) {
            return $result;
        }
        foreach ((new \OPNsense\PolicyThreat\PolicyThreat())->feeds->feed->iterateItems() as $uuid => $feed) {
            if ((string)$feed->enabled !== '1') {
                continue;
            }
            $result[] = new self($uuid, [
                'name' => (string)$feed->name,
                'builtin' => (string)$feed->builtin,
                'enabled' => (string)$feed->enabled === '1',
                'updatefreq' => (string)$feed->updatefreq,
                'description' => (string)$feed->description,
                'urls' => FeedCatalog::source($feed)[0],
            ]);
        }
        return $result;
    }

    public function id(): string
    {
        return 'feed_' . substr(preg_replace('/[^a-z0-9_]/', '_', strtolower($this->feed['name'])), 0, 27);
    }

    public function name(): string
    {
        $entry = FeedCatalog::get($this->feed['builtin']);
        return sprintf(gettext('Threat feed: %s'), $entry['name'] ?? ($this->feed['description'] ?: $this->feed['name']));
    }

    public function category(): string
    {
        return self::SECURITY;
    }

    public function description(): string
    {
        return sprintf(gettext('IP reputation list, address object %s.'), $this->feed['name']);
    }

    protected function aliasName(): string
    {
        return ManagedAliases::FEED_PREFIX . $this->feed['name'];
    }

    protected function updatefreq(): string
    {
        return $this->feed['updatefreq'];
    }

    protected function urls(): array
    {
        return $this->feed['urls'];
    }

    public function enabled(): bool
    {
        return $this->feed['enabled'];
    }

    public function source(): array
    {
        $entry = FeedCatalog::get($this->feed['builtin']);
        $src = parent::source();
        if ($entry !== null) {
            $src['licence'] = $entry['licence'];
            $src['licence_url'] = $entry['licence_url'];
            $src['commercial'] = $entry['commercial'];
        } else {
            $src['licence'] = gettext('Custom feed: check the terms of the provider.');
        }
        return $src;
    }

    public function nativeChoices(): array
    {
        $min = (float)(FeedCatalog::get($this->feed['builtin'])['min_updatefreq'] ?? 0.04);
        return array_filter(parent::nativeChoices(), fn($seconds) => $seconds / 86400 >= $min - 0.002, ARRAY_FILTER_USE_KEY);
    }

    public function setNativeInterval(int $seconds): void
    {
        if (!isset($this->nativeChoices()[$seconds])) {
            throw new \InvalidArgumentException(gettext('This interval is not allowed for this feed.'));
        }
        $mdl = new \OPNsense\PolicyThreat\PolicyThreat();
        $node = $mdl->getNodeByReference('feeds.feed.' . $this->uuid);
        if ($node === null) {
            throw new \InvalidArgumentException('feed not found');
        }
        $node->updatefreq = $seconds === 3600 ? '0.04' : self::days($seconds);
        foreach ($mdl->performValidation() as $msg) {
            throw new \InvalidArgumentException((string)$msg->getMessage());
        }
        ManagedAliases::sync($mdl);
        $mdl->serializeToConfig(false, true);
        $this->reloadTables();
    }

    /** the catalogue minimum refresh interval is also the provider's rate limit (e.g. Spamhaus: once a day) */
    public function minManualInterval(): int
    {
        $min = (float)(FeedCatalog::get($this->feed['builtin'])['min_updatefreq'] ?? 0);
        return (int)round($min * 86400);
    }

    public function link(): string
    {
        return '/ui/policy_threat/feeds';
    }

    public function linkLabel(): string
    {
        return gettext('Policy & Objects: Threat Feeds');
    }
}
