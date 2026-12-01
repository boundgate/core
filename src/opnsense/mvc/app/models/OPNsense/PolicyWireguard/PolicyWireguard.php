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

namespace OPNsense\PolicyWireguard;

use OPNsense\Base\BaseModel;

/**
 * Side data of the stock WireGuard records (VPN > WireGuard): one "instance" per stock instance (server uuid) and
 * one "peer" per stock peer (client uuid). Records are created on demand and dropped when the stock record is gone.
 */
class PolicyWireguard extends BaseModel
{
    /**
     * @return object|null side record of a stock instance
     */
    public function instanceOf(string $serverUuid, bool $create = false)
    {
        foreach ($this->instances->instance->iterateItems() as $node) {
            if ((string)$node->server === $serverUuid) {
                return $node;
            }
        }
        if (!$create) {
            return null;
        }
        $node = $this->instances->instance->Add();
        $node->server = $serverUuid;
        return $node;
    }

    /**
     * @return object|null side record of a stock peer
     */
    public function peerOf(string $clientUuid, bool $create = false)
    {
        foreach ($this->peers->peer->iterateItems() as $node) {
            if ((string)$node->client === $clientUuid) {
                return $node;
            }
        }
        if (!$create) {
            return null;
        }
        $node = $this->peers->peer->Add();
        $node->client = $clientUuid;
        return $node;
    }

    /**
     * drop side records of stock records that no longer exist
     * @return bool something was removed
     */
    public function prune(array $serverUuids, array $clientUuids): bool
    {
        $removed = false;
        foreach ($this->instances->instance->iterateItems() as $uuid => $node) {
            if (!in_array((string)$node->server, $serverUuids, true)) {
                $this->instances->instance->del($uuid);
                $removed = true;
            }
        }
        foreach ($this->peers->peer->iterateItems() as $uuid => $node) {
            if (!in_array((string)$node->client, $clientUuids, true)) {
                $this->peers->peer->del($uuid);
                $removed = true;
            }
        }
        return $removed;
    }
}
