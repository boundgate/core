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

namespace OPNsense\PolicyUpdates;

use OPNsense\Base\BaseModel;

/**
 * System > Updates: global schedule and the per item settings of the items owned by the update scheduler.
 * Items whose module has an interval setting of its own keep it there (see the providers).
 * @package OPNsense\PolicyUpdates
 */
class PolicyUpdates extends BaseModel
{
    /**
     * @param string $id item id
     * @return \OPNsense\Base\FieldTypes\ArrayField|null the item node, null when none is stored
     */
    public function itemNode(string $id)
    {
        foreach ($this->items->item->iterateItems() as $node) {
            if ((string)$node->itemid === $id) {
                return $node;
            }
        }
        return null;
    }

    /**
     * @param string $id item id
     * @return array [auto => bool, interval => int seconds (0 = global schedule)]
     */
    public function itemSettings(string $id): array
    {
        $node = $this->itemNode($id);
        if ($node === null) {
            return ['auto' => true, 'interval' => 0];
        }
        return ['auto' => (string)$node->auto === '1', 'interval' => (int)(string)$node->interval];
    }

    /**
     * @param string $id item id
     * @param array $values auto (bool) and / or interval (int seconds, 0 = global)
     */
    public function setItemSettings(string $id, array $values): void
    {
        $node = $this->itemNode($id);
        if ($node === null) {
            $node = $this->items->item->Add();
            $node->itemid = $id;
        }
        if (array_key_exists('auto', $values)) {
            $node->auto = $values['auto'] ? '1' : '0';
        }
        if (array_key_exists('interval', $values)) {
            $node->interval = (int)$values['interval'] > 0 ? (string)(int)$values['interval'] : '';
        }
    }
}
