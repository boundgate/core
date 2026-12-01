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

namespace OPNsense\PolicyThreat;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Firewall\Alias;

/**
 * IP reputation feeds and geography objects, each one is published as a managed firewall alias
 * (see ManagedAliases), so policies can use them as address objects.
 * @package OPNsense\PolicyThreat
 */
class PolicyThreat extends BaseModel
{
    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $aliases = null;

        foreach ($this->feeds->feed->iterateItems() as $feed) {
            if (!$validateFullModel && !$feed->isFieldChanged()) {
                continue;
            }
            $builtin = (string)$feed->builtin;
            $entry = FeedCatalog::get($builtin);
            if ($builtin !== '' && $entry === null) {
                $messages->appendMessage(new Message(
                    gettext('This feed is no longer part of the catalogue, delete it or add it again as custom feed.'),
                    $feed->name->__reference
                ));
            } elseif ($entry !== null) {
                if (!empty((string)$feed->enabled) && FeedCatalog::requiresAck($builtin) && empty((string)$feed->licence_ack)) {
                    $messages->appendMessage(new Message(
                        gettext('This feed is not licensed for unrestricted commercial use, acknowledge its licence terms to enable it.'),
                        $feed->licence_ack->__reference
                    ));
                }
                if ((float)(string)$feed->updatefreq < $entry['min_updatefreq']) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The provider allows at most one download every %s days.'), $entry['min_updatefreq']),
                        $feed->updatefreq->__reference
                    ));
                }
            } else {
                if ((string)$feed->url === '') {
                    $messages->appendMessage(new Message(
                        gettext('A custom feed requires at least one URL.'),
                        $feed->url->__reference
                    ));
                }
                if ((string)$feed->format == 'json' && (string)$feed->path_expression === '') {
                    $messages->appendMessage(new Message(
                        gettext('A JSON feed requires a path expression selecting the addresses, e.g. .cidr'),
                        $feed->path_expression->__reference
                    ));
                }
            }
            $aliases = $aliases ?? new Alias();
            $this->checkAliasName($messages, $aliases, ManagedAliases::FEED_PREFIX . $feed->name, $feed->name);
        }

        foreach ($this->geo->set->iterateItems() as $set) {
            if ($validateFullModel || $set->isFieldChanged()) {
                $aliases = $aliases ?? new Alias();
                $this->checkAliasName($messages, $aliases, ManagedAliases::GEO_PREFIX . $set->name, $set->name);
            }
        }

        return $messages;
    }

    /**
     * user aliases with the name of a managed alias are never touched, refuse the object instead
     */
    private function checkAliasName($messages, Alias $aliases, string $alias_name, $field)
    {
        $alias = $aliases->getByName($alias_name);
        if ($alias !== null && !ManagedAliases::isManaged($alias)) {
            $messages->appendMessage(new Message(
                sprintf(gettext('An alias named %s already exists, choose another name.'), $alias_name),
                $field->__reference
            ));
        }
    }
}
