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

namespace OPNsense\PolicyThreat\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyThreat\FeedCatalog;
use OPNsense\PolicyThreat\ManagedAliases;

/**
 * IP reputation feeds, each enabled feed is published as managed alias pol_rep_<name>
 * @package OPNsense\PolicyThreat
 */
class FeedsController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['catalog'];

    /* saved changes are applied right away (managed aliases loaded into pf, see autoApplyRun()) */
    use AutoApplyTrait;

    protected static $internalModelName = 'feed';
    protected static $internalModelClass = 'OPNsense\PolicyThreat\PolicyThreat';

    public function searchFeedAction()
    {
        $result = $this->searchBase('feeds.feed', null, 'name');
        $result['rows'] = ManagedAliases::addTableState($result['rows'], ManagedAliases::FEED_PREFIX);
        foreach ($result['rows'] as &$row) {
            $entry = FeedCatalog::get($row['builtin']);
            $row['commercial'] = $entry['commercial'] ?? '';
            $row['warning'] = $entry['warning'] ?? '';
        }
        return $result;
    }

    public function getFeedAction($uuid = null)
    {
        return $this->getBase('feed', 'feeds.feed', $uuid);
    }

    public function addFeedAction()
    {
        /* only the migration creates catalogue feeds */
        return $this->addBase('feed', 'feeds.feed', ['builtin' => '']);
    }

    public function setFeedAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('feeds.feed.' . $uuid);
        if ($node !== null && (string)$node->builtin !== '') {
            /* catalogue feeds keep their identity, their source comes from the catalogue */
            $overlay = ['builtin' => (string)$node->builtin, 'name' => (string)$node->name];
        } else {
            $overlay = ['builtin' => ''];
            ManagedAliases::throwRenameInUse(ManagedAliases::FEED_PREFIX, $node, $this->request->getPost('feed'));
        }
        return $this->setBase('feed', 'feeds.feed', $uuid, $overlay);
    }

    public function delFeedAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            $node = $this->getModel()->getNodeByReference('feeds.feed.' . $item);
            if ($node === null) {
                continue;
            } elseif ((string)$node->builtin !== '') {
                throw new UserException(
                    gettext('Catalogue feeds can not be deleted, disable them instead.'),
                    gettext('Threat feeds')
                );
            }
            ManagedAliases::throwInUse(ManagedAliases::FEED_PREFIX . $node->name);
        }
        return $this->delBase('feeds.feed', $uuid);
    }

    /**
     * toggleBase() saves without validation, so check the licence acknowledgement here
     */
    public function toggleFeedAction($uuid, $enabled = null)
    {
        if ($this->request->isPost()) {
            foreach (explode(',', (string)$uuid) as $item) {
                $node = $this->getModel()->getNodeByReference('feeds.feed.' . $item);
                $enabling = $enabled === '1' || ($enabled === null && $node !== null && empty((string)$node->enabled));
                if (
                    $node !== null && $enabling && empty((string)$node->licence_ack) &&
                    FeedCatalog::requiresAck((string)$node->builtin)
                ) {
                    throw new UserException(
                        sprintf(gettext('Open feed %s and acknowledge its licence terms before enabling it.'), $node->name),
                        gettext('Threat feeds')
                    );
                }
            }
        }
        return $this->toggleBase('feeds.feed', $uuid, $enabled);
    }

    /**
     * @return array catalogue (licence, warnings, sources) indexed by id, used by the dialog
     */
    public function catalogAction()
    {
        return FeedCatalog::FEEDS;
    }

    /**
     * @return array pf table-entries limit and current usage
     */
    public function statsAction()
    {
        $stats = ManagedAliases::tableStats();
        return ['limit' => $stats['limit'], 'used' => $stats['used']];
    }

    /**
     * The inherited whole-model setter bypasses the per item overlays (catalogue identity, rename checks),
     * every change goes through the item actions instead.
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Threat feeds'));
    }

    /**
     * load the changed aliases into pf
     */
    public function applyAction()
    {
        if ($this->request->isPost()) {
            return ['status' => ManagedAliases::apply()];
        }
        return ['status' => 'error'];
    }

    /**
     * apply on save: the managed aliases (and the filter) are loaded like applyAction() does
     * @return array
     */
    protected function autoApplyRun(): array
    {
        try {
            $status = ManagedAliases::apply();
        } catch (\Throwable $e) {
            return ['applied' => false, 'apply_error' => $e->getMessage()];
        }
        return $status === 'ok' ? ['applied' => true] : ['applied' => false, 'apply_error' => (string)$status];
    }

    /**
     * keep the managed aliases in sync with the feeds before persisting
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        ManagedAliases::sync($this->getModel());
        return parent::save($validateFullModel, $disable_validation);
    }
}
