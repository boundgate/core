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

namespace OPNsense\PolicyProxy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\PolicyProxy\Listeners;

/**
 * Shared CRUD of the profile types (web filter, SSL/SSH inspection, antivirus).
 * Ref. = number of objects referencing the profile (OPNsense\Policy\References, listener count without it);
 * the base class refuses to delete referenced profiles.
 * @package OPNsense\PolicyProxy
 */
abstract class ProfileBase extends ApiMutableModelControllerBase
{
    protected static $internalModelClass = 'OPNsense\PolicyProxy\PolicyProxy';

    /** @return string model path, e.g. webfilters.webfilter */
    abstract protected function path(): string;

    /** @return string listener field referencing this type */
    abstract protected function listenerField(): string;

    /** read only profiles can be cloned, not changed */
    protected function isReadOnly($node): bool
    {
        return false;
    }

    /** extra columns of a search row */
    protected function decorate(array $row, $node): array
    {
        return $row;
    }

    public function searchItemAction()
    {
        $mdl = $this->getModel();
        $result = $this->searchBase($this->path(), null, 'name');
        foreach ($result['rows'] as &$row) {
            $node = $mdl->getNodeByReference($this->path() . '.' . $row['uuid']);
            /* where used (policies, DNS services, ...), the shared index of the Ref. columns */
            $row['ref'] = class_exists('OPNsense\\Policy\\References')
                ? \OPNsense\Policy\References::count($this->listenerField(), $row['uuid'])
                : count(Listeners::usedBy($mdl, $this->listenerField(), $row['uuid']));
            $row['readonly'] = $node !== null && $this->isReadOnly($node) ? '1' : '0';
            if ($node !== null) {
                $row = $this->decorate($row, $node);
            }
        }
        return $result;
    }

    public function getItemAction($uuid = null)
    {
        $result = $this->getBase(static::$internalModelName, $this->path(), $uuid);
        if (!empty($result) && $uuid !== null) {
            $node = $this->getModel()->getNodeByReference($this->path() . '.' . $uuid);
            $copy = $this->request->get('fetchmode') === 'copy';
            /* inside the record: the editor only keeps the record, the field is not part of the model */
            $result[static::$internalModelName]['is_readonly'] = $node !== null && $this->isReadOnly($node) && !$copy ? '1' : '0';
            if ($copy && isset($result[static::$internalModelName]['name'])) {
                $result[static::$internalModelName]['name'] .= '_clone';
            }
        }
        return $result;
    }

    protected function overlay(): array
    {
        return [];
    }

    public function addItemAction()
    {
        return $this->addBase(static::$internalModelName, $this->path(), $this->overlay());
    }

    public function setItemAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference($this->path() . '.' . $uuid);
        if ($node !== null && $this->isReadOnly($node)) {
            throw new UserException(
                gettext('This is a read-only profile, clone it to make changes.'),
                gettext('Security Profiles')
            );
        }
        return $this->setBase(static::$internalModelName, $this->path(), $uuid, $this->overlay());
    }

    /**
     * @return array names of the firewall policies selecting a profile (any profile field), empty without the module
     */
    protected static function policyRefs(string $uuid): array
    {
        $names = [];
        if (!class_exists('OPNsense\\Policy\\Policy')) {
            return $names;
        }
        foreach ((new \OPNsense\Policy\Policy())->policies->policy->iterateItems() as $policy) {
            foreach (\OPNsense\Policy\Policy::profileSelections($policy) as $selected) {
                if ($selected === $uuid) {
                    $names[] = (string)$policy->name !== '' ? (string)$policy->name : '#' . (string)$policy->sequence;
                    break;
                }
            }
        }
        return $names;
    }

    public function delItemAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            if (class_exists('OPNsense\\Policy\\References')) {
                \OPNsense\Policy\References::throwInUse(
                    $this->listenerField(),
                    $item,
                    gettext('Security Profiles'),
                    gettext('The profile %1$s is used by: %2$s. Remove it there first.')
                );
            }
            $refs = self::policyRefs($item);
            if (!empty($refs)) {
                throw new UserException(
                    sprintf(gettext('The profile is used by the policies %s, remove it there first.'), implode(', ', $refs)),
                    gettext('Security Profiles')
                );
            }
            $node = $this->getModel()->getNodeByReference($this->path() . '.' . $item);
            if ($node !== null && $this->isReadOnly($node)) {
                throw new UserException(
                    sprintf(gettext('%s is a read-only profile and can not be deleted.'), $node->name),
                    gettext('Security Profiles')
                );
            }
        }
        return $this->delBase($this->path(), $uuid);
    }

    /**
     * every change goes through the item actions (read-only checks)
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Security Profiles'));
    }
}
