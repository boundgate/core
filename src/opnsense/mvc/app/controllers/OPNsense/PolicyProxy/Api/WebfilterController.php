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

use OPNsense\Core\Config;
use OPNsense\PolicyProxy\Catalog;
use OPNsense\PolicyProxy\PolicyProxy;

/**
 * Security Profiles: Web Filter (URL categories, static URL filter)
 * @package OPNsense\PolicyProxy
 */
class WebfilterController extends ProfileBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['authGroups', 'categories'];

    protected static $internalModelName = 'webfilter';

    protected function path(): string
    {
        return 'webfilters.webfilter';
    }

    protected function listenerField(): string
    {
        return 'webfilter';
    }

    protected function decorate(array $row, $node): array
    {
        $row['blocked'] = count(Catalog::split((string)$node->block_categories));
        $row['monitored'] = count(Catalog::split((string)$node->monitor_categories));
        $row['warned'] = count(Catalog::split((string)$node->warning_categories));
        $row['authenticated'] = count(Catalog::split((string)$node->auth_categories));
        $row['url_rules'] = count(PolicyProxy::parseUrlFilter((string)$node->url_filter));
        return $row;
    }

    /**
     * the override password is stored as a hash and never sent back: the editor gets an empty field and
     * "override_password_set"
     */
    public function getItemAction($uuid = null)
    {
        $result = parent::getItemAction($uuid);
        if (isset($result[static::$internalModelName]['override_password'])) {
            $copy = $this->request->get('fetchmode') === 'copy';
            $stored = $result[static::$internalModelName]['override_password'];
            $result[static::$internalModelName]['override_password_set'] = !$copy && $stored !== '' ? '1' : '0';
            $result[static::$internalModelName]['override_password'] = '';
        }
        return $result;
    }

    public function addItemAction()
    {
        $this->hashOverridePassword(null);
        return parent::addItemAction();
    }

    public function setItemAction($uuid)
    {
        $this->hashOverridePassword($uuid);
        return parent::setItemAction($uuid);
    }

    /**
     * posted override password: a new one is replaced by its PBKDF2-SHA256 hash (verified by portal.py), an empty
     * one keeps the stored hash ("override_password_clear" removes it)
     */
    private function hashOverridePassword(?string $uuid): void
    {
        $post = $_POST[static::$internalModelName] ?? null;
        if (!is_array($post)) {
            return;
        }
        $clear = !empty($post['override_password_clear']);
        unset($post['override_password_set'], $post['override_password_clear']);
        $password = (string)($post['override_password'] ?? '');
        if ($password !== '') {
            $salt = random_bytes(16);
            $post['override_password'] = sprintf(
                'pbkdf2-sha256$%d$%s$%s',
                self::PBKDF2_ROUNDS,
                base64_encode($salt),
                base64_encode(hash_pbkdf2('sha256', $password, $salt, self::PBKDF2_ROUNDS, 32, true))
            );
        } elseif ($clear) {
            $post['override_password'] = '';
        } else {
            $node = $uuid !== null ? $this->getModel()->getNodeByReference($this->path() . '.' . $uuid) : null;
            $post['override_password'] = $node !== null ? (string)$node->override_password : '';
        }
        $_POST[static::$internalModelName] = $post;
    }

    private const PBKDF2_ROUNDS = 200000;

    /**
     * @return array {options: [{value, label}]} user groups of User & Authentication (firewall users, not the
     *         stock groups of the administrators) for the Authenticate action and the override sign-in
     */
    public function authGroupsAction()
    {
        $options = [];
        if (class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            foreach ((new \OPNsense\PolicyUser\PolicyUser())->groups->group->iterateItems() as $group) {
                $name = (string)$group->name;
                $descr = trim((string)$group->comments);
                $type = (string)$group->type === 'guest' ? gettext('Guest') : '';
                $extra = implode(', ', array_filter([$type, $descr]));
                $options[] = ['value' => $name, 'label' => $extra !== '' ? "{$name} ({$extra})" : $name];
            }
        }
        usort($options, fn($a, $b) => strcasecmp($a['value'], $b['value']));
        return ['options' => $options];
    }

    /**
     * @return array category catalogue (groups, categories, source and licence) and the database state
     */
    public function categoriesAction()
    {
        $catalog = Catalog::get();
        $catalog['database'] = Catalog::status();
        return $catalog;
    }
}
