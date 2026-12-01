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

namespace OPNsense\PolicyProxy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Proxy-based inspection profiles (reference firewall "Security Profiles": Web Filter, SSL/SSH Inspection, AntiVirus,
 * File Filter; AntiVirus, Web Filter and File Filter profiles also serve flow-based policies, see PolicyIps)
 * and the listeners (port pairs) policies redirect to, see Listeners.
 * @package OPNsense\PolicyProxy
 */
class PolicyProxy extends BaseModel
{
    public const URL_ACTIONS = ['allow', 'block', 'monitor'];
    public const URL_TYPES = ['simple', 'wildcard', 'regex'];
    /* category lists of a web filter profile, by action (a category is in at most one) */
    public const CATEGORY_LISTS = [
        'block_categories' => 'block', 'auth_categories' => 'authenticate',
        'warning_categories' => 'warning', 'monitor_categories' => 'monitor',
    ];
    public const MAX_WARN_DURATION = 86399;

    /**
     * @param string $text duration like 5m, 1h30m, 45s
     * @return int seconds, 0 when invalid
     */
    public static function durationSeconds(string $text): int
    {
        if (!preg_match('/^(?=.*[0-9])(?:([0-9]{1,2})h)?(?:([0-9]{1,4})m)?(?:([0-9]{1,5})s)?$/', trim($text), $m)) {
            return 0;
        }
        return (int)($m[1] ?? 0) * 3600 + (int)($m[2] ?? 0) * 60 + (int)($m[3] ?? 0);
    }

    /**
     * @param string $text <category>=<minutes>, comma separated
     * @return array category => minutes
     */
    public static function parseQuota(string $text): array
    {
        $result = [];
        foreach (array_filter(array_map('trim', explode(',', $text))) as $item) {
            [$cat, $minutes] = array_pad(explode('=', $item, 2), 2, '');
            if ($cat !== '' && ctype_digit($minutes)) {
                $result[$cat] = (int)$minutes;
            }
        }
        return $result;
    }

    /**
     * @param string $text <category>=<group>|<group>, comma separated (auth_category_groups)
     * @return array category => [groups]
     */
    public static function parseAuthGroups(string $text): array
    {
        $result = [];
        foreach (array_filter(array_map('trim', explode(',', $text))) as $item) {
            [$cat, $groups] = array_pad(explode('=', $item, 2), 2, '');
            $groups = array_values(array_unique(array_filter(array_map('trim', explode('|', $groups)))));
            if ($cat !== '' && !empty($groups)) {
                $result[$cat] = $groups;
            }
        }
        return $result;
    }

    /**
     * @param string $text one rule per line: <action> <type> <pattern>
     * @param array|null $errors receives "line n: reason" messages
     * @return array list of [action, type, pattern]
     */
    public static function parseUrlFilter(string $text, ?array &$errors = null): array
    {
        $errors = [];
        $result = [];
        foreach (preg_split('/\r?\n/', $text) as $idx => $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $parts = preg_split('/\s+/', $line, 3);
            if (count($parts) != 3 || !in_array($parts[0], self::URL_ACTIONS) || !in_array($parts[1], self::URL_TYPES)) {
                $errors[] = sprintf(gettext('line %d: expected "<allow|block|monitor> <simple|wildcard|regex> <pattern>"'), $idx + 1);
                continue;
            }
            if ($parts[1] == 'regex' && @preg_match('/' . str_replace('/', '\/', $parts[2]) . '/', '') === false) {
                $errors[] = sprintf(gettext('line %d: invalid regular expression'), $idx + 1);
                continue;
            }
            if ($parts[1] != 'regex' && preg_match('/[\s"\']/', $parts[2])) {
                $errors[] = sprintf(gettext('line %d: invalid URL pattern'), $idx + 1);
                continue;
            }
            $result[] = $parts;
        }
        return $result;
    }

    public const FILE_DIRECTIONS = ['incoming', 'outgoing', 'any'];
    public const FILE_PROTOCOLS = ['http', 'ftp', 'smtp', 'cifs'];
    public const FILE_ACTIONS = ['monitor', 'block'];
    public const FILE_TYPES = '/usr/local/opnsense/scripts/policy_proxy/filetypes.json';
    public const MAX_FILE_RULES = 64;

    /**
     * @return array file type catalogue (groups, types) of the File Filter profiles
     */
    public static function fileTypes(): array
    {
        static $catalogue = null;
        if ($catalogue === null) {
            $catalogue = json_decode((string)@file_get_contents(self::FILE_TYPES), true);
            if (!is_array($catalogue) || !isset($catalogue['types'])) {
                $catalogue = ['groups' => [], 'types' => []];
            }
        }
        return $catalogue;
    }

    /**
     * @param string $text JSON list of File Filter rules
     * @param array|null $errors receives "rule n: reason" messages
     * @return array normalized rules [{name, direction, protocols, types, password, action}]
     */
    public static function parseFileRules(string $text, ?array &$errors = null): array
    {
        $errors = [];
        $data = json_decode(trim($text) === '' ? '[]' : $text, true);
        if (!is_array($data) || ($data !== [] && array_keys($data) !== range(0, count($data) - 1))) {
            $errors[] = gettext('The rules are not a list.');
            return [];
        }
        $known = array_column(self::fileTypes()['types'], 'id');
        $result = [];
        foreach ($data as $idx => $rule) {
            $n = $idx + 1;
            if (!is_array($rule)) {
                $errors[] = sprintf(gettext('rule %d: invalid'), $n);
                continue;
            }
            $name = trim((string)($rule['name'] ?? ''));
            $direction = (string)($rule['direction'] ?? 'any');
            $action = (string)($rule['action'] ?? 'block');
            $protocols = array_values(array_unique(array_map('strval', is_array($rule['protocols'] ?? null) ? $rule['protocols'] : [])));
            $types = array_values(array_unique(array_map('strval', is_array($rule['types'] ?? null) ? $rule['types'] : [])));
            if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,34}$/', $name)) {
                $errors[] = sprintf(gettext('rule %d: a name may contain up to 35 letters, digits, spaces, dots, dashes and underscores'), $n);
                continue;
            }
            if (!in_array($direction, self::FILE_DIRECTIONS, true) || !in_array($action, self::FILE_ACTIONS, true)) {
                $errors[] = sprintf(gettext('rule %d: invalid direction or action'), $n);
                continue;
            }
            if (empty($protocols) || array_diff($protocols, self::FILE_PROTOCOLS)) {
                $errors[] = sprintf(gettext('rule %d: select at least one protocol'), $n);
                continue;
            }
            if (empty($types) || array_diff($types, $known)) {
                $errors[] = sprintf(gettext('rule %d: select at least one known file type'), $n);
                continue;
            }
            $result[] = [
                'name' => $name, 'direction' => $direction, 'protocols' => $protocols, 'types' => $types,
                'password' => !empty($rule['password']), 'action' => $action,
            ];
        }
        if (count($result) > self::MAX_FILE_RULES) {
            $errors[] = sprintf(gettext('At most %d rules.'), self::MAX_FILE_RULES);
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        /* the category lists are downloaded as root and decide what is decrypted: https only */
        $url = (string)$this->general->categories_url;
        if (($validateFullModel || $this->general->categories_url->isFieldChanged()) && !preg_match('#^https://[^/\s]+#i', $url)) {
            $messages->appendMessage(new Message(
                gettext('The category list address must start with https://.'),
                $this->general->categories_url->__reference
            ));
        }

        foreach ($this->webfilters->webfilter->iterateItems() as $wf) {
            if (!$validateFullModel && !$wf->isFieldChanged()) {
                continue;
            }
            $seen = [];
            foreach (array_keys(self::CATEGORY_LISTS) as $field) {
                $unknown = Catalog::unknown((string)$wf->$field);
                if (!empty($unknown)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Unknown categories: %s'), implode(', ', $unknown)),
                        $wf->$field->__reference
                    ));
                }
                $both = array_intersect(Catalog::split((string)$wf->$field), array_keys($seen));
                if (!empty($both)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('A category can only have one action: %s'), implode(', ', $both)),
                        $wf->$field->__reference
                    ));
                }
                foreach (Catalog::split((string)$wf->$field) as $cat) {
                    $seen[$cat] = self::CATEGORY_LISTS[$field];
                }
            }
            $seconds = self::durationSeconds((string)$wf->warn_duration);
            if ($seconds < 1 || $seconds > self::MAX_WARN_DURATION) {
                $messages->appendMessage(new Message(
                    gettext('Enter a warning interval between 1s and 23h59m59s.'),
                    $wf->warn_duration->__reference
                ));
            }
            $authGroups = self::parseAuthGroups((string)$wf->auth_category_groups);
            $missing = array_diff(Catalog::split((string)$wf->auth_categories), array_keys($authGroups));
            if (!empty($missing)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Select the groups that may authenticate for: %s'), implode(', ', $missing)),
                    $wf->auth_category_groups->__reference
                ));
            }
            foreach ($authGroups as $cat => $groups) {
                if (count($groups) > 32 || max(array_map('strlen', $groups)) > 64) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Select up to 32 groups (names up to 64 characters) for: %s'), $cat),
                        $wf->auth_category_groups->__reference
                    ));
                }
            }
            $extra = array_diff(array_keys($authGroups), Catalog::split((string)$wf->auth_categories));
            if (!empty($extra)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Groups are set for categories without the action Authenticate: %s'), implode(', ', $extra)),
                    $wf->auth_category_groups->__reference
                ));
            }
            foreach (self::parseQuota((string)$wf->quota) as $cat => $minutes) {
                $action = $seen[$cat] ?? 'allow';
                if (!in_array($action, ['monitor', 'warning', 'authenticate'], true)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('A quota needs the action Monitor, Warning or Authenticate: %s'), $cat),
                        $wf->quota->__reference
                    ));
                } elseif ($minutes < 1 || $minutes > 1440) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Enter a quota between 1 and 1440 minutes: %s'), $cat),
                        $wf->quota->__reference
                    ));
                }
            }
            $errors = [];
            self::parseUrlFilter((string)$wf->url_filter, $errors);
            if (!empty($errors)) {
                $messages->appendMessage(new Message(implode('; ', array_slice($errors, 0, 3)), $wf->url_filter->__reference));
            }
            if ((string)$wf->override === '1') {
                $seconds = self::durationSeconds((string)$wf->override_duration);
                if ($seconds < 60 || $seconds > self::MAX_WARN_DURATION) {
                    $messages->appendMessage(new Message(
                        gettext('Enter an override duration between 1m and 23h59m59s.'),
                        $wf->override_duration->__reference
                    ));
                }
                if ((string)$wf->override_auth === 'groups' && trim((string)$wf->override_groups) === '') {
                    $messages->appendMessage(new Message(
                        gettext('Select the groups that may override.'),
                        $wf->override_groups->__reference
                    ));
                }
                if ((string)$wf->override_auth === 'password' && (string)$wf->override_password === '') {
                    $messages->appendMessage(new Message(
                        gettext('Enter the override password.'),
                        $wf->override_password->__reference
                    ));
                }
                if ((string)$wf->override_auth === 'password' && (string)$wf->override_scope === 'user') {
                    $messages->appendMessage(new Message(
                        gettext('A shared password names no user: use the device scope.'),
                        $wf->override_scope->__reference
                    ));
                }
            }
        }

        foreach ($this->filefilters->filefilter->iterateItems() as $ff) {
            if (!$validateFullModel && !$ff->isFieldChanged()) {
                continue;
            }
            $errors = [];
            $rules = self::parseFileRules((string)$ff->rules, $errors);
            $names = array_column($rules, 'name');
            if (count($names) !== count(array_unique(array_map('strtolower', $names)))) {
                $errors[] = gettext('Rule names must be unique.');
            }
            if (!empty($errors)) {
                $messages->appendMessage(new Message(implode('; ', array_slice($errors, 0, 3)), $ff->rules->__reference));
            }
        }

        if (($validateFullModel || $this->general->av_feed->isFieldChanged() || $this->general->av_feed_key->isFieldChanged()) &&
            (string)$this->general->av_feed === '1' && trim((string)$this->general->av_feed_key) === '') {
            $messages->appendMessage(new Message(
                gettext('The hash feed needs an Auth-Key (free account on the abuse.ch authentication portal).'),
                $this->general->av_feed_key->__reference
            ));
        }

        foreach ($this->sslprofiles->ssl->iterateItems() as $ssl) {
            if (!$validateFullModel && !$ssl->isFieldChanged()) {
                continue;
            }
            $unknown = Catalog::unknown((string)$ssl->exempt_categories);
            if (!empty($unknown)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Unknown categories: %s'), implode(', ', $unknown)),
                    $ssl->exempt_categories->__reference
                ));
            }
            if ((string)$ssl->ca !== '' && !isset(InspectionCa::options()[(string)$ssl->ca])) {
                $messages->appendMessage(new Message(
                    gettext('Select a certificate authority with a private key.'),
                    $ssl->ca->__reference
                ));
            }
        }
        return $messages;
    }
}
