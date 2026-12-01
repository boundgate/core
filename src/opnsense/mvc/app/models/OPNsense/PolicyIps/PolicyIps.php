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

namespace OPNsense\PolicyIps;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * IPS profiles (signature filters), certificate inspection profiles and the inspection instances
 * running them, see \OPNsense\PolicyIps\Engine.
 * @package OPNsense\PolicyIps
 */
class PolicyIps extends BaseModel
{
    public const ACTIONS = ['default', 'monitor', 'block', 'reset', 'disable'];
    public const SEVERITIES = ['critical', 'major', 'minor', 'informational', 'unknown'];

    /**
     * parse and normalise the filters of an IPS profile
     * @param string $json stored value
     * @param array|null $errors receives the problems found
     * @return array list of ['categories' => [], 'severities' => [], 'action' => '']
     */
    public static function parseFilters($json, &$errors = null)
    {
        $errors = [];
        $result = [];
        $data = json_decode((string)$json, true);
        if ((string)$json !== '' && !is_array($data)) {
            $errors[] = gettext('The signature filters are not valid.');
            return [];
        }
        foreach ($data ?? [] as $idx => $flt) {
            if (!is_array($flt)) {
                $errors[] = gettext('The signature filters are not valid.');
                continue;
            }
            $cats = array_values(array_filter((array)($flt['categories'] ?? []), 'is_string'));
            $sevs = array_values(array_filter((array)($flt['severities'] ?? []), 'is_string'));
            $action = (string)($flt['action'] ?? 'default');
            foreach ($cats as $cat) {
                if (!preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $cat)) {
                    $errors[] = sprintf(gettext('Filter %d: unknown category %s.'), $idx + 1, $cat);
                }
            }
            foreach ($sevs as $sev) {
                if (!in_array($sev, self::SEVERITIES, true)) {
                    $errors[] = sprintf(gettext('Filter %d: unknown severity %s.'), $idx + 1, $sev);
                }
            }
            if (!in_array($action, self::ACTIONS, true)) {
                $errors[] = sprintf(gettext('Filter %d: unknown action %s.'), $idx + 1, $action);
            }
            $result[] = ['categories' => $cats, 'severities' => $sevs, 'action' => $action];
        }
        if (count($result) > 100) {
            $errors[] = gettext('A profile may contain up to 100 filters.');
        }
        return $result;
    }

    /**
     * @param string $value stored overrides "sid:action,..."
     * @return array sid => action
     */
    public static function parseOverrides($value)
    {
        $result = [];
        foreach (explode(',', (string)$value) as $item) {
            $parts = explode(':', $item);
            if (count($parts) == 2 && ctype_digit($parts[0]) && in_array($parts[1], self::ACTIONS, true)) {
                $result[$parts[0]] = $parts[1];
            }
        }
        return $result;
    }

    /**
     * host name, "*.domain" or a name with * wildcards inside labels (e.g. "ads*.example.com")
     */
    public static function validHostPattern($host)
    {
        return strlen($host) <= 253 && preg_match(
            '/^(\*\.)?[a-z0-9*]([a-z0-9*-]{0,62})(\.[a-z0-9*]([a-z0-9*-]{0,62}))*$/i',
            $host
        ) === 1 && $host !== '*';
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            $errors = [];
            $filters = self::parseFilters((string)$profile->filters, $errors);
            foreach (array_unique($errors) as $error) {
                $messages->appendMessage(new Message($error, $profile->filters->__reference));
            }
            $overrides = array_filter(explode(',', (string)$profile->overrides), 'strlen');
            if (count($overrides) != count(self::parseOverrides((string)$profile->overrides))) {
                $messages->appendMessage(new Message(
                    gettext('Enter signature id and action pairs, e.g. 2100498:block.'),
                    $profile->overrides->__reference
                ));
            }
            if (empty($errors) && count($filters) == 0 && trim((string)$profile->overrides) === '' &&
                (string)$profile->botnet == 'disable') {
                $messages->appendMessage(new Message(
                    gettext('Add at least one signature filter or signature, or enable botnet C&C protection.'),
                    $profile->filters->__reference
                ));
            }
        }

        foreach ($this->certprofiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            foreach (['sni_block', 'sni_monitor', 'sni_exempt'] as $key) {
                $hosts = array_filter(explode(',', (string)$profile->$key), 'strlen');
                $bad = array_filter($hosts, fn($h) => !self::validHostPattern($h));
                if (!empty($bad)) {
                    $messages->appendMessage(new Message(sprintf(
                        gettext('Not a host name or wildcard: %s. Use e.g. example.com or *.example.com.'),
                        implode(', ', array_slice($bad, 0, 5))
                    ), $profile->$key->__reference));
                } elseif (count($hosts) > 5000) {
                    $messages->appendMessage(new Message(
                        gettext('A list may contain up to 5000 host names.'),
                        $profile->$key->__reference
                    ));
                }
            }
        }

        foreach ($this->instances->instance->iterateItems() as $instance) {
            if (!$validateFullModel && !$instance->isFieldChanged()) {
                continue;
            }
            if ((string)$instance->ips === '' && (string)$instance->cert === '' && (string)$instance->app === '') {
                $messages->appendMessage(new Message(
                    gettext('An inspection instance needs an IPS, a certificate inspection or an application control profile.'),
                    $instance->ips->__reference
                ));
            }
        }

        return $messages;
    }
}
