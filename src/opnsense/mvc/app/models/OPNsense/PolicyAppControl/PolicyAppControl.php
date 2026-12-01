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

namespace OPNsense\PolicyAppControl;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Application Control profiles. The signatures are generated per profile by
 * scripts/policy_appcontrol/appctl.py inside the inspection instance (PolicyIps) of the policies using it.
 * @package OPNsense\PolicyAppControl
 */
class PolicyAppControl extends BaseModel
{
    public const ACTIONS = ['allow', 'monitor', 'block', 'reset'];
    public const FILTER_KEYS = ['risk', 'popularity', 'technology', 'behavior', 'vendor', 'category'];

    /**
     * parse and normalise the filter overrides of a profile
     * @param string $json stored value
     * @param array|null $errors receives the problems found
     * @return array list of [risk, popularity, technology, behavior, vendor, category, action]
     */
    public static function parseFilters($json, &$errors = null)
    {
        $errors = [];
        $result = [];
        $data = json_decode((string)$json, true);
        if (trim((string)$json) !== '' && !is_array($data)) {
            $errors[] = gettext('The filter overrides are not valid.');
            return [];
        }
        foreach ($data ?? [] as $idx => $flt) {
            if (!is_array($flt) || !in_array($flt['action'] ?? '', self::ACTIONS, true)) {
                $errors[] = sprintf(gettext('Filter %d: select an action.'), $idx + 1);
                continue;
            }
            $entry = ['action' => $flt['action']];
            $any = false;
            foreach (self::FILTER_KEYS as $key) {
                $values = array_values(array_filter((array)($flt[$key] ?? []), fn($v) => is_scalar($v) &&
                    preg_match('/^[A-Za-z0-9 _.&-]{1,48}$/', (string)$v)));
                if (in_array($key, ['risk', 'popularity'])) {
                    $values = array_values(array_unique(array_map('intval', array_filter($values, fn($v) =>
                        ctype_digit((string)$v) && (int)$v >= 1 && (int)$v <= 5))));
                }
                $entry[$key] = $values;
                $any = $any || !empty($values);
            }
            if (!$any) {
                $errors[] = sprintf(gettext('Filter %d: select at least one risk, popularity, technology, behavior or vendor.'), $idx + 1);
            }
            $result[] = $entry;
        }
        if (count($result) > 50) {
            $errors[] = gettext('A profile may contain up to 50 filter overrides.');
        }
        return $result;
    }

    /**
     * @param string $value "key:action,..."
     * @return array key => action
     */
    public static function parsePairs($value)
    {
        $result = [];
        foreach (explode(',', (string)$value) as $item) {
            $parts = explode(':', $item);
            if (count($parts) == 2 && $parts[0] !== '' && in_array($parts[1], self::ACTIONS, true)) {
                $result[$parts[0]] = $parts[1];
            }
        }
        return $result;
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
            self::parseFilters((string)$profile->filters, $errors);
            foreach (array_unique($errors) as $error) {
                $messages->appendMessage(new Message($error, $profile->filters->__reference));
            }
            if (count(self::parsePairs((string)$profile->overrides)) > 1000) {
                $messages->appendMessage(new Message(
                    gettext('A profile may contain up to 1000 application overrides.'),
                    $profile->overrides->__reference
                ));
            }
        }
        $url = (string)$this->general->catalogue_url;
        if ($url !== '' && stripos($url, 'https://') !== 0) {
            $messages->appendMessage(new Message(gettext('Enter an https URL.'), 'general.catalogue_url'));
        }
        return $messages;
    }
}
