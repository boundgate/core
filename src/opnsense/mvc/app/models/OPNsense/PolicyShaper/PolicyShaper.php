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

namespace OPNsense\PolicyShaper;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Traffic shaping (Policy & Objects > Traffic Shaping): shared shapers, per-IP shapers, shaping classes, class based
 * shaping profiles (applied to interfaces), shaping policies (first match). Compiled into the firewall policy anchor
 * by \OPNsense\PolicyShaper\ShapingCompiler (pf dummynet pipes / queues, see boundgate/docs-internal/traffic-shaping.md).
 */
class PolicyShaper extends BaseModel
{
    const PRIORITIES = ['top', 'critical', 'high', 'medium', 'low'];
    const UNITS = ['kbps' => 1, 'mbps' => 1000, 'gbps' => 1000000];

    /**
     * @param int|string $value bandwidth
     * @param string $unit kbps | mbps | gbps
     * @return int kbit/s
     */
    public static function kbps($value, string $unit): int
    {
        return (int)$value * (self::UNITS[$unit] ?? 1);
    }

    /**
     * @param string $code DSCP as six binary digits
     * @return string ToS byte for pf ("0xb8"), DSCP in the upper six bits
     */
    public static function tos(string $code): string
    {
        return sprintf('0x%02x', (bindec($code) & 0x3f) << 2);
    }

    /**
     * @param string $json entries field of a profile
     * @return array|null list of ['class_id' => int, 'priority', 'guaranteed' => int, 'maximum' => int], null when invalid
     */
    public static function entries(string $json): ?array
    {
        $data = json_decode($json, true);
        if (!is_array($data)) {
            return null;
        }
        $result = [];
        foreach ($data as $row) {
            if (!is_array($row)) {
                return null;
            }
            $result[] = [
                'class_id' => (int)($row['class_id'] ?? 0),
                'priority' => in_array($row['priority'] ?? '', self::PRIORITIES, true) ? $row['priority'] : 'high',
                'guaranteed' => (int)($row['guaranteed'] ?? 0),
                'maximum' => (int)($row['maximum'] ?? 100),
            ];
        }
        return $result;
    }

    /**
     * @return array class id => name
     */
    public function classNames(): array
    {
        $result = [];
        foreach ($this->classes->class->iterateItems() as $class) {
            $result[(int)(string)$class->class_id] = (string)$class->name;
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $classes = $this->classNames();

        foreach ($this->shapers->shaper->iterateItems() as $shaper) {
            if (!$validateFullModel && !$shaper->isFieldChanged()) {
                continue;
            }
            if ((int)(string)$shaper->guaranteed_bandwidth > (int)(string)$shaper->maximum_bandwidth) {
                $messages->appendMessage(new Message(
                    gettext('The guaranteed bandwidth can not be higher than the maximum bandwidth.'),
                    $shaper->__reference . '.guaranteed_bandwidth'
                ));
            }
        }

        foreach ($this->profiles->profile->iterateItems() as $profile) {
            if (!$validateFullModel && !$profile->isFieldChanged()) {
                continue;
            }
            $ref = $profile->__reference;
            $entries = self::entries((string)$profile->entries);
            if ($entries === null || empty($entries)) {
                $messages->appendMessage(new Message(gettext('Add at least one class.'), $ref . '.entries'));
                continue;
            }
            $seen = [];
            $sum = 0;
            foreach ($entries as $entry) {
                if (!isset($classes[$entry['class_id']])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Class ID %d does not exist.'), $entry['class_id']),
                        $ref . '.entries'
                    ));
                }
                if (isset($seen[$entry['class_id']])) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Class ID %d is listed twice.'), $entry['class_id']),
                        $ref . '.entries'
                    ));
                }
                $seen[$entry['class_id']] = true;
                if ($entry['guaranteed'] < 0 || $entry['guaranteed'] > 100 || $entry['maximum'] < 1 || $entry['maximum'] > 100) {
                    $messages->appendMessage(new Message(
                        gettext('Bandwidth percentages are from 0 to 100 (maximum at least 1).'),
                        $ref . '.entries'
                    ));
                } elseif ($entry['guaranteed'] > $entry['maximum']) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Class ID %d: the guaranteed bandwidth is higher than the maximum.'), $entry['class_id']),
                        $ref . '.entries'
                    ));
                }
                $sum += $entry['guaranteed'];
            }
            if ($sum > 100) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('The guaranteed bandwidths add up to %d%%, at most 100%% is possible.'), $sum),
                    $ref . '.entries'
                ));
            }
            if (!isset($seen[(int)(string)$profile->default_class])) {
                $messages->appendMessage(new Message(
                    gettext('The default class has to be one of the classes of the profile.'),
                    $ref . '.default_class'
                ));
            }
        }

        foreach ($this->policies->policy->iterateItems() as $policy) {
            if (!$validateFullModel && !$policy->isFieldChanged()) {
                continue;
            }
            $ref = $policy->__reference;
            $class = (int)(string)$policy->class_id;
            if ($class !== 0 && !isset($classes[$class])) {
                $messages->appendMessage(new Message(gettext('This class ID does not exist.'), $ref . '.class_id'));
            }
            if ((string)$policy->internet_service_dst !== '' && !in_array((string)$policy->destination, ['', 'any'], true)) {
                $messages->appendMessage(new Message(
                    gettext('Use either destination addresses or internet services.'),
                    $ref . '.internet_service_dst'
                ));
            }
            if (
                (string)$policy->traffic_shaper === '' && (string)$policy->traffic_shaper_reverse === '' &&
                (string)$policy->per_ip_shaper === '' && $class === 0 &&
                empty((string)$policy->diffserv_forward) && empty((string)$policy->diffserv_reverse)
            ) {
                $messages->appendMessage(new Message(
                    gettext('Select a shaper, a per-IP shaper, a shaping class or a DSCP marking.'),
                    $ref . '.traffic_shaper'
                ));
            }
        }
        return $messages;
    }

    /**
     * Objects referring to an item, for the delete checks and the "Ref." column.
     * @param string $kind shaper | per_ip | class | profile
     * @param string $key uuid (class: class id)
     * @return array list of ['kind', 'name', 'url']
     */
    public function references(string $kind, string $key): array
    {
        $result = [];
        foreach ($this->policies->policy->iterateItems() as $uuid => $policy) {
            $hit = ($kind === 'shaper' && in_array($key, [(string)$policy->traffic_shaper, (string)$policy->traffic_shaper_reverse], true)) ||
                ($kind === 'per_ip' && (string)$policy->per_ip_shaper === $key) ||
                ($kind === 'class' && (string)$policy->class_id === $key);
            if ($hit) {
                $result[] = ['kind' => gettext('Traffic Shaping Policy'), 'name' => (string)$policy->name,
                    'url' => '/ui/policy_shaper#edit-policy=' . $uuid];
            }
        }
        foreach ($this->profiles->profile->iterateItems() as $uuid => $profile) {
            if ($kind === 'class') {
                foreach (self::entries((string)$profile->entries) ?? [] as $entry) {
                    if ((string)$entry['class_id'] === $key) {
                        $result[] = ['kind' => gettext('Traffic Shaping Profile'), 'name' => (string)$profile->name,
                            'url' => '/ui/policy_shaper#edit-profile=' . $uuid];
                        break;
                    }
                }
            }
        }
        if ($kind === 'profile') {
            foreach ($this->interfaces->interface->iterateItems() as $intf) {
                if (in_array($key, [(string)$intf->egress_profile, (string)$intf->ingress_profile], true)) {
                    $result[] = ['kind' => gettext('Interface'), 'name' => (string)$intf->ifkey,
                        'url' => '/ui/policy_net/interfaces'];
                }
            }
        }
        return $result;
    }
}
