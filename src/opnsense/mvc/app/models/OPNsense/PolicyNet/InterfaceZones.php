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

namespace OPNsense\PolicyNet;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;

/**
 * Interface zones, see \OPNsense\PolicyNet\Zones for their use. Validation mirrors the reference firewall:
 * a member is in one zone only, is no SD-WAN member and is not used on its own by policies, central SNAT rules
 * or traffic shaping policies; a zone in use keeps its name.
 * @package OPNsense\PolicyNet
 */
class InterfaceZones extends BaseModel
{
    /**
     * @param string $uuid zone
     * @return \SimpleXMLElement|null the zone as saved in the configuration
     */
    private static function saved(string $uuid)
    {
        $nodes = Config::getInstance()->object()->xpath(sprintf('//OPNsense/PolicyNet/Zones/zones/zone[@uuid="%s"]', $uuid));
        return !empty($nodes) ? $nodes[0] : null;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        /* member => zone name over all zones of this model (as being saved) */
        $owner = [];
        foreach ($this->zones->zone->iterateItems() as $uuid => $zone) {
            foreach (Zones::listOf((string)$zone->members) as $ifkey) {
                $owner[$ifkey][] = $uuid;
            }
        }
        $sdwan = Zones::sdwanMembers();
        $cfg = Config::getInstance()->object();
        $taken = ['any' => true];
        foreach ($cfg->xpath('//OPNsense/PolicySdwan/zones/zone') ?: [] as $sdzone) {
            $taken[strtolower((string)$sdzone->name)] = sprintf(gettext('an SD-WAN zone is called %s'), (string)$sdzone->name);
        }
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            $taken[strtolower($ifkey)] = sprintf(gettext('an interface is called %s'), $ifkey);
            if ((string)$node->descr !== '') {
                $taken[strtolower((string)$node->descr)] = sprintf(gettext('an interface is called %s'), (string)$node->descr);
            }
        }

        foreach ($this->zones->zone->iterateItems() as $uuid => $zone) {
            if (!$validateFullModel && !$zone->isFieldChanged()) {
                continue;
            }
            $name = (string)$zone->name;
            $saved = self::saved($uuid);
            if (isset($taken[strtolower($name)])) {
                $messages->appendMessage(new Message(
                    $taken[strtolower($name)] === true
                        ? sprintf(gettext('%s is reserved, choose another name.'), $name)
                        : sprintf(gettext('Choose another name: %s.'), $taken[strtolower($name)]),
                    $zone->name->__reference
                ));
            }
            /* the policies reference the zone by name */
            if ($saved !== null && (string)$saved->name !== $name && class_exists('OPNsense\\Policy\\References')) {
                $refs = array_filter(\OPNsense\Policy\References::find('ifzone', $uuid), fn($e) => empty($e['implicit']));
                if (!empty($refs)) {
                    $messages->appendMessage(new Message(sprintf(
                        gettext('Zone %s can not be renamed while it is used by: %s.'),
                        (string)$saved->name,
                        implode('; ', array_slice(\OPNsense\Policy\References::labels(array_values($refs)), 0, 10))
                    ), $zone->name->__reference));
                }
            }
            $before = $saved !== null ? Zones::listOf((string)$saved->members) : [];
            $members = Zones::listOf((string)$zone->members);
            foreach ($members as $ifkey) {
                $others = array_diff($owner[$ifkey] ?? [], [$uuid]);
                if (!empty($others)) {
                    $other = $this->getNodeByReference('zones.zone.' . reset($others));
                    $messages->appendMessage(new Message(sprintf(
                        gettext('%s is already a member of zone %s.'),
                        Zones::label($ifkey),
                        $other !== null ? (string)$other->name : '?'
                    ), $zone->members->__reference));
                }
                if (isset($sdwan[$ifkey])) {
                    $messages->appendMessage(new Message(sprintf(
                        gettext('%s is a member of SD-WAN zone %s.'),
                        Zones::label($ifkey),
                        $sdwan[$ifkey]
                    ), $zone->members->__reference));
                }
            }
            /* like the reference: an interface used on its own by policies can not join (members kept from before stay) */
            $byIf = [];
            foreach (Zones::directReferences(array_values(array_diff($members, $before))) as $ref) {
                $byIf[$ref['interface']][] = trim($ref['type'] . ' ' . $ref['name']);
            }
            foreach ($byIf as $ifkey => $refs) {
                $shown = array_slice(array_unique($refs), 0, 10);
                $messages->appendMessage(new Message(sprintf(
                    gettext('%s is used on its own by: %s. Remove it there (or use the zone there once it exists) before it joins a zone.'),
                    Zones::label($ifkey),
                    implode('; ', $shown) . (count($refs) > count($shown) ? sprintf(' (+%d)', count($refs) - count($shown)) : '')
                ), $zone->members->__reference));
            }
        }
        return $messages;
    }
}
