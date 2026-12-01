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

namespace OPNsense\Policy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Policy\AddressMeta;
use OPNsense\Policy\AddressNames;
use OPNsense\Policy\IpVersions;
use OPNsense\Policy\IpInput;
use OPNsense\Policy\PredefinedAddresses;

/**
 * Address objects with free-form display names: the stock firewall alias plus the display name, colour and
 * interface binding of AddressMeta, saved together in one configuration revision.
 *
 *   GET  get_item/<uuid>   stock alias record + display_name, color, bind_interface
 *   POST add_item          {alias: {...}}; the alias name is generated from display_name
 *   POST set_item/<uuid>   {alias: {...}}; the alias name never changes, references stay valid
 *   POST del_item/<uuids>  stock alias delete (same in-use check), display names dropped
 * Predefined objects (PredefinedAddresses) are refused by set_item and del_item.
 *   GET  names             name map, see AddressNames::map()
 *
 * Applying (alias reconfigure) stays with the caller, as with the stock alias API.
 * @package OPNsense\Policy
 */
class AddressController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['names'];

    protected static $internalModelName = 'alias';
    protected static $internalModelClass = 'OPNsense\Firewall\Alias';

    /** posted keys that belong to AddressMeta (posted key => meta field) */
    private const META_FIELDS = ['display_name' => 'display_name', 'color' => 'color', 'bind_interface' => 'interface'];

    /**
     * @return array name map {alias name: {uuid, name, color, interface, type, family, v4, v6}}
     */
    public function namesAction()
    {
        return AddressNames::map();
    }

    /**
     * @param string|null $uuid alias uuid, empty for defaults
     * @return array {alias: {...}}
     */
    public function getItemAction($uuid = null)
    {
        $response = $this->getBase('alias', 'aliases.alias', $uuid);
        if (empty($response['alias'])) {
            return [];
        }
        /* as the stock alias API: every alias is an option of "content" (group members) */
        $selected = array_keys($response['alias']['content'] ?? []);
        foreach ($this->getModel()->aliasIterator() as $alias) {
            if (!in_array($alias['name'], $selected)) {
                $response['alias']['content'][$alias['name']] = ['selected' => 0, 'value' => $alias['name']];
            }
            $response['alias']['content'][$alias['name']]['description'] = $alias['description'];
        }
        $meta = $uuid !== null ? (AddressNames::meta()[$uuid] ?? null) : null;
        $name = (string)($response['alias']['name'] ?? '');
        $response['alias']['display_name'] = $meta !== null && $meta['display_name'] !== '' ? $meta['display_name'] : $name;
        $response['alias']['color'] = $meta['color'] ?? '';
        $response['alias']['bind_interface'] = $meta['interface'] ?? '';
        $response['alias']['predefined'] = !empty($meta['predefined']) && $this->request->get('fetchmode') !== 'copy';
        return $response;
    }

    public function addItemAction()
    {
        return $this->saveItem(null);
    }

    public function setItemAction($uuid)
    {
        return $this->saveItem((string)$uuid);
    }

    /**
     * @param string|null $uuid alias uuid, null to add
     * @return array save result + validations (alias.<field>)
     */
    private function saveItem(?string $uuid)
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('alias'))) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $data = $this->request->getPost('alias');
        $meta = [];
        foreach (self::META_FIELDS as $key => $field) {
            $meta[$field] = trim((string)($data[$key] ?? ''));
            unset($data[$key]);
        }
        unset($data['predefined']);
        $data = self::normalizeContent($data);

        $mdl = $this->getModel();
        if ($uuid === null) {
            $node = $mdl->aliases->alias->Add();
            /* API clients may still post a plain alias name instead of a display name */
            $display = $meta['display_name'] !== '' ? $meta['display_name'] : trim((string)($data['name'] ?? ''));
            if ($display === '') {
                return ['result' => 'failed', 'validations' => ['alias.display_name' => gettext('A name is required.')]];
            }
            $meta['display_name'] = $display;
            $data['name'] = AddressNames::internalName($display, AddressNames::takenNames());
        } else {
            $node = $mdl->getNodeByReference('aliases.alias.' . $uuid);
            if ($node === null) {
                return ['result' => 'failed'];
            }
            $this->assertNotReservation($node);
            $this->assertNotPredefined($node, $uuid);
            /* never renamed: policies, Local-In, Central SNAT and groups reference the alias name */
            $data['name'] = (string)$node->name;
        }
        $node->setNodes($data);
        $result = $this->validate($node, 'alias', $uuid !== null);
        $aliasUuid = (string)$node->getAttribute('uuid');
        if ($meta['display_name'] === '') {
            $meta['display_name'] = (string)$node->name;
        }

        $metaMdl = new AddressMeta();
        $entry = null;
        foreach ($metaMdl->addresses->address->iterateItems() as $item) {
            if ((string)$item->alias === $aliasUuid) {
                $entry = $item;
                break;
            }
        }
        if ($entry === null) {
            $entry = $metaMdl->addresses->address->Add();
        }
        $entry->setNodes(['alias' => $aliasUuid] + $meta);
        $validations = $result['validations'] ?? [];
        foreach ($metaMdl->performValidation() as $msg) {
            if (strpos($msg->getField(), $entry->__reference) === 0) {
                $field = substr($msg->getField(), strlen($entry->__reference) + 1);
                $key = array_search($field, self::META_FIELDS, true) ?: 'display_name';
                $validations['alias.' . $key] = $msg->getMessage();
            }
        }
        if (empty($validations['alias.display_name'])) {
            $error = AddressNames::displayNameError($meta['display_name'], $aliasUuid);
            if ($error !== null) {
                $validations['alias.display_name'] = $error;
            }
        }
        if (($error = self::contentError($data)) !== null) {
            $validations['alias.content'] = $error;
        }
        /* IP versions (System > Settings): no new objects of a turned off version (existing ones stay editable) */
        if ($uuid === null && empty($validations['alias.content'])) {
            if ((string)$node->type === 'dynipv6host' && !IpVersions::settings()['inet6']) {
                $validations['alias.content'] = gettext('IPv6 is turned off (System > Settings, IP versions): no new dynamic IPv6 hosts.');
            } elseif (in_array((string)$node->type, ['host', 'network'], true)) {
                $error = IpVersions::newObjectError(explode("\n", (string)$node->content));
                if ($error !== null) {
                    $validations['alias.content'] = $error;
                }
            }
        }
        /* the stock model accepts empty aliases, an empty address object only matches nothing */
        if (trim((string)$node->content) === '' && !in_array((string)$node->type, ['external', 'internal'], true)) {
            $validations['alias.content'] = gettext('Enter at least one entry.');
        }
        if ($meta['interface'] !== '' && !isset(Config::getInstance()->object()->interfaces->{$meta['interface']})) {
            $validations['alias.bind_interface'] = gettext('This interface does not exist.');
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }

        /* the default (display name = alias name, no colour, any interface) needs no entry */
        if ($meta['display_name'] === (string)$node->name && $meta['color'] === '' && $meta['interface'] === '') {
            $metaMdl->addresses->address->del($entry->getAttribute('uuid'));
        }
        $this->pruneMeta($metaMdl, $aliasUuid);

        $this->throwReadOnly();
        $mdl->serializeToConfig(false, true);
        $metaMdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        AddressNames::flush();
        return ['result' => 'saved', 'uuid' => $aliasUuid, 'name' => (string)$node->name];
    }

    /**
     * Host / network content as the reference firewall takes it: "10.0.0.0 255.0.0.0", "10.0.0.0/255.0.0.0" and
     * "10.0.0.5/8" are stored as 10.0.0.0/8, IPv6 compressed lower case (IpInput, kind network). A host object
     * that now holds a network is saved as a network object (the stock host type refuses networks).
     * Errors (non-contiguous mask "10.0.0.0 255.0.255.0") are reported on the content field by validate().
     * @param array $data posted alias
     * @return array
     */
    private static function normalizeContent(array $data): array
    {
        $type = (string)($data['type'] ?? '');
        if (!in_array($type, ['host', 'network'], true) || !isset($data['content']) || is_array($data['content'])) {
            return $data;
        }
        $entries = array_values(array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string)$data['content'])), 'strlen'));
        $entries = array_map(fn($e) => trim(IpInput::normalize($e, 'network')), $entries);
        if ($type === 'host') {
            $hasNet = false;
            $allIp = true;
            foreach ($entries as $e) {
                $p = IpInput::parse(ltrim($e, '!'));
                $hasNet = $hasNet || ($p !== null && $p['prefix'] !== null);
                $allIp = $allIp && (($p !== null && $p['error'] === null) || IpInput::range($e) !== null);
            }
            if ($hasNet && $allIp) {
                $data['type'] = 'network';
            }
        }
        $data['content'] = implode("\n", $entries);
        return $data;
    }

    /** first entry of posted content that is meant as an address but malformed (bad mask), null when none */
    private static function contentError(array $data): ?string
    {
        if (!in_array((string)($data['type'] ?? ''), ['host', 'network'], true) || !is_string($data['content'] ?? null)) {
            return null;
        }
        foreach (preg_split('/[\r\n,]+/', $data['content']) as $e) {
            if (($msg = IpInput::error($e, 'network')) !== null) {
                return $msg;
            }
        }
        return null;
    }

    /**
     * Delete aliases like the stock alias API, refused while the shared where-used index
     * (OPNsense\Policy\References) or the stock where-used check finds a reference, then drop their display names.
     * @param string $uuids comma separated alias uuids
     * @return array
     */
    public function delItemAction($uuids)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        foreach (!empty($uuids) ? explode(',', $uuids) : [] as $uuid) {
            $node = $this->getModel()->getNodeByReference('aliases.alias.' . $uuid);
            if ($node !== null) {
                $this->assertNotReservation($node);
                $this->assertNotPredefined($node, (string)$uuid);
                /* shared where-used index: policies, rules, groups, SD-WAN, routes, stock rules, ... */
                \OPNsense\Policy\References::throwInUse('address', $uuid, gettext('Alias in use'));
                /* stock places the index does not know */
                $uses = $this->getModel()->whereUsed($node->name->getValue());
                if (!empty($uses)) {
                    $message = '';
                    foreach ($uses as $key => $value) {
                        $message .= htmlspecialchars(sprintf("\n[%s] %s", $key, $value), ENT_NOQUOTES | ENT_HTML401);
                    }
                    throw new \OPNsense\Base\UserException(
                        sprintf(gettext('Cannot delete alias %s. Currently in use by %s'), $node->name->getValue(), $message),
                        gettext('Alias in use')
                    );
                }
            }
        }
        $result = $this->delBase('aliases.alias', $uuids);
        if (($result['result'] ?? '') === 'deleted') {
            $metaMdl = new AddressMeta();
            $this->pruneMeta($metaMdl, '');
            $metaMdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            AddressNames::flush();
        }
        return $result;
    }

    /**
     * Address objects of DHCP reservations are maintained by Network > Interfaces (client address rules)
     * @param object $node alias node
     */
    private function assertNotReservation($node): void
    {
        if ($node !== null && str_starts_with((string)$node->description, '[policynet] device ')) {
            throw new \OPNsense\Base\UserException(
                sprintf(
                    gettext('%s belongs to a DHCP reservation. Change or delete it in the client address rules of its interface (Network > Interfaces > DHCP Server).'),
                    (string)$node->name
                ),
                gettext('DHCP reservation')
            );
        }
    }

    /**
     * Predefined address objects (Private_IPv4_Ranges, Public_IPv4_Ranges) can not be changed or deleted
     * @param object $node alias node
     * @param string $uuid alias uuid
     */
    private function assertNotPredefined($node, string $uuid): void
    {
        if ($node !== null && PredefinedAddresses::isPredefined($uuid)) {
            throw new \OPNsense\Base\UserException(
                sprintf(
                    (string)$node->type === 'external'
                        ? gettext('%s is a predefined address object, it can not be changed or deleted.')
                        : gettext('%s is a predefined address object, it can not be changed or deleted. Clone it for an editable copy.'),
                    (string)$node->name
                ),
                gettext('Predefined address')
            );
        }
    }

    /** drop entries of deleted aliases */
    private function pruneMeta(AddressMeta $metaMdl, string $keepUuid): void
    {
        $existing = [$keepUuid => true];
        foreach ($this->getModel()->aliases->alias->iterateItems() as $uuid => $alias) {
            $existing[(string)$uuid] = true;
        }
        foreach (iterator_to_array($metaMdl->addresses->address->iterateItems()) as $uuid => $item) {
            if (!isset($existing[(string)$item->alias])) {
                $metaMdl->addresses->address->del($uuid);
            }
        }
    }
}
