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

namespace OPNsense\PolicyPortal\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\PolicyPortal\PolicyPortal;
use OPNsense\PolicyPortal\Portals;

/**
 * Captive portal of an interface (Network > Interfaces editor, section Network: Security mode), saved next to the
 * interface like its shaping profiles.
 *   GET  get/<ifkey>   settings (defaults when none), user group choices, whether the caller manages from there
 *   POST set/<ifkey>   portal[...] settings; applies (stock zone, services, filter) when something changed
 */
class PortalController extends ApiMutableModelControllerBase
{
    public static $ospReadActions = ['get'];

    protected static $internalModelName = 'portal';
    protected static $internalModelClass = 'OPNsense\PolicyPortal\PolicyPortal';

    const FIELDS = ['enabled', 'auth_portal', 'external_url', 'user_access', 'groups', 'redirect', 'redirect_url',
        'exemptions', 'timeout_mode', 'idle_timeout', 'hard_timeout', 'concurrent', 'title', 'message', 'disclaimer', 'https',
        'certificate', 'hostname'];

    private function ifkeyOk($ifkey): bool
    {
        return is_string($ifkey) && preg_match('/^[a-z0-9_]{1,32}$/i', $ifkey) === 1;
    }

    /**
     * @return string reason the interface can not have a portal, '' when it can
     */
    private function unsupported(string $ifkey): string
    {
        $node = Config::getInstance()->object()->interfaces->$ifkey ?? null;
        if ($node === null) {
            return gettext('Save the interface first.');
        }
        $device = (string)$node->if;
        if (preg_match('/^(ovpn|wg|ipsec|enc|gif|gre|lo|tun|tap|pppoe|ppp)/', $device) || in_array($ifkey, ['openvpn', 'wireguard', 'enc0', 'lo0'], true)) {
            return gettext('A captive portal is only available on LAN, DMZ and VLAN interfaces, not on tunnels.');
        }
        if ((string)$node->gateway !== '' || in_array((string)$node->ipaddr, ['dhcp', 'pppoe', 'pptp', 'l2tp'], true)) {
            return gettext('A captive portal is not available on a WAN interface.');
        }
        if (!Util::isIpv4Address((string)$node->ipaddr)) {
            return gettext('A captive portal needs a manual IPv4 address on the interface.');
        }
        return '';
    }

    /**
     * @return bool the caller's address is in a network of the interface (the admin manages from there)
     */
    private function callerOn(string $ifkey): bool
    {
        $node = Config::getInstance()->object()->interfaces->$ifkey ?? null;
        $client = (string)$this->request->getClientAddress();
        if ($node === null || $client === '') {
            return false;
        }
        foreach ([[(string)$node->ipaddr, (string)$node->subnet], [(string)$node->ipaddrv6, (string)$node->subnetv6]] as [$ip, $bits]) {
            if (Util::isIpAddress($ip) && ctype_digit($bits) && Util::isIPInCIDR($client, $ip . '/' . $bits)) {
                return true;
            }
        }
        return false;
    }

    public function getAction($ifkey = null)
    {
        if (!$this->ifkeyOk($ifkey)) {
            return ['result' => 'failed'];
        }
        $mdl = $this->getModel();
        $node = $mdl->byInterface($ifkey);
        $values = [];
        if ($node === null) {
            $node = $mdl->portals->portal->Add();
            $node->ifkey = $ifkey;
        }
        foreach (self::FIELDS as $field) {
            $values[$field] = (string)$node->$field;
        }
        $values['groups'] = PolicyPortal::groupNames($node);
        $values['exemptions'] = PolicyPortal::exemptions($node);
        $groups = [];
        foreach ((new \OPNsense\PolicyUser\PolicyUser())->groups->group->iterateItems() as $group) {
            $groups[] = ['value' => (string)$group->name, 'label' => (string)$group->name,
                'remote' => trim((string)$group->remote) !== ''];
        }
        $certs = [['value' => '', 'label' => gettext('Same as the GUI')]];
        foreach (Config::getInstance()->object()->cert ?? [] as $cert) {
            if (!empty((string)$cert->prv)) {
                $certs[] = ['value' => (string)$cert->refid, 'label' => (string)$cert->descr];
            }
        }
        $active = Portals::active()[$ifkey] ?? null;
        return [
            'portal' => $values,
            'groups' => $groups,
            'unsupported' => $this->unsupported($ifkey),
            'caller_on_interface' => $this->callerOn($ifkey),
            'certificates' => $certs,
            'status' => $active !== null ? ['zoneid' => $active['zoneid'], 'urls' => Portals::urls()[$ifkey] ?? null] : null,
        ];
    }

    public function setAction($ifkey = null)
    {
        if (!$this->request->isPost() || !$this->ifkeyOk($ifkey)) {
            return ['result' => 'failed'];
        }
        $post = $this->request->getPost('portal');
        $post = is_array($post) ? $post : [];
        $mdl = $this->getModel();
        $node = $mdl->byInterface($ifkey);
        $enabled = ($post['enabled'] ?? '0') === '1';
        if ($node === null && !$enabled) {
            return ['result' => 'saved', 'applied' => true];
        }
        $errors = [];
        if ($enabled && ($why = $this->unsupported($ifkey)) !== '') {
            $errors['enabled'] = $why;
        }
        if ($node === null) {
            $node = $mdl->portals->portal->Add();
            $node->ifkey = $ifkey;
        }
        /* user groups: one per row, must exist */
        $groups = $post['groups'] ?? [];
        $groups = is_array($groups) ? $groups : preg_split('/[\n,]/', (string)$groups);
        $groups = array_values(array_unique(array_filter(array_map('trim', array_map('strval', $groups)), 'strlen')));
        $userMdl = new \OPNsense\PolicyUser\PolicyUser();
        foreach ($groups as $name) {
            if ($userMdl->getGroupByName($name) === null) {
                $errors['groups'] = sprintf(gettext('User group %s does not exist.'), $name);
            }
        }
        if ($enabled && ($post['user_access'] ?? '') === 'groups' && empty($groups)) {
            $errors['groups'] = gettext('Select at least one user group.');
        }
        /* exemptions: list of {source, destination, services} */
        $exemptions = $post['exemptions'] ?? '[]';
        $list = is_array($exemptions) ? $exemptions : json_decode((string)$exemptions, true);
        $clean = [];
        foreach (is_array($list) ? $list : [] as $item) {
            $entry = [];
            foreach (['source', 'destination', 'services'] as $key) {
                $values = $item[$key] ?? [];
                $values = is_array($values) ? $values : preg_split('/[\n,]/', (string)$values);
                $entry[$key] = array_values(array_filter(array_map('trim', array_map('strval', $values)), fn($v) => $v !== '' && strlen($v) <= 128));
            }
            if (empty(array_diff($entry['source'], ['any'])) && empty(array_diff($entry['destination'], ['any'])) && empty($entry['services'])) {
                $errors['exemptions'] = gettext('An exemption needs a source, a destination or a service: "all to all" would switch the portal off.');
                continue;
            }
            $clean[] = $entry;
        }
        if (count($clean) > 256) {
            $errors['exemptions'] = gettext('At most 256 exemptions.');
        }
        foreach (self::FIELDS as $field) {
            if (in_array($field, ['groups', 'exemptions'], true)) {
                continue;
            }
            if (array_key_exists($field, $post)) {
                $node->$field = (string)$post[$field];
            }
        }
        $node->enabled = $enabled ? '1' : '0';
        $node->groups = implode("\n", $groups);
        $node->exemptions = empty($clean) ? '' : json_encode($clean, JSON_UNESCAPED_SLASHES);
        if ($enabled && (string)$node->auth_portal === 'external' && (string)$node->external_url === '') {
            $errors['external_url'] = gettext('Enter the URL of the external portal.');
        }
        if ($enabled && (string)$node->redirect === 'specific' && (string)$node->redirect_url === '') {
            $errors['redirect_url'] = gettext('Enter the URL to redirect to.');
        }
        $result = $this->validate($node, 'portal');
        foreach ($errors as $field => $msg) {
            $result['validations']['portal.' . $field] = $msg;
        }
        if (!empty($result['validations'])) {
            return $result + ['result' => 'failed'];
        }
        $this->save(false, true);
        $applied = Portals::apply(false, true);
        return ['result' => 'saved', 'applied' => empty($applied['errors']), 'errors' => $applied['errors'],
            'filter' => $applied['filter'] ?? null];
    }
}
