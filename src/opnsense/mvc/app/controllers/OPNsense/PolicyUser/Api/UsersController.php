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

namespace OPNsense\PolicyUser\Api;

require_once 'base32/Base32.php';

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Config;
use OPNsense\PolicyUser\Authenticator;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\PolicyUser\Servers;

/**
 * User & Authentication > User Definition: firewall users (local, remote LDAP, remote RADIUS). Guest accounts are
 * managed in Guest Management and not listed here. Password hashes never leave the firewall.
 *
 *   search                 GET   rows
 *   get[/<uuid>]           GET   {user: {...}, meta: {servers}}
 *   add, set/<uuid>        POST  {user: {...}} (password / password_confirm in clear, hashed here)
 *   del/<uuid>             POST  refused while a group lists the user
 *   new_otp_seed           GET   a new TOTP seed (saves nothing)
 */
class UsersController extends ApiControllerBase
{
    public static $ospReadActions = ['newOtpSeed'];

    private const TYPES = ['local' => 'Local', 'ldap' => 'LDAP', 'radius' => 'RADIUS'];

    private function hostname(): string
    {
        $cfg = Config::getInstance()->object();
        return (string)$cfg->system->hostname . '.' . (string)$cfg->system->domain;
    }

    private function otpUri(string $name, string $seed): string
    {
        return sprintf('otpauth://totp/%s@%s?secret=%s&issuer=%s', rawurlencode($name), $this->hostname(), $seed, rawurlencode($this->hostname()));
    }

    private function serverMeta(): array
    {
        $result = ['ldap' => [], 'radius' => []];
        foreach (Servers::all() as $name => $props) {
            $result[$props['type']][] = $name;
        }
        return $result;
    }

    public function searchAction()
    {
        $mdl = new PolicyUser();
        $groups = [];
        foreach ($mdl->groups->group->iterateItems() as $group) {
            foreach (array_filter(explode(',', (string)$group->members)) as $uuid) {
                $groups[$uuid][] = (string)$group->name;
            }
        }
        $refs = class_exists('OPNsense\\Policy\\References') ? \OPNsense\Policy\References::rowsByKey('fwuser') : [];
        /* IPsec IKEv2 EAP: members of a group allowing it without the password hash EAP needs */
        $eapMissing = class_exists('OPNsense\\PolicyVpn\\Dialup') ? \OPNsense\PolicyVpn\Dialup::eapMissing($mdl) : [];
        $rows = [];
        foreach ($mdl->users->user->iterateItems() as $uuid => $user) {
            if ((string)$user->guest_group !== '') {
                continue;
            }
            $type = (string)$user->type;
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$user->name,
                'type' => $type,
                'server' => (string)$user->server,
                'remote_name' => (string)$user->remote_name,
                'twofactor' => $type === 'local' && (string)$user->otp_seed !== '' ? '1' : '0',
                'enabled' => (string)$user->enabled,
                'expires' => (string)$user->expires,
                'expired' => Authenticator::expired($user) ? '1' : '0',
                'email' => (string)$user->email,
                'comments' => (string)$user->comments,
                'groups' => $groups[$uuid] ?? [],
                'refs' => $refs[$uuid] ?? [],
                'eap_missing' => isset($eapMissing[$uuid]) ? '1' : '0',
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    public function getAction($uuid = null)
    {
        $meta = ['servers' => $this->serverMeta()];
        if ($uuid === null) {
            return ['user' => ['name' => '', 'type' => 'local', 'server' => '', 'remote_name' => '', 'twofactor' => '0',
                'otp_seed' => '', 'otp_uri' => '', 'enabled' => '1', 'expires' => '', 'email' => '', 'comments' => '',
                'has_password' => '0'], 'meta' => $meta];
        }
        $user = (new PolicyUser())->getNodeByReference('users.user.' . $uuid);
        if ($user === null) {
            return ['result' => 'failed', 'message' => gettext('The user does not exist (anymore).')];
        }
        $seed = (string)$user->otp_seed;
        return ['user' => [
            'name' => (string)$user->name,
            'type' => (string)$user->type,
            'server' => (string)$user->server,
            'remote_name' => (string)$user->remote_name,
            'twofactor' => $seed !== '' ? '1' : '0',
            'otp_seed' => $seed,
            'otp_uri' => $seed !== '' ? $this->otpUri((string)$user->name, $seed) : '',
            'enabled' => (string)$user->enabled,
            'expires' => (string)$user->expires,
            'email' => (string)$user->email,
            'comments' => (string)$user->comments,
            'has_password' => (string)$user->password !== '' ? '1' : '0',
            /* IPsec IKEv2 EAP: in a group allowing it, and whether the password hash for it is stored (never the hash) */
            'eap_allowed' => class_exists('OPNsense\\PolicyVpn\\Dialup') && \OPNsense\PolicyVpn\Dialup::eapAllowed(new PolicyUser(), $uuid) ? '1' : '0',
            'eap_hash' => (string)$user->nt_hash !== '' ? '1' : '0',
        ], 'meta' => $meta];
    }

    public function newOtpSeedAction()
    {
        $seed = \Base32\Base32::encode(random_bytes(20));
        $name = (string)$this->request->get('name', null, '');
        return ['seed' => $seed, 'otp_uri' => $this->otpUri($name !== '' ? $name : 'user', $seed)];
    }

    public function addAction()
    {
        return $this->save(null);
    }

    public function setAction($uuid = null)
    {
        return empty($uuid) ? ['result' => 'failed'] : $this->save($uuid);
    }

    private function save(?string $uuid): array
    {
        $data = $this->request->getPost('user');
        if (!$this->request->isPost() || !is_array($data)) {
            return ['result' => 'failed'];
        }
        $val = fn($key) => is_string($data[$key] ?? null) ? trim($data[$key]) : '';
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $errors = [];
        if ($uuid === null) {
            $user = $mdl->users->user->Add();
        } else {
            $user = $mdl->getNodeByReference('users.user.' . $uuid);
            if ($user === null || (string)$user->guest_group !== '') {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'message' => gettext('The user does not exist (anymore).')];
            }
        }
        $oldName = (string)$user->name;
        $type = array_key_exists($val('type'), self::TYPES) ? $val('type') : 'local';
        $user->name = $val('name');
        $user->type = $type;
        $user->enabled = $val('enabled') === '0' ? '0' : '1';
        $user->expires = $val('expires');
        $user->email = $val('email');
        $user->comments = $val('comments');
        if ($type === 'local') {
            $user->server = '';
            $user->remote_name = '';
            $password = is_string($data['password'] ?? null) ? $data['password'] : '';
            $confirm = is_string($data['password_confirm'] ?? null) ? $data['password_confirm'] : '';
            if ($password !== '' || $confirm !== '') {
                if ($password !== $confirm) {
                    $errors['user.password_confirm'] = gettext('The passwords do not match.');
                } elseif (strlen($password) > 256) {
                    $errors['user.password'] = gettext('At most 256 characters.');
                } else {
                    $user->password = password_hash($password, PASSWORD_ARGON2ID);
                    /* IPsec IKEv2 EAP-MSCHAPv2: NT hash only for members of a user group allowing it (PolicyVpn\Dialup) */
                    if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
                        $user->nt_hash = \OPNsense\PolicyVpn\Dialup::eapAllowed($mdl, $uuid) ? \OPNsense\PolicyVpn\Dialup::ntHash($password) : '';
                    }
                }
            } elseif ((string)$user->password === '') {
                $errors['user.password'] = gettext('A password is required.');
            }
            if ($val('twofactor') === '1') {
                $seed = strtoupper($val('otp_seed'));
                if ($seed === '' && (string)$user->otp_seed === '') {
                    $errors['user.twofactor'] = gettext('Generate a seed for the authenticator.');
                } elseif ($seed !== '') {
                    $user->otp_seed = $seed;
                }
            } else {
                $user->otp_seed = '';
            }
        } else {
            /* remote user: the password is checked on the server */
            $user->password = '';
            $user->nt_hash = '';
            $user->otp_seed = '';
            $user->server = $val('server');
            $user->remote_name = $val('remote_name') === $val('name') ? '' : $val('remote_name');
        }
        if ($uuid !== null && $oldName !== '' && $oldName !== (string)$user->name && $this->renameBlocked($oldName)) {
            $errors['user.name'] = gettext('Remote administrators match this name; change them first.');
        }
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $user->__reference . '.')) {
                $errors['user.' . substr($field, strlen($user->__reference) + 1)] ??= $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            \OPNsense\PolicyVpn\Dialup::reloadCredentials();
        }
        $this->getLogger('audit')->notice(sprintf('firewall user "%s" %s by %s', (string)$user->name,
            $uuid === null ? 'created' : 'changed', $this->getUserName()));
        return ['result' => 'saved', 'uuid' => $user->getAttributes()['uuid']];
    }

    /** hook for later checks (nothing references users by name today) */
    private function renameBlocked(string $name): bool
    {
        return false;
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        if (class_exists('OPNsense\\Policy\\References')) {
            \OPNsense\Policy\References::throwInUse('fwuser', (string)$uuid, gettext('User Definition'),
                gettext('The user %1$s is used by: %2$s. Remove it there first.'));
        }
        Config::getInstance()->lock();
        $mdl = new PolicyUser();
        $user = $mdl->getNodeByReference('users.user.' . $uuid);
        if ($user === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $name = (string)$user->name;
        $mdl->users->user->del($uuid);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('firewall user "%s" deleted by %s', $name, $this->getUserName()));
        return ['result' => 'deleted'];
    }
}
