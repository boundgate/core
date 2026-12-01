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

namespace OPNsense\PolicyAdmin\Api;

require_once 'base32/Base32.php';

use OPNsense\Auth\Group;
use OPNsense\Auth\User;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyAdmin\Access;
use OPNsense\PolicyAdmin\PolicyAdmin;
use OPNsense\PolicyAdmin\Sessions;
use OPNsense\PolicyAdmin\Sync;

/**
 * System > Administrators. An administrator is a stock user (password, SSH keys, OTP seed, disabled, expiry,
 * comment) plus an admin record of our model (profile, trusted hosts, shell). Reads for everyone with the page,
 * changes only by super_admin. root can not be deleted, disabled, restricted or moved to another profile; the
 * logged in administrator can not do that to itself either, nor exclude its own address from its trusted hosts.
 *
 * REST API administrators (type "api") are stock users that only authenticate with API keys (key + secret, HTTP
 * basic auth): random unusable password, no shell, interactive logins refused (Access::loginAllowed). The secret of
 * a key is shown once, in the answer of add / generate_key; the configuration keeps only its hash.
 *
 *   search                    GET   list rows
 *   get/<uuid>                GET   editor record (without uuid: defaults, ?type=api for a REST API administrator)
 *                                   and the editor metadata
 *   add, set/<uuid>           POST  {admin: {...}}; add of a REST API administrator answers with its first key
 *   del/<uuid>                POST  (the API keys of the account go with it)
 *   new_otp_seed              GET   a new TOTP seed
 *   generate_key/<uuid>       POST  new API key of a REST API administrator {key, secret} (shown once)
 *   revoke_key/<uuid>         POST  {ref}: remove one API key (ref = Access::keyRef)
 *   drift                     GET   {notes}: stock users / groups that differ from the administrators (Sync::drift)
 *   sync_stock                POST  rewrite the stock records from the admin profiles (configctl policyadmin sync)
 */
class AdminsController extends ApiControllerBase
{
    /* read only although "new" is a write verb: generates a seed, saves nothing */
    public static $ospReadActions = ['newOtpSeed', 'drift'];

    private function callerIsSuper(): bool
    {
        $user = $this->getUserName();
        if ($user === 'root') {
            return true;
        }
        $rec = Access::record($user);
        return $rec !== null ? $rec['super'] : (new ACL())->hasPrivilege($user, 'page-all');
    }

    private function requireSuper(): void
    {
        $this->throwReadOnly();
        if (!$this->callerIsSuper()) {
            throw new UserException(
                gettext('Only super_admin administrators can change administrators and admin profiles.'),
                gettext('Administrators')
            );
        }
    }

    private function hostname(): string
    {
        $cnf = Config::getInstance()->object();
        return $cnf->system->hostname . '.' . $cnf->system->domain;
    }

    private function otpUri(string $name, string $seed): string
    {
        return sprintf('otpauth://totp/%s@%s?secret=%s&issuer=%s', rawurlencode($name), $this->hostname(), $seed, rawurlencode($this->hostname()));
    }

    /** TOTP servers of the GUI login (System: Settings: Administration, authentication servers) */
    private function totpInfo(): array
    {
        $cnf = Config::getInstance()->object();
        $modes = array_filter(explode(',', (string)$cnf->system->webgui->authmode));
        $servers = [];
        foreach ($cnf->system->authserver as $srv) {
            if ((string)$srv->type === 'totp') {
                $servers[] = ['name' => (string)$srv->name, 'gui' => in_array((string)$srv->name, $modes)];
            }
        }
        return ['servers' => $servers, 'gui' => !empty(array_filter($servers, fn($s) => $s['gui']))];
    }

    private function profiles(PolicyAdmin $mdl): array
    {
        $result = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $p) {
            $result[$uuid] = ['value' => $uuid, 'label' => (string)$p->name, 'shell' => (string)$p->shell === '1',
                'builtin' => (string)$p->builtin === '1', 'super' => (string)$p->name === Access::SUPER];
        }
        return $result;
    }

    private static function keys(string $text): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\r\n]+/', $text))));
    }

    /** API keys of a stock user without secrets: ref, prefix, created, last use */
    private static function apiKeys($user): array
    {
        $result = [];
        if ($user === null) {
            return $result;
        }
        foreach ($user->apikeys->all() as $item) {
            $result[] = [
                'ref' => Access::keyRef($item['key']),
                'prefix' => substr($item['key'], 0, 8),
                'created' => $item['created'] !== '' ? date('c', (int)$item['created']) : '',
                'descr' => $item['descr'],
                'last_used' => Access::keyLastUse($item['key']),
            ];
        }
        return $result;
    }

    /** most recent use of any of the keys */
    private static function lastKeyUse(array $keys): ?array
    {
        $last = null;
        foreach ($keys as $key) {
            if ($key['last_used'] !== null && ($last === null || $key['last_used']['time'] > $last['time'])) {
                $last = $key['last_used'];
            }
        }
        return $last;
    }

    private function sshInfo(): array
    {
        $ssh = Config::getInstance()->object()->system->ssh;
        return [
            'enabled' => (string)($ssh->enabled ?? '') === 'enabled',
            'password' => !empty((string)($ssh->passwordauth ?? '')),
        ];
    }

    /**
     * user groups of User & Authentication with LDAP / RADIUS remote entries (remote / wildcard administrators)
     * @return array [{value: uuid, label: name, servers}]
     */
    private function remoteGroups(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            return $result;
        }
        foreach ((new \OPNsense\PolicyUser\PolicyUser())->groups->group->iterateItems() as $uuid => $group) {
            $remote = \OPNsense\PolicyUser\PolicyUser::parseRemote((string)$group->remote);
            if ((string)$group->type === 'firewall' && !empty($remote)) {
                $result[] = ['value' => $uuid, 'label' => (string)$group->name,
                    'servers' => implode(', ', array_map(fn($r) => $r[0] . ($r[1] !== '' ? ' (' . $r[1] . ')' : ''), $remote))];
            }
        }
        return $result;
    }

    /** the "Remote Administrators" authentication server (Auth\PolicyRemoteAdmins), created when missing */
    private static function ensureRemoteServer(): void
    {
        $cfg = Config::getInstance()->object();
        foreach ($cfg->system->authserver ?? [] as $srv) {
            if ((string)$srv->type === 'policyadminremote') {
                return;
            }
        }
        $srv = $cfg->system->addChild('authserver');
        $srv->addChild('refid', uniqid());
        $srv->addChild('type', 'policyadminremote');
        $srv->addChild('name', Access::REMOTE_SERVER);
    }

    public function searchAction()
    {
        $mdl = new PolicyAdmin();
        $users = new User();
        $profiles = $this->profiles($mdl);
        $last = json_decode((new Backend())->configdRun('policyadmin lastlogin'), true) ?: [];
        $ssh = $this->sshInfo();
        $remoteGroups = [];
        foreach ($this->remoteGroups() as $g) {
            $remoteGroups[$g['value']] = $g['label'];
        }
        $viaNames = [];
        foreach ($mdl->admins->admin->iterateItems() as $uuid => $admin) {
            $viaNames[$uuid] = (string)$admin->username;
        }
        $rows = [];
        foreach ($mdl->admins->admin->iterateItems() as $uuid => $admin) {
            $name = (string)$admin->username;
            $user = $users->getUserByName($name);
            $profile = $profiles[(string)$admin->profile] ?? null;
            $shell = $profile !== null && $profile['shell'] && (string)$admin->shell !== '0';
            $disabled = $user !== null && (string)$user->disabled === '1';
            $expires = $user !== null ? (string)$user->expires : '';
            $expired = $expires !== '' && strtotime('-1 day') > strtotime($expires);
            $isApi = (string)$admin->type === 'api';
            $type = in_array((string)$admin->type, ['api', 'remote', 'wildcard'], true) ? (string)$admin->type : 'local';
            $keys = self::apiKeys($user);
            $access = [];
            if (!$disabled && !$expired && $user !== null && $isApi) {
                $access[] = 'API';
            } elseif (!$disabled && !$expired && $user !== null && $type === 'wildcard') {
                /* a template: its members log in with their own records */
            } elseif (!$disabled && !$expired && $user !== null && $type === 'remote') {
                $access[] = 'GUI';
            } elseif (!$disabled && !$expired && $user !== null) {
                $access[] = 'GUI';
                if (!empty($keys)) {
                    $access[] = 'API';
                }
                if ($name === 'root' || $shell) {
                    if ($ssh['enabled']) {
                        $access[] = 'SSH';
                    }
                    $access[] = 'Console';
                }
            }
            $rows[] = [
                'uuid' => $uuid,
                'username' => $name,
                'type' => $type,
                'remote_group' => $remoteGroups[(string)$admin->remote_group] ?? '',
                'via' => (string)$admin->via !== '' ? ($viaNames[(string)$admin->via] ?? '?') : '',
                'profile' => $profile['label'] ?? '',
                'profile_uuid' => (string)$admin->profile,
                'trusted_hosts' => array_values(array_filter(explode(',', (string)$admin->trusted_hosts))),
                'twofactor' => $user !== null && (string)$user->otp_seed !== '' ? '1' : '0',
                'disabled' => $disabled ? '1' : '0',
                'expires' => $expires,
                'expired' => $expired ? '1' : '0',
                'comments' => $user !== null ? (string)$user->descr : '',
                'access' => $access,
                'keys' => $user !== null ? count(self::keys((string)$user->authorizedkeys)) : 0,
                'apikeys' => count($keys),
                'last_gui' => $last[$name]['gui'] ?? null,
                'last_api' => self::lastKeyUse($keys),
                'last_ssh' => $last[$name]['ssh'] ?? null,
                'missing' => $user === null ? '1' : '0',
                'root' => $name === 'root' ? '1' : '0',
                'self' => $name === $this->getUserName() ? '1' : '0',
            ];
        }
        usort($rows, fn($a, $b) => [$a['root'] === '1' ? 0 : 1, $a['username']] <=> [$b['root'] === '1' ? 0 : 1, $b['username']]);
        return ['rows' => $rows, 'total' => count($rows), 'super' => $this->callerIsSuper()];
    }

    /** changes made on the stock System > Access pages (kept in To Sort) or by plugins */
    public function driftAction()
    {
        return ['notes' => Sync::drift()];
    }

    public function syncStockAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        $out = json_decode((new Backend())->configdRun('policyadmin sync'), true);
        Access::reset();
        $this->getLogger('audit')->notice(sprintf(
            'administrators re-synced to the system user accounts by %s (changed: %s)',
            $this->getUserName(),
            implode(', ', $out['users'] ?? []) ?: '-'
        ));
        return ['result' => is_array($out) ? 'saved' : 'failed', 'users' => $out['users'] ?? []];
    }

    public function getAction($uuid = null)
    {
        $mdl = new PolicyAdmin();
        $profiles = $this->profiles($mdl);
        $meta = [
            'profiles' => array_values($profiles),
            'totp' => $this->totpInfo(),
            'ssh' => $this->sshInfo(),
            'self' => $this->getUserName(),
            'remote' => $_SERVER['REMOTE_ADDR'] ?? '',
            'super' => $this->callerIsSuper(),
            'remoteGroups' => $this->remoteGroups(),
        ];
        if ($uuid === null) {
            /* REST API administrators start with the read only profile: super_admin only when chosen explicitly */
            $reqType = (string)$this->request->get('type', null, '');
            $api = $reqType === 'api';
            $remoteType = in_array($reqType, ['remote', 'wildcard'], true) ? $reqType : '';
            $default = $api ? $mdl->getProfileByName('read_only') : $mdl->getProfileByName('prof_admin');
            $default ??= $mdl->getProfileByName(Access::SUPER);
            return ['admin' => [
                'username' => '', 'type' => $api ? 'api' : ($remoteType ?: 'local'), 'comments' => '',
                'remote_group' => '', 'profile_attr' => '', 'via' => '',
                'profile' => $default !== null ? $default->getAttributes()['uuid'] : '',
                'twofactor' => '0', 'otp_seed' => '', 'otp_uri' => '', 'restrict' => $api ? '1' : '0', 'trusted_hosts' => [],
                'authorizedkeys' => [], 'shell' => $api ? '0' : '1', 'disabled' => '0', 'expires' => '', 'root' => '0',
                'self' => '0', 'apikeys' => [],
            ], 'meta' => $meta];
        }
        $admin = $mdl->getNodeByReference('admins.admin.' . $uuid);
        if ($admin === null) {
            return ['result' => 'failed', 'message' => gettext('The administrator does not exist (anymore).')];
        }
        $name = (string)$admin->username;
        $user = (new User())->getUserByName($name);
        $seed = $user !== null ? (string)$user->otp_seed : '';
        $expires = $user !== null ? (string)$user->expires : '';
        $trusted = array_values(array_filter(explode(',', (string)$admin->trusted_hosts)));
        $isApi = (string)$admin->type === 'api';
        return ['admin' => [
            'username' => $name,
            'type' => in_array((string)$admin->type, ['api', 'remote', 'wildcard'], true) ? (string)$admin->type : 'local',
            'remote_group' => (string)$admin->remote_group,
            'profile_attr' => (string)$admin->profile_attr,
            'via' => (string)$admin->via,
            'comments' => $user !== null ? (string)$user->descr : '',
            'profile' => (string)$admin->profile,
            'twofactor' => $seed !== '' ? '1' : '0',
            /* the seed only for super_admin callers (it is a secret) */
            'otp_seed' => $meta['super'] ? $seed : '',
            'otp_uri' => $meta['super'] && $seed !== '' ? $this->otpUri($name, $seed) : '',
            'restrict' => empty($trusted) ? '0' : '1',
            'trusted_hosts' => $trusted,
            'authorizedkeys' => $user !== null ? self::keys((string)$user->authorizedkeys) : [],
            'shell' => (string)$admin->shell === '0' ? '0' : '1',
            'disabled' => $user !== null && (string)$user->disabled === '1' ? '1' : '0',
            'expires' => $expires !== '' ? date('Y-m-d', strtotime($expires)) : '',
            'root' => $name === 'root' ? '1' : '0',
            'self' => $name === $this->getUserName() ? '1' : '0',
            'apikeys' => self::apiKeys($user),
        ], 'meta' => $meta];
    }

    public function newOtpSeedAction()
    {
        $seed = \Base32\Base32::encode(random_bytes(20));
        $name = (string)$this->request->get('name', null, '');
        return ['seed' => $seed, 'otp_uri' => $this->otpUri($name !== '' ? $name : 'admin', $seed)];
    }

    public function addAction()
    {
        return $this->save(null);
    }

    public function setAction($uuid = null)
    {
        if (empty($uuid)) {
            return ['result' => 'failed'];
        }
        return $this->save($uuid);
    }

    private function save(?string $uuid): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        $data = $this->request->getPost('admin');
        if (!is_array($data)) {
            return ['result' => 'failed'];
        }
        $val = fn($key, $default = '') => is_string($data[$key] ?? null) ? trim($data[$key]) : $default;
        $list = function ($key) use ($data) {
            $v = $data[$key] ?? [];
            if (is_string($v)) {
                $v = preg_split('/[\r\n,]+/', $v);
            }
            return array_values(array_filter(array_map('trim', is_array($v) ? $v : []), fn($x) => $x !== ''));
        };

        Config::getInstance()->lock();
        $mdl = new PolicyAdmin();
        $users = new User();
        $groups = new Group();
        $errors = [];

        if ($uuid === null) {
            $admin = $mdl->admins->admin->Add();
            $oldName = '';
        } else {
            $admin = $mdl->getNodeByReference('admins.admin.' . $uuid);
            if ($admin === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'message' => gettext('The administrator does not exist (anymore).')];
            }
            $oldName = (string)$admin->username;
        }
        $isRoot = $oldName === 'root';
        $isSelf = $oldName !== '' && $oldName === $this->getUserName();
        $user = $oldName !== '' ? $users->getUserByName($oldName) : null;
        /* what ends the account's sessions when it changes (see endSessions) */
        $before = $uuid === null ? null : [
            'profile' => (string)$admin->profile,
            'trusted' => (string)$admin->trusted_hosts,
            'disabled' => $user !== null && (string)$user->disabled === '1',
        ];

        /* type: chosen at creation (Create New > Administrator | REST API Admin), fixed afterwards */
        $type = $uuid === null ? $val('type', 'local') : ((string)$admin->type ?: 'local');
        $type = in_array($type, ['local', 'api', 'remote', 'wildcard'], true) ? $type : 'local';
        $isApi = $type === 'api';
        /* remote / wildcard: password checked by the servers of a user group, never a local password or shell */
        $isRemote = in_array($type, ['remote', 'wildcard'], true);
        if ($uuid === null) {
            $admin->type = $type;
        }
        if ($isRemote) {
            $groupIds = array_column($this->remoteGroups(), 'value');
            if (!in_array($val('remote_group'), $groupIds, true)) {
                $errors['admin.remote_group'] = gettext('Select a user group with LDAP / RADIUS servers (User & Authentication: User Groups, remote groups).');
            } else {
                $admin->remote_group = $val('remote_group');
            }
            $admin->profile_attr = $type === 'wildcard' ? $val('profile_attr') : '';
        }

        /* user name */
        $name = $isRoot ? 'root' : $val('username');
        if ($name === '') {
            $errors['admin.username'] = gettext('A user name is required.');
        } elseif ($isSelf && $name !== $oldName) {
            $errors['admin.username'] = gettext('You can not rename the administrator you are logged in with.');
        } elseif ($name !== $oldName) {
            if ($users->getUserByName($name) !== null) {
                $errors['admin.username'] = gettext('A user with this name already exists (User & Authentication: User Definition).');
            }
        }
        if ($user === null) {
            if ($uuid !== null && $oldName !== '') {
                /* the stock user was removed elsewhere: recreate it */
            }
            $user = $users->user->Add();
            $user->scope = 'user';
            $isNewUser = true;
        } else {
            $isNewUser = false;
        }
        if (!$isRoot && !isset($errors['admin.username'])) {
            $user->name = $name;
        }

        /* password; REST API administrators get a random one nobody knows (interactive logins are refused too) */
        $password = is_string($data['password'] ?? null) ? $data['password'] : '';
        $confirm = is_string($data['password_confirm'] ?? null) ? $data['password_confirm'] : null;
        if ($isApi || $isRemote) {
            if ($isNewUser) {
                $hash = $users->generatePasswordHash(base64_encode(random_bytes(48)));
                if ($hash === false || strpos($hash, '$') !== 0) {
                    throw new UserException(gettext('The password could not be hashed.'), gettext('Administrators'));
                }
                $user->password = $hash;
                $user->pwd_changed_at = microtime(true);
            }
        } elseif ($password !== '' && $confirm !== null && $confirm !== $password) {
            $errors['admin.password_confirm'] = gettext('The passwords do not match.');
        } elseif ($password !== '') {
            $hash = $users->generatePasswordHash($password);
            if ($hash === false || strpos($hash, '$') !== 0) {
                throw new UserException(gettext('The password could not be hashed.'), gettext('Administrators'));
            }
            $user->password = $hash;
            $user->pwd_changed_at = microtime(true);
        } elseif ($isNewUser) {
            $errors['admin.password'] = gettext('A password is required.');
        }

        /* profile */
        $profiles = $this->profiles($mdl);
        $profile = $val('profile', (string)$admin->profile);
        if (!isset($profiles[$profile])) {
            $errors['admin.profile'] = gettext('Select an admin profile.');
        } elseif (($isRoot || $isSelf) && $uuid !== null && $profile !== (string)$admin->profile) {
            $errors['admin.profile'] = $isRoot ? gettext('root always is super_admin.') :
                gettext('You can not change the profile of the administrator you are logged in with.');
        } else {
            $admin->profile = $profile;
        }

        /* trusted hosts */
        $trusted = $val('restrict', '0') === '1' ? $list('trusted_hosts') : [];
        /* "10.0.0.0 255.0.0.0" / "10.0.0.0/255.0.0.0" => 10.0.0.0/8, like the reference firewall's trusthost */
        $trustedError = null;
        foreach ($trusted as $i => $entry) {
            $trustedError = $trustedError ?? \OPNsense\Policy\IpInput::error($entry, 'network');
            $trusted[$i] = trim(\OPNsense\Policy\IpInput::normalize($entry, 'network'));
        }
        if ($isRoot && !empty($trusted)) {
            $errors['admin.trusted_hosts'] = gettext('root can not be restricted to trusted hosts (it must stay reachable).');
        } elseif ($val('restrict', '0') === '1' && empty($trusted)) {
            $errors['admin.trusted_hosts'] = gettext('Enter at least one trusted host, or turn the restriction off.');
        } elseif ($trustedError !== null) {
            $errors['admin.trusted_hosts'] = $trustedError;
        } else {
            foreach ($trusted as $entry) {
                if (!PolicyAdmin::validHost($entry)) {
                    $errors['admin.trusted_hosts'] = sprintf(
                        gettext('"%s" is not an address, a network or a host / network address object.'),
                        $entry
                    );
                    break;
                }
            }
            $remote = $_SERVER['REMOTE_ADDR'] ?? '';
            if (!isset($errors['admin.trusted_hosts']) && $isSelf && !empty($trusted) && $remote !== '') {
                $ok = false;
                foreach (Access::resolveHosts($trusted) as $net) {
                    $ok = $ok || \OPNsense\Firewall\Util::isIPInCIDR($remote, $net);
                }
                if (!$ok) {
                    $errors['admin.trusted_hosts'] = sprintf(
                        gettext('Your current address %s would not be a trusted host: you would lock yourself out.'),
                        $remote
                    );
                }
            }
            $admin->trusted_hosts = implode(',', $trusted);
        }

        /* status, expiry */
        $disabled = $val('disabled', '0') === '1';
        if ($disabled && ($isRoot || $isSelf)) {
            $errors['admin.disabled'] = $isRoot ? gettext('root can not be disabled here.') :
                gettext('You can not disable the administrator you are logged in with.');
        } elseif (!$isRoot) {
            $user->disabled = $disabled ? '1' : '0';
        }
        $expires = $val('expires');
        if ($expires !== '' && ($isRoot || $isSelf)) {
            $errors['admin.expires'] = gettext('root and the administrator you are logged in with can not expire.');
        } elseif ($expires !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $expires)) {
            $errors['admin.expires'] = gettext('Enter a date (YYYY-MM-DD).');
        } elseif (!$isRoot) {
            $user->expires = $expires !== '' ? date('m/d/Y', strtotime($expires)) : '';
        }

        /* two-factor (stock TOTP seed) */
        if ($isApi || $isRemote) {
            $user->otp_seed = '';
        } elseif ($val('twofactor', '0') === '1') {
            $seed = strtoupper(str_replace(' ', '', $val('otp_seed')));
            if ($seed === '') {
                $seed = (string)$user->otp_seed;   /* unchanged (not shown to the editor) */
            }
            if (!preg_match('/^[A-Z2-7]{16,128}=*$/', $seed)) {
                $errors['admin.otp_seed'] = gettext('Generate a seed (base32) for the authenticator app.');
            } else {
                $user->otp_seed = $seed;
            }
        } else {
            $user->otp_seed = '';
        }

        /* SSH keys, one per row */
        $keys = $isApi || $isRemote ? [] : $list('authorizedkeys');
        foreach ($keys as $key) {
            if (!preg_match('/^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+\/=]+( .*)?$/', $key)) {
                $errors['admin.authorizedkeys'] = sprintf(gettext('Not an OpenSSH public key: %s'), substr($key, 0, 40));
                break;
            }
        }
        $user->authorizedkeys = implode("\n", $keys);

        $user->descr = $val('comments');
        $admin->username = $name;
        $admin->shell = $isApi || $isRemote || $val('shell', '1') === '0' ? '0' : '1';
        if (($isApi || $isRemote) && $isRoot) {
            $errors['admin.type'] = gettext('root is always a local administrator.');
        }

        /* model validation (ours and the stock user) */
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $admin->__reference . '.')) {
                $errors['admin.' . substr($field, strlen($admin->__reference) + 1)] ??= $msg->getMessage();
            }
        }
        foreach ($users->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $user->__reference . '.')) {
                $short = substr($field, strlen($user->__reference) + 1);
                $map = ['name' => 'username', 'descr' => 'comments', 'otp_seed' => 'otp_seed'];
                $errors['admin.' . ($map[$short] ?? $short)] ??= $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }

        if ($isRemote) {
            self::ensureRemoteServer();
        }
        Sync::profilePrivileges($mdl);
        $changed = Sync::apply($mdl, $users, $groups);
        /* a new REST API administrator gets its first key right away (the reference flow) */
        $newKey = $isApi && $uuid === null ? $user->apikeys->add() : null;
        $mdl->serializeToConfig(false, true);
        $users->serializeToConfig(false, true);
        $groups->serializeToConfig(false, true);
        Config::getInstance()->save();
        Access::reset();
        $logger = $this->getLogger('audit');
        $logger->notice(sprintf(
            '%s "%s" %s by %s (profile %s)',
            $isApi ? 'REST API administrator' : ($isRemote ? $type . ' (remote) administrator' : 'administrator'),
            $name,
            $uuid === null ? 'created' : 'changed',
            $this->getUserName(),
            $profiles[(string)$admin->profile]['label'] ?? '?'
        ));
        if ($newKey !== null) {
            $logger->notice(sprintf('API key %s... generated for "%s" by %s', substr($newKey['key'], 0, 8), $name, $this->getUserName()));
        }
        if ($before !== null && !$isSelf) {
            $why = [];
            if ($oldName !== $name) {
                $why[] = 'renamed';
            }
            if ($before['profile'] !== (string)$admin->profile) {
                $why[] = 'profile changed';
            }
            if ($before['trusted'] !== (string)$admin->trusted_hosts) {
                $why[] = 'trusted hosts changed';
            }
            if (!$before['disabled'] && (string)$user->disabled === '1') {
                $why[] = 'disabled';
            }
            if ((string)$user->expires !== '' && strtotime('-1 day') > strtotime((string)$user->expires)) {
                $why[] = 'expired';
            }
            if (!empty($why)) {
                $this->endSessions(array_merge([$oldName], $this->wildcardMembers($mdl, $uuid)), implode(', ', $why));
            }
        }
        Sync::reloadBackend(array_filter(array_merge($changed, [$name, $oldName !== $name ? $oldName : ''])));
        $result = ['result' => 'saved', 'uuid' => $admin->getAttributes()['uuid']];
        if ($newKey !== null) {
            $result['apikey'] = ['key' => $newKey['key'], 'secret' => $newKey['secret'], 'username' => $name];
        }
        return $result;
    }

    /** user names of the remote administrators a wildcard administrator created (they follow the wildcard) */
    private function wildcardMembers(PolicyAdmin $mdl, string $uuid): array
    {
        $names = [];
        foreach ($mdl->admins->admin->iterateItems() as $admin) {
            if ((string)$admin->via === $uuid) {
                $names[] = (string)$admin->username;
            }
        }
        return $names;
    }

    /**
     * end the GUI and SSH sessions of accounts that were deleted, disabled, expired or got another profile /
     * other trusted hosts (Sessions::end; the request check of ControllerRoot::doAuth catches the rest)
     */
    private function endSessions(array $names, string $reason): void
    {
        $logger = $this->getLogger('audit');
        foreach (Sessions::end($names) as $name => $count) {
            $logger->notice(sprintf(
                'sessions ended for "%s" (%d GUI, %d SSH, %d other processes) by %s: %s',
                $name,
                $count['gui'] ?? 0,
                $count['ssh'] ?? 0,
                $count['other'] ?? 0,
                $this->getUserName(),
                $reason
            ));
        }
    }

    /** REST API administrator by uuid, with its stock user, inside a config lock */
    private function apiAccount(string $uuid): array
    {
        $mdl = new PolicyAdmin();
        $admin = $mdl->getNodeByReference('admins.admin.' . $uuid);
        if ($admin === null || (string)$admin->type !== 'api') {
            throw new UserException(gettext('The REST API administrator does not exist (anymore).'), gettext('Administrators'));
        }
        $users = new User();
        $user = $users->getUserByName((string)$admin->username);
        if ($user === null) {
            throw new UserException(gettext('The user of this REST API administrator is missing.'), gettext('Administrators'));
        }
        return [$users, $user, (string)$admin->username];
    }

    /** new API key of a REST API administrator; the secret is in this answer only */
    public function generateKeyAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        Config::getInstance()->lock();
        try {
            [$users, $user, $name] = $this->apiAccount($uuid);
        } catch (UserException $e) {
            Config::getInstance()->unlock();
            throw $e;
        }
        $key = $user->apikeys->add();
        $users->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('API key %s... generated for "%s" by %s', substr($key['key'], 0, 8), $name, $this->getUserName()));
        return ['result' => 'saved', 'apikey' => ['key' => $key['key'], 'secret' => $key['secret'], 'username' => $name],
            'apikeys' => self::apiKeys($user)];
    }

    /** remove one API key (POST ref) of a REST API administrator */
    public function revokeKeyAction($uuid = null)
    {
        $ref = (string)$this->request->getPost('ref', null, '');
        if (!$this->request->isPost() || empty($uuid) || !preg_match('/^[0-9a-f]{16}$/', $ref)) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        Config::getInstance()->lock();
        try {
            [$users, $user, $name] = $this->apiAccount($uuid);
        } catch (UserException $e) {
            Config::getInstance()->unlock();
            throw $e;
        }
        $found = null;
        foreach ($user->apikeys->all() as $item) {
            if (Access::keyRef($item['key']) === $ref) {
                $found = $item['key'];
            }
        }
        if ($found === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $user->apikeys->del($found);
        $users->serializeToConfig(false, true);
        Config::getInstance()->save();
        Access::keyForget($found);
        $this->getLogger('audit')->notice(sprintf('API key %s... of "%s" revoked by %s', substr($found, 0, 8), $name, $this->getUserName()));
        return ['result' => 'deleted', 'apikeys' => self::apiKeys($user)];
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost() || empty($uuid)) {
            return ['result' => 'failed'];
        }
        $this->requireSuper();
        Config::getInstance()->lock();
        $mdl = new PolicyAdmin();
        $users = new User();
        $groups = new Group();
        $admin = $mdl->getNodeByReference('admins.admin.' . $uuid);
        if ($admin === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $name = (string)$admin->username;
        $wasApi = (string)$admin->type === 'api';
        $members = $this->wildcardMembers($mdl, $uuid);
        if ($name === 'root' || $name === $this->getUserName()) {
            Config::getInstance()->unlock();
            throw new UserException(
                $name === 'root' ? gettext('root can not be deleted.') :
                    gettext('You can not delete the administrator you are logged in with.'),
                gettext('Administrators')
            );
        }
        $user = $users->getUserByName($name);
        $revoked = [];
        if ($user !== null) {
            foreach ($user->apikeys->all() as $item) {
                $revoked[] = $item['key'];
            }
            $uid = (string)$user->uid;
            foreach ($groups->group->iterateItems() as $group) {
                $members = array_filter(explode(',', (string)$group->member), fn($m) => $m !== '' && $m !== $uid);
                if (implode(',', $members) !== (string)$group->member) {
                    $group->member = implode(',', $members);
                }
            }
            $users->user->del($user->getAttributes()['uuid']);
        }
        $mdl->admins->admin->del($uuid);
        $mdl->serializeToConfig(false, true);
        $users->serializeToConfig(false, true);
        $groups->serializeToConfig(false, true);
        Config::getInstance()->save();
        Access::reset();
        $logger = $this->getLogger('audit');
        foreach ($revoked as $key) {
            Access::keyForget($key);
            $logger->notice(sprintf('API key %s... of "%s" revoked by %s (account deleted)', substr($key, 0, 8), $name, $this->getUserName()));
        }
        $logger->notice(sprintf(
            '%s "%s" deleted by %s',
            $wasApi ? 'REST API administrator' : 'administrator',
            $name,
            $this->getUserName()
        ));
        $this->endSessions(array_merge([$name], $members), 'account deleted');
        Sync::reloadBackend([$name]);
        return ['result' => 'deleted'];
    }
}
