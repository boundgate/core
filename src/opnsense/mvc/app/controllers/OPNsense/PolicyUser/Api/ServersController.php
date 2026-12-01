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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyUser\LogonDetection;
use OPNsense\PolicyUser\Servers;
use OPNsense\PolicyUserLogon\PolicyUserLogon;

/**
 * User & Authentication > LDAP Servers / RADIUS Servers: the stock authentication servers (config system/authserver),
 * shared by the administrator login, firewall users, VPN and the captive portal. Only the fields of our editor
 * are written; other stock settings of a record (group synchronisation for the stock login, ...) stay as they are.
 * Secrets (bind password, shared secret) are never sent to the GUI: empty keeps the stored one.
 * Servers selected for the administrator login (System: Settings) are changed by super_admin only.
 *
 *   search?type=ldap|radius      GET   rows
 *   get_ldap[/<id>], get_radius[/<id>]   GET   {server: {...}} (id = refid)
 *   add_ldap, add_radius, set/<id>       POST  {server: {...}} (set: type of the stored record)
 *   del/<id>                     POST  refused while referenced (Ref.)
 *   test_connect[/<id>]          POST  {server: {...}}: LDAP bind (+ containers), RADIUS request
 *   test_user[/<id>]             POST  {server: {...}, username, password}: credentials and groups
 *   logon_status                 GET   logged-on user detection: state of every domain controller (by host)
 *   test_logon[/<id>]            POST  {server: {...}}: WinRM logon + Security log read of every domain controller
 *                                      of the (unsaved) detection settings; a write (it uses the stored secrets)
 *
 * Windows Active Directory servers also carry the logged-on user detection settings (record keys "logon_<field>",
 * model PolicyUserLogon, one source per server refid). Every save of an LDAP server rewrites the collector
 * configuration and starts / reloads / stops the collector (configd policyuser logon apply).
 */
class ServersController extends ApiControllerBase
{
    /* test_connect / test_user save nothing */
    public static $ospReadActions = ['testConnect', 'testUser'];

    private const SECURE = ['off' => 'TCP - Standard', 'starttls' => 'StartTLS', 'ldaps' => 'SSL - Encrypted'];

    /** Active Directory preset: user objects, disabled accounts excluded */
    private const AD_QUERY = '&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))';

    private ?string $forcedType = null;

    private function type(): string
    {
        $type = $this->forcedType ?? (string)$this->request->get('type', null, '');
        return in_array($type, Servers::TYPES, true) ? $type : 'ldap';
    }

    public function getLdapAction($id = null)
    {
        $this->forcedType = 'ldap';
        return $this->getAction($id);
    }

    public function getRadiusAction($id = null)
    {
        $this->forcedType = 'radius';
        return $this->getAction($id);
    }

    public function addLdapAction()
    {
        $this->forcedType = 'ldap';
        return $this->save(null);
    }

    public function addRadiusAction()
    {
        $this->forcedType = 'radius';
        return $this->save(null);
    }

    private function callerIsSuper(): bool
    {
        return (new ACL())->hasPrivilege($this->getUserName(), 'page-all');
    }

    private static function refs(): array
    {
        return class_exists('OPNsense\\Policy\\References') ? \OPNsense\Policy\References::rowsByKey('authserver') : [];
    }

    /** @return array refid => description of the certificate authorities of the trust store */
    private static function cas(): array
    {
        $result = [];
        foreach (Config::getInstance()->object()->ca ?? [] as $ca) {
            if ((string)$ca->refid !== '' && (string)$ca->crt !== '') {
                $result[(string)$ca->refid] = (string)$ca->descr !== '' ? (string)$ca->descr : (string)$ca->refid;
            }
        }
        return $result;
    }

    private static function secure(array $p): string
    {
        $t = $p['ldap_urltype'] ?? '';
        return str_contains($t, 'StartTLS') ? 'starttls' : (str_contains($t, 'Standard') ? 'off' : 'ldaps');
    }

    private static function id(array $p): string
    {
        return ($p['refid'] ?? '') !== '' ? $p['refid'] : $p['name'];
    }

    public function searchAction()
    {
        $type = $this->type();
        $refs = self::refs();
        $admin = Servers::adminLoginServers();
        $logon = $type === 'ldap' ? new PolicyUserLogon() : null;
        $status = $type === 'ldap' ? self::logonStatus() : [];
        $rows = [];
        foreach (Servers::all() as $name => $p) {
            if ($p['type'] !== $type) {
                continue;
            }
            $row = ['uuid' => self::id($p), 'name' => $name, 'host' => $p['host'] ?? '', 'refs' => $refs[$name] ?? [],
                'admin_login' => in_array($name, $admin, true) ? '1' : '0'];
            if ($type === 'ldap') {
                $row += ['port' => $p['ldap_port'] ?? '', 'cn' => $p['ldap_attr_user'] ?? '', 'dn' => $p['ldap_basedn'] ?? '',
                    'bind' => !empty($p['ldap_binddn']) ? 'regular' : 'anonymous', 'secure' => self::secure($p),
                    'preset' => ($p['ldap_preset'] ?? '') === 'ad' ? 'ad' : 'generic',
                    'logon' => self::logonSummary($logon, $status, $p)];
            } else {
                $row += ['port' => $p['radius_auth_port'] ?? '1812', 'acct' => !empty($p['radius_acct_port']) ? '1' : '0',
                    'method' => $p['radius_protocol'] ?? 'PAP', 'nas_ip' => $p['radius_nasipaddress'] ?? ''];
            }
            $rows[] = $row;
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    /** editor record of stock properties */
    private static function record(array $p, string $type): array
    {
        if ($type === 'ldap') {
            return [
                'name' => $p['name'] ?? '', 'host' => $p['host'] ?? '', 'ldap_port' => $p['ldap_port'] ?? '389',
                'ldap_attr_user' => $p['ldap_attr_user'] ?? (empty($p) ? 'sAMAccountName' : 'cn'), 'ldap_basedn' => $p['ldap_basedn'] ?? '',
                'bind' => empty($p) || !empty($p['ldap_binddn']) ? 'regular' : 'anonymous', 'ldap_binddn' => $p['ldap_binddn'] ?? '',
                'ldap_bindpw' => '', 'has_bindpw' => !empty($p['ldap_bindpw']) ? '1' : '0',
                'secure' => isset($p['ldap_urltype']) ? self::secure($p) : 'off', 'ldap_scope' => $p['ldap_scope'] ?? 'subtree',
                'ldap_authcn' => $p['ldap_authcn'] ?? '', 'ldap_extended_query' => $p['ldap_extended_query'] ?? (empty($p) ? self::AD_QUERY : ''),
                'ldap_attr_memberof' => $p['ldap_attr_memberof'] ?? (empty($p) ? 'memberOf' : ''),
                'preset' => in_array($p['ldap_preset'] ?? '', ['ad', 'generic'], true) ? $p['ldap_preset'] : (empty($p) ? 'ad' : 'generic'),
                'ldap_tls_verify' => ($p['ldap_tls_verify'] ?? '1') === '0' ? '0' : '1', 'ldap_caref' => $p['ldap_caref'] ?? '',
            ];
        }
        return [
            'name' => $p['name'] ?? '', 'host' => $p['host'] ?? '', 'radius_secret' => '',
            'has_secret' => !empty($p['radius_secret']) ? '1' : '0', 'radius_auth_port' => $p['radius_auth_port'] ?? '1812',
            'accounting' => !empty($p['radius_acct_port']) ? '1' : '0', 'radius_acct_port' => $p['radius_acct_port'] ?? '1813',
            'radius_timeout' => $p['radius_timeout'] ?? '5',
            'method' => ($p['radius_protocol'] ?? 'PAP') === 'PAP' ? 'default' : 'specify',
            'radius_protocol' => $p['radius_protocol'] ?? 'PAP', 'radius_nasipaddress' => $p['radius_nasipaddress'] ?? '',
        ];
    }

    public function getAction($id = null)
    {
        $type = $this->type();
        $cas = [];
        foreach (self::cas() as $ref => $descr) {
            $cas[] = ['value' => $ref, 'label' => $descr];
        }
        if ($id === null) {
            $rec = self::record([], $type) + ['admin_login' => '0'];
            if ($type === 'ldap') {
                $rec += self::logonRecord(null);
            }
            return ['server' => $rec, 'meta' => ['super' => $this->callerIsSuper(), 'cas' => $cas]];
        }
        $p = Servers::find((string)$id);
        if ($p === null || $p['type'] !== $type) {
            return ['result' => 'failed', 'message' => gettext('The server does not exist (anymore).')];
        }
        $rec = self::record($p, $type);
        $rec['admin_login'] = in_array($p['name'], Servers::adminLoginServers(), true) ? '1' : '0';
        $rec['ref'] = count(self::refs()[$p['name']] ?? []);
        if ($type === 'ldap') {
            $rec += self::logonRecord((new PolicyUserLogon())->sourceOf($p['refid'] ?? ''));
        }
        return ['server' => $rec, 'meta' => ['super' => $this->callerIsSuper(), 'cas' => $cas]];
    }

    /**
     * stock properties from the posted editor record (secrets: empty keeps $old's)
     * @return array [props, errors]
     */
    private function props(array $data, string $type, array $old): array
    {
        $val = fn($key) => is_string($data[$key] ?? null) ? trim($data[$key]) : '';
        $errors = [];
        $p = ['name' => $val('name'), 'type' => $type, 'host' => $val('host')];
        if (!preg_match('/^[a-zA-Z0-9_+\-.][a-zA-Z0-9_+\-. ]{0,63}$/', $p['name']) || strcasecmp($p['name'], 'Local Database') === 0) {
            $errors['name'] = gettext('A name of up to 64 letters, digits, spaces and the characters _ + - . is required.');
        }
        if (!preg_match('/^[a-zA-Z0-9.:_-]{1,253}$/', $p['host'])) {
            $errors['host'] = gettext('Enter a host name or an IP address.');
        }
        $port = fn($key, $default) => $val($key) === '' ? $default : $val($key);
        if ($type === 'ldap') {
            $p['ldap_port'] = $port('ldap_port', '389');
            $p['ldap_attr_user'] = $val('ldap_attr_user') ?: 'cn';
            $p['ldap_basedn'] = $val('ldap_basedn');
            $p['ldap_urltype'] = self::SECURE[$val('secure')] ?? self::SECURE['off'];
            $p['ldap_protver'] = '3';
            $p['ldap_scope'] = $val('ldap_scope') === 'one' ? 'one' : 'subtree';
            $p['ldap_authcn'] = $val('ldap_authcn') !== '' ? $val('ldap_authcn') : $p['ldap_basedn'];
            $p['ldap_extended_query'] = $val('ldap_extended_query');
            $p['ldap_attr_memberof'] = $val('ldap_attr_memberof');
            $p['ldap_preset'] = $val('preset') === 'generic' ? 'generic' : 'ad';
            $p['ldap_tls_verify'] = $val('ldap_tls_verify') === '0' ? '0' : '1';
            $p['ldap_caref'] = $val('ldap_caref') !== '' ? $val('ldap_caref') : null;
            if ($p['ldap_caref'] !== null && !array_key_exists($p['ldap_caref'], self::cas())) {
                $errors['ldap_caref'] = gettext('Select a certificate authority of the trust store.');
            }
            if ($val('bind') === 'regular') {
                $p['ldap_binddn'] = $val('ldap_binddn');
                $p['ldap_bindpw'] = is_string($data['ldap_bindpw'] ?? null) && $data['ldap_bindpw'] !== ''
                    ? $data['ldap_bindpw'] : ($old['ldap_bindpw'] ?? '');
                if ($p['ldap_binddn'] === '') {
                    $errors['ldap_binddn'] = gettext('Enter the bind DN.');
                }
                if ($p['ldap_bindpw'] === '') {
                    $errors['ldap_bindpw'] = gettext('Enter the bind password.');
                }
            } else {
                $p['ldap_binddn'] = null;
                $p['ldap_bindpw'] = null;
            }
            if ($p['ldap_basedn'] === '') {
                $errors['ldap_basedn'] = gettext('Enter the distinguished name to search users in.');
            }
            if (!ctype_digit($p['ldap_port']) || (int)$p['ldap_port'] < 1 || (int)$p['ldap_port'] > 65535) {
                $errors['ldap_port'] = gettext('Enter a port between 1 and 65535.');
            }
            if (!preg_match('/^[A-Za-z][A-Za-z0-9-]{0,63}$/', $p['ldap_attr_user'])) {
                $errors['ldap_attr_user'] = gettext('Enter an attribute name, e.g. cn, uid or sAMAccountName.');
            }
            if ($p['ldap_attr_memberof'] !== '' && !preg_match('/^[A-Za-z][A-Za-z0-9-]{0,63}$/', $p['ldap_attr_memberof'])) {
                $errors['ldap_attr_memberof'] = gettext('Enter an attribute name, e.g. memberOf.');
            }
        } else {
            $p['radius_secret'] = is_string($data['radius_secret'] ?? null) && $data['radius_secret'] !== ''
                ? $data['radius_secret'] : ($old['radius_secret'] ?? '');
            $p['radius_auth_port'] = $port('radius_auth_port', '1812');
            $p['radius_acct_port'] = $val('accounting') === '1' ? $port('radius_acct_port', '1813') : null;
            $p['radius_timeout'] = $port('radius_timeout', '5');
            $p['radius_protocol'] = $val('method') === 'specify' && $val('radius_protocol') === 'MSCHAPv2' ? 'MSCHAPv2' : 'PAP';
            $p['radius_nasipaddress'] = $val('radius_nasipaddress');
            if ($p['radius_secret'] === '') {
                $errors['radius_secret'] = gettext('Enter the shared secret.');
            }
            foreach (['radius_auth_port', 'radius_acct_port'] as $f) {
                if ($p[$f] !== null && (!ctype_digit($p[$f]) || (int)$p[$f] < 1 || (int)$p[$f] > 65535)) {
                    $errors[$f] = gettext('Enter a port between 1 and 65535.');
                }
            }
            if (!ctype_digit($p['radius_timeout']) || (int)$p['radius_timeout'] < 1 || (int)$p['radius_timeout'] > 60) {
                $errors['radius_timeout'] = gettext('Enter 1 to 60 seconds.');
            }
            if ($p['radius_nasipaddress'] !== '' && filter_var($p['radius_nasipaddress'], FILTER_VALIDATE_IP) === false) {
                $errors['radius_nasipaddress'] = gettext('Enter an IP address.');
            }
        }
        return [$p, $errors];
    }

    public function addAction()
    {
        return $this->save(null);
    }

    public function setAction($id = null)
    {
        $stored = !empty($id) ? Servers::find((string)$id) : null;
        if ($stored === null) {
            return ['result' => 'failed', 'message' => gettext('The server does not exist (anymore).')];
        }
        $this->forcedType = $stored['type'];
        return $this->save((string)$id);
    }

    private function save(?string $id): array
    {
        $data = $this->request->getPost('server');
        if (!$this->request->isPost() || !is_array($data)) {
            return ['result' => 'failed'];
        }
        $type = $this->type();
        $old = $id !== null ? Servers::find($id) : [];
        if ($old === null || ($id !== null && $old['type'] !== $type)) {
            return ['result' => 'failed', 'message' => gettext('The server does not exist (anymore).')];
        }
        [$p, $errors] = $this->props($data, $type, $old);
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $node) {
            if ((string)$node->name === $p['name'] && ($id === null || (string)$node->name !== ($old['name'] ?? ''))) {
                $errors['name'] = gettext('An authentication server with this name already exists.');
            }
        }
        $admin = Servers::adminLoginServers();
        if ($id !== null && in_array($old['name'], $admin, true) && !$this->callerIsSuper()) {
            throw new UserException(gettext('This server is used for the administrator login: only super_admin can change it.'),
                gettext('Authentication servers'));
        }
        if ($id !== null && $old['name'] !== $p['name'] && !empty(self::refs()[$old['name']] ?? [])) {
            $errors['name'] = gettext('The server is referenced by name (see Ref.): remove the references before renaming.');
        }
        $refid = $id !== null && ($old['refid'] ?? '') !== '' ? $old['refid'] : uniqid();
        $logon = $type === 'ldap' && array_key_exists('logon_enabled', $data);
        if ($logon) {
            $errors += $this->applyLogon(new PolicyUserLogon(), $refid, $data, $p);
        }
        if (!empty($errors)) {
            $v = [];
            foreach ($errors as $k => $m) {
                $v['server.' . $k] = $m;
            }
            return ['result' => 'failed', 'validations' => $v];
        }
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        if ($logon) {
            $mdl = new PolicyUserLogon();
            $this->applyLogon($mdl, $refid, $data, $p);
            $mdl->serializeToConfig(false, true);
        }
        $node = null;
        if ($id !== null) {
            foreach ($cfg->system->authserver as $n) {
                if ((string)$n->name === $old['name']) {
                    $node = $n;
                    break;
                }
            }
        }
        if ($node === null) {
            $node = $cfg->system->addChild('authserver');
            $node->addChild('refid', $refid);
        } elseif ((string)$node->refid === '') {
            $node->refid = $refid;
        }
        foreach ($p as $key => $value) {
            if ($value === null) {
                unset($node->$key);
            } elseif (isset($node->$key)) {
                $node->$key = $value;
            } else {
                $node->addChild($key, htmlspecialchars($value, ENT_XML1));
            }
        }
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('%s server "%s" %s by %s', strtoupper($type), $p['name'],
            $id === null ? 'created' : 'changed', $this->getUserName()));
        if ($type === 'ldap') {
            (new Backend())->configdRun('policyuser logon apply');
        }
        return ['result' => 'saved', 'uuid' => (string)$node->refid];
    }

    public function delAction($id = null)
    {
        if (!$this->request->isPost() || empty($id)) {
            return ['result' => 'failed'];
        }
        $p = Servers::find((string)$id);
        if ($p === null) {
            return ['result' => 'not found'];
        }
        if (class_exists('OPNsense\\Policy\\References')) {
            \OPNsense\Policy\References::throwInUse('authserver', $p['name'], gettext('Authentication servers'),
                gettext('The server %1$s is used by: %2$s. Remove it there first.'));
        }
        Config::getInstance()->lock();
        $cfg = Config::getInstance()->object();
        $logon = null;
        if (($p['refid'] ?? '') !== '') {
            $mdl = new PolicyUserLogon();
            $src = $mdl->sourceOf($p['refid']);
            if ($src !== null) {
                $mdl->sources->source->del($src->getAttributes()['uuid']);
                $mdl->serializeToConfig(false, true);
                $logon = true;
            }
        }
        foreach ($cfg->system->authserver as $n) {
            if ((string)$n->name === $p['name']) {
                $dom = dom_import_simplexml($n);
                $dom->parentNode->removeChild($dom);
                break;
            }
        }
        Config::getInstance()->save();
        $this->getLogger('audit')->notice(sprintf('authentication server "%s" deleted by %s', $p['name'], $this->getUserName()));
        if ($logon) {
            (new Backend())->configdRun('policyuser logon apply');
        }
        return ['result' => 'deleted'];
    }

    /** posted (unsaved) editor values on top of the stored server */
    private function testProps($id): array
    {
        $old = !empty($id) ? (Servers::find((string)$id) ?? []) : [];
        $type = $old['type'] ?? $this->type();
        $data = $this->request->getPost('server');
        [$p] = $this->props(is_array($data) ? $data : [], $type, $old);
        $p['refid'] = $old['refid'] ?? 'test';
        return $p;
    }

    public function testConnectAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $p = $this->testProps($id);
        if ($p['type'] === 'ldap') {
            [$ok, $message, $containers] = Servers::testLdap($p);
            return ['result' => $ok ? 'ok' : 'failed', 'message' => $message, 'containers' => array_slice($containers, 0, 200)];
        }
        [$ok, $message] = Servers::testRadius($p);
        return ['result' => $ok ? 'ok' : 'failed', 'message' => $message];
    }

    public function testUserAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $p = $this->testProps($id);
        $user = trim((string)$this->request->getPost('username', null, ''));
        $password = (string)$this->request->getPost('password', null, '');
        if ($user === '' || $password === '') {
            return ['result' => 'failed', 'message' => gettext('Enter user name and password.')];
        }
        $conn = Servers::connector($p);
        $ok = $conn !== null && $conn->authenticate($user, $password);
        $this->getLogger('audit')->notice(sprintf('credentials of "%s" tested against %s server "%s" by %s: %s', $user,
            strtoupper($p['type']), $p['name'], $this->getUserName(), $ok ? 'accepted' : 'rejected'));
        if (!$ok) {
            return ['result' => 'failed', 'message' => sprintf(gettext('The server rejected the credentials of %s (or did not answer).'), $user)];
        }
        return ['result' => 'ok', 'message' => sprintf(gettext('Credentials of %s accepted.'), $user), 'groups' => $conn->memberships];
    }

    /* ---- logged-on user detection (Windows Active Directory servers) ---- */

    /** editor record of the detection settings of a source (defaults without one); the password is never sent */
    private static function logonRecord($src): array
    {
        $mdl = new PolicyUserLogon();
        $node = $src ?? $mdl->sources->source->Add();
        $rec = [];
        foreach (LogonDetection::FIELDS as $f) {
            $rec['logon_' . $f] = $f === 'password' ? '' : (string)$node->$f;
        }
        $rec['logon_has_password'] = $src !== null && (string)$src->password !== '' ? '1' : '0';
        return $rec;
    }

    /** posted list field (array or newline / comma separated text: dcs, addresses) -> newline separated text */
    private static function logonList($value, bool $commas): string
    {
        $items = is_array($value) ? $value : preg_split($commas ? '/[\n,]/' : '/\n/', str_replace("\r", '', (string)$value));
        return implode("\n", array_values(array_filter(array_map('trim', $items), 'strlen')));
    }

    /**
     * the posted detection settings onto the source of $refid (created when missing)
     * @return array validation messages by record key
     */
    private function applyLogon(PolicyUserLogon $mdl, string $refid, array $data, array $p): array
    {
        $src = $mdl->sourceOf($refid);
        if ($src === null) {
            $src = $mdl->sources->source->Add();
            $src->server = $refid;
        }
        foreach (LogonDetection::FIELDS as $f) {
            $value = $data['logon_' . $f] ?? null;
            if ($value === null) {
                continue;
            }
            if (in_array($f, ['dcs', 'ignore_users', 'ignore_addresses', 'multiuser_hosts', 'member_servers'], true)) {
                $value = self::logonList($value, $f !== 'ignore_users');
            } elseif (!is_string($value)) {
                continue;
            } elseif ($f === 'password') {
                if ($value === '') {
                    continue;   /* unchanged */
                }
            } else {
                $value = trim($value);
            }
            $src->$f = $value;
        }
        $errors = [];
        if (($p['ldap_preset'] ?? '') !== 'ad') {
            $src->enabled = '0';    /* Windows Active Directory only */
        } elseif ((string)$src->enabled === '1' && (string)$src->credentials === 'bind' && empty($p['ldap_binddn'])) {
            $errors['logon_credentials'] = gettext('The server has no bind account (Bind Type Anonymous): enter a separate account.');
        }
        if ((string)$src->caref !== '' && !array_key_exists((string)$src->caref, self::cas())) {
            $errors['logon_caref'] = gettext('Select a certificate authority of the trust store.');
        }
        $prefix = 'sources.source.' . $src->getAttributes()['uuid'] . '.';
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, $prefix)) {
                $errors['logon_' . substr($field, strlen($prefix))] ??= $msg->getMessage();
            }
        }
        return $errors;
    }

    /** @return array "host|source" (host lower case) => collector status row; "checks|source" => workstation check counters */
    private static function logonStatus(): array
    {
        $data = json_decode((new Backend())->configdRun('policyuser logon status') ?? '', true);
        $result = [];
        foreach (is_array($data['servers'] ?? null) ? $data['servers'] : [] as $row) {
            if (is_array($row) && isset($row['host'])) {
                $result[strtolower($row['host']) . '|' . ($row['source'] ?? '')] = $row;
            }
        }
        foreach (is_array($data['checks'] ?? null) ? $data['checks'] : [] as $row) {
            if (is_array($row) && isset($row['source'])) {
                $result['checks|' . $row['source']] = $row;
            }
        }
        return $result;
    }

    /** @return array per domain controller of a source: host and its state for the GUI */
    private static function logonHosts($src, array $status, array $p): array
    {
        $values = LogonDetection::values($src);
        $hosts = PolicyUserLogon::lines($values['dcs']);
        if (empty($hosts) && ($p['host'] ?? '') !== '') {
            $hosts = [$p['host']];
        }
        $on = $values['enabled'] === '1' && ($p['ldap_preset'] ?? '') === 'ad';
        $protocol = $values['protocol'] === 'http' ? 'http' : 'https';
        $port = (int)$values['port'] > 0 ? (int)$values['port'] : LogonDetection::defaultPort($protocol);
        $auth = $values['auth'] === 'kerberos' ? 'kerberos' : 'ntlm';
        $hosts = array_fill_keys(array_unique(array_map('strtolower', $hosts)), 'dc');
        /* member servers: as listed, and every address of an address object the collector reads */
        foreach (PolicyUserLogon::lines($values['member_servers']) as $entry) {
            if (LogonDetection::addressObject($entry) === null) {
                $hosts[strtolower($entry)] ??= 'member';
            }
        }
        foreach ($status as $key => $st) {
            if (($st['kind'] ?? '') === 'member' && ($st['source'] ?? '') === $p['name'] && str_ends_with($key, '|' . $p['name'])) {
                $hosts[strtolower($st['host'])] ??= 'member';
            }
        }
        $rows = [];
        foreach ($hosts as $host => $kind) {
            $st = $status[$host . '|' . $p['name']] ?? null;
            $rows[] = [
                'host' => $host,
                'kind' => $kind,
                'state' => !$on ? 'disabled' : ($st['state'] ?? 'pending'),
                'read_by' => $st['read_by'] ?? '',
                /* the connection in use (collector), else the configured one */
                'protocol' => $st['protocol'] ?? $protocol,
                'port' => $st['port'] ?? $port,
                /* kerberos, ntlm, or ntlm-fallback (Kerberos failed, NTLM used) */
                'auth' => $st['auth'] ?? $auth,
                'last_event' => $st['last_event'] ?? 0,
                'events_per_min' => $st['events_per_min'] ?? 0,
                'logons_total' => $st['logons_total'] ?? 0,
                'error' => $st['error'] ?? '',
                'error_time' => $st['error_time'] ?? 0,
            ];
        }
        return $rows;
    }

    /** list column: off / on with the number of domain controllers read without error */
    private static function logonSummary(?PolicyUserLogon $mdl, array $status, array $p): array
    {
        $src = $mdl !== null && ($p['refid'] ?? '') !== '' ? $mdl->sourceOf($p['refid']) : null;
        if ($src === null || ($p['ldap_preset'] ?? '') !== 'ad' || (string)$src->enabled !== '1') {
            return ['enabled' => '0'];
        }
        $hosts = self::logonHosts($src, $status, $p);
        $ok = count(array_filter($hosts, fn($h) => in_array($h['state'], ['connected', 'shared'], true)));
        $errors = array_values(array_filter($hosts, fn($h) => $h['state'] === 'error'));
        return ['enabled' => '1', 'total' => count($hosts), 'ok' => $ok, 'errors' => count($errors),
            'error' => $errors[0]['error'] ?? ''];
    }

    public function logonStatusAction($id = null)
    {
        $p = !empty($id) ? Servers::find((string)$id) : null;
        if ($p === null || $p['type'] !== 'ldap') {
            return ['servers' => []];
        }
        $src = (new PolicyUserLogon())->sourceOf($p['refid'] ?? '');
        $status = self::logonStatus();
        $checks = $src !== null && (string)$src->workstation_check === '1' ? ($status['checks|' . $p['name']] ?? ['checks' => 0]) : null;
        return ['servers' => $src !== null ? self::logonHosts($src, $status, $p) : [], 'checks' => $checks];
    }

    public function testLogonAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $old = !empty($id) ? (Servers::find((string)$id) ?? []) : [];
        $data = $this->request->getPost('server');
        $data = is_array($data) ? $data : [];
        [$p] = $this->props($data, 'ldap', $old);
        $p['refid'] = $old['refid'] ?? '';
        $mdl = new PolicyUserLogon();
        $errors = $this->applyLogon($mdl, $p['refid'] !== '' ? $p['refid'] : 'test', $data, ['ldap_preset' => 'ad'] + $p);
        unset($errors['logon_password'], $errors['logon_username']);
        if (!empty($errors)) {
            return ['result' => 'failed', 'message' => reset($errors)];
        }
        $src = $mdl->sourceOf($p['refid'] !== '' ? $p['refid'] : 'test');
        $source = LogonDetection::source($p, LogonDetection::values($src));
        if ($source['username'] === '' || $source['password'] === '') {
            return ['result' => 'failed', 'message' => gettext('Enter the account and password that read the logon events.')];
        }
        LogonDetection::exportTest($source);
        $this->getLogger('audit')->notice(sprintf('logged-on user detection of LDAP server "%s" tested by %s', $p['name'], $this->getUserName()));
        return json_decode((new Backend())->configdRun('policyuser logon test') ?? '', true) ?:
            ['result' => 'failed', 'message' => gettext('No answer from the connection test.')];
    }
}
