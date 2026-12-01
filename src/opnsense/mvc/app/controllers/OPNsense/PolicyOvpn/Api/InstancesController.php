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

namespace OPNsense\PolicyOvpn\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\OpenVPN\OpenVPN;
use OPNsense\OpenVPN\PlainOpenVPN;
use OPNsense\PolicyOvpn\PolicyOvpn;
use OPNsense\Trust\Store;

/**
 * VPN > OpenVPN, tab Instances. Every save / delete applies at once (configd policy_ovpn apply: managed stock
 * instances, interfaces, site to site peers).
 *
 *   search_instance        GET   rows {uuid, enabled, name, role, type, device, protocol, port, interfaces, remote,
 *                                 pool4, pool6, ifkey, interface, device_name, description}
 *   get_instance[/<uuid>] / add_instance / set_instance/<uuid> / del_instance/<uuid> / toggle_instance/<uuid>
 *                                 (delete refused while the instance's interface is referenced)
 *   options                GET   interfaces, certificates, cas, groups, users, objects (address objects), servers
 *   import                 POST  {name, profile, interface}: VPN provider profile (.ovpn) -> client instance (disabled)
 *   download/<uuid>        GET   {filename, content (base64)}: client configuration of a remote access server
 */
class InstancesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'instance';
    protected static $internalModelClass = 'OPNsense\PolicyOvpn\PolicyOvpn';

    public static $ospReadActions = ['options', 'download'];

    private function apply(array $result): array
    {
        if (($result['result'] ?? '') === 'saved' || ($result['result'] ?? '') === 'deleted' || isset($result['changed'])) {
            $apply = json_decode(trim((string)(new Backend())->configdRun('policy_ovpn apply', false, 120)), true);
            $result['apply'] = is_array($apply) ? $apply : ['applied' => false];
        }
        return $result;
    }

    public function searchInstanceAction()
    {
        $cfg = Config::getInstance()->object();
        $rows = [];
        foreach ($this->getModel()->instancesByUuid() as $uuid => $n) {
            $ifkey = (string)$n->ifkey;
            $rows[] = [
                'uuid' => $uuid,
                'enabled' => (string)$n->enabled,
                'name' => (string)$n->name,
                'role' => (string)$n->role,
                'type' => (string)$n->type,
                'device' => (string)$n->device,
                'protocol' => (string)$n->protocol,
                'port' => (string)$n->port,
                'interfaces' => array_values(array_filter(explode(',', (string)$n->interfaces))),
                'remote' => (string)$n->remote,
                'user_group' => (string)$n->user_group,
                'pool4' => (string)$n->pool4,
                'pool6' => (string)$n->pool6,
                'tap_address' => (string)$n->tap_address,
                'ifkey' => $ifkey,
                'device_name' => $ifkey !== '' && isset($cfg->interfaces->$ifkey) ? (string)$cfg->interfaces->$ifkey->if : '',
                'description' => (string)$n->description,
                'auth_method' => (string)$n->auth_method,
                /* remote access: enabled accept policies from its interface (none: every user is refused) */
                'policies' => (string)$n->type === 'remote_access' && (string)$n->role === 'server'
                    ? count(\OPNsense\PolicyOvpn\Session::policiesFrom($ifkey)) : null,
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    public function getInstanceAction($uuid = null)
    {
        $result = $this->getBase('instance', 'instances.instance', $uuid);
        /* secrets never leave the firewall: empty on save keeps them */
        foreach (self::SECRETS as $f) {
            if (isset($result['instance'][$f])) {
                $result['instance'][$f . '_set'] = $result['instance'][$f] !== '' ? '1' : '0';
                $result['instance'][$f] = '';
            }
        }
        if ($uuid === null && isset($result['instance'])) {
            /* a new instance: suggested port (UDP 443 for the first remote access server, else 1194 or the next free) */
            $result['instance']['port'] = (string)$this->getModel()->suggestedPorts()['remote_access'];
            $result['instance']['protocol'] = ['udp' => ['value' => 'UDP', 'selected' => 1], 'tcp' => ['value' => 'TCP', 'selected' => 0]];
        }
        return $result;
    }

    private const SECRETS = ['password', 'sso_client_secret'];

    /** an empty secret on save keeps the stored one */
    private function keepPassword($uuid): void
    {
        $post = $_POST['instance'] ?? null;
        if (!is_array($post)) {
            return;
        }
        $node = $uuid !== null ? $this->getModel()->getNodeByReference('instances.instance.' . $uuid) : null;
        foreach (self::SECRETS as $f) {
            if ((string)($post[$f] ?? '') === '') {
                $_POST['instance'][$f] = $node !== null ? (string)$node->$f : '';
            }
        }
    }

    /**
     * import a VPN provider's client profile (.ovpn) as a disabled "VPN provider (WAN)" client instance
     * POST {name, profile, interface}
     */
    public function importAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $ifkey = (string)$this->request->getPost('interface');
        if (!isset(PolicyOvpn::listenInterfaces()[$ifkey])) {
            $ifkey = 'wan';
        }
        $res = \OPNsense\PolicyOvpn\Import::profile((string)$this->request->getPost('name'), (string)$this->request->getPost('profile'), $ifkey);
        if (($res['result'] ?? '') === 'ok') {
            $this->getLogger('audit')->notice(sprintf('OpenVPN provider profile imported as %s by %s', (string)$this->request->getPost('name'), $this->getUserName()));
        }
        return $res;
    }

    public function addInstanceAction()
    {
        return $this->apply($this->addBase('instance', 'instances.instance'));
    }

    public function setInstanceAction($uuid)
    {
        $this->keepPassword($uuid);
        return $this->apply($this->setBase('instance', 'instances.instance', $uuid));
    }

    public function toggleInstanceAction($uuid, $enabled = null)
    {
        return $this->apply($this->toggleBase('instances.instance', $uuid, $enabled));
    }

    public function delInstanceAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('instances.instance.' . $uuid);
        if ($node !== null && (string)$node->ifkey !== '' && class_exists('OPNsense\\Policy\\References')) {
            $refusal = \OPNsense\Policy\References::refusal('interface', (string)$node->ifkey,
                gettext('The interface of %1$s is still used by %2$s.'));
            if ($refusal !== null) {
                return $refusal;
            }
        }
        return $this->apply($this->delBase('instances.instance', $uuid));
    }

    public function optionsAction()
    {
        $rows = fn($map) => array_map(fn($k, $v) => ['value' => (string)$k, 'label' => $v], array_keys($map), array_values($map));
        $ifs = [];
        foreach (PolicyOvpn::listenInterfaces() as $key => $info) {
            $ifs[] = ['value' => $key, 'label' => $info['descr'] . ' (' . $info['device'] . ')', 'type' => 'interface'];
        }
        $objects = [];
        foreach (PolicyOvpn::networkObjects() as $name => [$type, $descr]) {
            $objects[] = ['value' => $name, 'label' => $name, 'type' => $type, 'description' => $descr];
        }
        $servers = [];
        foreach ($this->getModel()->instancesByUuid() as $uuid => $n) {
            if ((string)$n->role === 'server') {
                $servers[] = ['value' => $uuid, 'label' => (string)$n->name, 'type' => (string)$n->type];
            }
        }
        return [
            'interfaces' => $ifs,
            'certificates' => $rows(PolicyOvpn::certificates()),
            'groups' => array_map(fn($g) => ['value' => $g, 'label' => $g, 'type' => 'group'], PolicyOvpn::userGroups()),
            'users' => array_map(fn($u) => ['value' => $u, 'label' => $u, 'type' => 'user'], PolicyOvpn::userNames()),
            'cas' => $rows(PolicyOvpn::authorities()),
            'objects' => $objects,
            'servers' => $servers,
            'auth_server' => PolicyOvpn::authServerName(),
            'ports' => $this->getModel()->suggestedPorts(),
            'sso_installed' => \OPNsense\PolicyOvpn\Sso::installed(),
        ];
    }

    /**
     * client configuration of a remote access server instance (stock exporter "File Only": user name / password,
     * server CA inline, no secrets)
     */
    public function downloadAction($uuid = null)
    {
        $n = $uuid !== null ? $this->getModel()->getNodeByReference('instances.instance.' . $uuid) : null;
        if ($n === null || (string)$n->role !== 'server' || (string)$n->type !== 'remote_access') {
            return ['result' => 'failed', 'message' => gettext('Client configurations exist for remote access servers only.')];
        }
        $server = (string)$n->stock !== '' ? (new OpenVPN())->getInstanceById((string)$n->stock) : null;
        if ($server === null) {
            return ['result' => 'failed', 'message' => gettext('The instance is not enabled (or not applied yet).')];
        }
        $config = $server;
        $config['server_ca_chain'] = '';
        if (!empty($server['certref'])) {
            $cert = Store::getCertificate($server['certref']);
            if ($cert) {
                $config['server_cert_is_srv'] = $cert['is_server'];
                $config['server_subject'] = $cert['subject'] ?? null;
                $config['server_ca_chain'] = $cert['ca']['crt'] ?? '';
                if ($config['server_ca_chain'] === '' && !empty($cert['crt'])) {
                    $config['server_ca_chain'] = $cert['crt'];
                }
            }
        }
        $hostname = trim((string)$n->remote);
        if ($hostname === '') {
            $cfg = Config::getInstance()->object();
            foreach (array_filter(explode(',', (string)$n->interfaces)) as $ifkey) {
                $addr = (string)($cfg->interfaces->$ifkey->ipaddr ?? '');
                if (filter_var($addr, FILTER_VALIDATE_IP)) {
                    $hostname = $addr;
                    break;
                }
            }
        }
        if ($hostname === '') {
            return ['result' => 'failed', 'message' => gettext('Enter the address clients connect to (Server address).')];
        }
        $config['hostname'] = $hostname;
        $config['validate_server_cn'] = '1';
        $config['template'] = 'PlainOpenVPN';
        $config['auth_nocache'] = '1';
        $config['description'] = (string)$n->name;
        $config['plain_config'] = "auth-retry interact\nverb 3";
        $notes = '';
        if ((string)$n->auth_method === 'sso') {
            /* single sign-on: the client still sends (any) user name / password, then opens the sign-in page */
            $config['mode'] = 'server_tls_user';
            $notes = gettext('Single sign-on: the client opens the identity provider\'s sign-in page in a browser. Supported by the OpenVPN community client openvpn-gui 2.6+, Tunnelblick 4, Viscosity and openvpn3 (Linux); OpenVPN Connect only partly; not by NetworkManager-openvpn or the plain openvpn command line. Enter any user name and password when the client asks.');
            /* clients that do not announce web authentication themselves (openvpn 2.6 command line) */
            $config['plain_config'] .= "\nsetenv IV_SSO openurl,webauth";
            $config['plain_config'] .= "\n# single sign-on (" . preg_replace('/[^A-Za-z0-9.:\/_-]/', '', (string)$n->sso_issuer) . "): web authentication, any user name / password";
        }
        $provider = new PlainOpenVPN();
        $provider->setConfig($config);
        return ['result' => 'ok', 'filename' => $provider->getFilename(), 'filetype' => $provider->getFileType(),
            'content' => base64_encode($provider->getContent()), 'notes' => $notes];
    }
}
