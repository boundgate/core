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

namespace OPNsense\PolicyVpn\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\References;
use OPNsense\PolicyVpn\Algorithms;
use OPNsense\PolicyVpn\Dialup;
use OPNsense\PolicyVpn\Profiles;
use OPNsense\PolicyVpn\PolicyVpn;

/**
 * VPN: IPsec Tunnels.
 *
 *   list                                    rows for the list with runtime state (tunnel and selectors)
 *   get_tunnel / add_tunnel / set_tunnel    tunnel with its phase 2 selectors (tunnel.selectors_json), apply on save
 *   del_tunnel / toggle_tunnel
 *   options                                 outgoing interfaces, certificates, CAs, algorithm catalog
 *   up / down (POST tunnel, selector)       bring a tunnel (or one selector) up / down
 *   interface/<ifkey>, set_interface/<ifkey>  tunnel interface addressing (Network > Interfaces editor)
 *   reconfigure (POST)                      apply again
 */
class TunnelsController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST */
    public static $ospReadActions = ['list', 'options', 'interface', 'profile'];

    use AutoApplyTrait;

    protected static $internalModelName = 'tunnel';
    protected static $internalModelClass = 'OPNsense\PolicyVpn\PolicyVpn';

    const SELECTOR_FIELDS = [
        'name', 'local', 'remote', 'protocol', 'local_port', 'remote_port', 'proposals', 'pfs', 'dh_groups', 'pq_ke', 'replay',
        'auto_negotiate', 'keepalive', 'keylife_type', 'keylife_seconds', 'keylife_kbytes', 'comments',
    ];
    /* set in the interface editor only */
    const INTERFACE_FIELDS = ['tunnel_ip', 'tunnel_remote', 'tunnel_ip6', 'tunnel_remote6'];

    protected function autoApplyPattern(): string
    {
        return '/^(add|set|del|toggle)/i';
    }

    protected function autoApplyRun(): array
    {
        return self::applyChanges();
    }

    public static function applyChanges(): array
    {
        $reply = trim((string)(new Backend())->configdRun('policy_vpn apply', false, 180));
        $data = json_decode($reply, true);
        if (!is_array($data) || empty($data['applied'])) {
            return ['applied' => false, 'apply_error' => is_array($data) && !empty($data['error']) ? $data['error']
                : ($reply !== '' ? $reply : gettext('No reply from the IPsec apply.'))];
        }
        return ['applied' => true];
    }

    /**
     * @return array runtime state from vici: {running, tunnels: {name: {state, children: {selector: {...}}}}}
     */
    private function runtime(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_vpn status')), true);
        return is_array($data) ? $data : ['running' => false, 'tunnels' => []];
    }

    public function listAction()
    {
        $mdl = $this->getModel();
        $rt = $this->runtime();
        $ifs = PolicyVpn::outgoingInterfaces();
        $rows = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $name = (string)$tunnel->name;
            $state = $rt['tunnels'][$name] ?? null;
            $selectors = [];
            $up = 0;
            $firstName = null;
            foreach ($mdl->selectorsOf($uuid) as $sid => $sel) {
                /* the selectors of a tunnel are one child named after the first selector (SwanctlConfig) */
                $firstName = $firstName ?? (string)$sel->name;
                $cs = $state['children'][$firstName] ?? [];
                $selState = $cs['state'] ?? 'down';
                $up += $selState === 'up' ? 1 : 0;
                $selectors[] = [
                    'uuid' => $sid,
                    'name' => (string)$sel->name,
                    'local' => (string)$sel->local,
                    'remote' => (string)$sel->remote,
                    'state' => $selState,
                    'bytes_in' => $cs['bytes_in'] ?? 0,
                    'bytes_out' => $cs['bytes_out'] ?? 0,
                    'installed' => $cs['installed'] ?? 0,
                ];
            }
            $dialup = (string)$tunnel->type === 'dialup';
            $clients = $dialup ? array_values(array_filter($state['clients'] ?? [], fn($c) => ($c['state'] ?? '') === 'up')) : [];
            if (empty((string)$tunnel->enabled)) {
                $status = 'disabled';
            } elseif ($dialup) {
                /* dial-up: waiting for clients is the normal state, not "down" */
                $status = !empty($clients) ? 'up' : 'listening';
            } elseif ($up > 0) {
                $status = $up === count($selectors) ? 'up' : 'partial';
            } else {
                $status = ($state['state'] ?? 'down') === 'up' ? 'ike' : 'down';
            }
            $ifkey = (string)$tunnel->ifkey;
            $outgoing = (string)$tunnel->interface;
            $rows[] = [
                'uuid' => $uuid,
                'name' => $name,
                'enabled' => (string)$tunnel->enabled,
                'comments' => (string)$tunnel->comments,
                'type' => (string)$tunnel->type,
                'template' => (string)$tunnel->template,
                'family' => (string)$tunnel->family,
                'remote_gateway' => (string)$tunnel->type === 'static' ? (string)$tunnel->remote_gateway
                    : ($dialup ? gettext('Dialup user') : (string)$tunnel->remote_fqdn),
                'interface' => $outgoing,
                'interface_descr' => $ifs[$outgoing]['descr'] ?? $outgoing,
                'ifkey' => $dialup ? Dialup::PREFIX . $name : $ifkey,
                'clients' => count($clients),
                'user_group' => (string)$tunnel->user_group,
                'pools' => array_values(array_filter([(string)$tunnel->pool4, (string)$tunnel->pool6])),
                'device' => (string)$tunnel->reqid !== '' ? PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid : '',
                'ike_version' => (string)$tunnel->ike_version,
                'auth_method' => (string)$tunnel->auth_method,
                'tunnel_ip' => (string)$tunnel->tunnel_ip,
                'tunnel_remote' => (string)$tunnel->tunnel_remote,
                'status' => $status,
                'remote_host' => $state['remote'] ?? '',
                'established' => $state['established'] ?? null,
                'ike_proposal' => $state['proposal'] ?? '',
                'selectors' => $selectors,
                'refs' => ($refKey = $dialup ? Dialup::PREFIX . $name : $ifkey) !== '' ? array_values(array_map(fn($e) => ['label' => $e['label'], 'url' => $e['url'] ?? null],
                    array_filter(References::find('interface', $refKey), fn($e) => empty($e['implicit'])))) : [],
            ];
        }
        return ['rows' => $rows, 'running' => !empty($rt['running'])];
    }

    public function getTunnelAction($uuid = null)
    {
        $copy = $this->request->get('fetchmode') === 'copy';
        $result = $this->getBase('tunnel', 'tunnels.tunnel', $uuid);
        if (empty($result['tunnel'])) {
            return $result;
        }
        $mdl = $this->getModel();
        $selectors = [];
        if ($uuid !== null) {
            $node = $mdl->getNodeByReference('tunnels.tunnel.' . $uuid);
            $result['tunnel']['psk_set'] = $node !== null && $node->psk->getValue() !== '' && !$copy ? '1' : '0';
            foreach ($mdl->selectorsOf($uuid) as $sid => $sel) {
                $row = ['uuid' => $copy ? '' : $sid];
                foreach (self::SELECTOR_FIELDS as $f) {
                    $row[$f] = (string)$sel->$f;
                }
                $selectors[] = $row;
            }
            if ($copy) {
                $result['tunnel']['name'] = '';
                foreach (array_merge(['reqid', 'ifkey'], self::INTERFACE_FIELDS) as $f) {
                    $result['tunnel'][$f] = '';
                }
            }
        } else {
            $result['tunnel']['psk_set'] = '0';
            /* reference default phase 2 selector: everything <-> everything, reference phase 2 defaults */
            $sel = $mdl->selectors->selector->Add();
            $row = ['uuid' => ''];
            foreach (self::SELECTOR_FIELDS as $f) {
                $row[$f] = (string)$sel->$f;
            }
            $selectors[] = $row;
        }
        $result['tunnel']['selectors_json'] = json_encode($selectors);
        return $result;
    }

    public function addTunnelAction()
    {
        return $this->saveTunnel(null);
    }

    public function setTunnelAction($uuid)
    {
        return $this->saveTunnel($uuid);
    }

    /**
     * tunnel + selectors in one save; validation messages of selectors are reported on tunnel.selectors_json
     */
    private function saveTunnel(?string $uuid): array
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('tunnel'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('tunnel');
        $selPost = json_decode((string)($post['selectors_json'] ?? '[]'), true);
        $selPost = is_array($selPost) ? array_values(array_filter($selPost, 'is_array')) : [];
        foreach (['selectors_json', 'psk_set', 'reqid', 'ifkey'] as $drop) {
            unset($post[$drop]);
        }
        foreach (self::INTERFACE_FIELDS as $drop) {
            unset($post[$drop]);
        }
        if (($post['type'] ?? 'static') === 'static') {
            $post['remote_fqdn'] = '';
        } elseif (($post['type'] ?? '') === 'dialup') {
            $post['remote_gateway'] = '';
            $post['remote_fqdn'] = '';
        } else {
            $post['remote_gateway'] = '';
        }
        /* one entry per row in the editor, stored comma separated */
        foreach (['dns_servers', 'split_networks'] as $f) {
            if (isset($post[$f])) {
                $post[$f] = implode(',', array_values(array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string)$post[$f])), 'strlen')));
            }
        }
        if (($post['local_gateway_mode'] ?? 'auto') !== 'specify') {
            $post['local_gateway'] = '';
        }

        Config::getInstance()->lock();
        $mdl = $this->getModel();
        if ($uuid === null) {
            $node = $mdl->tunnels->tunnel->Add();
        } else {
            $node = $mdl->getNodeByReference('tunnels.tunnel.' . $uuid);
            if ($node === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'errorMessage' => gettext('The tunnel does not exist (anymore).')];
            }
        }
        $oldName = (string)$node->name;
        $node->setNodes($post);
        $tid = $node->getAttribute('uuid');

        /* selectors: update the posted ones, add new ones, remove the rest */
        $existing = $mdl->selectorsOf($tid);
        $seen = [];
        foreach ($selPost as $i => $row) {
            $sid = (string)($row['uuid'] ?? '');
            $sel = $sid !== '' && isset($existing[$sid]) ? $existing[$sid] : $mdl->selectors->selector->Add();
            $values = array_intersect_key($row, array_flip(self::SELECTOR_FIELDS));
            if (trim((string)($values['name'] ?? '')) === '') {
                $values['name'] = (string)$node->name . (count($selPost) > 1 ? '-' . ($i + 1) : '');
            }
            $values['tunnel'] = $tid;
            $sel->setNodes(array_map('strval', $values));
            $seen[$sel->getAttribute('uuid')] = true;
        }
        foreach (array_keys($existing) as $sid) {
            if (!isset($seen[$sid])) {
                $mdl->selectors->selector->del($sid);
            }
        }

        $validations = [];
        /* dial-up: the name is the interface key "vpn:<name>" of the firewall policies */
        if ($oldName !== '' && $oldName !== (string)$node->name && (string)$node->type === 'dialup' &&
            !empty(array_filter(References::find('interface', Dialup::PREFIX . $oldName), fn($e) => empty($e['implicit'])))) {
            $validations['tunnel.name'] = gettext('Policies use this tunnel as interface: remove the references before renaming.');
        }
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, 'tunnels.tunnel.' . $tid . '.')) {
                $key = 'tunnel.' . substr($field, strlen('tunnels.tunnel.' . $tid . '.'));
                if ($key === 'tunnel.selectors') {
                    $key = 'tunnel.selectors_json';
                }
            } elseif (str_starts_with($field, 'selectors.selector.')) {
                $key = 'tunnel.selectors_json';
            } else {
                continue;
            }
            $validations[$key] = isset($validations[$key]) ? array_merge((array)$validations[$key], [$msg->getMessage()]) : $msg->getMessage();
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        if ($oldName !== '' && $oldName !== (string)$node->name) {
            /* the tunnel name is the interface description and the strongSwan connection name */
            syslog(LOG_NOTICE, sprintf('IPsec tunnel %s renamed to %s', $oldName, (string)$node->name));
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        return ['result' => 'saved', 'uuid' => $tid];
    }

    public function delTunnelAction($uuid)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $mdl = $this->getModel();
        $node = $mdl->getNodeByReference('tunnels.tunnel.' . $uuid);
        if ($node === null) {
            return ['result' => 'not found'];
        }
        /* like the reference: no delete while the tunnel interface is used (policies, routes, ...) */
        $refKey = (string)$node->type === 'dialup' ? Dialup::PREFIX . (string)$node->name : (string)$node->ifkey;
        if ($refKey !== '') {
            References::throwInUse('interface', $refKey, gettext('Tunnel in use'), null, [$refKey => (string)$node->name]);
        }
        Config::getInstance()->lock();
        $mdl = new PolicyVpn();
        foreach (array_keys($mdl->selectorsOf($uuid)) as $sid) {
            $mdl->selectors->selector->del($sid);
        }
        $mdl->tunnels->tunnel->del($uuid);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'deleted'];
    }

    public function toggleTunnelAction($uuid, $enabled = null)
    {
        return $this->toggleBase('tunnels.tunnel', $uuid, $enabled);
    }

    /**
     * @return array {interfaces: [{value, label, device, address}], certificates: [...], cas: [...], algorithms: catalog}
     */
    public function optionsAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $interfaces = [];
        foreach (PolicyVpn::outgoingInterfaces() as $key => $info) {
            $interfaces[] = [
                'value' => $key, 'label' => $info['descr'], 'device' => $info['device'],
                'address' => (string)(\OPNsense\PolicyVpn\Vti::interfaceAddress($key, $family) ?? ''),
            ];
        }
        $cfg = Config::getInstance()->object();
        $certs = [];
        foreach ($cfg->cert ?? [] as $cert) {
            if ((string)$cert->prv !== '') {
                $certs[] = ['value' => (string)$cert->refid, 'label' => (string)$cert->descr];
            }
        }
        $cas = [];
        foreach ($cfg->ca ?? [] as $ca) {
            $cas[] = ['value' => (string)$ca->refid, 'label' => (string)$ca->descr];
        }
        /* user groups for dial-up tunnels: how their users sign in (IKEv2 EAP: local NT hashes or RADIUS) */
        $groups = [];
        if (class_exists('OPNsense\\PolicyUser\\PolicyUser')) {
            $servers = \OPNsense\PolicyUser\Servers::all();
            foreach ((new \OPNsense\PolicyUser\PolicyUser())->groups->group->iterateItems() as $g) {
                if ((string)$g->type !== 'firewall') {
                    continue;
                }
                $kinds = ['radius' => [], 'ldap' => []];
                foreach (\OPNsense\PolicyUser\PolicyUser::parseRemote((string)$g->remote) as [$srv]) {
                    $type = $servers[$srv]['type'] ?? '';
                    if (isset($kinds[$type])) {
                        $kinds[$type][$srv] = $srv;
                    }
                }
                $groups[] = ['value' => (string)$g->name, 'label' => (string)$g->name,
                    'members' => count(array_filter(explode(',', (string)$g->members))), 'vpn_eap' => (string)$g->vpn_eap === '1',
                    'radius' => array_values($kinds['radius']), 'ldap' => array_values($kinds['ldap'])];
            }
        }
        return ['interfaces' => $interfaces, 'certificates' => $certs, 'cas' => $cas, 'algorithms' => Algorithms::catalog(),
            'groups' => $groups];
    }

    /**
     * bring up: POST {tunnel: name, selector: name or ""}
     */
    public function upAction()
    {
        return $this->upDown('up');
    }

    public function downAction()
    {
        return $this->upDown('down');
    }

    private function upDown(string $what): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $name = (string)$this->request->getPost('tunnel');
        $selector = (string)$this->request->getPost('selector');
        $known = false;
        $mdl = $this->getModel();
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tuuid => $tunnel) {
            if ((string)$tunnel->name === $name && !empty((string)$tunnel->enabled)) {
                $known = true;
                /* all selectors are one child, named after the first selector (SwanctlConfig) */
                $sels = $mdl->selectorsOf($tuuid);
                if ($selector !== '' && !empty($sels)) {
                    $names = array_map(fn($s) => (string)$s->name, array_values($sels));
                    $selector = in_array($selector, $names, true) ? $names[0] : $selector;
                }
            }
        }
        if (!$known || ($selector !== '' && !preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]{0,34}$/', $selector))) {
            return ['result' => 'failed', 'message' => gettext('Unknown or disabled tunnel.')];
        }
        $reply = json_decode(trim((string)(new Backend())->configdpRun('policy_vpn ' . $what, [$name, $selector !== '' ? $selector : '-'], false, 60)), true);
        return is_array($reply) ? $reply : ['result' => 'failed'];
    }

    /**
     * Tunnel interface addressing for the interface editor.
     * @param string $ifkey interface identifier of a tunnel interface
     * @return array {tunnel: {uuid, name, tunnel_ip, tunnel_remote, tunnel_ip6, tunnel_remote6, remote_gateway, interface}}
     *               or {tunnel: null}
     */
    public function interfaceAction($ifkey = null)
    {
        foreach ($this->getModel()->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            if ((string)$tunnel->ifkey === (string)$ifkey && $ifkey !== null && $ifkey !== '') {
                $row = ['uuid' => $uuid, 'name' => (string)$tunnel->name, 'interface' => (string)$tunnel->interface,
                    'remote_gateway' => (string)$tunnel->type === 'static' ? (string)$tunnel->remote_gateway : (string)$tunnel->remote_fqdn,
                    'enabled' => (string)$tunnel->enabled];
                foreach (self::INTERFACE_FIELDS as $f) {
                    $row[$f] = (string)$tunnel->$f;
                }
                return ['tunnel' => $row];
            }
        }
        return ['tunnel' => null];
    }

    /**
     * POST {tunnel_ip, tunnel_remote, tunnel_ip6, tunnel_remote6}: IP and Remote IP/Netmask of the tunnel interface
     */
    public function setInterfaceAction($ifkey = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $node = null;
        foreach ($mdl->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->ifkey === (string)$ifkey && $ifkey !== '') {
                $node = $tunnel;
            }
        }
        if ($node === null) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'errorMessage' => gettext('Not a tunnel interface.')];
        }
        $values = [];
        $validations = [];
        foreach (self::INTERFACE_FIELDS as $f) {
            $v = trim((string)$this->request->getPost($f));
            $values[$f] = $v;
            if ($v === '') {
                continue;
            }
            $six = str_ends_with($f, '6');
            [$addr, $bits] = array_pad(explode('/', $v, 2), 2, null);
            $ok = $six ? Util::isIpv6Address($addr) : Util::isIpv4Address($addr);
            if ($ok && $bits !== null) {
                $ok = ctype_digit($bits) && (int)$bits >= ($six ? 64 : 8) && (int)$bits <= ($six ? 128 : 32);
            }
            if (!$ok) {
                $validations[$f] = $six ? gettext('Enter an IPv6 address (optionally with prefix length).')
                    : gettext('Enter an IPv4 address (optionally with netmask bits, e.g. 198.51.100.1/30).');
            }
        }
        foreach ([['tunnel_ip', 'tunnel_remote'], ['tunnel_ip6', 'tunnel_remote6']] as [$l, $r]) {
            if ($values[$l] === '' && $values[$r] !== '') {
                $validations[$l] = gettext('Enter the own address first.');
            }
            if ($values[$l] !== '' && $values[$r] !== '' && empty($validations[$l]) && empty($validations[$r]) &&
                inet_pton(explode('/', $values[$l])[0]) === inet_pton(explode('/', $values[$r])[0])) {
                $validations[$r] = gettext('The remote address must differ from the own address.');
            }
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $node->setNodes($values);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    /**
     * Client profile of a dial-up tunnel (no secrets: the pre-shared key is never part of it)
     *   profile/<uuid>?kind=windows|apple|apple_ikev1&server=<name or address the clients dial>
     * @return array|null the file (download, no return value) or {result: failed, message}
     */
    public function profileAction($uuid = null)
    {
        $node = $uuid !== null ? $this->getModel()->getNodeByReference('tunnels.tunnel.' . $uuid) : null;
        if ($node === null || (string)$node->type !== 'dialup') {
            return ['result' => 'failed', 'message' => gettext('Not a dial-up tunnel.')];
        }
        $kind = (string)$this->request->get('kind');
        $server = trim((string)$this->request->get('server'));
        if ($server !== '' && !preg_match('/^[A-Za-z0-9.:_-]{1,253}$/', $server)) {
            return ['result' => 'failed', 'message' => gettext('Enter a DNS name or an IP address.')];
        }
        $file = Profiles::build($this->getModel(), $uuid, $kind, $server);
        if (!empty($file['error'])) {
            return ['result' => 'failed', 'message' => $file['error']];
        }
        $this->response->setContentType($file['type']);
        $this->response->setRawHeader('Content-Disposition: attachment; filename="' . $file['name'] . '"');
        $this->response->setRawHeader('Cache-Control: no-store');
        $this->response->setContent($file['content']);
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $this->throwReadOnly();
        return self::applyChanges();
    }
}
