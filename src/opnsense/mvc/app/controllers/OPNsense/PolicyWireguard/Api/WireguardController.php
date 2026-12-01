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

namespace OPNsense\PolicyWireguard\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\References;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\PolicyWireguard\Apply;
use OPNsense\PolicyWireguard\Interfaces;
use OPNsense\PolicyWireguard\Keys;
use OPNsense\PolicyWireguard\Owners;
use OPNsense\PolicyWireguard\AddressObjects;
use OPNsense\PolicyWireguard\DeviceConfig;
use OPNsense\PolicyWireguard\PolicyWireguard;
use OPNsense\PolicyWireguard\Status;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\Server;

/**
 * VPN: WireGuard. Stock records (//OPNsense/wireguard) + side data (//OPNsense/PolicyWireguard) as one record.
 *
 *   list_peers / list_instances                rows with runtime state
 *   options                                    ports, instances, users, user groups
 *   get_peer / add_peer / set_peer / del_peer / toggle_peer
 *   get_instance / add_instance / set_instance / del_instance / toggle_instance
 *   client_config/<peer> (POST)                device .conf with the stored private key (write: Read/Write only)
 *   rotate_peer/<peer> (POST)                  new device key pair (kept), rotate_instance/<uuid>
 *   next_address/<instance>                    next free tunnel addresses
 *   preview_import (POST {text})               parse check of an import: public key of a private key, conflicts
 *   pairing/<instance>                         pairing text of an instance (public data only)
 *   up / down (POST {instance})                bring an interface up / down (Interfaces tab)
 *   reconfigure (POST)                         apply again
 *
 * Secrets: private keys and pre-shared keys are never returned except by client_config; "*_set" tells whether one is
 * stored. Empty values in a save keep the stored key.
 */
class WireguardController extends ApiMutableModelControllerBase
{
    /* POST actions that only read */
    public static $ospReadActions = ['listPeers', 'listInstances', 'options', 'nextAddress', 'previewImport', 'pairing', 'directorySearch', 'devicePreview', 'addressOptions', 'getSettings'];
    /* actions returning or changing secrets: Read/Write only, also on GET */
    public static $ospWriteActions = ['clientConfig', 'rotatePeer', 'rotateInstance', 'up', 'down'];

    use AutoApplyTrait;

    protected static $internalModelName = 'peer';
    protected static $internalModelClass = 'OPNsense\PolicyWireguard\PolicyWireguard';

    protected function autoApplyPattern(): string
    {
        return '/^(add|set|del|toggle|rotate|import)/i';
    }

    protected function autoApplyRun(): array
    {
        return self::applyChanges();
    }

    public static function applyChanges(): array
    {
        $reply = trim((string)(new Backend())->configdRun('policy_wireguard apply', false, 120));
        $data = json_decode($reply, true);
        if (!is_array($data) || empty($data['applied'])) {
            return ['applied' => false, 'apply_error' => is_array($data) && !empty($data['error']) ? $data['error']
                : ($reply !== '' ? $reply : gettext('No reply from the WireGuard apply.'))];
        }
        return ['applied' => true];
    }

    /* ------------------------------------------------------------------ */
    /* helpers                                                            */
    /* ------------------------------------------------------------------ */

    private function runtime(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_wireguard status')), true);
        return is_array($data) ? $data : ['devices' => []];
    }

    private static function lines($value): array
    {
        if (is_array($value)) {
            $value = implode(',', $value);
        }
        return array_values(array_filter(array_map('trim', preg_split('/[,\s]+/', (string)$value))));
    }

    /** @return array [network bytes, bits] or null */
    private static function cidr(string $cidr): ?array
    {
        $parts = explode('/', trim($cidr));
        $bin = @inet_pton($parts[0]);
        if ($bin === false) {
            return null;
        }
        $max = strlen($bin) * 8;
        $bits = isset($parts[1]) && ctype_digit($parts[1]) ? min((int)$parts[1], $max) : $max;
        return [$bin, $bits];
    }

    public static function overlaps(string $a, string $b): bool
    {
        $x = self::cidr($a);
        $y = self::cidr($b);
        if ($x === null || $y === null || strlen($x[0]) !== strlen($y[0])) {
            return false;
        }
        $bits = min($x[1], $y[1]);
        $bytes = intdiv($bits, 8);
        if (substr($x[0], 0, $bytes) !== substr($y[0], 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($x[0][$bytes]) & $mask) === (ord($y[0][$bytes]) & $mask);
    }

    private function users(): array
    {
        $result = [];
        $mdl = new PolicyUser();
        foreach ($mdl->users->user->iterateItems() as $uuid => $user) {
            $result[$uuid] = ['uuid' => $uuid, 'name' => (string)$user->name, 'type' => (string)$user->type,
                'server' => (string)$user->server, 'enabled' => (string)$user->enabled];
        }
        return $result;
    }

    /** @return array instance uuid => stock node */
    private static function instanceOfPeer(Server $servers, string $peerUuid): array
    {
        $result = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            if (in_array($peerUuid, explode(',', (string)$server->peers), true)) {
                $result[$uuid] = $server;
            }
        }
        return $result;
    }

    private static function hostOnly(string $cidr): string
    {
        return explode('/', $cidr)[0];
    }

    /* ------------------------------------------------------------------ */
    /* lists                                                              */
    /* ------------------------------------------------------------------ */

    /**
     * network list entries (CIDRs / addresses / eligible address objects), messages for the invalid ones
     * @return array [entries, message or '']
     */
    private static function objectList($raw, bool $hostsOnly = false): array
    {
        $entries = self::lines($raw);
        $bad = array_values(array_filter($entries, fn($e) => !AddressObjects::valid($e, $hostsOnly)));
        $msg = empty($bad) ? '' : sprintf($hostsOnly
            ? gettext('Not an address or a host address object: %s')
            : gettext('Not a network, an address or an address object of type subnet, range or host (groups only of those): %s'),
            implode(', ', $bad));
        return [$entries, $msg];
    }

    /** state note of a directory / RADIUS owner (shown in the editor) */
    private static function ownerNote($peer): string
    {
        $owner = Owners::of($peer);
        if ($owner['source'] === 'local' || $owner['name'] === '') {
            return '';
        }
        if ($owner['source'] === 'radius') {
            return gettext('RADIUS has no directory: the account state is not known without a login, so nothing is suspended automatically. Policies by user name match; for user groups, add the name as RADIUS user in User Definition and to the groups (or list the whole server in a group).');
        }
        $entry = Owners::directory()[Owners::key($owner['server'], $owner['name'])] ?? null;
        if ($entry === null || empty($entry['checked'])) {
            return gettext('Not read from the directory yet (every 15 minutes and on apply).');
        }
        $parts = [];
        $parts[] = empty($entry['found']) ? gettext('Account not found') : (!empty($entry['disabled']) ? gettext('Account disabled') : gettext('Account active'));
        $parts[] = sprintf(gettext('directory groups: %d, firewall user groups: %s'), count($entry['memberof'] ?? []),
            implode(', ', $entry['groups'] ?? []) ?: '-');
        $parts[] = sprintf(gettext('read %s'), date('Y-m-d H:i', (int)$entry['checked']));
        if (!empty($entry['error'])) {
            $parts[] = sprintf(gettext('server unreachable since %s, last known state kept'), date('Y-m-d H:i', (int)$entry['error_since']));
        }
        return implode('; ', $parts) . '.';
    }

    public function listPeersAction()
    {
        return Status::peers();
    }

    public function listInstancesAction()
    {
        return Status::instances();
    }

    public function optionsAction()
    {
        $ports = [];
        foreach (Interfaces::ports() as $key => $info) {
            $ports[] = ['value' => $key, 'label' => $info['descr'], 'device' => $info['device'], 'address' => $info['address']];
        }
        $instances = [];
        foreach ((new Server())->servers->server->iterateItems() as $uuid => $server) {
            $instances[] = ['value' => $uuid, 'label' => (string)$server->name, 'device' => (string)$server->interface,
                'enabled' => (string)$server->enabled];
        }
        $users = [];
        foreach ($this->users() as $u) {
            $users[] = ['value' => $u['uuid'], 'label' => $u['name'], 'type' => $u['type'], 'server' => $u['server'],
                'enabled' => $u['enabled']];
        }
        usort($users, fn($a, $b) => strcasecmp($a['label'], $b['label']));
        $groups = [];
        foreach ((new PolicyUser())->groups->group->iterateItems() as $group) {
            $groups[] = ['value' => (string)$group->name, 'label' => (string)$group->name];
        }
        return ['ports' => $ports, 'instances' => $instances, 'users' => $users, 'groups' => $groups,
            'servers' => array_values(Owners::servers())];
    }

    /** type-ahead account search on an LDAP / AD server (GET server, q): up to 20 accounts */
    public function directorySearchAction()
    {
        return Owners::search((string)$this->request->get('server'), (string)$this->request->get('q'));
    }

    /* ------------------------------------------------------------------ */
    /* peers                                                              */
    /* ------------------------------------------------------------------ */

    public function getPeerAction($uuid = null)
    {
        $servers = new Server();
        $side = new PolicyWireguard();
        $copy = $this->request->get('fetchmode') === 'copy';
        $client = $uuid !== null ? (new Client())->getNodeByReference('clients.client.' . $uuid) : null;
        if ($uuid !== null && $client === null) {
            return [];
        }
        $peer = $client !== null ? $side->peerOf($uuid) : null;
        $instances = $client !== null ? self::instanceOfPeer($servers, $uuid) : [];
        [$hosts, $nets] = Apply::splitAllowed($client !== null ? (string)$client->tunneladdress : '');
        $record = [
            'name' => $client !== null && !$copy ? (string)$client->name : '',
            'enabled' => $client !== null ? (string)$client->enabled : '1',
            'instance' => (string)(array_key_first($instances) ?? ''),
            'kind' => $peer !== null ? (string)$peer->kind : 'device',
            'user_source' => $peer !== null ? ((string)$peer->user_source ?: 'local') : 'local',
            'user' => $peer !== null ? (string)$peer->user : '',
            'user_server' => $peer !== null ? (string)$peer->user_server : '',
            'user_name' => $peer !== null ? (string)$peer->user_name : '',
            'owner_note' => $peer !== null ? self::ownerNote($peer) : '',
            'comments' => $peer !== null ? (string)$peer->comments : '',
            'pubkey' => $client !== null && !$copy ? (string)$client->pubkey : '',
            'privkey' => '',
            'privkey_set' => $client !== null && !$copy && (string)$client->privkey !== '' ? '1' : '0',
            'keygen' => '0',
            'psk' => '',
            'psk_mode' => $client !== null && (string)$client->psk !== '' && !$copy ? 'keep' : 'none',
            'tunnel' => $copy ? '' : implode(',', array_map([self::class, 'hostOnly'], $hosts)),
            'networks' => $peer !== null && (string)$peer->networks !== '' ? (string)$peer->networks : implode(',', $nets),
            'endpoint_host' => $client !== null ? (string)$client->serveraddress : '',
            'endpoint_port' => $client !== null ? (string)$client->serverport : '',
            'keepalive' => $client !== null ? (string)$client->keepalive : '',
            'client_allowed' => $peer !== null ? (string)$peer->client_allowed : '',
            'dns_mode' => $peer !== null ? ((string)$peer->dns_mode ?: 'interface') : 'interface',
            'client_dns' => $peer !== null ? (string)$peer->client_dns : '',
            'client_endpoint' => $peer !== null ? (string)$peer->client_endpoint : '',
            'suspended' => $peer !== null ? (string)$peer->suspended : '',
        ];
        return ['peer' => $record];
    }

    public function addPeerAction()
    {
        return $this->savePeer(null);
    }

    public function setPeerAction($uuid = null)
    {
        return $this->savePeer($uuid);
    }

    /**
     * POST peer: {name, enabled, instance, kind, user, comments, pubkey, privkey (import: device key to keep), keygen (1:
     * generate the device key pair here and keep the private key), psk_mode (none | keep | generate | set), psk, tunnel,
     * networks, endpoint_host, endpoint_port, keepalive, client_dns, client_mode, client_allowed, client_endpoint}
     */
    private function savePeer(?string $uuid): array
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('peer'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('peer');
        $str = fn($k) => trim((string)($post[$k] ?? ''));
        $validations = [];

        Config::getInstance()->lock();
        $servers = new Server();
        $clients = new Client();
        $side = new PolicyWireguard();
        if ($uuid === null) {
            $client = $clients->clients->client->Add();
            $uuid = $client->getAttribute('uuid');
        } else {
            $client = $clients->getNodeByReference('clients.client.' . $uuid);
            if ($client === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'errorMessage' => gettext('The peer does not exist (anymore).')];
            }
        }
        $kind = $str('kind') === 'site' ? 'site' : 'device';
        $instance = $str('instance');
        $server = $instance !== '' ? $servers->getNodeByReference('servers.server.' . $instance) : null;
        if ($server === null) {
            $validations['peer.instance'] = gettext('Select the WireGuard interface of this peer.');
        }

        /* keys */
        $privkey = $str('privkey');
        if ($str('keygen') === '1') {
            $pair = Keys::pair();
            if ($pair === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'errorMessage' => gettext('Could not generate a key pair.')];
            }
            $client->privkey = $pair['privkey'];
            $client->pubkey = $pair['pubkey'];
        } elseif ($privkey !== '') {
            $pub = Keys::publicOf($privkey);
            if ($pub === null) {
                $validations['peer.privkey'] = gettext('This is not a valid WireGuard private key.');
            } else {
                $client->privkey = $privkey;
                $client->pubkey = $pub;
            }
        } else {
            $pubkey = $str('pubkey');
            if ($pubkey !== (string)$client->pubkey) {
                /* another public key: a stored private key no longer belongs to it */
                $client->privkey = '';
            }
            $client->pubkey = $pubkey;
        }
        switch ($str('psk_mode')) {
            case 'generate':
                $client->psk = (string)Keys::psk();
                break;
            case 'set':
                if (!Keys::valid($str('psk'))) {
                    $validations['peer.psk'] = gettext('Enter a pre-shared key (44 characters, base64) or generate one.');
                } else {
                    $client->psk = $str('psk');
                }
                break;
            case 'keep':
                break;
            default:
                $client->psk = '';
        }

        /* addresses */
        $hosts = [];
        foreach (self::lines($post['tunnel'] ?? '') as $addr) {
            $six = strpos($addr, ':') !== false;
            $hosts[] = strpos($addr, '/') === false ? $addr . ($six ? '/128' : '/32') : $addr;
        }
        [$netEntries, $netMsg] = self::objectList($post['networks'] ?? '');
        if ($netMsg !== '') {
            $validations['peer.networks'] = $netMsg;
        }
        $nets = $kind === 'site' ? AddressObjects::resolve($netEntries) : [];
        foreach ($hosts as $h) {
            [$hh] = Apply::splitAllowed($h);
            if (empty($hh)) {
                $validations['peer.tunnel'] = gettext('Tunnel addresses are single addresses (/32, /128); enter networks below.');
            }
        }
        if (empty($hosts) && empty($nets)) {
            $validations['peer.tunnel'] = gettext('Enter at least one tunnel address.');
        }
        $client->tunneladdress = implode(',', array_merge($hosts, $nets));
        $client->name = $str('name');
        $client->enabled = $str('enabled') === '0' ? '0' : '1';
        $client->serveraddress = $str('endpoint_host');
        $client->serverport = $str('endpoint_port');
        $client->keepalive = $str('keepalive');

        /* overlap with the other peers of the interface and with the interface's own addresses */
        if ($server !== null) {
            $mine = array_merge($hosts, $nets);
            foreach (array_filter(explode(',', (string)$server->peers)) as $other) {
                if ($other === $uuid) {
                    continue;
                }
                $o = $clients->getNodeByReference('clients.client.' . $other);
                if ($o === null) {
                    continue;
                }
                foreach (self::lines((string)$o->tunneladdress) as $theirs) {
                    foreach ($mine as $m) {
                        if (self::overlaps($m, $theirs) && !str_ends_with($theirs, '/0') && !str_ends_with($m, '/0')) {
                            $key = in_array($m, $hosts, true) ? 'peer.tunnel' : 'peer.networks';
                            $validations[$key] = sprintf(gettext('%s overlaps %s of peer %s on the same interface.'), $m, $theirs, (string)$o->name);
                        }
                    }
                }
            }
            foreach (self::lines((string)$server->tunneladdress) as $own) {
                foreach ($hosts as $h) {
                    if (inet_pton(self::hostOnly($h)) === @inet_pton(self::hostOnly($own))) {
                        $validations['peer.tunnel'] = sprintf(gettext('%s is the address of the interface itself.'), self::hostOnly($h));
                    }
                }
            }
        }

        /* side record */
        [$extraEntries, $extraMsg] = self::objectList($post['client_allowed'] ?? '');
        if ($extraMsg !== '') {
            $validations['peer.client_allowed'] = $extraMsg;
        }
        [$peerDns, $peerDnsMsg] = self::objectList($post['client_dns'] ?? '', true);
        if ($peerDnsMsg !== '' && $str('dns_mode') === 'specify') {
            $validations['peer.client_dns'] = $peerDnsMsg;
        }
        $peer = $side->peerOf($uuid, true);
        $source = $kind === 'device' && in_array($str('user_source'), ['ldap', 'radius'], true) ? $str('user_source') : 'local';
        $user = $kind === 'device' && $source === 'local' ? $str('user') : '';
        $userServer = $source !== 'local' ? $str('user_server') : '';
        $userName = $source !== 'local' ? $str('user_name') : '';
        if ($user !== '' && (new PolicyUser())->getNodeByReference('users.user.' . $user) === null) {
            $validations['peer.user'] = gettext('This user does not exist (anymore).');
        }
        if ($source !== 'local') {
            $srv = Owners::servers()[$userServer] ?? null;
            if ($srv === null || $srv['type'] !== $source) {
                $validations['peer.user_server'] = $source === 'ldap' ? gettext('Select an LDAP / AD server.') : gettext('Select a RADIUS server.');
            }
            if ($userName === '') {
                $validations['peer.user_name'] = gettext('Enter the account name.');
            }
        }
        $peer->setNodes([
            'kind' => $kind,
            'user_source' => $source,
            'user' => $user,
            'user_server' => $userServer,
            'user_name' => $userName,
            'comments' => $str('comments'),
            'dns_mode' => in_array($str('dns_mode'), ['global', 'specify'], true) ? $str('dns_mode') : 'interface',
            'client_dns' => $str('dns_mode') === 'specify' ? implode(',', $peerDns) : '',
            'client_mode' => 'inherit',
            'client_allowed' => $kind === 'device' ? implode(',', $extraEntries) : '',
            'client_endpoint' => $str('client_endpoint'),
            'networks' => $kind === 'site' ? implode(',', $netEntries) : '',
        ]);
        if ($str('enabled') !== '0' && (string)$peer->suspended !== '') {
            /* the administrator enabled it: apply checks the user again */
            $peer->suspended = '';
        }

        /* membership: the peer belongs to exactly the chosen interface */
        foreach ($servers->servers->server->iterateItems() as $sid => $node) {
            $list = array_values(array_filter(explode(',', (string)$node->peers)));
            $has = in_array($uuid, $list, true);
            if ($sid === $instance && !$has) {
                $list[] = $uuid;
            } elseif ($sid !== $instance && $has) {
                $list = array_values(array_diff($list, [$uuid]));
            }
            $node->peers = implode(',', $list);
        }

        $map = ['name' => 'name', 'pubkey' => 'pubkey', 'psk' => 'psk', 'tunneladdress' => 'tunnel',
            'serveraddress' => 'endpoint_host', 'serverport' => 'endpoint_port', 'keepalive' => 'keepalive', 'privkey' => 'privkey'];
        foreach ($clients->performValidation() as $msg) {
            $field = $msg->getField();
            $prefix = 'clients.client.' . $uuid . '.';
            if (str_starts_with($field, $prefix)) {
                $f = substr($field, strlen($prefix));
                $validations['peer.' . ($map[$f] ?? $f)] = $msg->getMessage();
            }
        }
        foreach ($side->performValidation() as $msg) {
            $field = $msg->getField();
            if (str_starts_with($field, 'peers.peer.' . $peer->getAttribute('uuid') . '.')) {
                $validations['peer.' . substr($field, strrpos($field, '.') + 1)] = $msg->getMessage();
            }
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $clients->serializeToConfig(false, true);
        $servers->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved', 'uuid' => $uuid];
    }

    public function delPeerAction($uuid = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $servers = new Server();
        $clients = new Client();
        $side = new PolicyWireguard();
        foreach ($servers->servers->server->iterateItems() as $node) {
            $list = array_values(array_filter(explode(',', (string)$node->peers)));
            if (in_array($uuid, $list, true)) {
                $node->peers = implode(',', array_diff($list, [$uuid]));
            }
        }
        $peer = $side->peerOf($uuid);
        if ($peer !== null) {
            $side->peers->peer->del($peer->getAttribute('uuid'));
        }
        $found = $clients->clients->client->del($uuid);
        $servers->serializeToConfig(false, true);
        $clients->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => $found ? 'deleted' : 'not found'];
    }

    public function togglePeerAction($uuid = null, $enabled = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $clients = new Client();
        $side = new PolicyWireguard();
        $client = $clients->getNodeByReference('clients.client.' . $uuid);
        if ($client === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $value = $enabled === null ? (empty((string)$client->enabled) ? '1' : '0') : ($enabled ? '1' : '0');
        $client->enabled = $value;
        $peer = $side->peerOf($uuid);
        if ($peer !== null && $value === '1') {
            $peer->suspended = '';
        }
        $clients->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => $value === '1' ? 'Enabled' : 'Disabled', 'changed' => true];
    }

    /**
     * Device configuration (wg-quick format) of a peer with a stored private key: the only answer carrying a secret.
     * Write action ($ospWriteActions): administrators with VPN Read/Write only.
     */
    public function clientConfigAction($uuid = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $built = DeviceConfig::build($uuid);
        if ($built === null) {
            return ['result' => 'failed', 'message' => gettext('No private key of this peer is stored on the firewall, or it belongs to no WireGuard interface.')];
        }
        /* remember what the device got (out of date detection) */
        Config::getInstance()->lock();
        $side = new PolicyWireguard();
        $peer = $side->peerOf($uuid, true);
        if ((string)$peer->config_hash !== $built['hash']) {
            $peer->config_hash = $built['hash'];
            $side->serializeToConfig(false, true);
            Config::getInstance()->save(null, false);
        } else {
            Config::getInstance()->unlock();
        }
        return ['result' => 'ok', 'name' => $built['name'], 'config' => $built['config'],
            'endpoint_missing' => $built['endpoint_missing']];
    }

    /** what a device gets (no secret): resolved allowed IPs with their level, DNS, out of date state */
    public function devicePreviewAction($uuid = null)
    {
        $built = $uuid !== null ? DeviceConfig::build($uuid, false) : null;
        if ($built === null) {
            return ['result' => 'failed'];
        }
        $peer = (new PolicyWireguard())->peerOf($uuid);
        $stored = $peer !== null ? (string)$peer->config_hash : '';
        return ['result' => 'ok', 'allowed' => $built['allowed'], 'sources' => $built['sources'], 'dns' => $built['dns'],
            'dns_from' => $built['dns_from'], 'full' => $built['full'], 'full_from' => $built['full_from'],
            'deployed' => $stored !== '', 'out_of_date' => $stored !== '' && $stored !== $built['hash']];
    }

    /** address objects usable in WireGuard network lists (GET hosts=1: host objects for DNS) */
    public function addressOptionsAction()
    {
        return ['rows' => AddressObjects::options($this->request->get('hosts') === '1')];
    }

    /** global device settings (level 1) */
    public function getSettingsAction()
    {
        $g = (new PolicyWireguard())->general;
        return ['settings' => ['client_mode' => (string)$g->client_mode ?: 'split', 'client_allowed' => (string)$g->client_allowed,
            'dns_mode' => (string)$g->dns_mode ?: 'none', 'client_dns' => (string)$g->client_dns]];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('settings'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('settings');
        [$allowed, $aMsg] = self::objectList($post['client_allowed'] ?? '');
        [$dns, $dMsg] = self::objectList($post['client_dns'] ?? '', true);
        $dnsMode = in_array($post['dns_mode'] ?? '', ['firewall', 'specify'], true) ? $post['dns_mode'] : 'none';
        $validations = array_filter(['settings.client_allowed' => $aMsg, 'settings.client_dns' => $dnsMode === 'specify' ? $dMsg : '']);
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        Config::getInstance()->lock();
        $side = new PolicyWireguard();
        $side->general->client_mode = ($post['client_mode'] ?? '') === 'full' ? 'full' : 'split';
        $side->general->client_allowed = implode(',', $allowed);
        $side->general->dns_mode = $dnsMode;
        $side->general->client_dns = $dnsMode === 'specify' ? implode(',', $dns) : '';
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    public function rotatePeerAction($uuid = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $clients = new Client();
        $client = $clients->getNodeByReference('clients.client.' . $uuid);
        $pair = Keys::pair();
        if ($client === null || $pair === null) {
            Config::getInstance()->unlock();
            return ['result' => 'failed'];
        }
        $client->privkey = $pair['privkey'];
        $client->pubkey = $pair['pubkey'];
        $clients->serializeToConfig(false, true);
        Config::getInstance()->save();
        syslog(LOG_NOTICE, sprintf('wireguard: keys of peer %s rotated', (string)$client->name));
        return ['result' => 'saved', 'pubkey' => $pair['pubkey']];
    }

    /** next free host address in every subnet of the interface (stock get_server_info logic) */
    public function nextAddressAction($uuid = null)
    {
        $servers = new Server();
        $clients = new Client();
        $server = $uuid !== null ? $servers->getNodeByReference('servers.server.' . $uuid) : null;
        if ($server === null) {
            return ['addresses' => []];
        }
        $used = [];
        foreach (self::lines((string)$server->tunneladdress) as $own) {
            $used[inet_pton(self::hostOnly($own))] = true;
        }
        foreach ($clients->clients->client->iterateItems() as $client) {
            foreach (self::lines((string)$client->tunneladdress) as $addr) {
                $bin = @inet_pton(self::hostOnly($addr));
                if ($bin !== false) {
                    $used[$bin] = true;
                }
            }
        }
        $result = [];
        foreach (self::lines((string)$server->tunneladdress) as $own) {
            $count = 0;
            foreach (\OPNsense\Firewall\Util::cidrRangeIterator($own) as $addr) {
                if (++$count > 65536) {
                    break;
                }
                if (!isset($used[inet_pton($addr)]) && $count > 1) {
                    $result[] = $addr;
                    break;
                }
            }
        }
        return ['addresses' => $result];
    }

    /**
     * POST {privkey}: public key of a private key (import review); the key is not stored or logged
     */
    public function previewImportAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $priv = trim((string)$this->request->getPost('privkey'));
        $pub = $priv !== '' ? Keys::publicOf($priv) : null;
        $ours = [];
        foreach ((new Server())->servers->server->iterateItems() as $uuid => $server) {
            $ours[(string)$server->pubkey] = ['uuid' => $uuid, 'name' => (string)$server->name];
        }
        $used = [];
        foreach ((new Client())->clients->client->iterateItems() as $uuid => $client) {
            $used[(string)$client->pubkey] = ['uuid' => $uuid, 'name' => (string)$client->name];
        }
        return ['result' => 'ok', 'pubkey' => $pub ?? '', 'valid' => $priv === '' || $pub !== null,
            'instances_by_key' => $ours, 'peers_by_key' => $used];
    }

    /** pairing text of an instance: public key, endpoint, tunnel addresses, networks (no secret) */
    public function pairingAction($uuid = null)
    {
        $server = $uuid !== null ? (new Server())->getNodeByReference('servers.server.' . $uuid) : null;
        if ($server === null) {
            return ['result' => 'failed'];
        }
        $inst = (new PolicyWireguard())->instanceOf($uuid);
        $host = $inst !== null ? (string)$inst->endpoint : '';
        if ($host === '' && $inst !== null && (string)$inst->interface !== '') {
            $node = Config::getInstance()->object()->interfaces->{(string)$inst->interface} ?? null;
            $host = $node !== null ? Interfaces::address($node) : '';
        }
        $port = (string)$server->port !== '' ? (string)$server->port : '51820';
        $allowed = [];
        $nets = [];
        foreach (self::lines((string)$server->tunneladdress) as $own) {
            $six = strpos($own, ':') !== false;
            $allowed[] = self::hostOnly($own) . ($six ? '/128' : '/32');
            $nets[] = Apply::networkOf($own);
        }
        $behind = self::lines((string)$this->request->get('networks'));
        $hostname = (string)(Config::getInstance()->object()->system->hostname ?? 'firewall');
        $lines = ['# WireGuard pairing v1', '# Name = ' . $hostname . '-' . (string)$server->name,
            '# TunnelNetwork = ' . implode(', ', $nets), '[Peer]', 'PublicKey = ' . (string)$server->pubkey,
            'AllowedIPs = ' . implode(', ', array_merge($allowed, $behind))];
        if ($host !== '') {
            $lines[] = 'Endpoint = ' . (strpos($host, ':') !== false ? '[' . $host . ']' : $host) . ':' . $port;
        }
        $lines[] = 'PersistentKeepalive = 25';
        return ['result' => 'ok', 'config' => implode("\n", $lines) . "\n"];
    }

    /* ------------------------------------------------------------------ */
    /* instances                                                          */
    /* ------------------------------------------------------------------ */

    public function getInstanceAction($uuid = null)
    {
        $server = $uuid !== null ? (new Server())->getNodeByReference('servers.server.' . $uuid) : null;
        if ($uuid !== null && $server === null) {
            return [];
        }
        $inst = $uuid !== null ? (new PolicyWireguard())->instanceOf($uuid) : null;
        $copy = $this->request->get('fetchmode') === 'copy';
        $groups = $inst !== null ? self::lines((string)$inst->allowed_groups) : [];
        return ['instance' => [
            'name' => $server !== null && !$copy ? (string)$server->name : '',
            'enabled' => $server !== null ? (string)$server->enabled : '1',
            'comments' => $inst !== null ? (string)$inst->comments : '',
            'interface' => $inst !== null ? (string)$inst->interface : '',
            'port' => $server !== null && !$copy ? (string)$server->port : '',
            'tunnel' => $server !== null && !$copy ? implode(',', self::lines((string)$server->tunneladdress)) : '',
            'mtu' => $server !== null ? (string)$server->mtu : '',
            'add_route' => $server !== null && !empty((string)$server->disableroutes) ? '0' : '1',
            'pubkey' => $server !== null && !$copy ? (string)$server->pubkey : '',
            'privkey_set' => $server !== null && !$copy && (string)$server->privkey !== '' ? '1' : '0',
            'role' => $inst !== null ? ((string)$inst->role ?: 'server') : 'server',
            'gateway4' => $inst !== null ? (string)$inst->gateway4 : '',
            'gateway6' => $inst !== null ? (string)$inst->gateway6 : '',
            'provider_dns' => $inst !== null ? (string)$inst->provider_dns : '',
            'endpoint' => $inst !== null ? (string)$inst->endpoint : '',
            'dns_mode' => $inst !== null ? ((string)$inst->dns_mode ?: 'global') : 'global',
            'client_dns' => $inst !== null ? (string)$inst->client_dns : '',
            'client_mode' => $inst !== null ? (string)$inst->client_mode : 'full',
            'client_allowed' => $inst !== null ? (string)$inst->client_allowed : '',
            'client_keepalive' => $inst !== null ? (string)$inst->client_keepalive : '25',
            'allowed_groups' => implode(',', $groups),
            'device' => $server !== null && !$copy ? (string)$server->interface : '',
        ]];
    }

    public function addInstanceAction()
    {
        return $this->saveInstance(null);
    }

    public function setInstanceAction($uuid = null)
    {
        return $this->saveInstance($uuid);
    }

    private function saveInstance(?string $uuid): array
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('instance'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('instance');
        $str = fn($k) => trim((string)($post[$k] ?? ''));
        $validations = [];
        Config::getInstance()->lock();
        $servers = new Server();
        $side = new PolicyWireguard();
        if ($uuid === null) {
            $server = $servers->servers->server->Add();
            $uuid = $server->getAttribute('uuid');
            $pair = Keys::pair();
            if ($pair === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'errorMessage' => gettext('Could not generate a key pair.')];
            }
            $server->privkey = $pair['privkey'];
            $server->pubkey = $pair['pubkey'];
        } else {
            $server = $servers->getNodeByReference('servers.server.' . $uuid);
            if ($server === null) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'errorMessage' => gettext('The interface does not exist (anymore).')];
            }
        }
        $role = $str('role') === 'upstream' ? 'upstream' : 'server';
        /* upstream: the firewall is the client, no listen port needed (empty: a random source port) */
        $port = $str('port') !== '' ? $str('port') : ($role === 'upstream' ? '' : '51820');
        foreach ($servers->servers->server->iterateItems() as $sid => $other) {
            if ($sid !== $uuid && $port !== '' && (string)$other->port === $port) {
                $validations['instance.port'] = sprintf(gettext('Port %s is used by %s.'), $port, (string)$other->name);
            }
        }
        $server->name = $str('name');
        $server->enabled = $str('enabled') === '0' ? '0' : '1';
        $server->port = $port;
        $server->tunneladdress = implode(',', self::lines($post['tunnel'] ?? ''));
        $server->mtu = $str('mtu');
        $server->disableroutes = $str('add_route') === '0' ? '1' : '0';
        if ($str('add_route') !== '0') {
            $server->gateway = '';
        }
        if (!preg_match('/^[A-Za-z][A-Za-z0-9_-]{0,14}$/', $str('name'))) {
            $validations['instance.name'] = gettext('Enter 1 to 15 characters: letters, digits, "_" and "-", starting with a letter.');
        }
        foreach ($servers->servers->server->iterateItems() as $sid => $other) {
            if ($sid !== $uuid && strcasecmp((string)$other->name, $str('name')) === 0) {
                $validations['instance.name'] = gettext('An interface with this name already exists.');
            }
        }
        $ports = Interfaces::ports();
        if ($str('interface') !== '' && !isset($ports[$str('interface')])) {
            $validations['instance.interface'] = gettext('Select an enabled interface.');
        }
        [$allowedEntries, $allowedMsg] = self::objectList($post['client_allowed'] ?? '');
        [$dnsEntries, $dnsMsg] = self::objectList($post['client_dns'] ?? '', true);
        if ($allowedMsg !== '') {
            $validations['instance.client_allowed'] = $allowedMsg;
        }
        if ($dnsMsg !== '' && $str('dns_mode') === 'specify') {
            $validations['instance.client_dns'] = $dnsMsg;
        }
        $inst = $side->instanceOf($uuid, true);
        $inst->setNodes([
            'interface' => $str('interface'),
            'comments' => $str('comments'),
            'role' => $role,
            'gateway4' => $role === 'upstream' ? $str('gateway4') : '',
            'gateway6' => $role === 'upstream' ? $str('gateway6') : '',
            'provider_dns' => $role === 'upstream' ? implode(',', self::lines($post['provider_dns'] ?? '')) : '',
            'endpoint' => $str('endpoint'),
            'dns_mode' => in_array($str('dns_mode'), ['firewall', 'specify'], true) ? $str('dns_mode') : 'global',
            'client_dns' => $str('dns_mode') === 'specify' ? implode(',', $dnsEntries) : '',
            'client_mode' => $str('client_mode') === 'full' ? 'full' : 'split',
            'client_allowed' => implode(',', $allowedEntries),
            'client_keepalive' => $str('client_keepalive') !== '' ? $str('client_keepalive') : '25',
            'allowed_groups' => implode(',', self::lines($post['allowed_groups'] ?? '')),
        ]);
        $map = ['tunneladdress' => 'tunnel', 'disableroutes' => 'add_route'];
        foreach ($servers->performValidation() as $msg) {
            $prefix = 'servers.server.' . $uuid . '.';
            if (str_starts_with($msg->getField(), $prefix)) {
                $f = substr($msg->getField(), strlen($prefix));
                $validations['instance.' . ($map[$f] ?? $f)] = $msg->getMessage();
            }
        }
        foreach ($side->performValidation() as $msg) {
            if (str_starts_with($msg->getField(), 'instances.instance.' . $inst->getAttribute('uuid') . '.')) {
                $validations['instance.' . substr($msg->getField(), strrpos($msg->getField(), '.') + 1)] = $msg->getMessage();
            }
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $servers->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved', 'uuid' => $uuid];
    }

    public function delInstanceAction($uuid = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        foreach (Interfaces::tunnelInterfaces() as $ifkey => $row) {
            if ($row['uuid'] === $uuid) {
                References::throwInUse('interface', $ifkey, gettext('Interface in use'), null, [$ifkey => $row['name']]);
            }
        }
        Config::getInstance()->lock();
        $servers = new Server();
        $side = new PolicyWireguard();
        $inst = $side->instanceOf($uuid);
        if ($inst !== null) {
            $side->instances->instance->del($inst->getAttribute('uuid'));
        }
        $found = $servers->servers->server->del($uuid);
        $servers->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => $found ? 'deleted' : 'not found'];
    }

    public function toggleInstanceAction($uuid = null, $enabled = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $servers = new Server();
        $server = $servers->getNodeByReference('servers.server.' . $uuid);
        if ($server === null) {
            Config::getInstance()->unlock();
            return ['result' => 'not found'];
        }
        $value = $enabled === null ? (empty((string)$server->enabled) ? '1' : '0') : ($enabled ? '1' : '0');
        $server->enabled = $value;
        $servers->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => $value === '1' ? 'Enabled' : 'Disabled', 'changed' => true];
    }

    public function rotateInstanceAction($uuid = null)
    {
        if (!$this->request->isPost() || $uuid === null) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        Config::getInstance()->lock();
        $servers = new Server();
        $server = $servers->getNodeByReference('servers.server.' . $uuid);
        $pair = Keys::pair();
        if ($server === null || $pair === null) {
            Config::getInstance()->unlock();
            return ['result' => 'failed'];
        }
        $server->privkey = $pair['privkey'];
        $server->pubkey = $pair['pubkey'];
        $servers->serializeToConfig(false, true);
        Config::getInstance()->save();
        syslog(LOG_NOTICE, sprintf('wireguard: keys of interface %s rotated', (string)$server->name));
        return ['result' => 'saved', 'pubkey' => $pair['pubkey']];
    }

    /* ------------------------------------------------------------------ */
    /* interface up / down (Interfaces tab)                               */
    /* ------------------------------------------------------------------ */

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
        $server = (new Server())->getNodeByReference('servers.server.' . (string)$this->request->getPost('instance'));
        if ($server === null || empty((string)$server->enabled)) {
            return ['result' => 'failed', 'message' => gettext('Unknown or disabled interface.')];
        }
        $reply = trim((string)(new Backend())->configdpRun('policy_wireguard link', [(string)$server->interface, $what]));
        return ['result' => $reply === 'ok' ? 'ok' : 'failed', 'message' => $reply];
    }

    /**
     * VPN provider (upstream) from the provider's client configuration: POST {upstream: {name, interface, privkey,
     * addresses, dns, pubkey, psk, endpoint_host, endpoint_port, allowed, keepalive}}. Creates the interface (role
     * upstream: no routes, WAN, gateway) and the provider peer. The private key is the firewall's key for this tunnel.
     */
    public function importUpstreamAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('upstream'))) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $post = $this->request->getPost('upstream');
        $str = fn($k) => trim((string)($post[$k] ?? ''));
        $validations = [];
        $pub = Keys::publicOf($str('privkey'));
        if ($pub === null) {
            $validations['upstream.privkey'] = gettext('The configuration has no valid private key.');
        }
        if (!Keys::valid($str('pubkey'))) {
            $validations['upstream.pubkey'] = gettext('The configuration has no valid provider public key.');
        }
        if ($str('psk') !== '' && !Keys::valid($str('psk'))) {
            $validations['upstream.psk'] = gettext('The pre-shared key is not valid.');
        }
        $addresses = self::lines($post['addresses'] ?? '');
        foreach ($addresses as $a) {
            if (!Util::isSubnet($a) && !Util::isIpAddress($a)) {
                $validations['upstream.addresses'] = sprintf(gettext('Not an address: %s'), $a);
            }
        }
        if (empty($addresses)) {
            $validations['upstream.addresses'] = gettext('The configuration has no tunnel address.');
        }
        if ($str('endpoint_host') === '') {
            $validations['upstream.endpoint_host'] = gettext('The configuration has no provider endpoint.');
        }
        if (!preg_match('/^[A-Za-z][A-Za-z0-9_-]{0,14}$/', $str('name'))) {
            $validations['upstream.name'] = gettext('Enter 1 to 15 characters: letters, digits, "_" and "-", starting with a letter.');
        }
        if (!isset(Interfaces::ports()[$str('interface')])) {
            $validations['upstream.interface'] = gettext('Select the interface the tunnel goes out of.');
        }
        if (!empty($validations)) {
            return ['result' => 'failed', 'validations' => $validations];
        }
        Config::getInstance()->lock();
        foreach ((new Server())->servers->server->iterateItems() as $other) {
            if (strcasecmp((string)$other->name, $str('name')) === 0) {
                Config::getInstance()->unlock();
                return ['result' => 'failed', 'validations' => ['upstream.name' => gettext('An interface with this name already exists.')]];
            }
        }
        /* the provider peer first: the instance's peer relation is checked against the stored peers */
        $clients = new Client();
        $client = $clients->clients->client->Add();
        $cid = $client->getAttribute('uuid');
        $allowed = self::lines($post['allowed'] ?? '');
        $client->setNodes(['enabled' => '1', 'name' => substr($str('name') . '-provider', 0, 64), 'pubkey' => $str('pubkey'),
            'psk' => $str('psk'), 'tunneladdress' => implode(',', !empty($allowed) ? $allowed : DeviceConfig::FULL),
            'serveraddress' => $str('endpoint_host'), 'serverport' => $str('endpoint_port') !== '' ? $str('endpoint_port') : '51820',
            'keepalive' => $str('keepalive') !== '' ? $str('keepalive') : '25']);
        $messages = [];
        foreach ($clients->performValidation() as $msg) {
            $messages[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if (empty($messages)) {
            $clients->serializeToConfig(false, true);
            $servers = new Server();
            $server = $servers->servers->server->Add();
            $sid = $server->getAttribute('uuid');
            $server->setNodes(['enabled' => '1', 'name' => $str('name'), 'privkey' => $str('privkey'), 'pubkey' => $pub,
                'port' => '', 'tunneladdress' => implode(',', array_map(fn($a) => strpos($a, '/') === false
                    ? $a . (strpos($a, ':') !== false ? '/128' : '/32') : $a, $addresses)),
                'disableroutes' => '1', 'peers' => $cid]);
            foreach ($servers->performValidation() as $msg) {
                /* the relation's option list is cached before the new peer existed: the peer was just validated */
                if (!str_ends_with($msg->getField(), '.peers')) {
                    $messages[] = $msg->getField() . ': ' . $msg->getMessage();
                }
            }
        }
        if (!empty($messages)) {
            Config::getInstance()->unlock();
            Config::getInstance()->forceReload();
            return ['result' => 'failed', 'errorMessage' => implode('; ', $messages)];
        }
        $side = new PolicyWireguard();
        $inst = $side->instanceOf($sid, true);
        $inst->setNodes(['role' => 'upstream', 'interface' => $str('interface'), 'comments' => gettext('VPN provider (imported)'),
            'provider_dns' => implode(',', self::lines($post['dns'] ?? '')), 'client_mode' => 'split']);
        $peer = $side->peerOf($cid, true);
        $peer->setNodes(['kind' => 'provider', 'comments' => gettext('VPN provider endpoint')]);
        $servers->serializeToConfig(false, true);
        $side->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['result' => 'saved', 'uuid' => $sid, 'peer' => $cid];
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
