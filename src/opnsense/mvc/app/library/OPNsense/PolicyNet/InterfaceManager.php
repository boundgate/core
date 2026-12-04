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

use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Core\FileObject;
use OPNsense\Firewall\Util;
use OPNsense\Interfaces\NetworkInterface;

/**
 * Create, change and remove an interface in one step:
 *   1. the device, in the stock device model (Interfaces > Devices) plus its configd action
 *   2. the assignment and addressing, in the stock assignment model (Interfaces > Assignments)
 *   3. role and administrative access, in InterfaceMeta
 *   4. apply, the same path as the Assignments page "Apply" button
 * Everything is written through the stock models, so the stock pages show the result unchanged.
 * @package OPNsense\PolicyNet
 */
class InterfaceManager
{
    /* kind => [model class, array path, device name field, device name prefix] */
    const DEVICE_MODELS = [
        'vlan' => ['OPNsense\Interfaces\Vlan', 'vlan', 'vlanif', ''],
        'lagg' => ['OPNsense\Interfaces\Lagg', 'lagg', 'laggif', ''],
        'bridge' => ['OPNsense\Interfaces\Bridge', 'bridged', 'bridgeif', ''],
        'loopback' => ['OPNsense\Interfaces\Loopback', 'loopback', 'deviceId', 'lo'],
    ];

    /* stock field => dialog field, to report stock validation messages on the right input */
    const FIELD_MAP = [
        'if' => 'vlan_parent', 'tag' => 'vlan_tag', 'vlanif' => 'descr', 'members' => 'members',
        'proto' => 'lagg_proto', 'descr' => 'descr', 'description' => 'descr', 'mtu' => 'mtu',
        'type4' => 'ipv4_mode', 'ipaddr' => 'ipv4_address', 'type6' => 'ipv6_mode', 'ipaddrv6' => 'ipv6_address',
        'track6-interface' => 'ipv6_track_interface', 'track6-prefix-id' => 'ipv6_prefix_id',
        'dhcp6-ia-pd-len' => 'ipv6_pd_len',
    ];

    /* dialog fields a change of an existing interface may touch, per level of editability */
    const EDITABLE = [
        'limited' => ['name', 'enable', 'descr', 'role', 'bw_up', 'bw_down', 'device_detection', 'lldp_rx', 'lldp_tx', 'admin_access', 'admin_access6'],
        'full' => [
            'name', 'enable', 'descr', 'role', 'bw_up', 'bw_down', 'device_detection', 'lldp_rx', 'lldp_tx', 'admin_access', 'admin_access6', 'secondary', 'mtu', 'lagg_members', 'lagg_proto',
            'bridge_members', 'ipv4_mode', 'ipv4_address', 'ipv6_mode', 'ipv6_address', 'ipv6_routed_prefix',
            'ipv6_host', 'ipv6_pd_len', 'ipv6_track_interface', 'ipv6_prefix_id',
        ],
    ];

    private $backend;

    public function __construct()
    {
        $this->backend = new Backend();
    }

    /**
     * @param string|null $id interface identifier or unassigned device name, null for a new device
     * @return array dialog values (InterfaceForm nodes)
     */
    public function getForm($id = null)
    {
        $form = new InterfaceForm();
        if ($id !== null) {
            $inventory = new InterfaceInventory();
            $found = $inventory->find($id);
            if ($found === null) {
                throw new UserException(gettext('Interface not found.'), gettext('Interfaces'));
            }
            $form->setNodes($inventory->formData($found));
        }
        $nodes = $form->getNodes();
        /* the editor hides device detection on WAN interfaces (never on WAN, refused on save): the role is checked
           there as it is edited, this is the reason from SD-WAN or zone membership */
        $nodes['detection_blocked'] = $id !== null && $found['identifier'] !== '' ?
            (string)DeviceDiscovery::wanReason($found['identifier'], '', DeviceDiscovery::roles()) : '';
        return $nodes;
    }

    /**
     * Create (id null), assign (unassigned device) or change an interface.
     * @param string|null $id interface identifier or device name
     * @param array $input posted dialog values
     * @return array ['result' => 'saved', 'uuid' => ifkey] or ['result' => 'failed', 'validations' => [..]]
     */
    public function save($id, array $input)
    {
        Config::getInstance()->lock();
        $this->assertNothingPending();
        $inventory = new InterfaceInventory();
        $found = $id !== null ? $inventory->find($id) : null;
        if ($id !== null && $found === null) {
            throw new UserException(gettext('Interface not found.'), gettext('Interfaces'));
        }

        /* step 0: collect the wanted state and validate it before anything is touched */
        $form = new InterfaceForm();
        if ($found === null) {
            $form->setNodes($input);
            $kind = (string)$form->kind;
            $editable = 'full';
            if ($form->descr->isEmpty() && !$form->name->isEmpty()) {
                /* the stock pages show the description, default it to the name */
                $form->descr = substr(preg_replace('/[^a-z0-9_]/i', '_', (string)$form->name), 0, 32);
            }
        } else {
            $kind = $found['kind'];
            $lagg = $inventory->laggOf($found['device']);
            if ($lagg !== null) {
                throw new UserException(
                    sprintf(gettext('%s is a member of aggregate %s and carries no configuration of its own.'), $found['device'], $lagg),
                    gettext('Interfaces')
                );
            } elseif ($found['identifier'] === '' && !in_array($kind, InterfaceInventory::ADDRESSABLE_KINDS)) {
                throw new UserException(gettext('This device cannot be configured here.'), gettext('Interfaces'));
            }
            $current = $inventory->formData($found);
            $editable = in_array($kind, InterfaceInventory::ADDRESSABLE_KINDS) ? 'full' : 'limited';
            $form->setNodes(array_merge($current, ['descr' => $inventory->storedDescr($found['identifier'])]));
            $form->setNodes(array_intersect_key($input, array_flip(self::EDITABLE[$editable])));
            /* VPN tunnel interfaces (IPsec, WireGuard, OpenVPN) are named after their VPN, which the editor shows as
               alias; the stored description stays the stock-safe one the VPN page writes (letters, digits, "_") */
            if ($inventory->vpnName($found['device']) !== null) {
                $form->descr = substr(preg_replace('/[^a-z0-9_]/i', '_', $inventory->storedDescr($found['identifier'])), 0, 32);
            }
        }
        $errors = $this->validate($form, $inventory, $found);
        /* like the reference firewall: the name is chosen once (virtual) or fixed (portN), the alias stays editable */
        if ($found !== null && isset($input['name']) && (string)$input['name'] !== (string)($current['name'] ?? '')) {
            $errors['name'][] = sprintf(
                gettext('The name of an existing interface cannot be changed (%s). Use the alias instead.'),
                (string)($current['name'] ?? '')
            );
        }
        if ($found !== null && $found['identifier'] !== '' && (string)$form->enable === '0') {
            $why = $this->managementReason($found['identifier']);
            if ($why !== null) {
                $errors['enable'][] = sprintf(
                    gettext('%s cannot be disabled here: %s. Disabling it would cut off access to this firewall.'),
                    $found['identifier'],
                    $why
                );
            }
        }
        /* device detection never runs on WAN interfaces: refused when asked for, switched off when the role changes */
        if ((string)$form->device_detection === '1') {
            $wan = DeviceDiscovery::wanReason($found['identifier'] ?? '', (string)$form->role, DeviceDiscovery::roles());
            if ($wan !== null && (string)($input['device_detection'] ?? '') === '1') {
                $errors['device_detection'][] = sprintf(gettext('Device detection is not available on WAN interfaces. %s'), $wan);
            } elseif ($wan !== null) {
                $form->device_detection = '0';
            }
        }
        foreach (['admin_access' => 'IPv4', 'admin_access6' => 'IPv6'] as $field => $family) {
            $values = explode(',', (string)$form->$field);
            if (in_array('http', $values, true) && !in_array('https', $values, true)) {
                $errors[$field][] = sprintf(gettext('%s: HTTP only redirects to HTTPS, tick HTTPS as well.'), $family);
            }
        }
        /* secondary addresses (IP alias virtual IPs with their own administrative access) */
        $secondary = SecondaryAddresses::parse((string)$form->secondary);
        $secondaryBefore = $found !== null && $found['identifier'] !== '' ? SecondaryAddresses::current($found['identifier']) : [];
        if (!empty($secondary) || !empty($secondaryBefore)) {
            $main = [
                'v4' => $this->staticAddress($form, 4),
                'v6' => $this->staticAddress($form, 6),
            ];
            foreach (SecondaryAddresses::validate(
                $found['identifier'] ?? '',
                $secondary,
                $main,
                $inventory->staticNetworks($found['identifier'] ?? ''),
                (string)(new InterfaceMeta())->allow_subnet_overlap === '1'
            ) as $message) {
                $errors['secondary'][] = $message;
            }
            /* the current session must not lose the address it reaches the GUI through */
            $server = (string)($_SERVER['SERVER_ADDR'] ?? '');
            foreach ($secondaryBefore as $old) {
                if ($server !== '' && Util::isIpAddress($server) && inet_pton(explode('/', $old['address'])[0]) === inet_pton($server)) {
                    $kept = array_filter($secondary, fn($n) => $n['address'] === $old['address'] && in_array('https', $n['admin_access'], true));
                    if (empty($kept)) {
                        $errors['secondary'][] = sprintf(
                            gettext('%s carries this session: keep it with HTTPS, or change it from another address.'),
                            $old['address']
                        );
                    }
                }
            }
        }
        foreach ($this->managementListenCheck($found, $form) as $message) {
            $errors['admin_access'][] = $message;
        }
        if (!empty($errors)) {
            return $this->failed($errors);
        }

        /* step 1: the device */
        if ($found === null) {
            $device = $this->createDevice($form, $errors);
            if ($device === null) {
                return $this->failed($errors);
            }
        } else {
            $device = $found['device'];
            if (!$this->updateDevice($form, $kind, $device, $errors)) {
                return $this->failed($errors);
            }
        }

        /* step 2: assignment and addressing */
        $ifkey = $this->assign($form, $device, $found['identifier'] ?? '', $editable == 'full', $errors);
        if ($ifkey === null) {
            if ($found === null) {
                $this->removeDevice($kind, $device); /* roll back, nothing was assigned yet */
            }
            return $this->failed($errors);
        }

        /* step 3: name, role and administrative access */
        $meta = new InterfaceMeta();
        $entry = $meta->getOrAddEntry($ifkey);
        $routed = $form->ipv6_mode->isEqual('routed');
        $mac = (new InterfaceInventory())->macOf($device);
        if ($mac !== null) {
            $this->setPortName($mac, $device, (string)$form->name);
            $entry->name = '';
        } else {
            $entry->name = (string)$form->name === $device ? '' : (string)$form->name;
        }
        $access_before = [
            'v4' => array_filter(explode(',', (string)$entry->admin_access)),
            'v6' => array_filter(explode(',', (string)$entry->admin_access6)),
        ];
        $lldpBefore = [(string)$entry->lldp_rx, (string)$entry->lldp_tx];
        if ($kind == 'loopback') {
            /* no link layer: nothing to detect, no LLDP (the editor hides both) */
            $form->device_detection = '0';
            $form->lldp_rx = 'disable';
            $form->lldp_tx = 'disable';
        }
        $entry->setNodes([
            'role' => (string)$form->role,
            /* kept when the role changes (hidden, not lost), like the other role specific settings */
            'bw_up' => (string)$form->bw_up,
            'bw_down' => (string)$form->bw_down,
            'device_detection' => (string)$form->device_detection,
            'lldp_rx' => (string)$form->lldp_rx,
            'lldp_tx' => (string)$form->lldp_tx,
            'admin_access' => (string)$form->admin_access,
            'admin_access6' => (string)$form->admin_access6,
            'ipv6_routed_prefix' => $routed ? (string)$form->ipv6_routed_prefix : '',
            'ipv6_host' => $routed ? (string)$form->ipv6_host : '',
        ]);
        $meta->serializeToConfig();
        $vipsChanged = $secondary != $secondaryBefore ? SecondaryAddresses::store($ifkey, $secondary) : false;
        Config::getInstance()->save();

        /* step 4: bring it up */
        $this->applyPending();
        if ($found === null || $lldpBefore !== [(string)$form->lldp_rx, (string)$form->lldp_tx]) {
            LldpSync::apply();
        }
        if ($vipsChanged) {
            $this->backend->configdRun('interface vip configure');
            /* the GUI and sshd bind every address of their listen interfaces at start: rebind (detached, like the
               stock settings page) when an address with that access came or went */
            $services = [];
            foreach (array_merge($secondary, $secondaryBefore) as $item) {
                $services = array_merge($services, $item['admin_access']);
            }
            if (array_intersect(['https', 'http'], $services)) {
                $this->backend->configdpRun('webgui restart', [3], true);
            }
            if (in_array('ssh', $services, true)) {
                $this->backend->configdRun('openssh restart', true);
            }
        }
        $result = ['result' => 'saved', 'uuid' => $ifkey];
        /* step 4b: administrative access takes effect now, like the reference firewall: reload the rules and drop
         * established sessions of services that were removed (a running ping keeps its state alive) */
        $access_after = [
            'v4' => array_filter(explode(',', (string)$form->admin_access)),
            'v6' => array_filter(explode(',', (string)$form->admin_access6)),
        ];
        if ($access_before != $access_after || $secondary != $secondaryBefore) {
            $this->backend->configdRun('filter reload skip_alias');
            $removed = array_unique(array_merge(
                array_diff($access_before['v4'], $access_after['v4']),
                array_diff($access_before['v6'], $access_after['v6'])
            ));
            foreach ($removed as $service) {
                if ($service === 'http') {
                    continue; /* the stock killer matches labels by substring, ":http" would also hit ":https" */
                }
                $this->backend->configdpRun('filter kill states', ['', "ospolicy_local:admin:{$ifkey}:{$service}"]);
            }
        }
        /* step 5: the management services listen where administrative access (or a Local-In policy) allows them */
        if (class_exists('\OPNsense\Policy\ManagementListen')) {
            $listen = \OPNsense\Policy\ManagementListen::apply(
                'administrative access ' . $ifkey,
                \OPNsense\Policy\ManagementListen::activeModel()
            );
            if (!empty($listen['restarted'])) {
                $result['listen'] = ['target' => $listen['target'], 'restarted' => $listen['restarted']];
            }
        }
        return $result;
    }

    /**
     * Lockout check of an administrative access change: refused when HTTPS or SSH of the current web session
     * would no longer be listened to or allowed (Local-In first match) on its interface.
     * @param array|null $found inventory entry of the interface (null: new interface)
     * @param InterfaceForm $form wanted state
     * @return array error messages
     */
    private function managementListenCheck($found, InterfaceForm $form)
    {
        if ($found === null || $found['identifier'] === '' || !class_exists('\OPNsense\Policy\ManagementListen')) {
            return [];
        }
        $listen = '\OPNsense\Policy\ManagementListen';
        $ifkey = $found['identifier'];
        $before = $listen::accessMap();
        $after = $before;
        $split = fn($value) => array_values(array_filter(explode(',', (string)$value), 'strlen'));
        $after[$ifkey] = ['role' => $before[$ifkey]['role'] ?? (string)$form->role,
            'admin_access' => $split($form->admin_access), 'admin_access6' => $split($form->admin_access6)];
        $norm = function ($list) {
            sort($list);
            return $list;
        };
        if (
            $norm($after[$ifkey]['admin_access']) === $norm($before[$ifkey]['admin_access'] ?? []) &&
            $norm($after[$ifkey]['admin_access6']) === $norm($before[$ifkey]['admin_access6'] ?? [])
        ) {
            return [];
        }
        $mdl = $listen::activeModel();
        return $listen::guard(
            $listen::plan($mdl, $after),
            $listen::session((string)($_SERVER['REMOTE_ADDR'] ?? ''), (string)($_SERVER['SERVER_ADDR'] ?? '')),
            ['model' => $mdl, 'access' => $before, 'listen' => $listen::settings()],
            ['model' => $mdl, 'access' => $after]
        );
    }

    /**
     * Store the name of a physical port by hardware address.
     */
    private function setPortName($mac, $device, $name)
    {
        $names = new InterfaceNames();
        $node = $names->getPort($mac);
        if ($node === null) {
            $node = $names->port->Add();
            $node->mac = $mac;
        }
        $node->name = $name;
        $node->device = $device;
        $names->serializeToConfig(false, true);
    }

    /**
     * Give every present physical port a stable name (port1..portN) the first time it is seen.
     * Saves the configuration only when a new port appeared or a port moved to another device.
     */
    public function ensurePortNames()
    {
        $inventory = new InterfaceInventory();
        $ports = $inventory->physicalPorts();
        $names = new InterfaceNames();
        $known = $names->portMap();
        $missing = array_diff($ports, array_keys($known));
        $moved = array_filter($ports, function ($mac, $device) use ($known) {
            return isset($known[$mac]) && $known[$mac]['device'] !== $device;
        }, ARRAY_FILTER_USE_BOTH);
        if (empty($missing) && empty($moved)) {
            return;
        }
        Config::getInstance()->lock();
        $names = new InterfaceNames();
        $used = array_change_key_case(array_flip(array_keys($inventory->usedNames(''))));
        foreach ($names->port->iterateItems() as $node) {
            $used[strtolower((string)$node->name)] = true;
        }
        $number = 1;
        foreach ($ports as $device => $mac) {
            $node = $names->getPort($mac);
            if ($node === null) {
                while (isset($used['port' . $number])) {
                    $number++;
                }
                $node = $names->port->Add();
                $node->mac = $mac;
                $node->name = 'port' . $number;
                $used['port' . $number] = true;
            }
            $node->device = $device;
        }
        $names->serializeToConfig(false, true);
        Config::getInstance()->save();
    }

    /**
     * Unassign the interface and remove its device in one step, refused while anything refers to it.
     * @param string $id interface identifier or device name
     * @return array
     */
    public function delete($id)
    {
        Config::getInstance()->lock();
        $this->assertNothingPending();
        $inventory = new InterfaceInventory();
        $found = $inventory->find($id);
        if ($found === null) {
            throw new UserException(gettext('Interface not found.'), gettext('Interfaces'));
        } elseif (!in_array($found['kind'], InterfaceInventory::DEVICE_KINDS)) {
            throw new UserException(
                gettext('Only VLAN, aggregate, bridge and loopback interfaces can be deleted. ' .
                    'Physical ports can be unassigned on Interfaces > Assignments.'),
                gettext('Interfaces')
            );
        }
        $ifkey = $found['identifier'];
        $where = $inventory->references($ifkey, $found['device']);
        if (!empty($where)) {
            throw new UserException(
                sprintf(gettext("%s is still in use by:\n%s"), $id, implode("\n", $where)),
                gettext('Interface in use')
            );
        }

        if ($ifkey !== '') {
            if (!empty((string)Config::getInstance()->object()->interfaces->$ifkey->lock)) {
                throw new UserException(
                    gettext('The interface is locked, unset the lock on Interfaces > Assignments first.'),
                    gettext('Interface locked')
                );
            }
            $assignments = new NetworkInterface();
            $assignments->interface->del($ifkey);
            $assignments->serializeToConfig();
            $meta = new InterfaceMeta();
            $meta->removeEntry($ifkey);
            $meta->serializeToConfig(false, true);
            $dnsmasqChanged = $this->forgetInDnsmasq($ifkey);
            Config::getInstance()->save();
            $this->applyPending();
        }
        $this->removeDevice($found['kind'], $found['device']);
        if (!empty($dnsmasqChanged)) {
            /* a stale interface in dnsmasq's list stops router advertisements on the others */
            (new Backend())->configdRun('dnsmasq restart');
        }
        return ['result' => 'deleted'];
    }

    /**
     * Interfaces > Assignments keeps unapplied changes in a todo file, applying ours would apply those
     * as well. Ask to finish that first instead of mixing both.
     */
    private function assertNothingPending()
    {
        if (is_file(NetworkInterface::getTodoFilename())) {
            throw new UserException(
                gettext('Interfaces > Assignments has unapplied changes. Apply them there first.'),
                gettext('Pending changes')
            );
        }
    }

    private function failed(array $errors)
    {
        $validations = [];
        foreach ($errors as $field => $messages) {
            $validations['netif.' . $field] = count($messages) == 1 ? $messages[0] : $messages;
        }
        return ['result' => 'failed', 'validations' => $validations];
    }

    /**
     * Input checks against the running configuration, on top of InterfaceForm's own validation.
     * @return array field => [messages]
     */
    private function validate(InterfaceForm $form, InterfaceInventory $inventory, $found)
    {
        $errors = [];
        foreach ($form->performValidation(true) as $message) {
            $errors[$message->getField()][] = $message->getMessage();
        }
        $kind = (string)$form->kind;
        $ifkey = $found['identifier'] ?? '';
        if ($found === null && !in_array($kind, InterfaceInventory::DEVICE_KINDS)) {
            $errors['kind'][] = gettext('Choose VLAN, aggregate, bridge or loopback.');
        }

        /* name unique over all interfaces, case insensitive as the stock pages compare it */
        /* an empty description means "use the interface key" (LAN, WAN...), so it never clashes */
        $wanted = trim((string)$form->descr);
        foreach ($inventory->descriptions() as $key => $descr) {
            if ($wanted !== '' && $key !== $ifkey && (strcasecmp($descr, $wanted) == 0 || strcasecmp($key, $wanted) == 0)) {
                $errors['descr'][] = sprintf(gettext('The name is already used by interface %s.'), $key);
            }
        }

        /* VLAN tag unique per parent */
        if ($found === null && $kind == 'vlan') {
            foreach (Config::getInstance()->object()->xpath('/*/vlans/vlan') ?: [] as $vlan) {
                if ((string)$vlan->if == (string)$form->vlan_parent && (string)$vlan->tag == (string)$form->vlan_tag) {
                    $errors['vlan_tag'][] = sprintf(
                        gettext('VLAN %s already exists on %s (%s).'),
                        (string)$vlan->tag,
                        (string)$vlan->if,
                        (string)$vlan->vlanif
                    );
                }
            }
        }

        /* name: unique, never a kernel device name or an interface identifier, those appear in rules and logs */
        $name = (string)$form->name;
        $device = $found['device'] ?? '';
        if ($name === '') {
            $errors['name'][] = gettext('A name is required.');
        } elseif (!preg_match('/^[a-z][a-z0-9_.-]{0,14}$/i', $name)) {
            $errors['name'][] = gettext('Up to 15 letters, digits, dots, dashes or underscores, starting with a letter.');
        } elseif (preg_match('/^(lan|wan|opt[0-9]+)$/i', $name) || array_key_exists(strtolower($name), array_change_key_case($inventory->descriptions()))) {
            $errors['name'][] = gettext('This name is reserved for an interface identifier.');
        } else {
            $used = $inventory->usedNames($device);
            if (isset($used[strtolower($name)])) {
                $errors['name'][] = sprintf(gettext('The name is already used by %s.'), $used[strtolower($name)]);
            } elseif ($found === null && preg_match('/^(vlan|qinq|lagg|bridge|lo)[0-9]+$/i', $name)) {
                $errors['name'][] = gettext('Names of the form vlan0N, laggN, bridgeN or loN are reserved for devices.');
            }
        }

        if ($kind == 'bridge' && $ifkey !== '' && in_array($ifkey, $form->bridge_members->getValues())) {
            $errors['bridge_members'][] = gettext('A bridge cannot be a member of itself.');
        }
        if ($ifkey !== '' && $form->ipv6_mode->isEqual('track') && $form->ipv6_track_interface->isEqual($ifkey)) {
            $errors['ipv6_track_interface'][] = gettext('An interface cannot track its own prefix.');
        }

        /* overlapping subnets are rejected, unless the global API-only setting allows them */
        if (empty($errors) && (string)(new InterfaceMeta())->allow_subnet_overlap !== '1') {
            $names = $inventory->names();
            $wanted = ['ipv4_address' => $this->staticAddress($form, 4), 'ipv6_address' => $this->staticAddress($form, 6)];
            foreach ($wanted as $field => $network) {
                if ($network === null) {
                    continue;
                }
                $field = $field == 'ipv6_address' && $form->ipv6_mode->isEqual('routed') ? 'ipv6_host' : $field;
                foreach ($inventory->staticNetworks($ifkey) as [$key, $name, $other]) {
                    if ($this->overlaps($network, $other)) {
                        $label = isset($names[$key]) ? sprintf('%s (%s)', $names[$key]['name'], $names[$key]['alias']) : $name;
                        $errors[$field][] = sprintf(gettext('%s overlaps %s %s.'), $network, $label, $other);
                    }
                }
            }
        }
        return $errors;
    }

    /**
     * @param int $family 4 or 6
     * @return string|null static address with prefix length the dialog asks for
     */
    private function staticAddress(InterfaceForm $form, $family)
    {
        if ($family == 4) {
            return $form->ipv4_mode->isEqual('static') ? (string)$form->ipv4_address : null;
        } elseif ($form->ipv6_mode->isEqual('static')) {
            return (string)$form->ipv6_address;
        }
        return $form->ipv6_mode->isEqual('routed') ? $form->routedAddress() : null;
    }

    private function overlaps($network, $other)
    {
        [$address] = explode('/', $network);
        [$other_address] = explode('/', $other);
        if (Util::isIpv4Address($address) != Util::isIpv4Address($other_address)) {
            return false;
        }
        return Util::isIPInCIDR($address, $other) || Util::isIPInCIDR($other_address, $network);
    }

    /**
     * Validate a stock model and collect messages of the given node in dialog terms.
     * @return bool true when the model is valid and written to the configuration (not saved yet)
     */
    private function serializeModel($model, $node, array &$errors, $member_field = 'members')
    {
        $valid = true;
        foreach ($model->performValidation() as $message) {
            if (strpos($message->getField(), $node->__reference . '.') !== 0) {
                continue; /* problems elsewhere in the model are not ours to report */
            }
            $field = substr($message->getField(), strlen($node->__reference) + 1);
            $field = self::FIELD_MAP[$field] ?? 'descr';
            $errors[$field == 'members' ? $member_field : $field][] = $message->getMessage();
            $valid = false;
        }
        if ($valid) {
            $model->serializeToConfig(false, true);
        }
        return $valid;
    }

    /**
     * Step 1 for new interfaces: add the device to its stock model and create it.
     * @return string|null device name
     */
    private function createDevice(InterfaceForm $form, array &$errors)
    {
        $kind = (string)$form->kind;
        [$class, $path, $name_field, $prefix] = self::DEVICE_MODELS[$kind];
        $model = new $class();
        $node = $model->$path->Add();
        $descr = (string)$form->descr;
        switch ($kind) {
            case 'vlan':
                $device = $this->nextVlanName($model, (string)$form->vlan_parent);
                $node->setNodes([
                    'if' => (string)$form->vlan_parent, 'tag' => (string)$form->vlan_tag, 'vlanif' => $device, 'descr' => $descr,
                ]);
                break;
            case 'lagg':
                $device = $this->nextFreeName($model, $path, $name_field, 'lagg');
                $node->setNodes([
                    'laggif' => $device, 'members' => (string)$form->lagg_members,
                    'proto' => (string)$form->lagg_proto, 'descr' => $descr,
                ]);
                break;
            case 'bridge':
                $device = $this->nextFreeName($model, $path, $name_field, 'bridge');
                $node->setNodes(['bridgeif' => $device, 'members' => (string)$form->bridge_members, 'descr' => $descr]);
                break;
            default:
                $node->setNodes(['description' => $descr]);
                $device = $prefix . (string)$node->$name_field; /* auto numbered */
                break;
        }
        if (!$this->serializeModel($model, $node, $errors, $kind . '_members')) {
            return null;
        }
        Config::getInstance()->save();
        $this->configureDevice($kind, $device);
        return $device;
    }

    /**
     * Step 1 for existing interfaces: keep the device description in sync and apply member changes.
     * @return bool false on validation errors
     */
    private function updateDevice(InterfaceForm $form, $kind, $device, array &$errors)
    {
        $located = $this->findDevice($kind, $device);
        if ($located === null) {
            return true; /* physical, tunnel or other device without a model of its own */
        }
        [$model, $uuid, $node] = $located;
        $values = [$kind == 'loopback' ? 'description' : 'descr' => (string)$form->descr];
        if ($kind == 'lagg') {
            $values += ['members' => (string)$form->lagg_members, 'proto' => (string)$form->lagg_proto];
        } elseif ($kind == 'bridge') {
            $values['members'] = (string)$form->bridge_members;
        }
        $reconfigure = isset($values['members']) && (string)$node->members != $values['members'] ||
            isset($values['proto']) && (string)$node->proto != $values['proto'];
        $node->setNodes($values);
        if (!$node->isFieldChanged()) {
            return true;
        }
        if (!$this->serializeModel($model, $node, $errors, $kind . '_members')) {
            return false;
        }
        Config::getInstance()->save();
        if ($reconfigure) {
            $this->configureDevice($kind, $device);
        }
        return true;
    }

    /**
     * Step 2: add or update the assignment, same model as Interfaces > Assignments.
     * Must run after the device exists: the assignment model reads the assignable devices once per request.
     * @return string|null interface identifier
     */
    private function assign(InterfaceForm $form, $device, $ifkey, $addressing, array &$errors)
    {
        $assignments = new NetworkInterface();
        if ($ifkey !== '') {
            $node = $assignments->getNodeByReference('interface.' . $ifkey);
            $current_type6 = (string)$node->type6;
        } else {
            $node = $assignments->interface->Add();
            $node->setNodes(['if' => $device, 'lock' => '0']);
            $current_type6 = '';
        }
        $values = ['descr' => (string)$form->descr, 'enable' => (string)$form->enable];
        if ($addressing) {
            $values = array_merge($values, $this->addressing($form, $current_type6));
        }
        $node->setNodes($values);
        foreach ($assignments->performValidation() as $message) {
            if (strpos($message->getField(), $node->__reference . '.') === 0) {
                $field = substr($message->getField(), strlen($node->__reference) + 1);
                /* device problems ("already assigned") are reported on the type, always visible */
                $errors[$field == 'if' ? 'kind' : (self::FIELD_MAP[$field] ?? 'descr')][] = $message->getMessage();
            }
        }
        if (!empty($errors)) {
            return null;
        }
        /* new interfaces get their optN identifier here, the rest is stored as pending change */
        $assignments->serializeToConfig();
        Config::getInstance()->save();
        return $ifkey !== '' ? $ifkey : $node->getAttribute('uuid');
    }

    /**
     * @param string $current_type6 configured IPv6 type, to keep legacy "track6" when tracking stays selected
     * @return array assignment model values
     */
    private function addressing(InterfaceForm $form, $current_type6)
    {
        $values = ['mtu' => (string)$form->mtu];
        switch ((string)$form->ipv4_mode) {
            case 'static':
                $values += ['type4' => 'staticv4', 'ipaddr' => (string)$form->ipv4_address];
                break;
            case 'dhcp':
                $values += ['type4' => 'dhcp', 'ipaddr' => ''];
                break;
            case 'none':
                $values += ['type4' => '', 'ipaddr' => ''];
                break;
            /* keep: PPPoE and friends stay as configured on the classic page */
        }
        switch ((string)$form->ipv6_mode) {
            case 'static':
                $values += ['type6' => 'staticv6', 'ipaddrv6' => (string)$form->ipv6_address];
                break;
            case 'routed':
                $values += ['type6' => 'staticv6', 'ipaddrv6' => $form->routedAddress()];
                break;
            case 'slaac':
                $values += ['type6' => 'slaac', 'ipaddrv6' => ''];
                break;
            case 'dhcp6':
                $values += ['type6' => 'dhcp6', 'ipaddrv6' => '', 'dhcp6-ia-pd-len' => (string)$form->ipv6_pd_len];
                break;
            case 'track':
                $values += [
                    'type6' => $current_type6 == 'track6' ? 'track6' : 'idassoc6',
                    'ipaddrv6' => '',
                    'track6-interface' => (string)$form->ipv6_track_interface,
                    'track6-prefix-id' => $form->prefixIdHex(),
                ];
                break;
            case 'none':
                $values += ['type6' => '', 'ipaddrv6' => ''];
                break;
        }
        return $values;
    }

    /**
     * Step 4: apply pending assignment changes, mirrors Interfaces\Api\AssignmentController::reconfigureAction().
     */
    private function applyPending()
    {
        $todo_file = NetworkInterface::getTodoFilename();
        clearstatcache(true, $todo_file);
        if (!is_file($todo_file) || filesize($todo_file) == 0) {
            return; /* only descriptions, role or access changed, nothing to reconfigure */
        }
        /* lock the todo file while processing, like the stock apply */
        $todo_lock = new FileObject(NetworkInterface::getTodoFilename(), 'a+', 0660, LOCK_EX, 'wwwonly:wheel');
        if (trim($this->backend->configdRun('interface apply')) != 'OK') {
            throw new UserException(
                gettext('Applying the interface configuration failed, check the system log.'),
                gettext('Interfaces')
            );
        }
        $this->reloadConfig();
        $assignments = new NetworkInterface();
        $interfaces = Config::getInstance()->object()->interfaces;
        foreach ($assignments->get_if_todo() as $key => $props) {
            if (!isset($interfaces->$key)) {
                continue;
            } elseif ($props['pending_action'] == 'delete') {
                unset($interfaces->$key);
                continue;
            }
            $pending = $assignments->interface->$key?->toLegacy() ?? null;
            if ($pending === null) {
                continue;
            }
            /* advanced dhcp settings are not supported by the assignment model, drop them like the stock apply */
            $removals = [
                'adv_dhcp6_config_advanced', 'adv_dhcp6_config_file_override',
                'adv_dhcp_config_advanced', 'adv_dhcp_config_file_override',
            ];
            foreach ($interfaces->$key->children() as $child) {
                if (!array_key_exists($child->getName(), $pending)) {
                    $removals[] = $child->getName();
                }
            }
            foreach (array_unique($removals) as $removal) {
                if (isset($interfaces->$key->$removal)) {
                    unset($interfaces->$key->$removal);
                }
            }
            foreach ($pending as $field => $value) {
                $interfaces->$key->$field = $value;
            }
        }
        Config::getInstance()->save();
        $assignments->flush_todo();
        unset($todo_lock);
        $this->backend->configdRun('filter reload skip_alias', true);
    }

    /**
     * Create, change or destroy a device through its stock configd action.
     * @param bool $removed true when the device is no longer in its model
     */
    private function configureDevice($kind, $device, $removed = false)
    {
        switch ($kind) {
            case 'vlan':
                if ($removed) {
                    /* reconfigure_vlans.php only destroys what is listed here */
                    file_put_contents('/tmp/.vlans.removed', "{$device}\n", FILE_APPEND | LOCK_EX);
                }
                $this->backend->configdRun('interface vlan configure');
                break;
            case 'lagg':
                file_put_contents('/tmp/.lagg.todo', "{$device}\n", FILE_APPEND | LOCK_EX);
                chmod('/tmp/.lagg.todo', 0750);
                $this->backend->configdRun('interface lagg configure');
                break;
            case 'bridge':
                $this->backend->configdRun('interface bridge configure');
                break;
            case 'loopback':
                $this->backend->configdRun('interface loopback configure');
                break;
        }
        /* same as ApiControllerBase::runInterfaceRegistration(), refreshes the assignable device list */
        $this->backend->configdRun('interface invoke registration');
        $this->backend->configdRun('!interface list assign-opts', false, 20);
        /* registration may write config.xml, continue on what is on disk */
        $this->reloadConfig();
    }

    /**
     * Why an interface carries management access to this firewall, or null when it doesn't:
     * the interface this web session arrived on.
     * @param string $ifkey interface identifier
     * @return string|null reason
     */
    public function managementReason($ifkey)
    {
        $cfg = Config::getInstance()->object();
        $conf = $cfg->interfaces->$ifkey;
        if ($conf === null) {
            return null;
        }
        $server = strtolower(preg_replace('/%.*$/', '', $_SERVER['SERVER_ADDR'] ?? ''));
        if ($server !== '' && in_array($server, [strtolower((string)$conf->ipaddr), strtolower((string)$conf->ipaddrv6)])) {
            return gettext('your current session reaches the firewall through it');
        }
        return null;
    }

    /**
     * Drop a removed interface from dnsmasq's interface list (its DHCP ranges are refused earlier,
     * the delete is blocked while a DHCP server exists on it).
     * @param string $ifkey interface identifier
     * @return bool whether the dnsmasq configuration changed (caller restarts dnsmasq)
     */
    private function forgetInDnsmasq($ifkey)
    {
        $mdl = new \OPNsense\Dnsmasq\Dnsmasq();
        $list = array_values(array_filter(explode(',', (string)$mdl->interface), 'strlen'));
        if (!in_array($ifkey, $list, true)) {
            return false;
        }
        $mdl->interface = implode(',', array_values(array_diff($list, [$ifkey])));
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return true;
    }

    private function reloadConfig()
    {
        Config::getInstance()->unlock();
        Config::getInstance()->lock();
    }

    /**
     * @return array|null [model, uuid, node] of the device in its stock model
     */
    private function findDevice($kind, $device)
    {
        if (!isset(self::DEVICE_MODELS[$kind])) {
            return null;
        }
        [$class, $path, $name_field, $prefix] = self::DEVICE_MODELS[$kind];
        $model = new $class();
        foreach ($model->$path->iterateItems() as $uuid => $node) {
            if ($prefix . (string)$node->$name_field === $device) {
                return [$model, $uuid, $node];
            }
        }
        return null;
    }

    private function removeDevice($kind, $device)
    {
        $located = $this->findDevice($kind, $device);
        if ($located === null) {
            return;
        }
        [$model, $uuid] = $located;
        $model->{self::DEVICE_MODELS[$kind][1]}->del($uuid);
        $model->serializeToConfig(false, true);
        Config::getInstance()->save();
        $this->configureDevice($kind, $device, true);
    }

    /**
     * Same naming as Interfaces > Devices > VLAN: vlan0N, or qinq0N when stacked on a VLAN.
     */
    private function nextVlanName($model, $parent)
    {
        $prefix = strpos($parent, 'vlan') === false ? 'vlan' : 'qinq';
        $highest = 0;
        foreach ($model->vlan->iterateItems() as $node) {
            if (preg_match("/^{$prefix}[0-9]+$/", (string)$node->vlanif)) {
                $highest = max($highest, (int)substr((string)$node->vlanif, strlen($prefix)));
            }
        }
        return sprintf('%s0%d', $prefix, $highest + 1);
    }

    /**
     * First free name with the given prefix, as the stock LAGG and bridge pages pick it.
     */
    private function nextFreeName($model, $path, $name_field, $prefix)
    {
        $used = [];
        foreach ($model->$path->iterateItems() as $node) {
            $used[] = (string)$node->$name_field;
        }
        for ($i = 0; in_array($prefix . $i, $used); $i++) {
        }
        return $prefix . $i;
    }
}
