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

namespace OPNsense\PolicyRoute\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyRoute\PolicyRoute;
use OPNsense\PolicyRoute\Sync;
use OPNsense\Routing\Gateways;

/**
 * Network: Static Routes.
 *
 *   list?family=inet|inet6          rows for the list (resolved gateway, state active / standby / unresolved)
 *   get_route / add_route / set_route / del_route / toggle_route   (apply on save)
 *   interface_options?family=       interfaces with their gateway, SD-WAN zones, blackhole
 *   address_options?family=         host / network address objects with entries of the family
 *   rollback_status, confirm (POST token)   default route change confirmation
 *   reconfigure (POST)              apply again
 */
class RoutesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['interfaceOptions', 'addressOptions'];

    use AutoApplyTrait;

    protected static $internalModelName = 'route';
    protected static $internalModelClass = 'OPNsense\PolicyRoute\PolicyRoute';

    protected function autoApplyRun(): array
    {
        return self::applyChanges();
    }

    public static function applyChanges(): array
    {
        $reply = trim((string)(new Backend())->configdRun('policy_route apply', false, 180));
        $data = json_decode($reply, true);
        if (!is_array($data) || empty($data['applied'])) {
            $error = is_array($data) && !empty($data['error']) ? $data['error'] : ($reply !== '' ? $reply : gettext('No reply from the routing apply.'));
            return ['applied' => false, 'apply_error' => $error];
        }
        $result = ['applied' => true];
        if (!empty($data['confirm'])) {
            $result['route_confirm'] = $data['confirm'];
        }
        return $result;
    }

    public function listAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $mdl = $this->getModel();
        $resolved = Sync::resolve($mdl, new Gateways());
        $plan = Sync::plan($resolved);
        $installed = [];
        foreach ($plan['routes'] as $list) {
            $installed[$list[0]['uuid']] = true;
        }
        $bestDefault = $plan['defaults'][$family][0]['uuid'] ?? null;
        $members = Sync::zoneMembers();
        $rows = [];
        $seq = 0;
        foreach ($mdl->routes->route->iterateItems() as $uuid => $route) {
            if ((string)$route->family !== $family) {
                continue;
            }
            $entry = $resolved[$uuid];
            if (!$entry['enabled']) {
                $state = 'disabled';
            } elseif ($entry['gateway'] === null || ($entry['error'] !== '' && !$entry['default'])) {
                $state = 'unresolved';
            } elseif ($entry['default']) {
                $state = $uuid === $bestDefault ? 'active' : 'standby';
            } else {
                $state = isset($installed[$uuid]) ? 'active' : 'standby';
            }
            $zoneGateways = null;
            if ($entry['zone'] !== null) {
                /* the member the kernel route uses now (the prober moves the default on failover) */
                $firewall = null;
                if ($state === 'active') {
                    $firewall = Sync::kernelGateway($entry['default'] ? PolicyRoute::DEFAULTS[$family] : ($entry['networks'][0] ?? ''), $family)
                        ?? $entry['address'];
                }
                $zoneGateways = Sync::zoneGateways($members[$entry['zone']] ?? [], $family, $firewall);
            }
            $rows[] = [
                'uuid' => $uuid,
                'sequence' => $seq++,
                'enabled' => (string)$route->enabled,
                'family' => $family,
                'dst_type' => (string)$route->dst_type,
                'destination' => (string)$route->dst_type === 'subnet' ? PolicyRoute::normalize((string)$route->destination)
                    : (string)$route->dst_address,
                'networks' => $entry['networks'],
                'default' => $entry['default'],
                'interface' => (string)$route->interface,
                'zone' => $entry['zone'],
                'member' => $entry['member'],
                'blackhole' => $entry['blackhole'],
                'gateway_mode' => (string)$route->gateway_mode,
                'gateway' => (string)$route->gateway,
                'gateway_name' => $entry['gateway'],
                'gateway_address' => $entry['address'],
                'zone_gateways' => $zoneGateways,
                'distance' => (int)(string)$route->distance,
                'priority' => (int)(string)$route->priority,
                'comments' => (string)$route->comments,
                'state' => $state,
                'error' => $entry['error'],
            ];
        }
        return ['rows' => $rows];
    }

    public function getRouteAction($uuid = null)
    {
        return $this->getBase('route', 'routes.route', $uuid);
    }

    public function addRouteAction()
    {
        $this->normalizePost();
        return $this->addBase('route', 'routes.route');
    }

    public function setRouteAction($uuid)
    {
        $this->normalizePost();
        return $this->setBase('route', 'routes.route', $uuid);
    }

    public function delRouteAction($uuid)
    {
        return $this->delBase('routes.route', $uuid);
    }

    public function toggleRouteAction($uuid, $enabled = null)
    {
        return $this->toggleBase('routes.route', $uuid, $enabled);
    }

    /**
     * zone / blackhole routes carry no gateway; a subnet keeps its normalized form
     */
    private function normalizePost()
    {
        $post = $this->request->getPost('route');
        if (!is_array($post)) {
            return;
        }
        $intf = (string)($post['interface'] ?? '');
        if (str_starts_with($intf, PolicyRoute::ZONE_PREFIX) || $intf === PolicyRoute::BLACKHOLE) {
            $post['gateway_mode'] = 'dynamic';
            $post['gateway'] = '';
        } elseif (($post['gateway_mode'] ?? '') === 'dynamic' ||
            PolicyRoute::tunnelWithoutRemote($intf, ($post['family'] ?? 'inet') === 'inet6' ? 'inet6' : 'inet')) {
            /* tunnel interfaces without remote tunnel IP: no gateway (the editor hides it) */
            $post['gateway_mode'] = 'dynamic';
            $post['gateway'] = '';
        }
        if (($post['dst_type'] ?? 'subnet') === 'subnet') {
            $post['dst_address'] = '';
            $dst = trim((string)($post['destination'] ?? ''));
            if ($dst !== '' && strpos($dst, '/') === false && PolicyRoute::normalize($dst) !== '') {
                $post['destination'] = PolicyRoute::normalize($dst);
            }
        } else {
            $post['destination'] = '';
        }
        $_POST['route'] = $post;
    }

    /**
     * @return array {rows: [{value, label, kind (interface|zone|blackhole), gateway: {name, address} | null, members}]}
     */
    public function interfaceOptionsAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $gws = new Gateways();
        $rows = [];
        $tunnels = PolicyRoute::tunnels();
        foreach (PolicyRoute::interfaces() as $key => $info) {
            $name = $gws->getInterfaceGateway($key, $family, false, 'name');
            $tunnel = $tunnels[$key] ?? null;
            $rows[] = [
                'value' => $key,
                'label' => $info['descr'],
                'device' => $info['device'],
                'kind' => $tunnel !== null ? 'tunnel' : 'interface',
                /* tunnel: the remote tunnel IP (optional next hop), '' = route without gateway */
                'tunnel_remote' => $tunnel !== null ? ($family === 'inet6' ? $tunnel['remote6'] : $tunnel['remote']) : null,
                'networks' => PolicyRoute::interfaceNetworks($key, $family),
                'gateway' => $name === null ? null : [
                    'name' => $name,
                    'address' => (string)$gws->getInterfaceGateway($key, $family, false, 'gateway'),
                ],
            ];
        }
        $members = Sync::zoneMembers();
        $zoneDefault = null;
        $plan = Sync::plan(Sync::resolve($this->getModel(), $gws));
        if (!empty($plan['defaults'][$family][0]['zone'])) {
            $zoneDefault = $plan['defaults'][$family][0]['zone'];
        }
        foreach (PolicyRoute::zones() as $zone => $ifs) {
            $best = null;
            foreach (Sync::memberOrder($members[$zone] ?? [], $family) as $member) {
                $gw = $member['gateways'][$family] ?? null;
                if (!empty($member['enabled']) && $gw !== null) {
                    $best = ['name' => $gw['name'], 'address' => $gw['address'], 'member' => $member['interface']];
                    break;
                }
            }
            $rows[] = [
                'value' => PolicyRoute::ZONE_PREFIX . $zone,
                'label' => $zone,
                'kind' => 'zone',
                'members' => $ifs,
                'gateway' => $best,
                /* zone carrying the default route: the member the kernel default uses now, else the one installed */
                'gateways' => Sync::zoneGateways($members[$zone] ?? [], $family, $zone === $zoneDefault ?
                    (Sync::kernelGateway(PolicyRoute::DEFAULTS[$family], $family) ?? ($best['address'] ?? null)) : ($best['address'] ?? null)),
            ];
        }
        $rows[] = ['value' => PolicyRoute::BLACKHOLE, 'label' => gettext('Blackhole'), 'kind' => 'blackhole', 'gateway' => null];
        return ['rows' => $rows];
    }

    /**
     * @return array {rows: [{value, label, description, family}]} host / network address objects
     */
    public function addressOptionsAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $rows = [];
        $cfg = Config::getInstance()->object();
        if (isset($cfg->OPNsense->Firewall->Alias->aliases->alias)) {
            foreach ($cfg->OPNsense->Firewall->Alias->aliases->alias as $alias) {
                $name = (string)$alias->name;
                $info = PolicyRoute::aliasNetworks($name);
                if ($info === null || (string)$alias->enabled === '0' || str_starts_with($name, '__')) {
                    continue;
                }
                $nets = array_values(array_filter($info['entries'], fn($n) => PolicyRoute::familyOf($n) === $family));
                if (empty($nets)) {
                    continue;
                }
                $rows[] = [
                    'value' => $name,
                    'label' => $name,
                    'description' => implode(', ', array_slice($nets, 0, 4)) . (count($nets) > 4 ? ', ...' : ''),
                    'family' => $family,
                ];
            }
        }
        return ['rows' => $rows];
    }

    public function rollbackStatusAction()
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_route status')), true);
        return is_array($data) ? $data : ['armed' => false];
    }

    public function confirmAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $token = (string)$this->request->getPost('token');
        if (!preg_match('/^[a-f0-9]{32}$/', $token)) {
            return ['status' => 'error', 'message' => 'invalid token'];
        }
        $data = json_decode(trim((string)(new Backend())->configdpRun('policy_route confirm', [$token])), true);
        return is_array($data) ? $data : ['status' => 'error'];
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        return self::applyChanges();
    }
}
