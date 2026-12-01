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

use OPNsense\Base\UserException;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\ListSupport;
use OPNsense\PolicyRoute\PolicyRoute;
use OPNsense\PolicyRoute\PolicyRoutes;
use OPNsense\Routing\Gateways;

/**
 * Network: Policy Routes (first match, sequence order, before SD-WAN and the routing table). Applied by a filter
 * reload (the routes are compiled into the policy admission, see PolicyRoutes).
 *
 *   search_route?family=inet|inet6     rows with address metadata, counters (matches per route) and the resolved hop
 *   get_route / add_route / set_route / del_route / toggle_route / move_route_before / move_route_end
 *   interface_options?family=          interfaces with their gateway (SD-WAN members included)
 *   list_network_select_options        address picker (inherited)
 *   reconfigure (POST)                 apply again
 */
class PolicyRoutesController extends FilterBaseController
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['interfaceOptions'];

    use AutoApplyTrait;
    use ListSupport;

    protected static $internalModelName = 'policy_route';
    protected static $internalModelClass = 'OPNsense\PolicyRoute\PolicyRoute';

    public function searchRouteAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : ($this->request->get('family') === 'inet' ? 'inet' : null);
        $filter = $family === null ? null : fn($record) => (string)$record->family === $family;
        $result = $this->searchBase('policy_routes.policy_route', null, 'sequence', $filter);
        $counters = PolicyRoutes::counters();
        $loaded = [];
        foreach (PolicyRoutes::loadedAnchors() as $ctx) {
            foreach ($ctx['routes'] ?? [] as $uuid) {
                $loaded[$uuid] = true;
            }
        }
        $labels = $this->interfaceLabels();
        $gws = new Gateways();
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            $this->annotateAliasMeta($record, ['source', 'destination']);
            $c = $counters[PolicyRoutes::ridentifier($record['uuid'])] ?? null;
            $record['hits'] = $c['packets'] ?? 0;
            $record['bytes'] = $c['bytes'] ?? 0;
            $record['states'] = $c['states'] ?? 0;
            /* compiled into at least one admission (a route no policy admits traffic for is never used) */
            $record['active'] = isset($loaded[$record['uuid']]);
            $record['interface_label'] = $labels[$record['interface'] ?? ''] ?? (string)($record['interface'] ?? '');
            $record['gateway_address'] = (string)($record['gateway'] ?? '');
            if (($record['gateway_mode'] ?? '') === 'dynamic' && !empty($record['interface'])) {
                $record['gateway_address'] = (string)$gws->getInterfaceGateway($record['interface'], $record['family'] ?? 'inet', false, 'gateway');
            }
        }
        unset($record);
        return $result;
    }

    public function getRouteAction($uuid = null)
    {
        return $this->setCopySequence($this->getBase('policy_route', 'policy_routes.policy_route', $uuid));
    }

    public function addRouteAction()
    {
        $this->normalizePost();
        $post = $this->request->getPost('policy_route');
        $overlay = [];
        if (!is_array($post) || (int)($post['sequence'] ?? 0) <= 1) {
            $max = 0;
            foreach ($this->getModel()->policy_routes->policy_route->iterateItems() as $route) {
                $max = max($max, (int)(string)$route->sequence);
            }
            $overlay['sequence'] = (string)($max + 1);
        }
        return $this->addBase('policy_route', 'policy_routes.policy_route', $overlay);
    }

    public function setRouteAction($uuid)
    {
        $this->normalizePost();
        return $this->setBase('policy_route', 'policy_routes.policy_route', $uuid);
    }

    public function delRouteAction($uuid)
    {
        return $this->delBase('policy_routes.policy_route', $uuid);
    }

    public function toggleRouteAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policy_routes.policy_route', $uuid, $enabled);
    }

    public function moveRouteBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'policy_routes.policy_route', 'sequence');
    }

    public function moveRouteEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'policy_routes.policy_route', 'sequence');
    }

    /**
     * stop routes carry no next hop; ports only for TCP / UDP / SCTP; internet services replace the destination
     */
    private function normalizePost()
    {
        $post = $this->request->getPost('policy_route');
        if (!is_array($post)) {
            return;
        }
        if (($post['action'] ?? 'forward') === 'stop') {
            $post['interface'] = '';
            $post['gateway'] = '';
            $post['gateway_mode'] = 'specify';
        } elseif (($post['gateway_mode'] ?? '') === 'dynamic') {
            $post['gateway'] = '';
        }
        if (isset($post['protocol']) && !in_array((int)$post['protocol'], [6, 17, 132], true)) {
            $post['src_port_start'] = '0';
            $post['src_port_end'] = '65535';
            $post['dst_port_start'] = '0';
            $post['dst_port_end'] = '65535';
        }
        if (!empty($post['internet_service'])) {
            $post['destination'] = 'any';
            $post['destination_not'] = '0';
        }
        foreach (['tos', 'tos_mask'] as $field) {
            if (isset($post[$field]) && preg_match('/^(0x)?([0-9a-f]{1,2})$/i', trim((string)$post[$field]), $m)) {
                $post[$field] = sprintf('0x%02x', hexdec($m[2]));
            }
        }
        $_POST['policy_route'] = $post;
    }

    /**
     * @return array {rows: [{value, label, device, member_of, gateway: {name, address} | null}]} every enabled
     *               interface, SD-WAN members included (a policy route may force traffic out of one member)
     */
    public function interfaceOptionsAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $gws = new Gateways();
        $rows = [];
        foreach (PolicyRoute::interfaces() as $key => $info) {
            $name = $gws->getInterfaceGateway($key, $family, false, 'name');
            $rows[] = [
                'value' => $key,
                'label' => $info['descr'],
                'device' => $info['device'],
                'member_of' => class_exists('OPNsense\\PolicySdwan\\Exclusivity')
                    ? \OPNsense\PolicySdwan\Exclusivity::memberZone($key) : null,
                'networks' => PolicyRoute::interfaceNetworks($key, $family),
                'gateway' => $name === null ? null : [
                    'name' => $name,
                    'address' => (string)$gws->getInterfaceGateway($key, $family, false, 'gateway'),
                ],
            ];
        }
        return ['rows' => $rows];
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        return \OPNsense\Policy\AutoApply::filter(false);
    }

    protected function autoApplyRun(): array
    {
        return \OPNsense\Policy\AutoApply::filter(false);
    }

    /**
     * @return array interface key => description
     */
    private function interfaceLabels(): array
    {
        $result = [];
        foreach (PolicyRoute::interfaces() as $key => $info) {
            $result[$key] = $info['descr'];
        }
        return $result;
    }

    /**
     * The inherited whole-model setter would bypass the item actions (and the static routes share the model).
     */
    public function setAction()
    {
        throw new UserException(gettext('Not supported, change the items one by one.'), gettext('Policy Routes'));
    }
}
