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

namespace OPNsense\Policy\Api;

use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Api\FilterBaseController;
use OPNsense\Firewall\Util;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\ListSupport;
use OPNsense\Policy\FieldTypes\PolicyInterfaceField;
use OPNsense\Policy\Policy;
use OPNsense\Policy\PolicyCompiler;
use OPNsense\Policy\PolicyMatcher;

/**
 * Firewall policies, reuses the network selectors and move action of the firewall rule pages.
 * @package OPNsense\Policy\Api
 */
class PolicyController extends FilterBaseController
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['internetServices', 'inspectionNotes'];

    use ListSupport;
    /* saved changes are applied right away (filter reload incl. aliases, see AutoApply) */
    use AutoApplyTrait;

    protected static $internalModelName = 'policy';
    protected static $internalModelClass = 'OPNsense\Policy\Policy';

    /**
     * set/get only affect general settings
     */
    public function getAction()
    {
        return [self::$internalModelName => ['general' => $this->getModel()->general->getNodes()]];
    }

    public function setAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $mdl = $this->getModel();
            $mdl->general->setNodes($this->request->getPost(self::$internalModelName)['general'] ?? []);
            $result = $this->validate($mdl->general, self::$internalModelName . '.general');
            if (empty($result['result'])) {
                return $this->save(false, true);
            }
        }
        return $result;
    }

    /**
     * Implicit Deny "Edit Policy" view (Form component, id ignored): logging per address family.
     *   get_implicit  {implicit: {implicit_deny_log: IPv4, implicit_deny_log6: IPv6}}
     *   set_implicit  POST implicit[implicit_deny_log|implicit_deny_log6]
     */
    public function getImplicitAction($id = null)
    {
        $general = $this->getModel()->general;
        return ['implicit' => [
            'implicit_deny_log' => (string)$general->implicit_deny_log,
            'implicit_deny_log6' => (string)$general->implicit_deny_log6,
        ]];
    }

    public function setImplicitAction($id = null)
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $mdl = $this->getModel();
            $post = $this->request->getPost('implicit');
            foreach (['implicit_deny_log', 'implicit_deny_log6'] as $field) {
                if (is_array($post) && isset($post[$field])) {
                    $mdl->general->$field = (string)$post[$field] === '1' ? '1' : '0';
                }
            }
            return $this->save(false, true);
        }
        return $result;
    }

    public function searchPolicyAction()
    {
        $result = $this->searchBase('policies.policy', null, 'sequence');
        foreach ($result['rows'] as &$record) {
            foreach (['source', 'destination'] as $field) {
                if (!empty($record[$field])) {
                    $record["alias_meta_{$field}"] = $this->getNetworks($record[$field]);
                }
            }
            /* by key, a reference into "?? []" would only update a temporary copy */
            foreach (array_keys($record['alias_meta_destination'] ?? []) as $idx) {
                $item = &$record['alias_meta_destination'][$idx];
                $item['isFqdn'] = Policy::isFqdn($item['value']);
                unset($item);
            }
            $this->annotateAliasMeta($record, ['source', 'destination']);
            $record['services_meta'] = $this->serviceMeta((string)($record['services'] ?? ''));
            foreach (array_keys(Policy::ISDB_FIELDS) as $field) {
                $names = array_values(array_filter(explode(',', (string)($record[$field] ?? '')), 'strlen'));
                if (!empty($names)) {
                    $record['isdb_meta_' . $field] = $this->internetServiceMeta($names);
                }
            }
        }
        unset($record);
        return $result;
    }

    /** @var object|null|false \OPNsense\PolicyIsdb\Resolver of this request, false without the module */
    private $isdbResolver = null;

    /**
     * @return object|null internet service resolver, null when the module is not installed
     */
    private function isdbResolver()
    {
        if ($this->isdbResolver === null) {
            $this->isdbResolver = Policy::isdbAvailable() ? new \OPNsense\PolicyIsdb\Resolver() : false;
        }
        return $this->isdbResolver ?: null;
    }

    /**
     * List chips / editor details of internet services
     * @param array $names internet services or groups
     * @return array list of ['name', 'kind' (service|custom|group|unknown), 'vendor', 'direction', 'status',
     *               'protocols' (summary), 'v4', 'v6' (ranges)]
     */
    private function internetServiceMeta(array $names): array
    {
        $resolver = $this->isdbResolver();
        $result = [];
        foreach ($names as $name) {
            if ($resolver === null || !$resolver->exists($name)) {
                $result[] = ['name' => $name, 'kind' => 'unknown', 'vendor' => '', 'direction' => '', 'status' => 'unknown',
                    'protocols' => [], 'v4' => 0, 'v6' => 0];
                continue;
            }
            $built = $resolver->services()[$name] ?? [];
            $members = $resolver->isGroup($name) ? $resolver->groups()[$name]['members'] : [$name];
            $counts = ['inet' => 0, 'inet6' => 0];
            foreach ($members as $member) {
                $svc = $resolver->services()[$member] ?? [];
                $counts['inet'] += (int)($svc['v4'] ?? 0);
                $counts['inet6'] += (int)($svc['v6'] ?? 0);
            }
            $def = \OPNsense\PolicyIsdb\Catalog::service($name);
            $result[] = [
                'name' => $name,
                'kind' => $resolver->isGroup($name) ? 'group' : ($def === null ? 'custom' : 'service'),
                'vendor' => $def['vendor'] ?? '',
                'direction' => (string)$resolver->direction($name),
                'status' => $resolver->status($name),
                'protocols' => \OPNsense\PolicyIsdb\Resolver::summary($resolver->resolve($name)),
                'v4' => $counts['inet'],
                'v6' => $counts['inet6'],
                'description' => (string)($def['description'] ?? ($built['description'] ?? '')),
            ];
        }
        return $result;
    }

    /**
     * What internet services match, for the policy editor ("Defined by internet service"): the services with
     * their state and the protocol / port tuples (identical protocol and ports of several tables merged).
     * GET ?names=a,b
     * @return array ['available' => bool, 'services' => internetServiceMeta(), 'tuples' => list of
     *               ['proto', 'ports', 'families', 'origin', 'ports_origin', 'count', 'services']]
     */
    public function internetServicesAction()
    {
        $names = array_values(array_unique(array_filter(
            explode(',', (string)$this->request->get('names')),
            fn($name) => preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/', $name)
        )));
        $resolver = $this->isdbResolver();
        if ($resolver === null) {
            return ['available' => false, 'services' => [], 'tuples' => []];
        }
        $tuples = [];
        foreach ($names as $name) {
            foreach ($resolver->resolve($name) as $tuple) {
                $key = $tuple['proto'] . '|' . $tuple['ports'];
                $item = $tuples[$key] ?? [
                    'proto' => $tuple['proto'], 'ports' => $tuple['ports'], 'families' => [], 'origin' => [],
                    'ports_origin' => [], 'count' => 0, 'services' => [],
                ];
                $item['families'][$tuple['family']] = true;
                $item['origin'][$tuple['origin']] = true;
                if ($tuple['ports_origin'] !== '') {
                    $item['ports_origin'][$tuple['ports_origin']] = true;
                }
                $item['services'][$tuple['service']] = true;
                $item['count'] += (int)$tuple['count'];
                $tuples[$key] = $item;
            }
        }
        $order = ['tcp' => 0, 'udp' => 1, 'icmp' => 2, 'ipv6-icmp' => 3, '' => 4];
        uasort($tuples, fn($a, $b) => [$order[$a['proto']] ?? 5, $a['ports']] <=> [$order[$b['proto']] ?? 5, $b['ports']]);
        return [
            'available' => true,
            'built' => $resolver->built(),
            'services' => $this->internetServiceMeta($names),
            'tuples' => array_values(array_map(function ($item) {
                foreach (['families', 'origin', 'ports_origin', 'services'] as $key) {
                    $item[$key] = array_keys($item[$key]);
                    sort($item[$key]);
                }
                return $item;
            }, $tuples)),
        ];
    }

    public function getPolicyAction($uuid = null)
    {
        $result = $this->getBase('policy', 'policies.policy', $uuid);
        if ($this->request->get('fetchmode') === 'copy' && !empty($result['policy'])) {
            $result['policy']['sequence'] = (int)$result['policy']['sequence'] + 1;
        }
        return $result;
    }

    public function addPolicyAction()
    {
        return $this->addBase('policy', 'policies.policy');
    }

    public function setPolicyAction($uuid)
    {
        return $this->setBase('policy', 'policies.policy', $uuid);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('policies.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policies.policy', $uuid, $enabled);
    }

    public function togglePolicyLogAction($uuid, $log)
    {
        return $this->toggleRuleLogBase($uuid, $log, 'policies.policy');
    }

    public function movePolicyBeforeAction($selected_uuids, $target_uuid)
    {
        return $this->moveRuleBeforeBase($selected_uuids, $target_uuid, 'policies.policy', 'sequence');
    }

    /**
     * move the selected policies behind the last policy (drag and drop to the end of the list)
     */
    public function movePolicyEndAction($selected_uuids)
    {
        return $this->moveToEndBase($selected_uuids, 'policies.policy', 'sequence');
    }

    /**
     * Security profile notes of the loaded ruleset per policy uuid (written by the compiler on every filter
     * reload): proxy_down, ips_pass, ips_block, engine_error, shadowed_web:<uuid>, shadowed_dns:<uuid>,
     * no_target_inet6, nat_exempt_negated.
     * @return array
     */
    public function inspectionNotesAction()
    {
        return ['notes' => \OPNsense\Policy\Inspection::notes()];
    }

    /**
     * pf counters per policy from the policy anchor, aggregated by label (policy uuid).
     * The implicit deny is reported as "implicit_deny".
     * @return array
     */
    public function statsAction()
    {
        $flush = $this->request->isPost() && !empty($this->request->getPost('flush'));
        $all_stats = PolicyCompiler::stats($flush);
        $result = ['status' => 'ok', 'stats' => []];
        foreach ($this->getModel()->policies->policy->iterateItems() as $uuid => $policy) {
            if (isset($all_stats[$uuid])) {
                $result['stats'][$uuid] = $all_stats[$uuid];
            }
        }
        if (isset($all_stats[PolicyCompiler::IMPLICIT_DENY_LABEL])) {
            $result['stats']['implicit_deny'] = $all_stats[PolicyCompiler::IMPLICIT_DENY_LABEL];
        }
        return $result;
    }

    /**
     * Interfaces a packet can arrive on or leave through, as the policy test sees them: every enabled
     * interface (members of interface zones and SD-WAN zones included) and the IPsec dial-up tunnels
     * ("vpn:<tunnel>", enc0 restricted to their client address ranges, as PolicyCompiler uses them).
     * @return array interface key => device
     */
    private function matchDevices(): array
    {
        $devices = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifname => $node) {
            if ($ifname != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                $devices[$ifname] = (string)$node->if;
            }
        }
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            foreach (\OPNsense\PolicyVpn\Dialup::interfaces() as $key => $info) {
                if ($info['enabled'] && (!empty($info['pools']['inet']) || !empty($info['pools']['inet6']))) {
                    $devices[$key] = 'enc0';
                }
            }
        }
        return $devices;
    }

    /**
     * Choices of the policy test: the interfaces of matchDevices() with the zones they belong to.
     * @return array ['interfaces' => list of [value, label, zones => list of zone names]]
     */
    public function matchInterfacesAction()
    {
        $cfg = Config::getInstance()->object();
        $zoneNames = [];
        if (class_exists('OPNsense\\PolicyNet\\Zones')) {
            foreach (\OPNsense\PolicyNet\Zones::all() as $zone) {
                foreach ($zone['members'] as $member) {
                    $zoneNames[$member][] = $zone['name'];
                }
            }
        }
        foreach (PolicyCompiler::sdwanZoneInterfaces() as $key => $members) {
            foreach ($members as $member) {
                $zoneNames[$member][] = substr($key, strlen(PolicyInterfaceField::ZONE_PREFIX));
            }
        }
        $result = [];
        foreach (array_keys($this->matchDevices()) as $key) {
            if (strpos($key, PolicyInterfaceField::VPN_PREFIX) === 0) {
                $label = substr($key, strlen(PolicyInterfaceField::VPN_PREFIX));
            } else {
                $descr = (string)($cfg->interfaces->$key->descr ?? '');
                $label = $descr !== '' ? $descr : strtoupper($key);
            }
            $result[] = ['value' => $key, 'label' => $label, 'zones' => $zoneNames[$key] ?? []];
        }
        return ['interfaces' => $result];
    }

    /**
     * Policy match: which policy a forwarded packet would hit (see PolicyMatcher). Read only.
     * POST match[srcintf, dstintf (empty: route lookup), protocol (tcp|udp|icmp|ipv6-icmp|name|number),
     *            source, source_port, destination (address or hostname), destination_port, icmptype]
     * srcintf / dstintf are interfaces (matchInterfacesAction()), never zones: the zones of the policies are
     * resolved to their members, so a packet on a member matches policies of its zone.
     * @return array
     */
    public function matchPolicyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $input = $this->request->getPost('match');
        $input = is_array($input) ? array_map(fn($v) => is_string($v) ? trim($v) : '', $input) : [];
        $devices = $this->matchDevices();
        $notInterface = function ($value) {
            foreach ([PolicyInterfaceField::ZONE_PREFIX, PolicyInterfaceField::IFZONE_PREFIX] as $prefix) {
                if (strpos($value, $prefix) === 0) {
                    return true;
                }
            }
            return $value === PolicyInterfaceField::ANY;
        };

        $errors = [];
        $srcintf = $input['srcintf'] ?? '';
        if ($notInterface($srcintf)) {
            $errors['match.srcintf'] = gettext('Select the interface the traffic arrives on: zones and "any" are matched through their member interfaces.');
        } elseif (!isset($devices[$srcintf])) {
            $errors['match.srcintf'] = gettext('Select the incoming interface.');
        }
        $source = $input['source'] ?? '';
        if (!Util::isIpAddress($source)) {
            $errors['match.source'] = gettext('Enter an IPv4 or IPv6 address.');
        }
        $family = Util::isIpAddress($source) ? PolicyMatcher::family($source) : null;

        $destination = $input['destination'] ?? '';
        $resolved = null;
        if (!Util::isIpAddress($destination)) {
            if ($destination !== '' && $family !== null && Util::isDomain($destination)) {
                $resolved = $this->resolveHost($destination, $family);
            }
            if ($resolved === null) {
                $unusable = $family === null || $destination === '' || !Util::isDomain($destination);
                $local = !$unusable && class_exists('OPNsense\\PolicyDiag\\Tracer') &&
                    \OPNsense\PolicyDiag\Tracer::localZone($destination) !== null;
                $errors['match.destination'] = $unusable ?
                    gettext('Enter an IPv4 or IPv6 address or a hostname.') : ($local ?
                    \OPNsense\PolicyDiag\Tracer::unresolvedMessage($destination) :
                    sprintf(gettext('%s has no %s address.'), $destination, $family == 'inet' ? 'IPv4' : 'IPv6'));
            } else {
                $destination = $resolved;
            }
        } elseif ($family !== null && PolicyMatcher::family($destination) !== $family) {
            $errors['match.destination'] = gettext('Source and destination must be of the same address family.');
        }

        $protocol = strtolower($input['protocol'] ?? 'tcp');
        $protonum = PolicyMatcher::protocolNumber($protocol);
        if ($protonum === null) {
            $errors['match.protocol'] = gettext('Unknown protocol.');
        } elseif ($family !== null && ($protonum == 1 || $protonum == 58) && ($protonum == 1) !== ($family == 'inet')) {
            $errors['match.protocol'] = $protonum == 1 ?
                gettext('Use ICMPv6 for IPv6 addresses.') : gettext('Use ICMP for IPv4 addresses.');
        }
        $ports = [];
        foreach (['source_port', 'destination_port'] as $field) {
            $value = $input[$field] ?? '';
            $ports[$field] = null;
            if (!in_array($protonum, [6, 17], true) || $value === '') {
                continue;
            } elseif (!ctype_digit($value) || (int)$value < 1 || (int)$value > 65535) {
                $errors['match.' . $field] = gettext('Enter a port between 1 and 65535.');
            } else {
                $ports[$field] = (int)$value;
            }
        }
        $icmptype = null;
        if (in_array($protonum, [1, 58], true)) {
            $icmptype = $input['icmptype'] ?? '';
            $icmptype = preg_match('/^[a-z0-9]{1,16}$/', $icmptype) ? $icmptype : 'echoreq';
        }

        $details = null;
        $matcher = new PolicyMatcher([
            'devices' => $devices,
            'addresses' => function ($device) use (&$details) {
                if ($details === null) {
                    require_once('interfaces.lib.inc');
                    $details = legacy_interfaces_details();
                }
                $result = [];
                foreach (['ipv4', 'ipv6'] as $proto) {
                    foreach ($details[$device][$proto] ?? [] as $addr) {
                        if (!empty($addr['ipaddr'])) {
                            $bits = (int)($addr['subnetbits'] ?? ($proto == 'ipv4' ? 32 : 128));
                            $result[] = [explode('%', $addr['ipaddr'])[0], $bits];
                        }
                    }
                }
                return $result;
            },
            'tableTest' => function ($table, $ip) {
                /* internet service tables: the copy the policy anchor declares first, the database's otherwise */
                $anchors = strpos($table, '__isdb_') === 0 ? [PolicyCompiler::ANCHOR, null] : [null];
                foreach ($anchors as $anchor) {
                    $output = [];
                    $rc = 0;
                    $cmd = sprintf(
                        '/sbin/pfctl %s-t %s -T test %s 2>&1',
                        $anchor !== null ? '-a ' . escapeshellarg($anchor) . ' ' : '',
                        escapeshellarg($table),
                        escapeshellarg($ip)
                    );
                    exec($cmd, $output, $rc);
                    if ($rc == 0) {
                        return true;
                    } elseif (stripos(implode(' ', $output), 'does not exist') === false) {
                        return false;
                    }
                }
                return null;
            },
            'schedule' => function ($name) {
                global $config;
                require_once('config.inc');
                require_once('filter.inc');
                foreach ($config['schedules']['schedule'] ?? [] as $sched) {
                    if (is_array($sched) && ($sched['name'] ?? '') === $name) {
                        return filter_get_time_based_rule_status($sched);
                    }
                }
                /* unknown schedules never activate, like the stock rules */
                return false;
            },
            'fqdnAliases' => Policy::fqdnAliases(),
            'knownNetworks' => Policy::knownNetworks(),
        ]);

        $dstintf = $input['dstintf'] ?? '';
        $dstintf_auto = $dstintf === '';
        if (empty($errors) && $dstintf_auto && !$matcher->isSelf($destination)) {
            $dstintf = $this->routeInterface($destination, $devices);
            if ($dstintf === null) {
                $errors['match.dstintf'] = gettext('No route to the destination, select the outgoing interface.');
            }
        } elseif (!$dstintf_auto && $notInterface($dstintf)) {
            $errors['match.dstintf'] = gettext('Select the interface the traffic leaves through: zones are matched through their member interfaces.');
        } elseif (!$dstintf_auto && !isset($devices[$dstintf])) {
            $errors['match.dstintf'] = gettext('Unknown interface.');
        }
        if (!empty($errors)) {
            return ['status' => 'failed', 'validations' => $errors];
        }

        /* zone keys ("zone:<name>", "sdwan:<name>") as zone names */
        $zoneLabels = fn(array $keys) => array_map(fn($key) => preg_replace('/^(zone|sdwan):/', '', $key), $keys);
        $mdl = $this->getModel();
        $packet = [
            'srcintf' => $srcintf,
            'dstintf' => $dstintf,
            'family' => $family,
            'protocol' => $protocol,
            'protonum' => $protonum,
            'source' => $source,
            'destination' => $destination,
            'source_port' => $ports['source_port'],
            'destination_port' => $ports['destination_port'],
            'icmptype' => $icmptype,
        ];
        $result = [
            'status' => 'ok',
            'engine' => !empty((string)$mdl->general->enabled),
            'packet' => $packet + [
                'dstintf_auto' => $dstintf_auto,
                'resolved' => $resolved,
                'srcintf_zones' => $zoneLabels($matcher->zonesOf($srcintf)),
                'dstintf_zones' => $dstintf !== null ? $zoneLabels($matcher->zonesOf($dstintf)) : [],
            ],
            'local' => $matcher->isSelf($destination),
        ];
        if ($result['local']) {
            /* traffic to the firewall itself is left to the stock rules (see PolicyCompiler) */
            return $result + ['match' => null, 'action' => null, 'trace' => []];
        }
        $loaded = $result['engine'] ? array_values(array_filter(PolicyCompiler::loadedLabels())) : null;
        return $result + $matcher->evaluate($mdl, $packet, $loaded);
    }

    /**
     * @param string $host hostname
     * @param string $family inet / inet6
     * @return string|null first address of the family
     */
    private function resolveHost(string $host, string $family): ?string
    {
        $records = @dns_get_record($host, $family == 'inet' ? DNS_A : DNS_AAAA);
        foreach (is_array($records) ? $records : [] as $record) {
            $address = $record[$family == 'inet' ? 'ip' : 'ipv6'] ?? '';
            if (Util::isIpAddress($address)) {
                return $address;
            }
        }
        return null;
    }

    /**
     * @param string $address destination address
     * @param array $devices interface key => device
     * @return string|null interface key of the route to the address
     */
    private function routeInterface(string $address, array $devices): ?string
    {
        /* client addresses of an IPsec dial-up tunnel leave through that tunnel (enc0) */
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            $family = PolicyMatcher::family($address);
            foreach (\OPNsense\PolicyVpn\Dialup::interfaces() as $key => $info) {
                foreach (isset($devices[$key]) ? $info['pools'][$family] ?? [] : [] as $cidr) {
                    if (Util::isIPInCIDR($address, $cidr)) {
                        return $key;
                    }
                }
            }
        }
        $devices = array_filter($devices, fn($key) => strpos($key, PolicyInterfaceField::VPN_PREFIX) !== 0, ARRAY_FILTER_USE_KEY);
        $output = [];
        exec(sprintf(
            '/sbin/route -n get %s %s 2>/dev/null',
            strpos($address, ':') === false ? '-inet' : '-inet6',
            escapeshellarg($address)
        ), $output);
        foreach ($output as $line) {
            if (preg_match('/^\s*interface:\s*(\S+)/', $line, $m)) {
                $key = array_search($m[1], $devices, true);
                return $key === false ? null : $key;
            }
        }
        return null;
    }

    /**
     * Paste a copy of a policy (context menu "Copy" / "Paste above|below"), placed before $before_uuid
     * or at the end. The copy is disabled, so it never changes the traffic until it has been reviewed.
     * @param string $uuid policy to copy
     * @param string $before_uuid policy to insert before, empty or "end" to append
     * @return array
     */
    public function pastePolicyAction($uuid, $before_uuid = '')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $source = $mdl->getNodeByReference('policies.policy.' . $uuid);
        $before = $before_uuid !== '' && $before_uuid !== 'end' ?
            $mdl->getNodeByReference('policies.policy.' . $before_uuid) : null;
        if ($source === null || ($before_uuid !== '' && $before_uuid !== 'end' && $before === null)) {
            return ['status' => 'error', 'message' => gettext('Policy not found.')];
        }
        $sequences = [];
        foreach ($mdl->policies->policy->iterateItems() as $node) {
            $sequences[] = (int)(string)$node->sequence;
        }
        sort($sequences);
        if ($before === null) {
            $sequence = (empty($sequences) ? 0 : max($sequences)) + 50;
        } else {
            $target = (int)(string)$before->sequence;
            $lower = 0;
            foreach ($sequences as $seq) {
                if ($seq < $target) {
                    $lower = $seq;
                }
            }
            /* free slot below the target, otherwise renumber with moveRuleBeforeBase() afterwards */
            $sequence = $target - $lower > 1 ? intdiv($lower + $target, 2) : null;
        }
        $copy = $mdl->policies->policy->Add();
        foreach ($source->iterateItems() as $key => $field) {
            if ($key != 'sequence') {
                $copy->$key = (string)$field;
            }
        }
        $copy->enabled = '0';
        $suffix = ' ' . gettext('(copy)');
        $copy->name = mb_substr((string)$source->name, 0, 64 - mb_strlen($suffix)) . $suffix;
        $copy->sequence = (string)($sequence ?? (max($sequences) + 50));
        $new_uuid = $copy->getAttribute('uuid');
        $result = $this->validate($copy, 'policy');
        if (!empty($result['result'])) {
            return $result;
        }
        $this->save(false, true);
        if ($before !== null && $sequence === null) {
            $moved = $this->moveRuleBeforeBase($new_uuid, $before_uuid, 'policies.policy', 'sequence');
            return array_merge($moved, ['uuid' => $new_uuid]);
        }
        return ['status' => 'ok', 'result' => 'saved', 'uuid' => $new_uuid];
    }

    /**
     * reload the filter including alias tables, so new FQDN aliases are resolved. Changes are applied on
     * save, this is the "Retry" of a failed auto apply (same ruleset check, see AutoApply).
     */
    public function applyAction()
    {
        if ($this->request->isPost()) {
            $result = AutoApply::filter(true);
            return ['status' => $result['applied'] ? 'ok' : 'failed'] + $result;
        }
        return ['status' => 'error'];
    }

    /**
     * last auto apply result (policies, central SNAT, services), the pages show a failed one
     * @return array
     */
    public function applyStatusAction()
    {
        return AutoApply::status();
    }

    /**
     * keep the managed FQDN host aliases in sync with the policies before persisting
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        $this->syncFqdnAliases();
        return parent::save($validateFullModel, $disable_validation);
    }

    /**
     * Create, update or remove the host aliases backing FQDN destinations. Only serializes to the
     * in-memory config, the caller's save() persists both models in one revision.
     * Aliases still referenced elsewhere are kept, user aliases with the same name are never modified.
     */
    private function syncFqdnAliases()
    {
        $wanted = [];
        foreach ($this->getModel()->fqdnDestinations() as $fqdn) {
            $wanted[Policy::fqdnAliasName($fqdn)] = $fqdn;
        }

        $mdl = new Alias();
        $changed = false;
        $obsolete = [];
        foreach ($mdl->aliases->alias->iterateItems() as $uuid => $alias) {
            $name = (string)$alias->name;
            if (strpos($name, Policy::FQDN_ALIAS_PREFIX) !== 0) {
                continue;
            } elseif (!isset($wanted[$name])) {
                if ((string)$alias->description == Policy::FQDN_ALIAS_DESCRIPTION && empty($mdl->whereUsed($name))) {
                    $obsolete[] = $uuid;
                }
                continue;
            }
            if (
                (string)$alias->description == Policy::FQDN_ALIAS_DESCRIPTION &&
                ((string)$alias->content != $wanted[$name] || empty((string)$alias->enabled))
            ) {
                /* the compiler only uses enabled managed aliases holding exactly this hostname */
                $alias->content = $wanted[$name];
                $alias->enabled = '1';
                $changed = true;
            }
            unset($wanted[$name]);
        }

        foreach ($obsolete as $uuid) {
            $mdl->aliases->alias->del($uuid);
            $changed = true;
        }

        foreach ($wanted as $name => $fqdn) {
            $node = $mdl->aliases->alias->Add();
            $node->setNodes([
                'enabled' => '1',
                'name' => $name,
                'type' => 'host',
                'content' => $fqdn,
                'description' => Policy::FQDN_ALIAS_DESCRIPTION,
            ]);
            $changed = true;
        }

        if ($changed) {
            $mdl->serializeToConfig(false, true);
        }
    }
}
