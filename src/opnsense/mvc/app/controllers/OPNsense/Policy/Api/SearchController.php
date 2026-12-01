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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\ACL;
use OPNsense\Core\Config;
use OPNsense\Policy\AddressNames;

/**
 * Object index for the header search of the slate theme (like the reference firewall: find interfaces, policies,
 * addresses, services ... by name, alias, ID or key field and open their editor).
 *
 * GET /api/policy/search/index
 *
 * Readable by every logged-in GUI user (doAuth below), API key clients need the privilege of
 * models/OPNsense/PolicySearch/ACL/ACL.xml. Each object type is only listed when the user may open
 * the page that edits it and read the API that page uses (stock ACL checks), so the index never shows
 * more than the user could find by browsing. Read only: models are read, nothing is written.
 */
class SearchController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['index'];

    /** longest "info" (key fields) text per object */
    const INFO_MAX = 240;
    /** most objects per type */
    const TYPE_MAX = 2000;

    /** @var ACL|null */
    private $acl = null;
    /** @var array ifkey => "port1 LAN" */
    private $ifNames = null;

    /**
     * A valid GUI session is enough for this endpoint, the index itself is filtered per type.
     * Every failure case (no session, expired session, forced password change) is left to the
     * stock check, which rejects and logs it.
     * @return bool
     */
    public function doAuth()
    {
        if ($this->sessionValid()) {
            $this->setLang();
            return true;
        }
        return parent::doAuth();
    }

    private function sessionValid()
    {
        if (!$this->session->has('Username') || !empty($_SESSION['user_shouldChangePassword'])) {
            return false;
        }
        $cnf = Config::getInstance()->object();
        $timeout = !empty($cnf->system->webgui->session_timeout) ? $cnf->system->webgui->session_timeout * 60 : 14400;
        if ($this->session->has('last_access') && $this->session->get('last_access') < (time() - $timeout)) {
            return false;
        }
        return true;
    }

    /**
     * @return array ['items' => [['type', 'name', 'alias', 'info', 'url', ('seq'), ('off')], ...], 'time' => unix time]
     */
    public function indexAction()
    {
        $items = [];
        $sources = [
            'interfaces' => [['/ui/policy_net/interfaces/edit/lan', '/api/policy_net/interfaces/search_item']],
            'policies' => [['/ui/policy/policy_edit/x', '/api/policy/policy/search_policy']],
            'localIn' => [['/ui/policy/local_in_edit/x', '/api/policy/local_in/search_policy']],
            'centralSnat' => [['/ui/policy/central_snat', '/api/policy/central_snat/search_rule']],
            'addresses' => [['/ui/policy/address', '/api/firewall/alias/search_item']],
            'services' => [['/ui/policy/service', '/api/policy/service/search_service']],
            'ipPools' => [['/ui/policy/ip_pool', '/api/policy/ip_pool/search_pool']],
            'vips' => [['/ui/policy/vip', '/api/policy/vip/search_vip']],
            'devices' => [['/ui/policy_net/devices', '/api/policy_net/devices/search_device']],
            'profiles' => [],
        ];
        foreach ($sources as $method => $needs) {
            foreach ($needs as $urls) {
                foreach ($urls as $url) {
                    if (!$this->may($url)) {
                        continue 3;
                    }
                }
            }
            try {
                foreach ($this->$method() as $item) {
                    $items[] = $item;
                }
            } catch (\Throwable $e) {
                syslog(LOG_WARNING, sprintf('policy search: %s failed: %s', $method, $e->getMessage()));
            }
        }
        return ['items' => $items, 'time' => time()];
    }

    private function may($url)
    {
        $this->acl = $this->acl ?? new ACL();
        return $this->acl->isPageAccessible($this->getUserName(), $url);
    }

    private static function clip($text)
    {
        $text = trim(preg_replace('/\s+/', ' ', (string)$text));
        return function_exists('mb_substr') ? mb_substr($text, 0, self::INFO_MAX) : substr($text, 0, self::INFO_MAX);
    }

    private static function item($type, $name, $alias, array $info, $url, array $extra = [])
    {
        return [
            'type' => $type,
            'name' => (string)$name,
            'alias' => (string)$alias,
            'info' => self::clip(implode(' ', array_filter(array_map('strval', $info), 'strlen'))),
            'url' => $url,
        ] + $extra;
    }

    /**
     * @param string $class model class
     * @param string $path ArrayField path
     * @return \Generator uuid => node, nothing when the model is not installed
     */
    private static function iterate($class, $path)
    {
        if (!class_exists($class)) {
            return;
        }
        $node = (new $class())->getNodeByReference($path);
        if ($node === null || !method_exists($node, 'iterateItems')) {
            return;
        }
        $count = 0;
        foreach ($node->iterateItems() as $uuid => $item) {
            if (++$count > self::TYPE_MAX) {
                break;
            }
            yield $uuid => $item;
        }
    }

    /** "lan,wan" -> "port1 LAN port2 WAN" */
    private function interfaceText($value)
    {
        if ($this->ifNames === null) {
            $this->ifNames = [];
            try {
                if (class_exists('OPNsense\\PolicyNet\\InterfaceInventory')) {
                    foreach ((new \OPNsense\PolicyNet\InterfaceInventory())->names() as $key => $n) {
                        $this->ifNames[$key] = trim(($n['name'] ?? '') . ' ' . ($n['alias'] ?? ''));
                    }
                }
            } catch (\Throwable $e) {
                /* plain identifiers */
            }
        }
        $out = [];
        foreach (array_filter(explode(',', (string)$value)) as $key) {
            $out[] = $this->ifNames[$key] ?? $key;
        }
        return implode(' ', $out);
    }

    /** service and service group uuid => name */
    private function serviceNames()
    {
        static $names = null;
        if ($names === null) {
            $names = [];
            foreach (['services.service', 'groups.group'] as $path) {
                foreach (self::iterate('OPNsense\\Policy\\Service', $path) as $uuid => $node) {
                    $names[$uuid] = (string)$node->name;
                }
            }
        }
        return $names;
    }

    private function serviceText($value)
    {
        $names = $this->serviceNames();
        $out = [];
        foreach (array_filter(explode(',', (string)$value)) as $uuid) {
            $out[] = $names[$uuid] ?? '';
        }
        return implode(' ', $out);
    }

    private function interfaces()
    {
        $items = [];
        $inventory = new \OPNsense\PolicyNet\InterfaceInventory();
        foreach ($inventory->rows() as $row) {
            $id = (string)($row['id'] ?? '');
            if ($id === '' || !preg_match('/^[a-z0-9_.]{1,32}$/i', $id)) {
                continue;
            }
            $assigned = (string)($row['identifier'] ?? '') !== '';
            $items[] = self::item(
                'interface',
                $row['name'] ?? $id,
                $assigned ? ($row['descr'] ?? '') : '',
                [
                    $row['device'] ?? '', $assigned ? $row['identifier'] : '', $row['type'] ?? '',
                    $row['ipv4']['address'] ?? '', $row['ipv6']['address'] ?? '', $row['mac'] ?? '',
                    $assigned ? '' : ($row['descr'] ?? '')
                ],
                '/ui/policy_net/interfaces/edit/' . rawurlencode($id),
                ($row['enabled'] ?? '1') === '1' ? [] : ['off' => 1]
            );
        }
        return $items;
    }

    private function policyRows($class, $type, $url, array $intfFields)
    {
        $items = [];
        foreach (self::iterate($class, 'policies.policy') as $uuid => $node) {
            $info = [(string)$node->description];
            foreach ($intfFields as $field) {
                $info[] = $this->interfaceText((string)$node->$field);
            }
            $info[] = self::addressText((string)$node->source);
            $info[] = self::addressText((string)$node->destination);
            $info[] = $this->serviceText((string)$node->services);
            /* internet services (Internet Service Database) of firewall policies, found by their name */
            foreach (['internet_service_src', 'internet_service_dst'] as $field) {
                if (isset($node->$field)) {
                    $info[] = str_replace(',', ' ', (string)$node->$field);
                }
            }
            $items[] = self::item(
                $type,
                (string)$node->name,
                '',
                $info,
                $url . $uuid,
                ['seq' => (string)$node->sequence] + ((string)$node->enabled === '1' ? [] : ['off' => 1])
            );
        }
        return $items;
    }

    private function policies()
    {
        return $this->policyRows('OPNsense\\Policy\\Policy', 'policy', '/ui/policy/policy_edit/', ['srcintf', 'dstintf']);
    }

    private function localIn()
    {
        return $this->policyRows('OPNsense\\Policy\\LocalIn', 'localin', '/ui/policy/local_in_edit/', ['interface']);
    }

    private function centralSnat()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\Policy\\CentralSnat', 'rules.rule') as $uuid => $node) {
            $items[] = self::item(
                'snat',
                (string)$node->name,
                '',
                [
                    (string)$node->description, $this->interfaceText((string)$node->srcintf),
                    $this->interfaceText((string)$node->dstintf), self::addressText((string)$node->source),
                    self::addressText((string)$node->destination), self::addressText((string)$node->target)
                ],
                '/ui/policy/central_snat#edit=' . $uuid,
                ['seq' => (string)$node->sequence] + ((string)$node->enabled === '1' ? [] : ['off' => 1])
            );
        }
        return $items;
    }

    /** "office_nl,10.0.0.1" -> "office_nl Office-NL Servers 10.0.0.1": alias and display names both searchable */
    private static function addressText($value)
    {
        $parts = [];
        foreach (array_filter(explode(',', (string)$value), 'strlen') as $entry) {
            $parts[] = $entry;
            $display = AddressNames::display($entry);
            if ($display !== $entry) {
                $parts[] = $display;
            }
        }
        return implode(' ', $parts);
    }

    private function addresses()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\Firewall\\Alias', 'aliases.alias') as $uuid => $node) {
            $type = (string)$node->type;
            if ($type === 'port') {
                continue;   /* port aliases are not listed on the Addresses page */
            }
            $isUuid = preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', (string)$uuid);
            /* display name of the Addresses page, the alias name as "alias" when it differs */
            $display = AddressNames::display((string)$node->name);
            $items[] = self::item(
                'address',
                $display,
                $display !== (string)$node->name ? (string)$node->name : '',
                [(string)$node->description, str_replace(["\n", ','], ' ', (string)$node->content)],
                '/ui/policy/address' . ($isUuid ? '#edit=' . $uuid : ''),
                (string)$node->enabled === '0' ? ['off' => 1] : []
            );
        }
        return $items;
    }

    private function services()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\Policy\\Service', 'services.service') as $uuid => $node) {
            $ports = (string)$node->dst_ports;
            if ((string)$node->dynamic !== '') {
                /* built-in ADMIN-* service: found by its current port and as "admin" */
                $ports = implode(' ', array_filter([\OPNsense\Policy\AdminPorts::port((string)$node->dynamic),
                    \OPNsense\Policy\AdminPorts::note((string)$node->dynamic), gettext('built-in')]));
            }
            $items[] = self::item(
                'service',
                (string)$node->name,
                '',
                [(string)$node->description, (string)$node->category, (string)$node->protocol, $ports],
                '/ui/policy/service#edit=' . $uuid
            );
        }
        foreach (self::iterate('OPNsense\\Policy\\Service', 'groups.group') as $uuid => $node) {
            $items[] = self::item(
                'servicegroup',
                (string)$node->name,
                '',
                [(string)$node->description, $this->serviceText((string)$node->members)],
                '/ui/policy/service#edit-group=' . $uuid
            );
        }
        return $items;
    }

    private function ipPools()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\Policy\\IpPool', 'pools.pool') as $uuid => $node) {
            if ((string)$node->type === 'nptv6') {
                $range = (string)$node->internal_prefix . ' -> ' . (string)$node->external_prefix;
            } else {
                $range = (string)$node->startip === (string)$node->endip ? (string)$node->startip :
                    (string)$node->startip . ' - ' . (string)$node->endip;
            }
            $items[] = self::item(
                'ippool',
                (string)$node->name,
                '',
                [$range, (string)$node->type, (string)$node->comments],
                '/ui/policy/ip_pool#edit=' . $uuid
            );
        }
        return $items;
    }

    private function vips()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\Policy\\Vip', 'vips.vip') as $uuid => $node) {
            $items[] = self::item(
                'vip',
                (string)$node->name,
                '',
                [(string)$node->extip . ' -> ' . implode(', ', array_filter([(string)$node->mappedip, (string)$node->mappedip_alt])), (string)$node->extport, (string)$node->comments],
                '/ui/policy/vip#edit=' . $uuid
            );
        }
        return $items;
    }

    private function devices()
    {
        $items = [];
        foreach (self::iterate('OPNsense\\PolicyNet\\Devices', 'devices.device') as $uuid => $node) {
            $items[] = self::item(
                'device',
                (string)$node->name,
                '',
                [
                    (string)$node->description, (string)$node->ipv4, (string)$node->ipv6, (string)$node->mac,
                    (string)$node->dns_name, $this->interfaceText((string)$node->interface)
                ],
                '/ui/policy_net/devices#edit=' . $uuid
            );
        }
        return $items;
    }

    /** security profiles, per type when the user may open that type's page */
    private function profiles()
    {
        $types = [
            ['antivirus', 'OPNsense\\PolicyProxy\\PolicyProxy', 'antiviruses.antivirus', '/ui/policy_proxy/antivirus', '/api/policy_proxy/antivirus/list'],
            ['webfilter', 'OPNsense\\PolicyProxy\\PolicyProxy', 'webfilters.webfilter', '/ui/policy_proxy/webfilter', '/api/policy_proxy/webfilter/list'],
            ['dnsfilter', 'OPNsense\\PolicyDns\\PolicyDns', 'profiles.profile', '/ui/policy_dns/profile', '/api/policy_dns/profiles/list'],
            ['ips', 'OPNsense\\PolicyIps\\PolicyIps', 'profiles.profile', '/ui/policy_ips/ips', '/api/policy_ips/ips/list'],
            ['certinspect', 'OPNsense\\PolicyIps\\PolicyIps', 'certprofiles.profile', '/ui/policy_ips/certificate', '/api/policy_ips/certificate/list'],
            ['ssl', 'OPNsense\\PolicyProxy\\PolicyProxy', 'sslprofiles.ssl', '/ui/policy_proxy/ssl', '/api/policy_proxy/ssl/list'],
        ];
        $items = [];
        foreach ($types as [$type, $class, $path, $page, $api]) {
            if (!$this->may($page) || !$this->may($api)) {
                continue;
            }
            $page = preg_match('#^/ui/([a-z0-9_]+)/([a-z0-9_]+)$#', $page, $m) && is_file(
                dirname(__DIR__, 2) . '/' . str_replace(' ', '', ucwords(str_replace('_', ' ', $m[1]))) . '/' .
                str_replace(' ', '', ucwords(str_replace('_', ' ', $m[2]))) . 'Controller.php'
            ) ? $page : '';
            if ($page === '') {
                continue;   /* engine module without its page */
            }
            try {
                foreach (self::iterate($class, $path) as $uuid => $node) {
                    $items[] = self::item(
                        $type,
                        (string)$node->name,
                        '',
                        [(string)$node->description],
                        $page . '#edit=' . $uuid,
                        isset($node->enabled) && (string)$node->enabled === '0' ? ['off' => 1] : []
                    );
                }
            } catch (\Throwable $e) {
                syslog(LOG_WARNING, sprintf('policy search: %s profiles failed: %s', $type, $e->getMessage()));
            }
        }
        return $items;
    }
}
