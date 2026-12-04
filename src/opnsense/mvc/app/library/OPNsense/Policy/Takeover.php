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

namespace OPNsense\Policy;

use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\DNat;
use OPNsense\Firewall\Filter;
use OPNsense\Firewall\Group;
use OPNsense\Firewall\Util;

/**
 * Install time takeover: convert every enabled stock filter rule (MVC rules incl. floating, legacy
 * //filter/rule, the default LAN allow rules) and the filter rules generated for port forwards into
 * Local-In policies and firewall policies, so the policy engine owns the firewall.
 *
 * Semantics kept:
 *  - stock order: floating, interface groups, interface rules (legacy before MVC on equal priority);
 *    "quick" rules decide on the first match, the others on the last match. Converted to first match:
 *    the quick rules in order, then the non-quick rules in reverse order.
 *  - an inbound rule decides traffic to the firewall (Local-In part, destination restricted to the
 *    firewall's own addresses by the Local-In classification) and forwarded traffic (policy part,
 *    outgoing interface derived from the destination: routing table and interface networks, else any),
 *    a rule whose destination can contain the firewall and other hosts gets both parts.
 *  - outbound rules: forwarded traffic needs an inbound pass AND no outbound block; "out" blocks become
 *    DENY policies (incoming interface any) in front of the converted inbound rules. Outbound passes
 *    are not needed (outbound is passed by default), they and the blocks stay enabled for the traffic the
 *    firewall originates itself, which policies never govern.
 *  - options policies can not express (tags, state options, limits, shapers, TOS, ...) leave the rule
 *    enabled and unconverted ("kept"), it is never silently dropped.
 *  - when the policy engine was already enabled, stock rules had no effect on forwarded traffic (the
 *    implicit deny decided it), so policy parts that no existing policy covers are imported disabled.
 *  - the stock default rules ("Default allow LAN (IPv6) to any rule") are factory defaults, not user
 *    policy: like the internal port of the reference firewall they become administrative access HTTPS / SSH / PING on
 *    their interface (other services to the firewall come from the implicit system services); their
 *    forwarded part is only imported when the policy engine was not deciding forwarded traffic yet and the
 *    configuration is not a factory one (setup not run yet, or no rules but these defaults): a fresh
 *    installation starts with the implicit deny only.
 * Converted originals are disabled (never deleted); the list is stored, restore() enables them again.
 */
class Takeover
{
    const STATE_DIR = '/var/db/ospolicy';
    const STATE_FILE = self::STATE_DIR . '/takeover.json';
    const REPORT_FILE = self::STATE_DIR . '/takeover-report.json';
    /** identity of a converted stock rule; kept in MARKERS_FILE (older runs wrote it into the description) */
    const MARKER = '[takeover:%s]';
    const MARKERS_FILE = self::STATE_DIR . '/takeover-markers.json';
    const PREFIX = 'Imported: ';
    /* stock default rules: replaced by reference firewall style defaults, never shown as Local-In policies */
    const DEFAULT_RULES = ['Default allow LAN to any rule', 'Default allow LAN IPv6 to any rule'];
    /* administrative access of the internal port on a factory default reference firewall */
    const DEFAULT_ADMIN_ACCESS = ['https', 'ssh', 'ping'];
    /* sample addresses for "any" sources (documentation ranges) */
    const SAMPLE_ANY = ['inet' => '198.51.100.10', 'inet6' => '2001:db8::10'];

    /* MVC rule fields that must be empty / zero for a conversion */
    const MVC_UNSUPPORTED_TEXT = ['state-policy', 'divert-to', 'replyto', 'statetimeout', 'udp-first', 'udp-multiple',
        'udp-single', 'max-src-nodes', 'max-src-states', 'max-src-conn', 'max', 'max-src-conn-rate', 'max-src-conn-rates',
        'max-pkt-rate-number', 'max-pkt-rate-seconds', 'overload', 'adaptivestart', 'adaptiveend', 'prio', 'set-prio',
        'set-prio-low', 'tag', 'tagged', 'tcpflags1', 'tcpflags2', 'tos', 'shaper1', 'shaper2'];
    const MVC_UNSUPPORTED_FLAGS = ['interfacenot', 'received-on-not', 'allowopts', 'tcpflags_any', 'disablereplyto'];
    const LEGACY_UNSUPPORTED = ['tag', 'tagged', 'max', 'max-src-nodes', 'max-src-conn', 'max-src-states', 'max-src-conn-rate',
        'max-src-conn-rates', 'statetimeout', 'os', 'dscp', 'allowopts', 'disablereplyto', 'tcpflags1', 'tcpflags2',
        'tcpflags_any', 'set-prio', 'set-prio-low', 'prio', 'overload', 'divert-to', 'reply-to', 'replyto', 'defaultqueue',
        'ackqueue', 'dnpipe', 'pdnpipe', 'state-policy', 'adaptivestart', 'adaptiveend'];
    const ICMP6_NAMES = ['1' => 'unreach', '2' => 'toobig', '3' => 'timex', '4' => 'paramprob', '128' => 'echoreq',
        '129' => 'echorep', '133' => 'routersol', '134' => 'routeradv', '135' => 'neighbrsol', '136' => 'neighbradv'];
    const ICMP_TYPES = ['echoreq', 'echorep', 'unreach', 'timex', 'paramprob', 'redir', 'routeradv', 'routersol', 'timereq',
        'timerep', 'toobig', 'neighbrsol', 'neighbradv'];

    /** @var array interface key => device (enabled, assigned, but lo0) */
    private $devices = [];
    /** @var array interface key => list of [address, bits] */
    private $ifaddrs = [];
    /** @var LocalInMatcher */
    private $matcher;
    /** @var array alias name => type */
    private $aliasTypes = [];
    /** @var array service key => [uuid, name] */
    private $serviceIndex = [];
    /** @var array dynamic kind => service ref of the built-in ADMIN-* services */
    private $adminServices = [];
    /** @var array planned new services, key => spec */
    private $newServices = [];
    /** @var array route cache */
    private $routes = [];
    /** @var array table cache */
    private $tables = [];
    /** @var bool */
    private $engineWasEnabled = false;

    public function __construct()
    {
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if ($ifkey != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                $this->devices[$ifkey] = (string)$node->if;
            }
        }
        require_once('interfaces.lib.inc');
        $details = legacy_interfaces_details();
        foreach ($this->devices as $ifkey => $device) {
            $this->ifaddrs[$ifkey] = [];
            foreach (['ipv4', 'ipv6'] as $proto) {
                foreach ($details[$device][$proto] ?? [] as $addr) {
                    if (!empty($addr['ipaddr'])) {
                        $this->ifaddrs[$ifkey][] = [explode('%', $addr['ipaddr'])[0], (int)($addr['subnetbits'] ?? 0)];
                    }
                }
            }
        }
        $this->matcher = LocalInMatcher::live($this->devices);
        foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
            $this->aliasTypes[(string)$alias->name] = (string)$alias->type;
        }
        foreach ((new Service())->services->service->iterateItems() as $uuid => $node) {
            if ((string)$node->dynamic !== '') {
                /* ADMIN-HTTPS / ADMIN-HTTP / ADMIN-SSH: used for the management ports (adminRefs()), never by key */
                $this->adminServices[(string)$node->dynamic] = ['key' => 'dynamic|' . (string)$node->dynamic,
                    'name' => (string)$node->name, 'uuid' => $uuid];
                continue;
            }
            $key = self::serviceKey((string)$node->protocol, (string)$node->dst_ports, (string)$node->src_ports,
                (string)$node->icmptype, (string)$node->ipproto);
            /* prefer the predefined names (shortest) */
            if (!isset($this->serviceIndex[$key]) || strlen((string)$node->name) < strlen($this->serviceIndex[$key][1])) {
                $this->serviceIndex[$key] = [$uuid, (string)$node->name];
            }
        }
        $this->engineWasEnabled = !empty((string)(new Policy())->general->enabled);
    }

    /**
     * A previous run was restored (package upgrade = deinstall + install): judge the stock rules by the
     * engine state before that run, not by the restore, which turned the engine off.
     * @param bool $enabled the engine was deciding forwarded traffic
     */
    public function setEngineWasEnabled(bool $enabled): void
    {
        $this->engineWasEnabled = $enabled;
    }

    /* ---------------------------------------------------------------- helpers */

    private static function serviceKey($protocol, $dst, $src, $icmptype, $ipproto): string
    {
        $full = ['1-65535', '1:65535', '0-65535'];
        $dst = in_array($dst, $full, true) ? '' : $dst;
        $src = in_array($src, $full, true) ? '' : $src;
        return implode('|', [$protocol, $dst, $src, $icmptype, $ipproto]);
    }

    /**
     * @param string $ip address
     * @return bool address of the firewall
     */
    private function isFirewallAddress(string $ip): bool
    {
        foreach ($this->ifaddrs as $addresses) {
            foreach ($addresses as [$address]) {
                if (@inet_pton($address) === @inet_pton($ip)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param string $table alias name
     * @return array|null loaded table entries, null when the table does not exist
     */
    private function tableEntries(string $table): ?array
    {
        if (!array_key_exists($table, $this->tables)) {
            $output = [];
            exec(sprintf('/sbin/pfctl -t %s -T show 2>/dev/null', escapeshellarg($table)), $output, $rc);
            $this->tables[$table] = $rc == 0 ? array_values(array_filter(array_map('trim', $output), 'strlen')) : null;
        }
        return $this->tables[$table];
    }

    /**
     * @param string $address address
     * @return string|null interface key of the route
     */
    private function route(string $address): ?string
    {
        if (!array_key_exists($address, $this->routes)) {
            $this->routes[$address] = null;
            $output = [];
            exec(sprintf('/sbin/route -n get %s %s 2>/dev/null', strpos($address, ':') === false ? '-inet' : '-inet6',
                escapeshellarg($address)), $output);
            foreach ($output as $line) {
                if (preg_match('/^\s*interface:\s*(\S+)/', $line, $m)) {
                    $key = array_search($m[1], $this->devices, true);
                    $this->routes[$address] = $key === false ? null : $key;
                }
            }
        }
        return $this->routes[$address];
    }

    /**
     * @param string $cidr network
     * @return array [first address, family]
     */
    private static function networkBase(string $cidr): array
    {
        [$net, $bits] = explode('/', $cidr) + [1 => null];
        $bin = inet_pton($net);
        $len = strlen($bin) * 8;
        $bits = $bits === null ? $len : (int)$bits;
        $mask = str_repeat("\xff", intdiv($bits, 8)) . ($bits % 8 ? chr((0xff << (8 - $bits % 8)) & 0xff) : '');
        $mask = str_pad($mask, strlen($bin), "\x00");
        return [inet_ntop($bin & $mask), strlen($bin) == 4 ? 'inet' : 'inet6'];
    }

    /**
     * @param string $cidr network
     * @param int $offset host offset
     * @return string address inside the network
     */
    private static function hostIn(string $cidr, int $offset = 1): string
    {
        [$base] = self::networkBase($cidr);
        if (strpos($cidr, '/') === false) {
            return $base;
        }
        $bin = inet_pton($base);
        $bytes = array_values(unpack('C*', $bin));
        for ($i = count($bytes) - 1, $carry = $offset; $i >= 0 && $carry > 0; $i--) {
            $sum = $bytes[$i] + $carry;
            $bytes[$i] = $sum & 0xff;
            $carry = $sum >> 8;
        }
        return inet_ntop(pack('C*', ...$bytes));
    }

    /**
     * @param string $a network
     * @param string $b network
     * @return bool the networks overlap
     */
    private static function overlaps(string $a, string $b): bool
    {
        [$base_a] = self::networkBase($a);
        [$base_b] = self::networkBase($b);
        if (strpos($base_a, ':') !== strpos($base_b, ':') && (strpos($base_a, ':') === false || strpos($base_b, ':') === false)) {
            return false;
        }
        return Util::isIPInCIDR($base_a, strpos($b, '/') ? $b : $b . (strpos($b, ':') ? '/128' : '/32')) ||
            Util::isIPInCIDR($base_b, strpos($a, '/') ? $a : $a . (strpos($a, ':') ? '/128' : '/32'));
    }

    /**
     * Classify one destination entry: can it contain the firewall, and where do the other hosts route to.
     * @param string $entry configured entry
     * @return array ['self' => bool|null (null: unknown), 'other' => bool, 'intf' => list|null (null: any)]
     */
    private function classify(string $entry, int $depth = 0): array
    {
        if ($entry == 'any') {
            return ['self' => true, 'other' => true, 'intf' => null];
        } elseif ($entry == '(self)' || preg_match('/^(wan|lan|opt[0-9]+)ip$/', $entry)) {
            return ['self' => true, 'other' => false, 'intf' => []];
        } elseif (isset($this->devices[$entry])) {
            return ['self' => true, 'other' => true, 'intf' => [$entry]];
        } elseif (Util::isIpAddress($entry)) {
            if ($this->isFirewallAddress($entry)) {
                return ['self' => true, 'other' => false, 'intf' => []];
            }
            $route = $this->route($entry);
            return ['self' => false, 'other' => true, 'intf' => $route === null ? null : [$route]];
        } elseif (Util::isSubnet($entry)) {
            $self = false;
            $intf = [];
            foreach ($this->ifaddrs as $ifkey => $addresses) {
                foreach ($addresses as [$address, $bits]) {
                    if (Util::isIPInCIDR($address, $entry)) {
                        $self = true;
                    }
                    if (strpos($address, 'fe80:') !== 0 && $bits > 0 && self::overlaps($entry, "{$address}/{$bits}")) {
                        $intf[$ifkey] = $ifkey;
                    }
                }
            }
            [$base] = self::networkBase($entry);
            $route = $this->route($base);
            if ($route === null && empty($intf)) {
                return ['self' => $self, 'other' => true, 'intf' => null];
            }
            if ($route !== null) {
                $intf[$route] = $route;
            }
            return ['self' => $self, 'other' => true, 'intf' => array_values($intf)];
        } elseif (isset($this->aliasTypes[$entry])) {
            $entries = $depth < 3 && in_array($this->aliasTypes[$entry], ['host', 'network'], true) ? $this->tableEntries($entry) : null;
            if ($entries === null || count($entries) == 0 || count($entries) > 256) {
                return ['self' => null, 'other' => true, 'intf' => null];
            }
            $result = ['self' => false, 'other' => false, 'intf' => []];
            foreach ($entries as $item) {
                $item = ltrim($item, '!');
                if (!Util::isIpAddress($item) && !Util::isSubnet($item)) {
                    return ['self' => null, 'other' => true, 'intf' => null];
                }
                $sub = $this->classify($item, $depth + 1);
                $result['self'] = $result['self'] || $sub['self'];
                $result['other'] = $result['other'] || $sub['other'];
                $result['intf'] = $result['intf'] === null || $sub['intf'] === null ? null :
                    array_values(array_unique(array_merge($result['intf'], $sub['intf'])));
            }
            return $result;
        }
        return ['self' => null, 'other' => true, 'intf' => null];
    }

    /**
     * @param string $value port field (number, range a-b / a:b, service name or port alias)
     * @param string $proto tcp / udp
     * @return string|null|false Service port notation ("" for any), false when not representable
     */
    private function ports(string $value, string $proto)
    {
        $value = trim($value);
        if ($value === '' || $value == 'any') {
            return '';
        }
        $parts = [];
        foreach (preg_split('/[\s,]+/', $value) as $token) {
            if (preg_match('/^(\d{1,5})(?:[-:](\d{1,5}))?$/', $token, $m)) {
                $parts[] = isset($m[2]) && $m[2] !== $m[1] ? "{$m[1]}-{$m[2]}" : $m[1];
            } elseif (($this->aliasTypes[$token] ?? '') == 'port') {
                $alias = (new Alias())->getByName($token);
                $content = $alias !== null ? preg_split('/[\s,]+/', trim((string)$alias->content)) : [];
                foreach ($content as $item) {
                    if (!preg_match('/^(\d{1,5})(?:[-:](\d{1,5}))?$/', $item, $m)) {
                        return false; /* nested alias or name */
                    }
                    $parts[] = isset($m[2]) && $m[2] !== $m[1] ? "{$m[1]}-{$m[2]}" : $m[1];
                }
            } elseif (($port = @getservbyname($token, $proto == 'udp' ? 'udp' : 'tcp')) !== false) {
                $parts[] = (string)$port;
            } else {
                return false;
            }
        }
        $parts = array_values(array_unique($parts));
        return Service::parsePorts(implode(',', $parts)) === null ? false : implode(',', $parts);
    }

    /**
     * Services of a rule.
     * @param array $rule IR rule
     * @return array|false list of service specs ([] = ALL), false when not representable
     */
    private function serviceSpecs(array $rule)
    {
        $proto = strtolower($rule['protocol']);
        if ($proto === '' || $proto == 'any') {
            return [];
        }
        if (in_array($proto, ['tcp', 'udp', 'tcp/udp'], true)) {
            $dst = $this->ports($rule['destination_port'], $proto);
            $src = $this->ports($rule['source_port'], $proto);
            if ($dst === false || $src === false) {
                return false;
            }
            return [['protocol' => ['tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP'][$proto], 'dst' => $dst,
                'src' => $src, 'icmptype' => '', 'ipproto' => '']];
        }
        if ($rule['source_port'] !== '' || $rule['destination_port'] !== '') {
            return false;
        }
        if ($proto == 'icmp' || $proto == 'ipv6-icmp' || $proto == 'icmp6') {
            $v6 = $proto != 'icmp';
            $types = $rule['icmptype'];
            if (empty($types)) {
                return [['protocol' => $v6 ? 'ICMPv6' : 'ICMP', 'dst' => '', 'src' => '', 'icmptype' => '', 'ipproto' => '']];
            }
            $result = [];
            foreach ($types as $type) {
                $type = $v6 ? (self::ICMP6_NAMES[$type] ?? $type) : $type;
                if (!in_array($type, self::ICMP_TYPES, true)) {
                    return false;
                }
                $result[] = ['protocol' => $v6 ? 'ICMPv6' : 'ICMP', 'dst' => '', 'src' => '', 'icmptype' => $type, 'ipproto' => ''];
            }
            return $result;
        }
        $number = ctype_digit($proto) ? (int)$proto : @getprotobyname($proto);
        if ($number === false || $number < 1 || $number > 255) {
            return false;
        }
        return [['protocol' => 'IP', 'dst' => '', 'src' => '', 'icmptype' => '', 'ipproto' => (string)$number, 'name' => $proto]];
    }

    /**
     * @param array $spec service spec
     * @return array ['key', 'name', 'uuid' (existing) or null]
     */
    private function serviceRef(array $spec): array
    {
        $key = self::serviceKey($spec['protocol'], $spec['dst'], $spec['src'], $spec['icmptype'], $spec['ipproto']);
        if (isset($this->serviceIndex[$key])) {
            return ['key' => $key, 'name' => $this->serviceIndex[$key][1], 'uuid' => $this->serviceIndex[$key][0]];
        }
        if (!isset($this->newServices[$key])) {
            $proto = ['TCP' => 'tcp', 'UDP' => 'udp', 'TCP/UDP' => 'tcpudp', 'ICMP' => 'icmp', 'ICMPv6' => 'icmp6', 'IP' => 'ip'][$spec['protocol']];
            $detail = $spec['protocol'] == 'IP' ? ($spec['name'] ?? $spec['ipproto']) :
                ($spec['icmptype'] !== '' ? $spec['icmptype'] : ($spec['dst'] !== '' ? str_replace(',', '_', $spec['dst']) : 'all'));
            if ($spec['src'] !== '') {
                $detail .= '-src' . str_replace(',', '_', $spec['src']);
            }
            $name = preg_replace('/[^A-Za-z0-9_.\-]/', '_', "imported-{$proto}-{$detail}");
            if (strlen($name) > 32) {
                $name = substr($name, 0, 25) . '-' . substr(md5($key), 0, 6);
            }
            $this->newServices[$key] = $spec + ['name' => $name, 'key' => $key];
        }
        return ['key' => $key, 'name' => $this->newServices[$key]['name'], 'uuid' => null];
    }

    /**
     * Service refs of a rule to the firewall: TCP ports of the web GUI / SSH (and port 80 while the HTTP
     * redirect is enabled) become the dynamic services ADMIN-HTTPS / ADMIN-SSH / ADMIN-HTTP, which follow a
     * later port change; the other ports keep a static service.
     * @param array $specs service specs
     * @return array service refs
     */
    private function adminRefs(array $specs): array
    {
        $ports = AdminPorts::current();
        $by_port = [];
        foreach (['admin_https', 'admin_ssh', 'admin_http'] as $kind) {
            $port = AdminPorts::port($kind, $ports);
            if ($port !== null && isset($this->adminServices[$kind]) && !isset($by_port[$port])) {
                $by_port[$port] = $this->adminServices[$kind];
            }
        }
        $refs = [];
        foreach ($specs as $spec) {
            if (empty($by_port) || $spec['protocol'] != 'TCP' || $spec['src'] !== '' || $spec['dst'] === '') {
                $refs[] = $this->serviceRef($spec);
                continue;
            }
            $rest = [];
            foreach (explode(',', $spec['dst']) as $token) {
                if (isset($by_port[$token])) {
                    $refs[$by_port[$token]['key']] = $by_port[$token];
                } else {
                    $rest[] = $token;
                }
            }
            if (!empty($rest)) {
                $refs[] = $this->serviceRef(['dst' => implode(',', $rest)] + $spec);
            }
        }
        return array_values($refs);
    }

    /* ---------------------------------------------------------------- collect stock rules */

    /**
     * @return array IR rules in stock evaluation order (enabled only)
     */
    public function stockRules(): array
    {
        $rules = [];
        $groups = [];
        foreach ((new Group())->ifgroupentry->iterateItems() as $node) {
            $groups[(string)$node->ifname] = [
                'members' => array_values(array_filter(explode(',', (string)$node->members))),
                'sequence' => !empty((string)$node->sequence) ? (int)(string)$node->sequence : 0,
            ];
        }
        $cfg = Config::getInstance()->object();
        $index = 0;
        foreach ($cfg->filter->rule ?? [] as $node) {
            $idx = $index++;
            if (isset($node->disabled) && (string)$node->disabled !== '0') {
                continue;
            }
            $rules[] = $this->legacyRule($node, $idx, $groups);
        }
        foreach ((new Filter())->rules->rule->sortedBy(['sequence']) as $node) {
            if (empty((string)$node->enabled)) {
                continue;
            }
            $rules[] = $this->mvcRule($node, $groups);
        }
        foreach ((new DNat())->rule->sortedBy(['sequence']) as $node) {
            if (!$node->disabled->isEmpty()) {
                continue;
            }
            $rules[] = $this->dnatRule($node);
        }
        foreach ($rules as $i => &$rule) {
            $rule['order'] = $i;
        }
        unset($rule);
        usort($rules, fn($a, $b) => [$a['prio'], $a['origin_order'], $a['order']] <=> [$b['prio'], $b['origin_order'], $b['order']]);
        return $rules;
    }

    /**
     * @param array $interfaces configured interfaces
     * @param array $groups interface groups
     * @param array $unsupported reasons (appended)
     * @return array interface keys ([] = all)
     */
    private function interfaces(array $interfaces, array $groups, array &$unsupported): array
    {
        $result = [];
        foreach ($interfaces as $ifkey) {
            if (isset($this->devices[$ifkey])) {
                $result[] = $ifkey;
            } elseif (isset($groups[$ifkey])) {
                foreach ($groups[$ifkey]['members'] as $member) {
                    if (isset($this->devices[$member])) {
                        $result[] = $member;
                    }
                }
            } else {
                $unsupported[] = sprintf('interface %s is not an assigned, enabled interface', $ifkey);
            }
        }
        return array_values(array_unique($result));
    }

    private function prio(array $interfaces, bool $floating, array $groups): int
    {
        if ($floating || count($interfaces) != 1) {
            return 200000;
        } elseif (isset($groups[$interfaces[0]])) {
            return 300000 + $groups[$interfaces[0]]['sequence'];
        }
        return 400000;
    }

    private function mvcRule($node, array $groups): array
    {
        $unsupported = [];
        foreach (self::MVC_UNSUPPORTED_TEXT as $field) {
            if (isset($node->$field) && trim((string)$node->$field) !== '') {
                $unsupported[] = "option {$field}";
            }
        }
        foreach (self::MVC_UNSUPPORTED_FLAGS as $field) {
            if (isset($node->$field) && !empty((string)$node->$field)) {
                $unsupported[] = "option {$field}";
            }
        }
        if (!in_array((string)$node->statetype, ['keep', ''], true)) {
            $unsupported[] = 'state type ' . (string)$node->statetype;
        }
        $direction = (string)$node->direction ?: 'in';
        $received = $node->{'received-on'}->getValues();
        if (!empty($received)) {
            $unsupported[] = 'option received-on';
        }
        $configured = $node->interface->getValues();
        $icmp = strtolower((string)$node->protocol) == 'icmp' ? (string)$node->icmptype : (string)$node->icmp6type;
        return [
            'id' => $node->getAttribute('uuid'),
            'origin' => 'mvc',
            'origin_order' => 1,
            'prio' => $node->getPriority(),
            'description' => (string)$node->description,
            'interfaces' => $this->interfaces($configured, $groups, $unsupported),
            'all_interfaces' => empty($configured),
            'direction' => $direction,
            'quick' => !empty((string)$node->quick),
            'action' => (string)$node->action,
            'family' => (string)$node->ipprotocol ?: 'inet',
            'protocol' => strtolower((string)$node->protocol ?: 'any'),
            'source' => array_values(array_filter(explode(',', (string)$node->source_net))) ?: ['any'],
            'source_not' => !empty((string)$node->source_not),
            'source_port' => (string)$node->source_port,
            'destination' => array_values(array_filter(explode(',', (string)$node->destination_net))) ?: ['any'],
            'destination_not' => !empty((string)$node->destination_not),
            'destination_port' => (string)$node->destination_port,
            'icmptype' => array_values(array_filter(explode(',', $icmp), 'strlen')),
            'log' => !empty((string)$node->log),
            'sched' => (string)$node->sched,
            'gateway' => (string)$node->gateway,
            'unsupported' => $unsupported,
        ];
    }

    /**
     * @param \SimpleXMLElement $node legacy address node (source / destination)
     * @return array [entries, not, port]
     */
    private static function legacyAddress($node): array
    {
        if ($node === null) {
            return [['any'], false, ''];
        }
        $entry = 'any';
        if (isset($node->network)) {
            $entry = (string)$node->network;
        } elseif (isset($node->address)) {
            $entry = (string)$node->address;
        }
        return [$entry === '' ? ['any'] : [$entry], isset($node->not), (string)($node->port ?? '')];
    }

    private function legacyRule($node, int $idx, array $groups): array
    {
        $unsupported = [];
        foreach (self::LEGACY_UNSUPPORTED as $field) {
            if (isset($node->$field) && trim((string)$node->$field) !== '' && (string)$node->$field !== '0') {
                $unsupported[] = "option {$field}";
            } elseif (isset($node->$field) && in_array($field, ['allowopts', 'disablereplyto', 'tcpflags_any'], true)) {
                $unsupported[] = "option {$field}";
            }
        }
        if (isset($node->statetype) && !in_array((string)$node->statetype, ['', 'keep', 'keep state'], true)) {
            $unsupported[] = 'state type ' . (string)$node->statetype;
        }
        $floating = isset($node->floating);
        $configured = array_values(array_filter(explode(',', (string)$node->interface)));
        [$src, $src_not, $src_port] = self::legacyAddress($node->source ?? null);
        [$dst, $dst_not, $dst_port] = self::legacyAddress($node->destination ?? null);
        $array = json_decode(json_encode($node), true);
        unset($array['disabled']);
        return [
            'id' => 'legacy:' . $idx,
            'origin' => 'legacy',
            'origin_order' => 0,
            'index' => $idx,
            'hash' => Util::calcRuleHash($array),
            'prio' => $this->prio($configured, $floating, $groups),
            'description' => (string)$node->descr,
            'interfaces' => $this->interfaces($configured, $groups, $unsupported),
            'all_interfaces' => empty($configured),
            'direction' => $floating ? ((string)$node->direction ?: 'any') : 'in',
            'quick' => $floating ? isset($node->quick) : true,
            'action' => (string)$node->type ?: 'pass',
            'family' => (string)$node->ipprotocol ?: 'inet',
            'protocol' => strtolower((string)$node->protocol ?: 'any'),
            'source' => $src,
            'source_not' => $src_not,
            'source_port' => $src_port,
            'destination' => $dst,
            'destination_not' => $dst_not,
            'destination_port' => $dst_port,
            'icmptype' => array_values(array_filter(explode(',', (string)($node->icmptype ?? '')), 'strlen')),
            'log' => isset($node->log),
            'sched' => (string)($node->sched ?? ''),
            'gateway' => (string)($node->gateway ?? ''),
            'unsupported' => $unsupported,
        ];
    }

    /**
     * Port forwards: "pass" = filter rule generated by the system (filter_core_rules_system(), priority
     * 500000), "pass" = rdr pass (no filter rule), "" = manual (no rule).
     */
    private function dnatRule($node): array
    {
        $mode = (string)$node->pass;
        $unsupported = [];
        $target = (string)$node->target;
        $dst_port = (string)$node->{'local-port'};
        if ($dst_port === '') {
            $dst_port = (string)$node->destination->port;
        }
        return [
            'id' => 'dnat:' . $node->getAttribute('uuid'),
            'uuid' => $node->getAttribute('uuid'),
            'origin' => 'dnat',
            'origin_order' => 2,
            'dnat_mode' => $mode,
            'prio' => 500000,
            'description' => (string)$node->descr,
            'interfaces' => $this->interfaces($node->interface->getValues(), [], $unsupported),
            'all_interfaces' => false,
            'direction' => 'in',
            'quick' => true,
            'action' => 'pass',
            'family' => (string)$node->ipprotocol ?: 'inet',
            'protocol' => strtolower((string)$node->protocol ?: 'any'),
            'source' => array_values(array_filter(explode(',', (string)$node->source->network))) ?: ['any'],
            'source_not' => !empty((string)$node->source->not),
            'source_port' => (string)$node->source->port,
            'destination' => $target !== '' ? [$target] : (array_values(array_filter(explode(',', (string)$node->destination->network))) ?: ['any']),
            'destination_not' => false,
            'destination_port' => $dst_port,
            'icmptype' => [],
            'log' => !empty((string)$node->log),
            'sched' => '',
            'gateway' => '',
            'unsupported' => $unsupported,
        ];
    }

    /* ---------------------------------------------------------------- analysis */

    /**
     * @param array $rule IR rule
     * @return bool one of the stock default allow rules (unchanged: in, pass, any protocol, own net to any)
     */
    private function isDefaultRule(array $rule): bool
    {
        return in_array($rule['origin'], ['mvc', 'legacy'], true) &&
            in_array(trim($rule['description']), self::DEFAULT_RULES, true) &&
            $rule['direction'] == 'in' && $rule['action'] == 'pass' && $rule['protocol'] == 'any' &&
            count($rule['interfaces']) == 1 && $rule['source'] == [$rule['interfaces'][0]] && !$rule['source_not'] &&
            $rule['destination'] == ['any'] && !$rule['destination_not'];
    }

    /**
     * @param array $a interface keys or null (any)
     * @return array|null
     */
    private function normIntf(?array $a): ?array
    {
        if ($a === null) {
            return null;
        }
        $a = array_values(array_unique($a));
        sort($a);
        $all = array_keys($this->devices);
        sort($all);
        return $a == $all ? null : $a;
    }

    /**
     * Plan the conversion (no changes).
     * @return array plan with 'items', 'policies', 'localin', 'services', 'disable', 'dnat'
     */
    public function analyse(): array
    {
        $rules = $this->stockRules();
        $items = [];
        $in_quick = [];
        $in_last = [];
        $out_quick = [];
        $out_last = [];
        $out_pass_seen = false;
        $existing_markers = $this->existingMarkers();

        foreach ($rules as $rule) {
            $item = [
                'id' => $rule['id'],
                'origin' => $rule['origin'],
                'description' => $rule['description'],
                'summary' => $this->summary($rule),
                'result' => 'converted',
                'targets' => [],
                'flags' => [],
                'reason' => '',
            ];
            if ($rule['origin'] == 'dnat' && $rule['dnat_mode'] != 'rule') {
                $item['result'] = 'skipped';
                $item['reason'] = $rule['dnat_mode'] == 'pass' ?
                    'port forward with "pass" (rdr pass): it has no filter rule to convert' :
                    'port forward without filter rule';
                $specs = $this->serviceSpecs($rule);
                if ($specs !== false && !empty($rule['interfaces'])) {
                    $rule['services'] = array_map(fn($spec) => $this->serviceRef($spec), $specs);
                    $rule['service_specs'] = $specs;
                    $rule['item'] = count($items);
                    $class = $this->classify($rule['destination'][0]);
                    $cover = $this->coveredBy(
                        $this->policyPart($rule, $rule['interfaces'], $this->normIntf($class['intf']), $rule['destination'], false),
                        $this->existingPolicies(new Policy(), 'policy')
                    );
                    if ($cover !== null) {
                        $item['reason'] .= sprintf('; its forwarded traffic is allowed by policy "%s"', $cover['name']);
                        $item['targets'][] = ['type' => 'policy', 'name' => $cover['name'], 'uuid' => $cover['uuid'],
                            'existing' => true, 'enabled' => true];
                    } else {
                        $item['flags'][] = 'no policy allows the forwarded traffic of this port forward: add a policy ' .
                            'from its interface to the target';
                    }
                    /* services referenced only for this check are not created */
                    foreach ($rule['services'] as $ref) {
                        if ($ref['uuid'] === null) {
                            unset($this->newServices[$ref['key']]);
                        }
                    }
                }
                $items[] = $item;
                continue;
            }
            $services = empty($rule['unsupported']) ? $this->serviceSpecs($rule) : false;
            if ($services === false && empty($rule['unsupported'])) {
                $rule['unsupported'][] = sprintf('protocol / ports (%s %s) not representable as service objects',
                    $rule['protocol'], trim($rule['source_port'] . ' ' . $rule['destination_port']));
            }
            if (!empty($rule['unsupported'])) {
                $item['result'] = 'kept';
                $item['reason'] = implode(', ', $rule['unsupported']);
                $items[] = $item;
                continue;
            }
            if ($rule['action'] == 'reject') {
                $item['flags'][] = 'reject converted to DENY (dropped silently instead of a TCP reset / ICMP unreachable)';
            }
            if (!$rule['quick']) {
                $item['flags'][] = 'non-quick (last match) rule, reordered for first match';
            }
            if (!empty($rule['gateway']) && $rule['action'] != 'pass') {
                $item['flags'][] = 'gateway of a block rule ignored';
            }
            $rule['services'] = array_map(fn($spec) => $this->serviceRef($spec), $services);
            $rule['service_specs'] = $services;
            $rule['item'] = count($items);
            $item['marker'] = sprintf(self::MARKER, $rule['id']);
            $item['already_imported'] = $existing_markers[$item['marker']] ?? [];
            $items[] = $item;

            if (in_array($rule['direction'], ['in', 'any'], true)) {
                if ($rule['quick']) {
                    $in_quick[] = $rule;
                } else {
                    $in_last[] = $rule;
                }
            }
            if (in_array($rule['direction'], ['out', 'any'], true)) {
                if ($rule['action'] == 'pass') {
                    $out_pass_seen = true;
                    if ($rule['direction'] == 'out') {
                        $items[$rule['item']]['result'] = 'kept';
                        $items[$rule['item']]['reason'] = 'outbound pass: outbound traffic is passed by default, the ' .
                            'inbound policies decide forwarded traffic; kept for traffic the firewall originates';
                    }
                } else {
                    $rule['shadow_flag'] = $out_pass_seen;
                    if ($rule['quick']) {
                        $out_quick[] = $rule;
                    } else {
                        $out_last[] = $rule;
                    }
                    $items[$rule['item']]['keep_enabled'] = true;
                    $items[$rule['item']]['flags'][] = 'outbound block: also applies to traffic the firewall ' .
                        'originates, the original stays enabled for that';
                }
            }
        }

        /* a factory configuration (first boot before the setup, or no rules but the stock defaults) gets no
           forwarding policies from the stock default rules: only the implicit deny, like the reference firewall */
        $factory = isset(Config::getInstance()->object()->trigger_initial_wizard);
        if (!$factory) {
            $factory = true;
            foreach ($rules as $rule) {
                if (!$this->isDefaultRule($rule)) {
                    $factory = false;
                    break;
                }
            }
        }

        $in_order = array_merge($in_quick, array_reverse($in_last));
        $out_order = array_merge($out_quick, array_reverse($out_last));

        $policies = [];
        $localin = [];
        $admin = [];
        $denies = [];
        foreach ($out_order as $rule) {
            $intf = $rule['all_interfaces'] ? null : $rule['interfaces'];
            $policy = $this->policyPart($rule, ['any'], $this->normIntf($intf), $rule['destination'], $rule['destination_not']);
            if (!empty($rule['shadow_flag'])) {
                $items[$rule['item']]['flags'][] = 'an earlier outbound pass may have exempted some traffic, the ' .
                    'DENY policy is stricter (deny wins)';
            }
            $policies[] = $policy;
        }
        foreach ($in_order as $rule) {
            $srcintf = $rule['all_interfaces'] ? ['any'] : $rule['interfaces'];
            if (empty($srcintf)) {
                $items[$rule['item']]['result'] = 'kept';
                $items[$rule['item']]['reason'] = 'none of its interfaces is assigned and enabled';
                continue;
            }
            $self = false;
            $forward = [];
            $dstintf = [];
            foreach ($rule['destination'] as $entry) {
                $class = $this->classify($entry);
                if ($rule['destination_not'] || $class['self'] !== false) {
                    $self = true;
                }
                if ($rule['destination_not'] || $class['other']) {
                    $forward[] = $entry;
                    $dstintf = $dstintf === null || $class['intf'] === null || $rule['destination_not'] ? null :
                        array_merge($dstintf, $class['intf']);
                }
            }
            if (!empty($rule['gateway']) && $rule['action'] == 'pass' && $dstintf !== null) {
                $dstintf = null;
                $items[$rule['item']]['flags'][] = 'policy based routing: outgoing interface any';
            }
            $default = $this->isDefaultRule($rule);
            if ($default) {
                $ifkey = $rule['interfaces'][0];
                $fields = $rule['family'] == 'inet' ? ['admin_access'] : ($rule['family'] == 'inet6' ? ['admin_access6'] :
                    ['admin_access', 'admin_access6']);
                foreach ($fields as $field) {
                    $admin[$ifkey][$field] = array_values(array_unique(array_merge($admin[$ifkey][$field] ?? [], self::DEFAULT_ADMIN_ACCESS)));
                }
                $items[$rule['item']]['targets'][] = ['type' => 'admin_access', 'enabled' => true, 'name' => sprintf(
                    '%s administrative access %s (%s)',
                    strtoupper($ifkey),
                    strtoupper(implode(', ', self::DEFAULT_ADMIN_ACCESS)),
                    ['inet' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4 + IPv6'][$rule['family']] ?? $rule['family']
                )];
                $items[$rule['item']]['flags'][] = 'legacy default rule: no Local-In policy, the interface gets the ' .
                    'factory default administrative access instead; DHCP, neighbour discovery, DNS and NTP come from ' .
                    'the implicit system services';
                if ($this->engineWasEnabled) {
                    $items[$rule['item']]['flags'][] = 'forwarded part not imported: the policy engine already ' .
                        'decided forwarded traffic, this rule had no effect on it';
                    continue;
                }
                if ($factory) {
                    $items[$rule['item']]['flags'][] = 'forwarded part not imported: factory configuration, ' .
                        'forwarded traffic starts with the implicit deny';
                    continue;
                }
            } elseif ($self && $rule['origin'] != 'dnat') {
                $part = $this->localPart($rule, $srcintf);
                $localin[] = $part;
                if ($rule['action'] == 'pass') {
                    $this->adminFromRule($rule, $part, $srcintf, $admin, $denies, $items);
                }
            }
            if (!empty($forward)) {
                $policies[] = $this->policyPart($rule, $srcintf, $this->normIntf($dstintf), $forward, $rule['destination_not']);
            }
        }

        /* "deny others" of the management services opened by converted rules, after all imported accepts */
        $localin = array_merge($localin, $denies);

        /* duplicates / shadowing against existing (enabled, unscheduled) policies, then placement */
        $existing = $this->existingPolicies(new Policy(), 'policy');
        $existing_local = $this->existingPolicies(new LocalIn(), 'localin');
        $result_policies = [];
        foreach ($policies as $policy) {
            $cover = $this->coveredBy($policy, $existing);
            $item = &$items[$policy['item']];
            if ($cover !== null && $cover['uuid'] === ($item['already_imported']['policy'] ?? null)) {
                $item['targets'][] = ['type' => 'policy', 'name' => $cover['name'], 'uuid' => $cover['uuid'],
                    'existing' => true, 'enabled' => true];
                unset($item);
                continue;
            }
            if ($cover !== null) {
                $item['targets'][] = ['type' => 'policy', 'name' => $cover['name'], 'uuid' => $cover['uuid'],
                    'existing' => true, 'enabled' => true];
                $item['flags'][] = $cover['action'] == $policy['action'] ?
                    sprintf('forwarded part already covered by policy "%s", not duplicated', $cover['name']) :
                    sprintf('forwarded part shadowed by policy "%s" (%s), not imported', $cover['name'], strtoupper($cover['action']));
                unset($item);
                continue;
            }
            if (!empty($item['already_imported']['policy'])) {
                $item['targets'][] = ['type' => 'policy', 'name' => $policy['name'], 'uuid' => $item['already_imported']['policy'],
                    'existing' => true, 'enabled' => true];
                unset($item);
                continue;
            }
            if ($this->engineWasEnabled && $policy['action'] == 'accept') {
                $policy['enabled'] = '0';
                $item['flags'][] = 'the policy engine already decided forwarded traffic (this rule had no effect on it): ' .
                    'imported DISABLED for review';
            }
            $item['targets'][] = ['type' => 'policy', 'name' => $policy['name'], 'enabled' => $policy['enabled'] == '1'];
            unset($item);
            $result_policies[] = $policy;
        }
        $result_local = [];
        foreach ($localin as $policy) {
            $cover = $this->coveredBy($policy, $existing_local);
            $item = &$items[$policy['item']];
            if ($cover !== null || !empty($item['already_imported']['localin'])) {
                $item['targets'][] = ['type' => 'local_in', 'name' => $cover['name'] ?? $policy['name'],
                    'uuid' => $cover['uuid'] ?? $item['already_imported']['localin'], 'existing' => true, 'enabled' => true];
                if ($cover !== null && $cover['uuid'] !== ($item['already_imported']['localin'] ?? null)) {
                    $item['flags'][] = sprintf('Local-In part already covered by "%s"', $cover['name']);
                }
                unset($item);
                continue;
            }
            $item['targets'][] = ['type' => 'local_in', 'name' => $policy['name'], 'enabled' => true];
            if (in_array('any', $policy['source_entries'], true) && empty($policy['services'])) {
                $item['flags'][] = 'broad Local-In policy (any source, all services): consider narrowing it to ' .
                    'administrative access and the services needed';
            }
            unset($item);
            $result_local[] = $policy;
        }

        $disable = ['mvc' => [], 'legacy' => [], 'dnat' => []];
        foreach ($items as &$item) {
            if ($item['result'] != 'converted') {
                continue;
            }
            if (empty($item['targets'])) {
                $item['result'] = 'duplicate';
            }
            if (!empty($item['keep_enabled'])) {
                continue;
            }
            [$origin] = explode(':', $item['id']);
            if ($origin == 'legacy') {
                foreach ($rules as $rule) {
                    if ($rule['id'] == $item['id']) {
                        $disable['legacy'][] = ['index' => $rule['index'], 'hash' => $rule['hash'], 'description' => $rule['description']];
                    }
                }
            } elseif ($origin == 'dnat') {
                $disable['dnat'][] = ['uuid' => substr($item['id'], 5), 'pass' => 'rule'];
            } else {
                $disable['mvc'][] = $item['id'];
            }
        }
        unset($item);

        $summary = ['converted' => 0, 'kept' => 0, 'duplicate' => 0, 'skipped' => 0, 'flagged' => 0, 'admin_access' => count($admin),
            'local_in' => count($result_local), 'firewall' => count($result_policies), 'services' => count($this->newServices)];
        foreach ($items as $item) {
            $summary[$item['result']] = ($summary[$item['result']] ?? 0) + 1;
            $summary['flagged'] += empty($item['flags']) ? 0 : 1;
        }
        return [
            'engine_was_enabled' => $this->engineWasEnabled,
            'items' => $items,
            'policies' => $result_policies,
            'localin' => $result_local,
            'services' => array_values($this->newServices),
            'disable' => $disable,
            'admin_access' => $admin,
            'summary' => $summary,
        ];
    }

    private function summary(array $rule): string
    {
        $intf = $rule['all_interfaces'] ? 'any' : implode(',', $rule['interfaces']);
        return sprintf('%s %s%s on %s %s proto %s from %s%s%s to %s%s%s', $rule['action'], $rule['direction'],
            $rule['quick'] ? ' quick' : '', $intf, $rule['family'], $rule['protocol'],
            $rule['source_not'] ? '!' : '', implode(',', $rule['source']), $rule['source_port'] !== '' ? ' port ' . $rule['source_port'] : '',
            $rule['destination_not'] ? '!' : '', implode(',', $rule['destination']),
            $rule['destination_port'] !== '' ? ' port ' . $rule['destination_port'] : '');
    }

    private function names(array $rule): array
    {
        $descr = trim(preg_replace('/[,\r\n]+/', ' ', $rule['description']));
        $name = self::PREFIX . ($descr !== '' ? $descr : ($rule['origin'] == 'dnat' ? 'port forward ' : 'rule ') . substr(preg_replace('/^[a-z]+:/', '', $rule['id']), 0, 8));
        /* the description stays the rule's own (empty when it had none), the marker is kept in MARKERS_FILE */
        return [mb_substr($name, 0, 64), mb_substr($descr, 0, 255)];
    }

    private function policyPart(array $rule, array $srcintf, ?array $dstintf, array $destination, bool $not): array
    {
        [$name, $description] = $this->names($rule);
        return [
            'item' => $rule['item'],
            'enabled' => '1',
            'name' => $name,
            'srcintf' => $srcintf,
            'dstintf' => $dstintf === null ? ['any'] : $dstintf,
            'ipprotocol' => $rule['family'],
            'source_entries' => $rule['source'],
            'source_not' => $rule['source_not'],
            'destination_entries' => $destination,
            'destination_not' => $not,
            'services' => $rule['services'],
            'service_specs' => $rule['service_specs'],
            'action' => $rule['action'] == 'pass' ? 'accept' : 'deny',
            'gateway' => $rule['action'] == 'pass' ? $rule['gateway'] : '',
            'log' => $rule['log'] ? '1' : '0',
            'schedule' => $rule['sched'],
            'description' => $description,
        ];
    }

    /**
     * Management services (administrative access items) a pass rule to the firewall covers, per family field.
     * @param array $rule IR rule (service_specs, family)
     * @return array ['admin_access' => [https, http, ssh, ping], 'admin_access6' => [..]], empty fields left out
     */
    private function adminServices(array $rule): array
    {
        $ports = ManagementListen::settings()['ports'];
        $entries = empty($rule['service_specs']) ? [['protocol' => 'any', 'to_port' => null, 'from_port' => null, 'icmptype' => null]] : [];
        $map = ['TCP' => 'tcp', 'UDP' => 'udp', 'TCP/UDP' => 'tcp/udp', 'ICMP' => 'icmp', 'ICMPv6' => 'ipv6-icmp'];
        foreach ($rule['service_specs'] as $spec) {
            if (($spec['src'] ?? '') !== '' || !isset($map[$spec['protocol']])) {
                continue; /* source port bound or other protocols: no management service */
            }
            foreach ($spec['dst'] !== '' ? explode(',', $spec['dst']) : [null] as $dst) {
                $entries[] = ['protocol' => $map[$spec['protocol']], 'to_port' => $dst === null ? null : str_replace('-', ':', $dst),
                    'from_port' => null, 'icmptype' => $spec['icmptype'] !== '' ? $spec['icmptype'] : null];
            }
        }
        $fields = ['inet' => ['admin_access' => 'inet'], 'inet6' => ['admin_access6' => 'inet6']][$rule['family']] ??
            ['admin_access' => 'inet', 'admin_access6' => 'inet6'];
        $result = [];
        foreach ($fields as $field => $family) {
            $tcp = fn($port) => LocalInMatcher::servicesMatch($entries, ['family' => $family, 'protonum' => 6,
                'destination_port' => (int)$port, 'source_port' => null, 'icmptype' => null]);
            $list = [];
            if ($tcp($ports['https'])) {
                $list[] = 'https';
                if ($ports['https'] !== '80' && $tcp(80)) {
                    $list[] = 'http'; /* the redirect requires HTTPS */
                }
            }
            if ($tcp($ports['ssh'])) {
                $list[] = 'ssh';
            }
            if (LocalInMatcher::servicesMatch($entries, ['family' => $family, 'protonum' => $family == 'inet' ? 1 : 58,
                'destination_port' => null, 'source_port' => null, 'icmptype' => 'echoreq'])) {
                $list[] = 'ping';
            }
            if (!empty($list)) {
                $result[$field] = $list;
            }
        }
        return $result;
    }

    /**
     * A pass rule to the firewall in the terms of the reference firewall: Local-In policies never open a service, so the
     * management services it covers become administrative access of its interfaces, its Local-In ACCEPT
     * exempts its sources, and (when its sources are limited) a DENY for everybody else keeps the access as
     * narrow as the stock rule had it.
     * @param array $rule IR rule
     * @param array $part its Local-In ACCEPT (localPart())
     * @param array $interfaces its interfaces (or ['any'])
     * @param array $admin administrative access to set, [ifkey => [field => items]] (merged)
     * @param array $denies Local-In DENY parts (appended)
     * @param array $items report items
     */
    private function adminFromRule(array $rule, array $part, array $interfaces, array &$admin, array &$denies, array &$items): void
    {
        $opened = $this->adminServices($rule);
        if (empty($opened)) {
            return;
        }
        $ifkeys = in_array('any', $interfaces, true) ? array_keys($this->devices) :
            array_values(array_filter($interfaces, fn($ifkey) => isset($this->devices[$ifkey])));
        foreach ($ifkeys as $ifkey) {
            foreach ($opened as $field => $list) {
                $admin[$ifkey][$field] = array_values(array_unique(array_merge($admin[$ifkey][$field] ?? [], $list)));
            }
        }
        $items[$rule['item']]['targets'][] = ['type' => 'admin_access', 'enabled' => true, 'name' => sprintf(
            '%s administrative access %s',
            strtoupper(implode(', ', $ifkeys)),
            implode('; ', array_map(fn($field, $list) => ($field == 'admin_access' ? 'IPv4 ' : 'IPv6 ') .
                strtoupper(implode(', ', $list)), array_keys($opened), $opened))
        )];
        $limited = $rule['source_not'] || !in_array('any', $part['source_entries'], true);
        if (!$limited) {
            return;
        }
        $ports = ManagementListen::settings()['ports'];
        $specs = [];
        foreach ($opened as $field => $list) {
            foreach ($list as $service) {
                if ($service == 'ping') {
                    $proto = $field == 'admin_access' ? 'ICMP' : 'ICMPv6';
                    $specs["{$proto}-ping"] = ['protocol' => $proto, 'dst' => '', 'src' => '', 'icmptype' => 'echoreq', 'ipproto' => ''];
                } else {
                    $port = ['https' => $ports['https'], 'http' => '80', 'ssh' => $ports['ssh']][$service];
                    $specs["tcp-{$port}"] = ['protocol' => 'TCP', 'dst' => $port, 'src' => '', 'icmptype' => '', 'ipproto' => ''];
                }
            }
        }
        $deny = $part;
        $deny['name'] = mb_substr($part['name'], 0, 50) . ' (deny others)';
        $deny['source_entries'] = ['any'];
        $deny['source_not'] = false;
        $deny['services'] = $this->adminRefs(array_values($specs));
        $deny['service_specs'] = array_values($specs);
        $deny['action'] = 'deny';
        $deny['log'] = '1';
        $deny['description'] = 'Administrative access only from the sources of the converted rule (policy above)';
        $items[$rule['item']]['flags'][] = 'pass rule to the firewall: its management services became administrative ' .
            'access, a Local-In ACCEPT exempts its sources and a DENY blocks the other sources (Local-In policies ' .
            'only restrict)';
        $denies[] = $deny;
    }

    private function localPart(array $rule, array $interfaces): array
    {
        [$name, $description] = $this->names($rule);
        $source = $rule['source'];
        if ($rule['family'] != 'inet' && !$rule['source_not']) {
            /* stock rules add the link-local network to interface networks for IPv6 */
            foreach ($rule['source'] as $entry) {
                if (isset($this->devices[$entry]) && !in_array('fe80::/10', $source, true)) {
                    $source[] = 'fe80::/10';
                }
            }
        }
        $destination = $rule['destination'];
        if (!$rule['destination_not'] && (in_array('any', $destination, true) || in_array('(self)', $destination, true))) {
            $destination = ['(self)'];
        }
        return [
            'item' => $rule['item'],
            'enabled' => '1',
            'name' => $name,
            'interface' => $interfaces,
            'ipprotocol' => $rule['family'],
            'source_entries' => $source,
            'source_not' => $rule['source_not'],
            'destination_entries' => $destination,
            'destination_not' => $rule['destination_not'],
            /* to the firewall: the GUI / SSH ports as ADMIN-HTTPS / ADMIN-SSH, they follow a port change */
            'services' => !empty($rule['service_specs']) ? $this->adminRefs($rule['service_specs']) : $rule['services'],
            'service_specs' => $rule['service_specs'],
            'action' => $rule['action'] == 'pass' ? 'accept' : 'deny',
            'log' => $rule['log'] ? '1' : '0',
            'schedule' => $rule['sched'],
            'description' => $description,
        ];
    }

    /**
     * @return array marker => ['policy' => uuid, 'localin' => uuid] of objects imported by earlier runs
     */
    private function existingMarkers(): array
    {
        $result = [];
        $registry = self::markers();
        foreach (['policy' => new Policy(), 'localin' => new LocalIn()] as $type => $mdl) {
            $present = [];
            foreach ($mdl->policies->policy->iterateItems() as $uuid => $node) {
                $present[$uuid] = true;
                /* runs before the marker registry wrote the marker into the description */
                if (preg_match('/\[takeover:[^\]]+\]/', (string)$node->description, $m)) {
                    $result[$m[0]][$type] = $uuid;
                }
            }
            foreach ($registry as $marker => $uuids) {
                $uuid = $uuids[$type] ?? null;
                if (is_string($uuid) && isset($present[$uuid]) && !isset($result[$marker][$type])) {
                    $result[$marker][$type] = $uuid;
                }
            }
        }
        return $result;
    }

    /**
     * @return array marker => ['policy' => uuid, 'localin' => uuid] recorded by earlier runs (objects may be gone)
     */
    public static function markers(): array
    {
        $data = is_file(self::MARKERS_FILE) ? json_decode((string)file_get_contents(self::MARKERS_FILE), true) : null;
        return is_array($data) ? $data : [];
    }

    /**
     * Record the objects created for converted rules, so a later run finds them without a marker in their description.
     * @param array $entries marker => ['policy' => uuid, 'localin' => uuid]
     */
    public static function recordMarkers(array $entries): void
    {
        if (empty($entries)) {
            return;
        }
        $data = self::markers();
        foreach ($entries as $marker => $uuids) {
            $data[$marker] = array_merge($data[$marker] ?? [], $uuids);
        }
        @mkdir(self::STATE_DIR, 0750, true);
        file_put_contents(self::MARKERS_FILE . '.tmp', json_encode($data, JSON_PRETTY_PRINT));
        chmod(self::MARKERS_FILE . '.tmp', 0600);
        rename(self::MARKERS_FILE . '.tmp', self::MARKERS_FILE);
    }

    private function existingPolicies($mdl, string $type): array
    {
        $result = [];
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $node) {
            if (empty((string)$node->enabled) || !$node->schedule->isEmpty()) {
                continue;
            }
            $sep = fn($v) => array_values(array_filter(explode(',', (string)$v), 'strlen'));
            $result[] = [
                'uuid' => $node->getAttribute('uuid'),
                'name' => (string)$node->name,
                'action' => (string)$node->action,
                'srcintf' => $type == 'policy' ? $node->srcintf->getValues() : $node->interface->getValues(),
                'dstintf' => $type == 'policy' ? $node->dstintf->getValues() : ['any'],
                'ipprotocol' => isset($node->ipprotocol) ? (string)$node->ipprotocol : 'inet46',
                'source' => $type == 'policy' ? $node->source->getValues() : $sep($node->source),
                'source_not' => !empty((string)$node->source_not),
                'destination' => $sep($node->destination),
                'destination_not' => !empty((string)$node->destination_not),
                'services' => $node->services->getValues(),
            ];
        }
        return $result;
    }

    /**
     * @return array|null first existing policy that matches everything the planned one matches
     */
    private function coveredBy(array $planned, array $existing): ?array
    {
        $expand = fn($list) => in_array('any', $list, true) ? array_keys($this->devices) : $list;
        $src_p = $expand($planned['srcintf'] ?? $planned['interface']);
        $dst_p = $expand($planned['dstintf'] ?? ['any']);
        foreach ($existing as $policy) {
            if (array_diff($src_p, $expand($policy['srcintf'])) || array_diff($dst_p, $expand($policy['dstintf']))) {
                continue;
            }
            if ($policy['ipprotocol'] != 'inet46' && $policy['ipprotocol'] != $planned['ipprotocol']) {
                continue;
            }
            $addr_ok = function ($have, $have_not, $want, $want_not) {
                $have = array_values(array_diff($have, ['(self)'])) ?: ['any'];
                if ($have == ['any'] && !$have_not) {
                    return true;
                }
                sort($have);
                sort($want);
                return $have == $want && $have_not == $want_not;
            };
            if (
                !$addr_ok($policy['source'], $policy['source_not'], $planned['source_entries'], $planned['source_not']) ||
                !$addr_ok($policy['destination'], $policy['destination_not'],
                    array_values(array_diff($planned['destination_entries'], ['(self)'])) ?: ['any'], $planned['destination_not'])
            ) {
                continue;
            }
            $all = ServiceResolver::expand($policy['services']);
            $wanted = array_filter(array_column($planned['services'], 'uuid'));
            $is_all = count($all) == 1 && $all[0]['protocol'] == 'any';
            if (!$is_all && (empty($planned['services']) || count($wanted) != count($planned['services']) ||
                array_diff($wanted, $policy['services']))) {
                continue;
            }
            return $policy;
        }
        return null;
    }

    /* ---------------------------------------------------------------- management paths */

    /**
     * Management paths to verify: LAN net -> LAN address, the sources of every stock pass rule to the
     * firewall (alias entries sampled) -> interface address, on the GUI and SSH ports, IPv4 and IPv6.
     * @param array $rules IR rules
     * @param array $env Local-In environment (ports)
     * @return array list of packets
     */
    public function managementPaths(array $rules, array $env): array
    {
        $ports = array_values(array_unique([(int)($env['ports']['https'] ?? 443), (int)($env['ports']['ssh'] ?? 22)]));
        $paths = [];
        $add = function ($ifkey, $source) use (&$paths, $ports) {
            $family = strpos($source, ':') === false ? 'inet' : 'inet6';
            foreach ($this->ifaddrs[$ifkey] ?? [] as [$address]) {
                if (strpos($address, 'fe80:') === 0 || (strpos($address, ':') === false) !== ($family == 'inet')) {
                    continue;
                }
                foreach ($ports as $port) {
                    $paths["{$ifkey}|{$source}|{$address}|{$port}"] = [
                        'interface' => $ifkey, 'family' => $family, 'protonum' => 6, 'source' => $source,
                        'destination' => $address, 'source_port' => 40000, 'destination_port' => $port, 'icmptype' => null,
                    ];
                }
                break;
            }
        };
        foreach ($this->ifaddrs as $ifkey => $addresses) {
            foreach ($addresses as [$address, $bits]) {
                if ($bits > 0 && strpos($address, 'fe80:') !== 0 && $bits < (strpos($address, ':') ? 127 : 31)) {
                    $host = self::hostIn("{$address}/{$bits}", 2);
                    $host = $host == $address ? self::hostIn("{$address}/{$bits}", 3) : $host;
                    if (($this->devices[$ifkey] ?? '') && ($ifkey == 'lan' || strpos($ifkey, 'opt') === 0)) {
                        $add($ifkey, $host);
                    }
                }
            }
        }
        foreach ($rules as $rule) {
            if ($rule['action'] != 'pass' || !in_array($rule['direction'], ['in', 'any'], true) || $rule['origin'] == 'dnat') {
                continue;
            }
            $to_self = false;
            foreach ($rule['destination'] as $entry) {
                $to_self = $to_self || $this->classify($entry)['self'] !== false;
            }
            if (!$to_self) {
                continue;
            }
            $samples = [];
            foreach ($rule['source'] as $entry) {
                if ($entry == 'any') {
                    $samples = array_merge($samples, array_values(self::SAMPLE_ANY));
                } elseif (Util::isIpAddress($entry) || Util::isSubnet($entry)) {
                    $samples[] = self::hostIn($entry, 1);
                } elseif (isset($this->aliasTypes[$entry])) {
                    foreach (array_slice($this->tableEntries($entry) ?? [], 0, 8) as $item) {
                        if (Util::isIpAddress($item) || Util::isSubnet($item)) {
                            $samples[] = self::hostIn($item, 1);
                        }
                    }
                }
            }
            foreach ($rule['all_interfaces'] ? array_keys($this->devices) : $rule['interfaces'] as $ifkey) {
                foreach ($samples as $sample) {
                    $add($ifkey, $sample);
                }
            }
        }
        return array_values($paths);
    }

    /**
     * Evaluate stock rules for a packet to the firewall (anti-lockout, then the inbound rules with
     * quick / last match semantics, default deny).
     * @param array $rules IR rules (only these are considered)
     * @param array $packet packet
     * @param array $antilockout [ifkey => ports]
     * @return array [action, rule id]
     */
    public function evaluateStock(array $rules, array $packet, array $antilockout): array
    {
        if (in_array((string)$packet['destination_port'], array_map('strval', $antilockout[$packet['interface']] ?? []), true)) {
            return ['accept', 'antilockout'];
        }
        $last = ['deny', 'default deny'];
        foreach ($rules as $rule) {
            if ($rule['origin'] == 'dnat' || !in_array($rule['direction'], ['in', 'any'], true)) {
                continue;
            }
            if (!$rule['all_interfaces'] && !in_array($packet['interface'], $rule['interfaces'], true)) {
                continue;
            }
            if ($rule['family'] != 'inet46' && $rule['family'] != $packet['family']) {
                continue;
            }
            $deny = $rule['action'] != 'pass';
            if (!$this->matcher->addressMatches($rule['source'], $rule['source_not'], $deny, $packet['source']) ||
                !$this->matcher->addressMatches($rule['destination'], $rule['destination_not'], $deny, $packet['destination'])) {
                continue;
            }
            $specs = $this->serviceSpecs($rule);
            if ($specs === false) {
                /* not representable: assume it matches (conservative for both directions of the check) */
                $specs = [];
            }
            $services = [];
            foreach ($specs as $spec) {
                foreach (explode(',', $spec['dst'] !== '' ? $spec['dst'] : '') as $port) {
                    $services[] = [
                        'protocol' => ['TCP' => 'tcp', 'UDP' => 'udp', 'TCP/UDP' => 'tcp/udp', 'ICMP' => 'icmp',
                            'ICMPv6' => 'ipv6-icmp', 'IP' => $spec['ipproto']][$spec['protocol']],
                        'to_port' => $port !== '' ? str_replace('-', ':', $port) : null,
                        'from_port' => null,
                        'icmptype' => $spec['icmptype'] !== '' ? $spec['icmptype'] : null,
                    ];
                }
            }
            if (!empty($services) && !LocalInMatcher::servicesMatch($services, $packet)) {
                continue;
            }
            $result = [$deny ? 'deny' : 'accept', $rule['id']];
            if ($rule['quick']) {
                return $result;
            }
            $last = $result;
        }
        return $last;
    }

    /**
     * @return LocalInMatcher
     */
    public function matcher(): LocalInMatcher
    {
        return $this->matcher;
    }

    /* ---------------------------------------------------------------- apply / restore */

    /**
     * Write the plan into the configuration (one revision). Planned objects that fail validation are
     * dropped and their rules kept enabled.
     * @param array $plan analyse() output (items are updated)
     * @return array created objects and changed rules (for rollback / restore)
     */
    public function apply(array &$plan): array
    {
        Config::getInstance()->lock();
        $created = ['policy' => [], 'localin' => [], 'service' => []];
        $service_mdl = new Service();
        $uuids = [];
        foreach ($plan['services'] as $spec) {
            $node = $service_mdl->services->service->Add();
            $node->setNodes([
                'name' => $spec['name'],
                'category' => 'Imported',
                'protocol' => $spec['protocol'],
                'dst_ports' => $spec['dst'],
                'src_ports' => $spec['src'],
                'icmptype' => $spec['icmptype'],
                'ipproto' => $spec['ipproto'],
                'description' => '',
            ]);
            $uuids[$spec['key']] = $node->getAttribute('uuid');
            $created['service'][] = $node->getAttribute('uuid');
        }
        $service_mdl->serializeToConfig(false, true);
        $resolve = function (array $services) use ($uuids) {
            return implode(',', array_filter(array_map(fn($s) => $s['uuid'] ?? ($uuids[$s['key']] ?? null), $services)));
        };

        $failed_items = [];
        $markers = [];
        foreach (['policy' => [new Policy(), $plan['policies']], 'localin' => [new LocalIn(), $plan['localin']]] as $type => [$mdl, $planned]) {
            $max = 0;
            foreach ($mdl->policies->policy->iterateItems() as $node) {
                $max = max($max, (int)(string)$node->sequence);
            }
            $sequence = (int)(ceil(($max + 1) / 100) * 100);
            foreach ($planned as $i => $policy) {
                $node = $mdl->policies->policy->Add();
                $node->services->getCachedData('OPNsense\Policy\Service', 'services.service', true);
                $node->services->getCachedData('OPNsense\Policy\Service', 'groups.group', true);
                $fields = [
                    'enabled' => $policy['enabled'],
                    'sequence' => (string)($sequence + 10 * $i),
                    'name' => $policy['name'],
                    'ipprotocol' => $policy['ipprotocol'],
                    'source_not' => $policy['source_not'] ? '1' : '0',
                    'destination' => implode(',', $policy['destination_entries']),
                    'destination_not' => $policy['destination_not'] ? '1' : '0',
                    'services' => $resolve($policy['services']),
                    'action' => $policy['action'],
                    'log' => $policy['log'],
                    'schedule' => $policy['schedule'],
                    'description' => $policy['description'],
                ];
                if ($type == 'policy') {
                    $fields += ['srcintf' => implode(',', $policy['srcintf']), 'dstintf' => implode(',', $policy['dstintf']),
                        'source' => implode(',', $policy['source_entries']), 'gateway' => $policy['gateway']];
                } else {
                    $fields += ['interface' => implode(',', $policy['interface']), 'source' => implode(',', $policy['source_entries'])];
                }
                $node->setNodes($fields);
                $uuid = $node->getAttribute('uuid');
                $errors = [];
                foreach ($mdl->performValidation(false) as $msg) {
                    if (strpos($msg->getField(), $uuid) !== false) {
                        $errors[] = $msg->getField() . ': ' . $msg->getMessage();
                    }
                }
                if (!empty($errors)) {
                    $mdl->policies->policy->del($uuid);
                    $failed_items[$policy['item']] = implode('; ', $errors);
                    continue;
                }
                $created[$type][] = $uuid;
                if (!empty($plan['items'][$policy['item']]['marker'])) {
                    $markers[$plan['items'][$policy['item']]['marker']][$type] = $uuid;
                }
                foreach ($plan['items'][$policy['item']]['targets'] as &$target) {
                    if ($target['type'] == ($type == 'policy' ? 'policy' : 'local_in') && empty($target['existing']) && empty($target['uuid'])) {
                        $target['uuid'] = $uuid;
                        break;
                    }
                }
                unset($target);
            }
            $mdl->serializeToConfig(false, true);
        }

        /* a rule whose conversion failed stays enabled, its other part is removed again */
        foreach ($failed_items as $idx => $error) {
            $plan['items'][$idx]['result'] = 'kept';
            $plan['items'][$idx]['reason'] = 'conversion rejected by validation: ' . $error;
            foreach ($plan['items'][$idx]['targets'] as $target) {
                if (!empty($target['uuid']) && empty($target['existing'])) {
                    foreach (['policy' => new Policy(), 'localin' => new LocalIn()] as $type => $mdl) {
                        if ($mdl->policies->policy->del($target['uuid'])) {
                            $mdl->serializeToConfig(false, true);
                            $created[$type] = array_values(array_diff($created[$type], [$target['uuid']]));
                        }
                    }
                }
            }
            $plan['items'][$idx]['targets'] = [];
        }

        $disabled = ['mvc' => [], 'legacy' => [], 'dnat' => []];
        $kept = [];
        foreach ($plan['items'] as $item) {
            if (in_array($item['result'], ['converted', 'duplicate'], true) && empty($item['keep_enabled'])) {
                continue;
            }
            $kept[$item['id']] = true;
        }
        $filter = new Filter();
        foreach ($plan['disable']['mvc'] as $uuid) {
            $node = $filter->getNodeByReference('rules.rule.' . $uuid);
            if ($node !== null && !isset($kept[$uuid]) && !empty((string)$node->enabled)) {
                $node->enabled = '0';
                $disabled['mvc'][] = $uuid;
            }
        }
        $filter->serializeToConfig(false, true);
        $dnat = new DNat();
        foreach ($plan['disable']['dnat'] as $entry) {
            $node = $dnat->getNodeByReference('rule.' . $entry['uuid']);
            if ($node !== null && !isset($kept['dnat:' . $entry['uuid']]) && (string)$node->pass == 'rule') {
                $node->pass = '';
                $disabled['dnat'][] = $entry;
            }
        }
        $dnat->serializeToConfig(false, true);
        $cfg = Config::getInstance()->object();
        foreach ($plan['disable']['legacy'] as $entry) {
            if (isset($kept['legacy:' . $entry['index']])) {
                continue;
            }
            $node = $cfg->filter->rule[$entry['index']] ?? null;
            if ($node !== null && !isset($node->disabled)) {
                $node->addChild('disabled', '1');
                $disabled['legacy'][] = $entry;
            }
        }

        /* administrative access replacing the stock default rules (added to what is set already) */
        $admin_before = [];
        if (!empty($plan['admin_access'])) {
            $meta = new \OPNsense\PolicyNet\InterfaceMeta();
            foreach ($plan['admin_access'] as $ifkey => $fields) {
                $node = $meta->getEntry($ifkey);
                $admin_before[$ifkey] = $node === null ? null :
                    ['admin_access' => (string)$node->admin_access, 'admin_access6' => (string)$node->admin_access6];
                $node = $meta->getOrAddEntry($ifkey);
                foreach ($fields as $field => $values) {
                    $node->$field = implode(',', array_values(array_unique(array_merge($node->$field->getValues(), $values))));
                }
            }
            $meta->serializeToConfig(false, true);
        }

        /* engine on, Local-In on */
        $flags = [
            'policy_enabled' => (string)(new Policy())->general->enabled,
            'localin_enabled' => (string)(new LocalIn())->general->enabled,
        ];
        $policy = new Policy();
        $policy->general->enabled = '1';
        $policy->serializeToConfig(false, true);
        $local = new LocalIn();
        $local->general->enabled = '1';
        $local->serializeToConfig(false, true);
        /* markers of the objects that were kept (a rejected conversion removed its other part again) */
        foreach ($markers as $marker => $uuids) {
            foreach ($uuids as $type => $uuid) {
                if (!in_array($uuid, $created[$type], true)) {
                    unset($markers[$marker][$type]);
                }
            }
        }
        self::recordMarkers(array_filter($markers));
        return ['created' => $created, 'disabled' => $disabled, 'flags' => $flags, 'admin_access_before' => $admin_before];
    }

    /**
     * Re-enable rules disabled by the takeover (and undo port forward changes).
     * @param array $disabled ['mvc' => uuids, 'legacy' => [index, hash], 'dnat' => [uuid, pass]]
     * @return array counts
     */
    public static function reenable(array $disabled): array
    {
        $count = ['mvc' => 0, 'legacy' => 0, 'dnat' => 0, 'missing' => 0];
        $filter = new Filter();
        foreach ($disabled['mvc'] ?? [] as $uuid) {
            $node = $filter->getNodeByReference('rules.rule.' . $uuid);
            if ($node === null) {
                $count['missing']++;
            } elseif (empty((string)$node->enabled)) {
                $node->enabled = '1';
                $count['mvc']++;
            }
        }
        $filter->serializeToConfig(false, true);
        $dnat = new DNat();
        foreach ($disabled['dnat'] ?? [] as $entry) {
            $node = $dnat->getNodeByReference('rule.' . $entry['uuid']);
            if ($node === null) {
                $count['missing']++;
            } elseif ((string)$node->pass === '') {
                $node->pass = $entry['pass'];
                $count['dnat']++;
            }
        }
        $dnat->serializeToConfig(false, true);
        $cfg = Config::getInstance()->object();
        foreach ($disabled['legacy'] ?? [] as $entry) {
            $found = false;
            $index = 0;
            foreach ($cfg->filter->rule ?? [] as $node) {
                $array = json_decode(json_encode($node), true);
                unset($array['disabled']);
                if ($index++ == $entry['index'] || Util::calcRuleHash($array) === $entry['hash']) {
                    if (Util::calcRuleHash($array) === $entry['hash'] && isset($node->disabled)) {
                        unset($node->disabled);
                        $count['legacy']++;
                        $found = true;
                        break;
                    }
                }
            }
            $count['missing'] += $found ? 0 : 1;
        }
        return $count;
    }

    /**
     * Put the administrative access back as it was before a run.
     * @param array $before [ifkey => null (no entry) | [admin_access, admin_access6]]
     */
    public static function restoreAdminAccess(array $before): void
    {
        if (empty($before)) {
            return;
        }
        $meta = new \OPNsense\PolicyNet\InterfaceMeta();
        foreach ($before as $ifkey => $values) {
            if ($values === null) {
                $meta->removeEntry($ifkey);
            } elseif (($node = $meta->getEntry($ifkey)) !== null) {
                $node->admin_access = $values['admin_access'];
                $node->admin_access6 = $values['admin_access6'];
            }
        }
        $meta->serializeToConfig(false, true);
    }

    /**
     * Remove objects created by a run.
     * @param array $created ['policy' => uuids, 'localin' => uuids, 'service' => uuids]
     */
    public static function removeCreated(array $created): void
    {
        foreach (['policy' => new Policy(), 'localin' => new LocalIn()] as $type => $mdl) {
            foreach ($created[$type] ?? [] as $uuid) {
                $mdl->policies->policy->del($uuid);
            }
            $mdl->serializeToConfig(false, true);
        }
        $services = new Service();
        foreach ($created['service'] ?? [] as $uuid) {
            $services->services->service->del($uuid);
        }
        $services->serializeToConfig(false, true);
    }

    /**
     * A completed run belongs to the running configuration when the policies it created are in it, or the stock
     * rules it disabled are still disabled in it. After the whole configuration was replaced (a configuration
     * copied onto an installed image, an imported or restored one) neither holds and the run is of a former
     * configuration. A run that neither created nor disabled anything can not be told apart and counts.
     * @param array $run entry of state()['runs']
     * @return bool
     */
    public static function appliesHere(array $run): bool
    {
        $created = $run['created']['policy'] ?? [];
        $disabled = $run['disabled'] ?? [];
        if (empty($created) && empty($disabled['mvc']) && empty($disabled['legacy']) && empty($disabled['dnat'])) {
            return true;
        }
        if (!empty($created)) {
            foreach ((new Policy())->policies->policy->iterateItems() as $uuid => $item) {
                if (in_array($uuid, $created, true)) {
                    return true;
                }
            }
        }
        if (!empty($disabled['mvc'])) {
            $filter = new Filter();
            foreach ($disabled['mvc'] as $uuid) {
                $node = $filter->getNodeByReference('rules.rule.' . $uuid);
                if ($node !== null && empty((string)$node->enabled)) {
                    return true;
                }
            }
        }
        $cfg = Config::getInstance()->object();
        foreach ($disabled['legacy'] ?? [] as $entry) {
            $node = $cfg->filter->rule[(int)($entry['index'] ?? -1)] ?? null;
            if ($node !== null && isset($node->disabled) && (string)($node->descr ?? '') === (string)($entry['description'] ?? '')) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array state file content
     */
    public static function state(): array
    {
        $state = is_file(self::STATE_FILE) ? json_decode(file_get_contents(self::STATE_FILE), true) : null;
        return is_array($state) ? $state + ['runs' => []] : ['runs' => []];
    }

    public static function saveState(array $state): void
    {
        @mkdir(self::STATE_DIR, 0750, true);
        file_put_contents(self::STATE_FILE . '.tmp', json_encode($state, JSON_PRETTY_PRINT));
        chmod(self::STATE_FILE . '.tmp', 0600);
        rename(self::STATE_FILE . '.tmp', self::STATE_FILE);
    }

    public static function writeReport(array $report): void
    {
        @mkdir(self::STATE_DIR, 0750, true);
        file_put_contents(self::REPORT_FILE . '.tmp', json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        chmod(self::REPORT_FILE . '.tmp', 0644);
        rename(self::REPORT_FILE . '.tmp', self::REPORT_FILE);
    }
}
