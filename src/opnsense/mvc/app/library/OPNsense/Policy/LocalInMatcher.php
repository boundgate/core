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

/**
 * Local-In policy match: what the "ospolicy_local" anchor (LocalInCompiler) decides for a packet to the
 * firewall itself, in the compiler's order: DHCP, Local-In policies (first match; DENY drops, ACCEPT only
 * exempts from later denies), implicit system services, administrative access (the only thing opening a
 * management service, the anti-lockout follows it), the anti-lockout block of unticked services, then the
 * implicit deny ("strict") or the fall through to the system rules ("system", after the takeover that is the
 * system default deny unless stock rules were kept).
 * Protections (sshlockout, bogons, ...) are not evaluated: they only ever block.
 * The environment is injected as for PolicyMatcher, plus 'ifaddresses' => fn(ifkey): list of addresses.
 */
class LocalInMatcher extends PolicyMatcher
{
    /** @var array interface key => device */
    private $ifdevices;

    /**
     * @param array $env PolicyMatcher environment
     */
    public function __construct(array $env)
    {
        parent::__construct($env);
        $this->ifdevices = $env['devices'] ?? [];
    }

    /**
     * Matcher on the running system: interface addresses from ifconfig, aliases from the loaded pf tables.
     * @param array|null $devices interface key => device, default: enabled configured interfaces (but lo0)
     * @return LocalInMatcher
     */
    public static function live(?array $devices = null): LocalInMatcher
    {
        if ($devices === null) {
            $devices = [];
            foreach (\OPNsense\Core\Config::getInstance()->object()->interfaces->children() as $ifname => $node) {
                if ($ifname != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                    $devices[$ifname] = (string)$node->if;
                }
            }
        }
        $details = null;
        return new LocalInMatcher([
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
                $output = [];
                $rc = 0;
                exec(sprintf('/sbin/pfctl -t %s -T test %s 2>&1', escapeshellarg($table), escapeshellarg($ip)), $output, $rc);
                if ($rc == 0) {
                    return true;
                }
                return stripos(implode(' ', $output), 'does not exist') !== false ? null : false;
            },
            'fqdnAliases' => Policy::fqdnAliases(),
            'knownNetworks' => Policy::knownNetworks(),
        ]);
    }

    /**
     * public form of matchAddress() for the takeover analysis
     * @return bool
     */
    public function addressMatches(array $entries, bool $negate, bool $deny, string $ip): bool
    {
        [$ok, $note] = $this->matchAddress($entries, $negate, $deny, $ip);
        return $ok && $note !== 'skipped';
    }

    /**
     * public form of matchService() for the takeover analysis
     * @param array $services list of ['protocol', 'to_port', 'from_port', 'icmptype']
     * @param array $packet packet
     * @return bool
     */
    public static function servicesMatch(array $services, array $packet): bool
    {
        return self::matchService($services, $packet) !== null;
    }

    /**
     * @return array interface key => device
     */
    public function devices(): array
    {
        return $this->ifdevices;
    }

    /**
     * @param string $ifkey interface key
     * @param string $ip address
     * @return bool address of that interface
     */
    private function isInterfaceAddress(string $ifkey, string $ip): bool
    {
        $test = $this->entryTest($ifkey . 'ip');
        return $test !== null && $test($ip);
    }

    /**
     * @param string $service service name for the trace
     * @param string $proto tcp, udp, tcp/udp, icmp, ipv6-icmp
     * @param string|null $port destination port (pf notation)
     * @param array $packet packet
     * @param string|null $icmptype
     * @return bool
     */
    private static function serviceMatch(string $proto, ?string $port, array $packet, ?string $icmptype = null): bool
    {
        return self::matchService([[
            'protocol' => $proto, 'to_port' => $port, 'from_port' => null, 'icmptype' => $icmptype, 'service' => 'x',
        ]], $packet) !== null;
    }

    /**
     * @param LocalIn $mdl Local-In model
     * @param array $packet 'interface' (key), 'family', 'protonum', 'source', 'destination', 'source_port',
     *                      'destination_port', 'icmptype'
     * @param array $env LocalInCompiler::environment() + 'antilockout'
     * @return array ['action' => accept|deny|fallthrough, 'match' => antilockout|uuid|label|implicit_deny|system_default,
     *               'name' => text]
     */
    public function evaluateLocal(LocalIn $mdl, array $packet, array $env): array
    {
        $ifkey = $packet['interface'];
        $dport = $packet['destination_port'] !== null ? (string)$packet['destination_port'] : null;
        if (!$this->isSelf($packet['destination'])) {
            return ['action' => 'none', 'match' => 'not_local', 'name' => 'not addressed to the firewall'];
        }
        /* DHCP is passed before the Local-In policies (with the stock protections) */
        if (in_array($ifkey, $env['dhcp_server'] ?? [], true) && $packet['family'] == 'inet' && self::serviceMatch('udp', '67', $packet)) {
            return ['action' => 'accept', 'match' => "system:{$ifkey}:dhcp", 'name' => 'DHCP server'];
        }
        /*
         * Local-In policies first (reference firewall order), first match: DENY drops, ACCEPT opens nothing but exempts
         * the traffic from the later policies, the implicit services and the administrative access decide it.
         */
        $exempt = null;
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled)) {
                continue;
            }
            $family = PolicyCompiler::nodeFamily($policy);
            if ($family !== null && $family !== $packet['family']) {
                continue;
            }
            $interfaces = $this->expand($policy->interface->getValues());
            if (!in_array($ifkey, $interfaces, true)) {
                continue;
            }
            $deny = (string)$policy->action != 'accept';
            [$src_ok, $src_note] = $this->matchAddress(LocalIn::entries((string)$policy->source), !$policy->source_not->isEmpty(), $deny, $packet['source']);
            $destinations = LocalIn::entries((string)$policy->destination);
            if (in_array(LocalIn::SELF, $destinations, true) || empty($destinations)) {
                [$dst_ok, $dst_note] = [true, null];
            } else {
                [$dst_ok, $dst_note] = $this->matchAddress($destinations, !$policy->destination_not->isEmpty(), $deny, $packet['destination']);
            }
            if ($src_note === 'skipped' || $dst_note === 'skipped' || !$src_ok || !$dst_ok) {
                continue;
            }
            if (self::matchService(ServiceResolver::expand($policy->services->getValues()), $packet) === null) {
                continue;
            }
            if ($deny) {
                return ['action' => 'deny', 'match' => $policy->getAttribute('uuid'), 'name' => (string)$policy->name];
            }
            $exempt = $policy;
            break;
        }
        $result = function ($action, $match, $name) use ($exempt) {
            $out = ['action' => $action, 'match' => $match, 'name' => $name];
            if ($exempt !== null) {
                $out['exempted_by'] = $exempt->getAttribute('uuid');
                $out['name'] .= sprintf(' (exempted by Local-In policy %s)', (string)$exempt->name);
            }
            return $out;
        };
        /* implicit system services, then administrative access */
        if ($this->isInterfaceAddress($ifkey, $packet['destination'])) {
            if (in_array($ifkey, $env['ntp'] ?? [], true) && self::serviceMatch('udp', '123', $packet)) {
                return $result('accept', "system:{$ifkey}:ntp", 'NTP service');
            }
            if (in_array($ifkey, $env['dns'] ?? [], true) && self::serviceMatch('tcp/udp', '53', $packet)) {
                return $result('accept', "system:{$ifkey}:dns", 'DNS service');
            }
            $access = $env['access'][$ifkey] ?? [];
            $list = $packet['family'] == 'inet' ? ($access['admin_access'] ?? []) : ($access['admin_access6'] ?? []);
            $map = [
                'https' => ['tcp', $env['ports']['https'] ?? '443', null],
                'http' => ['tcp', '80', null],
                'ssh' => ['tcp', $env['ports']['ssh'] ?? '22', null],
                'snmp' => ['udp', $env['ports']['snmp'] ?? '161', null],
                'ping' => [$packet['family'] == 'inet' ? 'icmp' : 'ipv6-icmp', null, 'echoreq'],
            ];
            foreach ($list as $item) {
                if (isset($map[$item]) && self::serviceMatch($map[$item][0], $map[$item][1], $packet, $map[$item][2])) {
                    return $result('accept', "admin:{$ifkey}:{$item}", 'administrative access ' . strtoupper($item));
                }
            }
        }
        /* anti-lockout ports of services not ticked on the anti-lockout interface (LocalInCompiler::antilockoutUnticked()) */
        $unticked = LocalInCompiler::antilockoutUnticked($env)[$ifkey][$packet['family']] ?? [];
        if ($packet['protonum'] === 6 && $dport !== null && in_array($dport, $unticked, true)) {
            return $result('deny', 'antilockout', 'anti-lockout (service not in the administrative access)');
        }
        if ((string)$mdl->general->implicit_deny == 'strict') {
            return $result('deny', 'implicit_deny', 'implicit deny');
        }
        return $result('fallthrough', 'system_default', 'automatic system rules, then the system default deny');
    }
}
