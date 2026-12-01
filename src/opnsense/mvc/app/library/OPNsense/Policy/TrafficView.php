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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Util;

/**
 * Forwarded traffic as seen by the firewall policies, read from the pf filter log.
 *
 * Policy rules live in the "ospolicy" anchor and carry the policy uuid as pf label (see PolicyCompiler).
 * filterlog reports anchor rules by anchor name and rule number within the anchor ("subrulenr", rid 0),
 * the number is mapped to the label via the ruleset generation that was loaded when the record was written
 * (PolicyCompiler::recordGeneration(), the expanded rules in evaluation order as pfctl -a ospolicy -sr lists
 * them). Records older than the oldest recorded generation are not shown rather than mapped to a later
 * ruleset. Only policies with logging enabled and the implicit deny (when its logging is on) produce records.
 *
 * Policy rules match at egress (direction out on the outgoing interface), so the log interface is the
 * outgoing interface. The incoming interface is taken from the policy when it lists one, otherwise it
 * is derived from the connected network containing the source address.
 */
class TrafficView
{
    /* reverse DNS map from the Unbound cache, kept for a short while as a cache dump can be large */
    private const DNS_CACHE_FILE = '/tmp/policy_traffic_dns.json';
    private const DNS_CACHE_TTL = 60;
    private const ALIAS_TABLE_DIR = '/var/db/aliastables';

    private $policies = [];
    private $ifnames = [];
    private $devices = [];
    private $networks = null;
    private $hostnames = null;
    private $generations = null;

    public function __construct()
    {
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            $this->ifnames[$key] = !empty((string)$node->descr) ? (string)$node->descr : strtoupper($key);
            if (!empty((string)$node->if)) {
                $this->devices[(string)$node->if] = $key;
            }
        }
        foreach ((new Policy())->policies->policy->iterateItems() as $uuid => $policy) {
            $this->policies[$uuid] = [
                'uuid' => $uuid,
                'sequence' => (string)$policy->sequence,
                'name' => (string)$policy->name,
                /* "any": every interface is a candidate (empty list, see sourceInterface()) */
                'srcintf' => array_values(array_diff($policy->srcintf->getValues(), [FieldTypes\PolicyInterfaceField::ANY])),
            ];
        }
        $this->policies[PolicyCompiler::IMPLICIT_DENY_LABEL] = [
            'uuid' => 'implicit_deny',
            'sequence' => '0',
            'name' => gettext('Implicit Deny'),
            'srcintf' => [],
        ];
    }

    /**
     * @return array policies as [uuid, sequence, name], in sequence order, implicit deny last
     */
    public function policyList(): array
    {
        $result = array_values(array_map(
            fn($p) => ['uuid' => $p['uuid'], 'sequence' => $p['sequence'], 'name' => $p['name']],
            $this->policies
        ));
        usort($result, fn($a, $b) => ($a['uuid'] == 'implicit_deny') <=> ($b['uuid'] == 'implicit_deny') ?:
            (int)$a['sequence'] <=> (int)$b['sequence']);
        return $result;
    }

    /**
     * @return array interfaces as [key, name], sorted by name
     */
    public function interfaceList(): array
    {
        $result = [];
        foreach ($this->ifnames as $key => $name) {
            $result[] = ['key' => $key, 'name' => $name];
        }
        usort($result, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return $result;
    }

    /**
     * Read the last $limit filter log lines and return the policy related ones, newest first.
     * @param int $limit number of log lines to inspect (all rules, not only policies)
     * @return array enriched records
     */
    public function records(int $limit): array
    {
        $log = json_decode((new Backend())->configdpRun('filter read log', [$limit, '']), true);
        $result = [];
        foreach (is_array($log) ? $log : [] as $entry) {
            $rid = $entry['rid'] ?? '';
            if (($entry['anchorname'] ?? '') == PolicyCompiler::ANCHOR) {
                $rid = $this->anchorLabel(
                    (int)($entry['subrulenr'] ?? -1),
                    strtotime($entry['__timestamp__'] ?? '') ?: time()
                ) ?? '';
            }
            if (isset($this->policies[$rid]) && in_array($entry['action'] ?? '', ['pass', 'block'])) {
                $result[] = $this->enrich($entry, $this->policies[$rid]);
            }
        }
        $this->resolveHostnames($result);
        return $result;
    }

    /**
     * @param int $nr rule number within the policy anchor
     * @param int $time unix time of the log record
     * @return string|null label of that rule in the generation loaded at $time
     */
    private function anchorLabel(int $nr, int $time): ?string
    {
        if ($this->generations === null) {
            $this->generations = PolicyCompiler::generations();
            if (empty($this->generations)) {
                /* nothing recorded yet (installed before generations existed): the loaded ruleset */
                $this->generations = [['loaded' => 0, 'labels' => PolicyCompiler::loadedLabels()]];
            }
        }
        for ($i = count($this->generations) - 1; $i >= 0; $i--) {
            if ((int)($this->generations[$i]['loaded'] ?? 0) <= $time) {
                return $this->generations[$i]['labels'][$nr] ?? null;
            }
        }
        return null;
    }

    /**
     * @param array $entry filter log record (see scripts/filter/read_log.py)
     * @param array $policy matching policy
     * @return array record shown in the traffic view
     */
    private function enrich(array $entry, array $policy): array
    {
        $proto = strtolower($entry['protoname'] ?? '');
        $dstport = $entry['dstport'] ?? '';
        $service = null;
        if (in_array($proto, ['tcp', 'udp'])) {
            $service = ctype_digit((string)$dstport) ? ServiceResolver::lookup($proto, (int)$dstport) : null;
        } else {
            /* IP services are stored by number, so fall back to it for names like "gre" or "esp" */
            $service = $proto !== '' ? ServiceResolver::lookup($proto, 0) : null;
            if ($service === null && !empty($entry['protonum'])) {
                $service = ServiceResolver::lookup((string)$entry['protonum'], 0);
            }
        }
        if ($service === null) {
            $service = $proto . ($dstport !== '' ? "/{$dstport}" : '');
        }

        $dstintf = $this->devices[$entry['interface'] ?? ''] ?? ($entry['interface'] ?? '');
        $srcintf = $this->sourceInterface($entry['src'] ?? '', $policy['srcintf']);

        return [
            'digest' => $entry['__digest__'] ?? '',
            'timestamp' => $entry['__timestamp__'] ?? '',
            'policy_uuid' => $policy['uuid'],
            'policy_id' => $policy['sequence'],
            'policy_name' => $policy['name'],
            'action' => ($entry['action'] ?? '') == 'pass' ? 'accept' : 'deny',
            'srcintf' => $srcintf ?? '',
            'srcintf_name' => $srcintf !== null ? ($this->ifnames[$srcintf] ?? $srcintf) : '',
            'dstintf' => $dstintf,
            'dstintf_name' => $this->ifnames[$dstintf] ?? $dstintf,
            'ipversion' => $entry['ipversion'] ?? '',
            'protocol' => $proto !== '' ? $proto : ($entry['protonum'] ?? ''),
            'src' => $entry['src'] ?? '',
            'srcport' => $entry['srcport'] ?? '',
            'dst' => $entry['dst'] ?? '',
            'dstport' => $dstport,
            'hostname' => '',
            'service' => $service,
            'length' => $entry['length'] ?? '',
            'tcpflags' => $entry['tcpflags'] ?? '',
        ];
    }

    /**
     * The incoming interface is not part of the log record: use the policy when it names exactly one,
     * else the interface whose connected network contains the source.
     * @param string $src source address
     * @param array $candidates incoming interfaces of the policy, empty for any (implicit deny)
     * @return string|null interface key
     */
    private function sourceInterface(string $src, array $candidates): ?string
    {
        if (count($candidates) == 1) {
            return $candidates[0];
        }
        if ($this->networks === null) {
            $this->networks = [];
            $ifconfig = json_decode((new Backend())->configdRun('interface list ifconfig'), true) ?? [];
            foreach ($this->devices as $device => $key) {
                foreach (['ipv4', 'ipv6'] as $family) {
                    foreach ($ifconfig[$device][$family] ?? [] as $addr) {
                        if (!empty($addr['ipaddr']) && isset($addr['subnetbits'])) {
                            $this->networks[] = [$key, $addr['ipaddr'] . '/' . $addr['subnetbits']];
                        }
                    }
                }
            }
        }
        foreach ($this->networks as [$key, $network]) {
            if ((empty($candidates) || in_array($key, $candidates)) && Util::isIPInCIDR($src, $network)) {
                return $key;
            }
        }
        return null;
    }

    /**
     * Fill in destination hostnames: the Unbound cache first, then the managed FQDN aliases.
     * @param array $records records to update
     */
    private function resolveHostnames(array &$records): void
    {
        if (empty($records)) {
            return;
        }
        if ($this->hostnames === null) {
            $this->hostnames = $this->fqdnAliasAddresses();
            foreach ($this->dnsCacheAddresses() as $ip => $host) {
                $this->hostnames[$ip] = $host;
            }
        }
        foreach ($records as &$record) {
            $record['hostname'] = $this->hostnames[$record['dst']] ?? '';
        }
    }

    /**
     * @return array ip => hostname, from the resolved content of the policy FQDN aliases
     */
    private function fqdnAliasAddresses(): array
    {
        $result = [];
        foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
            $name = (string)$alias->name;
            $filename = self::ALIAS_TABLE_DIR . "/{$name}.txt";
            if (strpos($name, Policy::FQDN_ALIAS_PREFIX) !== 0 || !is_file($filename)) {
                continue;
            }
            $host = implode(', ', array_filter(preg_split('/[\s,]+/', (string)$alias->content)));
            foreach (file($filename, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                $ip = trim($line);
                if (Util::isIpAddress($ip)) {
                    $result[$ip] = $host;
                }
            }
        }
        return $result;
    }

    /**
     * Reverse map of the Unbound cache (A/AAAA records). When a name was reached via CNAME, the name the
     * client asked for is reported (e.g. www.example.com instead of the CDN host).
     * @return array ip => hostname, empty when Unbound is not running
     */
    private function dnsCacheAddresses(): array
    {
        if (is_file(self::DNS_CACHE_FILE) && filemtime(self::DNS_CACHE_FILE) > time() - self::DNS_CACHE_TTL) {
            $cached = json_decode(file_get_contents(self::DNS_CACHE_FILE), true);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $records = json_decode(trim((new Backend())->configdRun('unbound dumpcache')), true);
        $addresses = [];
        $cnames = [];
        foreach (is_array($records) ? $records : [] as $record) {
            $host = rtrim($record['host'] ?? '', '.');
            $value = trim($record['value'] ?? '');
            if (in_array($record['rrtype'] ?? '', ['A', 'AAAA']) && Util::isIpAddress($value)) {
                $addresses[$value] = $host;
            } elseif (($record['rrtype'] ?? '') == 'CNAME') {
                $cnames[rtrim($value, '.')] = $host;
            }
        }
        foreach ($addresses as $ip => $host) {
            for ($depth = 0; $depth < 8 && isset($cnames[$host]); $depth++) {
                $host = $cnames[$host];
            }
            $addresses[$ip] = $host;
        }

        @file_put_contents(self::DNS_CACHE_FILE, json_encode($addresses));
        @chmod(self::DNS_CACHE_FILE, 0600);
        return $addresses;
    }

    /**
     * Apply the page filters.
     * @param array $records enriched records
     * @param array $filters policy (uuid or implicit_deny), interface (key, in or out), action, search (words, AND)
     * @return array matching records
     */
    public static function filter(array $records, array $filters): array
    {
        $words = preg_split('/\s+/', trim($filters['search'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
        $fields = ['policy_id', 'policy_name', 'srcintf_name', 'dstintf_name', 'protocol', 'src', 'srcport',
            'dst', 'dstport', 'hostname', 'service', 'action'];
        return array_values(array_filter($records, function ($record) use ($filters, $words, $fields) {
            if (!empty($filters['policy']) && $record['policy_uuid'] != $filters['policy']) {
                return false;
            } elseif (!empty($filters['action']) && $record['action'] != $filters['action']) {
                return false;
            } elseif (
                !empty($filters['interface']) &&
                !in_array($filters['interface'], [$record['srcintf'], $record['dstintf']], true)
            ) {
                return false;
            }
            $haystack = implode(' ', array_map(fn($f) => (string)$record[$f], $fields));
            foreach ($words as $word) {
                if (stripos($haystack, $word) === false) {
                    return false;
                }
            }
            return true;
        }));
    }

    /**
     * Counters over the given records.
     * @param array $records enriched records
     * @param int $top number of entries per top list
     * @return array totals, top services, top destinations, per policy counts
     */
    public static function summary(array $records, int $top = 10): array
    {
        $services = [];
        $destinations = [];
        $policies = [];
        $totals = ['records' => count($records), 'accept' => 0, 'deny' => 0];
        foreach ($records as $record) {
            $totals[$record['action']]++;
            $services[$record['service']] = ($services[$record['service']] ?? 0) + 1;
            $dst = $record['hostname'] !== '' ? $record['hostname'] : $record['dst'];
            if (!isset($destinations[$dst])) {
                $destinations[$dst] = ['label' => $dst, 'address' => $record['dst'], 'count' => 0, 'deny' => 0];
            }
            $destinations[$dst]['count']++;
            $destinations[$dst]['deny'] += $record['action'] == 'deny' ? 1 : 0;
            $uuid = $record['policy_uuid'];
            if (!isset($policies[$uuid])) {
                $policies[$uuid] = ['uuid' => $uuid, 'policy_id' => $record['policy_id'],
                    'name' => $record['policy_name'], 'action' => $record['action'], 'count' => 0];
            }
            $policies[$uuid]['count']++;
        }

        arsort($services);
        $top_services = [];
        foreach (array_slice($services, 0, $top, true) as $name => $count) {
            $top_services[] = ['label' => (string)$name, 'count' => $count];
        }
        $destinations = array_values($destinations);
        usort($destinations, fn($a, $b) => $b['count'] <=> $a['count']);
        $policies = array_values($policies);
        usort($policies, fn($a, $b) => $b['count'] <=> $a['count']);

        return [
            'totals' => $totals,
            'services' => $top_services,
            'destinations' => array_slice($destinations, 0, $top),
            'policies' => $policies,
        ];
    }
}
