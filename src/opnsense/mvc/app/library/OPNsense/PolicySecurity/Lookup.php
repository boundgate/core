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

namespace OPNsense\PolicySecurity;

use OPNsense\Core\Backend;
use OPNsense\Firewall\Util;

/**
 * Security Profiles > Diagnostics: what every security engine would do with a domain, URL or address, and why
 * (read only). The decisions are computed from the configuration and the data the engines use:
 *
 *   firewall policy     Network > Diagnostics tracer (PolicyDiag\Tracer): policy, inspection mode, profiles, route
 *   Web Filter          category database (policy_diag lookup.web), the profile's URL filter and category actions,
 *                       the proxy's own helper for the policy's listener (policy_proxy lookup) as cross-check
 *   DNS Filter          the resolver's block list and the profiles' category lists (policy_diag lookup.dns)
 *   Application Control application catalogue (domains, Internet Service Database links), profile actions
 *   ISDB / threat feeds policy_isdb lookup, policy_report ipinfo lookup (country, ASN, scope, threat tables)
 *   IPS                 reputation / botnet signatures (policy_diag lookup.ips), per profile action
 *   SSL/SSH inspection  proxy SSL profile (exemptions) or certificate inspection profile (flow)
 *   AntiVirus           protocols scanned, malware hash list (policy_diag lookup.hash)
 *
 * Every card: ['id', 'title', 'verdict' => allow|monitor|block|warning|authenticate|override|na|info,
 *              'headline', 'profile' => [name, uuid, link] | null, 'chain' => [[status, text, link]], 'rows' => [...]]
 * chain status: ok | info | warn | deny | skip (same as the tracer's steps).
 */
class Lookup
{
    /* broad web content buckets, dropped when the site has a specific category (urlcheck.py BROAD / effective()) */
    const BROAD = ['adult', 'mixed_adult'];
    const PAGES = [
        'webfilter' => '/ui/policy_proxy/webfilter', 'dnsfilter' => '/ui/policy_dns/profile',
        'appcontrol' => '/ui/policy_appcontrol/profiles', 'ips' => '/ui/policy_ips/ips',
        'ssl_proxy' => '/ui/policy_proxy/ssl', 'ssl_flow' => '/ui/policy_ips/certificate',
        'antivirus' => '/ui/policy_proxy/antivirus', 'filefilter' => '/ui/policy_proxy/filefilter',
    ];

    /** @var array input */
    private $q;
    /** @var array cache of configd answers */
    private $memo = [];

    /* ---------------------------------------------------------------------------------------------- input */

    /**
     * @param array $in target, source, srcintf, policy, mode (policy|all), port, sha256
     * @param array $interfaces known interface keys
     * @return array [query|null, validations]
     */
    public static function input(array $in, array $interfaces): array
    {
        $in = array_map(fn($v) => is_string($v) ? trim($v) : '', $in);
        $errors = [];
        $target = $in['target'] ?? '';
        $q = [
            'raw' => $target, 'kind' => null, 'host' => '', 'path' => '', 'scheme' => '', 'ip' => null,
            'source' => '', 'srcintf' => '', 'policy' => '', 'mode' => ($in['mode'] ?? '') === 'all' ? 'all' : 'policy',
            'port' => null, 'sha256' => '',
        ];
        if ($target === '' || strlen($target) > 2048 || preg_match('/[\x00-\x20\x7f]/', $target)) {
            $errors['target'] = gettext('Enter a domain, URL or IP address.');
        } else {
            $text = $target;
            if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $text) && strpos($text, '/') !== false &&
                !Util::isIpAddress($text) && !Util::isSubnet($text)) {
                $text = 'https://' . $text;
            }
            if (preg_match('#^([a-z][a-z0-9+.-]*)://#i', $text, $m)) {
                $scheme = strtolower($m[1]);
                $parts = parse_url($text);
                $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
                if (!in_array($scheme, ['http', 'https'], true) || $host === '' || $parts === false) {
                    $errors['target'] = gettext('Enter an http or https URL.');
                } else {
                    $q['scheme'] = $scheme;
                    $q['path'] = (string)($parts['path'] ?? '') . (isset($parts['query']) ? '?' . $parts['query'] : '');
                    $q['port'] = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'http' ? 80 : 443);
                    $target = $host;
                }
            }
            if (!isset($errors['target'])) {
                $target = rtrim(strtolower($target), '.');
                if (Util::isIpAddress($target) && strpos($target, '%') === false) {
                    $q['kind'] = 'ip';
                    $q['ip'] = $target;
                    $q['host'] = $target;
                } elseif (strlen($target) <= 253 && preg_match('/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)+$/', $target)) {
                    $q['kind'] = 'domain';
                    $q['host'] = $target;
                } else {
                    $errors['target'] = gettext('Enter a domain, URL or IP address.');
                }
            }
        }
        $source = $in['source'] ?? '';
        if ($source !== '') {
            if (Util::isIpAddress($source) && strpos($source, '%') === false) {
                $q['source'] = $source;
            } elseif (strlen($source) <= 253 && preg_match('/^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252})$/', $source)) {
                $addr = self::resolveOne($source);
                if ($addr === null) {
                    $errors['source'] = sprintf(gettext('%s could not be resolved.'), $source);
                } else {
                    $q['source'] = $addr;
                    $q['source_name'] = $source;
                }
            } else {
                $errors['source'] = gettext('Enter an IP address or a device name.');
            }
        }
        $srcintf = $in['srcintf'] ?? '';
        if ($srcintf !== '' && !in_array($srcintf, $interfaces, true)) {
            $errors['srcintf'] = gettext('Unknown interface.');
        }
        $q['srcintf'] = $srcintf;
        $policy = $in['policy'] ?? '';
        if ($policy !== '' && !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $policy)) {
            $errors['policy'] = gettext('Unknown policy.');
        }
        $q['policy'] = $policy;
        $port = $in['port'] ?? '';
        if ($port !== '') {
            if (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535) {
                $errors['port'] = gettext('Enter a port between 1 and 65535.');
            } else {
                $q['port'] = (int)$port;
            }
        }
        $q['port'] = $q['port'] ?? 443;
        $q['scheme'] = $q['scheme'] ?: ($q['port'] === 80 ? 'http' : 'https');
        $sha = strtolower($in['sha256'] ?? '');
        if ($sha !== '' && !preg_match('/^[0-9a-f]{64}$/', $sha)) {
            $errors['sha256'] = gettext('Enter a SHA-256 hash (64 hexadecimal characters).');
        }
        $q['sha256'] = $sha;
        return [empty($errors) ? $q : null, $errors];
    }

    private static function resolveOne(string $host): ?string
    {
        foreach ([DNS_A => 'ip', DNS_AAAA => 'ipv6'] as $type => $key) {
            foreach (@dns_get_record($host, $type) ?: [] as $rec) {
                if (!empty($rec[$key]) && Util::isIpAddress($rec[$key])) {
                    return $rec[$key];
                }
            }
        }
        return null;
    }

    /* ------------------------------------------------------------------------------------------- helpers */

    private function configd(string $action, array $params, int $timeout = 60): array
    {
        $key = $action . '|' . implode('|', $params);
        if (!isset($this->memo[$key])) {
            $params = array_map(fn($p) => ($p === '' || $p === null) ? '-' : (string)$p, $params);
            $raw = (new Backend())->configdpRun($action, $params, false, $timeout);
            $data = json_decode(trim((string)$raw), true);
            $this->memo[$key] = is_array($data) ? $data : ['status' => 'error'];
        }
        return $this->memo[$key];
    }

    private static function link(string $page, string $uuid): ?string
    {
        return isset(self::PAGES[$page]) && $uuid !== '' ? self::PAGES[$page] . '#edit=' . rawurlencode($uuid) : (self::PAGES[$page] ?? null);
    }

    private static function c(string $status, string $text, ?string $link = null): array
    {
        return array_filter(['status' => $status, 'text' => $text, 'link' => $link], fn($v) => $v !== null);
    }

    private static function hostMatches(string $host, string $pattern): bool
    {
        return $host === $pattern || substr($host, -strlen('.' . $pattern)) === '.' . $pattern;
    }

    private static function split(string $value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', $value)), 'strlen'));
    }

    private static function pairs(string $value): array
    {
        $result = [];
        foreach (explode(',', $value) as $item) {
            [$k, $v] = array_pad(explode(':', $item, 2), 2, '');
            if (trim($k) !== '' && trim($v) !== '') {
                $result[trim($k)] = trim($v);
            }
        }
        return $result;
    }

    private static function model(string $class)
    {
        try {
            return class_exists($class) ? new $class() : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function node($mdl, string $path)
    {
        if ($mdl === null || $path === '' || substr($path, -1) === '.') {
            return null;
        }
        try {
            return $mdl->getNodeByReference($path);
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function items($mdl, string $path): array
    {
        $node = self::node($mdl, $path);
        $result = [];
        if ($node !== null && method_exists($node, 'iterateItems')) {
            foreach ($node->iterateItems() as $uuid => $item) {
                $result[$uuid] = $item;
            }
        }
        uasort($result, fn($a, $b) => strcasecmp((string)$a->name, (string)$b->name));
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------- run */

    /**
     * @param array $q input()
     * @return array ['status' => 'ok', 'query', 'addresses', 'summary', 'cards']
     */
    public function run(array $q): array
    {
        $this->q = $q;
        $addresses = [];
        $cnames = [];
        if ($q['kind'] === 'ip') {
            $addresses = [$q['ip']];
        } else {
            foreach ([DNS_A => 'ip', DNS_AAAA => 'ipv6'] as $type => $key) {
                foreach (@dns_get_record($q['host'], $type) ?: [] as $rec) {
                    if (!empty($rec[$key]) && Util::isIpAddress($rec[$key]) && !in_array($rec[$key], $addresses, true)) {
                        $addresses[] = $rec[$key];
                    }
                }
            }
            $name = $q['host'];
            for ($i = 0; $i < 4; $i++) {
                $rec = @dns_get_record($name, DNS_CNAME) ?: [];
                $target = strtolower(rtrim((string)($rec[0]['target'] ?? ''), '.'));
                if ($target === '' || in_array($target, $cnames, true) || $target === $q['host']) {
                    break;
                }
                $cnames[] = $target;
                $name = $target;
            }
        }
        $addresses = array_slice($addresses, 0, 8);
        $family = $q['source'] !== '' ? (strpos($q['source'], ':') !== false ? 'inet6' : 'inet') : null;
        $dest = null;
        foreach ($addresses as $a) {
            if ($family === null || (strpos($a, ':') !== false ? 'inet6' : 'inet') === $family) {
                $dest = $a;
                break;
            }
        }
        $this->q['dest'] = $dest;
        $this->q['addresses'] = $addresses;
        $this->q['cnames'] = $cnames;

        /* firewall policy (tracer) */
        $trace = null;
        $traceError = null;
        if ($q['source'] !== '' && $dest !== null) {
            try {
                $tracer = new \OPNsense\PolicyDiag\Tracer();
                [$packet, $errors] = $tracer->packet([
                    'srcintf' => $q['srcintf'], 'source' => $q['source'], 'destination' => $dest,
                    'protocol' => 'tcp', 'destination_port' => (string)$q['port'],
                ]);
                if (!empty($errors)) {
                    $traceError = implode(' ', $errors);
                } else {
                    $trace = $tracer->trace($packet);
                }
            } catch (\Throwable $e) {
                $traceError = $e->getMessage();
            }
        } elseif ($q['source'] !== '' && !empty($addresses)) {
            $traceError = gettext('The destination has no address of the source\'s IP version: the policy can not be traced. Enter a source of the other IP version.');
        }
        $mdl = self::model('OPNsense\\Policy\\Policy');
        $policy = null;
        $policyUuid = $q['policy'] !== '' ? $q['policy'] : (string)($trace['verdict']['policy'] ?? '');
        if ($policyUuid !== '' && $policyUuid !== 'implicit_deny') {
            $policy = self::node($mdl, 'policies.policy.' . $policyUuid);
        }
        if ($q['policy'] !== '' && $policy === null) {
            return ['status' => 'failed', 'validations' => ['lookup.policy' => gettext('Unknown policy.')]];
        }
        $this->q['policy_node'] = $policy;
        $this->q['policy_uuid'] = $policy !== null ? $policyUuid : '';
        $this->q['inspection'] = $policy !== null && (string)$policy->inspection_mode === 'proxy' ? 'proxy' : 'flow';
        $this->q['selection'] = $policy !== null ? \OPNsense\Policy\Policy::profileSelections($policy) : [];
        $this->q['trace'] = $trace;

        /* shared lookups */
        $this->q['ipinfo'] = [];
        if (!empty($addresses)) {
            $info = $this->configd('policy_report ipinfo lookup', [implode(',', $addresses)]);
            $this->q['ipinfo'] = is_array($info['results'] ?? null) ? $info['results'] : [];
            $this->q['ipinfo_db'] = $info['database'] ?? null;
            $this->q['threat_tables'] = $info['threat_tables'] ?? [];
        }
        $this->q['isdb'] = [];
        foreach ($addresses as $a) {
            $this->q['isdb'][$a] = $this->configd('policy_isdb lookup', [$a]);
        }

        $cards = [];
        $cards[] = $this->policyCard($trace, $traceError, $policy);
        $cards[] = $this->dnsCard();
        $cards[] = $this->webCard();
        $cards[] = $this->appCard();
        $cards[] = $this->ipsCard();
        $cards[] = $this->sslCard();
        $cards[] = $this->avCard();
        $cards[] = $this->isdbCard();
        $cards[] = $this->threatCard();
        $cards[] = $this->routeCard($trace);
        $cards = array_values(array_filter($cards));

        return [
            'status' => 'ok',
            'query' => [
                'target' => $q['raw'], 'kind' => $q['kind'], 'host' => $q['host'], 'path' => $q['path'],
                'scheme' => $q['scheme'], 'port' => $q['port'], 'source' => $q['source'],
                'source_name' => $q['source_name'] ?? '', 'mode' => $q['mode'],
                'policy' => $policy !== null ? ['uuid' => $policyUuid, 'name' => (string)$policy->name,
                    'sequence' => (string)$policy->sequence, 'link' => '/ui/policy/policy?highlight=' . $policyUuid,
                    'inspection' => $this->q['inspection'], 'explicit' => $q['policy'] !== ''] : null,
            ],
            'addresses' => $addresses, 'cnames' => $cnames, 'destination' => $dest,
            'summary' => $this->summary($cards),
            'cards' => $cards,
        ];
    }

    /** the first deciding engine in processing order */
    private function summary(array $cards): array
    {
        if ($this->q['mode'] === 'all') {
            return ['verdict' => 'info', 'text' => gettext('All profiles: the result depends on the profiles of the policy that applies.')];
        }
        $order = ['dnsfilter', 'policy', 'threat', 'ips', 'appcontrol', 'ssl', 'webfilter', 'antivirus'];
        $byId = [];
        foreach ($cards as $card) {
            $byId[$card['id']] = $card;
        }
        foreach (['block', 'authenticate', 'warning', 'override'] as $verdict) {
            foreach ($order as $id) {
                if (($byId[$id]['verdict'] ?? '') === $verdict) {
                    $c = $byId[$id];
                    $labels = ['block' => gettext('blocked by %s'), 'authenticate' => gettext('authentication required by %s'),
                        'warning' => gettext('warning page of %s'), 'override' => gettext('blocked by %s (override possible)')];
                    return ['verdict' => $verdict, 'engine' => $id, 'text' => sprintf(gettext('Final result: %s'),
                        sprintf($labels[$verdict], $c['title'])) . (!empty($c['because']) ? ' (' . $c['because'] . ')' : '')];
                }
            }
        }
        $monitored = array_values(array_filter($order, fn($id) => ($byId[$id]['verdict'] ?? '') === 'monitor'));
        if (($byId['policy']['verdict'] ?? '') === 'na') {
            return ['verdict' => 'info', 'text' => gettext('Final result: no firewall policy evaluated, the profiles are not known. Enter a source address or select a policy.')];
        }
        $text = gettext('Final result: allowed');
        if (!empty($monitored)) {
            $text .= ' (' . sprintf(gettext('logged by %s'), implode(', ', array_map(fn($id) => $byId[$id]['title'], $monitored))) . ')';
        }
        return ['verdict' => empty($monitored) ? 'allow' : 'monitor', 'text' => $text];
    }

    /* -------------------------------------------------------------------------------------- firewall policy */

    private function policyCard(?array $trace, ?string $traceError, $policy): array
    {
        $card = ['id' => 'policy', 'title' => gettext('Firewall policy'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        if ($trace === null) {
            if ($policy !== null) {
                $card['verdict'] = 'info';
                $card['headline'] = sprintf(gettext('Policy %s (selected, not traced)'), (string)$policy->name);
            } else {
                $card['headline'] = $traceError ?? ($this->q['source'] === '' ?
                    gettext('No source given: the policy is not traced.') :
                    sprintf(gettext('%s has no address: the policy can not be traced. Select a policy to evaluate its profiles.'), $this->q['host']));
            }
        } else {
            $v = $trace['verdict'] ?? [];
            $card['verdict'] = ($v['action'] ?? '') === 'accept' ? 'allow' : (($v['action'] ?? '') === 'deny' ? 'block' : 'info');
            $card['headline'] = (string)($v['text'] ?? '');
            foreach ($trace['steps'] as $step) {
                if (!in_array($step['id'], ['ingress', 'dnat', 'policy', 'local', 'localin'], true)) {
                    continue;
                }
                $card['chain'][] = self::c($step['status'], $step['title'], $step['link'] ?? null) +
                    ['lines' => array_values(array_filter($step['lines'] ?? [])), 'checks' => $step['checks'] ?? []];
            }
            if (($v['action'] ?? '') === 'deny') {
                $card['because'] = (string)($v['text'] ?? '');
            }
        }
        if ($policy !== null) {
            $mode = $this->q['inspection'];
            $card['profile'] = ['name' => sprintf('%s (#%s)', (string)$policy->name, (string)$policy->sequence),
                'link' => '/ui/policy/policy?highlight=' . $this->q['policy_uuid'], 'label' => gettext('Policy')];
            if ($this->q['policy'] !== '') {
                $card['chain'][] = self::c('info', gettext('Policy selected for the lookup: its profiles are evaluated even when the trace matches another policy.'));
            }
            $card['chain'][] = self::c('info', sprintf(gettext('Inspection mode: %s'), $mode === 'proxy' ? gettext('proxy-based') : gettext('flow-based')));
            $names = $this->profileNames();
            $lines = [];
            foreach (Compatibility::types() as $type => $spec) {
                $uuid = $this->q['selection'][$type] ?? '';
                if ($uuid !== '') {
                    $lines[] = sprintf('%s: %s', $spec['label'] ?? $type, $names[$type][$uuid] ?? $uuid);
                }
            }
            $card['chain'][] = self::c(empty($lines) ? 'skip' : 'info', empty($lines) ? gettext('No security profiles') :
                gettext('Security profiles')) + ['lines' => $lines];
            if ((string)$policy->action !== 'accept') {
                $card['chain'][] = self::c('deny', sprintf(gettext('The policy\'s action is %s: security profiles are not used.'), strtoupper((string)$policy->action)));
            }
        }
        return $card;
    }

    private function profileNames(): array
    {
        if (!isset($this->memo['names'])) {
            $result = [];
            try {
                foreach (Profiles::collect() as $type => $rows) {
                    foreach ($rows ?? [] as $row) {
                        $result[$type][$row['uuid']] = $row['name'];
                    }
                }
            } catch (\Throwable $e) {
                $result = [];
            }
            $this->memo['names'] = $result;
        }
        return $this->memo['names'];
    }

    /** profile uuid of a type selected by the policy, '' none, null = no policy known */
    private function selected(string $type): ?string
    {
        if ($this->q['policy_node'] === null) {
            return null;
        }
        if ((string)$this->q['policy_node']->action !== 'accept') {
            return '';
        }
        return $this->q['selection'][$type] ?? '';
    }

    /** card skeleton for an engine without a profile on the policy */
    private function noProfile(array $card, ?string $uuid): ?array
    {
        if ($this->q['mode'] === 'all') {
            return null;
        }
        if ($uuid === null) {
            $card['verdict'] = 'na';
            $card['headline'] = gettext('No firewall policy known: enter a source or select a policy, or show all profiles.');
            return $card;
        }
        if ($uuid === '') {
            $card['verdict'] = 'na';
            $card['headline'] = gettext('The policy has no profile of this type.');
            return $card;
        }
        return null;
    }

    /* ----------------------------------------------------------------------------------------- web filter */

    private function categoryData(bool $withPath): array
    {
        $key = 'web|' . ($withPath ? 1 : 0);
        if (!isset($this->memo[$key])) {
            $data = $this->configd('policy_diag lookup web', [$this->q['host'], $withPath ? $this->q['path'] : '']);
            $this->memo[$key] = $data;
        }
        return $this->memo[$key];
    }

    private static function orderCats(array $cats, array $bits): array
    {
        $index = array_flip($bits);
        $cats = array_values(array_unique($cats));
        usort($cats, fn($a, $b) => ($index[$a] ?? 999) <=> ($index[$b] ?? 999));
        return $cats;
    }

    /** urlcheck.py first_category(): the first specific category in bit order, else the first broad one */
    private static function winner(array $cats, array $bits): string
    {
        $cats = self::orderCats($cats, $bits);
        $specific = array_values(array_diff($cats, self::BROAD));
        return $specific[0] ?? ($cats[0] ?? '');
    }

    private static function urlRuleMatches(string $kind, string $pattern, string $host, string $path): bool
    {
        $full = $host . $path;
        if ($kind === 'regex') {
            return @preg_match('/' . str_replace('/', '\/', $pattern) . '/i', $full) === 1;
        }
        if ($kind === 'wildcard') {
            return fnmatch($pattern, $host) || fnmatch($pattern, $full);
        }
        $pattern = strtolower($pattern);
        foreach (['http://', 'https://'] as $prefix) {
            if (str_starts_with($pattern, $prefix)) {
                $pattern = substr($pattern, strlen($prefix));
            }
        }
        if (strpos($pattern, '/') !== false) {
            [$phost, $ppath] = explode('/', $pattern, 2);
            return self::hostMatches($host, $phost) && str_starts_with($path, '/' . $ppath);
        }
        return self::hostMatches($host, $pattern);
    }

    /** decryption state of web traffic for the policy: ['ssl' => none|certificate|deep, 'exempt' => [bool, reason]] */
    private function proxySsl(): array
    {
        if (isset($this->memo['proxyssl'])) {
            return $this->memo['proxyssl'];
        }
        $mdl = self::model('OPNsense\\PolicyProxy\\PolicyProxy');
        $uuid = (string)($this->q['selection']['ssl'] ?? '');
        $ssl = $uuid !== '' ? self::node($mdl, 'sslprofiles.ssl.' . $uuid) : null;
        $mode = $ssl !== null ? (string)$ssl->mode : 'none';
        $result = ['uuid' => $uuid, 'node' => $ssl, 'name' => $ssl !== null ? (string)$ssl->name : '', 'mode' => $mode,
            'effective' => $mode, 'exempt' => false, 'exempt_reason' => '', 'listener' => null];
        if ($mode === 'deep') {
            $caRef = (string)$ssl->ca !== '' ? (string)$ssl->ca : (string)$mdl->general->ca;
            try {
                $ca = \OPNsense\PolicyProxy\InspectionCa::byRef($caRef);
                if ($ca === null || empty($ca['usable'])) {
                    $result['effective'] = 'certificate';
                }
            } catch (\Throwable $e) {
                $result['effective'] = 'deep';
            }
            if ($result['effective'] === 'deep') {
                [$result['exempt'], $result['exempt_reason']] = $this->exemptVerdict($ssl);
            }
        }
        /* the policy's proxy listener (profile combination), for the helper's own verdict */
        try {
            $sel = \OPNsense\Policy\Inspection::selection($this->q['policy_node']);
            if ($mdl !== null && $sel['proxy'] !== null) {
                $key = \OPNsense\PolicyProxy\Listeners::key(...$sel['proxy']);
                foreach (\OPNsense\PolicyProxy\Listeners::rows($mdl) as $row) {
                    if ($row['key'] === $key) {
                        $result['listener'] = $row;
                    }
                }
            }
        } catch (\Throwable $e) {
            $result['listener'] = null;
        }
        $this->memo['proxyssl'] = $result;
        return $result;
    }

    /** urlcheck.py exempt_verdict(): exempt hosts first, then exempt categories of the host (no path) */
    private function exemptVerdict($ssl): array
    {
        $host = $this->q['host'];
        foreach (self::split((string)$ssl->exempt_hosts) as $pattern) {
            $pattern = strtolower($pattern);
            if ((strpos($pattern, '*') !== false && fnmatch($pattern, $host)) || self::hostMatches($host, ltrim($pattern, '*.'))) {
                return [true, sprintf(gettext('exempt host %s'), $pattern)];
            }
        }
        $data = $this->categoryData(false);
        $cats = [];
        foreach ($data['keys'] ?? [] as $k) {
            $cats = array_merge($cats, $k['categories']);
        }
        $hit = array_intersect($cats, self::split((string)$ssl->exempt_categories));
        if (!empty($hit)) {
            $cat = self::winner($hit, $data['bits'] ?? []);
            return [true, sprintf(gettext('exempt category %s'), $this->webLabel($cat))];
        }
        return [false, ''];
    }

    private function webLabel(string $cat): string
    {
        if (!isset($this->memo['weblabels'])) {
            try {
                $this->memo['weblabels'] = \OPNsense\PolicyProxy\Catalog::labels();
            } catch (\Throwable $e) {
                $this->memo['weblabels'] = [];
            }
        }
        return $cat === '' ? gettext('Unrated') : ($this->memo['weblabels'][$cat] ?? $cat);
    }

    /**
     * Verdict of one web filter profile.
     * @param object $wf profile node
     * @param string $mode flow|proxy
     * @param bool $decrypted the full URL is visible (plain http, or https with deep inspection and no exemption)
     * @return array [verdict, because, chain]
     */
    private function webVerdict($wf, string $mode, bool $decrypted): array
    {
        $host = $this->q['host'];
        $path = $decrypted ? $this->q['path'] : '';
        $chain = [];
        /* flow-based: categories of the host index only (no URL prefixes); proxy: URL prefixes when decrypted */
        $data = $this->categoryData($mode === 'proxy' && $decrypted && $path !== '');
        $bits = $data['bits'] ?? [];
        $cats = [];
        foreach ($data['keys'] ?? [] as $k) {
            $cats = array_merge($cats, $k['categories']);
        }
        $cats = self::orderCats($cats, $bits);
        /* one category per site: broad buckets only count when the site has no specific category */
        $specific = array_values(array_diff($cats, self::BROAD));
        $dropped = !empty($specific) ? array_values(array_intersect($cats, self::BROAD)) : [];
        $cats = !empty($specific) ? $specific : $cats;
        /* Web Category Overrides: the most specific override replaces the list categories */
        $override = $data['override'] ?? null;
        $original = $cats;
        $sets = [
            'block' => self::split((string)$wf->block_categories), 'authenticate' => self::split((string)$wf->auth_categories),
            'warning' => self::split((string)$wf->warning_categories), 'monitor' => self::split((string)$wf->monitor_categories),
        ];
        $actionOf = function ($cat) use ($sets) {
            foreach ($sets as $action => $list) {
                if (in_array($cat, $list, true)) {
                    return $action;
                }
            }
            return 'allow';
        };
        if ($override !== null) {
            $chain[] = self::c('info', sprintf(gettext('Rated by local override: %s → %s (original category: %s)'),
                $override['url'], $this->webLabel($override['category']),
                empty($original) ? gettext('Unrated') : implode(', ', array_map(fn($c) => $this->webLabel($c), $original))),
                self::ratingLink($override)) + ['rating' => 'override'];
            $cats = [$override['category']];
            $bits[] = $override['category'];
        } elseif (!($data['database'] ?? false)) {
            $chain[] = self::c('warn', gettext('The web category database is not installed: no category is known.'));
        } elseif (empty($cats)) {
            $chain[] = self::c('info', sprintf(gettext('%s is not rated (no category in the database)'), $host));
        } else {
            $lines = [];
            foreach ($data['keys'] as $k) {
                $lines[] = sprintf('%s %s: %s', $k['kind'] === 'url' ? gettext('URL') : gettext('domain'), $k['key'],
                    implode(', ', array_map(fn($c) => $this->webLabel($c) . ' → ' . $actionOf($c), $k['categories'])));
            }
            $chain[] = self::c('info', sprintf(gettext('Rated: %s'),
                implode(', ', array_map(fn($c) => $this->webLabel($c), $cats)))) + ['lines' => $lines];
            if (!empty($dropped)) {
                $chain[] = self::c('skip', sprintf(gettext('Also listed as %s: broad lists are ignored when the site has a more specific category (security categories always count).'),
                    implode(', ', array_map(fn($c) => $this->webLabel($c), $dropped))));
            }
        }
        /* URL filter entries first (first match decides) */
        $rules = \OPNsense\PolicyProxy\PolicyProxy::parseUrlFilter((string)$wf->url_filter);
        foreach ($rules as $i => [$action, $kind, $pattern]) {
            if (self::urlRuleMatches($kind, $pattern, $host, $path)) {
                $chain[] = self::c($action === 'block' ? 'deny' : 'ok', sprintf(gettext('URL filter entry #%d matches: %s %s %s'),
                    $i + 1, $action, $kind, $pattern));
                $verdict = ['block' => 'block', 'monitor' => 'monitor', 'allow' => 'allow'][$action] ?? 'allow';
                $chain[] = self::c('info', gettext('URL filter entries decide before the categories (an "allow" entry exempts the URL from the category actions).'));
                return [$verdict, sprintf(gettext('URL filter %s'), $pattern), $chain];
            }
        }
        if (!empty($rules)) {
            $chain[] = self::c('skip', sprintf(gettext('No URL filter entry matches (%d checked)'), count($rules)) .
                (!$decrypted && $this->q['path'] !== '' ? ' ' . gettext('- the path is not visible without decryption') : ''));
        }
        $flowNoPage = $mode === 'flow';
        $proxyNoPage = $mode === 'proxy' && !$decrypted && $this->q['scheme'] === 'https';
        foreach (['block', 'authenticate', 'warning', 'monitor'] as $action) {
            $hit = array_values(array_intersect($cats, $sets[$action]));
            if (empty($hit)) {
                continue;
            }
            $cat = self::winner($hit, $bits);
            $label = $this->webLabel($cat);
            $why = sprintf(gettext('category %s'), $label);
            if (count($hit) > 1 || count($cats) > 1) {
                $chain[] = self::c('info', sprintf(gettext('Category actions are checked in the order block, authenticate, warning, monitor (broad categories like %s only count when the site has no specific category): %s'),
                    implode(', ', array_map(fn($c) => $this->webLabel($c), self::BROAD)), $label));
            }
            if ($action === 'block') {
                if ((string)$wf->override === '1' && $mode === 'proxy') {
                    $who = (string)$wf->override_auth === 'password' ? gettext('the override password') :
                        sprintf(gettext('a sign-in of the groups %s'), (string)$wf->override_groups ?: '-');
                    $chain[] = self::c('warn', sprintf(gettext('Blocked category %s: the override page allows %s to open it for %s (%s).'),
                        $label, $who, (string)$wf->override_duration ?: '15m', (string)$wf->override_target === 'domain' ? gettext('this domain') : gettext('this category')));
                    if ($proxyNoPage) {
                        $chain[] = self::c('deny', gettext('Without decryption no page can be shown: the connection is ended unless the device already holds an override.'));
                    }
                    return ['override', $why, $chain];
                }
                $chain[] = self::c('deny', sprintf(gettext('Category %s is blocked by the profile'), $label));
                return ['block', $why, $chain];
            }
            if ($action === 'monitor') {
                $chain[] = self::c('ok', sprintf(gettext('Category %s is monitored: allowed and logged'), $label));
                return ['monitor', $why, $chain];
            }
            if ($flowNoPage) {
                $chain[] = self::c('deny', sprintf(gettext('Category %s has the action %s: flow-based inspection can not show a page, it is enforced as block.'),
                    $label, $action === 'warning' ? gettext('Warning') : gettext('Authenticate')));
                return ['block', $why, $chain];
            }
            if ($action === 'authenticate') {
                $groups = \OPNsense\PolicyProxy\PolicyProxy::parseAuthGroups((string)$wf->auth_category_groups)[$cat] ??
                    self::split(str_replace('|', ',', (string)$wf->auth_groups));
                $chain[] = self::c('warn', sprintf(gettext('Category %s requires authentication: members of %s may sign in, the access then lasts %s (%s).'),
                    $label, empty($groups) ? gettext('any group') : implode(', ', $groups), (string)$wf->warn_duration ?: '5m',
                    (string)$wf->warning_prompt === 'per-domain' ? gettext('per domain') : gettext('per category')));
            } else {
                $chain[] = self::c('warn', sprintf(gettext('Category %s shows the warning page; Proceed allows it for %s (%s).'),
                    $label, (string)$wf->warn_duration ?: '5m',
                    (string)$wf->warning_prompt === 'per-domain' ? gettext('per domain') : gettext('per category')));
            }
            if ($proxyNoPage) {
                $chain[] = self::c('deny', gettext('Without decryption no page can be shown: the connection is ended unless the device already passed the page (e.g. over plain HTTP).'));
                return ['block', $why, $chain];
            }
            return [$action, $why, $chain];
        }
        $quota = \OPNsense\PolicyProxy\PolicyProxy::parseQuota((string)$wf->quota);
        foreach ($cats as $cat) {
            if (isset($quota[$cat]) && $mode === 'proxy') {
                $chain[] = self::c('info', sprintf(gettext('Category %s has a daily time quota of %d minutes per device.'), $this->webLabel($cat), $quota[$cat]));
            }
        }
        $cat = self::winner($cats, $bits);
        $chain[] = self::c('ok', sprintf(gettext('No category of the host is blocked, warned, authenticated or monitored: allowed (%s)'), $this->webLabel($cat)));
        return ['allow', sprintf(gettext('category %s'), $this->webLabel($cat)), $chain];
    }

    /** edit page of a rating override (by uuid), or a new override prefilled with the URL */
    private static function ratingLink(?array $override, string $url = ''): string
    {
        if ($override !== null && !empty($override['uuid'])) {
            return '/ui/policy_rating/overrides#edit=' . rawurlencode($override['uuid']);
        }
        return '/ui/policy_rating/overrides#new=' . rawurlencode($override['url'] ?? $url);
    }

    private function webCard(): ?array
    {
        $card = ['id' => 'webfilter', 'title' => gettext('Web Filter'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        $uuid = $this->selected('webfilter');
        if (($skip = $this->noProfile($card, $uuid)) !== null) {
            return $skip;
        }
        $mdl = self::model('OPNsense\\PolicyProxy\\PolicyProxy');
        if ($mdl === null) {
            $card['headline'] = gettext('The web filter module is not installed.');
            return $card;
        }
        $port = $this->q['port'];
        if (!in_array($port, [80, 443], true) && $this->q['mode'] !== 'all') {
            $card['headline'] = sprintf(gettext('Port %d is not web traffic: the web filter only sees ports 80 and 443.'), $port);
            return $card;
        }
        if ($this->q['mode'] === 'all') {
            $card['verdict'] = 'info';
            $card['headline'] = gettext('Verdict of every web filter profile (proxy-based with deep inspection, and flow-based)');
            foreach (self::items($mdl, 'webfilters.webfilter') as $puuid => $wf) {
                $decrypted = true;
                [$pv, $pb] = $this->webVerdict($wf, 'proxy', $decrypted);
                [$fv, $fb] = $this->webVerdict($wf, 'flow', $this->q['scheme'] === 'http');
                $card['rows'][] = ['profile' => (string)$wf->name, 'link' => self::link('webfilter', $puuid),
                    'verdicts' => [['label' => gettext('Proxy'), 'verdict' => $pv, 'because' => $pb],
                        ['label' => gettext('Flow'), 'verdict' => $fv, 'because' => $fb]]];
            }
            return $card;
        }
        $wf = self::node($mdl, 'webfilters.webfilter.' . $uuid);
        if ($wf === null) {
            $card['headline'] = gettext('The selected web filter profile does not exist.');
            return $card;
        }
        $card['profile'] = ['name' => (string)$wf->name, 'uuid' => $uuid, 'link' => self::link('webfilter', $uuid)];
        $mode = $this->q['inspection'];
        $https = $this->q['scheme'] === 'https';
        $decrypted = !$https;
        if ($mode === 'proxy') {
            $ssl = $this->proxySsl();
            if ($https && $ssl['effective'] === 'none') {
                $card['headline'] = gettext('HTTPS is not redirected to the proxy (no SSL inspection profile): the web filter does not see this connection.');
                $card['chain'][] = self::c('skip', gettext('Proxy-based policies send HTTPS to the proxy only with certificate or deep inspection.'), self::link('ssl_proxy', $ssl['uuid']));
                return $card;
            }
            if ($https) {
                $decrypted = $ssl['effective'] === 'deep' && !$ssl['exempt'];
                $card['chain'][] = self::c('info', $decrypted ? gettext('Proxy-based, HTTPS decrypted (deep inspection): host, path and query are checked.') :
                    ($ssl['exempt'] ? sprintf(gettext('Proxy-based, HTTPS not decrypted (%s): only the server name is checked, paths are ignored.'), $ssl['exempt_reason']) :
                        gettext('Proxy-based, certificate inspection: only the server name is checked, paths are ignored.')));
            } else {
                $card['chain'][] = self::c('info', gettext('Proxy-based, plain HTTP: host, path and query are checked.'));
            }
        } else {
            $card['chain'][] = self::c('info', $https ? gettext('Flow-based: only the TLS server name (SNI) is checked, paths are ignored; warning and authenticate act as block.') :
                gettext('Flow-based, plain HTTP: host and path are checked; categories come from the host index (no URL prefixes).'));
            $card['chain'][] = self::c('info', gettext('Flow-based web filtering drops QUIC: browsers fall back to TLS, where the server name is filtered.'));
        }
        [$verdict, $because, $chain] = $this->webVerdict($wf, $mode, $decrypted);
        $card['chain'] = array_merge($card['chain'], $chain);
        $card['verdict'] = $verdict;
        $card['because'] = trim(sprintf(gettext('profile %s'), (string)$wf->name) . ($because !== '' ? ', ' . $because : ''));
        $card['headline'] = $this->verdictText($verdict) . ($because !== '' ? ': ' . $because : '');
        /* safe search */
        $host = $this->q['host'];
        if ((string)$wf->safe_search === '1' && preg_match('/(^|\.)(google\.[a-z]{2,3}(\.[a-z]{2})?|bing\.com|duckduckgo\.com|yandex\.[a-z]{2,3}(\.[a-z]{2})?)$/', $host)) {
            $card['chain'][] = self::c('info', $mode === 'proxy' && $decrypted ? gettext('Safe search: searches on this host are rewritten with the search engine\'s safe search parameter.') :
                gettext('Safe search is on, but searches are only rewritten by the proxy with decryption.'));
        }
        if (in_array((string)$wf->youtube_restrict, ['strict', 'moderate'], true) && preg_match('/(^|\.)(youtube\.com|youtube-nocookie\.com|youtubei\.googleapis\.com|youtube\.googleapis\.com)$/', $host)) {
            $card['chain'][] = self::c('info', sprintf(gettext('YouTube restricted mode (%s): the proxy adds the restriction header to decrypted requests.'), (string)$wf->youtube_restrict));
        }
        $ovr = $this->categoryData($mode === 'proxy' && $decrypted && $this->q['path'] !== '')['override'] ?? null;
        $target = $host . ($decrypted ? $this->q['path'] : '');
        if ($ovr !== null) {
            $card['rated_by'] = 'override';
            $card['override'] = $ovr;
            $orig = [];
            foreach ($this->categoryData($mode === 'proxy' && $decrypted && $this->q['path'] !== '')['keys'] ?? [] as $k) {
                $orig = array_merge($orig, $k['categories']);
            }
            $orig = array_values(array_unique($orig));
            $specificOrig = array_values(array_diff($orig, self::BROAD));
            $orig = !empty($specificOrig) ? $specificOrig : $orig;
            $card['headline'] .= ' ' . sprintf(gettext('(rated by local override, original category: %s)'),
                empty($orig) ? gettext('Unrated') : implode(', ', array_map(fn($c) => $this->webLabel($c), $orig)));
            $card['chain'][] = self::c('info', sprintf(gettext('Edit the local rating override of %s'), $ovr['url']), self::ratingLink($ovr)) + ['action' => 'override_rating'];
            $card['rating_link'] = self::ratingLink($ovr);
        } else {
            $card['chain'][] = self::c('skip', sprintf(gettext('Local rating overrides: none. Override rating of %s'), $host),
                self::ratingLink(null, $target)) + ['action' => 'override_rating'];
            $card['rating_link'] = self::ratingLink(null, $target);
        }
        /* the proxy's own helper, as cross-check */
        if ($mode === 'proxy') {
            $listener = $this->proxySsl()['listener'];
            if ($listener !== null) {
                $url = ($this->q['scheme'] === 'http' ? 'http://' : 'https://') . (strpos($host, ':') !== false ? '[' . $host . ']' : $host) . ($decrypted ? $this->q['path'] : '');
                $res = $this->configd('policy_proxy lookup', [$url, (string)$listener[$https ? 'https_port' : 'http_port']]);
                if (isset($res['block'])) {
                    $card['chain'][] = self::c('info', sprintf(gettext('The proxy\'s filter helper (listener %d) answers: %s'),
                        $listener['http_port'], (string)($res['block'][1] ?? '')) . (($res['block'][0] ?? false) ? ' (' . gettext('blocked') . ')' : ''));
                }
            } else {
                $card['chain'][] = self::c('warn', gettext('No proxy listener for this profile combination yet (not applied).'));
            }
        }
        return $card;
    }

    private function verdictText(string $verdict): string
    {
        return [
            'allow' => gettext('Allow'), 'monitor' => gettext('Monitor'), 'block' => gettext('Block'), 'warning' => gettext('Warning'),
            'authenticate' => gettext('Authenticate'), 'override' => gettext('Block (override possible)'), 'na' => gettext('Not applicable'),
            'info' => gettext('Information'),
        ][$verdict] ?? $verdict;
    }

    /* ----------------------------------------------------------------------------------------- DNS filter */

    private function dnsCard(): ?array
    {
        $card = ['id' => 'dnsfilter', 'title' => gettext('DNS Filter'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        if ($this->q['kind'] !== 'domain') {
            $card['headline'] = gettext('Not applicable to an IP address: the DNS filter judges names.');
            return $this->q['mode'] === 'all' ? null : $card;
        }
        $data = $this->configd('policy_diag lookup dns', [$this->q['host'], $this->q['source'], implode(',', $this->q['cnames'])]);
        if (($data['status'] ?? '') !== 'ok') {
            $card['headline'] = gettext('The DNS filter data could not be read.');
            return $card;
        }
        $catalog = [];
        try {
            foreach (\OPNsense\PolicyDns\Catalog::categories() as $cat) {
                $catalog[$cat['id']] = $cat['name'] ?? $cat['id'];
            }
        } catch (\Throwable $e) {
            $catalog = [];
        }
        $listLabel = fn($bl) => $bl === 'custom' ? gettext('own block entries') : ($bl === 'safesearch' ? gettext('safe search') :
            (str_starts_with((string)$bl, 'rating:') ? sprintf(gettext('local rating override (%s)'), $this->webLabel(substr($bl, 7))) :
            ($catalog[$bl] ?? $bl) . ' (' . $bl . ')'));
        $profileOf = function ($pid) use ($data) {
            $puuid = $data['ids'][$pid]['profile'] ?? '';
            foreach ($data['profiles'] as $p) {
                if ($p['uuid'] === $puuid) {
                    return $p;
                }
            }
            return null;
        };
        $profileVerdict = function (array $p) use ($listLabel) {
            $lists = array_values(array_filter($p['categories'], fn($c) => !$c['monitor'] && !empty($c['hits'])));
            $mon = array_values(array_filter($p['categories'], fn($c) => $c['monitor'] && !empty($c['hits'])));
            if (!$p['enabled']) {
                return ['na', gettext('profile disabled')];
            }
            if (!empty($p['allow_entries'])) {
                return ['allow', sprintf(gettext('allow list %s'), implode(', ', $p['allow_entries']))];
            }
            if (!empty($p['block_entries'])) {
                return ['block', sprintf(gettext('own block entry %s'), implode(', ', $p['block_entries']))];
            }
            if (!empty($lists)) {
                return ['block', sprintf(gettext('list %s'), $lists[0]['id'])];
            }
            if (!empty($mon)) {
                return ['monitor', sprintf(gettext('monitored list %s'), $mon[0]['id'])];
            }
            return ['allow', gettext('not listed')];
        };
        if ($this->q['mode'] === 'all') {
            $card['verdict'] = 'info';
            $card['headline'] = gettext('Verdict of every DNS filter profile on its own (a client with several profiles gets the strictest)');
            foreach ($data['profiles'] as $p) {
                [$v, $b] = $profileVerdict($p);
                $card['rows'][] = ['profile' => $p['name'], 'link' => self::link('dnsfilter', $p['uuid']),
                    'verdicts' => [['label' => '', 'verdict' => $v, 'because' => $b]],
                    'detail' => array_map(fn($c) => sprintf('%s: %s', $c['id'], $c['downloaded'] ?
                        implode(', ', array_map(fn($h) => ($h['wildcard'] ? '*.' : '') . $h['entry'], $c['hits'])) : gettext('list not downloaded')),
                        array_values(array_filter($p['categories'], fn($c) => !empty($c['hits']) || !$c['downloaded'])))];
            }
            return $card;
        }
        /* profiles of the client */
        $client = $data['client'];
        $mine = array_values(array_filter($data['profiles'], fn($p) => $p['client']));
        if ($client === '') {
            $card['chain'][] = self::c('info', gettext('No source given: the decision of the resolver for any client.'));
        } elseif (empty($mine)) {
            $card['chain'][] = self::c('skip', sprintf(gettext('No DNS filter profile applies to %s (no interface DNS service or policy profile covers it).'), $client));
        } else {
            foreach ($mine as $p) {
                $origins = array_map(fn($o) => $o['kind'] === 'interface' ? sprintf(gettext('DNS service of %s'), $o['label']) :
                    ($o['kind'] === 'policy' ? sprintf(gettext('policy %s'), $o['label']) : $o['label']), array_filter($p['origins'], fn($o) => $o['client']));
                $card['chain'][] = self::c('info', sprintf(gettext('Profile %s applies to %s (%s)'), $p['name'], $client, implode(', ', $origins)),
                    self::link('dnsfilter', $p['uuid']));
            }
            if (count($mine) > 1) {
                $card['chain'][] = self::c('info', gettext('Several profiles: a name blocked by any of them is blocked, allow entries only apply within their own profile, the strictest safe search wins.'));
            }
        }
        $sel = $this->selected('dnsfilter');
        if ($sel !== null && $sel !== '' && empty(array_filter($mine, fn($p) => $p['uuid'] === $sel)) && $client !== '') {
            $card['chain'][] = self::c('warn', gettext('The policy\'s DNS filter profile does not cover this source yet (not applied, or the source is not in the policy\'s source addresses).'));
        }
        if (count($mine) === 1) {
            $card['profile'] = ['name' => $mine[0]['name'], 'uuid' => $mine[0]['uuid'], 'link' => self::link('dnsfilter', $mine[0]['uuid'])];
        }
        /* per profile details */
        foreach ($client === '' ? $data['profiles'] : $mine as $p) {
            $lines = [];
            foreach ($p['categories'] as $c) {
                if (!empty($c['hits'])) {
                    $lines[] = sprintf('%s%s: %s', $listLabel($c['id']), $c['monitor'] ? ' [' . gettext('monitor') . ']' : '',
                        implode(', ', array_map(fn($h) => ($h['wildcard'] ? '*.' : '') . $h['entry'], $c['hits'])));
                } elseif (!$c['downloaded']) {
                    $lines[] = sprintf(gettext('%s: list not downloaded yet'), $listLabel($c['id']));
                }
            }
            foreach ($p['block_entries'] as $e) {
                $lines[] = sprintf(gettext('own block entry %s'), $e);
            }
            foreach ($p['allow_entries'] as $e) {
                $lines[] = sprintf(gettext('allow list entry %s (this profile only)'), $e);
            }
            $checked = count($p['categories']);
            $card['chain'][] = self::c(empty($lines) ? 'skip' : 'info', sprintf(gettext('Profile %s: %s (%d lists checked)'), $p['name'],
                empty($lines) ? gettext('the name is in none of its lists') : gettext('entries for the name or a parent domain'), $checked),
                self::link('dnsfilter', $p['uuid'])) + ['lines' => $lines];
        }
        /* Web Category Overrides */
        $rating = $data['rating'] ?? null;
        if ($rating !== null && ($rating['kind'] ?? '') !== 'url') {
            $decisions = [];
            foreach ($client === '' ? $data['profiles'] : $mine as $p) {
                if (!empty($p['rating'])) {
                    $decisions[] = sprintf('%s: %s', $p['name'], [
                        'block' => gettext('blocks the category'), 'monitor' => gettext('monitors the category'),
                        'allow' => gettext('allows the category'), 'own' => gettext('own entries decide'),
                    ][$p['rating']] ?? $p['rating']);
                }
            }
            $card['chain'][] = self::c('info', sprintf(gettext('Rated by local override: %s → %s, the category lists do not decide for it'),
                $rating['url'], $this->webLabel($rating['category'])), self::ratingLink($rating)) + ['lines' => $decisions, 'rating' => 'override'];
            $card['rated_by'] = 'override';
            $card['rating_link'] = self::ratingLink($rating);
        } else {
            $card['rating_link'] = self::ratingLink(null, $this->q['host']);
        }
        /* the resolver's decision */
        $d = $data['decision'];
        if ($d === null) {
            $card['chain'][] = self::c('warn', gettext('The resolver has no block list loaded: no DNS filtering.'));
            $card['verdict'] = 'allow';
            $card['headline'] = gettext('Allow: no block list loaded');
            return $card;
        }
        $p = isset($d['policy']) ? $profileOf($d['policy']) : null;
        if ($d['action'] === 'block') {
            $pname = $p['name'] ?? ($data['policies'][$d['policy']]['description'] ?? '');
            $ans = $d['rcode'] === 'NXDOMAIN' ? 'NXDOMAIN' : sprintf(gettext('the address %s'), $d['address']);
            $card['chain'][] = self::c('deny', sprintf(gettext('The resolver blocks the name: %s is listed%s in %s, answer %s'), $d['listed'],
                $d['listed'] !== $this->q['host'] ? ' ' . gettext('(parent domain, wildcard)') : '', $listLabel($d['bl']), $ans),
                $p !== null ? self::link('dnsfilter', $p['uuid']) : null);
            $card['verdict'] = 'block';
            if ($p !== null) {
                $card['profile'] = ['name' => $p['name'], 'uuid' => $p['uuid'], 'link' => self::link('dnsfilter', $p['uuid'])];
            }
            $isRating = str_starts_with((string)$d['bl'], 'rating:');
            $card['because'] = $isRating ? sprintf(gettext('profile %s, rated %s by local override'), $pname, $this->webLabel(substr($d['bl'], 7))) :
                sprintf(gettext('profile %s, list %s'), $pname, $d['bl']);
            $card['headline'] = sprintf(gettext('Block (%s): %s'), $ans, $card['because']);
            if ($isRating) {
                $card['chain'][] = self::c('info', gettext('Re-rated domains a profile blocks are in its "forced" list: another profile\'s allow entry does not unblock them, the profile\'s own allow list does.'));
            } elseif (str_ends_with($data['policies'][$d['policy']]['description'] ?? '', '(forced)')) {
                $card['chain'][] = self::c('info', gettext('Blocked through the profile\'s "forced" list: another profile\'s allow entry or safe search answer does not unblock it.'));
            }
        } elseif ($d['action'] === 'safesearch') {
            $card['chain'][] = self::c('warn', sprintf(gettext('Answered with the address %s of the restricted service (safe search / YouTube restriction of profile %s).'),
                $d['address'], $p['name'] ?? ''));
            $card['verdict'] = 'monitor';
            $card['because'] = gettext('safe search');
            $card['headline'] = sprintf(gettext('Rewritten: safe search answer %s'), $d['address']);
        } elseif (($d['reason'] ?? '') === 'passlist' && str_starts_with((string)($d['bl'] ?? ''), 'rating:')) {
            $card['chain'][] = self::c('ok', sprintf(gettext('Re-rated to %s by a local override: profile %s allows this category'),
                $this->webLabel(substr($d['bl'], 7)), $p['name'] ?? ''), $p !== null ? self::link('dnsfilter', $p['uuid']) : null);
            $card['verdict'] = 'allow';
            $card['headline'] = sprintf(gettext('Allow: rated %s by local override'), $this->webLabel(substr($d['bl'], 7)));
        } elseif (($d['reason'] ?? '') === 'passlist') {
            $card['chain'][] = self::c('ok', sprintf(gettext('Listed in %s, but the allow list of profile %s allows it'), $listLabel($d['bl']), $p['name'] ?? ''),
                $p !== null ? self::link('dnsfilter', $p['uuid']) : null);
            $card['verdict'] = 'allow';
            $card['headline'] = sprintf(gettext('Allow: allow list of profile %s'), $p['name'] ?? '');
        } else {
            $card['verdict'] = 'allow';
            $card['headline'] = gettext('Allow: the name is not listed for this client');
            $card['chain'][] = self::c('ok', gettext('The resolver answers normally.'));
            foreach ($data['cname_decisions'] as $cd) {
                if (in_array($cd['action'], ['block', 'safesearch'], true)) {
                    $cp = $profileOf($cd['policy']);
                    $card['chain'][] = self::c('deny', sprintf(gettext('The answer\'s alias (CNAME) %s is listed in %s: the resolver blocks the answer'),
                        $cd['name'], $listLabel($cd['bl'])));
                    $card['verdict'] = 'block';
                    $card['because'] = sprintf(gettext('profile %s, alias %s, list %s'), $cp['name'] ?? '', $cd['name'], $cd['bl']);
                    $card['headline'] = sprintf(gettext('Block: %s'), $card['because']);
                    break;
                }
            }
        }
        $other = array_values(array_filter($data['listed'], fn($l) => !$l['clients'] && $l['applies']));
        if (!empty($other)) {
            $card['chain'][] = self::c('skip', sprintf(gettext('Also listed for other clients: %s'), implode(', ',
                array_unique(array_map(fn($l) => $l['description'] . ' / ' . $l['bl'], $other)))));
        }
        /* cache */
        $cache = gettext('Listed names are never cached by the resolver (the filter decides on every query), so a block takes effect immediately.');
        if ($data['flush_all']) {
            $cache .= ' ' . gettext('The list changed in the last minutes: the resolver cache is flushed after each rebuild.');
        } elseif ($d['action'] === 'pass') {
            $cache .= ' ' . gettext('A name that is not listed may be answered from the cache; clients also cache answers for their TTL.');
        }
        $card['chain'][] = self::c('info', $cache, null) + ['lines' => [
            sprintf(gettext('Block list built %s, %s MB'), $data['list']['mtime'] ? date('Y-m-d H:i', $data['list']['mtime']) : '-',
                number_format(($data['list']['size'] ?? 0) / 1048576, 1)),
            gettext('Applies to clients using this firewall as DNS server; encrypted DNS (DoH / DoT) bypasses it (Application Control "DNS over HTTPS / TLS").'),
        ]];
        return $card;
    }

    /* -------------------------------------------------------------------------------- application control */

    private function appMatches(): array
    {
        if (isset($this->memo['apps'])) {
            return $this->memo['apps'];
        }
        $apps = [];
        try {
            $apps = \OPNsense\PolicyAppControl\Catalogue::apps();
        } catch (\Throwable $e) {
            $apps = [];
        }
        $host = $this->q['kind'] === 'domain' ? $this->q['host'] : $this->reverseName();
        $services = [];
        foreach ($this->q['isdb'] as $res) {
            foreach ($res['services'] ?? [] as $svc) {
                $services[$svc['name']] = true;
            }
        }
        $found = [];
        foreach ($apps as $id => $app) {
            $best = null;
            foreach ($app['domains'] ?? [] as $pattern) {
                $kind = 'domain';
                $name = strtolower($pattern);
                if (str_starts_with($name, '=')) {
                    $kind = 'exact';
                    $name = substr($name, 1);
                } elseif (str_starts_with($name, '*.')) {
                    $kind = 'sub';
                    $name = substr($name, 2);
                }
                $ok = $host !== '' && ($kind === 'exact' ? $host === $name : ($kind === 'sub' ? str_ends_with($host, '.' . $name) : self::hostMatches($host, $name)));
                if ($ok) {
                    $score = strlen($name) * 4 + ['exact' => 3, 'domain' => 2, 'sub' => 1][$kind];
                    if ($best === null || $score > $best['score']) {
                        $best = ['score' => $score, 'how' => $this->q['kind'] === 'domain' ? 'name' : 'rdns', 'pattern' => $pattern];
                    }
                }
            }
            foreach ($app['isdb'] ?? [] as $svc) {
                if (isset($services[$svc]) && $best === null) {
                    $best = ['score' => 0, 'how' => 'isdb', 'pattern' => $svc];
                }
            }
            if ($best !== null) {
                $found[] = $best + ['app' => $app];
            }
        }
        usort($found, fn($a, $b) => $b['score'] <=> $a['score']);
        $this->memo['apps'] = $found;
        return $found;
    }

    /** reverse DNS name of an address target (firewall resolver), '' when none */
    private function reverseName(): string
    {
        if (!isset($this->memo['rdns'])) {
            $this->memo['rdns'] = '';
            if ($this->q['kind'] === 'ip') {
                $res = $this->configd('policy_report ipinfo rdns', [$this->q['ip']], 10);
                $name = (string)(($res['names'] ?? [])[0] ?? '');
                $name = strtolower(rtrim($name, '.'));
                $this->memo['rdns'] = preg_match('/^[a-z0-9_.-]{1,253}$/', $name) ? $name : '';
            }
        }
        return $this->memo['rdns'];
    }

    /** appctl.py resolve(): override > filter overrides (first match) > category action > allow */
    private static function appAction($profile, array $app): array
    {
        $overrides = self::pairs((string)$profile->overrides);
        if (isset($overrides[$app['id']])) {
            return [$overrides[$app['id']], gettext('application override')];
        }
        $filters = json_decode((string)$profile->filters, true);
        foreach (is_array($filters) ? $filters : [] as $i => $flt) {
            if (!is_array($flt) || !in_array($flt['action'] ?? '', ['allow', 'monitor', 'block', 'reset'], true)) {
                continue;
            }
            $ok = true;
            foreach (['risk', 'popularity'] as $key) {
                $wanted = array_map('intval', array_filter((array)($flt[$key] ?? []), fn($x) => ctype_digit((string)$x)));
                if (!empty($wanted) && !in_array((int)($app[$key] ?? 0), $wanted, true)) {
                    $ok = false;
                }
            }
            foreach (['technology', 'behavior'] as $key) {
                $wanted = (array)($flt[$key] ?? []);
                if (!empty($wanted) && empty(array_intersect($wanted, (array)($app[$key] ?? [])))) {
                    $ok = false;
                }
            }
            foreach (['vendor', 'category'] as $key) {
                $wanted = array_map('strtolower', (array)($flt[$key] ?? []));
                if (!empty($wanted) && !in_array(strtolower((string)($app[$key] ?? '')), $wanted, true)) {
                    $ok = false;
                }
            }
            if ($ok) {
                return [$flt['action'], sprintf(gettext('filter override #%d'), $i + 1)];
            }
        }
        $cats = self::pairs((string)$profile->categories);
        if (isset($cats[$app['category'] ?? ''])) {
            return [$cats[$app['category']], sprintf(gettext('category action (%s)'), $app['category'])];
        }
        return ['allow', gettext('default (allow)')];
    }

    private static function appVerdict(string $action): string
    {
        return in_array($action, ['block', 'reset'], true) ? 'block' : ($action === 'monitor' ? 'monitor' : 'allow');
    }

    private function appCard(): ?array
    {
        $card = ['id' => 'appcontrol', 'title' => gettext('Application Control'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        $uuid = $this->selected('appcontrol');
        if (($skip = $this->noProfile($card, $uuid)) !== null) {
            return $skip;
        }
        $mdl = self::model('OPNsense\\PolicyAppControl\\PolicyAppControl');
        if ($mdl === null) {
            $card['headline'] = gettext('Application Control is not installed.');
            return $card;
        }
        $matches = $this->appMatches();
        $catNames = [];
        try {
            $catNames = \OPNsense\PolicyAppControl\Catalogue::categoryNames();
        } catch (\Throwable $e) {
            $catNames = [];
        }
        $describe = fn($m) => sprintf([
            'name' => gettext('%s (server name %s)'), 'isdb' => gettext('%s (address in internet service %s)'),
            'rdns' => gettext('%s (server name %s, from the address\'s reverse DNS name)'),
        ][$m['how']], $m['app']['name'], $m['pattern']);
        if ($this->q['mode'] === 'all') {
            $card['verdict'] = 'info';
            $card['headline'] = empty($matches) ? gettext('No application of the catalogue matches') :
                sprintf(gettext('Application: %s'), $describe($matches[0]));
            foreach (self::items($mdl, 'profiles.profile') as $puuid => $profile) {
                $row = ['profile' => (string)$profile->name, 'link' => self::link('appcontrol', $puuid), 'verdicts' => []];
                if (!empty($matches)) {
                    [$action, $why] = self::appAction($profile, $matches[0]['app']);
                    $row['verdicts'][] = ['label' => '', 'verdict' => self::appVerdict($action), 'because' => $action . ', ' . $why];
                } else {
                    $row['verdicts'][] = ['label' => '', 'verdict' => 'allow', 'because' => gettext('not identified')];
                }
                $card['rows'][] = $row;
            }
            return $card;
        }
        $profile = self::node($mdl, 'profiles.profile.' . $uuid);
        if ($profile === null) {
            $card['headline'] = gettext('The selected Application Control profile does not exist.');
            return $card;
        }
        $card['profile'] = ['name' => (string)$profile->name, 'uuid' => $uuid, 'link' => self::link('appcontrol', $uuid)];
        if ($this->q['inspection'] === 'proxy') {
            $card['chain'][] = self::c('info', gettext('Proxy-based policy: the inspection instance sees the proxy\'s own connections (server name) and, with deep inspection, the decrypted requests; other services flow-based.'));
        } else {
            $card['chain'][] = self::c('info', gettext('Flow-based: identified by the TLS / QUIC server name, HTTP host, detected protocol, signatures and internet service addresses.'));
        }
        if ($this->q['kind'] === 'ip' && $this->reverseName() !== '') {
            $card['chain'][] = self::c('info', sprintf(gettext('Reverse DNS name of %s: %s (a client that uses this server name is identified by it)'),
                $this->q['ip'], $this->reverseName()));
        }
        $port = (int)$this->q['port'];
        if (!in_array($port, [80, 443], true)) {
            $byPort = [];
            foreach (\OPNsense\PolicyAppControl\Catalogue::apps() as $app) {
                foreach ($app['ports'] ?? [] as $spec) {
                    if (preg_match('#^tcp/(\d+)(?:-(\d+))?$#', $spec, $pm) && $port >= (int)$pm[1] && $port <= (int)($pm[2] ?? $pm[1])) {
                        $byPort[] = $app['name'];
                        break;
                    }
                }
            }
            if (!empty($byPort)) {
                $card['chain'][] = self::c('info', sprintf(gettext('Applications using TCP port %d: %s'), $port, implode(', ', array_slice($byPort, 0, 8))));
            }
        }
        if (empty($matches)) {
            $card['verdict'] = 'allow';
            $card['headline'] = gettext('Allow: no application of the catalogue matches');
            $card['chain'][] = self::c('ok', $this->q['kind'] === 'ip' ? gettext('An address alone only identifies applications linked to internet services; the server name is not known.') :
                gettext('No application lists this name; unidentified traffic is allowed.'));
        } else {
            $m = $matches[0];
            [$action, $why] = self::appAction($profile, $m['app']);
            $card['chain'][] = self::c('info', sprintf(gettext('Identified as %s, category %s, risk %s'), $describe($m),
                $catNames[$m['app']['category']] ?? $m['app']['category'], (string)($m['app']['risk'] ?? '-')));
            if (count($matches) > 1) {
                $card['chain'][] = self::c('skip', sprintf(gettext('Also listed by: %s (the more specific name wins)'),
                    implode(', ', array_map($describe, array_slice($matches, 1, 5)))));
            }
            $verdict = self::appVerdict($action);
            $card['chain'][] = self::c($verdict === 'block' ? 'deny' : 'ok', sprintf(gettext('Action %s from the %s'), $action, $why));
            if ($action === 'reset') {
                $card['chain'][] = self::c('info', gettext('Reset: TCP connections get a reset in both directions, UDP is dropped.'));
            }
            $card['verdict'] = $verdict;
            $card['because'] = sprintf(gettext('profile %s, application %s'), (string)$profile->name, $m['app']['name']);
            $card['headline'] = sprintf('%s: %s (%s)', $this->verdictText($verdict), $m['app']['name'], $why);
            if ($m['app']['id'] === 'dns' && (string)$profile->allow_dns === '1') {
                $card['verdict'] = 'allow';
                $card['chain'][] = self::c('ok', gettext('Plain DNS is always allowed ("Always allow DNS (logged)").'));
            }
        }
        $card['chain'][] = self::c('info', (string)$profile->quic === 'block' ? gettext('QUIC is blocked by the profile: browsers fall back to TLS, where the server name is identified.') :
            gettext('QUIC is allowed: QUIC server names are identified as well.'));
        return $card;
    }

    /* ---------------------------------------------------------------------------------------------- IPS */

    private function ipsData(): array
    {
        if (!isset($this->memo['ips'])) {
            $rules = [];
            $profiles = [];
            $truncated = false;
            $targets = $this->q['addresses'];
            $name = $this->q['kind'] === 'domain' ? $this->q['host'] : '';
            foreach ($targets ?: [''] as $i => $addr) {
                $res = $this->configd('policy_diag lookup ips', [$addr, $i === 0 ? $name : '']);
                foreach ($res['rules'] ?? [] as $r) {
                    $rules[$r['sid']] = $r + ['target' => $r['match'] === 'address' ? $addr : $name];
                }
                $profiles = $res['profiles'] ?? $profiles;
                $truncated = $truncated || !empty($res['truncated']);
            }
            $this->memo['ips'] = ['rules' => array_values($rules), 'profiles' => $profiles, 'truncated' => $truncated];
        }
        return $this->memo['ips'];
    }

    private static function ipsVerdict(array $rules, string $puuid): array
    {
        $worst = 'allow';
        $because = '';
        foreach ($rules as $r) {
            $a = $r['profiles'][$puuid]['action'] ?? null;
            if (in_array($a, ['drop', 'reject', 'rejectsrc', 'rejectdst', 'rejectboth'], true)) {
                return ['block', sprintf('sid %d %s', $r['sid'], $r['msg'])];
            }
            if ($a === 'alert' && $worst === 'allow') {
                $worst = 'monitor';
                $because = sprintf('sid %d %s', $r['sid'], $r['msg']);
            }
        }
        return [$worst, $because];
    }

    private function ipsCard(): ?array
    {
        $card = ['id' => 'ips', 'title' => gettext('IPS'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        $uuid = $this->selected('ips');
        if (($skip = $this->noProfile($card, $uuid)) !== null) {
            return $skip;
        }
        $data = $this->ipsData();
        $lines = array_map(fn($r) => sprintf('%s sid %d [%s, %s%s]: %s (%s)', $r['category'], $r['sid'], $r['severity'],
            $r['default_action'], $r['enabled'] ? '' : ', ' . gettext('disabled by default'), $r['msg'], $r['target']), $data['rules']);
        $intro = empty($data['rules']) ? self::c('ok', gettext('No reputation, botnet or domain signature lists this address or name.')) :
            self::c('warn', sprintf(gettext('%d signature(s) list this address or name'), count($data['rules'])) .
                ($data['truncated'] ? ' (' . gettext('first matches only') . ')' : '')) + ['lines' => $lines];
        if ($this->q['mode'] === 'all') {
            $card['verdict'] = 'info';
            $card['headline'] = empty($data['rules']) ? gettext('No signature lists the address or name') : gettext('Action of every IPS profile');
            $card['chain'][] = $intro;
            foreach ($data['profiles'] as $puuid => $name) {
                [$v, $b] = self::ipsVerdict($data['rules'], $puuid);
                $card['rows'][] = ['profile' => $name, 'link' => self::link('ips', $puuid), 'verdicts' => [['label' => '', 'verdict' => $v, 'because' => $b]]];
            }
            return $card;
        }
        $pname = $data['profiles'][$uuid] ?? ($this->profileNames()['ips'][$uuid] ?? $uuid);
        $card['profile'] = ['name' => $pname, 'uuid' => $uuid, 'link' => self::link('ips', $uuid)];
        $card['chain'][] = self::c('info', $this->q['inspection'] === 'proxy' ?
            gettext('Proxy-based policy: IPS inspects the proxy\'s outgoing connections, the decrypted requests (deep inspection) and the non-web services.') :
            gettext('Flow-based: the policy\'s traffic passes the inspection instance of its profile set.'));
        $card['chain'][] = $intro;
        foreach ($data['rules'] as $r) {
            $a = $r['profiles'][$uuid] ?? ['action' => null, 'how' => ''];
            $card['chain'][] = self::c($a['action'] === null ? 'skip' : (in_array($a['action'], ['alert'], true) ? 'warn' : 'deny'),
                sprintf(gettext('sid %d: %s'), $r['sid'], $a['action'] === null ? gettext('not selected by the profile') :
                    sprintf(gettext('%s (%s)'), $a['action'], $a['how'] === 'botnet' ? gettext('botnet setting') : ($a['how'] === 'override' ? gettext('signature override') : gettext('filter')))));
        }
        [$v, $b] = self::ipsVerdict($data['rules'], $uuid);
        $card['verdict'] = $v;
        $card['because'] = sprintf(gettext('profile %s'), $pname) . ($b !== '' ? ', ' . $b : '');
        $card['headline'] = $this->verdictText($v) . ($b !== '' ? ': ' . $b : ': ' . gettext('no listing signature (content signatures need the traffic itself)'));
        try {
            $running = false;
            foreach (\OPNsense\PolicyIps\Engine::instances() as $inst) {
                if (($inst['ips'] ?? '') === $uuid) {
                    $running = true;
                }
            }
            $card['chain'][] = self::c($running ? 'ok' : 'warn', $running ? gettext('An inspection instance runs this profile.') :
                gettext('No inspection instance with this profile is generated yet (apply the policies).'));
        } catch (\Throwable $e) {
            /* IPS module not installed */
        }
        return $card;
    }

    /* ---------------------------------------------------------------------------------------- SSL / SSH */

    private function sslCard(): ?array
    {
        $card = ['id' => 'ssl', 'title' => gettext('SSL/SSH Inspection'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        $uuid = $this->selected('ssl');
        if ($this->q['mode'] === 'all') {
            $card['verdict'] = 'info';
            $card['headline'] = gettext('Decryption / exemption per profile');
            $proxy = self::model('OPNsense\\PolicyProxy\\PolicyProxy');
            foreach (self::items($proxy, 'sslprofiles.ssl') as $puuid => $ssl) {
                $mode = (string)$ssl->mode;
                [$ex, $why] = $mode === 'deep' ? $this->exemptVerdict($ssl) : [false, ''];
                $card['rows'][] = ['profile' => (string)$ssl->name . ' (' . gettext('proxy') . ')', 'link' => self::link('ssl_proxy', $puuid),
                    'verdicts' => [['label' => '', 'verdict' => 'info', 'because' => $mode === 'deep' ? ($ex ? sprintf(gettext('not decrypted: %s'), $why) : gettext('decrypted')) :
                        ($mode === 'certificate' ? gettext('certificate inspection, not decrypted') : gettext('no inspection'))]]];
            }
            $ips = self::model('OPNsense\\PolicyIps\\PolicyIps');
            foreach (self::items($ips, 'certprofiles.profile') as $puuid => $cp) {
                [$v, $b] = $this->certVerdict($cp);
                $card['rows'][] = ['profile' => (string)$cp->name . ' (' . gettext('flow') . ')', 'link' => self::link('ssl_flow', $puuid),
                    'verdicts' => [['label' => '', 'verdict' => $v, 'because' => $b]]];
            }
            return $card;
        }
        if (($skip = $this->noProfile($card, $uuid)) !== null) {
            if ($uuid === '') {
                $skip['headline'] = gettext('No SSL/SSH inspection: encrypted traffic is not inspected; engines only see the server name (flow) or nothing (proxy).');
            }
            return $skip;
        }
        if ($this->q['scheme'] !== 'https') {
            $card['chain'][] = self::c('info', gettext('Plain HTTP: nothing to decrypt.'));
        }
        if ($this->q['inspection'] === 'proxy') {
            $ssl = $this->proxySsl();
            if (!in_array((int)$this->q['port'], [80, 443], true)) {
                $card['headline'] = sprintf(gettext('Port %d does not go through the proxy: not decrypted.'), $this->q['port']);
                return $card;
            }
            if ($ssl['node'] === null) {
                $card['headline'] = gettext('The selected SSL/SSH inspection profile does not exist.');
                return $card;
            }
            $card['profile'] = ['name' => $ssl['name'], 'uuid' => $uuid, 'link' => self::link('ssl_proxy', $uuid)];
            $node = $ssl['node'];
            if ($ssl['mode'] === 'deep' && $ssl['effective'] !== 'deep') {
                $card['chain'][] = self::c('warn', gettext('Deep inspection without a usable CA certificate: only certificate inspection is done.'));
            }
            if ($ssl['effective'] === 'deep') {
                $hosts = self::split((string)$node->exempt_hosts);
                $cats = self::split((string)$node->exempt_categories);
                $card['chain'][] = self::c('info', sprintf(gettext('Exemptions: %d host(s), categories %s'), count($hosts),
                    empty($cats) ? '-' : implode(', ', array_map(fn($c) => $this->webLabel($c), $cats))));
                if ($ssl['exempt']) {
                    $card['verdict'] = 'allow';
                    $card['headline'] = sprintf(gettext('Not decrypted: %s'), $ssl['exempt_reason']);
                    $card['chain'][] = self::c('ok', sprintf(gettext('Exempt (%s): the connection is passed through after the server name check; the server name must resolve to the address the client connects to.'), $ssl['exempt_reason']));
                } else {
                    $card['verdict'] = 'info';
                    $card['headline'] = gettext('Decrypted (deep inspection)');
                    $card['chain'][] = self::c('info', gettext('Not exempt: the proxy decrypts the connection with the inspection CA; the client must trust that CA.'));
                    $card['chain'][] = self::c('info', sprintf(gettext('Untrusted server certificates: %s'), (string)$node->untrusted ?: '-'));
                }
            } elseif ($ssl['effective'] === 'certificate') {
                $card['verdict'] = 'allow';
                $card['headline'] = gettext('Certificate inspection: not decrypted, the server name is checked');
            } else {
                $card['verdict'] = 'na';
                $card['headline'] = gettext('No inspection: HTTPS is not sent to the proxy.');
            }
            $listener = $ssl['listener'];
            if ($listener !== null && $ssl['effective'] === 'deep') {
                $res = $this->configd('policy_proxy lookup', ['https://' . $this->q['host'], (string)$listener['https_port']]);
                if (isset($res['exempt'])) {
                    $card['chain'][] = self::c('info', sprintf(gettext('The proxy\'s helper (listener %d) answers: %s'), $listener['https_port'], (string)($res['exempt'][1] ?? '')));
                }
            }
            return $card;
        }
        $ips = self::model('OPNsense\\PolicyIps\\PolicyIps');
        $cp = self::node($ips, 'certprofiles.profile.' . $uuid);
        if ($cp === null) {
            $card['headline'] = gettext('The selected certificate inspection profile does not exist.');
            return $card;
        }
        $card['profile'] = ['name' => (string)$cp->name, 'uuid' => $uuid, 'link' => self::link('ssl_flow', $uuid)];
        [$v, $b, $chain] = $this->certVerdict($cp, true);
        $card['chain'] = array_merge($card['chain'], $chain);
        $card['verdict'] = $v;
        $card['because'] = sprintf(gettext('profile %s, %s'), (string)$cp->name, $b);
        $card['headline'] = $this->verdictText($v) . ': ' . $b;
        return $card;
    }

    /** certificate inspection (flow): server name block / monitor / exempt lists, then the certificate checks */
    private function certVerdict($cp, bool $chain = false): array
    {
        $host = $this->q['kind'] === 'domain' ? $this->q['host'] : '';
        $steps = [self::c('info', gettext('Flow-based certificate inspection: never decrypts; checks the server name and the server certificate.'))];
        $match = function ($list) use ($host) {
            foreach (self::split((string)$list) as $pattern) {
                $pattern = strtolower($pattern);
                if ($host === '') {
                    return null;
                }
                if (str_starts_with($pattern, '*.') && strpos(substr($pattern, 2), '*') === false) {
                    if (str_ends_with($host, substr($pattern, 1))) {
                        return $pattern;
                    }
                } elseif (strpos($pattern, '*') !== false) {
                    if (fnmatch($pattern, $host)) {
                        return $pattern;
                    }
                } elseif (self::hostMatches($host, $pattern)) {
                    return $pattern;
                }
            }
            return null;
        };
        $checks = sprintf(gettext('expired: %s, invalid: %s, legacy TLS: %s, no server name: %s, QUIC: %s'),
            (string)$cp->expired, (string)$cp->bad_cert, (string)$cp->legacy_tls, (string)$cp->no_sni, (string)$cp->quic);
        if (($p = $match($cp->sni_block)) !== null) {
            $steps[] = self::c('deny', sprintf(gettext('Server name block list: %s'), $p));
            return ['block', sprintf(gettext('server name %s'), $p), $steps];
        }
        if (($p = $match($cp->sni_exempt)) !== null) {
            $steps[] = self::c('ok', sprintf(gettext('Exempt from the certificate checks: %s'), $p));
            return ['allow', sprintf(gettext('exempt %s'), $p), $steps];
        }
        if (($p = $match($cp->sni_monitor)) !== null) {
            $steps[] = self::c('warn', sprintf(gettext('Server name monitor list: %s'), $p));
            $steps[] = self::c('info', $checks);
            return ['monitor', sprintf(gettext('server name %s'), $p), $steps];
        }
        $steps[] = self::c('info', gettext('Not in the server name lists: the certificate checks apply') . ' (' . $checks . ')');
        return ['allow', gettext('certificate checks only'), $steps];
    }

    /* ---------------------------------------------------------------------------------- AntiVirus / files */

    private function avCard(): ?array
    {
        $card = ['id' => 'antivirus', 'title' => gettext('AntiVirus / File Filter'), 'verdict' => 'na', 'headline' => '', 'chain' => []];
        $hash = null;
        if ($this->q['sha256'] !== '') {
            $hash = $this->configd('policy_diag lookup hash', [$this->q['sha256']]);
            $found = $hash['found'] ?? [];
            $names = ['builtin' => gettext('built-in test signatures'), 'feed' => gettext('malware hash feed'), 'learned' => gettext('learned from detections')];
            $card['chain'][] = self::c(empty($found) ? 'ok' : 'deny', empty($found) ? sprintf(gettext('SHA-256 %s is not in the malware hash list (%d feed, %d learned entries).'),
                substr($this->q['sha256'], 0, 16) . '…', $hash['feed_size'] ?? 0, $hash['learned_size'] ?? 0) :
                sprintf(gettext('SHA-256 is listed: %s'), implode('; ', array_map(fn($f) => ($names[$f['source']] ?? $f['source']) .
                    ($f['label'] !== '' ? ' (' . $f['label'] . ')' : ''), $found))));
        }
        $proxy = self::model('OPNsense\\PolicyProxy\\PolicyProxy');
        $uuid = $this->selected('antivirus');
        $ffUuid = $this->selected('filefilter');
        if ($this->q['mode'] === 'all') {
            if ($hash === null) {
                return null;
            }
            $card['verdict'] = empty($hash['found']) ? 'allow' : 'block';
            $card['headline'] = empty($hash['found']) ? gettext('Hash not listed') : gettext('Hash listed: files with it are blocked by every AntiVirus profile scanning their protocol');
            return $card;
        }
        if ($uuid === null) {
            $card['headline'] = gettext('No firewall policy known.');
            return $card;
        }
        $card['headline'] = gettext('Not applicable to a domain or address: files are scanned in the traffic.');
        $av = $uuid !== '' ? self::node($proxy, 'antiviruses.antivirus.' . $uuid) : null;
        $ff = $ffUuid !== '' && $ffUuid !== null ? self::node($proxy, 'filefilters.filefilter.' . $ffUuid) : null;
        if ($av !== null) {
            $card['profile'] = ['name' => (string)$av->name, 'uuid' => $uuid, 'link' => self::link('antivirus', $uuid)];
            $protocols = array_keys(array_filter(['HTTP' => (string)$av->http, 'FTP' => (string)$av->ftp, 'SMTP' => (string)$av->smtp,
                'SMB/CIFS' => (string)$av->cifs], fn($v) => $v === '1'));
            if ($this->q['inspection'] === 'proxy') {
                $ssl = $this->proxySsl();
                $card['chain'][] = self::c('info', sprintf(gettext('Proxy-based AntiVirus scans: %s'), implode(', ', $protocols) ?: '-') . '; ' .
                    ($ssl['effective'] === 'deep' && !$ssl['exempt'] ? gettext('HTTPS downloads of this host are decrypted and scanned.') :
                        gettext('HTTPS downloads of this host are not decrypted: only plain HTTP is scanned.')));
            } else {
                $card['chain'][] = self::c('info', sprintf(gettext('Flow-based AntiVirus: file hashes of %s are compared with the malware hash list%s.'),
                    implode(', ', $protocols) ?: '-', (string)$av->flow_scan === '1' ? ' ' . gettext('and extracted files are scanned by the virus engine') : ''));
            }
            if ($hash !== null && !empty($hash['found'])) {
                $card['verdict'] = 'block';
                $card['because'] = sprintf(gettext('profile %s, listed hash'), (string)$av->name);
                $card['headline'] = gettext('Block: a file with this hash is blocked');
            }
        } else {
            $card['chain'][] = self::c('skip', gettext('No AntiVirus profile on the policy.'));
        }
        if ($ff !== null) {
            $rules = \OPNsense\PolicyProxy\PolicyProxy::parseFileRules((string)$ff->rules);
            $card['chain'][] = self::c('info', sprintf(gettext('File Filter %s'), (string)$ff->name), self::link('filefilter', $ffUuid)) + ['lines' =>
                array_map(fn($r) => sprintf('%s: %s %s over %s (%s)', $r['name'], $r['action'], implode(', ', $r['types']), implode(', ', $r['protocols']), $r['direction']), $rules)];
        }
        return $card;
    }

    /* ------------------------------------------------------------------------- internet services, threats */

    private function isdbCard(): ?array
    {
        $card = ['id' => 'isdb', 'title' => gettext('Internet Service Database'), 'verdict' => 'info', 'headline' => '', 'chain' => []];
        if (empty($this->q['addresses'])) {
            $card['verdict'] = 'na';
            $card['headline'] = gettext('The name has no address.');
            return $card;
        }
        $all = [];
        $groups = [];
        foreach ($this->q['isdb'] as $addr => $res) {
            $services = array_map(fn($s) => $s['name'], $res['services'] ?? []);
            $all = array_merge($all, $services);
            $asn = $res['asn'] ?? null;
            $key = implode(',', $services) . '|' . ($asn['number'] ?? '');
            $groups[$key] = $groups[$key] ?? ['addrs' => [], 'services' => $services, 'asn' => $asn];
            $groups[$key]['addrs'][] = $addr;
        }
        foreach ($groups as $g) {
            $card['chain'][] = self::c(empty($g['services']) ? 'skip' : 'info', sprintf(gettext('%s: %s'), implode(', ', $g['addrs']),
                empty($g['services']) ? gettext('in no internet service') : implode(', ', $g['services'])), '/ui/policy_isdb/database') +
                ['lines' => $g['asn'] ? [sprintf(gettext('AS%s %s, prefix %s'), $g['asn']['number'], $g['asn']['name'], $g['asn']['prefix'])] : []];
        }
        $all = array_values(array_unique($all));
        $card['headline'] = empty($all) ? gettext('No internet service contains the address') : sprintf(gettext('Internet services: %s'), implode(', ', $all));
        /* policies matching by internet service */
        $mdl = self::model('OPNsense\\Policy\\Policy');
        $used = [];
        foreach (self::items($mdl, 'policies.policy') as $puuid => $p) {
            $hit = array_intersect($all, \OPNsense\Policy\Policy::internetServices($p, 'internet_service_dst'));
            if (!empty($hit)) {
                $used[] = sprintf('%s (#%s): %s', (string)$p->name, (string)$p->sequence, implode(', ', $hit));
            }
        }
        if (!empty($used)) {
            $card['chain'][] = self::c('info', gettext('Policies using these services as destination')) + ['lines' => $used];
        }
        return $card;
    }

    private function threatCard(): ?array
    {
        $card = ['id' => 'threat', 'title' => gettext('Threat feeds and reputation'), 'verdict' => 'allow', 'headline' => '', 'chain' => []];
        if (empty($this->q['addresses'])) {
            $card['verdict'] = 'na';
            $card['headline'] = gettext('The name has no address.');
            return $card;
        }
        $listed = [];
        $groups = [];
        foreach ($this->q['addresses'] as $addr) {
            $info = $this->q['ipinfo'][$addr] ?? [];
            $key = json_encode([$info['threats'] ?? [], $info['geo']['country_code'] ?? '', $info['geo']['asn'] ?? '', $info['scope'] ?? '']);
            $groups[$key] = $groups[$key] ?? ['addrs' => [], 'info' => $info];
            $groups[$key]['addrs'][] = $addr;
        }
        foreach ($groups as $group) {
            $addr = implode(', ', $group['addrs']);
            $info = $group['info'];
            $geo = $info['geo'] ?? [];
            $lines = [];
            if (!empty($geo)) {
                $lines[] = sprintf(gettext('Country: %s (%s), %s'), $geo['country'] ?? '-', $geo['country_code'] ?? '-', $geo['continent'] ?? '');
                if (!empty($geo['asn'])) {
                    $lines[] = sprintf(gettext('Network: %s %s'), $geo['asn'], $geo['as_name'] ?? '');
                }
            }
            $lines[] = sprintf(gettext('Scope: %s'), $info['scope'] ?? '-');
            $threats = $info['threats'] ?? [];
            foreach ($threats as $t) {
                $listed[] = is_array($t) ? ($t['table'] ?? $t['name'] ?? json_encode($t)) : (string)$t;
            }
            $card['chain'][] = self::c(empty($threats) ? 'ok' : 'deny', sprintf(gettext('%s: %s'), $addr, empty($threats) ? gettext('in no threat feed') :
                sprintf(gettext('listed in %s'), implode(', ', array_map(fn($t) => is_array($t) ? ($t['table'] ?? $t['name'] ?? '') : (string)$t, $threats)))),
                empty($threats) ? null : '/ui/policy_threat/feeds') + ['lines' => $lines];
            if (in_array($info['scope'] ?? '', ['private', 'reserved', 'loopback', 'link-local', 'bogon'], true)) {
                $card['chain'][] = self::c('info', sprintf(gettext('%s is not a public address (%s): reputation and country data do not apply.'), $addr, $info['scope']));
            }
        }
        $listed = array_values(array_unique(array_filter($listed)));
        if (!empty($this->q['threat_tables'])) {
            $card['chain'][] = self::c('skip', sprintf(gettext('Threat feed tables checked: %s'), implode(', ', $this->q['threat_tables'])));
        }
        if (empty($listed)) {
            $card['headline'] = gettext('Not listed in any threat feed');
            return $card;
        }
        /* firewall policies using the tables */
        $mdl = self::model('OPNsense\\Policy\\Policy');
        $users = [];
        foreach (self::items($mdl, 'policies.policy') as $puuid => $p) {
            $refs = array_merge(explode(',', (string)$p->source), explode(',', (string)$p->destination));
            $hit = array_intersect($listed, $refs);
            if (!empty($hit) && !empty((string)$p->enabled)) {
                $users[] = sprintf('%s (#%s, %s): %s', (string)$p->name, (string)$p->sequence, (string)$p->action, implode(', ', $hit));
            }
        }
        $card['chain'][] = self::c(empty($users) ? 'warn' : 'info', empty($users) ? gettext('No firewall policy uses these threat feeds: listing alone does not block.') :
            gettext('Firewall policies using these threat feeds (the policy trace shows which one matches)')) + ['lines' => $users];
        $card['verdict'] = 'info';
        $card['headline'] = sprintf(gettext('Listed: %s'), implode(', ', $listed)) . (empty($users) ? ' (' . gettext('not used by any policy') . ')' : '');
        $card['because'] = sprintf(gettext('threat feed %s'), implode(', ', $listed));
        $trace = $this->q['trace'];
        if ($trace !== null && ($trace['verdict']['action'] ?? '') === 'deny' && !empty($users)) {
            $card['verdict'] = 'block';
        }
        return $card;
    }

    /* ---------------------------------------------------------------------------------- SD-WAN / routing */

    private function routeCard(?array $trace): ?array
    {
        $card = ['id' => 'route', 'title' => gettext('SD-WAN / routing'), 'verdict' => 'info', 'headline' => '', 'chain' => []];
        if ($trace === null) {
            if ($this->q['mode'] === 'all') {
                return null;
            }
            $card['verdict'] = 'na';
            $card['headline'] = gettext('Not traced (no source or no address of its IP version).');
            return $card;
        }
        foreach ($trace['steps'] as $step) {
            if (in_array($step['id'], ['route', 'sdwan', 'nat', 'session'], true)) {
                $card['chain'][] = self::c($step['status'], $step['title'], $step['link'] ?? null) +
                    ['lines' => array_values(array_filter($step['lines'] ?? [])), 'checks' => $step['checks'] ?? []];
                if ($step['id'] === 'route' || $step['id'] === 'sdwan') {
                    $card['headline'] = $step['title'];
                }
            }
        }
        return $card;
    }
}
