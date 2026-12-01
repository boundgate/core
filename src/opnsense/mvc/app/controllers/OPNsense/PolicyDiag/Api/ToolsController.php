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

namespace OPNsense\PolicyDiag\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Firewall\Util;
use OPNsense\PolicyDiag\ApiSupport;
use OPNsense\PolicyDiag\Environment;

/**
 * Ping, Traceroute and DNS lookup from a selectable source: automatic (routing table), an interface address or an
 * SD-WAN member (its address and the prober's routing table of the member, so the probe really leaves through it).
 *
 *   GET  sources                [{value: "if:<key>" | "sdwan:<uuid>", label, inet: [addr], inet6: [addr], fib}]
 *   POST start                  probe[tool (ping|traceroute), target, family ('' | inet | inet6), source, count, size,
 *                               maxhops, icmp]
 *   GET  read/<id>?offset=      output since offset
 *   POST stop/<id>
 *   POST dns                    dns[name, type, server, family, source]
 */
class ToolsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['sources', 'dns'];

    private function sources(Environment $env): array
    {
        $rows = [];
        foreach ($env->devices as $ifkey => $device) {
            $rows['if:' . $ifkey] = [
                'value' => 'if:' . $ifkey, 'label' => $env->label($ifkey), 'kind' => 'interface',
                'inet' => array_map(fn($a) => $a[0], $env->addresses($ifkey, 'inet')),
                'inet6' => array_map(fn($a) => $a[0], $env->addresses($ifkey, 'inet6')),
                'fib' => 0,
            ];
        }
        foreach ($env->members as $uuid => $member) {
            if (empty($member['enabled']) || !isset($env->devices[$member['interface']])) {
                continue;
            }
            $rows['sdwan:' . $uuid] = [
                'value' => 'sdwan:' . $uuid,
                'label' => sprintf(gettext('SD-WAN member %s'), $env->label($member['interface'])),
                'kind' => 'sdwan', 'zone' => $member['zone_name'] ?? '',
                'inet' => array_map(fn($a) => $a[0], $env->addresses($member['interface'], 'inet')),
                'inet6' => array_map(fn($a) => $a[0], $env->addresses($member['interface'], 'inet6')),
                'gateway' => ['inet' => $member['gateways']['inet']['address'] ?? '', 'inet6' => $member['gateways']['inet6']['address'] ?? ''],
                'fib' => $env->memberFib($uuid),
            ];
        }
        return $rows;
    }

    public function sourcesAction()
    {
        return ['status' => 'ok', 'sources' => array_values($this->sources(new Environment()))];
    }

    /**
     * @return array [source address, fib, errors]
     */
    private function resolveSource(string $value, ?string $family, Environment $env, string $field): array
    {
        if ($value === '') {
            return ['', '', []];
        }
        $sources = $this->sources($env);
        if (!isset($sources[$value])) {
            return [null, null, [$field => gettext('Unknown source.')]];
        }
        $src = $sources[$value];
        $family = $family ?? 'inet';
        $addr = $src[$family][0] ?? null;
        if ($addr === null) {
            return [null, null, [$field => sprintf(gettext('The source has no %s address.'), $family === 'inet' ? 'IPv4' : 'IPv6')]];
        }
        return [$addr, $src['kind'] === 'sdwan' ? (string)$src['fib'] : '', []];
    }

    public function startAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $in = $this->request->getPost('probe');
        $in = is_array($in) ? array_map(fn($v) => is_string($v) ? trim($v) : '', $in) : [];
        $env = new Environment();
        $errors = [];
        $tool = in_array($in['tool'] ?? '', ['ping', 'traceroute'], true) ? $in['tool'] : null;
        if ($tool === null) {
            $errors['probe.tool'] = gettext('Select a tool.');
        }
        $target = ApiSupport::target($in['target'] ?? '');
        if ($target === null) {
            $errors['probe.target'] = gettext('Enter an IP address or a host name.');
        }
        $family = in_array($in['family'] ?? '', ['inet', 'inet6'], true) ? $in['family'] : null;
        if ($target !== null && Util::isIpAddress($target)) {
            $literal = strpos($target, ':') !== false ? 'inet6' : 'inet';
            if ($family !== null && $family !== $literal) {
                $errors['probe.family'] = gettext('The target is of the other IP version.');
            }
            $family = $literal;
        }
        [$source, $fib, $srcErrors] = $this->resolveSource($in['source'] ?? '', $family, $env, 'probe.source');
        $errors = array_merge($errors, $srcErrors);
        $count = ApiSupport::intIn($in['count'] ?? '', 1, 50, 5);
        $size = ApiSupport::intIn($in['size'] ?? '', 0, 8972, 56);
        $maxhops = ApiSupport::intIn($in['maxhops'] ?? '', 1, 64, 30);
        if ($count === null) {
            $errors['probe.count'] = gettext('Enter between 1 and 50.');
        }
        if ($size === null) {
            $errors['probe.size'] = gettext('Enter between 0 and 8972 bytes.');
        }
        if ($maxhops === null) {
            $errors['probe.maxhops'] = gettext('Enter between 1 and 64.');
        }
        if (!empty($errors)) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        $fam = $family === null ? '' : ($family === 'inet6' ? '6' : '4');
        $params = $tool === 'ping' ?
            ['ping', $target, $fam, $source, $fib, $count, $size] :
            ['traceroute', $target, $fam, $source, $fib, $maxhops, !empty($in['icmp']) ? '1' : '0'];
        $result = ApiSupport::run('probe.start', $params);
        if (($result['status'] ?? '') === 'ok') {
            $result['source'] = $source;
            $result['fib'] = $fib;
        }
        return $result;
    }

    public function readAction($id = null)
    {
        if (!ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        $offset = ApiSupport::intIn($this->request->get('offset') ?? '', 0, 1048576, 0) ?? 0;
        return ApiSupport::run('probe.read', [$id, $offset]);
    }

    public function stopAction($id = null)
    {
        if (!$this->request->isPost() || !ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        return ApiSupport::run('probe.stop', [$id]);
    }

    public function dnsAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $in = $this->request->getPost('dns');
        $in = is_array($in) ? array_map(fn($v) => is_string($v) ? trim($v) : '', $in) : [];
        $errors = [];
        $name = ApiSupport::target($in['name'] ?? '');
        if ($name === null) {
            $errors['dns.name'] = gettext('Enter a host name or an IP address (reverse lookup).');
        }
        $type = strtoupper($in['type'] ?? 'A');
        if (!in_array($type, ['A', 'AAAA', 'ANY', 'CAA', 'CNAME', 'DNSKEY', 'DS', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'HTTPS', 'SVCB'], true)) {
            $errors['dns.type'] = gettext('Unknown record type.');
        }
        $server = $in['server'] ?? '';
        if ($server !== '' && (!Util::isIpAddress($server) || strpos($server, '%') !== false)) {
            $errors['dns.server'] = gettext('Enter the IP address of a DNS server.');
        }
        $family = $server !== '' ? (strpos($server, ':') !== false ? 'inet6' : 'inet') : null;
        $env = new Environment();
        [$source, $fib, $srcErrors] = $this->resolveSource($in['source'] ?? '', $family, $env, 'dns.source');
        $errors = array_merge($errors, $srcErrors);
        if (!empty($errors)) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        if ($source !== '' && $server === '') {
            /* a source address needs a server of its family: the first configured upstream would be a guess */
            return ['status' => 'failed', 'validations' => ['dns.server' => gettext('Enter the DNS server to query from this source.')]];
        }
        return ApiSupport::run('dns', [$name, $type === 'PTR' && !Util::isIpAddress($name) ? 'PTR' : $type, $server,
            $family === null ? '' : ($family === 'inet6' ? '6' : '4'), $source, $fib], 20);
    }
}
