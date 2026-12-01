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

namespace OPNsense\PolicyLb;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Translate the virtual servers and health checks into objects of the HAProxy model (os-haproxy): per virtual
 * server one frontend (its addresses and port), one backend (method, persistence, health check) and one server per
 * real server, plus a redirect frontend on port 80 for "HTTP to HTTPS". Generated objects carry the
 * VirtualServers::MARKER in their description and the prefixes lbvs_ / lbhc_ in their names; they are replaced
 * as a whole on every sync, objects made on the stock HAProxy pages stay untouched.
 *
 * Mapping (reference option => HAProxy):
 *  - ldb-method static => balance source, round-robin => roundrobin (equal weights), weighted => roundrobin with
 *    weights, least-session => leastconn, first-alive => balance first (first server by order that is up),
 *    http-host => use-server by Host header (http-host of the real server), other requests round robin
 *  - persistence http-cookie => cookie insert, ssl-session-id => stick on the TLS session id, source-ip => stick on src
 *  - real server status active / standby (backup) / disable; weight, max-connections; holddown-interval => rise
 *  - health checks tcp / http / https natively (inter, timeout check, fall = retry, rise = holddown / interval),
 *    ping and dns by the local health agent (scripts/policy_lb/lb_agent.py, agent-check on 127.0.0.1:AGENT_PORT)
 *  - SSL offloading: TLS on the frontend with the selected certificate; "full" also TLS towards the servers
 *  - preserve client IP: X-Forwarded-For (HTTP types) or PROXY protocol v1 / v2 (TCP based types)
 * @package OPNsense\PolicyLb
 */
class HaproxySync
{
    const AGENT_PORT = 7791;
    const AGENT_PLAN = '/var/db/ospolicy/lb_agent.json';
    const MAPPING_FILE = '/var/db/ospolicy/lb_mapping.json';

    /**
     * @return bool os-haproxy is installed
     */
    public static function available(): bool
    {
        return class_exists('OPNsense\\HAProxy\\HAProxy');
    }

    /**
     * Seconds as HAProxy time
     */
    private static function sec(int $value): string
    {
        return max(1, $value) . 's';
    }

    /**
     * Desired HAProxy objects of the enabled virtual servers.
     * @return array ['frontends' => [], 'backends' => [], 'servers' => [], 'healthchecks' => [], 'agent' => [], 'map' => []]
     *               frontends / backends reference servers and health checks by their name (resolved by apply())
     */
    public static function plan(): array
    {
        $cfg = Config::getInstance()->object();
        $monitors = [];
        foreach ($cfg->xpath('/opnsense/OPNsense/PolicyLb/monitors/monitor') ?: [] as $node) {
            $monitors[(string)$node['uuid']] = [
                'name' => (string)$node->name,
                'type' => (string)$node->type,
                'interval' => max(1, (int)(string)$node->interval),
                'timeout' => max(1, (int)(string)$node->timeout),
                'retry' => max(1, (int)(string)$node->retry),
                'port' => (int)(string)$node->port,
                'http_get' => (string)$node->http_get !== '' ? (string)$node->http_get : '/',
                'http_match' => (string)$node->http_match,
                'http_status' => (string)$node->http_status,
                'http_host' => (string)$node->http_host,
                'dns_protocol' => (string)$node->dns_protocol,
                'dns_request_domain' => (string)$node->dns_request_domain,
                'dns_match_ip' => (string)$node->dns_match_ip,
            ];
        }
        $plan = ['frontends' => [], 'backends' => [], 'servers' => [], 'healthchecks' => [], 'agent' => [], 'map' => []];
        foreach ($cfg->xpath('/opnsense/OPNsense/PolicyLb/vservers/vserver') ?: [] as $node) {
            if ((string)$node->enabled !== '1') {
                continue;
            }
            $name = (string)$node->name;
            $uuid = (string)$node['uuid'];
            $type = (string)$node->type;
            $http = in_array($type, VirtualServers::HTTP_TYPES, true);
            $tls = in_array($type, VirtualServers::TLS_TYPES, true);
            $full = $tls && (string)$node->ssl_mode === 'full';
            $port = (int)(string)$node->port;
            $base = VirtualServers::PREFIX . $name;
            $descr = VirtualServers::MARKER . ' virtual server ' . $name;
            $monitor = $monitors[(string)$node->monitor] ?? null;
            $method = (string)$node->ldb_method;
            $servers = VirtualServers::realServers((string)$node->realservers) ?? [];
            $addresses = VirtualServers::addressList((string)$node->addresses);
            if (empty($addresses) || empty($servers)) {
                continue;
            }

            /* health check: native (tcp / http / https) or the local agent (ping / dns) */
            $hcName = '';
            $agent = false;
            if ($monitor !== null) {
                if (in_array($monitor['type'], ['tcp', 'http', 'https'], true)) {
                    $hcName = VirtualServers::HC_PREFIX . $monitor['name'] . ($full || $monitor['type'] === 'https' ? '_ssl' : '');
                    if (!isset($plan['healthchecks'][$hcName])) {
                        $hc = [
                            'name' => $hcName,
                            'description' => VirtualServers::MARKER . ' health check ' . $monitor['name'],
                            'type' => $monitor['type'] === 'tcp' ? 'tcp' : 'http',
                            'interval' => self::sec($monitor['interval']),
                            'ssl' => $monitor['type'] === 'https' ? 'ssl' : ($monitor['type'] === 'tcp' ? 'nopref' : 'nossl'),
                            'checkport' => $monitor['port'] > 0 ? (string)$monitor['port'] : '',
                        ];
                        if ($monitor['type'] !== 'tcp') {
                            $hc['http_method'] = 'get';
                            $hc['http_uri'] = $monitor['http_get'];
                            $hc['http_version'] = $monitor['http_host'] !== '' ? 'http11' : 'http10';
                            $hc['http_host'] = $monitor['http_host'] !== '' ? $monitor['http_host'] : 'localhost';
                            if ($monitor['http_match'] !== '') {
                                $hc['http_expressionEnabled'] = '1';
                                $hc['http_expression'] = 'string';
                                $hc['http_value'] = $monitor['http_match'];
                            } elseif ($monitor['http_status'] !== '') {
                                $hc['http_expressionEnabled'] = '1';
                                $range = explode('-', $monitor['http_status']);
                                $hc['http_expression'] = count($range) === 2 ? 'rstatus' : 'status';
                                $hc['http_value'] = count($range) === 2 ? '^(' . implode('|', range((int)$range[0], (int)$range[1])) . ')$' : $range[0];
                            }
                        }
                        $plan['healthchecks'][$hcName] = $hc;
                    }
                } else {
                    $agent = true;
                }
            }

            /* real servers, in list order (first alive: the first one that is up) */
            $serverNames = [];
            $useServer = [];
            foreach ($servers as $i => $rs) {
                $sname = sprintf('%s_%d', $base, $i + 1);
                $rport = $rs['port'] ?: $port;
                $advanced = [];
                $checked = $monitor !== null && $rs['healthcheck'] !== 'disable';
                if ($checked) {
                    $holddown = (int)($rs['holddown'] ?? 0);
                    $rise = $holddown > 0 ? (int)ceil($holddown / $monitor['interval']) : 1;
                    if ($agent) {
                        $key = $sname;
                        $plan['agent'][$key] = [
                            'type' => $monitor['type'],
                            'ip' => $rs['ip'],
                            'interval' => $monitor['interval'],
                            'timeout' => $monitor['timeout'],
                            'retry' => $monitor['retry'],
                            'rise' => max(1, $rise),
                            'port' => $monitor['port'] ?: 53,
                            'dns_protocol' => $monitor['dns_protocol'],
                            'domain' => $monitor['dns_request_domain'],
                            'match_ip' => $monitor['dns_match_ip'],
                            'vs' => $name,
                        ];
                        $advanced[] = sprintf(
                            'agent-check agent-addr 127.0.0.1 agent-port %d agent-inter %s agent-send "%s\n"',
                            self::AGENT_PORT,
                            self::sec(min(5, $monitor['interval'])),
                            $key
                        );
                    } else {
                        $advanced[] = 'rise ' . max(1, $rise);
                    }
                } elseif ($monitor !== null && !$agent) {
                    /* health check disabled for this server: always considered up */
                    $advanced[] = 'no-check';
                }
                $server = [
                    'name' => $sname,
                    'description' => $descr . ' real server ' . ($i + 1),
                    'address' => $rs['ip'],
                    'port' => (string)$rport,
                    'mode' => $rs['status'] === 'standby' ? 'backup' : ($rs['status'] === 'disable' ? 'disabled' : 'active'),
                    'weight' => in_array($method, ['weighted', 'http-host'], true) ? (string)$rs['weight'] : '1',
                    'maxConnections' => $rs['max_connections'] > 0 ? (string)$rs['max_connections'] : '',
                    'ssl' => $full ? '1' : '0',
                    'sslVerify' => '0',
                    'advanced' => implode(' ', $advanced),
                ];
                if ($full && $type === 'https') {
                    $server['sslSNIExpr'] = 'req.hdr(host),field(1,:)';
                }
                $plan['servers'][$sname] = $server;
                $serverNames[] = $sname;
                if ($method === 'http-host' && $rs['http_host'] !== '' && $rs['status'] !== 'disable') {
                    $useServer[] = sprintf('use-server %s if { req.hdr(host),field(1,:) -i %s }', $sname, $rs['http_host']);
                }
                $plan['map'][$sname] = ['vs' => $name, 'uuid' => $uuid, 'index' => $i, 'ip' => $rs['ip'], 'port' => $rport,
                    'status' => $rs['status']];
            }

            /* backend */
            $custom = [];
            $algorithm = ['static' => 'source', 'round-robin' => 'roundrobin', 'weighted' => 'roundrobin',
                'least-session' => 'leastconn', 'first-alive' => 'roundrobin', 'http-host' => 'roundrobin'][$method] ?? 'roundrobin';
            if ($method === 'first-alive') {
                $custom[] = 'balance first';
            }
            $custom = array_merge($custom, $useServer);
            $persistence = (string)$node->persistence;
            $expire = (int)(string)$node->persistence_timeout . 'm';
            if ($persistence === 'ssl-session-id') {
                $custom[] = sprintf('stick-table type binary len 32 size 50k expire %s', $expire);
                $custom[] = 'stick on ssl_fc_session_id';
            }
            $header = (string)$node->http_ip_header_name;
            if ($http && (string)$node->http_ip_header === '1' && $header !== '' && strcasecmp($header, 'X-Forwarded-For') !== 0) {
                $custom[] = 'option forwardfor header ' . $header;
            }
            $backend = [
                'name' => $base,
                'description' => $descr,
                'mode' => $http ? 'http' : 'tcp',
                'algorithm' => $algorithm,
                'linkedServers' => $serverNames,
                'healthCheckEnabled' => $hcName !== '' ? '1' : '0',
                'healthCheck' => $hcName,
                'healthCheckLogStatus' => '1',
                'checkInterval' => $monitor !== null ? self::sec($monitor['interval']) : '',
                'healthCheckFall' => $monitor !== null ? (string)$monitor['retry'] : '',
                'healthCheckRise' => '',
                'tuning_timeoutCheck' => $monitor !== null ? self::sec($monitor['timeout']) : '',
                'forwardFor' => $http && (string)$node->http_ip_header === '1' && ($header === '' || strcasecmp($header, 'X-Forwarded-For') === 0) ? '1' : '0',
                'proxyProtocol' => !$http && (string)$node->proxy_protocol !== 'none' ? (string)$node->proxy_protocol : '',
                'persistence' => $persistence === 'http-cookie' ? 'cookie' : 'sticktable',
                'persistence_cookiemode' => 'new',
                'persistence_cookiename' => (string)$node->cookie_name !== '' ? (string)$node->cookie_name : 'LBSERVER',
                'stickiness_pattern' => $persistence === 'source-ip' ? 'sourceipv6' : '',
                'stickiness_expire' => $expire,
                'tuning_httpreuse' => (string)$node->http_multiplex === '1' ? 'safe' : 'never',
                'http2Enabled' => '0',
                'customOptions' => implode("\n", $custom),
            ];
            $plan['backends'][$base] = $backend;

            /* frontend(s) */
            $binds = array_map(fn($a) => $a . ':' . $port, $addresses);
            $frontend = [
                /* own name: a frontend named like its backend is refused by later HAProxy versions */
                'name' => $base . '_fe',
                'description' => $descr,
                'bind' => $binds,
                'mode' => $http ? 'http' : 'tcp',
                'defaultBackend' => $base,
                'ssl_enabled' => $tls ? '1' : '0',
                'ssl_default_certificate' => $tls ? (string)$node->ssl_certificate : '',
                'ssl_certificates' => $tls ? (string)$node->ssl_certificate : '',
                'ssl_advancedEnabled' => $tls ? '1' : '0',
                'ssl_minVersion' => (string)$node->ssl_min_version,
                'ssl_hstsEnabled' => '0',
                'http2Enabled' => '0',
                'advertised_protocols' => 'http11',
                'logging_detailedLog' => '1',
                'forwardFor' => '0',
                'connectionBehaviour' => 'http-keep-alive',
                'customOptions' => '',
            ];
            $plan['frontends'][$base . '_fe'] = $frontend;
            if ($type === 'https' && (string)$node->http_redirect === '1' && $port !== 80) {
                $plan['frontends'][$base . '_redirect'] = array_merge($frontend, [
                    'name' => $base . '_redirect',
                    'description' => $descr . ' HTTP to HTTPS',
                    'bind' => array_map(fn($a) => $a . ':80', $addresses),
                    'mode' => 'http',
                    'ssl_enabled' => '0',
                    'ssl_default_certificate' => '',
                    'ssl_certificates' => '',
                    'ssl_advancedEnabled' => '0',
                    'customOptions' => $port === 443 ? 'http-request redirect scheme https code 301' :
                        sprintf('http-request redirect location https://%%[req.hdr(host),field(1,:)]:%d%%[capture.req.uri] code 301', $port),
                ]);
            }
        }
        return $plan;
    }

    /**
     * Write the plan into the HAProxy model (replacing our earlier objects), not saved.
     * @param array $plan plan()
     * @return array validation messages (empty on success)
     */
    public static function write(array $plan): array
    {
        $mdl = new \OPNsense\HAProxy\HAProxy();
        $ours = fn($node) => str_starts_with((string)$node->description, VirtualServers::MARKER);
        foreach (['frontends.frontend', 'backends.backend', 'servers.server', 'healthchecks.healthcheck'] as $path) {
            $container = $mdl->getNodeByReference($path);
            foreach (iterator_to_array($container->iterateItems()) as $uuid => $node) {
                if ($ours($node)) {
                    $container->del($uuid);
                }
            }
        }
        $uuids = ['healthchecks' => [], 'servers' => [], 'backends' => []];
        foreach ($plan['healthchecks'] as $name => $fields) {
            $node = $mdl->healthchecks->healthcheck->Add();
            $node->setNodes($fields);
            $uuids['healthchecks'][$name] = $node->getAttribute('uuid');
        }
        foreach ($plan['servers'] as $name => $fields) {
            $node = $mdl->servers->server->Add();
            $node->setNodes($fields);
            $uuids['servers'][$name] = $node->getAttribute('uuid');
        }
        foreach ($plan['backends'] as $name => $fields) {
            $fields['linkedServers'] = implode(',', array_map(fn($s) => $uuids['servers'][$s], $fields['linkedServers']));
            $fields['healthCheck'] = $fields['healthCheck'] !== '' ? $uuids['healthchecks'][$fields['healthCheck']] : '';
            $node = $mdl->backends->backend->Add();
            $node->setNodes($fields);
            $uuids['backends'][$name] = $node->getAttribute('uuid');
        }
        foreach ($plan['frontends'] as $fields) {
            $fields['bind'] = implode(',', $fields['bind']);
            $fields['defaultBackend'] = $uuids['backends'][$fields['defaultBackend']] ?? '';
            $node = $mdl->frontends->frontend->Add();
            $node->setNodes($fields);
        }
        /* the service runs while anything is configured (ours or objects of the stock pages) */
        $foreign = false;
        foreach ($mdl->frontends->frontend->iterateItems() as $node) {
            if (!$ours($node) && (string)$node->enabled === '1') {
                $foreign = true;
            }
        }
        $mdl->general->enabled = (!empty($plan['frontends']) || $foreign) ? '1' : '0';
        /* health check state changes are logged (events in Log & Report) */
        $messages = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            if (strpos($field, 'frontends.') === 0 || strpos($field, 'backends.') === 0 || strpos($field, 'servers.') === 0 ||
                strpos($field, 'healthchecks.') === 0 || strpos($field, 'general.') === 0) {
                $node = $mdl->getNodeByReference(preg_replace('/\.[^.]+$/', '', $field));
                /* relations to the objects added here are only known to the configuration after the save */
                if (str_starts_with($msg->getMessage(), 'Related ')) {
                    continue;
                }
                if ($node !== null && $ours($node) || strpos($field, 'general.') === 0) {
                    $messages[] = $field . ': ' . $msg->getMessage();
                }
            }
        }
        if (!empty($messages)) {
            return $messages;
        }
        $mdl->serializeToConfig(false, true);
        return [];
    }
}
