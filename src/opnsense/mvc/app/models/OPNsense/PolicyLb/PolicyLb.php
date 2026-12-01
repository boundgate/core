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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Server load balancing (Policy & Objects > Virtual Servers, Health Check), see PolicyLb.xml.
 * @package OPNsense\PolicyLb
 */
class PolicyLb extends BaseModel
{
    /**
     * Names other objects a policy destination can hold already use (addresses, virtual IPs, interfaces).
     * @return array name => object description
     */
    private static function takenNames(): array
    {
        $cfg = Config::getInstance()->object();
        $result = [];
        foreach ($cfg->xpath('/opnsense/OPNsense/Firewall/Alias/aliases/alias') ?: [] as $alias) {
            $result[strtolower((string)$alias->name)] = gettext('an address');
        }
        foreach ($cfg->xpath('/opnsense/OPNsense/Policy/Vip/vips/vip') ?: [] as $vip) {
            $result[strtolower((string)$vip->name)] = gettext('a virtual IP');
        }
        foreach ($cfg->interfaces->children() as $key => $node) {
            $result[strtolower((string)$key)] = gettext('an interface');
        }
        $result['any'] = gettext('a reserved name');
        return $result;
    }

    /**
     * Listening TCP sockets of other programs: "address:port" => program (sockstat, the web server runs as root).
     * @return array
     */
    public static function listeners(): array
    {
        static $result = null;
        if ($result !== null) {
            return $result;
        }
        $result = [];
        exec('/usr/bin/sockstat -46lqP tcp 2>/dev/null', $lines);
        foreach ($lines as $line) {
            $parts = preg_split('/\s+/', trim($line));
            if (count($parts) < 6 || $parts[1] === 'haproxy') {
                continue;
            }
            if (preg_match('/^(.*):(\d+)$/', $parts[5], $m)) {
                $result[strtolower($m[1]) . ':' . $m[2]] = $parts[1];
            }
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $taken = null;
        $monitors = [];
        foreach ($this->monitors->monitor->iterateItems() as $uuid => $monitor) {
            $monitors[$uuid] = (string)$monitor->type;
        }
        /* address:port of every enabled virtual server, for the overlap check */
        $bound = [];
        foreach ($this->vservers->vserver->iterateItems() as $uuid => $vs) {
            if ((string)$vs->enabled !== '1') {
                continue;
            }
            $ports = [(int)(string)$vs->port];
            if ((string)$vs->type === 'https' && (string)$vs->http_redirect === '1') {
                $ports[] = 80;
            }
            foreach (VirtualServers::addressList((string)$vs->addresses) as $addr) {
                foreach (array_unique($ports) as $port) {
                    $bound[$addr . ':' . $port][] = $uuid;
                }
            }
        }

        foreach ($this->vservers->vserver->iterateItems() as $uuid => $vs) {
            if (!$validateFullModel && !$vs->isFieldChanged()) {
                continue;
            }
            $ref = $vs->__reference;
            $type = (string)$vs->type;
            $tls = in_array($type, VirtualServers::TLS_TYPES, true);
            $http = in_array($type, VirtualServers::HTTP_TYPES, true);

            $taken = $taken ?? self::takenNames();
            if (isset($taken[strtolower((string)$vs->name)])) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('The name is already used by %s.'), $taken[strtolower((string)$vs->name)]),
                    $ref . '.name'
                ));
            }

            $addresses = VirtualServers::addressList((string)$vs->addresses);
            foreach ($addresses as $addr) {
                if (!Util::isIpAddress($addr)) {
                    $messages->appendMessage(new Message(sprintf(gettext('%s is not an IP address.'), $addr), $ref . '.addresses'));
                } elseif (Util::isIpv6Address($addr) && Util::isLinkLocal($addr)) {
                    $messages->appendMessage(new Message(sprintf(gettext('%s: link-local addresses can not be used.'), $addr), $ref . '.addresses'));
                } elseif (in_array($addr, ['0.0.0.0', '::', '127.0.0.1', '::1'], true) || str_starts_with($addr, '127.')) {
                    $messages->appendMessage(new Message(sprintf(gettext('%s can not be used.'), $addr), $ref . '.addresses'));
                }
            }
            if ((string)$vs->enabled === '1') {
                $ports = [(int)(string)$vs->port];
                if ($type === 'https' && (string)$vs->http_redirect === '1') {
                    $ports[] = 80;
                }
                foreach ($addresses as $addr) {
                    foreach (array_unique($ports) as $port) {
                        $key = $addr . ':' . $port;
                        if (count($bound[$key] ?? []) > 1) {
                            $messages->appendMessage(new Message(
                                sprintf(gettext('%s port %d is used by another virtual server.'), $addr, $port),
                                $ref . '.addresses'
                            ));
                        }
                        $other = self::listeners()[$key] ?? self::listeners()['*:' . $port] ?? null;
                        if ($other !== null) {
                            $messages->appendMessage(new Message(
                                sprintf(gettext('%s port %d is already used by a service of the firewall (%s).'), $addr, $port, $other),
                                $ref . ($port === (int)(string)$vs->port ? '.port' : '.http_redirect')
                            ));
                        }
                    }
                }
            }

            $servers = VirtualServers::realServers((string)$vs->realservers);
            if ($servers === null) {
                $messages->appendMessage(new Message(gettext('The real server list is invalid.'), $ref . '.realservers'));
                $servers = [];
            }
            if ((string)$vs->enabled === '1' && empty(array_filter($servers, fn($s) => $s['status'] !== 'disable'))) {
                $messages->appendMessage(new Message(gettext('Add at least one real server that is not disabled.'), $ref . '.realservers'));
            }
            $seen = [];
            foreach ($servers as $i => $server) {
                $n = $i + 1;
                if (!Util::isIpAddress($server['ip'])) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: enter an IP address.'), $n), $ref . '.realservers'));
                }
                if ($server['port'] < 0 || $server['port'] > 65535) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: the port is out of range.'), $n), $ref . '.realservers'));
                }
                if ($server['weight'] < 1 || $server['weight'] > 255) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: the weight is from 1 to 255.'), $n), $ref . '.realservers'));
                }
                if ($server['max_connections'] < 0 || $server['max_connections'] > 100000) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: maximum connections are from 0 (unlimited) to 100000.'), $n), $ref . '.realservers'));
                }
                if ($server['holddown'] < 0 || $server['holddown'] > 65535) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: the hold down interval is from 0 to 65535 seconds.'), $n), $ref . '.realservers'));
                }
                if ($server['http_host'] !== '' && !Util::isDomain($server['http_host']) && !Util::isIpAddress($server['http_host'])) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: the HTTP host is not a host name.'), $n), $ref . '.realservers'));
                }
                $key = $server['ip'] . ':' . ($server['port'] ?: (int)(string)$vs->port);
                if (isset($seen[$key])) {
                    $messages->appendMessage(new Message(sprintf(gettext('Real server %d: %s is listed twice.'), $n, $key), $ref . '.realservers'));
                }
                $seen[$key] = true;
            }
            if ((string)$vs->ldb_method === 'http-host') {
                if (!$http) {
                    $messages->appendMessage(new Message(gettext('HTTP Host balancing needs the type HTTP or HTTPS.'), $ref . '.ldb_method'));
                }
            }

            if ($tls && $vs->ssl_certificate->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Select the certificate the clients are offered.'), $ref . '.ssl_certificate'));
            }
            if ((string)$vs->persistence === 'http-cookie' && !$http) {
                $messages->appendMessage(new Message(gettext('HTTP cookie persistence needs the type HTTP or HTTPS.'), $ref . '.persistence'));
            }
            if ((string)$vs->persistence === 'ssl-session-id' && !$tls) {
                $messages->appendMessage(new Message(gettext('SSL session ID persistence needs a type with SSL offloading.'), $ref . '.persistence'));
            }
            if ((string)$vs->proxy_protocol !== 'none' && $http) {
                $messages->appendMessage(new Message(
                    gettext('HTTP types pass the client address in a header (Preserve Client IP), the PROXY protocol is for the TCP based types.'),
                    $ref . '.proxy_protocol'
                ));
            }
            $monitor = (string)$vs->monitor;
            if ($monitor !== '' && in_array($monitors[$monitor] ?? '', ['http', 'https'], true) && in_array($type, ['imaps', 'pop3s', 'smtps'], true)) {
                $messages->appendMessage(new Message(gettext('An HTTP health check does not fit a mail server.'), $ref . '.monitor'));
            }
        }

        foreach ($this->monitors->monitor->iterateItems() as $monitor) {
            if (!$validateFullModel && !$monitor->isFieldChanged()) {
                continue;
            }
            $ref = $monitor->__reference;
            if ((int)(string)$monitor->timeout >= (int)(string)$monitor->interval && (int)(string)$monitor->interval > 1) {
                $messages->appendMessage(new Message(gettext('The timeout has to be shorter than the interval.'), $ref . '.timeout'));
            }
            if ((string)$monitor->type === 'dns' && $monitor->dns_request_domain->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter the domain name to query.'), $ref . '.dns_request_domain'));
            }
        }
        return $messages;
    }

    /**
     * @param string $uuid health check
     * @return array virtual servers using it: [['kind', 'name', 'url']]
     */
    public function monitorReferences(string $uuid): array
    {
        $result = [];
        foreach ($this->vservers->vserver->iterateItems() as $vsUuid => $vs) {
            if ((string)$vs->monitor === $uuid) {
                $result[] = ['kind' => gettext('Virtual server'), 'name' => (string)$vs->name, 'url' => '/ui/policy_lb/virtual_server#edit=' . $vsUuid];
            }
        }
        return $result;
    }
}
