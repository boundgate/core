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

namespace OPNsense\PolicyProxy;

/**
 * Listeners: one intercept http port and one ssl-bump https port per combination of profiles
 * (web filter, SSL inspection, antivirus, IPS, file filter). A policy using proxy-based inspection redirects its
 * traffic to the ports of the listener of its profile combination.
 *
 * IPS and Application Control (see ProxyConfig and boundgate/docs-internal/security-profiles-integration.md): a listener has
 * exactly one IPS profile, so the firewall rules can send what it does to that profile's inspection instance (which
 * also runs the Application Control profile of the policy; the App Control profile is part of the listener key):
 *  - the proxy's outgoing connections carry the listener's DSCP mark ("tos", local use pool xxxx11, 16 values),
 *    the policy anchor diverts them by mark and user and clears the mark,
 *  - the HTTP transactions (decrypted HTTPS with deep inspection, plain HTTP always) are mirrored by the inspection
 *    hop service (ipshop.py) through a connection on the internal loopback "ospx0" to "hop_port", diverted the
 *    same way.
 *
 * Ports are allocated in pairs from PORT_MIN: http = even, https = http + 1. They are stable for the
 * lifetime of a listener. IPv4: the proxy listens on 127.0.0.1, redirect to 127.0.0.1:<port>.
 * IPv6: FreeBSD drops packets redirected to ::1, the proxy listens on [::]:<port>, redirect to a global
 * IPv6 address of the ingress interface (pf blocks direct access, connections without NAT state are refused).
 * @package OPNsense\PolicyProxy
 */
class Listeners
{
    public const PORT_MIN = 3400;
    public const PORT_MAX = 3999;
    /* management (forward proxy) port the proxy requires besides the intercept ports, loopback only */
    public const MGMT_PORT = 3398;

    /**
     * @return string combination key
     */
    public const HOP_OFFSET = 10000;
    /* DSCP local use pool (RFC 2474 pool 3, xxxx11): 3, 7, .. 63, as TOS byte (DSCP << 2) */
    public const MARKS = 16;

    public static function key(
        string $webfilter,
        string $ssl,
        string $antivirus,
        string $ips = '',
        string $filefilter = '',
        string $app = ''
    ): string {
        /*
         * without IPS the key of earlier versions (three parts), the file filter as fifth part only when set (or an
         * Application Control profile follows), the Application Control profile as sixth part only when set
         */
        return implode('|', [$webfilter, $ssl, $antivirus]) .
            ($ips !== '' || $filefilter !== '' || $app !== '' ? '|' . $ips : '') .
            ($filefilter !== '' || $app !== '' ? '|' . $filefilter : '') .
            ($app !== '' ? '|' . $app : '');
    }

    /**
     * @return string combination key of a listener node
     */
    public static function nodeKey($node): string
    {
        return self::key((string)$node->webfilter, (string)$node->ssl, (string)$node->antivirus, (string)$node->ips,
            (string)$node->filefilter, (string)$node->app);
    }

    /**
     * @return int TOS byte of the i-th mark
     */
    public static function mark(int $index): int
    {
        return ((4 * $index) + 3) << 2;
    }

    /**
     * @param PolicyProxy $mdl
     * @return array listener rows: {uuid, key, webfilter, ssl, antivirus, ips, (names), http_port, https_port, owner,
     *               mode (none|certificate|deep), inspect_https (bool), description,
     *               app (Application Control profile of the policies using the listener, '' = none, part of the key),
     *               tos (int|null: mark of the outgoing connections, IPS / Application Control listeners only, null
     *               when the marks ran out),
     *               hop_port (int|null: mirror port of the HTTP transactions (decrypted HTTPS and plain HTTP),
     *               IPS / Application Control listeners),
     *               sdwan (bool: serves a policy with an SD-WAN zone as outgoing interface), tos_plain (int|null: second
     *               mark for the connections the first one leaves out, SD-WAN steering only)}
     */
    public static function rows(PolicyProxy $mdl): array
    {
        $result = [];
        foreach ($mdl->listeners->listener->iterateItems() as $uuid => $node) {
            $row = self::row($mdl, $uuid, $node);
            /*
             * the inspection instance of the policy (IPS and / or Application Control) sees the proxy's connections and
             * every HTTP transaction of the listener on the inspection hop
             */
            if ($row['ips'] !== '' || $row['app'] !== '') {
                $row['hop_port'] = $row['http_port'] + self::HOP_OFFSET;
            }
            $result[] = $row;
        }
        /* marks by port order, stable while the listeners stay */
        usort($result, fn($a, $b) => $a['http_port'] <=> $b['http_port']);
        $index = 0;
        foreach ($result as &$row) {
            $inspected = $row['ips'] !== '' || $row['app'] !== '';
            if ($inspected && $index < self::MARKS) {
                $row['tos'] = self::mark($index++);
            } elseif ($inspected) {
                syslog(LOG_WARNING, sprintf(
                    'policy proxy: more than %d listeners with IPS / Application Control, outgoing connections of port %d not inspected',
                    self::MARKS,
                    $row['http_port']
                ));
            }
        }
        unset($row);
        /*
         * SD-WAN: the outgoing connections of a listener serving a policy with an SD-WAN zone as outgoing interface are
         * steered by mark (PolicyCompiler::sdwanProxyRules()): a mark for listeners without one, and for listeners
         * marking only TLS (inspection hop) a second mark "tos_plain" for the rest. Assigned after the IPS marks,
         * which keep their values.
         */
        $zoneKeys = self::sdwanKeys();
        foreach ($result as &$row) {
            $row['sdwan'] = isset($zoneKeys[$row['key']]);
            $row['tos_plain'] = null;
            if (!$row['sdwan']) {
                continue;
            }
            if ($row['tos'] === null && $index < self::MARKS) {
                $row['tos'] = self::mark($index++);
            } elseif ($row['tos'] !== null && $row['hop_port'] !== null && $index < self::MARKS) {
                $row['tos_plain'] = self::mark($index++);
            } elseif ($index >= self::MARKS) {
                syslog(LOG_WARNING, sprintf(
                    'policy proxy: no mark left, outgoing connections of port %d are not steered by SD-WAN',
                    $row['http_port']
                ));
            }
        }
        unset($row);
        return $result;
    }

    /**
     * @return array listener keys (see key()) of the enabled proxy-based ACCEPT policies with an SD-WAN zone as
     *               outgoing interface
     */
    public static function sdwanKeys(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\Policy\\Inspection') || !class_exists('OPNsense\\PolicySdwan\\PolicySdwan')) {
            return $result;
        }
        try {
            foreach ((new \OPNsense\Policy\Policy())->policies->policy->iterateItems() as $policy) {
                if (
                    empty((string)$policy->enabled) || (string)$policy->action != 'accept' ||
                    (string)$policy->inspection_mode != 'proxy' || strpos((string)$policy->dstintf, 'sdwan:') === false
                ) {
                    continue;
                }
                $sel = \OPNsense\Policy\Inspection::selection($policy);
                if ($sel['proxy'] !== null) {
                    $result[self::key(...$sel['proxy'])] = true;
                }
            }
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'policy proxy: SD-WAN listeners not determined: ' . $e->getMessage());
        }
        return $result;
    }

    private static function row(PolicyProxy $mdl, string $uuid, $node): array
    {
        $wf = $mdl->getNodeByReference('webfilters.webfilter.' . $node->webfilter);
        $ssl = $mdl->getNodeByReference('sslprofiles.ssl.' . $node->ssl);
        $av = $mdl->getNodeByReference('antiviruses.antivirus.' . $node->antivirus);
        $ff = (string)$node->filefilter !== '' ? $mdl->getNodeByReference('filefilters.filefilter.' . $node->filefilter) : null;
        $mode = $ssl !== null ? (string)$ssl->mode : 'none';
        return [
            'uuid' => $uuid,
            'key' => self::nodeKey($node),
            'webfilter' => (string)$node->webfilter,
            'webfilter_name' => $wf !== null ? (string)$wf->name : '',
            'ssl' => (string)$node->ssl,
            'ssl_name' => $ssl !== null ? (string)$ssl->name : '',
            'antivirus' => (string)$node->antivirus,
            'antivirus_name' => $av !== null ? (string)$av->name : '',
            'ips' => (string)$node->ips,
            /* Application Control profile of the policies using the listener (part of the key) */
            'app' => (string)$node->app,
            'filefilter' => (string)$node->filefilter,
            'filefilter_name' => $ff !== null ? (string)$ff->name : '',
            'ff' => $ff !== null,
            'av' => $av !== null && !empty((string)$av->enabled) && !empty((string)$av->http),
            'mode' => $mode,
            'http_port' => (int)(string)$node->http_port,
            'https_port' => (int)(string)$node->https_port,
            /* https is only redirected when the SSL profile inspects (certificate or deep) */
            'inspect_https' => $mode !== 'none',
            'owner' => (string)$node->owner,
            'description' => (string)$node->description,
            'tos' => null,
            /* rows() sets it for listeners with IPS or Application Control */
            'hop_port' => (string)$node->ips !== '' ? (int)(string)$node->http_port + self::HOP_OFFSET : null,
        ];
    }

    /**
     * Find or create the listener of a profile combination (does not save).
     * @param PolicyProxy $mdl
     * @param string $webfilter uuid or ''
     * @param string $ssl uuid or ''
     * @param string $antivirus uuid or ''
     * @param string $owner e.g. 'policy' or 'test'
     * @param string $ips IPS profile uuid (PolicyIps) or ''
     * @param string $filefilter file filter profile uuid or ''
     * @return array listener row
     * @throws \InvalidArgumentException on unknown profiles or when no ports are left
     */
    public static function ensure(
        PolicyProxy $mdl,
        string $webfilter,
        string $ssl,
        string $antivirus,
        string $owner,
        string $ips = '',
        string $filefilter = '',
        string $app = ''
    ): array {
        if ($ips !== '' && !preg_match('/^[0-9a-fA-F-]{36}$/', $ips)) {
            throw new \InvalidArgumentException("invalid IPS profile {$ips}");
        }
        if ($app !== '' && !preg_match('/^[0-9a-fA-F-]{36}$/', $app)) {
            throw new \InvalidArgumentException("invalid Application Control profile {$app}");
        }
        foreach (['webfilters.webfilter' => $webfilter, 'sslprofiles.ssl' => $ssl, 'antiviruses.antivirus' => $antivirus,
            'filefilters.filefilter' => $filefilter] as $path => $uuid) {
            if ($uuid !== '' && $mdl->getNodeByReference($path . '.' . $uuid) === null) {
                throw new \InvalidArgumentException("unknown profile {$path}.{$uuid}");
            }
        }
        if ($webfilter === '' && $ssl === '' && $antivirus === '' && $filefilter === '') {
            throw new \InvalidArgumentException('a listener needs at least one profile');
        }
        $key = self::key($webfilter, $ssl, $antivirus, $ips, $filefilter, $app);
        $used = [];
        foreach ($mdl->listeners->listener->iterateItems() as $uuid => $node) {
            if (self::nodeKey($node) === $key) {
                if (strpos(',' . $node->owner . ',', ',' . $owner . ',') === false) {
                    /* shared by several owners, released when the last one lets go */
                    $node->owner = (string)$node->owner . ',' . $owner;
                }
                return self::row($mdl, $uuid, $node);
            }
            $used[(int)(string)$node->http_port] = true;
        }
        for ($port = self::PORT_MIN; $port < self::PORT_MAX; $port += 2) {
            if (!isset($used[$port])) {
                $node = $mdl->listeners->listener->Add();
                $node->setNodes([
                    'webfilter' => $webfilter,
                    'ssl' => $ssl,
                    'antivirus' => $antivirus,
                    'ips' => $ips,
                    'filefilter' => $filefilter,
                    'app' => $app,
                    'http_port' => (string)$port,
                    'https_port' => (string)($port + 1),
                    'owner' => $owner,
                ]);
                return self::row($mdl, $node->getAttribute('uuid'), $node);
            }
        }
        throw new \InvalidArgumentException('no free proxy ports left');
    }

    /**
     * Keep exactly the given combinations for an owner: listeners the owner no longer needs are released
     * (removed when no other owner uses them). Does not save.
     * @param PolicyProxy $mdl
     * @param string $owner
     * @param array $combos list of [webfilter, ssl, antivirus(, ips(, filefilter(, app)))]
     * @return array key => listener row for the requested combinations
     */
    public static function sync(PolicyProxy $mdl, string $owner, array $combos): array
    {
        $result = [];
        foreach ($combos as $combo) {
            [$wf, $ssl, $av, $ips, $ff, $app] = array_pad(array_values($combo), 6, '');
            $row = self::ensure($mdl, (string)$wf, (string)$ssl, (string)$av, $owner, (string)$ips, (string)$ff, (string)$app);
            $result[$row['key']] = $row;
        }
        foreach (iterator_to_array($mdl->listeners->listener->iterateItems()) as $uuid => $node) {
            if (!isset($result[self::nodeKey($node)])) {
                self::release($mdl, $uuid, $owner);
            }
        }
        return $result;
    }

    /**
     * Drop an owner from a listener, remove the listener when nobody uses it anymore. Does not save.
     * @return bool true when the listener was removed
     */
    public static function release(PolicyProxy $mdl, string $uuid, string $owner): bool
    {
        $node = $mdl->getNodeByReference('listeners.listener.' . $uuid);
        if ($node === null) {
            return false;
        }
        $owners = array_values(array_filter(explode(',', (string)$node->owner), fn($o) => $o !== '' && $o !== $owner));
        if (empty($owners)) {
            $mdl->listeners->listener->del($uuid);
            return true;
        }
        $node->owner = implode(',', $owners);
        return false;
    }

    /**
     * @return array uuids of listeners using a profile (path e.g. 'webfilter', 'ssl', 'antivirus')
     */
    public static function usedBy(PolicyProxy $mdl, string $field, string $uuid): array
    {
        $result = [];
        foreach ($mdl->listeners->listener->iterateItems() as $luuid => $node) {
            if ((string)$node->$field === $uuid) {
                $result[] = $luuid;
            }
        }
        return $result;
    }
}
