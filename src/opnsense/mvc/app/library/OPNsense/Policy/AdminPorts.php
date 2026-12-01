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

/**
 * The ports of the management services (web GUI, its HTTP redirect, SSH, the SNMP agent's query port), the one
 * source every part of the policy engine reads them from: the dynamic service objects ADMIN-HTTPS / ADMIN-HTTP /
 * ADMIN-SSH / ADMIN-SNMP
 * (ServiceResolver, resolved when the rules are compiled, so a changed GUI or SSH port is followed by the next
 * filter reload, which System: Settings: Administration triggers on save), the administrative access and
 * anti-lockout rules (LocalInCompiler), the listen settings (ManagementListen) and the DNS over HTTPS port check
 * (PolicyNet\DnsServer).
 *
 * mismatches(): enabled Local-In policies whose static services (HTTPS, SSH, own port lists) restrict a port a
 * management service used before but not the port it listens on now. The stock settings page can not be
 * intercepted before it saves, so this is reported on the Local-In page and in the notifications (header bell).
 * @package OPNsense\Policy
 */
class AdminPorts
{
    /* dynamic service kind => [name, management service, description, protocol (Service model)] */
    const KINDS = [
        'admin_https' => ['ADMIN-HTTPS', 'https', 'Web GUI (follows the port in System: Settings: Administration)', 'TCP'],
        'admin_http' => ['ADMIN-HTTP', 'http', 'Web GUI HTTP redirect (port 80 while the redirect is enabled)', 'TCP'],
        'admin_ssh' => ['ADMIN-SSH', 'ssh', 'Secure Shell (follows the SSH port in System: Settings: Administration)', 'TCP'],
        'admin_snmp' => ['ADMIN-SNMP', 'snmp', 'SNMP agent queries (follows the query port in System: SNMP)', 'UDP'],
    ];
    /* SNMP agent query port out of the box (System > SNMP, PolicySnmp general.query_port) */
    const SNMP_DEFAULT = '161';
    /* ports the management services use out of the box */
    const DEFAULTS = ['https' => ['443'], 'ssh' => ['22']];
    /* ports seen before (written by the firewall reload, read by mismatches()) */
    const HISTORY_FILE = '/var/db/ospolicy/admin_ports.json';

    /**
     * @return array ['protocol' => https|http, 'https' => GUI port, 'http' => redirect port or null (off),
     *               'ssh' => SSH port, 'ssh_enabled' => bool, 'redirect' => bool,
     *               'snmp' => query port of the SNMP agent (UDP, also while the agent is off)]
     */
    public static function current(): array
    {
        $cfg = Config::getInstance()->object();
        $webgui = $cfg->system->webgui ?? null;
        $ssh = $cfg->system->ssh ?? null;
        $protocol = $webgui !== null && (string)$webgui->protocol == 'http' ? 'http' : 'https';
        $port = $webgui !== null ? trim((string)$webgui->port) : '';
        $sshport = $ssh !== null ? trim((string)$ssh->port) : '';
        $redirect = $protocol == 'https' && $webgui !== null && !isset($webgui->disablehttpredirect);
        $snmp = trim((string)($cfg->OPNsense->PolicySnmp->general->query_port ?? ''));
        return [
            'protocol' => $protocol,
            'https' => ctype_digit($port) ? $port : ($protocol == 'http' ? '80' : '443'),
            'http' => $redirect ? '80' : null,
            'ssh' => ctype_digit($sshport) ? $sshport : '22',
            'ssh_enabled' => $ssh !== null && !empty((string)$ssh->enabled),
            'redirect' => $redirect,
            'snmp' => ctype_digit($snmp) && (int)$snmp >= 1 && (int)$snmp <= 65535 ? (string)(int)$snmp : self::SNMP_DEFAULT,
        ];
    }

    /**
     * @param string $kind dynamic service kind (KINDS key)
     * @return string pf protocol of the dynamic service (tcp, udp)
     */
    public static function protocol(string $kind): string
    {
        return strtolower(self::KINDS[$kind][3] ?? 'TCP');
    }

    /**
     * @param string $kind dynamic service kind (KINDS key)
     * @param array|null $ports current() (default: read now)
     * @return string|null port the dynamic service resolves to, null when it matches nothing (redirect off)
     */
    public static function port(string $kind, ?array $ports = null): ?string
    {
        $ports = $ports ?? self::current();
        if (!isset(self::KINDS[$kind])) {
            return null;
        }
        $port = $ports[self::KINDS[$kind][1]] ?? null;
        /* the redirect shares nothing with a GUI that itself runs plain HTTP on 80 */
        if ($kind == 'admin_http' && $port !== null && $port === $ports['https']) {
            return null;
        }
        return $port;
    }

    /**
     * Text for lists: "follows the admin port: 443".
     * @param string $kind dynamic service kind
     * @return string
     */
    public static function note(string $kind): string
    {
        $port = self::port($kind);
        if ($kind == 'admin_http') {
            return $port !== null ? sprintf(gettext('follows the HTTP redirect: %s'), $port) :
                gettext('follows the HTTP redirect: disabled, matches nothing');
        }
        if ($kind == 'admin_snmp') {
            return sprintf(gettext('follows the SNMP query port: %s'), $port);
        }
        return sprintf(gettext('follows the admin port: %s'), $port);
    }

    /**
     * Remember the ports in use, so a later change can be recognised (called by the firewall reload).
     */
    public static function remember(): void
    {
        $now = self::current();
        $state = self::history();
        $changed = false;
        foreach (['https', 'ssh'] as $service) {
            $list = $state[$service] ?? [];
            if (!in_array($now[$service], $list, true)) {
                $list[] = $now[$service];
                $changed = true;
            }
            $state[$service] = array_slice(array_values(array_unique($list)), -8);
        }
        if ($changed) {
            @mkdir(dirname(self::HISTORY_FILE), 0750, true);
            @file_put_contents(self::HISTORY_FILE, json_encode($state));
        }
    }

    /**
     * @return array ['https' => [ports], 'ssh' => [ports]] seen before (may include the current ones)
     */
    public static function history(): array
    {
        $data = is_file(self::HISTORY_FILE) ? json_decode((string)@file_get_contents(self::HISTORY_FILE), true) : null;
        $result = [];
        foreach (['https', 'ssh'] as $service) {
            $result[$service] = array_values(array_filter(
                is_array($data[$service] ?? null) ? array_map('strval', $data[$service]) : [],
                'ctype_digit'
            ));
        }
        return $result;
    }

    /**
     * @param array $ranges [[low, high], ...]
     * @param int $port port
     * @return bool one of the ranges contains the port
     */
    private static function covers(array $ranges, int $port): bool
    {
        foreach ($ranges as [$low, $high]) {
            if ($port >= $low && $port <= $high) {
                return true;
            }
        }
        return false;
    }

    /**
     * Enabled Local-In policies (DENY and ACCEPT) that restrict a former port of the web GUI or SSH through a
     * static service but not the port the service listens on now. The dynamic services are never reported
     * (they follow the port). Only meaningful while Local-In is enabled.
     * @param LocalIn|null $mdl Local-In model (default: saved)
     * @param array|null $ports current() (default: read now)
     * @return array list of ['uuid', 'sequence', 'name', 'action', 'service' => https|ssh, 'label' (GUI / SSH),
     *               'old' => [ports], 'current' => port, 'message']
     */
    public static function mismatches(?LocalIn $mdl = null, ?array $ports = null): array
    {
        $mdl = $mdl ?? new LocalIn();
        $ports = $ports ?? self::current();
        if (empty((string)$mdl->general->enabled)) {
            return [];
        }
        $history = self::history();
        $result = [];
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled)) {
                continue;
            }
            /* static TCP port ranges of the policy (ALL / any port services restrict every port, never stale) */
            $ranges = [];
            foreach (ServiceResolver::expand($policy->services->getValues(), false) as $entry) {
                if ($entry['protocol'] == 'any') {
                    $ranges = [];
                    break;
                }
                if (!in_array($entry['protocol'], ['tcp', 'tcp/udp'], true) || $entry['to_port'] === null ||
                    $entry['from_port'] !== null) {
                    continue;
                }
                $bounds = array_map('intval', explode(':', $entry['to_port']));
                $ranges[] = [$bounds[0], $bounds[1] ?? $bounds[0]];
            }
            if (empty($ranges)) {
                continue;
            }
            /* the dynamic services of the policy cover the current ports */
            $dynamic = ServiceResolver::dynamicKinds($policy->services->getValues());
            foreach (['https' => 'admin_https', 'ssh' => 'admin_ssh'] as $service => $kind) {
                $now = (int)$ports[$service];
                if (in_array($kind, $dynamic, true) || self::covers($ranges, $now)) {
                    continue;
                }
                $old = [];
                foreach (array_unique(array_merge(self::DEFAULTS[$service], $history[$service])) as $port) {
                    if ((int)$port !== $now && self::covers($ranges, (int)$port)) {
                        $old[] = (string)$port;
                    }
                }
                if (empty($old)) {
                    continue;
                }
                $label = $service == 'https' ? gettext('the web GUI') : gettext('SSH');
                $result[] = [
                    'uuid' => $policy->getAttribute('uuid'),
                    'sequence' => (string)$policy->sequence,
                    'name' => (string)$policy->name,
                    'action' => (string)$policy->action,
                    'service' => $service,
                    'old' => $old,
                    'current' => (string)$now,
                    'message' => sprintf(
                        gettext('Local-In #%s (%s) %s port %s but %s listens on %s: use the service %s, which follows the port.'),
                        (string)$policy->sequence,
                        (string)$policy->name,
                        (string)$policy->action == 'deny' ? gettext('restricts') : gettext('exempts'),
                        implode(', ', $old),
                        $label,
                        $now,
                        self::KINDS[$kind][0]
                    ),
                ];
            }
        }
        return $result;
    }
    /**
     * @param Service|null $svc service model (default: saved)
     * @return array kind => uuid of the built-in dynamic services
     */
    public static function serviceUuids(?Service $svc = null): array
    {
        $svc = $svc ?? new Service();
        $result = [];
        foreach ($svc->services->service->iterateItems() as $uuid => $node) {
            if ((string)$node->dynamic !== '' && !isset($result[(string)$node->dynamic])) {
                $result[(string)$node->dynamic] = $uuid;
            }
        }
        return $result;
    }

    /**
     * Static service a dynamic one can stand in for: TCP, exactly one port of the GUI or SSH (the current one,
     * or a former one: defaults and history), no source port. The HTTP redirect (80) is left alone: ADMIN-HTTP
     * matches nothing while the redirect is off, converting would drop a restriction.
     * @param object $node service node
     * @param array $ports current()
     * @param bool $former also accept the former ports (a policy reported by mismatches())
     * @return string|null dynamic kind
     */
    public static function standIn($node, array $ports, bool $former = false): ?string
    {
        if ((string)$node->dynamic !== '' || (string)$node->protocol != 'TCP' || (string)$node->src_ports !== '') {
            return null;
        }
        $dst = trim((string)$node->dst_ports);
        $history = $former ? self::history() : ['https' => [], 'ssh' => []];
        foreach (['https' => 'admin_https', 'ssh' => 'admin_ssh'] as $service => $kind) {
            $candidates = [$ports[$service]];
            if ($former) {
                $candidates = array_merge($candidates, self::DEFAULTS[$service], $history[$service]);
            }
            /* a former port of the other service that is its current port now is not stale */
            $other = $ports[$service == 'https' ? 'ssh' : 'https'];
            if (in_array($dst, $candidates, true) && ($dst === $ports[$service] || $dst !== $other)) {
                return $kind;
            }
        }
        return null;
    }

    /**
     * Convert Local-In policies whose purpose is administrative access from the static HTTPS / SSH services
     * (the current GUI / SSH port) to ADMIN-HTTPS / ADMIN-SSH, so they keep protecting the management services
     * when their port changes. Administrative purpose: the policy names both the GUI and the SSH port, or its
     * name / description says so (admin, management, mgmt, GUI, SSH, HTTPS), or it is a takeover "deny others".
     * Only direct service references are converted (groups stay, they are reported by mismatches() when stale).
     * The change is saved, not applied: the Local-In apply (rollback timer) activates it.
     * Policies listed in $stale (reported by mismatches()) are converted from their former port too; $force
     * (the administrator asked for these policies) skips the purpose check for them.
     * @param LocalIn $mdl Local-In model (changed in memory, caller serializes / saves)
     * @param array|null $ports current() (default: read now)
     * @param array $stale policy uuids to convert from a former port
     * @param bool $force no purpose check for the $stale policies
     * @return array list of ['uuid', 'sequence', 'name', 'from' => [names], 'to' => [names]]
     */
    public static function convertLocalIn(LocalIn $mdl, ?array $ports = null, array $stale = [], bool $force = false): array
    {
        $ports = $ports ?? self::current();
        $svc = new Service();
        $dynamic = self::serviceUuids($svc);
        if (empty($dynamic['admin_https']) || empty($dynamic['admin_ssh'])) {
            return [];
        }
        $nodes = iterator_to_array($svc->services->service->iterateItems());
        $result = [];
        foreach ($mdl->policies->policy->iterateItems() as $uuid => $policy) {
            $refs = $policy->services->getValues();
            $kinds = [];
            $former = in_array($uuid, $stale, true);
            foreach ($refs as $ref) {
                $kind = isset($nodes[$ref]) ? self::standIn($nodes[$ref], $ports, $former) : null;
                if ($kind !== null) {
                    $kinds[$ref] = $kind;
                }
            }
            if (empty($kinds)) {
                continue;
            }
            $text = (string)$policy->name . ' ' . (string)$policy->description;
            $purpose = ($former && $force) || count(array_unique($kinds)) == 2 ||
                preg_match('/\b(admin\w*|manage\w*|mgmt|gui|webgui|ssh|https)\b/i', $text) ||
                strpos($text, 'Administrative access only from the sources') !== false;
            if (!$purpose) {
                continue;
            }
            $new = [];
            foreach ($refs as $ref) {
                $new[] = isset($kinds[$ref]) ? $dynamic[$kinds[$ref]] : $ref;
            }
            $new = array_values(array_unique($new));
            $policy->services->getCachedData('OPNsense\Policy\Service', 'services.service', true);
            $policy->services->setValue(implode(',', $new));
            $result[] = [
                'uuid' => $uuid,
                'sequence' => (string)$policy->sequence,
                'name' => (string)$policy->name,
                'from' => array_map(fn($ref) => isset($nodes[$ref]) ? (string)$nodes[$ref]->name : $ref, $refs),
                'to' => array_map(fn($ref) => isset($nodes[$ref]) ? (string)$nodes[$ref]->name : $ref, $new),
            ];
        }
        return $result;
    }
    /**
     * DNS over HTTPS listeners on a port the web GUI uses now (the DNS page checks this when it saves, a GUI
     * port changed afterwards is only noticed here).
     * @return array [ifkey => message]
     */
    public static function dohConflicts(): array
    {
        if (!class_exists('\OPNsense\PolicyNet\DnsServer') || !class_exists('\OPNsense\PolicyNet\NetServices')) {
            return [];
        }
        try {
            return \OPNsense\PolicyNet\DnsServer::portConflicts(new \OPNsense\PolicyNet\NetServices());
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * Everything the Local-In page and the notifications report about the management ports.
     * @return array ['mismatches' => mismatches(), 'doh' => dohConflicts(), 'ports' => current(), 'messages' => [text]]
     */
    public static function warnings(): array
    {
        $ports = self::current();
        $mismatches = self::mismatches(null, $ports);
        $doh = self::dohConflicts();
        $messages = array_column($mismatches, 'message');
        foreach ($doh as $ifkey => $text) {
            $messages[] = sprintf(gettext('DNS over HTTPS on %s: %s'), strtoupper($ifkey), $text);
        }
        return ['mismatches' => $mismatches, 'doh' => $doh, 'ports' => $ports, 'messages' => $messages];
    }
}
