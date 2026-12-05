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
use OPNsense\Firewall\Util;
use OPNsense\PolicyNet\InterfaceMeta;

/**
 * Translate the Local-In policies (traffic to the firewall itself) into raw pf(4) text for the
 * "ospolicy_local" filter anchor, referenced at the head of the main ruleset right after the "ospolicy"
 * anchor (see policy_firewall()). Evaluation order, all decisions "quick":
 *  0. classification: everything inbound to the firewall's own addresses ((self)), to the limited and
 *     interface broadcasts and to multicast groups is tagged "ospolicy_local". The forward anchor only
 *     admits unicast traffic to other hosts, so the two never overlap. Only tagged traffic is decided here.
 *  1. stock protections and the system rules preceding them, in stock order, as this anchor precedes the
 *     stock rules that implement them: ICMPv6 essentials, port 0, sshlockout, virusprot, DHCP / DHCPv6,
 *     then bogons / private networks per interface (stock anti-spoofing is not "quick", any pass overrides it),
 *     DHCP / DHCPv6 and the ICMPv6 neighbour discovery / MLD / errors are passed here, before the Local-In
 *     policies (documented deviation from the reference firewall: they can not be blocked by a policy),
 *  2. (no anti-lockout: the administrative access of each interface opens the management services)
 *  3. the Local-In policies, in sequence order, first match (the reference firewall: custom Local-In first). They only
 *     restrict: DENY drops (it beats the administrative access and the implicit services), ACCEPT opens
 *     nothing, it exempts the traffic from the later Local-In denies (tag ospolicy_local_exempt, turned back
 *     into ospolicy_local after the policies) and the implicit services / administrative access decide it,
 *  4. implicit system services: DNS on the interfaces with DNS service, NTP, VPN listeners, CARP and pfsync
 *     when configured,
 *  5. administrative access per interface (PolicyNet: IPv4 admin_access / IPv6 admin_access6), from any
 *     source to the interface's own addresses: the only thing that opens a management service (also on
 *     the LAN interface),
 *  5a. (former anti-lockout block of unticked admin ports: empty, there is no stock anti-lockout rule),
 *  6. implicit deny: "strict" blocks everything else that is tagged (rules name no interface, so
 *     interfaces created later are covered), "system" leaves it to the automatic system rules and the
 *     system default deny that follow the anchor (the stock filter rules are never loaded).
 * Locally originated traffic is never evaluated here (only "in" rules).
 *
 * Labels: policy uuid for Local-In policies, "ospolicy_local:<section>:<detail>" for the others.
 */
class LocalInCompiler
{
    const ANCHOR = 'ospolicy_local';
    const TAG = 'ospolicy_local';
    /* traffic an ACCEPT Local-In policy matched: exempt from the later Local-In denies, not opened by it */
    const TAG_EXEMPT = 'ospolicy_local_exempt';
    const IMPLICIT_DENY_LABEL = 'ospolicy_local:implicit_deny';
    /** @var int counter of the Geo Blocking inline anchors ("gl<n>") of Local-In policies */
    private static $geoSeq = 0;
    /* ICMPv6 the firewall needs from anyone: errors, router / neighbour discovery, MLD (RFC 4890) */
    const ICMP6_SYSTEM = ['unreach', 'toobig', 'timex', 'paramprob', 'routersol', 'routeradv', 'neighbrsol', 'neighbradv',
        '130', '131', '132', '143'];

    /**
     * @param LocalIn $mdl Local-In model
     * @param array $ifmap interface key => ['if' => device, ...] (Plugin::getInterfaceMapping())
     * @param array $env environment(), plus 'antilockout' => [ifkey => [ports]] (filter_core_get_antilockout())
     *                   and 'protect' (policy_protection_settings())
     * @param callable|null $schedule fn(name): bool, true while active
     * @param array $skip policy uuids to leave out (pfctl refused them)
     * @return array ['filter' => text, 'inactive' => uuids skipped by schedule, 'policies' => [uuid => rules]]
     */
    public static function compile(LocalIn $mdl, array $ifmap, array $env, ?callable $schedule = null, array $skip = []): array
    {
        $devices = PolicyCompiler::setDevices($ifmap);
        $schedule = $schedule ?? fn($name) => true;
        $tagged = 'tagged ' . self::TAG;
        self::$geoSeq = 0;
        $lines = ['# generated by the Local-In policy engine, do not edit', '# classification'];
        $lines[] = sprintf('match in from any to (self) tag %s', self::TAG);
        $lines[] = sprintf('match in inet from any to { 255.255.255.255 224.0.0.0/4 } tag %s', self::TAG);
        $lines[] = sprintf('match in inet6 from any to ff00::/8 tag %s', self::TAG);
        foreach (array_unique(array_values($devices)) as $device) {
            $lines[] = sprintf('match in on %s inet from any to (%s:broadcast) tag %s', $device, $device, self::TAG);
        }

        $implicit = self::implicitRules($ifmap, $env);
        $lines[] = '# system rules and protections (stock order)';
        foreach ($implicit as $rule) {
            if (!empty($rule['early']) && $rule['service'] == 'ICMPv6-ND') {
                $lines[] = $rule['pf'];
            }
        }
        $protect = $env['protect'] ?? [];
        $protections = [];
        if (!empty($protect)) {
            foreach (array_keys($devices) as $ifkey) {
                foreach (PolicyCompiler::protectionRules($ifkey, $ifmap, $protect, self::TAG, self::ANCHOR) as $line) {
                    if (preg_match('/label "[^"]*:(bogons|private):/', $line)) {
                        $protections['late'][] = $line;
                    } elseif (strpos($line, ':antispoof:') === false) {
                        $protections['early'][$line] = $line;
                    }
                }
            }
        }
        foreach ($protections['early'] ?? [] as $line) {
            $lines[] = $line;
        }
        if (!empty($env['sshlockout'])) {
            $lines[] = sprintf(
                'block in log quick proto tcp from <sshlockout> to (self) port { %s } %s label "%s:sshlockout"',
                implode(' ', array_unique($env['sshlockout'])),
                $tagged,
                self::ANCHOR
            );
        }
        foreach ($implicit as $rule) {
            if (!empty($rule['early']) && $rule['service'] != 'ICMPv6-ND') {
                $lines[] = $rule['pf'];
            }
        }
        foreach ($protections['late'] ?? [] as $line) {
            $lines[] = $line;
        }

        /* virtual servers (module PolicyLb): clients the firewall policies admit, not subject to Local-In policies */
        if (class_exists('OPNsense\\PolicyLb\\Admission')) {
            $vsRules = \OPNsense\PolicyLb\Admission::rules($ifmap, $env, $schedule);
            if (!empty($vsRules)) {
                $lines[] = '# virtual servers: firewall policies with a virtual server destination (see PolicyLb\\Admission)';
                $lines = array_merge($lines, $vsRules);
            }
        }

        $lines[] = '# Local-In policies';
        $inactive = [];
        $per_policy = [];
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled) || in_array($policy->getAttribute('uuid'), $skip, true)) {
                continue;
            } elseif (!$policy->schedule->isEmpty() && !$schedule((string)$policy->schedule)) {
                $inactive[] = $policy->getAttribute('uuid');
                continue;
            }
            $lines[] = sprintf('# local-in %s: %s', (string)$policy->sequence, preg_replace('/[\r\n]+/', ' ', (string)$policy->name));
            $per_policy[$policy->getAttribute('uuid')] = self::policyRules($policy);
            foreach ($per_policy[$policy->getAttribute('uuid')] as $line) {
                $lines[] = $line;
            }
        }

        /* the exempted traffic continues with the implicit services and the administrative access */
        $lines[] = sprintf('match in tagged %s tag %s', self::TAG_EXEMPT, self::TAG);

        $lines[] = '# implicit system services, then administrative access';
        foreach ([false, true] as $admin) {
            foreach ($implicit as $rule) {
                if (empty($rule['early']) && ($rule['section'] == 'admin') === $admin) {
                    $lines[] = $rule['pf'];
                }
            }
        }

        /*
         * The anti-lockout follows the administrative access of its interface (the reference firewall has no separate
         * anti-lockout): ticked services are passed by the administrative access rules above, unticked ones
         * are blocked here so the stock anti-lockout rule after this anchor does not pass them either.
         */
        $lines[] = '# anti-lockout: services not ticked in the administrative access of its interface';
        foreach (self::antilockoutUnticked($env) as $ifkey => $families) {
            foreach ($families as $family => $ports) {
                if (isset($devices[$ifkey]) && !empty($ports)) {
                    $lines[] = sprintf(
                        'block in quick on %s %s proto tcp from any to (self) port { %s } %s label "%s:antilockout"',
                        $devices[$ifkey],
                        $family,
                        implode(' ', $ports),
                        $tagged,
                        self::ANCHOR
                    );
                }
            }
        }

        if ((string)$mdl->general->implicit_deny == 'strict') {
            $lines[] = '# implicit deny';
            $lines[] = sprintf(
                'block in %squick %s label "%s"',
                !empty((string)$mdl->general->implicit_deny_log) ? 'log ' : '',
                $tagged,
                self::IMPLICIT_DENY_LABEL
            );
        }
        return ['filter' => implode("\n", $lines) . "\n", 'inactive' => $inactive, 'policies' => $per_policy];
    }

    /**
     * @param object $policy Local-In policy node
     * @return array pf rules
     */
    private static function policyRules($policy): array
    {
        $deny = (string)$policy->action != 'accept';
        $label = sprintf('local-in policy %s (%s)', (string)$policy->sequence, (string)$policy->name);
        $src = PolicyCompiler::resolveAddresses(
            LocalIn::entries((string)$policy->source),
            !$policy->source_not->isEmpty(),
            $deny,
            "source of {$label}"
        );
        $destinations = LocalIn::entries((string)$policy->destination);
        if (in_array(LocalIn::SELF, $destinations, true) || empty($destinations)) {
            /* all traffic to the firewall: the classification tag already limits it */
            $dst = [['any'], false];
        } else {
            $dst = PolicyCompiler::resolveAddresses($destinations, !$policy->destination_not->isEmpty(), $deny, "destination of {$label}");
        }
        if ($src === null || $dst === null) {
            return [];
        }
        $specs = PolicyCompiler::specs(
            $src[0],
            $src[1],
            $dst[0],
            $dst[1],
            ServiceResolver::expand($policy->services->getValues()),
            PolicyCompiler::nodeFamily($policy)
        );
        /* Local-In policies always apply to all interfaces (no interface selection, see migration MLI1_0_1) */
        $devices = [''];
        $result = [];
        /* Geo Blocking profile (module PolicyGeo, ACCEPT only): its traffic from blocked countries is dropped first */
        $geo = null;
        if (!$deny && isset($policy->geoip_profile) && !$policy->geoip_profile->isEmpty() && class_exists('OPNsense\\PolicyGeo\\Filter')) {
            $geo = \OPNsense\PolicyGeo\Filter::forPolicy((string)$policy->geoip_profile, true);
        }
        foreach (array_unique($devices) as $device) {
            foreach ($specs as $spec) {
                if ($geo !== null) {
                    $result[] = \OPNsense\PolicyGeo\Filter::localPolicyAnchor($geo, PolicyCompiler::rule([
                        'action' => sprintf('anchor "gl%d" in', ++self::$geoSeq),
                        'on' => $device,
                        'family' => $spec['family'],
                        'hosts' => $spec['hosts'],
                        'opts' => 'tagged ' . self::TAG,
                    ]), $policy->getAttribute('uuid'));
                }
                /* DENY drops; ACCEPT opens nothing, it only exempts the traffic from the later Local-In denies */
                $result[] = PolicyCompiler::rule([
                    'action' => $deny ? 'block in quick' : 'match in',
                    'log' => !empty((string)$policy->log),
                    'on' => $device,
                    'family' => $spec['family'],
                    'hosts' => $spec['hosts'],
                    'opts' => 'tagged ' . self::TAG . ($deny ? '' : ' tag ' . self::TAG_EXEMPT),
                    'label' => $policy->getAttribute('uuid'),
                ]);
            }
        }
        return $result;
    }

    /**
     * Implicit allows after the Local-In policies, also listed read-only on the Local-In page.
     * @param array $ifmap interface mapping
     * @param array $env environment()
     * @return array list of ['section' => admin|system, 'interface' => key or '', 'family', 'service',
     *               'description', 'label', 'pf', 'port' (display: port(s), ICMP type(s) or protocol), 'proto']
     */
    public static function implicitRules(array $ifmap, array $env): array
    {
        $devices = PolicyCompiler::setDevices($ifmap);
        /* High Availability heartbeat (System > High Availability): an unassigned lagg, addressed here as ha_heartbeat */
        if (!empty($env['ha_heartbeat'])) {
            $devices['ha_heartbeat'] = $env['ha_heartbeat'];
        }
        $tagged = 'tagged ' . self::TAG;
        $result = [];
        $replyto = $env['replyto'] ?? [];
        $add = function ($section, $ifkey, $family, $service, $description, $hosts, $state = true, $early = false, $port = '', $proto = '') use ($devices, $tagged, $replyto, &$result) {
            if ($ifkey !== '' && !isset($devices[$ifkey])) {
                return;
            }
            $label = sprintf('%s:%s:%s:%s', self::ANCHOR, $section, $ifkey !== '' ? $ifkey : 'any', strtolower(preg_replace('/[^A-Za-z0-9]+/', '_', $service)));
            /*
             * Answers leave by the gateway of the interface the request came in on (like the stock reply-to on
             * WAN rules), else they would follow the default route of another WAN and be dropped upstream.
             * Off-link sources only: hosts on the interface network are answered directly by the rule after it.
             */
            $reply = [];
            if ($ifkey !== '' && $state && !empty($replyto[$ifkey]) && preg_match('/(^| )from any( |$)/', $hosts)) {
                foreach ($family !== '' ? [$family] : ['inet', 'inet6'] as $fam) {
                    if (empty($replyto[$ifkey][$fam])) {
                        continue;
                    }
                    $reply[] = PolicyCompiler::rule([
                        'action' => 'pass in quick',
                        'on' => $devices[$ifkey],
                        'route' => sprintf('reply-to ( %s %s )', $devices[$ifkey], $replyto[$ifkey][$fam]),
                        'family' => $fam,
                        'hosts' => preg_replace(
                            '/(^| )from any( |$)/',
                            '$1from ! (' . $devices[$ifkey] . ':network)$2',
                            str_replace('%dev%', $devices[$ifkey], $hosts),
                            1
                        ),
                        'opts' => $tagged . ' keep state',
                        'label' => $label,
                    ]);
                }
            }
            $result[] = [
                'section' => $section,
                'interface' => $ifkey,
                'family' => $family,
                'service' => $service,
                'description' => $description,
                'early' => $early,
                'port' => $port,
                'proto' => $proto,
                'label' => PolicyCompiler::label($label),
                'pf' => implode("\n", array_merge($reply, [PolicyCompiler::rule([
                    'action' => 'pass in quick',
                    'on' => $ifkey !== '' ? $devices[$ifkey] : '',
                    'family' => $family,
                    'hosts' => str_replace('%dev%', $ifkey !== '' ? $devices[$ifkey] : 'self', $hosts),
                    'opts' => $tagged . ($state ? ' keep state' : ''),
                    'label' => $label,
                ])])),
            ];
        };

        $ports = $env['ports'] ?? [];
        $admin = [
            'https' => ['HTTPS', 'proto tcp from any to (%dev%) port ' . ($ports['https'] ?? '443'), $ports['https'] ?? '443', 'TCP'],
            'http' => ['HTTP', 'proto tcp from any to (%dev%) port 80', '80', 'TCP'],
            'ssh' => ['SSH', 'proto tcp from any to (%dev%) port ' . ($ports['ssh'] ?? '22'), $ports['ssh'] ?? '22', 'TCP'],
            'ping' => ['PING', null, null, null],
            /* query port of the SNMP agent (System > SNMP), the same source as ADMIN-SNMP */
            'snmp' => ['SNMP', 'proto udp from any to (%dev%) port ' . ($ports['snmp'] ?? '161'), $ports['snmp'] ?? '161', 'UDP'],
        ];
        foreach ($env['access'] ?? [] as $ifkey => $access) {
            foreach (['inet' => $access['admin_access'] ?? [], 'inet6' => $access['admin_access6'] ?? []] as $family => $list) {
                foreach ($list as $item) {
                    if (!isset($admin[$item])) {
                        continue;
                    }
                    [$name, $hosts, $port, $proto] = $admin[$item];
                    if ($item == 'ping') {
                        /* echo request: ICMP type 8, ICMPv6 type 128 */
                        $hosts = $family == 'inet' ? 'proto icmp from any to (%dev%) icmp-type echoreq' :
                            'proto ipv6-icmp from any to (%dev%) icmp6-type echoreq';
                        [$port, $proto] = $family == 'inet' ? ['8', 'ICMP'] : ['128', 'ICMPv6'];
                    }
                    /* with secondary addresses of this family the main access covers the main address only (":0", no
                       aliases); each secondary address gets its own rules below */
                    if (!empty(array_filter($access['secondary'] ?? [], fn($sec) => $sec['family'] === $family))) {
                        $hosts = str_replace('(%dev%)', '(%dev%:0)', $hosts);
                    }
                    $add('admin', $ifkey, $family, $name, gettext('Administrative access'), $hosts, true, false, $port, $proto);
                }
            }
            /* secondary addresses (PolicyNet): each service is opened to that address only */
            foreach ($access['secondary'] ?? [] as $sec) {
                foreach ($sec['admin_access'] as $item) {
                    if (!isset($admin[$item])) {
                        continue;
                    }
                    [$name, $hosts, $port, $proto] = $admin[$item];
                    if ($item == 'ping') {
                        $hosts = $sec['family'] == 'inet' ? 'proto icmp from any to (%dev%) icmp-type echoreq' :
                            'proto ipv6-icmp from any to (%dev%) icmp6-type echoreq';
                        [$port, $proto] = $sec['family'] == 'inet' ? ['8', 'ICMP'] : ['128', 'ICMPv6'];
                    }
                    $hosts = str_replace('to (%dev%)', 'to ' . $sec['address'], $hosts);
                    $add('admin', $ifkey, $sec['family'], $name . ' ' . $sec['address'],
                        sprintf(gettext('Administrative access of %s'), $sec['address']), $hosts, true, false, $port, $proto);
                }
            }
        }

        if (!empty($env['ipv6'])) {
            $add('system', '', 'inet6', 'ICMPv6-ND', gettext('IPv6 neighbour / router discovery, MLD and ICMPv6 errors'),
                'proto ipv6-icmp from any to any icmp6-type { ' . implode(' ', self::ICMP6_SYSTEM) . ' }', true, true,
                '1-4, 130-136, 143', 'ICMPv6');
        }
        foreach ($env['dhcp_server'] ?? [] as $ifkey) {
            $add('system', $ifkey, 'inet', 'DHCP', gettext('DHCP server'), 'proto udp from any port 68 to any port 67', true, true, '67', 'UDP');
        }
        foreach ($env['dhcp6_server'] ?? [] as $ifkey) {
            $add('system', $ifkey, 'inet6', 'DHCPv6', gettext('DHCPv6 server'), 'proto udp from fe80::/10 to any port 547', true, true, '547', 'UDP');
        }
        foreach ($env['dhcp_relay'] ?? [] as [$ifkey, $family, $servers]) {
            $v6 = $family === 'inet6';
            $add('system', $ifkey, $family, 'DHCP-RELAY', gettext('DHCP relay (clients)'),
                $v6 ? 'proto udp from fe80::/10 to any port 547' : 'proto udp from any port 68 to any port 67', true, true,
                $v6 ? '547' : '67', 'UDP');
            /* answers of the DHCP servers reach the relay on the interface towards the servers */
            $add('system', '', $family, 'DHCP-RELAY-REPLY', gettext('DHCP relay (server replies)'),
                sprintf('proto udp from { %s } port %s to (self) port %s', implode(' ', $servers), $v6 ? '547' : '67', $v6 ? '547' : '67'),
                true, true, $v6 ? '547' : '67', 'UDP');
        }
        foreach ($env['dhcp_client'] ?? [] as $ifkey) {
            $add('system', $ifkey, 'inet', 'DHCP', gettext('DHCP client'), 'proto udp from any port 67 to any port 68', true, true, '68', 'UDP');
        }
        foreach ($env['dhcp6_client'] ?? [] as $ifkey) {
            $add('system', $ifkey, 'inet6', 'DHCPv6', gettext('DHCPv6 client'), 'proto udp from fe80::/10 port 547 to any port 546', true, true, '546', 'UDP');
        }
        foreach ($env['dns'] ?? [] as $ifkey) {
            $add('system', $ifkey, '', 'DNS', gettext('DNS service'), 'proto { tcp udp } from any to (%dev%) port 53', true, false, '53', 'TCP/UDP');
        }
        /* DNS over TLS / HTTPS listeners of the DNS service (Network > DNS Servers) */
        foreach ($env['dns_extra'] ?? [] as [$ifkey, $name, $port, $proto]) {
            $add('system', $ifkey, '', $name, gettext('DNS service'), 'proto tcp from any to (%dev%) port ' . (int)$port, true, false, $port, $proto);
        }
        foreach ($env['ntp'] ?? [] as $ifkey) {
            $add('system', $ifkey, '', 'NTP', gettext('NTP service'), 'proto udp from any to (%dev%) port 123', true, false, '123', 'UDP');
        }
        foreach ($env['vpn'] ?? [] as $vpn) {
            $add('system', $vpn['interface'], $vpn['family'] ?? '', $vpn['service'], $vpn['description'], $vpn['hosts'], true, false,
                $vpn['port'] ?? '', $vpn['proto'] ?? '');
        }
        /* captive portals of interfaces (PolicyPortal): login page listeners and DNS before the login */
        foreach ($env['portal'] ?? [] as $svc) {
            $add('system', $svc['interface'], '', $svc['service'], $svc['description'], $svc['hosts'], true, false,
                $svc['port'] ?? '', $svc['proto'] ?? '');
        }
        /*
         * ACME HTTP-01 (System > Certificates): port 80 of the ACME interfaces is redirected ("rdr pass", anchor
         * ospolicy_acme) to the ACME challenge responder only while a certificate is requested. Listed for
         * transparency; no filter rule is generated (rdr pass skips the filter, the anchor is empty otherwise).
         */
        foreach ($env['acme_http'] ?? [] as $ifkey) {
            if (!isset($devices[$ifkey])) {
                continue;
            }
            $result[] = [
                'section' => 'system',
                'interface' => $ifkey,
                'family' => '',
                'service' => 'ACME-HTTP-01',
                'description' => gettext('Certificate validation (HTTP-01): port 80 reaches only the ACME challenge responder, and only while a certificate is requested'),
                'early' => false,
                /* display only: the redirect exists only while a certificate is validated */
                'port' => '80 (' . gettext('only during certificate validation') . ')',
                'proto' => 'TCP',
                'label' => '',
                'temporary' => true,
                'pf' => sprintf('# ACME HTTP-01 on %s: rdr pass in anchor ospolicy_acme, loaded only during a validation', $devices[$ifkey]),
            ];
        }
        if (!empty($env['carp'])) {
            $add('system', '', '', 'CARP', gettext('CARP (high availability)'), 'proto carp from any to any', false, false, 'CARP', 'CARP');
        }
        if (!empty($env['carp'])) {
            /*
             * outgoing CARP advertisements must leave unrouted: the gateway rules of an interface with a gateway
             * ("route-to (if gw) from (if)") would send them through the gateway and decrement the TTL, and carp(4)
             * drops advertisements with a TTL other than 255 (the backup then takes over on that segment)
             */
            $result[] = [
                'section' => 'system',
                'interface' => '',
                'family' => '',
                'service' => 'CARP-OUT',
                'description' => gettext('CARP advertisements sent by this firewall'),
                'early' => false,
                'port' => 'CARP',
                'proto' => 'CARP',
                'label' => PolicyCompiler::label(self::ANCHOR . ':system:any:carp_out'),
                'pf' => 'pass out quick proto carp all no state label "' . PolicyCompiler::label(self::ANCHOR . ':system:any:carp_out') . '"',
            ];
        }
        if (!empty($env['ha_heartbeat'])) {
            /* cluster communication on the heartbeat only, link-local: discovery (CARP), session sync, cluster SSH */
            $add('system', 'ha_heartbeat', 'inet6', 'HA-HEARTBEAT', gettext('High Availability heartbeat (discovery, session sync)'),
                'proto { carp pfsync } from fe80::/10 to any', false, false, 'CARP/PFSYNC', 'CARP/PFSYNC');
            $add('system', 'ha_heartbeat', 'inet6', 'HA-CLUSTER', gettext('High Availability cluster communication'),
                'proto tcp from fe80::/10 to any port { 703 8001 }', true, false, '703, 8001', 'TCP');
        }
        if (!empty($env['pfsync'])) {
            $add('system', $env['pfsync'], '', 'PFSYNC', gettext('State synchronisation (high availability)'), 'proto pfsync from any to any', false, false, 'PFSYNC', 'PFSYNC');
        }
        if (!empty($env['strict'])) {
            /* port forwards and transparent proxies redirecting to local services (127.0.0.1 / ::1) */
            $add('system', '', '', 'REDIRECT', gettext('Traffic redirected to local services'), 'from any to { 127.0.0.0/8 ::1 }', true, false, 'Any', '');
        }
        return $result;
    }

    const CONFIRMED_FILE = '/var/db/ospolicy/localin.confirmed.xml';
    const ROLLBACK_STATE = '/var/db/ospolicy/localin-rollback.json';
    const ACTIVE_FILE = '/var/db/ospolicy/localin.active.pf';

    /**
     * @param string $xml Local-In section
     * @return string|null comparable form (no whitespace, no attributes of the section itself)
     */
    private static function normalise(string $xml): ?string
    {
        $node = @simplexml_load_string($xml);
        if ($node === false) {
            return null;
        }
        $data = json_decode(json_encode($node), true);
        unset($data['@attributes']);
        return json_encode($data);
    }

    /**
     * Unapplied Local-In changes: the saved Local-In configuration differs from the last confirmed one
     * (written by the apply confirmation and after a configuration restore). They are only loaded by the Local-In apply,
     * which arms the rollback timer, never by other firewall reloads.
     * @return bool
     */
    public static function pending(): bool
    {
        if (!is_file(self::CONFIRMED_FILE)) {
            return false;
        }
        $found = Config::getInstance()->object()->xpath('/opnsense/OPNsense/Policy/LocalIn');
        $live = !empty($found) ? self::normalise($found[0]->asXML()) : null;
        return $live !== self::normalise((string)file_get_contents(self::CONFIRMED_FILE));
    }

    /**
     * @return bool a Local-In apply is waiting for its confirmation
     */
    public static function rollbackArmed(): bool
    {
        $state = is_file(self::ROLLBACK_STATE) ? json_decode((string)file_get_contents(self::ROLLBACK_STATE), true) : null;
        return is_array($state) && ($state['deadline'] ?? 0) > time();
    }

    /**
     * The anti-lockout rule as filter_core_get_antilockout() derives it (usable outside the legacy code): none,
     * the Local-In policy is always on and the administrative access of each interface opens the management services.
     * @return array [ifkey => [ports]] (always empty)
     */
    public static function antilockout(): array
    {
        /* no anti-lockout any more (filter_core_get_antilockout()): the administrative access decides */
        return [];
    }

    /**
     * Administrative access service of an anti-lockout port: the GUI port is HTTPS (also when the GUI runs
     * plain HTTP), 80 the HTTP redirect, the SSH port SSH.
     * @param array $env environment()
     * @param string $port anti-lockout port
     * @return string https, http or ssh
     */
    public static function antilockoutService(array $env, string $port): string
    {
        $ports = $env['ports'] ?? [];
        if ($port === (string)($ports['https'] ?? '443')) {
            return 'https';
        } elseif ($port === (string)($ports['ssh'] ?? '22')) {
            return 'ssh';
        }
        return 'http';
    }

    /**
     * Anti-lockout ports whose service is not ticked in the administrative access of the anti-lockout
     * interface, per address family (IPv4 admin_access, IPv6 admin_access6). The anti-lockout follows the
     * administrative access: these are blocked at the end of the Local-In anchor (no stock pass remains).
     * @param array $env environment() plus 'antilockout'
     * @return array [ifkey => ['inet' => [ports], 'inet6' => [ports]]], empty families left out
     */
    public static function antilockoutUnticked(array $env): array
    {
        $result = [];
        foreach ($env['antilockout'] ?? [] as $ifkey => $ports) {
            $access = $env['access'][$ifkey] ?? [];
            foreach (['inet' => 'admin_access', 'inet6' => 'admin_access6'] as $family => $field) {
                $unticked = [];
                foreach (array_unique(array_map('strval', $ports)) as $port) {
                    if (!in_array(self::antilockoutService($env, $port), $access[$field] ?? [], true)) {
                        $unticked[] = $port;
                    }
                }
                if ($family == 'inet6' && isset($env['ipv6']) && empty($env['ipv6'])) {
                    $unticked = []; /* IPv6 not allowed at all */
                }
                if (!empty($unticked)) {
                    $result[$ifkey][$family] = $unticked;
                }
            }
        }
        return $result;
    }

    /**
     * Gateways answers to the firewall itself have to use (reply-to), per interface and family: the configured
     * gateway of every interface that has one (e.g. a second WAN, its SD-WAN member gateway), except upstream
     * (default route) gateways, whose answers already leave by the default route - unless the interface is an SD-WAN
     * member: the prober may move the kernel default to another member, the answers must stay on their link. Interfaces with "disable
     * reply-to" set are left out. Deliberately independent of the global "Disable reply-to" setting: without
     * it a second WAN can not be reached at all (asymmetric answers are dropped upstream).
     * @param array $ifmap interface mapping
     * @return array ifkey => [inet => address, inet6 => address]
     */
    public static function replyGateways(array $ifmap): array
    {
        $result = [];
        try {
            $gws = new \OPNsense\Routing\Gateways();
            $all = $gws->getGateways();
        } catch (\Throwable $e) {
            return [];
        }
        $cfg = Config::getInstance()->object();
        $sdwan = class_exists('OPNsense\\PolicySdwan\\Exclusivity') ? \OPNsense\PolicySdwan\Exclusivity::memberZones() : [];
        foreach ($ifmap as $ifkey => $ifcfg) {
            if ($ifkey == 'lo0' || empty($ifcfg['if'])) {
                continue;
            }
            $node = $cfg->interfaces->$ifkey ?? null;
            if ($node !== null && !empty((string)($node->disablereplyto ?? ''))) {
                continue;
            }
            foreach (['inet', 'inet6'] as $family) {
                foreach ($all as $gw) {
                    if (
                        ($gw['interface'] ?? '') !== $ifkey || ($gw['ipprotocol'] ?? '') !== $family ||
                        !empty($gw['disabled']) || !empty($gw['defunct']) || !empty($gw['force_down']) ||
                        !Util::isIpAddress($gw['gateway'] ?? '')
                    ) {
                        continue;
                    }
                    if (empty($gw['defaultgw']) || isset($sdwan[$ifkey])) {
                        $result[$ifkey][$family] = $gw['gateway'];
                    }
                    /* the first (highest priority) gateway of the interface decides */
                    break;
                }
            }
        }
        return $result;
    }

    /**
     * Collect what the implicit rules depend on from the configuration.
     * @param array $ifmap interface mapping
     * @return array environment for compile() / implicitRules() (without antilockout and protect)
     */
    public static function environment(array $ifmap): array
    {
        $cfg = Config::getInstance()->object();
        $xp = function ($path) use ($cfg) {
            $found = $cfg->xpath($path);
            return !empty($found) ? (string)$found[0] : '';
        };
        $env = ['ports' => [], 'access' => [], 'dhcp_server' => [], 'dhcp6_server' => [], 'dhcp_client' => [],
            'dhcp6_client' => [], 'dns' => [], 'ntp' => [], 'vpn' => [], 'carp' => false, 'pfsync' => '', 'sshlockout' => []];

        /* the same source as the dynamic services ADMIN-HTTPS / ADMIN-SSH / ADMIN-SNMP (ServiceResolver) */
        $admin_ports = AdminPorts::current();
        $env['ports']['https'] = $admin_ports['https'];
        $env['ports']['ssh'] = $admin_ports['ssh'];
        $env['ports']['snmp'] = $admin_ports['snmp'];
        /* IPv6 allowed (System > Settings, IP versions: the stock interface setting; system/ipv6allow is obsolete) */
        $env['ipv6'] = IpVersions::settings($cfg)['inet6'];
        if (empty($xp('/opnsense/system/no_sshlockout'))) {
            $env['sshlockout'] = [$env['ports']['ssh'], $env['ports']['https']];
        }

        $env['replyto'] = self::replyGateways($ifmap);

        if (class_exists('\OPNsense\PolicyNet\InterfaceMeta')) {
            try {
                $env['access'] = (new InterfaceMeta())->accessMap();
            } catch (\Throwable $e) {
                $env['access'] = [];
            }
        }

        /* DHCP: dnsmasq ranges, ISC (dhcpd / dhcpdv6) and Kea */
        $add = function ($key, $ifkey) use (&$env, $ifmap) {
            if (isset($ifmap[$ifkey]) && !in_array($ifkey, $env[$key], true)) {
                $env[$key][] = $ifkey;
            }
        };
        if ($xp('/opnsense/dnsmasq/enable') == '1') {
            foreach ($cfg->xpath('/opnsense/dnsmasq/dhcp_ranges') ?: [] as $range) {
                $v6 = strpos((string)$range->start_addr, ':') !== false || !empty((string)$range->constructor);
                $add($v6 ? 'dhcp6_server' : 'dhcp_server', (string)$range->interface);
            }
        }
        foreach (['dhcpd' => 'dhcp_server', 'dhcpdv6' => 'dhcp6_server'] as $section => $key) {
            foreach ($cfg->xpath("/opnsense/{$section}/*") ?: [] as $node) {
                if (isset($node->enable) && (string)$node->enable !== '0') {
                    $add($key, $node->getName());
                }
            }
        }
        foreach (['dhcp4' => 'dhcp_server', 'dhcp6' => 'dhcp6_server'] as $section => $key) {
            if ($xp("/opnsense/OPNsense/Kea/{$section}/general/enabled") == '1') {
                foreach (explode(',', $xp("/opnsense/OPNsense/Kea/{$section}/general/interfaces")) as $ifkey) {
                    $add($key, $ifkey);
                }
            }
        }
        /* DHCP relay (stock dhcrelay / dhcrelay6, also written by the interface editor): client side interface and servers */
        $env['dhcp_relay'] = [];
        $destinations = [];
        foreach ($cfg->xpath('/opnsense/OPNsense/DHCRelay/destinations') ?: [] as $dest) {
            $destinations[(string)$dest['uuid']] = array_values(array_filter(explode(',', (string)$dest->server)));
        }
        foreach ($cfg->xpath('/opnsense/OPNsense/DHCRelay/relays') ?: [] as $relay) {
            $servers = $destinations[(string)$relay->destination] ?? [];
            if ((string)$relay->enabled === '1' && isset($ifmap[(string)$relay->interface]) && !empty($servers)) {
                $env['dhcp_relay'][] = [(string)$relay->interface, str_contains($servers[0], ':') ? 'inet6' : 'inet', $servers];
            }
        }
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if ((string)$node->ipaddr == 'dhcp') {
                $add('dhcp_client', $ifkey);
            }
            if (in_array((string)$node->ipaddrv6, ['dhcp6', 'slaac'], true)) {
                $add('dhcp6_client', $ifkey);
            }
        }

        /* DNS (Unbound or dnsmasq DNS): selected interfaces, else every interface without a gateway */
        $unbound = $xp('/opnsense/OPNsense/unboundplus/general/enabled') == '1';
        $dnsmasq_dns = $xp('/opnsense/dnsmasq/enable') == '1' && !in_array($xp('/opnsense/dnsmasq/port'), ['0'], true);
        if ($unbound || $dnsmasq_dns) {
            $selected = array_filter(explode(',', $xp('/opnsense/OPNsense/PolicyNet/NetServices/dns/interfaces')));
            if (empty($selected) && $unbound) {
                $selected = array_filter(explode(',', $xp('/opnsense/OPNsense/unboundplus/general/active_interface')));
            }
            foreach ($ifmap as $ifkey => $ifcfg) {
                if ($ifkey == 'lo0' || empty($ifcfg['if'])) {
                    continue;
                }
                $node = $cfg->interfaces->$ifkey ?? null;
                $internal = $node === null || ((string)($node->gateway ?? '') === '' && (string)($node->gatewayv6 ?? '') === '' &&
                    (string)($node->ipaddr ?? '') != 'dhcp');
                if (!empty($selected) ? in_array($ifkey, $selected, true) : $internal) {
                    $add('dns', $ifkey);
                }
            }
        }
        /* the DNS service list (Network > DNS Servers) is explicit: no entry means no DNS service there */
        if ($unbound && class_exists('\OPNsense\PolicyNet\DnsServer')) {
            try {
                $svc = \OPNsense\PolicyNet\DnsServer::localInServices();
                $env['dns'] = [];
                foreach ($svc['dns'] as $ifkey) {
                    $add('dns', $ifkey);
                }
                $env['dns_extra'] = array_values(array_filter($svc['extra'], fn($item) => isset($ifmap[$item[0]])));
            } catch (\Throwable $e) {
                /* keep the derived list */
            }
        }

        /*
         * NTP: ntpd runs while time servers are configured; its interfaces, else every interface without a gateway.
         * Not on an uplink (interface with a gateway, also a gateway object of it, e.g. an SD-WAN member) unless it was
         * chosen explicitly in System: Settings (ntpd.policy_serve): ntpd also listens on the uplinks to synchronize,
         * which is no "local NTP server".
         */
        if ($xp('/opnsense/system/timeservers') !== '') {
            /* System: Settings stores the choice of "Serve time to local clients (NTP server)" (none / all / interfaces) */
            $serve = $xp('/opnsense/ntpd/policy_serve');
            $selected = array_filter(explode(',', $serve !== '' ? (in_array($serve, ['none', 'all'], true) ? '' : $serve)
                : $xp('/opnsense/ntpd/interface')));
            $gwIfs = [];
            foreach ($cfg->xpath('/opnsense/OPNsense/Gateways/gateway_item') ?: [] as $gw) {
                if (empty((string)$gw->disabled) && (string)$gw->interface !== '') {
                    $gwIfs[(string)$gw->interface] = true;
                }
            }
            foreach ($ifmap as $ifkey => $ifcfg) {
                $node = $cfg->interfaces->$ifkey ?? null;
                if ($ifkey == 'lo0' || empty($ifcfg['if']) || $node === null) {
                    continue;
                }
                $internal = (string)$node->gateway === '' && (string)$node->gatewayv6 === '' && (string)$node->ipaddr != 'dhcp' &&
                    !isset($gwIfs[$ifkey]);
                if ($serve === 'none') {
                    continue;
                }
                /* chosen explicitly there: any interface (also WAN-role), else the internal ones */
                if ($serve !== '' && $serve !== 'all' ? in_array($ifkey, $selected, true)
                    : ($internal && (empty($selected) || in_array($ifkey, $selected, true)))) {
                    $add('ntp', $ifkey);
                }
            }
        }

        /* VPN listeners */
        $ipsec = false;
        foreach ($cfg->xpath('/opnsense/OPNsense/Swanctl/Connections/Connection') ?: [] as $conn) {
            $ipsec = $ipsec || (string)$conn->enabled == '1';
        }
        foreach ($cfg->xpath('/opnsense/ipsec/phase1') ?: [] as $phase1) {
            $ipsec = $ipsec || !isset($phase1->disabled);
        }
        if ($ipsec && $xp('/opnsense/ipsec/enable') !== '0') {
            $env['vpn'][] = ['interface' => '', 'service' => 'IKE', 'description' => gettext('IPsec key exchange'),
                'hosts' => 'proto udp from any to (self) port { 500 4500 }', 'port' => '500, 4500', 'proto' => 'UDP'];
            $env['vpn'][] = ['interface' => '', 'service' => 'ESP', 'description' => gettext('IPsec ESP'),
                'hosts' => 'proto esp from any to (self)', 'port' => 'ESP', 'proto' => 'ESP'];
        }
        /* IPsec tunnels (VPN > IPsec Tunnels): IKE and ESP from the peer on the tunnel's outgoing interface */
        foreach ($cfg->xpath('/opnsense/OPNsense/PolicyVpn/tunnels/tunnel') ?: [] as $tunnel) {
            if ((string)$tunnel->enabled !== '1' || (string)$tunnel->interface === '') {
                continue;
            }
            $peer = (string)$tunnel->type === 'static' && Util::isIpAddress((string)$tunnel->remote_gateway)
                ? (string)$tunnel->remote_gateway : 'any';
            $fam = (string)$tunnel->family === 'inet6' ? 'inet6' : 'inet';
            $name = (string)$tunnel->name;
            $env['vpn'][] = ['interface' => (string)$tunnel->interface, 'family' => $fam, 'service' => 'IKE ' . $name,
                'description' => sprintf(gettext('IPsec tunnel %s: key exchange'), $name),
                'hosts' => sprintf('proto udp from %s to (self) port { 500 4500 }', $peer), 'port' => '500, 4500', 'proto' => 'UDP'];
            $env['vpn'][] = ['interface' => (string)$tunnel->interface, 'family' => $fam, 'service' => 'ESP ' . $name,
                'description' => sprintf(gettext('IPsec tunnel %s: ESP'), $name),
                'hosts' => sprintf('proto esp from %s to (self)', $peer), 'port' => 'ESP', 'proto' => 'ESP'];
            /* dial-up tunnel handing out this firewall as DNS server: DNS from its client address ranges (enc0) */
            if ((string)$tunnel->type === 'dialup' && (string)$tunnel->dns_mode === 'firewall' && (string)$tunnel->mode_cfg === '1' &&
                class_exists('OPNsense\\PolicyVpn\\Dialup')) {
                $pools = \OPNsense\PolicyVpn\Dialup::interfaces()['vpn:' . $name]['pools'] ?? ['inet' => [], 'inet6' => []];
                $cidrs = array_merge($pools['inet'], $pools['inet6']);
                if (!empty($cidrs)) {
                    $env['vpn'][] = ['interface' => '', 'service' => 'DNS ' . $name,
                        'description' => sprintf(gettext('IPsec dial-up %s: DNS service for the clients'), $name),
                        'hosts' => sprintf('proto { tcp udp } from { %s } to (self) port 53', implode(' ', $cidrs)),
                        'port' => '53', 'proto' => 'TCP/UDP'];
                }
            }
        }
        foreach ($cfg->xpath('/opnsense/OPNsense/OpenVPN/Instances/Instance') ?: [] as $inst) {
            if ((string)$inst->enabled != '1' || (string)$inst->role != 'server') {
                continue;
            }
            $proto = stripos((string)$inst->proto, 'tcp') !== false ? 'tcp' : 'udp';
            $port = ctype_digit((string)$inst->port) ? (string)$inst->port : '1194';
            $local = (string)$inst->local;
            /* VPN > OpenVPN (managed server instances): only on their listen interfaces, with reply-to */
            $managed = (string)$inst['uuid'] !== '' ? ($cfg->xpath(sprintf('/opnsense/OPNsense/PolicyOvpn/instances/instance[stock="%s"]',
                (string)$inst['uuid'])) ?: []) : [];
            if (!empty($managed)) {
                foreach (array_filter(explode(',', (string)$managed[0]->interfaces)) as $ifkey) {
                    $env['vpn'][] = ['interface' => $ifkey, 'service' => strtoupper("OpenVPN-{$proto}-{$port}"),
                        'description' => sprintf(gettext('OpenVPN %s (VPN > OpenVPN)'), (string)$managed[0]->name),
                        'hosts' => sprintf('proto %s from any to (self) port %s', $proto, $port), 'port' => $port,
                        'proto' => strtoupper($proto)];
                    /* single sign-on: HTTPS sign-in callback of openvpn-auth-oauth2 (PolicyOvpn\Sso) */
                    if ((string)$managed[0]->auth_method === 'sso' && ctype_digit((string)$managed[0]->sso_port)) {
                        $sp = (string)$managed[0]->sso_port;
                        $env['vpn'][] = ['interface' => $ifkey, 'service' => 'OpenVPN-SSO-' . $sp,
                            'description' => sprintf(gettext('OpenVPN %s single sign-on page'), (string)$managed[0]->name),
                            'hosts' => sprintf('proto tcp from any to (self) port %s', $sp), 'port' => $sp, 'proto' => 'TCP'];
                    }
                }
                continue;
            }
            $env['vpn'][] = [
                'interface' => '',
                'service' => strtoupper("OpenVPN-{$proto}-{$port}"),
                'description' => sprintf(gettext('OpenVPN server %s'), (string)$inst->description),
                'hosts' => sprintf('proto %s from any to %s port %s', $proto, Util::isIpAddress($local) ? $local : '(self)', $port),
                'port' => $port,
                'proto' => strtoupper($proto),
            ];
        }
        /* WireGuard instances: on the interface chosen in VPN > WireGuard (PolicyWireguard side record), else any */
        $wgParent = [];
        foreach ($cfg->xpath('/opnsense/OPNsense/PolicyWireguard/instances/instance') ?: [] as $inst) {
            if ((string)$inst->interface !== '' && isset($ifmap[(string)$inst->interface])) {
                $wgParent[(string)$inst->server] = (string)$inst->interface;
            }
        }
        foreach ($cfg->xpath('/opnsense/OPNsense/wireguard/server/servers/server') ?: [] as $server) {
            if ((string)$server->enabled == '1' && ctype_digit((string)$server->port)) {
                $env['vpn'][] = [
                    'interface' => $wgParent[(string)$server['uuid']] ?? '',
                    'service' => 'WireGuard-' . (string)$server->port,
                    'description' => sprintf(gettext('WireGuard instance %s'), (string)$server->name),
                    'hosts' => sprintf('proto udp from any to (self) port %s', (string)$server->port),
                    'port' => (string)$server->port,
                    'proto' => 'UDP',
                ];
            }
        }

        /* captive portals of interfaces (PolicyPortal) */
        $env['portal'] = [];
        if (class_exists('\\OPNsense\\PolicyPortal\\Portals')) {
            try {
                $env['portal'] = \OPNsense\PolicyPortal\Portals::localInServices($ifmap);
            } catch (\Throwable $e) {
                $env['portal'] = [];
            }
        }
        foreach ($cfg->xpath('/opnsense/virtualip/vip') ?: [] as $vip) {
            $env['carp'] = $env['carp'] || (string)$vip->mode == 'carp';
        }
        /* High Availability cluster (PolicyHa): CARP on the shared addresses, heartbeat traffic on hb0 */
        if (class_exists('\\OPNsense\\PolicyHa\\Cluster') && \OPNsense\PolicyHa\Cluster::enabled()) {
            $env['carp'] = true;
            $env['ha_heartbeat'] = \OPNsense\PolicyHa\Cluster::HB_DEV;
        }
        $pfsync = $xp('/opnsense/hasync/pfsyncinterface');
        $env['pfsync'] = $pfsync !== '' && isset($ifmap[$pfsync]) ? $pfsync : '';
        $env['strict'] = $xp('/opnsense/OPNsense/Policy/LocalIn/general/implicit_deny') == 'strict';
        /* ACME HTTP-01 (System > Certificates): the ACME interfaces, when an enabled certificate uses HTTP-01 */
        $env['acme_http'] = [];
        $http = [];
        foreach ($cfg->xpath('/opnsense/OPNsense/AcmeClient/validations/validation') ?: [] as $val) {
            if ((string)$val->method == 'http01' && (string)$val->enabled == '1') {
                $http[] = (string)$val['uuid'];
            }
        }
        foreach ($cfg->xpath('/opnsense/OPNsense/AcmeClient/certificates/certificate') ?: [] as $cert) {
            if ((string)$cert->enabled == '1' && in_array((string)$cert->validationMethod, $http, true)) {
                foreach (array_filter(explode(',', $xp('/opnsense/OPNsense/PolicyCert/acme/interfaces'))) as $ifkey) {
                    if (isset($ifmap[$ifkey]) && !in_array($ifkey, $env['acme_http'], true)) {
                        $env['acme_http'][] = $ifkey;
                    }
                }
                break;
            }
        }
        return $env;
    }
}
