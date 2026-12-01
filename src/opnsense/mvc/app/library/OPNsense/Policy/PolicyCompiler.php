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

use OPNsense\Firewall\Util;

/**
 * Translate the firewall policies and the central SNAT table into raw pf(4) text for the "ospolicy"
 * filter anchor (see policy_firewall() in plugins.inc.d/policy.inc, which loads it and references it at
 * the head of the main ruleset, before all stock filter rules).
 *
 * Filter anchor, all decisions "quick" so pf stops at the first match:
 *  1. ingress admission, on every interface used as incoming interface of at least one usable ACCEPT
 *     policy (DENY-only interfaces get no admission, the stock rules handle their traffic):
 *     - "match" rule tagging anything not destined to the firewall itself "pin_<ifkey>",
 *     - "match" rules re-tagging broadcast and multicast destinations "pol_noadmit", these are delivered to
 *       local sockets and never forwarded, so they stay governed by the stock rules,
 *     - stock protections for the tagged traffic, as the anchor precedes the stock rules implementing them:
 *       anti-spoofing, "Block bogon networks" / "Block private networks" of the interface, port 0, the
 *       virusprot table and "Allow IPv6" (see protectionRules()),
 *     - per ACCEPT policy, in sequence order: pass what the policy could accept (its source, destination
 *       and services, so no state is created for traffic no policy can allow), with reply-to; policy routes
 *       (module PolicyRoute, Network > Policy Routes) are applied first by a sub-anchor call in front of each
 *       admission rule (route-to has to be chosen on the way in, see \OPNsense\PolicyRoute\PolicyRoutes).
 *     Traffic to the firewall itself is left to the stock rules.
 *  2. central SNAT classification: "match out on <dstif> ... received-on <srcif> tag snat_<n>", emitted in
 *     reverse table order so the first matching SNAT rule sets the tag (the last matching match rule wins).
 *  3. policies, in sequence order, at egress (out on the outgoing interface, received-on the incoming one).
 *     The original addresses are matched: stock outbound NAT is suppressed for admitted traffic by
 *     "no nat on <if> tagged pin_<ifkey>" rules in the main nat ruleset (registered as stock source NAT
 *     rules in front of all others; on FreeBSD 15 a match inside a nat-anchor does not end the evaluation
 *     of the main nat rules, and pf drops a packet matched by both a legacy nat rule and a filter nat-to
 *     rule), translation is done by the policy rule itself.
 *     An ACCEPT rule is emitted once per applicable SNAT rule ("tagged snat_<n> nat-to <target>")
 *     followed by the untranslated variant.
 *  4. implicit deny: block anything leaving that was received on any interface ("received-on any"), i.e.
 *     all forwarded traffic no policy accepted. Locally originated traffic has no receiving interface and
 *     stays governed by the stock rules. The rule names no interface, so interfaces created later are
 *     covered before the next reload.
 *
 * Security profiles (ACCEPT policies, see Inspection and boundgate/docs-internal/security-profiles-integration.md):
 *  - flow-based IPS / certificate inspection: the admission rules of the policy carry "divert-to <port>" of
 *    its inspection instance (or become a logged block while a fail closed instance is down),
 *  - proxy-based: translation rules at the head of the anchor (rdr-anchor "ospolicy") redirect TCP 80/443
 *    to the proxy listener (see redirectRules()), a tagged pass admits them; the policy's own admission and
 *    egress rules leave out the redirected ports, so unredirected web traffic falls through; for an earlier
 *    DENY policy exempted from the redirect, a logged block with its label follows the admission rules,
 *  - DNS filter: UDP/TCP 53 of the policy's sources is redirected to the firewall's resolver,
 *  - proxy-based with IPS: the proxy's own outgoing connections (DSCP mark of the listener, user of the proxy)
 *    and, with deep inspection, the inspection hop on the internal loopback (decrypted requests / responses
 *    replayed by the proxy module) are diverted to the policy's IPS instance (see proxyInspectionRules()).
 *
 * Interface "any" (srcintf / dstintf, like the reference firewall) stands for every assigned interface (but lo0): the
 * admission is emitted on each of them, the egress rules per pair (see expandInterfaces()).
 *
 * Egress rules of a policy carry its uuid as label (counters, filter log), its admission rules
 * "admit:<uuid>" (not counted twice), protections "ospolicy:<check>:<ifkey>". Labels are at most 63
 * characters (pf limit). The filter log only knows the rule number inside the anchor, so every loaded
 * ruleset is recorded as a generation (rule number => label, load time, see recordGeneration()), the
 * traffic view maps a log record with the generation that was loaded at its time.
 * NAT64 / NAT46 policies (field nat_af, see afRules()): pf translates the address family with "af-to" on the
 * inbound pass rule, so these policies are admission rules only: "pass in quick on <srcif> [route-to (<dstif> <gw>)]
 * inet6 ... to <NAT64 prefix> ... af-to inet from <source>". The translated packet is routed by pf without an
 * outbound ruleset pass (FreeBSD pf_route() skips it for af-to states), so there are no egress rules; earlier
 * DENY policies are repeated as inbound blocks in front of them.
 */
class PolicyCompiler
{
    const ANCHOR = 'ospolicy';
    /** @var array "srcdev|dstdev" => true, pairs of policies whose traffic is re-injected by an IPS instance */
    private static $reinjectPairs = [];
    const TAG_PREFIX = 'pin_';
    const TAG_NOADMIT = 'pol_noadmit';
    const SNAT_TAG_PREFIX = 'snat_';
    /* destinations never forwarded (limited broadcast, multicast), interface broadcasts are added per interface */
    const NON_UNICAST = ['255.255.255.255', '224.0.0.0/4', 'ff00::/8'];
    /* fixed label, so implicit deny hits can be shown in the policy table and found in the log */
    const IMPLICIT_DENY_LABEL = '00000000-0000-4000-8000-0000000000de';
    const ADMIT_LABEL_PREFIX = 'admit:';
    /* pf label size (PF_RULE_LABEL_SIZE) minus the terminating NUL */
    const LABEL_MAX = 63;
    /* stock "Block private networks" lists, see filter_core_rules_system() */
    const PRIVATE_NETWORKS = [
        'inet' => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16'],
        'inet6' => ['fd00::/8', 'fe80::/10'],
    ];
    /* loaded rulesets (rule number => label), newest last, for mapping filter log records */
    const GENERATIONS_FILE = '/var/db/policy_generations.json';
    const GENERATIONS_KEEP = 32;
    /*
     * NAT64 to a plain interface: route-to on the af-to rule; off (lab 2026-11-29: not steered, see afRules()). NAT64
     * through SD-WAN members always carries route-to to the translating member (demo 2026-12-01, FreeBSD 15.1-p1:
     * af-to with route-to leaves on the member while the kernel default route stays on a dead one)
     */
    const AFTO_ROUTE_TO = false;

    /**
     * @var string NAT mode of this compile (NatObjects::MODE_CENTRAL / MODE_POLICY)
     */
    private static $natMode = NatObjects::MODE_CENTRAL;

    /**
     * @var int counter of the policy-based fixed port range classification tags
     */
    private static $natSeq = 0;

    /**
     * @var array central SNAT NAT46 / NAT64 rules of this compile (SnatCompiler::afEntries())
     */
    private static $afSnats = [];

    /**
     * @var array table name => entries of the NAT64 destinations (embedded IPv4 networks), declared at the head of
     *            the anchor
     */
    private static $afTables = [];

    /**
     * @var array lowercase FQDN => managed alias name
     */
    private static $fqdnAliases = [];

    /**
     * @var array interface key => device
     */
    private static $devices = [];

    /**
     * @var array IPsec dial-up tunnels (PolicyVpn\Dialup): "vpn:<tunnel>" => [inet => [CIDR], inet6 => [CIDR]], the
     *            client address ranges; the interface is enc0 restricted to them (see vpnHosts())
     */
    private static $vpnPools = [];

    /**
     * @var array|null SD-WAN (module PolicySdwan) of this compile: zones by interface key "sdwan:<name>", members,
     *                 rules and current decisions, see sdwan(); null until first used
     */
    private static $sdwan = null;

    /**
     * @var array SD-WAN admission sub-anchors of this compile: name => context (see admissionRules())
     */
    private static $sdwanAnchors = [];

    /**
     * @var array NAT64 policies of this compile translating towards SD-WAN members: policy uuid => ['candidates' =>
     *            outgoing interface keys, 'member' => interface key translating] (see afRules(), decide.php)
     */
    private static $sdwanAf = [];

    /**
     * @var array|null policy routes of this compile (module PolicyRoute): ['rows' => enabled routes, 'hop' => callable],
     *                 null until first used, see policyRoutes()
     */
    private static $policyRoutes = null;

    /**
     * @var array policy route sub-anchors of this compile: name => context (see policyRouteCall())
     */
    private static $policyRouteAnchors = [];

    /**
     * @var bool traffic shaping module present (see compile(), \OPNsense\PolicyShaper\ShapingCompiler)
     */
    private static $shaping = false;

    /**
     * @var array interface mapping of this compile (dynamic gateways of policy routes)
     */
    private static $ifmap = [];

    /**
     * @var string state options of accepted policy traffic, " (pflow)" while Log & Report collects flow records
     */
    private static $stateOpts = '';

    /**
     * @var array policy uuid => security profile actions of the policy (see compile(), Inspection::resolver())
     */
    private static $inspection = [];

    /**
     * @var array policy uuid => list of note codes (security profile fallbacks, shadowing)
     */
    private static $notes = [];

    /**
     * @var array incoming interface key => block rules of DENY policies exempted from a later redirect (see
     *            redirectRules()), appended after the admission rules of the interface (see ingressRules())
     */
    private static $redirectDenies = [];

    /**
     * @var object|false|null internet service resolver (\OPNsense\PolicyIsdb\Resolver), false without the module
     */
    private static $isdbResolver = null;

    /**
     * @var array "<policy uuid>|<field>" => resolved internet service tuples (see isdbTuples())
     */
    private static $isdbCache = [];

    /**
     * @var array "<table>" => inet | inet6, address family of the internet service tables in use
     */
    private static $tableFamilies = [];

    /**
     * @var array internet service table => file, declared at the head of the anchor
     */
    private static $isdbTables = [];

    /**
     * @var array internet service / group names used by the compiled policies
     */
    private static $isdbNames = [];

    /**
     * @var int counter of the Geo Blocking inline anchors of this compile ("g<n>", see geoRules())
     */
    private static $geoSeq = 0;

    /**
     * @param Policy $mdl policy model
     * @param CentralSnat $snat central SNAT model
     * @param array $ifmap interface key => ['if' => device, 'gateway' => .., 'gatewayv6' => ..]
     * @param array $options
     *        'gateway' => unused (the former per policy gateway, now policy routes)
     *        'schedule' => callable(name): bool, true while the schedule is active,
     *        'replyto' => bool, add reply-to to the ingress admission on interfaces with a gateway,
     *        'protect' => stock protection settings: 'ipv6' (IPv6 allowed), 'port0', 'virusprot' (blocks
     *                     enabled), 'log_block', 'log_bogons', 'log_private' (logging), 'antispoof_skip'
     *                     (interface keys without anti-spoofing, bridge members)
     *        'pflow' => bool, export the states of accepted policies with pflow(4) (Log & Report session end)
     * @return array ['filter' => text, 'exempt' => interface keys admitted (stock NAT exemption),
     *               'inactive' => policy uuids skipped by schedule]
     */
    public static function compile(Policy $mdl, CentralSnat $snat, array $ifmap, array $options = []): array
    {
        self::$fqdnAliases = Policy::fqdnAliases();
        NatObjects::reset();
        self::$natMode = NatObjects::mode();
        self::$natSeq = 0;
        self::$afSnats = [];
        self::$afTables = [];
        self::$stateOpts = !empty($options['pflow']) ? ' (pflow)' : '';
        self::$isdbResolver = null;
        self::$isdbCache = [];
        self::$tableFamilies = [];
        self::$isdbTables = [];
        self::$isdbNames = [];
        self::$geoSeq = 0;
        if (class_exists('OPNsense\\PolicyUser\\PolicyTables')) {
            \OPNsense\PolicyUser\PolicyTables::reset();
        }
        self::$devices = [];
        self::$sdwan = null;
        self::$sdwanAnchors = [];
        self::$sdwanAf = [];
        self::$policyRoutes = null;
        self::$policyRouteAnchors = [];
        if (class_exists('OPNsense\\PolicyNet\\Zones')) {
            \OPNsense\PolicyNet\Zones::reset();
        }
        self::$ifmap = $ifmap;
        foreach ($ifmap as $ifname => $ifcfg) {
            if (!empty($ifcfg['if']) && $ifname != 'lo0') {
                self::$devices[$ifname] = $ifcfg['if'];
            }
        }
        /* IPsec dial-up tunnels: one interface "vpn:<tunnel>" each = enc0 restricted to its client address ranges */
        self::$vpnPools = [];
        if (class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            foreach (\OPNsense\PolicyVpn\Dialup::interfaces() as $key => $info) {
                if ($info['enabled'] && (!empty($info['pools']['inet']) || !empty($info['pools']['inet6']))) {
                    self::$devices[$key] = 'enc0';
                    self::$vpnPools[$key] = $info['pools'];
                }
            }
        }
        $schedule = $options['schedule'] ?? fn($name) => true;
        /* traffic shaping (module PolicyShaper): classification rules and sub-anchors, see ShapingCompiler */
        self::$shaping = class_exists('OPNsense\\PolicyShaper\\ShapingCompiler');
        if (self::$shaping) {
            \OPNsense\PolicyShaper\ShapingCompiler::begin(self::$devices, $schedule);
        }

        $policies = [];
        $inactive = [];
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled)) {
                continue;
            } elseif (!$policy->schedule->isEmpty() && !$schedule((string)$policy->schedule)) {
                $inactive[] = $policy->getAttribute('uuid');
                continue;
            }
            $policies[] = $policy;
        }

        $protect = ($options['protect'] ?? []) + [
            'ipv6' => true,
            'port0' => true,
            'virusprot' => true,
            'log_block' => true,
            'log_bogons' => true,
            'log_private' => true,
            'antispoof_skip' => [],
        ];

        /* security profiles: what each ACCEPT policy has to do (see Inspection::resolver()) */
        $inspect = $options['inspection'] ?? null;
        self::$inspection = [];
        self::$notes = [];
        self::$redirectDenies = [];
        /* internet services first: their tables give the address families used while compiling */
        foreach ($policies as $policy) {
            foreach (array_keys(Policy::ISDB_FIELDS) as $field) {
                self::isdbTuples($policy, $field);
            }
        }
        $seq = 0;
        foreach ($policies as $policy) {
            if ($inspect === null || (string)$policy->action != 'accept') {
                continue;
            }
            if (self::afMode($policy) !== null) {
                /* NAT46 / NAT64: translated on the way in, no divert / redirect / proxy can follow */
                if (!empty(array_filter(Policy::profileSelections($policy)))) {
                    self::note($policy, 'af_no_profiles');
                }
                continue;
            }
            try {
                $info = $inspect($policy);
            } catch (\Throwable $e) {
                /* an engine module failing must not take the whole ruleset down (fail closed for everything) */
                syslog(LOG_ERR, sprintf(
                    'firewall policy: security profiles of policy %s not resolved, compiled without them: %s',
                    (string)$policy->sequence,
                    $e->getMessage()
                ));
                self::note($policy, 'engine_error');
                $info = null;
            }
            if ($info === null) {
                continue;
            }
            $info['n'] = ++$seq;
            $info['web'] = [];
            if ($info['proxy'] !== null) {
                if (!$info['proxy']['up'] || empty($info['proxy']['http'])) {
                    /* listener missing or the proxy is down: fail open, the web traffic passes uninspected */
                    syslog(LOG_WARNING, sprintf(
                        'firewall policy: proxy listener of policy %s not available, web traffic not inspected',
                        (string)$policy->sequence
                    ));
                    self::note($policy, 'proxy_down');
                } else {
                    $ports = [80 => $info['proxy']['http']];
                    if (!empty($info['proxy']['https'])) {
                        $ports[443] = $info['proxy']['https'];
                    }
                    $matched = self::servicePorts($policy, ['tcp'], array_keys($ports));
                    $info['web'] = array_intersect_key($ports, array_flip($matched));
                }
            }
            if ($info['ips'] !== null && in_array($info['ips']['action'], ['pass', 'block'], true)) {
                syslog(LOG_WARNING, sprintf(
                    'firewall policy: IPS instance of policy %s not ready (%s), %s',
                    (string)$policy->sequence,
                    $info['ips']['reason'] ?? 'down',
                    $info['ips']['action'] == 'block' ? 'traffic blocked (fail closed)' : 'traffic not inspected (fail open)'
                ));
                self::note($policy, 'ips_' . $info['ips']['action']);
            }
            self::$inspection[$policy->getAttribute('uuid')] = $info;
        }

        /* interface pairs (devices "src|dst") of policies diverted to an IPS instance, see egressVariants() */
        self::$reinjectPairs = [];
        foreach ($policies as $policy) {
            if ((string)$policy->action != 'accept' || !self::reinjected($policy)) {
                continue;
            }
            foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                foreach (self::expandInterfaces($policy->dstintf->getValues()) as $dstintf) {
                    if ($srcintf !== $dstintf && isset(self::$devices[$srcintf], self::$devices[$dstintf])) {
                        self::$reinjectPairs[self::$devices[$srcintf] . '|' . self::$devices[$dstintf]] = true;
                    }
                }
            }
        }

        /* interface zones without "Block intra-zone traffic": implicit ACCEPT between members, after every policy */
        foreach (self::intrazonePolicies() as $policy) {
            $policies[] = $policy;
        }

        /* central NAT: the NAT46 / NAT64 rules of the table give the source translation of NAT46 / NAT64 policies */
        self::$afSnats = self::$natMode === NatObjects::MODE_CENTRAL ? SnatCompiler::afEntries($snat) : [];
        $admission = self::admissionRules($ifmap, !empty($options['replyto']), $protect['ipv6'], $policies);
        $srcintfs = [];
        foreach (array_keys($admission) as $srcintf) {
            $srcintfs[$srcintf] = self::$devices[$srcintf];
        }

        $lines = ['# generated by the firewall policy engine, do not edit'];
        /* destination NAT of the virtual IPs first: the policies (and the redirects below) see the mapped address */
        $vipRdr = self::$natMode === NatObjects::MODE_POLICY ? self::policyVipRules($policies) : NatObjects::centralRdr(self::$devices);
        if (!empty($vipRdr)) {
            $lines[] = self::$natMode === NatObjects::MODE_POLICY
                ? '# virtual IPs used by policies (policy-based NAT, see policyVipRules())'
                : '# virtual IPs (central NAT: every enabled virtual IP)';
            foreach ($vipRdr as $line) {
                $lines[] = $line;
            }
        }
        /* captive portals of interfaces (PolicyPortal): in front of the security profile redirects, first match wins */
        $redirects = self::redirectRules($policies, $ifmap, $protect['ipv6']);
        $portalRdr = class_exists('OPNsense\\PolicyPortal\\Portals') ? \OPNsense\PolicyPortal\Portals::rdrRules(self::$devices, $ifmap, $protect['ipv6'], $redirects) : [];
        if (!empty($portalRdr)) {
            $lines[] = '# captive portals (see \\OPNsense\\PolicyPortal\\Portals::rdrRules())';
            foreach ($portalRdr as $line) {
                $lines[] = $line;
            }
        }
        if (!empty($redirects)) {
            /* translation rules precede the filter rules in a ruleset (rdr-anchor "ospolicy") */
            $lines[] = '# security profile redirects (policy order, see redirectRules())';
            foreach ($redirects as $line) {
                $lines[] = $line;
            }
        }
        $lines[] = '# ingress admission';
        foreach (self::ingressRules($srcintfs, $ifmap, $protect, $admission) as $line) {
            $lines[] = $line;
        }

        if (self::$shaping) {
            /* traffic shaping of the proxy's connections: both directions on their own state, before their steering */
            $proxyIfs = [];
            foreach ($policies as $policy) {
                if (!empty(self::$inspection[$policy->getAttribute('uuid')]['web'])) {
                    $proxyIfs = array_merge($proxyIfs, self::expandInterfaces($policy->dstintf->getValues()));
                }
            }
            $shapeProxy = \OPNsense\PolicyShaper\ShapingCompiler::proxyRules(array_values(array_unique($proxyIfs)), $protect['ipv6']);
            if (!empty($shapeProxy)) {
                $lines[] = '# traffic shaping of the proxy\'s connections (first match, see ShapingCompiler::proxyRules())';
                foreach ($shapeProxy as $line) {
                    $lines[] = $line;
                }
            }
        }
        $routeProxy = self::policyRouteProxyRules($policies, $protect['ipv6']);
        if (!empty($routeProxy)) {
            /* policy routes precede SD-WAN, before the proxy's SD-WAN and IPS rules (they carry the IPS divert) */
            $lines[] = '# policy routes of the proxy\'s connections (proxy-based policies, see policyRouteProxyRules())';
            foreach ($routeProxy as $line) {
                $lines[] = $line;
            }
        }
        $sdwanProxy = self::sdwanProxyRules($policies, $protect['ipv6']);
        if (!empty($sdwanProxy)) {
            /* before the IPS rules of the proxy's connections: the steering rules carry their divert */
            $lines[] = '# SD-WAN steering of the proxy\'s connections (proxy-based zone policies, see sdwanProxyRules())';
            foreach ($sdwanProxy as $line) {
                $lines[] = $line;
            }
        }
        $proxyIps = self::proxyInspectionRules($policies, $protect['ipv6']);
        if (!empty($proxyIps)) {
            $lines[] = '# IPS on proxied traffic: connections of the proxy, inspection hop (see proxyInspectionRules())';
            foreach ($proxyIps as $line) {
                $lines[] = $line;
            }
        }

        /* policy-based NAT mode: the Central SNAT table is kept but not applied (like the reference, it is hidden) */
        $snats = self::$natMode === NatObjects::MODE_POLICY ? [] : SnatCompiler::compile($snat);
        $shapeEgress = self::$shaping ? \OPNsense\PolicyShaper\ShapingCompiler::egressRules() : [];
        if (!empty($shapeEgress)) {
            /* upload direction on the egress state (last pf pass of the packet), before the SNAT tags replace ours */
            $lines[] = '# traffic shaping, forward direction (first match, see ShapingCompiler::egressRules())';
            foreach ($shapeEgress as $line) {
                $lines[] = $line;
            }
        }
        $lines[] = self::$natMode === NatObjects::MODE_POLICY
            ? '# policy-based NAT: no central SNAT classification'
            : '# central SNAT classification (reverse order, the first matching SNAT rule wins)';
        foreach (array_reverse($snats) as $entry) {
            foreach (self::reinjectedClassification($entry['match']) as $line) {
                $lines[] = $line;
            }
        }

        $lines[] = '# policies';
        foreach ($policies as $policy) {
            $lines[] = sprintf('# policy %s: %s', (string)$policy->sequence, self::comment((string)$policy->name));
            /* Geo Blocking: an implicit DENY of the policy's own traffic from / to blocked countries, in front of it */
            foreach (self::geoRules($policy) as $line) {
                $lines[] = $line;
            }
            foreach (self::policyRules($policy, $snats) as $line) {
                $lines[] = $line;
            }
        }

        $lines[] = '# implicit deny';
        foreach (self::implicitDeny(
            !empty((string)$mdl->general->implicit_deny_log),
            !empty((string)($mdl->general->implicit_deny_log6 ?? $mdl->general->implicit_deny_log))
        ) as $line) {
            $lines[] = $line;
        }

        $tables = self::isdbDeclarations();
        if (!empty($tables)) {
            array_unshift($tables, '# internet service tables (Internet Service Database)');
        }
        if (!empty(self::$afTables)) {
            $tables[] = '# NAT64 destinations (IPv4 networks embedded in the NAT64 prefix)';
            foreach (self::$afTables as $name => $content) {
                $tables[] = sprintf('table <%s> { %s }', $name, $content);
            }
        }
        if (class_exists('OPNsense\\PolicyUser\\PolicyTables')) {
            $tables = array_merge($tables, \OPNsense\PolicyUser\PolicyTables::declarations());
        }
        if (!empty($tables)) {
            array_splice($lines, 1, 0, $tables);
        }

        return [
            'filter' => implode("\n", $lines) . "\n",
            'exempt' => array_keys($srcintfs),
            'exempt_sources' => self::exemptSources($policies),
            'inactive' => $inactive,
            'redirects' => !empty($redirects),
            'notes' => self::$notes,
            'isdb' => self::isdbSignature(),
            /* policies with users / groups: their identity tables (PolicyUser\PolicyTables::loaded()) */
            'user_tables' => class_exists('OPNsense\\PolicyUser\\PolicyTables') ? \OPNsense\PolicyUser\PolicyTables::spec() : [],
            /* SD-WAN admission sub-anchors, loaded as "ospolicy/<name>" before this ruleset (see policy_firewall()) */
            'sdwan' => self::$sdwanAnchors,
            /* NAT64 policies through SD-WAN members (policy_sdwan_loaded(), the prober reloads when the member changes) */
            'sdwan_af' => self::$sdwanAf,
            /* policy route sub-anchors, loaded as "ospolicy/<name>" before this ruleset (see policy_firewall_forward()) */
            'policy_routes' => self::$policyRouteAnchors,
            /* traffic shaping: dummynet objects and reverse direction sub-anchors (ShapingCompiler::apply()) */
            'shaping' => self::$shaping ? \OPNsense\PolicyShaper\ShapingCompiler::result() : null,
        ];
    }

    /**
     * Tuples of the internet services of a policy field (see \OPNsense\PolicyIsdb\Resolver::resolve()),
     * resolved once per compile. Their tables are registered for the declarations at the head of the anchor
     * and for addressFamily().
     * @param object $policy policy node
     * @param string $field internet_service_dst | internet_service_src
     * @return array|null null when the field is not used, else the tuples: an empty list (no data, unknown
     *                    service or module missing) means the policy matches nothing
     */
    public static function isdbTuples($policy, string $field): ?array
    {
        $names = Policy::internetServices($policy, $field);
        if (empty($names)) {
            return null;
        }
        foreach ($names as $name) {
            self::$isdbNames[$name] = true;
        }
        $key = $policy->getAttribute('uuid') . '|' . $field;
        if (isset(self::$isdbCache[$key])) {
            return self::$isdbCache[$key];
        }
        if (self::$isdbResolver === null) {
            self::$isdbResolver = Policy::isdbAvailable() ? new \OPNsense\PolicyIsdb\Resolver() : false;
        }
        $tuples = [];
        foreach (self::$isdbResolver !== false ? $names : [] as $name) {
            foreach (self::$isdbResolver->resolve($name) as $tuple) {
                /* names and files end up in the ruleset text: only the shape the database writes */
                if (
                    !preg_match('/^__isdb_[0-9a-f]{12}$/', $tuple['table']) ||
                    !in_array($tuple['family'], ['inet', 'inet6'], true) ||
                    !in_array($tuple['proto'], ['', 'tcp', 'udp', 'icmp', 'ipv6-icmp'], true) ||
                    !preg_match('/^([0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*)?$/', $tuple['ports'])
                ) {
                    continue;
                }
                $tuples[$tuple['table'] . '|' . $tuple['proto'] . '|' . $tuple['ports']] = $tuple;
            }
        }
        $tuples = array_values($tuples);
        foreach ($tuples as $tuple) {
            self::$tableFamilies['<' . $tuple['table'] . '>'] = $tuple['family'];
            self::$isdbTables[$tuple['table']] = $tuple['file'];
        }
        if (empty($tuples)) {
            syslog(LOG_WARNING, sprintf(
                'firewall policy: internet service %s of policy %s has no data, the policy matches nothing',
                implode(', ', $names),
                (string)$policy->sequence
            ));
            self::note($policy, 'isdb_nodata');
        }
        return self::$isdbCache[$key] = $tuples;
    }

    /**
     * @param array $tuples isdbTuples() output
     * @return array pf table references ("<__isdb_...>"), unique
     */
    private static function isdbTableList(array $tuples): array
    {
        $result = [];
        foreach ($tuples as $tuple) {
            $result['<' . $tuple['table'] . '>'] = true;
        }
        return array_keys($result);
    }

    /**
     * One service entry (ServiceResolver::expand() shape) per protocol and port element of a tuple:
     * "443,8000-8080" becomes to_port "443" and "8000:8080". Protocol '' (address only) is any protocol.
     * @param array $tuple internet service tuple
     * @return array services
     */
    public static function isdbElements(array $tuple): array
    {
        $base = [
            'protocol' => $tuple['proto'] === '' ? 'any' : $tuple['proto'],
            'from_port' => null,
            'to_port' => null,
            'icmptype' => null,
            'service' => $tuple['service'],
        ];
        if (!in_array($tuple['proto'], ['tcp', 'udp'], true) || $tuple['ports'] === '') {
            return [$base];
        }
        $result = [];
        foreach (explode(',', $tuple['ports']) as $element) {
            $result[] = array_merge($base, ['to_port' => str_replace('-', ':', $element)]);
        }
        return $result;
    }

    /**
     * Services of a destination tuple for specs(): one entry with all its ports ("port { 80 443 }"), the
     * TCP ports a proxy-based policy redirects left out (see withoutTcpPorts()).
     * @param array $tuple internet service tuple
     * @param array $excludeTcp TCP destination ports to leave out
     * @return array services, empty when nothing is left
     */
    private static function isdbServices(array $tuple, array $excludeTcp): array
    {
        $elements = self::withoutTcpPorts(self::isdbElements($tuple), $excludeTcp);
        if (!in_array($tuple['proto'], ['tcp', 'udp'], true) || $tuple['ports'] === '') {
            return $elements;
        }
        $ports = array_values(array_unique(array_filter(array_column($elements, 'to_port'), 'strlen')));
        if (empty($ports)) {
            return [];
        }
        return [array_merge($elements[0], ['to_port' => count($ports) == 1 ? $ports[0] : '{ ' . implode(' ', $ports) . ' }'])];
    }

    /**
     * Declarations of the internet service tables the ruleset uses. "persist file" fills them on every load
     * (boot, filter reload); the database updates them in place (pfctl -a ospolicy -T replace, isdb.py), so
     * new addresses need no reload. A missing file (no data downloaded yet) declares an empty table, the
     * ruleset still loads and the policies using it match nothing.
     * @return array pf table definitions
     */
    private static function isdbDeclarations(): array
    {
        $result = [];
        ksort(self::$isdbTables);
        foreach (self::$isdbTables as $table => $file) {
            $usable = preg_match('#^/var/db/ospolicy/isdb/tables/__isdb_[0-9a-f]{12}\.txt$#', (string)$file) && is_readable($file);
            $result[] = $usable ? sprintf('table <%s> persist file "%s"', $table, $file) : sprintf('table <%s> persist', $table);
        }
        return $result;
    }

    /* what the loaded ruleset uses of the Internet Service Database (isdb.py compares it after an update) */
    const ISDB_USAGE_FILE = '/var/db/ospolicy/isdb/policy_usage.json';

    /**
     * Record the internet services the loaded ruleset uses (compile() 'isdb'), after a successful load.
     * @param array $usage ['services' => names, 'tuples' => list], empty when nothing is used
     */
    public static function writeIsdbUsage(array $usage): void
    {
        $dir = dirname(self::ISDB_USAGE_FILE);
        if (empty($usage['services']) && !is_file(self::ISDB_USAGE_FILE)) {
            return;
        }
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        $tmp = self::ISDB_USAGE_FILE . '.tmp';
        $usage = ['services' => $usage['services'] ?? [], 'tuples' => $usage['tuples'] ?? [], 'time' => time()];
        if (@file_put_contents($tmp, json_encode($usage)) !== false) {
            @chmod($tmp, 0644);
            @rename($tmp, self::ISDB_USAGE_FILE);
        }
    }

    /**
     * What the loaded ruleset uses of the database, so an update that changes a used service's tables,
     * protocols or ports (not only their addresses) can reload the filter (see isdb.py, policy.inc).
     * @return array ['services' => names, 'tuples' => "service|table|proto|ports" sorted]
     */
    private static function isdbSignature(): array
    {
        $services = [];
        $tuples = [];
        foreach (self::$isdbCache as $key => $list) {
            foreach ($list as $tuple) {
                $tuples[] = implode('|', [$tuple['table'], $tuple['proto'], $tuple['ports']]);
            }
        }
        foreach (array_keys(self::$isdbNames) as $name) {
            $services[$name] = true;
        }
        $tuples = array_values(array_unique($tuples));
        sort($tuples);
        $services = array_keys($services);
        sort($services);
        return ['services' => $services, 'tuples' => $tuples];
    }

    /**
     * @param object $policy policy node
     * @param string $code note code (shown on the policy list, see Inspection notes file)
     * @param string $detail e.g. the shadowing policy
     */
    private static function note($policy, string $code, string $detail = ''): void
    {
        $entry = $detail !== '' ? "{$code}:{$detail}" : $code;
        $uuid = $policy->getAttribute('uuid');
        if (!in_array($entry, self::$notes[$uuid] ?? [], true)) {
            self::$notes[$uuid][] = $entry;
        }
    }

    /**
     * Ports of a candidate list the services of a policy can match.
     * @param object $policy policy node
     * @param array $protos protocols of interest (tcp, udp)
     * @param array $ports candidate destination ports
     * @return array subset of $ports
     */
    public static function servicePorts($policy, array $protos, array $ports): array
    {
        $tuples = self::isdbTuples($policy, 'internet_service_dst');
        if ($tuples === null) {
            return self::matchPorts(ServiceResolver::expand($policy->services->getValues()), $protos, $ports);
        }
        /* internet service destination: its protocols and ports replace the services */
        $services = [];
        foreach ($tuples as $tuple) {
            $services = array_merge($services, self::isdbElements($tuple));
        }
        return self::matchPorts($services, $protos, $ports);
    }

    /**
     * Ports of a candidate list a list of services can match.
     * @param array $services ServiceResolver::expand() shape
     * @param array $protos protocols of interest (tcp, udp)
     * @param array $ports candidate destination ports
     * @return array subset of $ports
     */
    public static function matchPorts(array $services, array $protos, array $ports): array
    {
        $result = [];
        foreach ($services as $service) {
            $proto = strtolower($service['protocol'] ?? 'any');
            $protoMatch = $proto == 'any' || in_array($proto, $protos, true) ||
                ($proto == 'tcp/udp' && array_intersect($protos, ['tcp', 'udp']));
            if (!$protoMatch) {
                continue;
            }
            foreach ($ports as $port) {
                if ($proto == 'any' || empty($service['to_port'])) {
                    $result[$port] = $port;
                    continue;
                }
                $range = explode(':', (string)$service['to_port']);
                if (count($range) == 2 && $port >= (int)$range[0] && $port <= (int)$range[1]) {
                    $result[$port] = $port;
                } elseif (count($range) == 1 && ctype_digit($range[0]) && (int)$range[0] == $port) {
                    $result[$port] = $port;
                } elseif (!ctype_digit(str_replace(':', '', (string)$service['to_port']))) {
                    /* port alias or name: assume it can match (superset, fail closed) */
                    $result[$port] = $port;
                }
            }
        }
        $result = array_values($result);
        sort($result);
        return $result;
    }

    /**
     * Services of a proxy-based policy without the redirected TCP ports: its admission and egress rules must
     * never pass web traffic that was not redirected (it falls through to later policies / the implicit
     * deny instead of passing uninspected). "Any protocol" becomes TCP without those ports plus the common
     * non-TCP protocols (other IP protocols fall through to the later policies).
     * @param array $services ServiceResolver::expand() output
     * @param array $exclude TCP destination ports
     * @return array services
     */
    public static function withoutTcpPorts(array $services, array $exclude): array
    {
        if (empty($exclude)) {
            return $services;
        }
        sort($exclude);
        $tcpRanges = function (?string $to_port) use ($exclude) {
            $range = $to_port === null || $to_port === '' ? [1, 65535] : array_map('intval', explode(':', $to_port . ':' . $to_port));
            if (!ctype_digit(str_replace(':', '', (string)$to_port)) && $to_port !== null && $to_port !== '') {
                /* port alias: can not be split, leave it to the later policies */
                return [];
            }
            [$low, $high] = [$range[0], $range[1]];
            $result = [];
            foreach ($exclude as $port) {
                if ($port < $low || $port > $high) {
                    continue;
                }
                if ($port > $low) {
                    $result[] = [$low, $port - 1];
                }
                $low = $port + 1;
            }
            if ($low <= $high) {
                $result[] = [$low, $high];
            }
            return array_map(fn($r) => $r[0] == $r[1] ? (string)$r[0] : $r[0] . ':' . $r[1], $result);
        };
        $result = [];
        foreach ($services as $service) {
            $proto = strtolower($service['protocol'] ?? 'any');
            if ($proto == 'any') {
                foreach ($tcpRanges(null) as $port) {
                    $result[] = array_merge($service, ['protocol' => 'tcp', 'to_port' => $port, 'from_port' => null]);
                }
                foreach (['udp', 'icmp', 'ipv6-icmp', 'gre', 'esp', 'ah', 'sctp'] as $other) {
                    $result[] = array_merge($service, ['protocol' => $other, 'to_port' => null, 'from_port' => null]);
                }
            } elseif ($proto == 'tcp' || $proto == 'tcp/udp') {
                foreach ($tcpRanges($service['to_port'] ?? null) as $port) {
                    $result[] = array_merge($service, ['protocol' => 'tcp', 'to_port' => $port]);
                }
                if ($proto == 'tcp/udp') {
                    $result[] = array_merge($service, ['protocol' => 'udp']);
                }
            } else {
                $result[] = $service;
            }
        }
        return $result;
    }

    /**
     * Source / destination pairs of a policy for translation rules (no services).
     * @param object $policy policy node
     * @param string $family inet / inet6 wanted
     * @param bool $anyDestination match any destination (DNS redirect)
     * @param array|null $tcpPorts candidate TCP ports: internet service destinations then only pair the tables
     *                             whose TCP ports include one of them
     * @return array list of [from, to, ports] pf text, empty when the policy can not be matched; ports: the
     *               candidate TCP ports the destination accepts (internet services), null for any
     */
    private static function hostPairs($policy, string $family, bool $anyDestination = false, ?array $tcpPorts = null): array
    {
        $deny = (string)$policy->action != 'accept';
        if (!in_array(self::nodeFamily($policy), [null, $family], true)) {
            return [];
        }
        $label = sprintf('policy %s (%s)', (string)$policy->sequence, (string)$policy->name);
        $srcTuples = self::isdbTuples($policy, 'internet_service_src');
        $src = $srcTuples !== null ? [self::isdbTableList($srcTuples), false] :
            self::resolveAddresses($policy->source->getValues(), !$policy->source_not->isEmpty(), $deny, "source of {$label}");
        $src = self::userSource($policy, $src);
        $dstTuples = $anyDestination ? null : self::isdbTuples($policy, 'internet_service_dst');
        $portsOf = [];
        if ($anyDestination) {
            $dst = [['any'], false];
        } elseif ($dstTuples !== null) {
            $tables = [];
            foreach ($dstTuples as $tuple) {
                $to = '<' . $tuple['table'] . '>';
                if ($tcpPorts !== null) {
                    $matched = self::matchPorts(self::isdbElements($tuple), ['tcp'], $tcpPorts);
                    if (empty($matched)) {
                        continue;
                    }
                    $portsOf[$to] = array_values(array_unique(array_merge($portsOf[$to] ?? [], $matched)));
                }
                $tables[$to] = true;
            }
            $dst = [array_keys($tables), false];
        } else {
            $dst = self::resolveAddresses(
                array_filter(explode(',', (string)$policy->destination), 'strlen'),
                !$policy->destination_not->isEmpty(),
                $deny,
                "destination of {$label}"
            );
        }
        if ($src === null || $dst === null) {
            return [];
        }
        $result = [];
        foreach ($src[0] as $from) {
            foreach ($dst[0] as $to) {
                if (self::mergeFamilies([$family, self::addressFamily($from), self::addressFamily($to)]) === false) {
                    continue;
                }
                $result[] = [
                    ($src[1] && $from != 'any' ? '! ' : '') . $from,
                    ($dst[1] && $to != 'any' ? '! ' : '') . $to,
                    $portsOf[$to] ?? null,
                ];
            }
        }
        return $result;
    }

    /**
     * Source of a policy with users / user groups: the identity table of the policy (PolicyUser\PolicyTables).
     * @param object $policy policy node
     * @param array|null $src resolveAddresses() result
     * @return array|null
     */
    private static function userSource($policy, ?array $src): ?array
    {
        return class_exists('OPNsense\\PolicyUser\\PolicyTables') ? \OPNsense\PolicyUser\PolicyTables::restrict($policy, $src) : $src;
    }

    /**
     * @param array $ports port numbers
     * @return string pf port list
     */
    private static function portList(array $ports): string
    {
        return count($ports) == 1 ? (string)reset($ports) : '{ ' . implode(' ', $ports) . ' }';
    }

    /**
     * Redirects of the proxy-based policies (TCP 80 / 443 to the proxy listener) and of the DNS filtered
     * policies (UDP/TCP 53 to the firewall's resolver). NAT is evaluated before every filter rule and the
     * first matching translation rule wins, so the policy order is rebuilt here: per redirect, in policy order
     *  - "no rdr ... to (self)": traffic to the firewall itself is never redirected (GUI on 443, DNS queries
     *    to the firewall need no redirect),
     *  - "no rdr" for every earlier policy that can match the same traffic (its interface, address family,
     *    source and destination; services only to rule it out). Conditions a translation rule can not express
     *    (outgoing interface, schedule) are dropped, i.e. the exemption is a superset: that traffic is not
     *    redirected and decided by the filter rules (fail closed, the proxy policy never passes it),
     *  - plain "rdr" (never "rdr pass": the filter still decides) tagged PSEC_<n> / PDNS_<n>, passed by a
     *    tagged rule in the policy's position of the admission rules.
     * @param array $policies active policies in order
     * @param array $ifmap interface mapping (addresses of the redirect targets)
     * @param bool $ipv6 IPv6 allowed
     * @return array translation rules
     */
    private static function redirectRules(array $policies, array $ifmap, bool $ipv6): array
    {
        $lines = [];
        foreach ($policies as $idx => $policy) {
            $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
            if ($info === null) {
                continue;
            }
            $kinds = [];
            if (!empty($info['web'])) {
                $kinds[] = ['kind' => 'web', 'proto' => 'tcp', 'protos' => ['tcp'], 'ports' => $info['web'],
                    'tag' => 'PSEC_' . $info['n']];
            }
            if ($info['dns']) {
                $kinds[] = ['kind' => 'dns', 'proto' => '{ udp tcp }', 'protos' => ['udp', 'tcp'], 'ports' => [53 => 53],
                    'tag' => 'PDNS_' . $info['n']];
            }
            foreach ($kinds as $kind) {
                $ports = array_keys($kind['ports']);
                foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                    if (!isset(self::$devices[$srcintf])) {
                        continue;
                    }
                    $device = self::$devices[$srcintf];
                    foreach (['inet', 'inet6'] as $family) {
                        if ($family == 'inet6' && !$ipv6) {
                            continue;
                        }
                        $pairs = self::hostPairs($policy, $family, $kind['kind'] == 'dns', $kind['kind'] == 'web' ? $ports : null);
                        if (empty($pairs)) {
                            continue;
                        }
                        $target = self::redirectTarget($kind['kind'], $srcintf, $family, $ifmap);
                        if ($target === null) {
                            self::note($policy, 'no_target_' . $family);
                            continue;
                        }
                        $lines[] = sprintf(
                            'no rdr on %s %s proto %s from any to (self) port %s',
                            $device,
                            $family,
                            $kind['proto'],
                            self::portList($ports)
                        );
                        foreach (array_slice($policies, 0, $idx) as $earlier) {
                            if (!self::shadows($earlier, $info, $kind['kind'], $srcintf)) {
                                continue;
                            }
                            $eports = self::servicePorts($earlier, $kind['protos'], $ports);
                            if (empty($eports)) {
                                continue;
                            }
                            foreach (self::hostPairs($earlier, $family) as [$from, $to]) {
                                $lines[] = sprintf(
                                    'no rdr on %s %s proto %s from %s to %s port %s',
                                    $device,
                                    $family,
                                    $kind['proto'],
                                    $from,
                                    $to,
                                    self::portList($eports)
                                );
                                self::note($policy, 'shadowed_' . $kind['kind'], $earlier->getAttribute('uuid'));
                                if ((string)$earlier->action != 'accept') {
                                    /*
                                     * DENY: no admission rule passes the exempted traffic and the redirecting
                                     * policy's admission leaves these ports out, so it would end in the stock
                                     * default deny; block it under the policy's own label instead
                                     */
                                    $rule = self::rule([
                                        'action' => 'block in quick',
                                        'log' => !empty((string)$earlier->log),
                                        'on' => $device,
                                        'family' => $family,
                                        'hosts' => sprintf('proto %s from %s to %s port %s', $kind['proto'], $from, $to, self::portList($eports)),
                                        'opts' => sprintf('tagged %s%s', self::TAG_PREFIX, $srcintf),
                                        'label' => $earlier->getAttribute('uuid'),
                                    ]);
                                    self::$redirectDenies[$srcintf][$rule] = $rule;
                                }
                            }
                        }
                        foreach ($pairs as [$from, $to, $accepted]) {
                            foreach ($kind['ports'] as $port => $listen) {
                                if ($accepted !== null && !in_array($port, $accepted, true)) {
                                    /* internet service destination: this table does not take that port */
                                    continue;
                                }
                                $lines[] = sprintf(
                                    'rdr on %s %s proto %s from %s to %s port %d tag %s -> %s port %d',
                                    $device,
                                    $family,
                                    $kind['proto'],
                                    $from,
                                    $to,
                                    $port,
                                    $kind['tag'],
                                    $target,
                                    $kind['kind'] == 'dns' ? 53 : $listen
                                );
                            }
                        }
                    }
                }
            }
        }
        /* repeated "no rdr" lines only cost evaluations, keep the first one (order is preserved) */
        return array_values(array_unique($lines));
    }

    /**
     * @param object $earlier policy before the redirecting one
     * @param array $info inspection of the redirecting policy
     * @param string $kind web | dns
     * @param string $srcintf incoming interface of the redirect
     * @return bool the earlier policy needs a "no rdr" in front of the redirect
     */
    private static function shadows($earlier, array $info, string $kind, string $srcintf): bool
    {
        if (!in_array($srcintf, self::expandInterfaces($earlier->srcintf->getValues()), true)) {
            return false;
        }
        $other = self::$inspection[$earlier->getAttribute('uuid')] ?? null;
        if ($other === null) {
            return true;
        }
        if ($kind == 'web') {
            /* same listener: its own redirect precedes this one and leads to the same place */
            return empty($other['web']) || $other['proxy']['key'] !== $info['proxy']['key'];
        }
        return !$other['dns'];
    }

    /**
     * IPS of proxy-based policies on the proxied web traffic (listener with an IPS profile, see
     * OPNsense\PolicyProxy\Listeners and ProxyConfig):
     *  - outgoing connections of the proxy (locally originated, the stock rules would pass them): matched by the
     *    listener's DSCP mark and the proxy user, diverted to the IPS instance (both directions, the state carries
     *    the divert); the mark is cleared before the packets leave. Firewall originated traffic is not translated
     *    by policy rules (they match "received-on"), it leaves with the address of the outgoing interface.
     *  - inspection hop (deep inspection): the replay connection on the internal loopback to the listener's hop
     *    port. Both directions are diverted on their way in, without state: every packet passes the interface
     *    out and in again, a state would divert the replies on the way out, and packets diverted outbound on
     *    a loopback come back with a broken IP header checksum (lab: 0.2 MB/s instead of hundreds).
     * Instance down: fail open passes uninspected (mark still cleared), fail closed answers with a reset (the
     * proxy shows its connection error, the hop service a block page). Several policies sharing a listener share
     * its instance, the first one in sequence order labels the rules.
     * @return array lines
     */
    private static function proxyInspectionRules(array $policies, bool $ipv6): array
    {
        if (!class_exists('OPNsense\\PolicyProxy\\ProxyConfig')) {
            return [];
        }
        $marks = [];
        $hops = [];
        foreach ($policies as $policy) {
            $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
            if ($info === null || $info['ips'] === null || $info['proxy'] === null || empty($info['web'])) {
                continue;
            }
            if (!empty($info['ips']['files_only'])) {
                /* an instance with only the non-web file signatures (FTP, SMTP, SMB) has nothing to do on these */
                continue;
            }
            $target = [$info['ips']['action'], (int)$info['ips']['port'], $policy->getAttribute('uuid')];
            if (!empty($info['proxy']['tos']) && !isset($marks[$info['proxy']['tos']])) {
                $marks[(int)$info['proxy']['tos']] = $target;
            }
            if (!empty($info['proxy']['hop']) && !isset($hops[$info['proxy']['hop']])) {
                $hops[(int)$info['proxy']['hop']] = $target;
            }
        }
        $result = [];
        $user = \OPNsense\PolicyProxy\ProxyConfig::PROXY_USER;
        foreach ($marks as $tos => [$action, $port, $uuid]) {
            foreach ($ipv6 ? ['inet', 'inet6'] : ['inet'] as $family) {
                $match = sprintf('%s proto tcp from (self) to ! (self) tos 0x%02x user %s', $family, $tos, $user);
                if ($action === 'block') {
                    $result[] = sprintf('block return out quick %s label "%s"', $match, self::label(self::ADMIT_LABEL_PREFIX . $uuid));
                    continue;
                }
                $divert = $action === 'divert' ? ' divert-to ' . $port : '';
                $result[] = sprintf(
                    'pass out quick %s flags S/SA%s keep state label "%s" scrub (set-tos 0x00)',
                    $match,
                    $divert,
                    self::label(self::ADMIT_LABEL_PREFIX . $uuid)
                );
            }
        }
        if (!empty($hops)) {
            $if = \OPNsense\PolicyProxy\ProxyConfig::HOP_IF;
            $client = \OPNsense\PolicyProxy\ProxyConfig::HOP_CLIENT;
            $sink = \OPNsense\PolicyProxy\ProxyConfig::HOP_SINK;
            foreach ($hops as $hop => [$action, $port, $uuid]) {
                $label = self::label(self::ADMIT_LABEL_PREFIX . $uuid);
                $request = sprintf('on %s inet proto tcp from %s to %s port %d', $if, $client, $sink, $hop);
                $reply = sprintf('on %s inet proto tcp from %s port %d to %s', $if, $sink, $hop, $client);
                if ($action === 'block') {
                    $result[] = sprintf('block return in quick %s label "%s"', $request, $label);
                } elseif ($action === 'divert') {
                    $result[] = sprintf('pass in quick %s no state divert-to %d label "%s"', $request, $port, $label);
                    $result[] = sprintf('pass in quick %s no state divert-to %d label "%s"', $reply, $port, $label);
                } else {
                    $result[] = sprintf('pass in quick %s no state label "%s"', $request, $label);
                }
            }
            $result[] = sprintf('pass in quick on %s inet from %s to %s no state', $if, $sink, $client);
            $result[] = sprintf('pass out quick on %s inet from { %s %s } to { %s %s } no state', $if, $client, $sink, $client, $sink);
        }
        return $result;
    }

    /**
     * @return string|null redirect target address: proxy listener (127.0.0.1, IPv6: a global address of the
     *                     incoming interface, FreeBSD drops packets redirected to ::1), resolver (interface address)
     */
    private static function redirectTarget(string $kind, string $srcintf, string $family, array $ifmap): ?string
    {
        if ($kind == 'web' && $family == 'inet') {
            return '127.0.0.1';
        }
        $address = $ifmap[$srcintf][$family == 'inet' ? 'ipaddr' : 'ipaddrv6'] ?? '';
        if (!Util::isIpAddress((string)$address) || ($family == 'inet6' && stripos($address, 'fe80:') === 0)) {
            return null;
        }
        return $address;
    }

    /**
     * Diverted packets are reinjected without pf tags, so the stock outbound NAT exemption by admission tag
     * does not see them: exempt the sources of diverted policies by address (outgoing interfaces only).
     * Source "any" is narrowed to the networks of the incoming interfaces.
     * @param array $policies active policies
     * @return array list of ['interface' => key, 'family' => inet|inet6, 'from' => pf address]
     */
    private static function exemptSources(array $policies): array
    {
        $result = [];
        foreach ($policies as $policy) {
            $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
            if ($info === null || ($info['ips']['action'] ?? '') !== 'divert') {
                continue;
            }
            if (!$policy->source_not->isEmpty()) {
                self::note($policy, 'nat_exempt_negated');
                continue;
            }
            $sources = [];
            $srcTuples = self::isdbTuples($policy, 'internet_service_src');
            foreach ($srcTuples !== null ? [] : ($policy->source->getValues() ?: ['any']) as $entry) {
                if ($entry == 'any') {
                    foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                        if (isset(self::$devices[$srcintf])) {
                            $sources[] = '(' . self::$devices[$srcintf] . ':network)';
                        }
                    }
                } elseif (($address = self::pfAddress($entry)) !== null) {
                    $sources[] = $address;
                }
            }
            if ($srcTuples !== null) {
                $sources = self::isdbTableList($srcTuples);
            }
            foreach (self::expandInterfaces($policy->dstintf->getValues()) as $dstintf) {
                if (!isset(self::$devices[$dstintf])) {
                    continue;
                }
                foreach (array_unique($sources) as $from) {
                    $fam = self::addressFamily($from);
                    foreach ($fam !== null ? [$fam] : ['inet', 'inet6'] as $family) {
                        if (in_array(self::nodeFamily($policy), [null, $family], true)) {
                            $result[$dstintf . '|' . $family . '|' . $from] = [
                                'interface' => $dstintf, 'family' => $family, 'from' => $from,
                            ];
                        }
                    }
                }
            }
        }
        return array_values($result);
    }

    /**
     * set the interface devices used to resolve interface references, without compiling the policies
     * (Local-In compiler, takeover analysis)
     * @param array $ifmap interface mapping
     * @return array interface key => device
     */
    public static function setDevices(array $ifmap): array
    {
        self::$devices = [];
        foreach ($ifmap as $ifname => $ifcfg) {
            if (!empty($ifcfg['if']) && $ifname != 'lo0') {
                self::$devices[$ifname] = $ifcfg['if'];
            }
        }
        if (empty(self::$fqdnAliases)) {
            self::$fqdnAliases = Policy::fqdnAliases();
        }
        self::$natMode = NatObjects::mode();
        return self::$devices;
    }

    /**
     * fail closed ruleset: nothing forwarded is admitted, only the implicit deny
     * @param array $ifmap interface mapping
     * @return string
     */
    public static function failClosed(array $ifmap): string
    {
        self::$devices = [];
        foreach ($ifmap as $ifname => $ifcfg) {
            if (!empty($ifcfg['if']) && $ifname != 'lo0') {
                self::$devices[$ifname] = $ifcfg['if'];
            }
        }
        return "# policy engine failed to compile or load, forwarded traffic is blocked\n" .
            implode("\n", self::implicitDeny(true)) . "\n";
    }

    /**
     * @param bool $log log IPv4 violation traffic
     * @param bool|null $log6 log IPv6 violation traffic (null: as IPv4)
     * @return array rules
     */
    private static function implicitDeny(bool $log, ?bool $log6 = null): array
    {
        $log6 = $log6 ?? $log;
        /*
         * Replies the firewall itself sends into an IPsec tunnel: FreeBSD keeps the receiving interface on IPv6 echo
         * replies, so they look forwarded ("received-on") when they pass enc0 after the tunnel interface; the request
         * came in on enc0 without state. Sent from the firewall's own addresses, they are not forwarded traffic.
         */
        $own = sprintf('pass out quick on enc0 from self to any received-on any no state label "%s"', self::IMPLICIT_DENY_LABEL);
        /* "received-on any" matches every forwarded packet (also of interfaces assigned later), never locally originated ones */
        if ($log === $log6) {
            return [$own, sprintf('block out %squick from any to any received-on any label "%s"', $log ? 'log ' : '', self::IMPLICIT_DENY_LABEL)];
        }
        /* per family (reference: "Log IPv4 / IPv6 Violation Traffic"), anything else (neither IPv4 nor IPv6) unlogged */
        return [
            $own,
            sprintf('block out %squick inet from any to any received-on any label "%s"', $log ? 'log ' : '', self::IMPLICIT_DENY_LABEL),
            sprintf('block out %squick inet6 from any to any received-on any label "%s"', $log6 ? 'log ' : '', self::IMPLICIT_DENY_LABEL),
            sprintf('block out quick from any to any received-on any label "%s"', self::IMPLICIT_DENY_LABEL),
        ];
    }

    /**
     * @param array $values configured interface keys
     * @return array interface keys, "any" replaced by all assigned interfaces (but lo0)
     */
    public static function expandInterfaces(array $values): array
    {
        if (in_array(FieldTypes\PolicyInterfaceField::ANY, $values, true)) {
            return array_keys(self::$devices);
        }
        $result = [];
        foreach ($values as $value) {
            if (strpos($value, FieldTypes\PolicyInterfaceField::ZONE_PREFIX) === 0) {
                /* SD-WAN zone: its member interfaces (alive or not, a member coming back needs no recompile) */
                foreach (self::sdwan()['zones'][$value]['interfaces'] ?? [] as $member) {
                    $result[] = $member;
                }
            } elseif (strpos($value, FieldTypes\PolicyInterfaceField::IFZONE_PREFIX) === 0) {
                /* interface zone: its member interfaces (an unknown zone matches nothing) */
                if (class_exists('OPNsense\\PolicyNet\\Zones')) {
                    foreach (\OPNsense\PolicyNet\Zones::expand([$value]) as $member) {
                        $result[] = $member;
                    }
                }
            } else {
                $result[] = $value;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * Intra-zone traffic of interface zones with "Block intra-zone traffic" off passes without a policy (reference
     * firewall "intrazone allow"): one implicit ACCEPT policy (all sources, destinations and services, no security
     * profiles, not logged) per ordered pair of different members, compiled after the configured policies, so an
     * explicit policy between members (DENY included) still decides first. The policies are built in a separate
     * model instance that is never saved; their uuid is stable (zone name and pair), it labels their rules.
     * @return array policy nodes
     */
    private static function intrazonePolicies(): array
    {
        if (!class_exists('OPNsense\\PolicyNet\\Zones')) {
            return [];
        }
        $result = [];
        $mdl = null;
        foreach (\OPNsense\PolicyNet\Zones::intrazoneAllowed() as $name => $members) {
            foreach ($members as $src) {
                foreach ($members as $dst) {
                    if ($src === $dst || !isset(self::$devices[$src], self::$devices[$dst])) {
                        continue;
                    }
                    $mdl = $mdl ?? new Policy();
                    $hash = md5('intrazone|' . $name . '|' . $src . '|' . $dst);
                    $uuid = sprintf('%s-%s-4%s-8%s-%s', substr($hash, 0, 8), substr($hash, 8, 4), substr($hash, 13, 3), substr($hash, 17, 3), substr($hash, 20, 12));
                    $node = $mdl->policies->policy->add($uuid);
                    $node->setNodes([
                        'enabled' => '1',
                        'sequence' => '999999',
                        'name' => sprintf('intra-zone %s', $name),
                        'action' => 'accept',
                        'log' => '0',
                    ]);
                    $node->srcintf = $src;
                    $node->dstintf = $dst;
                    $result[] = $node;
                }
            }
        }
        return $result;
    }

    /**
     * SD-WAN zones and their (enabled) member interfaces, as policies resolve them (see expandInterfaces()).
     * @return array "sdwan:<name>" => list of interface keys
     */
    public static function sdwanZoneInterfaces(): array
    {
        return array_map(fn($zone) => $zone['interfaces'], self::sdwan()['zones']);
    }

    /**
     * SD-WAN context, loaded once per compile (module PolicySdwan, absent: no zones).
     * @return array ['zones' => ["sdwan:<name>" => ['uuid', 'interfaces']], 'members', 'rules', 'decisions', 'algo']
     */
    private static function sdwan(): array
    {
        if (self::$sdwan !== null) {
            return self::$sdwan;
        }
        self::$sdwan = ['zones' => [], 'members' => [], 'rules' => [], 'decisions' => ['rules' => [], 'implicit' => []], 'state' => []];
        if (!class_exists('OPNsense\\PolicySdwan\\Compiler')) {
            return self::$sdwan;
        }
        try {
            $mdl = new \OPNsense\PolicySdwan\PolicySdwan();
            if ($mdl->general->enabled->isEmpty()) {
                return self::$sdwan;
            }
            $members = \OPNsense\PolicySdwan\Members::resolve($mdl);
            foreach ($mdl->zoneNames() as $uuid => $name) {
                $interfaces = [];
                foreach ($members as $member) {
                    if ($member['zone'] === $uuid && $member['enabled']) {
                        $interfaces[] = $member['interface'];
                    }
                }
                self::$sdwan['zones'][FieldTypes\PolicyInterfaceField::ZONE_PREFIX . $name] = ['uuid' => $uuid, 'interfaces' => $interfaces];
            }
            self::$sdwan['members'] = $members;
            self::$sdwan['rules'] = \OPNsense\PolicySdwan\Compiler::rules($mdl);
            self::$sdwan['state'] = \OPNsense\PolicySdwan\State::read();
            self::$sdwan['decisions'] = \OPNsense\PolicySdwan\Compiler::decideAll(
                $mdl,
                $members,
                self::$sdwan['state'],
                \OPNsense\PolicySdwan\State::decisions()
            );
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'firewall policy: SD-WAN not available, zones match no interface: ' . $e->getMessage());
        }
        return self::$sdwan;
    }

    /**
     * SD-WAN for proxy-based policies: the proxy's own connections are locally originated (they would follow the
     * default route), they are steered by the DSCP marks of the listener (Listeners::rows() marks listeners of zone
     * policies): one sub-anchor "ospolicy/sdwp_<n>" per listener and family with route-to and translation to the
     * member address. The client is not visible there: SD-WAN rules with source or incoming interface conditions
     * do not apply to proxied sessions (destination, internet service and protocol do). A listener shared with a
     * policy without zone is steered as well (same profiles = same listener).
     * @param array $policies active policies
     * @param bool $ipv6 IPv6 allowed
     * @return array anchor calls
     */
    private static function sdwanProxyRules(array $policies, bool $ipv6): array
    {
        if (!class_exists('OPNsense\\PolicyProxy\\ProxyConfig')) {
            return [];
        }
        $sd = self::sdwan();
        $result = [];
        $done = [];
        foreach ($policies as $policy) {
            $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
            $zones = (string)$policy->action == 'accept' ? self::sdwanZones($policy) : [];
            if (empty($zones) || $info === null || $info['proxy'] === null || isset($done[$info['proxy']['key']])) {
                continue;
            }
            $done[$info['proxy']['key']] = true;
            $marks = [];
            $ips = $info['ips'] ?? null;
            $inspected = $ips !== null && empty($ips['files_only']);
            if (!empty($info['proxy']['tos']) && !($inspected && $ips['action'] === 'block')) {
                $marks[(int)$info['proxy']['tos']] = $inspected && $ips['action'] === 'divert' ? ' divert-to ' . (int)$ips['port'] : '';
            }
            if (!empty($info['proxy']['tos_plain'])) {
                $marks[(int)$info['proxy']['tos_plain']] = '';
            }
            if (empty($marks)) {
                continue;
            }
            $rules = \OPNsense\PolicySdwan\Compiler::proxyApplicable($sd['rules']);
            $isdb = \OPNsense\PolicySdwan\Compiler::isdbResolver();
            foreach ($ipv6 ? ['inet', 'inet6'] : ['inet'] as $family) {
                if (!in_array(self::nodeFamily($policy), [null, $family], true)) {
                    continue;
                }
                $ctx = [
                    'kind' => 'proxy',
                    'policy' => $policy->getAttribute('uuid'),
                    'family' => $family,
                    'user' => \OPNsense\PolicyProxy\ProxyConfig::PROXY_USER,
                    'marks' => $marks,
                    'label' => self::ADMIT_LABEL_PREFIX . $policy->getAttribute('uuid'),
                    'zones' => $zones,
                    'scope' => \OPNsense\PolicySdwan\Compiler::scope(self::$devices, $sd['members'], $family),
                ];
                $ctx['plan'] = \OPNsense\PolicySdwan\Compiler::plan(
                    $rules,
                    $family,
                    '',
                    fn($rule) => \OPNsense\PolicySdwan\Compiler::ruleSpecs($rule, $isdb)
                );
                $entries = \OPNsense\PolicySdwan\Compiler::routed($ctx['plan'], $sd['decisions'], $sd['members'], $zones, $family);
                if (empty($entries)) {
                    continue;
                }
                $ctx['tables'] = \OPNsense\PolicySdwan\Compiler::tableDeclarations(implode("\n", array_column($ctx['plan'], 'hosts')));
                $name = 'sdwp_' . (count(self::$sdwanAnchors) + 1);
                $ctx['key'] = md5(json_encode($ctx));
                $ctx['text'] = \OPNsense\PolicySdwan\Compiler::anchorText($ctx, $entries);
                self::$sdwanAnchors[$name] = $ctx;
                $result[] = \OPNsense\PolicySdwan\Compiler::proxyAnchorCall($name, $ctx);
            }
        }
        return $result;
    }

    /**
     * @param string $ifkey interface key
     * @param string $family inet / inet6
     * @return string|null gateway address of the SD-WAN member on this interface (upstream ones too: the prober may
     *                     move the kernel default to another member), null for none
     */
    private static function sdwanMemberGateway(string $ifkey, string $family): ?string
    {
        foreach (self::sdwan()['members'] as $member) {
            $gw = $member['gateways'][$family] ?? null;
            if ($member['interface'] === $ifkey && $member['enabled'] && $gw !== null && Util::isIpAddress($gw['address'])) {
                return $gw['address'];
            }
        }
        return null;
    }

    /**
     * NAT64 through SD-WAN members: the member translating (\OPNsense\PolicySdwan\Compiler::afMember(), the holder
     * of the kernel IPv4 default route among the outgoing interfaces), recorded for the prober (self::$sdwanAf).
     * @param string $uuid policy uuid
     * @param array $candidates outgoing interface keys of the policy
     * @return string|null interface key, null when no outgoing interface is an SD-WAN member
     */
    private static function sdwanAfMember(string $uuid, array $candidates): ?string
    {
        $sd = self::sdwan();
        if (empty($sd['members']) || !class_exists('OPNsense\\PolicySdwan\\Compiler')) {
            return null;
        }
        if (!array_key_exists('kernel', self::$sdwan)) {
            self::$sdwan['kernel'] = \OPNsense\PolicySdwan\DefaultRoute::kernelGateway('inet');
        }
        $member = \OPNsense\PolicySdwan\Compiler::afMember($candidates, $sd['members'], $sd['state'], self::$sdwan['kernel']);
        if ($member !== null) {
            self::$sdwanAf[$uuid] = ['candidates' => $candidates, 'member' => $member];
        }
        return $member;
    }

    /**
     * @param object $policy policy node
     * @return array uuids of the SD-WAN zones among the policy's outgoing interfaces
     */
    private static function sdwanZones($policy): array
    {
        $result = [];
        foreach ($policy->dstintf->getValues() as $value) {
            if (isset(self::sdwan()['zones'][$value])) {
                $result[] = self::sdwan()['zones'][$value]['uuid'];
            }
        }
        return $result;
    }

    /**
     * SD-WAN steering of a zone policy's admission: an anchor call with the policy's match at the policy's
     * position, the decision lives in the sub-anchor "ospolicy/sdw_<n>" (SD-WAN rules in order, the implicit rule
     * last; see OPNsense\PolicySdwan\Compiler). The sub-anchor is loaded as its own ruleset (its tables are not
     * visible from this anchor), the prober re-renders its routes on member changes without a full reload.
     * @return string|null the anchor call, null when the zones have no usable member (plain admission then)
     */
    private static function sdwanAdmission($policy, string $srcintf, string $device, string $family, string $hosts, string $tagged, string $divert, string $label): ?string
    {
        $sd = self::sdwan();
        $zones = self::sdwanZones($policy);
        if (empty($zones)) {
            return null;
        }
        $ctx = [
            'policy' => $policy->getAttribute('uuid'),
            'srcintf' => $srcintf,
            'device' => $device,
            'family' => $family,
            'tag' => self::TAG_PREFIX . $srcintf,
            'label' => $label,
            'divert' => $divert,
            'state' => '',
            'zones' => $zones,
            'scope' => \OPNsense\PolicySdwan\Compiler::scope(self::$devices, $sd['members'], $family),
        ];
        $isdb = \OPNsense\PolicySdwan\Compiler::isdbResolver();
        $ctx['plan'] = \OPNsense\PolicySdwan\Compiler::plan(
            $sd['rules'],
            $family,
            $srcintf,
            fn($rule) => \OPNsense\PolicySdwan\Compiler::ruleSpecs($rule, $isdb)
        );
        $entries = \OPNsense\PolicySdwan\Compiler::routed($ctx['plan'], $sd['decisions'], $sd['members'], $zones, $family);
        if (empty($entries)) {
            return null;
        }
        $ctx['tables'] = \OPNsense\PolicySdwan\Compiler::tableDeclarations(implode("\n", array_column($ctx['plan'], 'hosts')));
        /* one sub-anchor per policy, incoming interface and family: the calls of its matches share it */
        $key = md5(json_encode($ctx));
        foreach (self::$sdwanAnchors as $name => $known) {
            if ($known['key'] === $key) {
                return \OPNsense\PolicySdwan\Compiler::anchorCall($name, $ctx, $hosts);
            }
        }
        $name = \OPNsense\PolicySdwan\Compiler::ANCHOR_PREFIX . (count(self::$sdwanAnchors) + 1);
        $ctx['key'] = $key;
        $ctx['text'] = \OPNsense\PolicySdwan\Compiler::anchorText($ctx, $entries);
        self::$sdwanAnchors[$name] = $ctx;
        return \OPNsense\PolicySdwan\Compiler::anchorCall($name, $ctx, $hosts);
    }

    /**
     * Policy routes, loaded once per compile (module PolicyRoute, absent: none).
     * @return array ['rows' => enabled routes (PolicyRoutes::rows()), 'hop' => callable(route): ?[device, gateway],
     *                'isdb' => internet service resolver or null]
     */
    private static function policyRoutes(): array
    {
        if (self::$policyRoutes !== null) {
            return self::$policyRoutes;
        }
        self::$policyRoutes = ['rows' => [], 'hop' => fn($route) => null, 'isdb' => null];
        if (!class_exists('OPNsense\\PolicyRoute\\PolicyRoutes')) {
            return self::$policyRoutes;
        }
        try {
            $rows = \OPNsense\PolicyRoute\PolicyRoutes::rows(new \OPNsense\PolicyRoute\PolicyRoute());
            if (empty($rows)) {
                return self::$policyRoutes;
            }
            $gateways = new \OPNsense\Routing\Gateways();
            $ifmap = self::$ifmap;
            $interfaceGateway = function (string $ifkey, string $family) use ($ifmap, $gateways) {
                $gw = $ifmap[$ifkey][$family == 'inet' ? 'gateway' : 'gatewayv6'] ?? null;
                if (Util::isIpAddress($gw ?? '')) {
                    return $gw;
                }
                $gw = $gateways->getInterfaceGateway($ifkey, $family, false, 'gateway');
                return Util::isIpAddress((string)$gw) ? (string)$gw : null;
            };
            $devices = self::$devices;
            $networks = fn($ifkey, $family) => \OPNsense\PolicyRoute\PolicyRoute::interfaceNetworks($ifkey, $family);
            $hops = [];
            self::$policyRoutes = [
                'rows' => $rows,
                'hop' => function ($route) use ($devices, $interfaceGateway, $networks, &$hops) {
                    if (!array_key_exists($route['uuid'], $hops)) {
                        $hops[$route['uuid']] = \OPNsense\PolicyRoute\PolicyRoutes::hop($route, $devices, $interfaceGateway, $networks);
                    }
                    return $hops[$route['uuid']];
                },
                'isdb' => \OPNsense\PolicyRoute\PolicyRoutes::isdbResolver(),
            ];
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'firewall policy: policy routes not available, traffic routed without them: ' . $e->getMessage());
        }
        return self::$policyRoutes;
    }

    /**
     * Policy routes of one admission rule: the call of the sub-anchor "ospolicy/pbr_<n>" (one per policy, incoming
     * interface and family) placed in front of the admission rule, see \OPNsense\PolicyRoute\PolicyRoutes.
     * @return string|null the anchor call, null when no policy route can match traffic of this admission
     */
    private static function policyRouteCall(string $srcintf, string $device, string $family, string $hosts, string $divert, string $label): ?string
    {
        $pr = self::policyRoutes();
        if (empty($pr['rows'])) {
            return null;
        }
        $lib = '\\OPNsense\\PolicyRoute\\PolicyRoutes';
        $planKey = $srcintf . '|' . $family;
        if (!isset(self::$policyRoutes['plans'][$planKey])) {
            $routes = $lib::applicable($pr['rows'], $srcintf, $family, fn($values) => self::expandInterfaces($values));
            self::$policyRoutes['plans'][$planKey] = $lib::plan($routes, fn($route) => $lib::specs($route, $pr['isdb']), $pr['hop']);
        }
        $plan = $lib::narrow(self::$policyRoutes['plans'][$planKey], $hosts);
        if (empty($plan)) {
            return null;
        }
        $ctx = [
            'kind' => 'admission',
            'srcintf' => $srcintf,
            'device' => $device,
            'family' => $family,
            'tag' => self::TAG_PREFIX . $srcintf,
            'label' => $label,
            'divert' => $divert,
            'state' => self::$stateOpts,
            'routes' => array_values(array_unique(array_column($plan, 'route'))),
        ];
        $rules = $lib::anchorRules($ctx, $plan);
        $ctx['key'] = md5(json_encode([$ctx, $rules]));
        foreach (self::$policyRouteAnchors as $name => $known) {
            if ($known['key'] === $ctx['key']) {
                return $lib::anchorCall($name, $ctx, $hosts);
            }
        }
        $name = $lib::ANCHOR_PREFIX . (count(self::$policyRouteAnchors) + 1);
        $ctx['text'] = $lib::anchorText($rules);
        self::$policyRouteAnchors[$name] = $ctx;
        return $lib::anchorCall($name, $ctx, $hosts);
    }

    /**
     * Policy routes for proxy-based policies: the proxy's own connections (locally originated) are matched by the DSCP
     * mark of their listener (unmarked listeners: 0x00), one group per mark with the incoming interfaces of the
     * policies behind it; a route applies to a group when it has no source / ToS condition and its incoming
     * interfaces cover the group's (PolicyRoutes::proxyApplicable()). One sub-anchor "ospolicy/pbrp_<n>" per family.
     * @param array $policies active policies
     * @param bool $ipv6 IPv6 allowed
     * @return array anchor calls
     */
    private static function policyRouteProxyRules(array $policies, bool $ipv6): array
    {
        $pr = self::policyRoutes();
        if (empty($pr['rows']) || !class_exists('OPNsense\\PolicyProxy\\ProxyConfig')) {
            return [];
        }
        $lib = '\\OPNsense\\PolicyRoute\\PolicyRoutes';
        /* mark => ['divert', 'label', 'srcintfs', 'families'] */
        $groups = [];
        foreach ($policies as $policy) {
            $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
            if ((string)$policy->action != 'accept' || $info === null || $info['proxy'] === null || empty($info['web'])) {
                continue;
            }
            $ips = $info['ips'] ?? null;
            $inspected = $ips !== null && empty($ips['files_only']);
            $marks = [];
            $tos = (int)($info['proxy']['tos'] ?? 0);
            if ($tos > 0 && !($inspected && $ips['action'] === 'block')) {
                $marks[$tos] = $inspected && $ips['action'] === 'divert' ? ' divert-to ' . (int)$ips['port'] : '';
            }
            if (!empty($info['proxy']['tos_plain'])) {
                $marks[(int)$info['proxy']['tos_plain']] = '';
            }
            if ($tos === 0 || (!empty($info['proxy']['hop']) && empty($info['proxy']['tos_plain']))) {
                /* no mark, or plain HTTP of a listener marking only TLS: the proxy's unmarked connections */
                $marks[0] = '';
            }
            $srcintfs = self::expandInterfaces($policy->srcintf->getValues());
            foreach ($marks as $mark => $divert) {
                $groups[$mark] ??= ['divert' => $divert, 'label' => self::ADMIT_LABEL_PREFIX . $policy->getAttribute('uuid'),
                    'srcintfs' => [], 'family' => []];
                $groups[$mark]['srcintfs'] = array_values(array_unique(array_merge($groups[$mark]['srcintfs'], $srcintfs)));
                $groups[$mark]['family'][] = self::nodeFamily($policy);
            }
        }
        ksort($groups);
        $result = [];
        foreach ($ipv6 ? ['inet', 'inet6'] : ['inet'] as $family) {
            $ctx = ['kind' => 'proxy', 'family' => $family, 'user' => \OPNsense\PolicyProxy\ProxyConfig::PROXY_USER, 'groups' => []];
            foreach ($groups as $mark => $group) {
                if (!in_array(null, $group['family'], true) && !in_array($family, $group['family'], true)) {
                    continue;
                }
                $routes = array_values(array_filter($pr['rows'], fn($r) => $r['family'] === $family));
                $routes = $lib::proxyApplicable($routes, $group['srcintfs'], fn($values) => self::expandInterfaces($values));
                $plan = $lib::plan($routes, fn($route) => $lib::specs($route, $pr['isdb']), $pr['hop']);
                if (!empty($plan)) {
                    $ctx['groups'][] = ['tos' => $mark, 'divert' => $group['divert'], 'label' => $group['label'], 'plan' => $plan];
                }
            }
            $rules = $lib::proxyRules($ctx);
            if (empty($rules)) {
                continue;
            }
            $ctx['routes'] = [];
            foreach ($ctx['groups'] as $group) {
                $ctx['routes'] = array_values(array_unique(array_merge($ctx['routes'], array_column($group['plan'], 'route'))));
            }
            $name = $lib::PROXY_ANCHOR_PREFIX . (count(self::$policyRouteAnchors) + 1);
            $ctx['key'] = md5(json_encode([$ctx, $rules]));
            $ctx['text'] = $lib::anchorText($rules);
            unset($ctx['groups']);
            self::$policyRouteAnchors[$name] = $ctx;
            $result[] = $lib::proxyAnchorCall($name, $ctx);
        }
        return $result;
    }

    /**
     * @param object $node policy node (with an ipprotocol field)
     * @return string|null inet / inet6, null for both
     */
    public static function nodeFamily($node): ?string
    {
        $family = isset($node->ipprotocol) ? (string)$node->ipprotocol : '';
        return in_array($family, ['inet', 'inet6'], true) ? $family : null;
    }

    /**
     * @param string $text user text
     * @return string text safe for a pf comment
     */
    private static function comment(string $text): string
    {
        return preg_replace('/[\r\n]+/', ' ', $text);
    }

    /**
     * Admission rules per incoming interface: one pass rule per ACCEPT policy match (source, destination,
     * services), so only traffic at least one policy could accept creates state on the way in.
     * Policies whose matches can not be resolved add nothing, interfaces without rules are not admitted.
     * @param array $ifmap interface mapping (gateways for reply-to)
     * @param bool $replyto add reply-to
     * @param bool $ipv6 IPv6 allowed
     * @param array $policies active policies
     * @return array interface key => rules, in policy sequence order
     */
    private static function admissionRules(array $ifmap, bool $replyto, bool $ipv6, array $policies): array
    {
        $result = [];
        $denies = [];
        foreach ($policies as $policy) {
            if ((string)$policy->action != 'accept') {
                $denies[] = $policy;
                continue;
            }
            if (self::afMode($policy) !== null) {
                /* NAT46 / NAT64: the admission rule translates (af-to), see afRules() */
                foreach ($ipv6 ? self::expandInterfaces($policy->srcintf->getValues()) : [] as $srcintf) {
                    if (isset(self::$devices[$srcintf])) {
                        foreach (self::afRules($policy, $srcintf, $ifmap, $denies) as $rule) {
                            $result[$srcintf][$rule] = $rule;
                        }
                    }
                }
                continue;
            }
            /* the former per policy gateway is not applied any more: migrated into policy routes (Policy MP1_0_2) */
            $uuid = $policy->getAttribute('uuid');
            $info = self::$inspection[$uuid] ?? null;
            $web = $info !== null ? $info['web'] : [];
            $specs = self::policySpecs($policy, array_keys($web));
            $ips = $info['ips']['action'] ?? 'none';
            $label = self::ADMIT_LABEL_PREFIX . $uuid;
            foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                if (!isset(self::$devices[$srcintf])) {
                    continue;
                }
                $device = self::$devices[$srcintf];
                $tagged = sprintf('tagged %1$s%2$s', self::TAG_PREFIX, $srcintf);
                foreach (['inet', 'inet6'] as $family) {
                    if (($family == 'inet6' && !$ipv6) || !in_array(self::nodeFamily($policy), [null, $family], true)) {
                        continue;
                    }
                    /* redirected connections (tagged by redirectRules()), in this policy's position */
                    if (!empty($web) && ($target = self::redirectTarget('web', $srcintf, $family, $ifmap)) !== null) {
                        $geo = self::geoRedirect($policy, $device, $family, 'PSEC_' . $info['n']);
                        if ($geo !== null) {
                            $result[$srcintf][$geo] = $geo;
                        }
                        $rule = sprintf(
                            'pass in quick on %s %s proto tcp from any to %s port %s tagged PSEC_%d keep state label "%s"',
                            $device,
                            $family,
                            $target,
                            self::portList(array_values($web)),
                            $info['n'],
                            self::label($label)
                        );
                        $result[$srcintf][$rule] = $rule;
                        if (!empty($info['proxy']['quic']) && isset($web[443])) {
                            /* QUIC can not be proxied, browsers fall back to TCP */
                            foreach (self::hostPairs($policy, $family) as [$from, $to]) {
                                $rule = sprintf(
                                    'block in quick on %s %s proto udp from %s to %s port 443 %s label "%s"',
                                    $device,
                                    $family,
                                    $from,
                                    $to,
                                    $tagged,
                                    self::label($label)
                                );
                                $result[$srcintf][$rule] = $rule;
                            }
                        }
                    }
                    if (!empty($info['dns']) && ($target = self::redirectTarget('dns', $srcintf, $family, $ifmap)) !== null) {
                        $geo = self::geoRedirect($policy, $device, $family, 'PDNS_' . $info['n']);
                        if ($geo !== null) {
                            $result[$srcintf][$geo] = $geo;
                        }
                        $rule = sprintf(
                            'pass in quick on %s %s proto { udp tcp } from any to %s port 53 tagged PDNS_%d keep state label "%s"',
                            $device,
                            $family,
                            $target,
                            $info['n'],
                            self::label($label)
                        );
                        $result[$srcintf][$rule] = $rule;
                    }
                }
                foreach ($specs as $spec) {
                    foreach ($spec['family'] !== null ? [$spec['family']] : ['inet', 'inet6'] as $family) {
                        if ($family == 'inet6' && !$ipv6) {
                            continue;
                        }
                        $gwip = $ifmap[$srcintf][$family == 'inet' ? 'gateway' : 'gatewayv6'] ?? null;
                        $route = $replyto && Util::isIpAddress($gwip ?? '') ? "reply-to ( {$device} {$gwip} )" : '';
                        if ($route === '' && ($member = self::sdwanMemberGateway($srcintf, $family)) !== null) {
                            /* SD-WAN member (not the default route): answers leave by the member they came in on */
                            $route = "reply-to ( {$device} {$member} )";
                        }
                        if ($ips == 'block') {
                            /* fail closed inspection instance down: explicit, logged block (never a dead divert) */
                            $rule = self::rule([
                                'action' => 'block in quick',
                                'log' => true,
                                'on' => $device,
                                'family' => $family,
                                'hosts' => $spec['hosts'],
                                'opts' => $tagged,
                                'label' => $label,
                            ]);
                            $result[$srcintf][$rule] = $rule;
                            continue;
                        }
                        $hosts = $spec['hosts'];
                        $divert = '';
                        if ($ips == 'divert') {
                            /* the firewall itself is never diverted (the tag already implies it, keep it explicit) */
                            $hosts = preg_replace('/ to any( |$)/', ' to ! (self)$1', $hosts);
                            $divert = ' divert-to ' . (int)$info['ips']['port'];
                        }
                        /*
                         * traffic shaping, reverse direction: match rules on the admission state (its last pf pass;
                         * with IPS after the inspection, see the pass-through pipe in policyRules())
                         */
                        if (self::$shaping) {
                            $tsd = \OPNsense\PolicyShaper\ShapingCompiler::admissionCall(
                                self::expandInterfaces($policy->dstintf->getValues()),
                                $srcintf,
                                $device,
                                $family,
                                $hosts,
                                self::TAG_PREFIX . $srcintf
                            );
                            if ($tsd !== null) {
                                $result[$srcintf][$tsd] = $tsd;
                            }
                        }
                        /* policy routes first: forward routes pass here, the rest falls through to the rule below */
                        $pbr = self::policyRouteCall($srcintf, $device, $family, $hosts, $divert, $label);
                        if ($pbr !== null) {
                            $result[$srcintf][$pbr] = $pbr;
                        }
                        /* SD-WAN zone as outgoing interface: the member is chosen here (route-to in a sub-anchor) */
                        $call = self::sdwanAdmission($policy, $srcintf, $device, $family, $hosts, $tagged, $divert, $label);
                        if ($call !== null) {
                            $result[$srcintf][$call] = $call;
                            continue;
                        }
                        $rule = self::rule([
                            'action' => 'pass in quick',
                            'on' => $device,
                            'route' => $route,
                            'family' => $family,
                            'hosts' => $hosts,
                            'opts' => sprintf('tagged %1$s%2$s tag %1$s%2$s%3$s keep state', self::TAG_PREFIX, $srcintf, $divert),
                            'label' => $label,
                        ]);
                        $result[$srcintf][$rule] = $rule;
                    }
                }
            }
        }
        return array_map('array_values', $result);
    }

    /**
     * ingress admission (see class description)
     * @param array $srcintfs interface key => device, admitted incoming interfaces
     * @param array $ifmap interface mapping
     * @param array $protect stock protection settings (see compile())
     * @param array $admission admissionRules() output
     * @return array rules
     */
    private static function ingressRules(array $srcintfs, array $ifmap, array $protect, array $admission): array
    {
        if (empty($srcintfs)) {
            return [];
        }
        $result = [];
        foreach ($srcintfs as $srcintf => $device) {
            /* dial-up tunnel: only its client address ranges (all dial-up tunnels share enc0) */
            $from = isset(self::$vpnPools[$srcintf])
                ? '{ ' . implode(' ', array_merge(self::$vpnPools[$srcintf]['inet'], self::$vpnPools[$srcintf]['inet6'])) . ' }' : 'any';
            $result[] = sprintf('match in on %s from %s to !(self) tag %s%s', $device, $from, self::TAG_PREFIX, $srcintf);
        }
        $devices = implode(' ', array_unique(array_values($srcintfs)));
        $non_unicast = ['inet' => [], 'inet6' => []];
        foreach (self::NON_UNICAST as $address) {
            $non_unicast[self::addressFamily($address)][] = $address;
        }
        foreach (array_unique(array_values(self::$devices)) as $device) {
            $non_unicast['inet'][] = "({$device}:broadcast)";
        }
        foreach ($non_unicast as $family => $addresses) {
            $result[] = sprintf(
                'match in on { %s } %s from any to { %s } tag %s',
                $devices,
                $family,
                implode(' ', $addresses),
                self::TAG_NOADMIT
            );
        }
        foreach ($srcintfs as $srcintf => $device) {
            foreach (self::protectionRules($srcintf, $ifmap, $protect) as $line) {
                $result[] = $line;
            }
        }
        foreach ($srcintfs as $srcintf => $device) {
            /* captive portal of the interface (PolicyPortal): unauthenticated, not exempted forwarded traffic is blocked */
            if (class_exists('OPNsense\\PolicyPortal\\Portals')) {
                foreach (\OPNsense\PolicyPortal\Portals::filterRules($srcintf, $device, self::TAG_PREFIX . $srcintf) as $line) {
                    $result[] = $line;
                }
            }
            foreach ($admission[$srcintf] as $line) {
                $result[] = $line;
            }
            /* after every admission rule: only what no policy admitted, which the stock rules would drop */
            foreach (self::$redirectDenies[$srcintf] ?? [] as $line) {
                $result[] = $line;
            }
        }
        return $result;
    }

    /**
     * Stock protections the stock rules would apply to traffic entering on this interface, limited to the
     * traffic tagged for admission (forwarded unicast). Generated from the same settings as
     * filter_core_rules_system() and filter_rules_legacy():
     *  - anti-spoofing ("antispoof for <if>" of every interface but loopback, internal dynamic interfaces
     *    and bridge members): sources in the networks of other interfaces and the firewall's own addresses.
     *    Dynamic (if:network) / (if) addresses, so address changes need no reload. Unlike the stock
     *    antispoof rules these are "quick": the policies replace the user rules that could override them.
     *  - "Allow IPv6" off: all IPv6 is blocked (stock "Block all IPv6"),
     *  - port 0 (unless disabled), the virusprot overload table (unless disabled),
     *  - "Block bogon networks" and "Block private networks" of the incoming interface.
     * @param string $srcintf interface key
     * @param array $ifmap interface mapping
     * @param array $protect settings (see compile())
     * @return array rules
     */
    public static function protectionRules(
        string $srcintf,
        array $ifmap,
        array $protect,
        ?string $tag = null,
        string $anchor = self::ANCHOR
    ): array {
        $device = self::$devices[$srcintf];
        $tagged = 'tagged ' . ($tag ?? self::TAG_PREFIX . $srcintf);
        $result = [];
        $block = function ($what, $log, $family, $hosts) use ($device, $tagged, $srcintf, $anchor, &$result) {
            $result[] = self::rule([
                'action' => 'block in quick',
                'log' => $log,
                'on' => $device,
                'family' => $family,
                'hosts' => $hosts,
                'opts' => $tagged,
                'label' => sprintf('%s:%s:%s', $anchor, $what, $srcintf),
            ]);
        };

        $spoofed = [];
        foreach (self::$devices as $ifname => $ifdevice) {
            if (!empty($ifmap[$ifname]['internal_dynamic']) || in_array($ifname, $protect['antispoof_skip'], true)) {
                continue;
            }
            if ($ifdevice != $device) {
                $spoofed["({$ifdevice}:network)"] = true;
            }
            $spoofed["({$ifdevice})"] = true;
        }
        if (!empty($spoofed)) {
            $block('antispoof', $protect['log_block'], '', sprintf('from { %s } to any', implode(' ', array_keys($spoofed))));
        }
        if (!$protect['ipv6']) {
            $block('noipv6', $protect['log_block'], 'inet6', 'all');
        }
        if ($protect['port0']) {
            $block('port0', $protect['log_block'], '', 'proto { tcp udp } from any port 0 to any');
            $block('port0', $protect['log_block'], '', 'proto { tcp udp } from any to any port 0');
        }
        if ($protect['virusprot']) {
            $block('virusprot', $protect['log_block'], '', 'from <virusprot> to any');
        }
        if (empty($ifmap[$srcintf]['virtual'])) {
            if (!empty($ifmap[$srcintf]['blockbogons'])) {
                $block('bogons', $protect['log_bogons'], 'inet', 'from <bogons> to any');
                if ($protect['ipv6']) {
                    $block('bogons', $protect['log_bogons'], 'inet6', 'from <bogonsv6> to any');
                }
            }
            if (!empty($ifmap[$srcintf]['blockpriv'])) {
                foreach (self::PRIVATE_NETWORKS as $family => $networks) {
                    if ($family == 'inet6' && !$protect['ipv6']) {
                        continue;
                    }
                    $block('private', $protect['log_private'], $family, sprintf('from { %s } to any', implode(' ', $networks)));
                }
            }
        }
        return $result;
    }

    /**
     * assemble a rule, parts in pf.conf order
     * @param array $p action, log, on, route, family, hosts, opts, label
     * @return string
     */
    public static function rule(array $p): string
    {
        $parts = [$p['action']];
        if (!empty($p['log'])) {
            /* "log" has to follow the direction and precede "quick" */
            $parts[0] = preg_replace('/^(\S+ \S+)/', '$1 log', $p['action']);
        }
        foreach (['on' => 'on ', 'route' => '', 'family' => '', 'hosts' => '', 'opts' => ''] as $key => $prefix) {
            if (!empty($p[$key])) {
                $parts[] = $prefix . $p[$key];
            }
        }
        if (!empty($p['label'])) {
            $parts[] = sprintf('label "%s"', self::label($p['label']));
        }
        return implode(' ', $parts);
    }

    /**
     * @param string $label wanted label
     * @return string label pf accepts: no quotes, at most LABEL_MAX characters (longer ones are cut and
     *                get a hash suffix, so they stay unique)
     */
    public static function label(string $label): string
    {
        $label = preg_replace('/["\\\\\s]+/', '_', $label);
        if (strlen($label) > self::LABEL_MAX) {
            $label = substr($label, 0, self::LABEL_MAX - 9) . '~' . substr(md5($label), 0, 8);
        }
        return $label;
    }

    /**
     * @param string $address pf address
     * @return string|null inet / inet6 for literal addresses and networks, null otherwise (any, tables)
     */
    public static function addressFamily(string $address): ?string
    {
        $address = ltrim($address, '! ');
        if (isset(self::$tableFamilies[$address])) {
            /* internet service tables hold one address family each */
            return self::$tableFamilies[$address];
        }
        if (Util::isIpAddress($address) || Util::isSubnet($address)) {
            return strpos($address, ':') === false ? 'inet' : 'inet6';
        }
        return null;
    }

    /**
     * combine families, false on conflict
     * @param array $families list of inet / inet6 / null
     * @return string|null|false
     */
    public static function mergeFamilies(array $families)
    {
        $set = array_values(array_unique(array_filter($families)));
        if (count($set) > 1) {
            return false;
        }
        return $set[0] ?? null;
    }

    /**
     * Map a configured network entry to pf: interface networks and addresses, aliases (tables of the main
     * ruleset, pf resolves them from the anchor) and literal addresses.
     * @param string $entry configured entry
     * @return string|null pf address, null when it can not be resolved
     */
    public static function pfAddress(string $entry): ?string
    {
        if ($entry == 'any' || $entry == '(self)') {
            return $entry;
        } elseif (Util::isIpAddress($entry) || Util::isSubnet($entry)) {
            return $entry;
        } elseif (isset(self::$devices[$entry])) {
            return '(' . self::$devices[$entry] . ':network)';
        } elseif (preg_match('/^((wan|lan|opt[0-9]+))ip$/', $entry, $m) && isset(self::$devices[$m[1]])) {
            return '(' . self::$devices[$m[1]] . ')';
        } elseif (in_array($entry, Policy::knownNetworks(), true) && preg_match('/^[a-zA-Z0-9_]{1,63}$/', $entry)) {
            return '<' . $entry . '>';
        }
        return null;
    }

    /**
     * Resolve source or destination entries, failing closed on entries that can not be matched:
     * ACCEPT drops them (null when nothing is left, the policy is skipped), DENY matches any instead.
     * @param array $entries configured entries
     * @param bool $negate negation set
     * @param bool $deny deny policy
     * @param string $what log context
     * @return array|null [pf addresses, negate]
     */
    public static function resolveAddresses(array $entries, bool $negate, bool $deny, string $what)
    {
        $result = [];
        $failed = false;
        foreach ($entries ?: ['any'] as $entry) {
            if (Policy::isFqdn($entry)) {
                /* FQDNs are resolved by the host alias the policy controller maintains */
                if (isset(self::$fqdnAliases[strtolower($entry)])) {
                    $result[] = '<' . self::$fqdnAliases[strtolower($entry)] . '>';
                } else {
                    $failed = true;
                }
            } elseif (($address = self::pfAddress($entry)) !== null) {
                $result[] = $address;
            } elseif (self::$natMode === NatObjects::MODE_POLICY && ($vip = NatObjects::vip($entry)) !== null &&
                ($mapped = NatObjects::vipMapped($vip)) !== null) {
                /* virtual IP as destination (policy-based NAT): matched after translation, on its mapped address */
                foreach ($mapped as $address) {
                    $result[] = $address;
                }
            } elseif (class_exists('OPNsense\\PolicyLb\\VirtualServers') && \OPNsense\PolicyLb\VirtualServers::byName($entry) !== null) {
                /* virtual server (module PolicyLb): admitted to the firewall's proxy by PolicyLb\Admission, no forward rule */
                continue;
            } else {
                $failed = true;
            }
        }
        if (!$failed && empty($result) && !empty($entries) && !$deny) {
            /* only virtual servers: nothing is forwarded */
            return null;
        }
        if (!$failed) {
            return [$result, $negate];
        }
        syslog(LOG_WARNING, sprintf(
            'firewall policy: %s can not be matched, %s',
            $what,
            $deny ? 'matching any instead' : 'policy skipped'
        ));
        if ($deny) {
            return [['any'], false];
        }
        /* a negated or missing entry on ACCEPT would widen the match, skip the policy */
        return $negate || empty($result) ? null : [$result, false];
    }

    /**
     * Expand addresses and services into "proto .. from .. port .. to .. port .. icmp-type .." fragments,
     * one per source x destination x service entry. Combinations mixing IPv4 and IPv6 are skipped.
     * @param array $sources pf addresses
     * @param bool $source_not
     * @param array $destinations pf addresses
     * @param bool $destination_not
     * @param array $services ServiceResolver::expand() output
     * @param string|null $family family required by the caller
     * @return array list of ['family' => inet|inet6|null, 'hosts' => text]
     */
    public static function specs(
        array $sources,
        bool $source_not,
        array $destinations,
        bool $destination_not,
        array $services,
        ?string $family = null
    ): array {
        $result = [];
        foreach ($sources as $from) {
            foreach ($destinations as $to) {
                foreach ($services as $service) {
                    $proto = strtolower($service['protocol'] ?? 'any');
                    $fam = self::mergeFamilies([
                        $family,
                        self::addressFamily($from),
                        self::addressFamily($to),
                        $proto == 'icmp' ? 'inet' : ($proto == 'ipv6-icmp' ? 'inet6' : null),
                    ]);
                    if ($fam === false) {
                        continue;
                    }
                    $has_ports = in_array($proto, ['tcp', 'udp', 'tcp/udp']);
                    $text = '';
                    if ($proto == 'tcp/udp') {
                        $text .= 'proto { tcp udp } ';
                    } elseif ($proto != 'any') {
                        $text .= "proto {$proto} ";
                    }
                    $text .= 'from ' . ($source_not && $from != 'any' ? '!' : '') . $from;
                    if ($has_ports && !empty($service['from_port'])) {
                        $text .= ' port ' . $service['from_port'];
                    }
                    $text .= ' to ' . ($destination_not && $to != 'any' ? '!' : '') . $to;
                    if ($has_ports && !empty($service['to_port'])) {
                        $text .= ' port ' . $service['to_port'];
                    }
                    if (!empty($service['icmptype']) && in_array($proto, ['icmp', 'ipv6-icmp'])) {
                        $text .= ($proto == 'icmp' ? ' icmp-type ' : ' icmp6-type ') . $service['icmptype'];
                    }
                    $result[$fam . '|' . $text] = ['family' => $fam, 'hosts' => $text];
                }
            }
        }
        return array_values($result);
    }

    /**
     * @param object $policy policy node
     * @return array specs (see specs()), empty when the policy can not be matched
     */
    private static function policySpecs($policy, array $excludeTcp = []): array
    {
        $deny = (string)$policy->action != 'accept';
        $label = sprintf('policy %s (%s)', (string)$policy->sequence, (string)$policy->name);
        /* internet service source: its tables replace the source addresses, the services still apply */
        $srcTuples = self::isdbTuples($policy, 'internet_service_src');
        $src = $srcTuples !== null ? [self::isdbTableList($srcTuples), false] : self::resolveAddresses(
            $policy->source->getValues(),
            !$policy->source_not->isEmpty(),
            $deny,
            "source of {$label}"
        );
        $src = self::userSource($policy, $src);
        $dstTuples = self::isdbTuples($policy, 'internet_service_dst');
        if ($src !== null && $dstTuples !== null) {
            /* internet service destination: per table its own protocols and ports, the services are not used */
            $result = [];
            foreach ($dstTuples as $tuple) {
                $services = self::isdbServices($tuple, $excludeTcp);
                $specs = self::specs($src[0], $src[1], ['<' . $tuple['table'] . '>'], false, $services, self::nodeFamily($policy));
                foreach ($specs as $spec) {
                    $result[$spec['family'] . '|' . $spec['hosts']] = $spec;
                }
            }
            return array_values($result);
        }
        $dst = self::resolveAddresses(
            array_filter(explode(',', (string)$policy->destination), 'strlen'),
            !$policy->destination_not->isEmpty(),
            $deny,
            "destination of {$label}"
        );
        if ($src === null || $dst === null) {
            return [];
        }
        $services = self::withoutTcpPorts(ServiceResolver::expand($policy->services->getValues()), $excludeTcp);
        return self::specs($src[0], $src[1], $dst[0], $dst[1], $services, self::nodeFamily($policy));
    }

    /**
     * egress rules of one policy (see class description)
     * @param object $policy policy node
     * @param array $snats SnatCompiler::compile() output
     * @return array rules
     */
    private static function policyRules($policy, array $snats): array
    {
        $uuid = $policy->getAttribute('uuid');
        $deny = (string)$policy->action != 'accept';
        $result = [];
        if (self::afMode($policy) !== null) {
            /* NAT46 / NAT64: admitted and translated on the way in, pf sends it out without an egress pass */
            return [];
        }
        $info = self::$inspection[$uuid] ?? null;
        /* proxy-based: web traffic ends at the proxy, unredirected web traffic must not pass here */
        $exclude = $info !== null ? array_keys($info['web']) : [];
        /* traffic shaping with IPS: the egress state must not queue the download (ShapingCompiler::passThroughOpt()) */
        $stateOpts = self::$stateOpts;
        if (!$deny && self::$shaping && ($info['ips']['action'] ?? '') === 'divert') {
            self::$stateOpts .= \OPNsense\PolicyShaper\ShapingCompiler::passThroughOpt();
        }
        try {
            return self::policyRulesFor($policy, $snats, $uuid, $deny, $exclude);
        } finally {
            self::$stateOpts = $stateOpts;
        }
    }

    /**
     * @see policyRules()
     */
    private static function policyRulesFor($policy, array $snats, string $uuid, bool $deny, array $exclude): array
    {
        $result = [];
        foreach (self::policySpecs($policy, $exclude) as $spec) {
            foreach (self::expandInterfaces($policy->dstintf->getValues()) as $dstintf) {
                if (!isset(self::$devices[$dstintf])) {
                    continue;
                }
                foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                    if (!isset(self::$devices[$srcintf])) {
                        continue;
                    }
                    $hosts = self::vpnHosts($spec['hosts'], $spec['family'], $srcintf, $dstintf);
                    if ($hosts === null) {
                        continue;
                    }
                    $base = [
                        'action' => $deny ? 'block out quick' : 'pass out quick',
                        'log' => !empty((string)$policy->log),
                        'on' => self::$devices[$dstintf],
                        'family' => $spec['family'],
                        'hosts' => $hosts,
                        'label' => $uuid,
                    ];
                    if ($deny) {
                        /* also the re-injected variant: an earlier DENY must not be bypassed by it */
                        foreach (self::egressVariants($policy, $srcintf, $dstintf, $base) as [$received, $variant]) {
                            $result[] = self::rule($variant + ['opts' => $received]);
                        }
                        continue;
                    }
                    if (self::$natMode === NatObjects::MODE_POLICY) {
                        foreach (self::egressVariants($policy, $srcintf, $dstintf, $base) as [$received, $variant]) {
                            foreach (self::policyNatRules($policy, $variant, $received, $dstintf) as $line) {
                                $result[] = $line;
                            }
                        }
                        continue;
                    }
                    foreach (self::egressVariants($policy, $srcintf, $dstintf, $base) as [$received, $variant]) {
                        foreach ($snats as $snat) {
                            if (!in_array($dstintf, $snat['dstintf'], true) || !in_array($srcintf, $snat['srcintf'], true)) {
                                continue;
                            }
                            $family = self::mergeFamilies([$spec['family'], $snat['family']]);
                            if ($family === false) {
                                continue;
                            }
                            /* per source translations of an IP pool (refined tags), then the rule's own translation */
                            $options = $snat['hosts'] ?? [];
                            if ($snat['nat'] !== null) {
                                $options[] = [$snat['tag'], $snat['nat']];
                            }
                            foreach ($options as [$tag, $nat]) {
                                $result[] = self::rule(array_merge($variant, [
                                    'family' => $family,
                                    'opts' => sprintf(
                                        '%s tagged %s %s keep state%s',
                                        $received,
                                        $tag,
                                        str_replace('%if%', self::$devices[$dstintf], $nat),
                                        self::$stateOpts
                                    ),
                                ]));
                            }
                        }
                        $result[] = self::rule($variant + ['opts' => "{$received}" . self::vpnTagged($srcintf) . ' keep state' . self::$stateOpts]);
                    }
                }
            }
        }
        return $result;
    }

    /**
     * Policy-based NAT: the egress rules of one ACCEPT policy variant. Without NAT the plain rule, with NAT one rule
     * per address family translating to the outgoing interface address or the policy's IP pool; a fixed port range
     * or NPTv6 pool tags the policy's traffic ("match ... tag pnat_<n>") and translates per internal address /
     * prefix, other sources fall back to the pool's addresses (NPTv6: not passed). Pools bound to other outgoing
     * interfaces only (SD-WAN member pools) leave the family untranslated towards this one. A family without translation (IPv6 traffic of a policy with an IPv4 pool
     * only, refused by validation) gets no rule: it is not passed untranslated, the implicit deny drops it.
     * @param object $policy policy node
     * @param array $variant rule fields (see rule())
     * @param string $received received-on option
     * @param string $dstintf outgoing interface key
     * @return array rules
     */
    private static function policyNatRules($policy, array $variant, string $received, string $dstintf): array
    {
        if (empty((string)$policy->nat)) {
            return [self::rule($variant + ['opts' => "{$received} keep state" . self::$stateOpts])];
        }
        $device = self::$devices[$dstintf];
        $result = [];
        foreach (NatObjects::policyNat($policy, $device, $variant['family'], $dstintf) as $nat) {
            $family = self::mergeFamilies([$variant['family'], $nat['family']]);
            if ($family === false) {
                continue;
            }
            $rule = array_merge($variant, ['family' => $family]);
            if ($nat['nat'] === '') {
                /* the pools of this IP version translate towards other interfaces only (SD-WAN member) */
                $result[] = self::rule(array_merge($rule, ['opts' => "{$received} keep state" . self::$stateOpts]));
                continue;
            }
            if (!empty($nat['hosts'])) {
                $tag = NatObjects::TAG_PREFIX . (++self::$natSeq);
                $result[] = sprintf('match out on %s %s %s %s tag %s', $device, $family, $variant['hosts'], $received, $tag);
                foreach ($nat['hosts'] as [$host, $option]) {
                    $result[] = self::rule(array_merge($rule, [
                        'hosts' => "from {$host} to any",
                        'opts' => sprintf('%s tagged %s %s keep state%s', $received, $tag, $option, self::$stateOpts),
                    ]));
                }
            }
            if ($nat['nat'] !== null) {
                $result[] = self::rule(array_merge($rule, ['opts' => sprintf('%s %s keep state%s', $received, $nat['nat'], self::$stateOpts)]));
            }
        }
        return $result;
    }

    /**
     * Policy-based NAT: destination NAT of the virtual IPs named as destination of ACCEPT policies, per incoming
     * interface of the policy (the virtual IP's own interface must be "any" or that interface) and source.
     * @param array $policies active policies
     * @return array rdr rules
     */
    private static function policyVipRules(array $policies): array
    {
        $result = [];
        foreach ($policies as $policy) {
            if ((string)$policy->action !== 'accept' || self::afMode($policy) !== null) {
                /* NAT46 / NAT64 policies use their virtual IPs in the af-to rule (afRules()) */
                continue;
            }
            $vips = [];
            foreach (array_filter(explode(',', (string)$policy->destination)) as $entry) {
                $vip = NatObjects::vip($entry);
                if ($vip !== null) {
                    $vips[] = $vip;
                }
            }
            if (empty($vips)) {
                continue;
            }
            $src = self::resolveAddresses($policy->source->getValues(), !$policy->source_not->isEmpty(), false, 'virtual IP source');
            if ($src === null) {
                continue;
            }
            $sources = array_map(fn($a) => ($src[1] && $a !== 'any' ? '! ' : '') . $a, $src[0]);
            $family = self::nodeFamily($policy);
            foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                if (!isset(self::$devices[$srcintf])) {
                    continue;
                }
                foreach ($vips as $vip) {
                    if (($vip['interface'] ?? 'any') !== 'any' && $vip['interface'] !== $srcintf) {
                        continue;
                    }
                    if ($family !== null && $vip['family'] !== $family) {
                        continue;
                    }
                    $usable = array_values(array_filter($sources, function ($s) use ($vip) {
                        $fam = self::addressFamily(ltrim($s, '! '));
                        return $fam === null || $fam === $vip['family'];
                    }));
                    foreach (NatObjects::vipRdr($vip, self::$devices[$srcintf], $usable) as $line) {
                        $result[] = $line;
                    }
                }
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @param object $policy policy node
     * @return string|null nat46 / nat64 for an ACCEPT policy translating the address family, null otherwise
     *                     (policy-based NAT mode: only with its NAT switch on, like the reference's NAT | NAT46 |
     *                     NAT64 choice; central NAT mode: the NAT46 / NAT64 choice of the policy alone)
     */
    public static function afMode($policy): ?string
    {
        if ((string)$policy->action !== 'accept' || !isset($policy->nat_af)) {
            return null;
        }
        $mode = (string)$policy->nat_af;
        if (!in_array($mode, ['nat46', 'nat64'], true)) {
            return null;
        }
        if (self::$natMode === NatObjects::MODE_POLICY && empty((string)$policy->nat)) {
            return null;
        }
        return $mode;
    }

    /**
     * Admission rules of a NAT46 / NAT64 policy on one incoming interface (pf af-to, inbound only):
     *  - NAT64 (IPv6 clients to IPv4 servers): IPv6 sources of the policy to the NAT64 prefix (DNS64 prefix of the
     *    DNS service, default 64:ff9b::/96; destination "all"), to IPv4 addresses / networks of the destination
     *    embedded in the prefix, or to IPv6 virtual IPs mapping to an IPv4 address (VIP64), translated
     *    "af-to inet from <source>" (the IPv4 server is taken from the destination, RFC 6052, or from the VIP);
     *    the translated packet follows the IPv4 routing table: route-to on the af-to rule makes pf drop it on
     *    FreeBSD 15.1 (AFTO_ROUTE_TO, lab 2026-11-29), so the outgoing interface should hold the default route (an
     *    SD-WAN zone: the member holding the kernel IPv4 default route translates, see sdwanAfMember()),
     *  - NAT46 (IPv4 clients to IPv6 servers): IPv4 sources to IPv4 virtual IPs mapping to an IPv6 address
     *    (VIP46), "af-to inet6 from <source> to <mapped>" (an IPv6 /96 pool embeds the client address); routed by
     *    the IPv6 routing table (pf ignores route-to on af-to inet6).
     * Source of the translation: policy-based NAT: the outgoing interface address or the policy's IPv4 pool with
     * NAT64 / IPv6 pool with NAT46; central NAT: the central SNAT NAT46 / NAT64 rules covering the interfaces in
     * table order, then the outgoing interface address. One outgoing interface is used (the first; for NAT64 through
     * SD-WAN members the one holding the kernel IPv4 default route or, when it is dead, the next alive one, with
     * route-to to it, so the translated source matches the interface the packet leaves on; the prober reloads the
     * policies when the member changes, see scripts/policy_sdwan/decide.php), pf can not choose among several for
     * af-to. Security profiles do not apply.
     * @param object $policy policy node
     * @param string $srcintf incoming interface key
     * @param array $ifmap interface mapping (gateways)
     * @param array $denies DENY policies before this one
     * @return array rules
     */
    private static function afRules($policy, string $srcintf, array $ifmap, array $denies): array
    {
        $mode = self::afMode($policy);
        [$from, $to] = $mode === 'nat64' ? ['inet6', 'inet'] : ['inet', 'inet6'];
        $uuid = $policy->getAttribute('uuid');
        $what = sprintf('policy %s (%s)', (string)$policy->sequence, (string)$policy->name);
        if (!in_array(self::nodeFamily($policy), [null, $from], true) || !$policy->internet_service_src->isEmpty() ||
            !$policy->internet_service_dst->isEmpty()) {
            self::note($policy, 'af_unsupported_match');
            return [];
        }
        /*
         * one outgoing interface: pf routes the translated packet by the routing table (route-to with af-to drops it
         * on FreeBSD 15.1, lab 2026-11-29), so for NAT64 through SD-WAN members the member holding the kernel IPv4
         * default route translates (sdwanAfMember(), the next alive one when it is dead) and route-to sends the
         * translated packets to it; the prober reloads the policies when that member changes
         */
        $candidates = [];
        foreach (self::expandInterfaces($policy->dstintf->getValues()) as $candidate) {
            if (isset(self::$devices[$candidate]) && $candidate !== $srcintf) {
                $candidates[] = $candidate;
            }
        }
        if (empty($candidates)) {
            return [];
        }
        $member = $mode === 'nat64' ? self::sdwanAfMember($uuid, $candidates) : null;
        $dstintf = $member ?? $candidates[0];
        $device = self::$devices[$srcintf];
        $outdev = self::$devices[$dstintf];
        $gwip = $member !== null ? null : ($ifmap[$dstintf][$to == 'inet' ? 'gateway' : 'gatewayv6'] ?? null);
        if (!Util::isIpAddress((string)$gwip)) {
            $gwip = self::sdwanMemberGateway($dstintf, $to);
        }
        $route = (self::AFTO_ROUTE_TO || $member !== null) && $mode === 'nat64' && $gwip !== null ? "route-to ( {$outdev} {$gwip} ) " : '';
        $tagged = sprintf('tagged %1$s%2$s tag %1$s%2$s', self::TAG_PREFIX, $srcintf);
        $services = ServiceResolver::expand($policy->services->getValues());
        $srcEntries = $policy->source->getValues() ?: ['any'];
        $dstEntries = array_values(array_filter(explode(',', (string)$policy->destination), 'strlen')) ?: ['any'];

        $own = self::afDestinations($dstEntries, $mode);
        if (empty($own)) {
            self::note($policy, 'af_no_destination');
            syslog(LOG_WARNING, sprintf('firewall policy: %s: no %s destination, nothing translated', $what, strtoupper($mode)));
            return [];
        }
        if (!empty((string)(\OPNsense\Core\Config::getInstance()->object()->system->pf_share_forward ?? ''))) {
            /*
             * Firewall > Settings > Advanced "Shared forwarding" (net.pf.share_forward / share_forward6): pf hands
             * the translated packet to the forwarding path of the other address family, which drops it (lab
             * 2026-11-29: NAT64 SYN out, replies lost; works with the sysctls at 0)
             */
            self::note($policy, 'af_share_forward');
        }
        $result = self::afGuards($denies, $srcintf, $dstintf, $device, $from, $mode, array_column($own, 0));
        foreach (self::afTranslations($policy, $mode, $srcintf, $dstintf, $outdev) as $t) {
            $srcList = self::afCombine($srcEntries, $t['source'] ?? null);
            $dstList = self::afCombine($dstEntries, $t['destination'] ?? null);
            if ($srcList === null || $dstList === null) {
                syslog(LOG_NOTICE, sprintf(
                    'firewall policy: %s: central SNAT rule %s restricts other addresses than the policy, not combined',
                    $what,
                    $t['uuid'] ?? ''
                ));
                continue;
            }
            $negate = $srcList === $srcEntries && !$policy->source_not->isEmpty();
            $src = self::userSource($policy, self::resolveAddresses($srcList, $negate, false, "source of {$what}"));
            if ($src === null) {
                continue;
            }
            $sources = array_values(array_filter($src[0], fn($a) => in_array(self::addressFamily($a), [null, $from], true)));
            $dests = $dstList === $dstEntries ? $own : self::afDestinations($dstList, $mode);
            foreach ($sources ? $dests : [] as [$address, $target]) {
                foreach (self::specs($sources, $src[1], [$address], false, $services, $from) as $spec) {
                    $result[] = sprintf(
                        'pass in quick on %s %s%s %s %s keep state%s af-to %s from %s%s label "%s"',
                        $device,
                        $route,
                        $from,
                        $spec['hosts'],
                        $tagged,
                        self::$stateOpts,
                        $to,
                        $t['from'],
                        $target,
                        self::label(self::ADMIT_LABEL_PREFIX . $uuid)
                    );
                }
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @param array $policy configured entries of the policy
     * @param array|null $entry configured entries of a central SNAT rule (null: no restriction)
     * @return array|null the entries both allow ("any" on one side: the other one; equal sets), null when they
     *                    can not be combined in one rule
     */
    private static function afCombine(array $policy, ?array $entry): ?array
    {
        if ($entry === null || $entry === ['any']) {
            return $policy;
        } elseif ($policy === ['any']) {
            return $entry;
        }
        $a = $policy;
        $b = $entry;
        sort($a);
        sort($b);
        return $a === $b ? $policy : null;
    }

    /**
     * @param array $entries configured destination entries
     * @param string $mode nat46 / nat64
     * @return array list of [pf destination, af-to "to" part ("" for the address embedded in the destination)]
     */
    private static function afDestinations(array $entries, string $mode): array
    {
        $result = [];
        if ($mode === 'nat46') {
            /* IPv4 to IPv6 needs the IPv6 server: virtual IPs with an IPv6 mapping only */
            foreach ($entries as $entry) {
                $vip = NatObjects::vip($entry);
                foreach ($vip !== null && $vip['family'] === 'inet' ? NatObjects::vipAltPairs($vip) : [] as [$ext, $mapped]) {
                    $result[] = [$ext, " to {$mapped}"];
                }
            }
            return $result;
        }
        [$net, $len] = NatObjects::nat64Prefix();
        $prefix = "{$net}/{$len}";
        $table = [];
        foreach ($entries as $entry) {
            $vip = NatObjects::vip($entry);
            if ($entry === 'any') {
                $result[] = [$prefix, ''];
            } elseif ($vip !== null) {
                foreach ($vip['family'] === 'inet6' ? NatObjects::vipAltPairs($vip) : [] as [$ext, $mapped]) {
                    $result[] = [$ext, " to {$mapped}"];
                }
            } elseif (Util::isIpAddress($entry) && NatObjects::family($entry) === 'inet') {
                /* IPv4 server: its embedded address, the server given explicitly (pf takes the prefix length of the rule) */
                $result[] = [NatObjects::embedIpv4($entry, $net, $len), " to {$entry}"];
            } elseif (Util::isSubnet($entry) && ($v4 = NatObjects::parsePrefix($entry)) !== null && $v4[2] === 'inet' && $len === 96) {
                $table[] = NatObjects::embedIpv4($v4[0], $net, $len) . '/' . (96 + $v4[1]);
            } elseif ((Util::isIpAddress($entry) || Util::isSubnet($entry)) && NatObjects::family(explode('/', $entry)[0]) === 'inet6' &&
                Util::isIPInCIDR(explode('/', $entry)[0], $prefix)) {
                $p = NatObjects::parsePrefix(strpos($entry, '/') === false ? $entry . '/128' : $entry);
                if ($p[1] <= $len) {
                    $result[] = [$prefix, ''];
                } else {
                    $table[] = $p[0] . '/' . $p[1];
                }
            } else {
                syslog(LOG_WARNING, sprintf('firewall policy: NAT64 destination %s is not an IPv4 address or network, nor in the NAT64 prefix %s, skipped', $entry, $prefix));
            }
        }
        if (!empty($table)) {
            /*
             * narrower parts of the prefix: a table, so the rule's own destination carries no prefix length and pf
             * embeds / extracts with the prefix's (/96)
             */
            $content = implode(' ', array_unique($table));
            $name = array_search($content, self::$afTables, true);
            if ($name === false) {
                $name = '__nat64_' . (count(self::$afTables) + 1);
                self::$afTables[$name] = $content;
            }
            $result[] = ["<{$name}>", ''];
        }
        return array_values(array_unique($result, SORT_REGULAR));
    }

    /**
     * Source translations of a NAT46 / NAT64 policy towards its outgoing interface.
     * @return array list of ['from' => af-to source, 'source' / 'destination' => central SNAT rule entries (restriction),
     *               'uuid' => central SNAT rule], in order
     */
    private static function afTranslations($policy, string $mode, string $srcintf, string $dstintf, string $outdev): array
    {
        $to = $mode === 'nat64' ? 'inet' : 'inet6';
        $interface = ['from' => "({$outdev}:0)"];
        if (self::$natMode === NatObjects::MODE_POLICY) {
            if ((string)$policy->nat_pool !== 'pool') {
                return [$interface];
            }
            $selected = NatObjects::selectPools(array_filter(explode(',', (string)$policy->ippools)), $mode);
            $pool = isset($selected[$to]) ? NatObjects::poolFor($selected[$to], $dstintf) : null;
            $from = $pool !== null ? NatObjects::afPoolSource($pool) : null;
            if ($from === null) {
                self::note($policy, 'af_no_pool');
                return [];
            }
            return [['from' => $from]];
        }
        $result = [];
        foreach (self::$afSnats as $entry) {
            if ($entry['family'] !== ($mode === 'nat64' ? 'inet6' : 'inet') ||
                !in_array($srcintf, $entry['srcintf'], true) || !in_array($dstintf, $entry['dstintf'], true)) {
                continue;
            }
            $result[] = [
                'from' => str_replace('%if%', $outdev, $entry['from']),
                'source' => $entry['source'],
                'destination' => $entry['destination'],
                'uuid' => $entry['uuid'],
            ];
            if ($entry['source'] === ['any'] && $entry['destination'] === ['any']) {
                return $result;
            }
        }
        /* no (catch all) central SNAT NAT46 / NAT64 rule: the outgoing interface address */
        $result[] = $interface;
        return $result;
    }

    /**
     * Earlier DENY policies covering the interfaces of a NAT46 / NAT64 policy, as inbound blocks in front of its
     * af-to rules (the translated traffic never reaches the egress rules where DENY policies act).
     * @param array $denies DENY policies before the NAT46 / NAT64 policy
     * @param array $own pf destinations of the NAT46 / NAT64 policy (for DENY destinations "all")
     * @return array rules
     */
    private static function afGuards(array $denies, string $srcintf, string $dstintf, string $device, string $from, string $mode, array $own): array
    {
        $result = [];
        foreach ($denies as $deny) {
            if (
                !in_array($srcintf, self::expandInterfaces($deny->srcintf->getValues()), true) ||
                !in_array($dstintf, self::expandInterfaces($deny->dstintf->getValues()), true) ||
                !in_array(self::nodeFamily($deny), [null, $from], true) ||
                !$deny->internet_service_src->isEmpty() || !$deny->internet_service_dst->isEmpty() ||
                !$deny->destination_not->isEmpty()
            ) {
                continue;
            }
            $src = self::resolveAddresses($deny->source->getValues(), !$deny->source_not->isEmpty(), true, 'source of a DENY policy');
            $entries = array_values(array_filter(explode(',', (string)$deny->destination), 'strlen')) ?: ['any'];
            $dests = in_array('any', $entries, true) ? $own : array_column(self::afDestinations($entries, $mode), 0);
            $sources = array_values(array_filter($src[0], fn($a) => in_array(self::addressFamily($a), [null, $from], true)));
            if (empty($sources) || empty($dests)) {
                continue;
            }
            foreach (self::specs($sources, $src[1], $dests, false, ServiceResolver::expand($deny->services->getValues()), $from) as $spec) {
                $result[] = self::rule([
                    'action' => 'block in quick',
                    'log' => !empty((string)$deny->log),
                    'on' => $device,
                    'family' => $from,
                    'hosts' => $spec['hosts'],
                    'opts' => sprintf('tagged %s%s', self::TAG_PREFIX, $srcintf),
                    'label' => $deny->getAttribute('uuid'),
                ]);
            }
        }
        return $result;
    }

    /**
     * Egress variants of an ACCEPT rule: the regular one (received on the incoming interface) and, for policies
     * whose traffic is diverted to an IPS inspection instance, the re-injected packet variant.
     * The divert socket occasionally hands a packet back with the receiving interface of the other side of the
     * flow (observed: the first SYN of a client connection re-injected as received on the outgoing interface,
     * its retransmission passes), so the regular rule ("received-on <srcif>") misses it and the implicit deny
     * drops it. The variant accepts the policy's traffic "received-on <dstif>", sources "any" narrowed to the
     * networks of the incoming interface: a genuine packet with such a source arriving on the outgoing
     * interface is dropped by the admission anti-spoofing before, so only re-injected packets match.
     * @param object $policy policy node
     * @param string $srcintf incoming interface key
     * @param string $dstintf outgoing interface key
     * @param array $base rule fields (see rule())
     * @return array list of [received-on option, rule fields]
     */
    private static function egressVariants($policy, string $srcintf, string $dstintf, array $base): array
    {
        $result = [[self::receivedOn($srcintf), $base]];
        if (isset(self::$vpnPools[$srcintf])) {
            return $result;
        }
        $pair = self::$devices[$srcintf] . '|' . self::$devices[$dstintf];
        $deny = (string)$policy->action != 'accept';
        if ($srcintf === $dstintf || !($deny ? isset(self::$reinjectPairs[$pair]) : self::reinjected($policy))) {
            return $result;
        }
        $hosts = preg_replace('/(^| )from any( |$)/', '$1from (' . self::$devices[$srcintf] . ':network)$2', $base['hosts']);
        $result[] = ['received-on ' . self::$devices[$dstintf], array_merge($base, ['hosts' => $hosts])];
        return $result;
    }

    /**
     * Geo Blocking profile of an ACCEPT policy (module PolicyGeo, boundgate/docs-internal/geoip-filter-design.md): per egress
     * rule of the policy an inline anchor with the same match, inside it the exemption and country checks
     * (\OPNsense\PolicyGeo\Filter::blockLines()). pf can not combine the policy's addresses, a country table and an
     * exemption table on one side of one rule, the nested anchors chain them. One multi-line entry per anchor.
     * @param object $policy policy node
     * @return array rules
     */
    private static function geoRules($policy): array
    {
        $uuid = (string)($policy->geoip_profile ?? '');
        if ($uuid === '' || (string)$policy->action != 'accept' || self::afMode($policy) !== null ||
            !class_exists('OPNsense\\PolicyGeo\\Filter')) {
            return [];
        }
        $info = \OPNsense\PolicyGeo\Filter::forPolicy($uuid);
        if ($info === null) {
            return [];
        }
        $pid = $policy->getAttribute('uuid');
        $sides = \OPNsense\PolicyGeo\Filter::sides($info);
        $label = sprintf('geo:%s:%s', $info['id'], $pid);
        $inspect = self::$inspection[$pid] ?? null;
        $result = [];
        foreach (self::policySpecs($policy, $inspect !== null ? array_keys($inspect['web']) : []) as $spec) {
            foreach (self::expandInterfaces($policy->dstintf->getValues()) as $dstintf) {
                foreach (self::expandInterfaces($policy->srcintf->getValues()) as $srcintf) {
                    if (!isset(self::$devices[$dstintf], self::$devices[$srcintf])) {
                        continue;
                    }
                    $hosts = self::vpnHosts($spec['hosts'], $spec['family'], $srcintf, $dstintf);
                    if ($hosts === null) {
                        continue;
                    }
                    $base = ['on' => self::$devices[$dstintf], 'family' => $spec['family'], 'hosts' => $hosts];
                    foreach (self::egressVariants($policy, $srcintf, $dstintf, $base) as [$received, $variant]) {
                        $head = self::rule(array_merge($variant, [
                            'action' => sprintf('anchor "g%d" out', ++self::$geoSeq),
                            'opts' => $received . self::vpnTagged($srcintf),
                        ]));
                        $result[] = implode("\n", array_merge(
                            [$head . ' {'],
                            \OPNsense\PolicyGeo\Filter::blockLines($info, 'out', $sides, $label, '    ', $pid),
                            ['}']
                        ));
                    }
                }
            }
        }
        return $result;
    }

    /**
     * Geo Blocking of the connections a policy redirects to the proxy / the resolver (tagged admission pass,
     * they never reach the egress rules): source check only, the original destination is gone after the redirect.
     * @param object $policy policy node
     * @param string $device incoming device
     * @param string $family inet | inet6
     * @param string $tag redirect tag (PSEC_<n> / PDNS_<n>)
     * @return string|null anchor (multi-line), null without a Geo Blocking profile checking the source
     */
    private static function geoRedirect($policy, string $device, string $family, string $tag): ?string
    {
        $uuid = (string)($policy->geoip_profile ?? '');
        if ($uuid === '' || !class_exists('OPNsense\\PolicyGeo\\Filter')) {
            return null;
        }
        $info = \OPNsense\PolicyGeo\Filter::forPolicy($uuid);
        if ($info === null || !in_array('source', \OPNsense\PolicyGeo\Filter::sides($info), true)) {
            return null;
        }
        return implode("\n", array_merge(
            [sprintf('anchor "g%d" in on %s %s tagged %s {', ++self::$geoSeq, $device, $family, $tag)],
            \OPNsense\PolicyGeo\Filter::blockLines($info, 'in', ['source'], sprintf('geo:%s:%s', $info['id'], $policy->getAttribute('uuid')), '    ', $policy->getAttribute('uuid')),
            ['}']
        ));
    }

    /**
     * received-on option of egress rules from an incoming interface. IPsec dial-up tunnels ("vpn:<tunnel>"): FreeBSD's
     * enc(4) gives decrypted policy-based traffic back the interface the ESP arrived on as receiving interface (lab
     * 2026-11-30, phase 3 spike), so "received-on enc0" never matches; their traffic is told apart by the admission
     * tag (set on enc0 for the tunnel's client address ranges only, see vpnTagged() and SnatCompiler)
     */
    public static function receivedOn(string $srcintf): string
    {
        return isset(self::$vpnPools[$srcintf]) ? 'received-on any' : 'received-on ' . self::$devices[$srcintf];
    }

    /**
     * @return string " tagged pin_vpn:<tunnel>" for IPsec dial-up incoming interfaces, else ""
     */
    public static function vpnTagged(string $srcintf): string
    {
        return isset(self::$vpnPools[$srcintf]) ? ' tagged ' . self::TAG_PREFIX . $srcintf : '';
    }

    /**
     * IPsec dial-up tunnels share enc0: egress rules from / to "vpn:<tunnel>" with source / destination "any" are
     * limited to the tunnel's client address ranges (received-on enc0 alone would also match other dial-up tunnels).
     * @param string $hosts "from ... to ..." part
     * @param string|null $family rule family (null: both)
     * @return string|null hosts, null when the family has no client addresses (no rule)
     */
    private static function vpnHosts(string $hosts, ?string $family, string $srcintf, string $dstintf): ?string
    {
        foreach ([[$srcintf, 'from'], [$dstintf, 'to']] as [$ifkey, $word]) {
            if (!isset(self::$vpnPools[$ifkey]) || !preg_match('/(^| )' . $word . ' any( |$)/', $hosts)) {
                continue;
            }
            $pools = $family === null ? array_merge(self::$vpnPools[$ifkey]['inet'], self::$vpnPools[$ifkey]['inet6'])
                : (self::$vpnPools[$ifkey][$family] ?? []);
            if (empty($pools)) {
                return null;
            }
            $hosts = preg_replace('/(^| )' . $word . ' any( |$)/', '$1' . $word . ' { ' . implode(' ', $pools) . ' }$2', $hosts, 1);
        }
        return $hosts;
    }

    /**
     * @param object $policy policy node
     * @return bool the policy's admission diverts its traffic to an IPS inspection instance
     */
    private static function reinjected($policy): bool
    {
        $info = self::$inspection[$policy->getAttribute('uuid')] ?? null;
        return $info !== null && ($info['ips']['action'] ?? '') === 'divert';
    }

    /**
     * SNAT classification copies for re-injected packets (see egressVariants()): a classification rule of an
     * interface pair used by a diverted policy is repeated with "received-on <dstif>" right after it, so the
     * re-injected packet gets the same SNAT tag (and translation) as a regular one.
     * @param array $lines classification rules of one SNAT entry
     * @return array rules
     */
    private static function reinjectedClassification(array $lines): array
    {
        $pairs = self::$reinjectPairs;
        $result = [];
        foreach ($lines as $line) {
            $result[] = $line;
            if (
                !empty($pairs) &&
                preg_match('/^match out (?:log )?on (\S+) .* received-on (\S+) tag /', $line, $m) &&
                isset($pairs[$m[2] . '|' . $m[1]])
            ) {
                $result[] = str_replace(' received-on ' . $m[2] . ' tag ', ' received-on ' . $m[1] . ' tag ', $line);
            }
        }
        return $result;
    }

    /**
     * Per rule counters of the policy anchor, aggregated by label like the stock rule statistics.
     * @param bool $flush reset the counters
     * @param string $anchor anchor (default the policy anchor, LocalInCompiler::ANCHOR for Local-In)
     * @return array label => [evaluations, packets, bytes, states, pf_rules]
     */
    public static function stats(bool $flush = false, string $anchor = self::ANCHOR): array
    {
        if ($flush) {
            foreach (array_merge([$anchor], self::countedSubAnchors($anchor)) as $path) {
                exec(sprintf('/sbin/pfctl -a %s -z 2>/dev/null', escapeshellarg($path)));
            }
            @unlink(self::countersFile($anchor));
        }
        $result = self::liveCounters($anchor, true);
        /* counters carried over from earlier loads of the anchor (a reload resets the pf counters) */
        foreach (self::savedCounters($anchor) as $label => $saved) {
            if (!isset($result[$label])) {
                continue;
            }
            foreach (['evaluations', 'packets', 'bytes'] as $key) {
                $result[$label][$key] += (int)($saved[$key] ?? 0);
            }
        }
        /*
         * A policy is counted on its admission rules ("admit:<uuid>", the client side), when it has any: the
         * egress rules do not see proxied traffic (the proxy opens its own connections) and counting both
         * sides would count forwarded traffic twice.
         */
        foreach ($result as $label => $counters) {
            if (strpos($label, 'admit:') === 0) {
                $uuid = substr($label, 6);
                $states = isset($result[$uuid]) ? max($result[$uuid]['states'], $counters['states']) : $counters['states'];
                $rules = ($result[$uuid]['pf_rules'] ?? 0) + $counters['pf_rules'];
                $result[$uuid] = array_merge($counters, ['states' => $states, 'pf_rules' => $rules]);
            }
        }
        return $result;
    }

    /**
     * @param string $anchor anchor
     * @return string file holding the counters of the anchor's earlier loads
     */
    private static function countersFile(string $anchor): string
    {
        return '/var/db/ospolicy/counters_' . preg_replace('/[^a-z0-9_]/i', '', $anchor) . '.json';
    }

    /**
     * @param string $anchor anchor
     * @return array label => [evaluations, packets, bytes] of earlier loads
     */
    private static function savedCounters(string $anchor): array
    {
        $data = @json_decode((string)@file_get_contents(self::countersFile($anchor)), true);
        return is_array($data) ? $data : [];
    }

    /**
     * Keep the counters of the loaded anchor before it is replaced, so policy counters survive a reload like
     * on the reference firewall (cleared only on request). Labels that are not part of the new ruleset (deleted
     * policies) are dropped. Call after the new ruleset passed the syntax check, right before loading it.
     * @param string $anchor anchor
     * @param string $text ruleset that is about to be loaded
     * @return string|null previous file content, to restore with restoreCounters() when the load fails
     */
    public static function preserveCounters(string $anchor, string $text): ?string
    {
        $file = self::countersFile($anchor);
        $previous = @file_get_contents($file);
        $previous = $previous === false ? null : $previous;
        preg_match_all('/ label "([^"]+)"/', $text, $m);
        $keep = array_flip($m[1]);
        /* labels only found in the admission sub-anchors (loaded before the anchor) stay as well */
        foreach (self::countedSubAnchors($anchor) as $path) {
            $keep += self::liveCounters($path);
        }
        $saved = self::savedCounters($anchor);
        $merged = [];
        foreach (self::liveCounters($anchor) as $label => $live) {
            if (!isset($keep[$label])) {
                continue;
            }
            $merged[$label] = [];
            foreach (['evaluations', 'packets', 'bytes'] as $key) {
                $merged[$label][$key] = $live[$key] + (int)($saved[$label][$key] ?? 0);
            }
        }
        foreach ($saved as $label => $counters) {
            if (!isset($merged[$label]) && isset($keep[$label])) {
                $merged[$label] = $counters;
            }
        }
        @mkdir(dirname($file), 0750, true);
        $tmp = $file . '.tmp';
        if (@file_put_contents($tmp, json_encode($merged)) !== false) {
            @rename($tmp, $file);
        }
        return $previous;
    }

    /**
     * Admission sub-anchors of the policy anchor (SD-WAN steering "sdw_<n>", policy routes "pbr_<n>") hold the
     * client side "admit:<uuid>" rules of their policies, so they count like the anchor itself. The proxy
     * sub-anchors (sdwp_, pbrp_: the proxy's own connections) and the shaping ones (own labels) do not.
     * @param string $anchor anchor
     * @return array anchor paths
     */
    private static function countedSubAnchors(string $anchor): array
    {
        $output = [];
        exec(sprintf('/sbin/pfctl -a %s -sA 2>/dev/null', escapeshellarg($anchor)), $output);
        $result = [];
        foreach ($output as $line) {
            $path = trim($line);
            if (preg_match('/^' . preg_quote($anchor, '/') . '\/(sdw|pbr)_[0-9]+$/', $path)) {
                $result[] = $path;
            }
        }
        return $result;
    }

    /**
     * Keep the counters of an admission sub-anchor (see countedSubAnchors()) before it is reloaded or flushed:
     * they are added to the saved counters of its parent anchor, which stats() adds to the live ones.
     * @param string $path sub-anchor path ("ospolicy/sdw_1")
     */
    public static function carrySubAnchorCounters(string $path): void
    {
        $slash = strrpos($path, '/');
        if ($slash === false || !preg_match('/^(sdw|pbr)_[0-9]+$/', substr($path, $slash + 1))) {
            return;
        }
        $live = self::liveCounters($path);
        if (empty($live)) {
            return;
        }
        $anchor = substr($path, 0, $slash);
        $saved = self::savedCounters($anchor);
        foreach ($live as $label => $counters) {
            foreach (['evaluations', 'packets', 'bytes'] as $key) {
                $saved[$label][$key] = (int)($saved[$label][$key] ?? 0) + $counters[$key];
            }
        }
        $file = self::countersFile($anchor);
        @mkdir(dirname($file), 0750, true);
        $tmp = $file . '.tmp';
        if (@file_put_contents($tmp, json_encode($saved)) !== false) {
            @rename($tmp, $file);
        }
    }

    /**
     * Undo preserveCounters() after a failed load (the old ruleset keeps counting).
     * @param string $anchor anchor
     * @param string|null $previous value returned by preserveCounters()
     */
    public static function restoreCounters(string $anchor, ?string $previous): void
    {
        $file = self::countersFile($anchor);
        if ($previous === null) {
            @unlink($file);
        } else {
            @file_put_contents($file, $previous);
        }
    }

    /**
     * @param string $anchor anchor
     * @param bool $tree include the admission sub-anchors (countedSubAnchors())
     * @return array label => [evaluations, packets, bytes, states, pf_rules] of the loaded ruleset
     */
    private static function liveCounters(string $anchor, bool $tree = false): array
    {
        $output = [];
        foreach (array_merge([$anchor], $tree ? self::countedSubAnchors($anchor) : []) as $path) {
            exec(sprintf('/sbin/pfctl -a %s -vsr 2>/dev/null', escapeshellarg($path)), $output);
        }
        $result = [];
        $label = null;
        foreach ($output as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            } elseif ($line[0] != '[') {
                $label = preg_match('/ label "([^"]+)"/', $line, $m) ? $m[1] : null;
                if ($label !== null) {
                    $result[$label] ??= ['evaluations' => 0, 'packets' => 0, 'bytes' => 0, 'states' => 0, 'pf_rules' => 0];
                    $result[$label]['pf_rules']++;
                }
            } elseif ($label !== null && strpos($line, 'Evaluations') !== false) {
                preg_match_all('/(\w+):\s*(\d+)/', $line, $matches, PREG_SET_ORDER);
                foreach ($matches as [, $key, $value]) {
                    $key = strtolower($key);
                    if (isset($result[$label][$key])) {
                        $result[$label][$key] += (int)$value;
                    }
                }
            }
        }
        return $result;
    }

    /**
     * @return array labels of the loaded anchor by rule number (as the filter log reports it), null for
     *               rules without label
     */
    public static function loadedLabels(): array
    {
        $output = [];
        exec(sprintf('/sbin/pfctl -a %s -sr 2>/dev/null', escapeshellarg(self::ANCHOR)), $output);
        $result = [];
        foreach ($output as $line) {
            if (trim($line) !== '' && $line[0] != ' ' && $line[0] != '[') {
                $result[] = preg_match('/ label "([^"]+)"/', $line, $m) ? $m[1] : null;
            }
        }
        return $result;
    }

    /**
     * @return array recorded generations, oldest first: ['id', 'loaded' => unix time, 'labels' => list]
     */
    public static function generations(): array
    {
        $content = is_file(self::GENERATIONS_FILE) ? json_decode(file_get_contents(self::GENERATIONS_FILE), true) : null;
        return is_array($content) ? array_values(array_filter($content, 'is_array')) : [];
    }

    /**
     * Record the loaded anchor as a ruleset generation when its rule numbering differs from the last
     * recorded one, so filter log records written before a reload keep mapping to the rules that wrote them.
     * @param int $loaded unix time the ruleset was loaded (taken before loading)
     * @return string generation id
     */
    public static function recordGeneration(int $loaded): string
    {
        $labels = self::loadedLabels();
        $id = substr(sha1(json_encode($labels)), 0, 8);
        $generations = self::generations();
        $last = end($generations);
        if ($last === false || ($last['id'] ?? '') !== $id) {
            $generations[] = ['id' => $id, 'loaded' => $loaded, 'labels' => $labels];
            $generations = array_slice($generations, -self::GENERATIONS_KEEP);
        } else {
            /* same rule numbers (e.g. divert-to added when an IPS instance became ready): only note the load
             * time, Log & Report explains implicit denies right after a reload with it */
            $index = count($generations) - 1;
            $generations[$index]['reloads'] = array_slice(array_merge($last['reloads'] ?? [], [$loaded]), -20);
        }
        $tmp = self::GENERATIONS_FILE . '.tmp';
        if (@file_put_contents($tmp, json_encode($generations)) !== false) {
            @chmod($tmp, 0644);
            @rename($tmp, self::GENERATIONS_FILE);
        }
        return $id;
    }
}
