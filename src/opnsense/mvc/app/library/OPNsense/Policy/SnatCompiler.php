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
 * Central SNAT table, as on the reference firewall: policies decide allow / deny on the original addresses, this table
 * decides the translation of what they accept (see PolicyCompiler).
 *
 * Each enabled rule n becomes a set of classification rules
 *   match out [log] on <dstif> <af> <proto/from/to/ports> received-on <srcif> tag snat_<n>
 * and a translation option ("nat-to ...", null for "No NAT") the ACCEPT policy rules attach to their
 * "tagged snat_<n>" variant. "%if%" in the translation is replaced by the outgoing interface device.
 * IP pool objects with per source translations (fixed port range, NPTv6) refine the tag:
 *   match out <af> from <internal source> tagged snat_<n> tag snat_<n>_<k>
 * right after the rule's own classification, the policy rules carry one "tagged snat_<n>_<k>" variant each.
 * An IP pool with an associated interface limits the rule to that outgoing interface (SD-WAN members: on the
 * other members the next matching rule applies).
 * NAT46 / NAT64 rules (af_translate) are not classified: pf translates the address family on the way in, so
 * the NAT46 / NAT64 policies take their source translation from afEntries() at compile time.
 */
class SnatCompiler
{
    /**
     * @param CentralSnat $mdl central SNAT model
     * @return array list of ['tag', 'family', 'srcintf' => keys, 'dstintf' => keys, 'nat' => text|null,
     *               'hosts' => [[tag, nat-to option]], 'match' => rules], in table order
     */
    public static function compile(CentralSnat $mdl): array
    {
        $result = [];
        $index = 0;
        foreach ($mdl->rules->rule->sortedBy(['sequence']) as $rule) {
            if (empty((string)$rule->enabled) || !empty((string)($rule->af_translate ?? ''))) {
                continue;
            }
            $index++;
            $uuid = $rule->getAttribute('uuid');
            $tag = PolicyCompiler::SNAT_TAG_PREFIX . $index;
            $family = (string)$rule->ipprotocol == 'inet6' ? 'inet6' : 'inet';
            $translation = self::translation($rule, $family);
            if ($translation === false) {
                syslog(LOG_WARNING, sprintf('firewall policy: central SNAT rule %s has no usable target, skipped', $uuid));
                continue;
            }
            $sources = self::addresses($rule->source->getValues());
            $destinations = self::addresses($rule->destination->getValues());
            if ($sources === null || $destinations === null) {
                syslog(LOG_WARNING, sprintf('firewall policy: central SNAT rule %s can not be matched, skipped', $uuid));
                continue;
            }
            $refs = array_filter(explode(',', (string)$rule->services));
            $specs = PolicyCompiler::specs($sources, false, $destinations, false, ServiceResolver::expand($refs), $family);

            $srcintfs = PolicyCompiler::expandInterfaces(array_values(array_filter(explode(',', (string)$rule->srcintf))));
            $dstintfs = PolicyCompiler::expandInterfaces(array_values(array_filter(explode(',', (string)$rule->dstintf))));
            if ($translation['interface'] !== '') {
                /* pool bound to one outgoing interface (e.g. the NPTv6 prefix of one SD-WAN member) */
                $dstintfs = array_values(array_intersect($dstintfs, [$translation['interface']]));
            }
            $log = !empty((string)$rule->log) ? 'log ' : '';
            $match = [];
            foreach ($dstintfs as $dstintf) {
                $dstdev = PolicyCompiler::pfAddress($dstintf);
                foreach ($srcintfs as $srcintf) {
                    $srcdev = PolicyCompiler::pfAddress($srcintf);
                    if ($dstdev === null || $srcdev === null || strpos($dstdev, ':network)') === false) {
                        continue;
                    }
                    /* IPsec dial-up tunnels: their admission tag instead of the receiving interface (PolicyCompiler::receivedOn()) */
                    $vpnTagged = PolicyCompiler::vpnTagged($srcintf);
                    foreach ($specs as $spec) {
                        $match[] = sprintf(
                            'match out %son %s %s %s %s tag %s label "%s"',
                            $log,
                            self::device($dstdev),
                            $family,
                            $spec['hosts'],
                            $vpnTagged !== '' ? 'received-on any' . $vpnTagged : 'received-on ' . self::device($srcdev),
                            $tag,
                            PolicyCompiler::label($uuid)
                        );
                    }
                }
            }
            $hosts = [];
            if (!empty($match)) {
                foreach ($translation['hosts'] as $k => [$host, $option]) {
                    $hostTag = $tag . '_' . ($k + 1);
                    $match[] = sprintf('match out %s%s from %s tagged %s tag %s label "%s"', $log, $family, $host, $tag, $hostTag, PolicyCompiler::label($uuid));
                    $hosts[] = [$hostTag, $option];
                }
            }
            $result[] = [
                'tag' => $tag,
                'family' => $family,
                'srcintf' => $srcintfs,
                'dstintf' => $dstintfs,
                'nat' => $translation['nat'],
                'hosts' => $hosts,
                'match' => $match,
            ];
        }
        return $result;
    }

    /**
     * NAT46 / NAT64 rules of the table (af_translate), in table order, for the NAT46 / NAT64 policies
     * (PolicyCompiler::afTranslations()).
     * @param CentralSnat $mdl central SNAT model
     * @return array list of ['uuid', 'family' => original family, 'srcintf', 'dstintf' => keys, 'source',
     *               'destination' => configured entries, 'from' => af-to source ("%if%": outgoing device)]
     */
    public static function afEntries(CentralSnat $mdl): array
    {
        $result = [];
        foreach ($mdl->rules->rule->sortedBy(['sequence']) as $rule) {
            if (empty((string)$rule->enabled) || empty((string)($rule->af_translate ?? ''))) {
                continue;
            }
            $uuid = $rule->getAttribute('uuid');
            $family = (string)$rule->ipprotocol == 'inet6' ? 'inet6' : 'inet';
            $target = $family === 'inet6' ? 'inet' : 'inet6';
            $from = self::afSource($rule, $target);
            if ($from === null) {
                syslog(LOG_WARNING, sprintf('firewall policy: central SNAT NAT46/NAT64 rule %s has no usable target, skipped', $uuid));
                continue;
            }
            $result[] = [
                'uuid' => $uuid,
                'family' => $family,
                'srcintf' => PolicyCompiler::expandInterfaces(array_values(array_filter(explode(',', (string)$rule->srcintf)))),
                'dstintf' => PolicyCompiler::expandInterfaces(array_values(array_filter(explode(',', (string)$rule->dstintf)))),
                'source' => $rule->source->getValues() ?: ['any'],
                'destination' => $rule->destination->getValues() ?: ['any'],
                'from' => $from,
            ];
        }
        return $result;
    }

    /**
     * @param object $rule rule node (af_translate)
     * @param string $target translated family
     * @return string|null af-to source ("%if%" for the outgoing interface address), null when unusable
     */
    private static function afSource($rule, string $target): ?string
    {
        $value = (string)$rule->target;
        switch ((string)$rule->mode) {
            case 'ip':
                return NatObjects::family($value) === $target ? $value : null;
            case 'pool':
                $prefix = NatObjects::parsePrefix($value);
                return $prefix !== null && $prefix[2] === $target ? $prefix[0] . '/' . $prefix[1] : null;
            case 'ippool':
                $pool = NatObjects::pools()[(string)$rule->ippool] ?? null;
                return $pool !== null && $pool['family'] === $target ? NatObjects::afPoolSource($pool) : null;
            case 'none':
                return null;
            default:
                return '(%if%:0)';
        }
    }

    /**
     * @param string $network "(vtnet0:network)"
     * @return string device
     */
    private static function device(string $network): string
    {
        return substr($network, 1, strpos($network, ':') - 1);
    }

    /**
     * @param array $entries configured entries
     * @return array|null pf addresses, null when one does not resolve
     */
    private static function addresses(array $entries): ?array
    {
        $result = [];
        foreach ($entries ?: ['any'] as $entry) {
            $address = PolicyCompiler::pfAddress($entry);
            if ($address === null) {
                return null;
            }
            $result[] = $address;
        }
        return $result;
    }

    /**
     * @param object $rule rule node
     * @param string $family rule family
     * @return array|false ['nat' => nat-to option|null (no translation), 'hosts' => [[source, option]],
     *                     'interface' => associated interface of the pool or ""], false when the target is unusable
     */
    private static function translation($rule, string $family)
    {
        $mode = (string)$rule->mode;
        $target = (string)$rule->target;
        $static = !empty((string)$rule->static_port) ? ' static-port' : ' port 1024:65535';
        $plain = fn($nat) => ['nat' => $nat, 'hosts' => [], 'interface' => ''];
        switch ($mode) {
            case 'none':
                return $plain(null);
            case 'ip':
                return Util::isIpAddress($target) ? $plain("nat-to {$target}{$static}") : false;
            case 'pool':
                $address = PolicyCompiler::pfAddress($target);
                if ($address === null || $address == 'any' || strpos($address, '(') === 0) {
                    return false;
                }
                $poolopts = (string)$rule->poolopts;
                if ($poolopts == 'bitmask') {
                    /* prefix translation keeping the host bits (NPTv6 style), never with port translation */
                    return Util::isSubnet($address) ? $plain("nat-to {$address} bitmask static-port") : false;
                }
                $poolopts = $poolopts == 'source-hash' ? 'source-hash' : 'round-robin';
                return $plain("nat-to {$address}{$static} {$poolopts}");
            case 'ippool':
                $pool = NatObjects::pools()[(string)$rule->ippool] ?? null;
                if ($pool === null || $pool['family'] !== $family) {
                    return false;
                }
                $entry = NatObjects::poolNat($pool, $static);
                if ($entry === null) {
                    return false;
                }
                return ['nat' => $entry['nat'], 'hosts' => $entry['hosts'] ?? [], 'interface' => (string)($pool['interface'] ?? '')];
            default:
                return $plain("nat-to (%if%:0){$static}");
        }
    }
}
