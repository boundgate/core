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

namespace OPNsense\PolicyShaper;

use OPNsense\Core\Backend;
use OPNsense\PolicyDiag\DiagMatcher;
use OPNsense\PolicyDiag\Tracer;

/**
 * Traffic shaping policy tester (read only): which firewall policy and SD-WAN member a session takes (Tracer) and,
 * per direction, which traffic shaping policy, shaper / per-IP shaper / class, dummynet objects and DSCP apply.
 * Also the "Traffic shaping" step of the debug flow trace (traceStep()).
 */
class ShapingTester
{
    /**
     * @return array reason code => text
     */
    private static function reasons(): array
    {
        return [
            'disabled' => gettext('disabled'),
            'schedule' => gettext('outside its schedule'),
            'srcintf' => gettext('incoming interface differs'),
            'dstintf' => gettext('outgoing interface differs'),
            'source' => gettext('source does not match'),
            'destination' => gettext('destination does not match'),
            'internet_service' => gettext('destination is not an address of the internet service (or its port differs)'),
            'isdb_nodata' => gettext('the internet service has no addresses yet'),
            'service' => gettext('service does not match'),
            'unresolved' => gettext('an address can not be resolved (the policy is not compiled)'),
            'proxy_source' => gettext('source / incoming interface condition: not checked for the proxy\'s connections'),
        ];
    }

    /**
     * @param array $input source, destination, protocol, destination_port, srcintf, dstintf (optional override),
     *                     mode (auto | flow | proxy)
     * @return array result, or ['status' => 'failed', 'validations' => ..]
     */
    public static function run(array $input): array
    {
        $tracer = new Tracer();
        [$p, $errors] = $tracer->packet($input);
        if ($p === null) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        $env = $tracer->environment();
        $trace = $tracer->trace($p);
        $verdict = $trace['verdict'] ?? [];
        $p = $trace['packet'] ?? $p;
        $result = [
            'status' => 'ok',
            'packet' => $p,
            'firewall' => [
                'action' => $verdict['action'] ?? 'unknown',
                'text' => $verdict['text'] ?? '',
                'policy' => $verdict['policy'] ?? null,
                'steps' => array_values(array_filter($trace['steps'] ?? [], fn($s) => in_array($s['id'], ['ingress', 'dnat', 'pbr', 'route', 'policy', 'sdwan', 'inspection'], true))),
            ],
            'isdb' => self::internetServices($p['destination']),
            'caveats' => [],
        ];
        if (($verdict['action'] ?? '') !== 'accept') {
            $result['caveats'][] = gettext('The firewall does not allow this session: nothing is shaped.');
            return $result;
        }
        $outif = (string)($verdict['outif'] ?? '');
        $override = (string)($input['dstintf'] ?? '');
        if ($override !== '' && isset($env->devices[$override])) {
            if ($override !== $outif) {
                $result['caveats'][] = sprintf(gettext('Outgoing interface set to %s, the route lookup chose %s.'), $env->label($override), $env->label($outif));
            }
            $outif = $override;
        }
        $result['outif'] = $outif;
        $result['outif_label'] = $env->label($outif);
        $result['srcintf_label'] = $p['srcintf'] !== '' ? $env->label($p['srcintf']) : '';

        $policy = (new \OPNsense\Policy\Policy())->getNodeByReference('policies.policy.' . $verdict['policy']);
        $evaluated = self::evaluate($tracer->matcher(), $p, $outif, $policy, (string)($input['mode'] ?? 'auto'));
        $caveats = $result['caveats'];
        $result = array_merge($result, $evaluated);
        $result['caveats'] = array_merge($caveats, $evaluated['caveats']);
        return $result;
    }

    /**
     * Shaping of a session the firewall policy accepts.
     * @param object $policy firewall policy node
     * @param string $mode auto | flow | proxy
     * @return array ['mode', 'ips', 'forward', 'reverse', 'caveats']
     */
    public static function evaluate(DiagMatcher $matcher, array $p, string $outif, $policy, string $mode = 'auto'): array
    {
        $web = $p['protonum'] === 6 && in_array($p['destination_port'], [80, 443], true);
        $proxyPolicy = $policy !== null && (string)$policy->inspection_mode === 'proxy';
        $proxy = $mode === 'proxy' || ($mode === 'auto' && $proxyPolicy && $web);
        $uuid = $policy !== null ? $policy->getAttribute('uuid') : '';
        $ips = isset(Monitor::divertedLabels()['admit:' . $uuid]);
        $fwDst = $policy !== null ? array_values(array_filter($matcher->expand(array_filter(explode(',', (string)$policy->dstintf))), 'strlen')) : [$outif];
        $p['dstintf'] = $outif;
        $shaping = (new ShapingMatcher($matcher))->evaluate($p, $fwDst, $proxy);
        $sample = Monitor::sample();
        $reasons = self::reasons();
        $caveats = [];
        foreach (['forward', 'reverse'] as $dir) {
            $d = &$shaping[$dir];
            foreach ($d['checks'] as &$check) {
                $check['reason_text'] = $check['result'] === 'match' ? '' : ($reasons[$check['reason']] ?? $check['reason']);
            }
            unset($check);
            if ($d['slot'] !== null) {
                $slot = &$d['slot'];
                $slot['rate_kbps'] = $slot['kind'] === 'class'
                    ? ($sample['queue'][(int)$slot['queue']]['kbps'] ?? null)
                    : ($sample['sched'][(int)$slot['pipe']]['kbps'] ?? null);
                if ($slot['queue'] === null) {
                    $caveats[] = gettext('The shaping objects of this result are not loaded yet (apply the configuration).');
                }
                unset($slot);
            }
            unset($d);
        }
        if ($proxy) {
            $caveats[] = gettext('Web traffic through the proxy: the client\'s connection to the proxy is not shaped, the proxy\'s own connection is (one policy for both directions, matched by destination, outgoing interface and service; source and incoming interface conditions can not be checked there).');
        } elseif ($proxyPolicy && !$web) {
            $caveats[] = gettext('Proxy-based policy: only HTTP / HTTPS go through the proxy, this session is shaped flow-based.');
        }
        if ($ips && !$proxy) {
            $caveats[] = gettext('IPS inspected: the download is queued on the incoming interface side after the inspection (the outgoing interface only passes it on), the upload on the outgoing interface.');
        }
        foreach (['forward' => gettext('upload'), 'reverse' => gettext('download')] as $dir => $label) {
            $slot = $shaping[$dir]['slot'];
            if ($slot === null && $shaping[$dir]['match'] === null) {
                $caveats[] = sprintf(gettext('The %s is not shaped: no traffic shaping policy matches and the interface has no shaping profile.'), $label);
            } elseif ($slot === null) {
                $caveats[] = sprintf(gettext('The %s is not shaped: the matching policy has no shaper or class for this direction.'), $label);
            } elseif ($slot['kind'] === 'perip' && $dir === 'forward') {
                $caveats[] = gettext('Per-IP shaper, upload: behind source NAT all clients share the bucket of the translated address.');
            } elseif ($slot['kind'] === 'shaper') {
                $caveats[] = sprintf(gettext('Shared shaper %s: one bandwidth per direction for all sessions it applies to; guaranteed bandwidth and priority are not enforced outside a profile.'), $slot['name']);
            } elseif ($slot['kind'] === 'class' && $slot['default_class']) {
                $caveats[] = sprintf(gettext('%s: default class of the profile.'), $label);
            }
        }
        if (!$proxy) {
            $caveats[] = gettext('Download: the outgoing interface of the session is not known when its download is classified, the shaping policy\'s outgoing interfaces are compared with the firewall policy\'s.');
        }
        return ['mode' => $proxy ? 'proxy' : 'flow', 'ips' => $ips, 'forward' => $shaping['forward'], 'reverse' => $shaping['reverse'],
            'caveats' => array_values(array_unique($caveats))];
    }

    /**
     * @param string $address destination
     * @return array internet service names whose address sets contain the address
     */
    public static function internetServices(string $address): array
    {
        if (!class_exists('\OPNsense\PolicyIsdb\Resolver')) {
            return [];
        }
        $data = json_decode((string)(new Backend())->configdpRun('policy_isdb lookup', [$address]), true);
        $result = [];
        foreach ((is_array($data) ? ($data['services'] ?? []) : []) as $svc) {
            if (!empty($svc['name'])) {
                $result[] = (string)$svc['name'];
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * Debug flow trace step "Traffic shaping" (Tracer::trace(), after the inspection step).
     * @return array|null [status, title, lines, extra]
     */
    public static function traceStep(DiagMatcher $matcher, array $p, string $outif, $policy, bool $proxyPolicy): ?array
    {
        try {
            $r = self::evaluate($matcher, $p, $outif, $policy, 'auto');
        } catch (\Throwable $e) {
            return null;
        }
        $lines = [];
        $shaped = false;
        foreach (['forward' => gettext('Upload (forward)'), 'reverse' => gettext('Download (reverse)')] as $dir => $label) {
            $d = $r[$dir];
            $slot = $d['slot'];
            $what = $slot === null ? gettext('not shaped') : self::slotText($slot);
            $shaped = $shaped || $slot !== null;
            $lines[] = sprintf('%s: %s%s%s', $label, $d['match'] !== null ? sprintf(gettext('policy %s (#%s)'), $d['name'], $d['sequence']) . ' → ' : '',
                $what, $d['dscp'] !== null ? ', DSCP ' . $d['dscp'] : '');
        }
        $checks = [];
        foreach ($r['forward']['checks'] as $c) {
            $checks[] = ['name' => sprintf('%s (#%s)', $c['name'], $c['sequence']), 'uuid' => $c['uuid'], 'result' => $c['result'],
                'reason' => $c['reason_text'] ?? '', 'notes' => []];
        }
        return [$shaped ? 'ok' : 'skip', $shaped ? gettext('Traffic shaping') : gettext('Traffic shaping: not shaped'),
            array_merge($lines, $r['mode'] === 'proxy' ? [gettext('The proxy\'s connection is shaped.')] : []),
            ['checks' => $checks, 'link' => '/ui/policy_shaper']];
    }

    /**
     * @param array $slot ShapingMatcher slot
     * @return string "shared shaper 100mb (100 Mbit/s)" ...
     */
    public static function slotText(array $slot): string
    {
        $bw = $slot['kbps'] >= 1000 ? round($slot['kbps'] / 1000, 1) . ' Mbit/s' : $slot['kbps'] . ' kbit/s';
        switch ($slot['kind']) {
            case 'shaper':
                return sprintf(gettext('shared shaper %s (%s)'), $slot['name'], $bw);
            case 'perip':
                return sprintf(gettext('per-IP shaper %s (%s per address)'), $slot['name'], $bw);
            default:
                return sprintf(gettext('class %d %s of profile %s on %s (%s)'), $slot['class_id'], $slot['class_name'], $slot['name'], $slot['ifkey'], $bw);
        }
    }
}
