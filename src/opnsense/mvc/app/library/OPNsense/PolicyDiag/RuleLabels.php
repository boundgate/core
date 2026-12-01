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

namespace OPNsense\PolicyDiag;

use OPNsense\Policy\PolicyCompiler;

/**
 * pf rule labels and pf log rule references as the reference firewall names them: policy (name, #sequence),
 * Local-In policy / implicit Local-In rule, built-in protections, SD-WAN steering / policy routes (sub-anchors),
 * stock rules by their description.
 *
 *   describe(label)                  ['kind', 'text', 'uuid', 'link']
 *   pflogLine(line)                  one "tcpdump -n -e -tttt -i pflog0" line, parsed, with its rule
 */
class RuleLabels
{
    private $policies = null;
    private $localIn = null;
    private $stock = null;
    private $rules = [];

    private function policies(): array
    {
        if ($this->policies === null) {
            $this->policies = [];
            foreach ((new \OPNsense\Policy\Policy())->policies->policy->iterateItems() as $uuid => $node) {
                $this->policies[$uuid] = ['name' => (string)$node->name, 'sequence' => (string)$node->sequence,
                    'action' => (string)$node->action];
            }
        }
        return $this->policies;
    }

    private function localIn(): array
    {
        if ($this->localIn === null) {
            $this->localIn = [];
            try {
                foreach ((new \OPNsense\Policy\LocalIn())->policies->policy->iterateItems() as $uuid => $node) {
                    $this->localIn[$uuid] = (string)$node->name;
                }
            } catch (\Throwable $e) {
                $this->localIn = [];
            }
        }
        return $this->localIn;
    }

    /** stock rule descriptions by label (the "# description" comments of /tmp/rules.debug) */
    private function stock(): array
    {
        if ($this->stock === null) {
            $this->stock = [];
            $fh = @fopen('/tmp/rules.debug', 'r');
            while ($fh !== false && ($line = fgets($fh)) !== false) {
                if (preg_match('/label\s+"([^"]+)"\s*#\s*(.*)$/', $line, $m)) {
                    $this->stock[$m[1]] = trim($m[2]);
                }
            }
            if ($fh !== false) {
                fclose($fh);
            }
        }
        return $this->stock;
    }

    /**
     * @param string $label pf rule label
     * @return array ['kind' => policy|admit|localin|implicit|builtin|stock|other, 'text', 'uuid', 'link']
     */
    public function describe(string $label): array
    {
        $label = trim($label);
        if ($label === '') {
            return ['kind' => 'other', 'text' => '', 'uuid' => null, 'link' => null];
        }
        if ($label === PolicyCompiler::IMPLICIT_DENY_LABEL) {
            return ['kind' => 'implicit', 'text' => gettext('Implicit deny'), 'uuid' => 'implicit_deny',
                'link' => '/ui/policy/policy?highlight=implicit_deny'];
        }
        $admit = str_starts_with($label, 'admit:');
        $uuid = $admit ? substr($label, 6) : $label;
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $uuid)) {
            $p = $this->policies()[$uuid] ?? null;
            if ($p !== null) {
                return ['kind' => $admit ? 'admit' : 'policy', 'text' => sprintf('%s (#%s)', $p['name'], $p['sequence']),
                    'uuid' => $uuid, 'link' => '/ui/policy/policy?highlight=' . $uuid];
            }
            $l = $this->localIn()[$uuid] ?? null;
            if ($l !== null) {
                return ['kind' => 'localin', 'text' => sprintf(gettext('Local-In: %s'), $l), 'uuid' => $uuid,
                    'link' => '/ui/policy/local_in?highlight=' . $uuid];
            }
        }
        if (str_starts_with($label, 'ospolicy_local:')) {
            $parts = explode(':', $label);
            return ['kind' => 'localin', 'text' => sprintf(gettext('Local-In (implicit): %s'), implode(' ', array_slice($parts, 1))),
                'uuid' => null, 'link' => '/ui/policy/local_in'];
        }
        if (str_starts_with($label, 'ospolicy:')) {
            $parts = explode(':', $label);
            return ['kind' => 'builtin', 'text' => sprintf(gettext('Protection: %s'), implode(' ', array_slice($parts, 1))),
                'uuid' => null, 'link' => null];
        }
        $stock = $this->stock()[$label] ?? null;
        if ($stock !== null) {
            return ['kind' => 'stock', 'text' => sprintf(gettext('System rule: %s'), $stock), 'uuid' => null, 'link' => null];
        }
        return ['kind' => 'other', 'text' => $label, 'uuid' => null, 'link' => null];
    }

    /**
     * pf rule text of a ruleset position, anchors loaded on demand.
     * @param string $anchor '' for the main ruleset
     * @param int $number rule number
     * @return string|null rule text
     */
    public function rule(string $anchor, int $number): ?string
    {
        if (!isset($this->rules[$anchor])) {
            $this->rules[$anchor] = [];
            if ($anchor === '' || preg_match('/^[a-zA-Z0-9_]+(\/[a-zA-Z0-9_]+)*$/', $anchor)) {
                $output = [];
                exec(sprintf('/sbin/pfctl %s-vvsr 2>/dev/null', $anchor !== '' ? '-a ' . escapeshellarg($anchor) . ' ' : ''), $output);
                foreach ($output as $line) {
                    if (preg_match('/^@(\d+)\s+(.*)$/', $line, $m)) {
                        $this->rules[$anchor][(int)$m[1]] = $m[2];
                    }
                }
            }
        }
        return $this->rules[$anchor][$number] ?? null;
    }

    /**
     * @param string $line pf log line (tcpdump -n -e -tttt -i pflog0)
     * @return array|null parsed: time, rule, anchor, action, dir, device, packet, label, rule_text, describe()
     */
    public function pflogLine(string $line): ?array
    {
        if (!preg_match('/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) rule ([0-9]+)(?:\.([^ ]+?)\.([0-9]+))?\/\d+\(([^)]*)\): (\w+) (in|out) on (\S+): (.*)$/', $line, $m)) {
            return null;
        }
        $anchor = $m[3] ?? '';
        $number = $anchor !== '' ? (int)$m[4] : (int)$m[2];
        $text = $this->rule($anchor, $number);
        $label = '';
        if ($text !== null && preg_match('/label "([^"]+)"/', $text, $lm)) {
            $label = $lm[1];
        }
        $kind = 'rule';
        if (str_starts_with($anchor, 'ospolicy/sdw')) {
            $kind = 'sdwan';
        } elseif (str_starts_with($anchor, 'ospolicy/pbr')) {
            $kind = 'pbr';
        }
        return [
            'time' => $m[1],
            'anchor' => $anchor,
            'number' => $number,
            'reason' => $m[5],
            'action' => $m[6],
            'dir' => $m[7],
            'device' => $m[8],
            'packet' => mb_substr($m[9], 0, 400),
            'kind' => $kind,
            'label' => $label,
            'rule' => $text !== null ? mb_substr(preg_replace('/\s+\[.*$/', '', $text), 0, 400) : null,
            'by' => $this->describe($label),
        ];
    }
}
