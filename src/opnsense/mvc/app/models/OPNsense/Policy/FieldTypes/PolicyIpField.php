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


namespace OPNsense\Policy\FieldTypes;

use OPNsense\Base\FieldTypes\TextField;
use OPNsense\Base\Validators\CallbackValidator;
use OPNsense\Policy\IpInput;

/**
 * Text field holding IP addresses / networks (one entry, or a list with IpSeparator): every entry typed as
 * "a.b.c.d m.m.m.m", "a.b.c.d/m.m.m.m", upper case or uncompressed IPv6 is stored in CIDR / canonical form
 * (OPNsense\Policy\IpInput), before the TextField checks (Mask, ValidationMessage) run on the stored form.
 * Entries that are no address (object names, hostnames, "any") pass through unchanged.
 *   <IpKind>network|cidr|prefix|address|host</IpKind>   see IpInput (default network)
 *   <IpSeparator>,</IpSeparator>               list separator; empty (default): one entry
 *   <IpTagged>Y</IpTagged>                     entries carry a trailing word ("10.0.0.0/8 query"), kept as is
 * @package OPNsense\Policy\FieldTypes
 */
class PolicyIpField extends TextField
{
    private $ipKind = 'network';

    private $ipSeparator = '';

    private $ipTagged = false;

    public function setIpKind($value)
    {
        $value = strtolower(trim((string)$value));
        $this->ipKind = in_array($value, ['network', 'cidr', 'prefix', 'address', 'host'], true) ? $value : 'network';
    }

    public function setIpSeparator($value)
    {
        $value = (string)$value;
        $this->ipSeparator = $value === '\n' ? "\n" : $value;
    }

    public function setIpTagged($value)
    {
        $this->ipTagged = strtoupper(trim((string)$value)) === 'Y';
    }

    /** @return array [address part, ' tag' or ''] */
    private function splitTag(string $item): array
    {
        if ($this->ipTagged && preg_match('/^(.*\S)(\s+[A-Za-z]+)$/s', trim($item), $m)) {
            return [$m[1], $m[2]];
        }
        return [$item, ''];
    }

    /** @return string[] entries of the value */
    private function items(string $value): array
    {
        return $this->ipSeparator === '' ? [$value] : explode($this->ipSeparator, $value);
    }

    public function setValue($value)
    {
        $value = (string)$value;
        if ($value !== '' && strpbrk($value, "0123456789") !== false) {
            $out = [];
            foreach ($this->items($value) as $item) {
                if ($this->ipSeparator !== '' && trim($item) === '') {
                    continue;
                }
                [$addr, $tag] = $this->splitTag($item);
                $norm = IpInput::normalize($addr, $this->ipKind);
                $out[] = ($this->ipSeparator !== '' || $norm !== $addr ? trim($norm) : $norm) . $tag;
            }
            $value = implode($this->ipSeparator, $out);
        }
        parent::setValue($value);
    }

    /** first message for an entry meant as an address but not acceptable here, null when none */
    private function ipError(string $data): ?string
    {
        foreach ($this->items($data) as $item) {
            $msg = IpInput::error($this->splitTag($item)[0], $this->ipKind);
            if ($msg !== null) {
                return $msg;
            }
        }
        return null;
    }

    public function getValidators()
    {
        $msg = $this->internalValue != null ? $this->ipError((string)$this->internalValue) : null;
        if ($msg === null) {
            return parent::getValidators();
        }
        /* only the clear message, not also the generic Mask one */
        return [new CallbackValidator(['callback' => function () use ($msg) {
            return [$msg];
        }])];
    }
}
