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

use OPNsense\Base\FieldTypes\NetworkAliasField;
use OPNsense\Base\Validators\CallbackValidator;
use OPNsense\Firewall\Util;
use OPNsense\Policy\IpInput;

/**
 * Address list field (sources/destinations): like the stock NetworkAliasField, but with
 * Multiple=Y every literal IPv4/IPv6 host or subnet in the list is accepted on its own.
 * The stock field only recognises a single literal value, so "192.0.2.178,2001:db8::178"
 * was rejected as one invalid entry.
 * Literal entries are stored normalised (OPNsense\Policy\IpInput, kind network): "10.0.0.0 255.0.0.0" and
 * "10.0.0.0/255.0.0.0" become 10.0.0.0/8, host bits of a network are cleared, IPv6 is compressed lower case.
 * @package OPNsense\Policy\FieldTypes
 */
class PolicyNetworkField extends NetworkAliasField
{
    public function setValue($value)
    {
        $value = (string)$value;
        if ($value !== '' && strpbrk($value, "0123456789") !== false) {
            $value = IpInput::normalizeList($value, ',', 'network');
        }
        parent::setValue($value);
    }

    public function getValidators()
    {
        foreach (explode(',', (string)$this) as $item) {
            $msg = IpInput::error($item, 'network');
            if ($msg !== null) {
                return [new CallbackValidator(['callback' => function () use ($msg) {
                    return [$msg];
                }])];
            }
        }
        foreach (explode(',', (string)$this) as $item) {
            $item = trim($item);
            if ($item !== '' && (Util::isIpAddress($item) || Util::isSubnet($item))) {
                $this->internalOptionList[$item] = $item;
            }
        }
        return parent::getValidators();
    }
}
