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

namespace OPNsense\PolicyNet;

use OPNsense\Core\Config;

/**
 * Estimated bandwidth of the interfaces (interface editor, InterfaceMeta bw_up / bw_down, kbit/s): the size of the
 * traffic shaping pipes, the utilisation shown by the dashboard and SD-WAN pages, the automatic SD-WAN weights.
 * "up" = sent by the interface (upstream on a WAN), "down" = received (downstream); 0 = not set.
 */
class Bandwidth
{
    /** utilisation levels of the displays (percent of the estimate) */
    const WARN_PCT = 80;
    const ALERT_PCT = 95;

    /**
     * @return array interface key => ['up' => kbit/s, 'down' => kbit/s], every interface with a meta entry
     */
    public static function estimates(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->OPNsense->PolicyNet->Interfaces->interface)) {
            return $result;
        }
        foreach ($cfg->OPNsense->PolicyNet->Interfaces->interface as $node) {
            $result[(string)$node->ifkey] = ['up' => max(0, (int)(string)$node->bw_up), 'down' => max(0, (int)(string)$node->bw_down)];
        }
        return $result;
    }

    /**
     * @param float|null $bps measured rate in bit/s
     * @param int $kbps estimate in kbit/s (0 = none)
     * @return float|null percent of the estimate (may exceed 100), null without estimate or measurement
     */
    public static function utilisation(?float $bps, int $kbps): ?float
    {
        if ($bps === null || $kbps <= 0) {
            return null;
        }
        return round($bps * 100 / ($kbps * 1000), 1);
    }
}
