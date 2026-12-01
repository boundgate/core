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

namespace OPNsense\PolicyShaper\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicyShaper\Monitor;

/**
 * Dashboard: Traffic Shaping Monitor (read only), see \OPNsense\PolicyShaper\Monitor.
 *
 *   GET usage           one row per shaper object (shared shaper, per-IP shaper, profile on an interface): configured
 *                       bandwidth, download (reverse) and upload (forward) rate / bytes / drops from the dummynet
 *                       counters of all its per direction objects (current and draining generations), sessions
 *                       (classified live sessions); the first call returns no rate
 *                       per-IP shapers also down_/up_top_kbps + _top_addr (busiest address, the limit applies per
 *                       address) and down_/up_active (addresses with traffic)
 *   GET sessions?key=<key> live sessions of one row (key "shaper:<uuid>", "perip:<uuid>", "profile:<uuid>:<if>"):
 *                       addresses, host name (resolver cache), ports, interfaces, rate and bytes per direction
 */
class MonitorController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['sessions'];

    public function usageAction()
    {
        return Monitor::usage();
    }

    public function sessionsAction($key = null)
    {
        $key = (string)($key ?? $this->request->get('key'));
        if (!preg_match('/^(shaper|perip):[0-9a-f-]{36}$|^profile:[0-9a-f-]{36}:[a-z0-9_]{1,32}$/', $key)) {
            return ['status' => 'error', 'rows' => []];
        }
        $rows = Monitor::sessionsOf($key);
        return ['status' => 'ok', 'rows' => $rows, 'total' => count($rows)];
    }
}
