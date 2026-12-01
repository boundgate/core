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

namespace OPNsense\PolicyDiag\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicyDiag\ApiSupport;
use OPNsense\PolicyDiag\RuleLabels;
use OPNsense\PolicyDiag\Tracer;

/**
 * Debug Flow (read only).
 *
 *   POST trace                  flow[srcintf, source, destination, protocol, source_port, destination_port, icmptype]
 *                               the decision chain (see Tracer)
 *   POST live_start             live[hosts, ports, protocol, count, seconds]: follow real packets in the pf log
 *   GET  live_read/<id>?offset= new pf log lines, each with its rule (pf rule text, label, policy / Local-In / ...)
 *   POST live_stop/<id>
 */
class FlowController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['trace', 'liveRead'];

    public function traceAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $input = $this->request->getPost('flow');
        $tracer = new Tracer();
        [$packet, $errors] = $tracer->packet(is_array($input) ? $input : []);
        if (!empty($errors)) {
            $validations = [];
            foreach ($errors as $key => $msg) {
                $validations['flow.' . $key] = $msg;
            }
            return ['status' => 'failed', 'validations' => $validations];
        }
        return $tracer->trace($packet);
    }

    public function liveStartAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $in = $this->request->getPost('live');
        $in = is_array($in) ? array_map(fn($v) => is_string($v) ? trim($v) : '', $in) : [];
        $errors = [];
        $hosts = ApiSupport::hosts($in['hosts'] ?? '', 4);
        if ($hosts === null) {
            $errors['live.hosts'] = gettext('Enter up to 4 IP addresses or networks.');
        }
        $ports = ApiSupport::ports($in['ports'] ?? '', 4);
        if ($ports === null) {
            $errors['live.ports'] = gettext('Enter up to 4 ports or ranges.');
        }
        $proto = ApiSupport::protocol($in['protocol'] ?? '');
        if ($proto === null) {
            $errors['live.protocol'] = gettext('Unknown protocol.');
        }
        $count = ApiSupport::intIn($in['count'] ?? '', 1, 1000, 100);
        if ($count === null) {
            $errors['live.count'] = gettext('Enter between 1 and 1000 packets.');
        }
        $seconds = ApiSupport::intIn($in['seconds'] ?? '', 5, 300, 120);
        if ($seconds === null) {
            $errors['live.seconds'] = gettext('Enter between 5 and 300 seconds.');
        }
        if (!empty($errors)) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        return ApiSupport::run('probe.start', ['pflog', $hosts, $ports, $proto, $count, $seconds, '']);
    }

    public function liveReadAction($id = null)
    {
        if (!ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        $offset = ApiSupport::intIn($this->request->get('offset') ?? '', 0, 1048576, 0) ?? 0;
        $result = ApiSupport::run('probe.read', [$id, $offset]);
        if (($result['status'] ?? '') !== 'ok') {
            return $result;
        }
        $labels = new RuleLabels();
        $rows = [];
        $other = [];
        foreach (explode("\n", (string)($result['text'] ?? '')) as $line) {
            if (trim($line) === '') {
                continue;
            }
            $row = $labels->pflogLine($line);
            if ($row !== null) {
                $rows[] = $row;
            } elseif (!preg_match('/^(tcpdump: verbose|listening on)/', $line)) {
                $other[] = mb_substr($line, 0, 300);
            }
        }
        unset($result['text']);
        return $result + ['rows' => $rows, 'messages' => $other];
    }

    public function liveStopAction($id = null)
    {
        if (!$this->request->isPost() || !ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        return ApiSupport::run('probe.stop', [$id]);
    }
}
