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
use OPNsense\PolicyDiag\Environment;

/**
 * Packet Capture: captures run as configd jobs (scripts/policy_diag/capture.py) with hard limits.
 *
 *   GET  interfaces             assigned interfaces [{value: key, label: "port1 (LAN)", device}], client / GUI port
 *   GET  list                   captures and limits
 *   POST start                  capture[interface, name, hosts, ports, protocol, family, vlan, nonip, count, seconds,
 *                               snaplen, exclude_self]
 *   POST stop/<id>, remove/<id>
 *   GET  read/<id>?offset=&limit=   decoded packets
 *   GET  download/<id>          the pcap file
 */
class CaptureController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['interfaces'];

    public function interfacesAction()
    {
        $env = new Environment();
        $rows = [];
        foreach ($env->devices as $ifkey => $device) {
            $rows[] = ['value' => $ifkey, 'label' => $env->label($ifkey), 'device' => $device];
        }
        $client = (string)$this->request->getClientAddress();
        $guiIf = $env->ingressOf($client);
        return ['status' => 'ok', 'interfaces' => $rows, 'client' => $client, 'gui_interface' => $guiIf];
    }

    public function listAction()
    {
        $result = ApiSupport::run('capture.list');
        if (($result['status'] ?? '') === 'ok') {
            $env = new Environment();
            foreach ($result['jobs'] as &$job) {
                $ifkey = $env->ifkeyOf((string)($job['device'] ?? ''));
                $job['interface'] = $ifkey;
                $job['interface_label'] = $ifkey !== null ? $env->label($ifkey) : ($job['device'] ?? '');
            }
        }
        return $result;
    }

    public function startAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $in = $this->request->getPost('capture');
        $in = is_array($in) ? array_map(fn($v) => is_string($v) ? trim($v) : '', $in) : [];
        $env = new Environment();
        $errors = [];
        $ifkey = $in['interface'] ?? '';
        if (!isset($env->devices[$ifkey])) {
            $errors['capture.interface'] = gettext('Select an interface.');
        }
        $hosts = ApiSupport::hosts($in['hosts'] ?? '');
        if ($hosts === null) {
            $errors['capture.hosts'] = gettext('Enter up to 8 IP addresses or networks.');
        }
        $ports = ApiSupport::ports($in['ports'] ?? '');
        if ($ports === null) {
            $errors['capture.ports'] = gettext('Enter up to 8 ports or ranges (e.g. 443, 8000-8080).');
        }
        $proto = ApiSupport::protocol($in['protocol'] ?? '');
        if ($proto === null) {
            $errors['capture.protocol'] = gettext('Unknown protocol.');
        }
        $family = in_array($in['family'] ?? 'any', ['any', 'ip', 'ip6'], true) ? ($in['family'] ?? 'any') : null;
        if ($family === null) {
            $errors['capture.family'] = gettext('Invalid IP version.');
        }
        $vlan = ($in['vlan'] ?? '') === '' ? '' : ApiSupport::intIn($in['vlan'], 1, 4094, 0);
        if ($vlan === null) {
            $errors['capture.vlan'] = gettext('Enter a VLAN ID between 1 and 4094.');
        }
        $count = ApiSupport::intIn($in['count'] ?? '', 1, 50000, 1000);
        if ($count === null) {
            $errors['capture.count'] = gettext('Enter between 1 and 50000 packets.');
        }
        $seconds = ApiSupport::intIn($in['seconds'] ?? '', 1, 600, 60);
        if ($seconds === null) {
            $errors['capture.seconds'] = gettext('Enter between 1 and 600 seconds.');
        }
        $snaplen = ApiSupport::intIn($in['snaplen'] ?? '', 64, 65535, 1600);
        if ($snaplen === null) {
            $errors['capture.snaplen'] = gettext('Enter between 64 and 65535 bytes.');
        }
        $name = mb_substr(preg_replace('/[^\w .:()-]/u', '', $in['name'] ?? ''), 0, 64);
        if (!empty($errors)) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        $exclude = '';
        if (!empty($in['exclude_self'])) {
            $client = (string)$this->request->getClientAddress();
            $port = (string)($_SERVER['SERVER_PORT'] ?? '');
            if (filter_var($client, FILTER_VALIDATE_IP) && ctype_digit($port)) {
                $exclude = $client . ',' . $port;
            }
        }
        $result = ApiSupport::run('capture.start', [
            $env->devices[$ifkey], $name !== '' ? $name : $env->label($ifkey), $hosts, $ports, $proto, $family,
            (string)$vlan, !empty($in['nonip']) ? '1' : '0', $count, $seconds, $snaplen, $exclude,
        ]);
        return self::message($result);
    }

    private static function message(array $result): array
    {
        $map = [
            'busy' => gettext('A capture is already running on this interface.'),
            'too_many_running' => gettext('The maximum number of running captures is reached.'),
            'too_many_kept' => gettext('The maximum number of stored captures is reached, delete a capture first.'),
            'low_disk' => gettext('Not enough free disk space for a capture.'),
        ];
        if (($result['status'] ?? '') === 'error' && isset($map[$result['message'] ?? ''])) {
            $result['message'] = $map[$result['message']];
        }
        return $result;
    }

    public function stopAction($id = null)
    {
        if (!$this->request->isPost() || !ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        return ApiSupport::run('capture.stop', [$id]);
    }

    public function removeAction($id = null)
    {
        if (!$this->request->isPost() || !ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        return ApiSupport::run('capture.remove', [$id]);
    }

    public function readAction($id = null)
    {
        if (!ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        $offset = ApiSupport::intIn($this->request->get('offset') ?? '', 0, 50000, 0) ?? 0;
        $limit = ApiSupport::intIn($this->request->get('limit') ?? '', 1, 500, 200) ?? 200;
        return ApiSupport::run('capture.read', [$id, $offset, $limit]);
    }

    public function downloadAction($id = null)
    {
        if (!ApiSupport::validJob($id)) {
            return ['status' => 'error', 'message' => gettext('Invalid request')];
        }
        $info = ApiSupport::run('capture.file', [$id]);
        $path = (string)($info['path'] ?? '');
        if (($info['status'] ?? '') !== 'ok' || !str_starts_with($path, '/tmp/ospolicy_diag/captures/') ||
            !preg_match('/^[a-z][0-9a-f]{12}\.pcap$/', basename($path)) || !is_file($path)) {
            return ['status' => 'error', 'message' => gettext('Capture not found.')];
        }
        $filename = preg_replace('/[^A-Za-z0-9_.-]/', '_', (string)($info['filename'] ?? 'capture.pcap'));
        $this->response->setContentType('application/vnd.tcpdump.pcap');
        $this->response->setRawHeader('Content-Disposition: attachment; filename="' . $filename . '"');
        $this->response->setRawHeader('Content-Length: ' . filesize($path));
        $this->response->setRawHeader('Cache-Control: no-store');
        $this->response->setContent(fopen($path, 'r'), true);
    }
}
