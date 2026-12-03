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

namespace OPNsense\PolicyConfig\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyConfig\Backup;

/**
 * System > Configuration > Revisions (/ui/policy_config/revisions), the local configuration history (/conf/backup)
 *
 *   search             GET   {rows: [{uuid, id, time, time_iso, username, description, size, version, current}]}
 *   diff/<a>/<b>       GET   {lines: [...]} unified diff from revision a (older) to b; "current" = running
 *   download/<id>      GET   the revision file ("current": the running configuration)
 *   revert/<id>        POST  {reboot} => {result: reverted, reboot}
 *   delete             POST  {ids: [...]} => {result: deleted, count}
 *   settings           GET   {count, used}      set_settings  POST {count} (revisions kept)
 */
class RevisionsController extends ApiControllerBase
{
    /**
     * JSON answer without the framework's HTML escaping (GUI clients get every array through htmlspecialchars):
     * the page inserts every value as text, configuration contents must arrive unchanged
     */
    private function rawJson(array $data)
    {
        $this->response->setContentType('application/json', 'UTF-8');
        $this->response->setContent($data, true);
        return null;
    }

    public function searchAction()
    {
        $rows = [];
        foreach (Backup::revisions() as $row) {
            $row['uuid'] = $row['id'];
            $rows[] = $row;
        }
        return $this->rawJson(['rows' => $rows]);
    }

    public function diffAction($a = null, $b = null)
    {
        $old = Backup::revisionFile((string)$a);
        $new = Backup::revisionFile((string)$b);
        if ($old === null || $new === null) {
            return ['result' => 'failed', 'lines' => []];
        }
        return $this->rawJson(['result' => 'ok', 'lines' => Backup::diff($old, $new)]);
    }

    public function downloadAction($id = null)
    {
        $file = Backup::revisionFile((string)$id);
        if ($file === null) {
            $this->response->setStatusCode(404);
            return ['result' => 'failed'];
        }
        $xml = @simplexml_load_file($file, 'SimpleXMLElement', LIBXML_NOERROR | LIBXML_ERR_NONE);
        $host = $xml !== false && isset($xml->system->hostname) ? $xml->system->hostname . '.' . $xml->system->domain : 'firewall';
        $stamp = $xml !== false && isset($xml->revision->time) ? date('YmdHis', (int)$xml->revision->time) : date('YmdHis');
        $name = preg_replace('/[^A-Za-z0-9._-]/', '_', 'config-' . $host . '-' . $stamp . '.xml');
        $this->response->setContentType('application/octet-stream');
        $this->response->setRawHeader('Content-Disposition: attachment; filename="' . $name . '"');
        $this->response->setRawHeader('Content-Length: ' . filesize($file));
        $this->response->setRawHeader('Cache-Control: no-store');
        $this->response->setContent(file_get_contents($file));
    }

    public function revertAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $file = Backup::revisionFile((string)$id);
        if ($file === null || $id === 'current') {
            return ['result' => 'failed', 'message' => gettext('The revision does not exist (anymore).')];
        }
        if (!Backup::revert($file)) {
            return ['result' => 'failed', 'message' => gettext('The revision could not be restored.')];
        }
        $reboot = $this->request->getPost('reboot') === '1';
        Backup::restored($reboot);
        if ($reboot) {
            (new Backend())->configdRun('system reboot', true);
        }
        return ['result' => 'reverted', 'reboot' => $reboot];
    }

    public function deleteAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $ids = $this->request->getPost('ids');
        $current = array_column(array_filter(Backup::revisions(), fn($r) => $r['current']), 'id');
        $count = 0;
        foreach (is_array($ids) ? $ids : [] as $id) {
            if (!is_string($id) || $id === 'current' || in_array($id, $current, true)) {
                continue;   /* the running configuration's own revision stays */
            }
            $file = Backup::revisionFile($id);
            if ($file !== null && @unlink($file)) {
                $count++;
            }
        }
        return ['result' => 'deleted', 'count' => $count];
    }

    public function settingsAction()
    {
        $out = \OPNsense\Core\Shell::shell_safe('/usr/bin/du -hs %s', ['/conf/backup']);
        return ['count' => Config::getInstance()->backupCount(), 'used' => preg_split('/\s+/', (string)$out)[0] ?? ''];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $count = trim((string)$this->request->getPost('count'));
        if (!ctype_digit($count) || (int)$count < 1 || (int)$count > 10000) {
            return ['result' => 'failed', 'validations' => ['settings.count' => gettext('Enter a number from 1 to 10000.')]];
        }
        $cnf = Config::getInstance();
        $cnf->object()->system->backupcount = (string)(int)$count;
        $cnf->save();
        return ['result' => 'saved'];
    }
}
