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

namespace OPNsense\PolicyUpdates\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyUpdates\Diagnose;
use OPNsense\PolicyUpdates\Overview;
use OPNsense\PolicyUpdates\PolicyUpdates;
use OPNsense\PolicyUpdates\Registry;
use OPNsense\PolicyUpdates\Scheduler;
use OPNsense\PolicyUpdates\State;
use OPNsense\PolicyUpdates\Util;

/**
 * System > Updates: items, details, update now (queued, run by the background runner), progress,
 * automatic updates and interval per item.
 * @package OPNsense\PolicyUpdates
 */
class ItemsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['progress'];

    /**
     * @return array rows, summary, schedule
     */
    public function listAction()
    {
        /* the Security Updates list: firmware (Firmware tab) and ACME renewals (Certificates) are run, not listed */
        $rows = array_values(array_filter(Overview::rows(), function ($row) {
            $p = Registry::get((string)$row['id']);
            return $p === null || $p->listed();
        }));
        $scheduler = new Scheduler();
        return [
            'rows' => $rows,
            'summary' => Overview::summary($rows),
            'schedule' => $scheduler->general(),
            'categories' => Overview::categories(),
            'now' => time(),
            'proxy' => $this->proxyInfo(),
        ];
    }

    /**
     * stock OPNsense has no download proxy setting; a proxy in the configd environment applies to the downloads
     */
    private function proxyInfo(): array
    {
        foreach (glob('/usr/local/opnsense/service/conf/configd.conf.d/*') ?: [] as $file) {
            $contents = (string)@file_get_contents($file);
            if (preg_match('/^\s*(https?_proxy)\s*=\s*(\S+)/mi', $contents, $m)) {
                return ['configured' => true, 'value' => Util::url($m[2])];
            }
        }
        return ['configured' => false, 'value' => ''];
    }

    /**
     * @param string $id item id
     * @return array row, details (sub items), history
     */
    public function detailsAction($id = null)
    {
        $p = Registry::get((string)$id);
        if ($p === null) {
            return ['status' => 'error', 'message' => gettext('Unknown item.')];
        }
        $row = Overview::row($p, new Scheduler(), State::read());
        $details = [];
        if ($row['installed']) {
            try {
                $details = $p->details();
                foreach ($details['rows'] ?? [] as $i => $r) {
                    if (!empty($r['error'])) {
                        $d = Diagnose::explain((string)$r['error']);
                        if ($d) {
                            $details['rows'][$i]['error_details'] = $r['error'];
                            $details['rows'][$i]['error'] = $d['summary'];
                        }
                    }
                }
            } catch (\Throwable $e) {
                $details = ['error' => Util::redact($e->getMessage())];
            }
        }
        return [
            'status' => 'ok',
            'row' => $row,
            'details' => $details,
            'history' => State::read()['items'][$p->id()]['history'] ?? [],
        ];
    }

    /**
     * POST ids (comma separated, or "all"), source (optional sub item, e.g. one ISDB source)
     * @return array status, added (ids)
     */
    public function runAction()
    {
        if (!$this->request->isPost()) {
            throw new UserException(gettext('Use POST.'), gettext('Updates'));
        }
        $ids = (string)$this->request->getPost('ids');
        $trigger = 'manual';
        $all = Registry::all();
        if ($ids === 'all') {
            $trigger = 'all';
            $wanted = [];
            foreach ($all as $id => $p) {
                try {
                    if ($p->installed() && $p->enabled() && $p->inUpdateAll()) {
                        $wanted[] = $id;
                    }
                } catch (\Throwable $e) {
                    continue;
                }
            }
        } else {
            $wanted = array_values(array_filter(explode(',', $ids), fn($id) => isset($all[$id]) && $all[$id]->updatable()));
        }
        $args = [];
        $source = (string)$this->request->getPost('source');
        if ($source !== '' && count($wanted) === 1 && preg_match('/^[a-z0-9_]{1,40}$/', $source)) {
            $args[$wanted[0]] = ['source' => $source];
        }
        if (!$wanted) {
            return ['status' => 'error', 'message' => gettext('Nothing to update.')];
        }
        $added = State::enqueue($wanted, $trigger, $args);
        (new Backend())->configdRun('policy_updates worker', true);
        return ['status' => 'ok', 'added' => $added, 'queued' => $wanted];
    }

    /**
     * @return array running, current, queue, batch, per item last results (light, for polling)
     */
    public function progressAction()
    {
        State::recover();
        $state = State::read();
        $items = [];
        foreach ($state['items'] as $id => $item) {
            $items[$id] = [
                'last_attempt' => $item['last_attempt'] ?? null,
                'last_error' => $item['last_error'] ?? '',
                'last_message' => $item['last_message'] ?? '',
            ];
        }
        return [
            'running' => !empty($state['current']) || !empty($state['queue']),
            'current' => $state['current'],
            'queue' => array_map(fn($q) => $q[0], $state['queue']),
            'batch' => $state['batch'],
            'items' => $items,
            'now' => time(),
        ];
    }

    /**
     * Firmware tab: plain-language cause of a failed check / update (stock firmware logs), with the error lines
     * @return array status, diagnosis (null when nothing is recognised), log
     */
    public function firmwareAction()
    {
        $product = json_decode(trim((string)(new Backend())->configdRun('firmware product')), true) ?: [];
        $text = Diagnose::firmwareErrors((string)($product['product_mirror'] ?? ''));
        $d = $text !== '' ? Diagnose::explain($text) : [];
        return ['status' => 'ok', 'diagnosis' => $d ?: null, 'log' => Util::redact($text)];
    }

    /**
     * POST id, enabled (1|0): automatic updates of one item (module setting when the module has one)
     */
    public function autoAction()
    {
        if (!$this->request->isPost()) {
            throw new UserException(gettext('Use POST.'), gettext('Updates'));
        }
        $p = Registry::get((string)$this->request->getPost('id'));
        if ($p === null || $p->scheduling() !== 'scheduler') {
            return ['status' => 'error', 'message' => gettext('This item has no automatic updates setting here.')];
        }
        $on = (string)$this->request->getPost('enabled') === '1';
        Config::getInstance()->lock();
        try {
            if ($p->nativeAuto() !== null) {
                $p->setNativeAuto($on);
            } else {
                $mdl = new PolicyUpdates();
                $mdl->setItemSettings($p->id(), ['auto' => $on]);
                $mdl->serializeToConfig(false, true);
                Config::getInstance()->save();
            }
        } finally {
            Config::getInstance()->unlock();
        }
        return ['status' => 'ok'];
    }

    /**
     * POST id, interval (seconds, 0 = global schedule)
     */
    public function intervalAction()
    {
        if (!$this->request->isPost()) {
            throw new UserException(gettext('Use POST.'), gettext('Updates'));
        }
        $p = Registry::get((string)$this->request->getPost('id'));
        $seconds = (int)$this->request->getPost('interval');
        if ($p === null) {
            return ['status' => 'error', 'message' => gettext('Unknown item.')];
        }
        $choices = $p->nativeChoices();
        Config::getInstance()->lock();
        try {
            if ($choices) {
                if (!isset($choices[$seconds])) {
                    return ['status' => 'error', 'message' => gettext('This interval is not available for this item.')];
                }
                $p->setNativeInterval($seconds);
            } elseif ($p->scheduling() === 'scheduler') {
                $allowed = [0, 3600, 14400, 21600, 43200, 86400, 604800];
                if (!in_array($seconds, $allowed, true)) {
                    return ['status' => 'error', 'message' => gettext('This interval is not available for this item.')];
                }
                $mdl = new PolicyUpdates();
                $mdl->setItemSettings($p->id(), ['interval' => $seconds]);
                $mdl->serializeToConfig(false, true);
                Config::getInstance()->save();
            } else {
                return ['status' => 'error', 'message' => gettext('The interval of this item can not be changed.')];
            }
        } catch (\InvalidArgumentException $e) {
            return ['status' => 'error', 'message' => $e->getMessage()];
        } finally {
            Config::getInstance()->unlock();
        }
        return ['status' => 'ok'];
    }
}
