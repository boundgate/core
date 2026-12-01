#!/usr/local/bin/php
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

/*
 * Update runner of System > Updates (configd policy_updates worker | schedule).
 *   run.php worker     work through the queue (State), one item after the other, until it is empty
 *   run.php schedule   queue the items that are due (cron, see Scheduler) and work through the queue
 * Only one worker runs at a time (lock file); an item queued while a worker is busy is picked up by it.
 */

require_once('config.inc');
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\PolicyUpdates\Overview;
use OPNsense\PolicyUpdates\Registry;
use OPNsense\PolicyUpdates\Scheduler;
use OPNsense\PolicyUpdates\State;
use OPNsense\PolicyUpdates\Util;

openlog('policy_updates', LOG_ODELAY, LOG_LOCAL4);

function run_item(array $entry): void
{
    [$id, $trigger, $args] = $entry + [null, 'manual', []];
    $started = microtime(true);
    $provider = Registry::get((string)$id);
    if ($provider === null) {
        State::record((string)$id, $trigger, ['ok' => false, 'message' => 'unknown item'], $started);
        return;
    }
    try {
        if (!$provider->installed()) {
            $result = ['ok' => true, 'skipped' => true, 'message' => gettext('Not installed.')];
        } elseif (!$provider->updatable()) {
            $result = ['ok' => true, 'skipped' => true, 'message' => gettext('Nothing to update.')];
        } else {
            $result = null;
            $min = $provider->minManualInterval();
            if ($trigger !== 'scheduled' && $min > 0 && empty($args)) {
                /* rate limit of the source: the last check of the runner or of the module itself */
                $last = State::read()['items'][$id] ?? [];
                $status = $provider->status();
                $checked = max((int)($last['last_attempt'] ?? 0), (int)($status['last_check'] ?? 0));
                $healthy = empty($last['last_error']) && empty($status['error']);
                if ($checked > 0 && $healthy && time() - $checked < $min) {
                    $result = ['ok' => true, 'skipped' => true, 'throttled' => true, 'message' => sprintf(
                        gettext('Checked %d minutes ago: the source allows a new download after %s.'),
                        (int)((time() - $checked) / 60),
                        date('Y-m-d H:i', $checked + $min)
                    )];
                }
            }
            if ($result === null) {
                syslog(LOG_NOTICE, sprintf('updating %s (%s)', $id, $trigger));
                $result = $provider->update($trigger !== 'scheduled', is_array($args) ? $args : []);
            }
        }
    } catch (\Throwable $e) {
        $result = ['ok' => false, 'message' => $e->getMessage()];
    }
    $result['message'] = Util::redact((string)($result['message'] ?? ''));
    syslog(
        empty($result['ok']) ? LOG_ERR : LOG_NOTICE,
        sprintf('%s %s%s', $id, empty($result['ok']) ? 'failed' : (!empty($result['skipped']) ? 'skipped' : 'updated'),
            $result['message'] !== '' ? ': ' . $result['message'] : '')
    );
    State::record((string)$id, (string)$trigger, $result, $started);
}

function worker(): void
{
    if (!is_dir(State::DIR)) {
        @mkdir(State::DIR, 0750, true);
    }
    while (true) {
        $lock = fopen(State::WORKER_LOCK, 'c');
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            /* another worker is busy, it takes our queue entries */
            fclose($lock);
            return;
        }
        State::modify(function (array &$state) {
            $state['worker'] = ['pid' => getmypid(), 'started' => time()];
            /* an entry left behind by a killed worker */
            $state['current'] = null;
        });
        $done = 0;
        while (($entry = State::next()) !== null) {
            run_item($entry);
            $done++;
        }
        State::modify(function (array &$state) {
            $state['worker'] = null;
        });
        flock($lock, LOCK_UN);
        fclose($lock);
        if ($done > 0) {
            /* notification summary with the new results */
            Registry::all(true);
            Overview::rows();
        }
        /* an item queued between the last next() and the unlock: run it as well */
        if (empty(State::read()['queue'])) {
            return;
        }
    }
}

$cmd = $argv[1] ?? '';
switch ($cmd) {
    case 'worker':
        worker();
        break;
    case 'schedule':
        State::recover();
        $ids = (new Scheduler())->dueIds();
        if ($ids) {
            State::enqueue($ids, 'scheduled');
            worker();
        } else {
            Overview::rows();
        }
        break;
    default:
        echo "usage: run.php worker|schedule\n";
        exit(1);
}
