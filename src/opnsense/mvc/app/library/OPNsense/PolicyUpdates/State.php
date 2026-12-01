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

namespace OPNsense\PolicyUpdates;

/**
 * Run state of the update runner (scripts/policy_updates/run.php), one JSON file guarded by a lock:
 *   queue    [[id, trigger, args], ...] waiting items (trigger manual | scheduled | all)
 *   current  {id, trigger, started} or null
 *   worker   {pid, started} of the running worker
 *   items    {id: {last_attempt, last_success, last_error, last_message, last_duration, last_trigger, history: [...]}}
 *   batch    {started, ids, done} of the last "Update all" / scheduled batch
 * @package OPNsense\PolicyUpdates
 */
class State
{
    public const DIR = '/var/db/ospolicy/updates';
    public const FILE = self::DIR . '/state.json';
    public const LOCK = self::DIR . '/.state.lock';
    public const WORKER_LOCK = self::DIR . '/.worker.lock';
    private const HISTORY = 12;

    /**
     * @return array current state (read only)
     */
    public static function read(): array
    {
        $data = json_decode((string)@file_get_contents(self::FILE), true);
        return self::normalize(is_array($data) ? $data : []);
    }

    private static function normalize(array $data): array
    {
        $data['queue'] = is_array($data['queue'] ?? null) ? $data['queue'] : [];
        $data['items'] = is_array($data['items'] ?? null) ? $data['items'] : [];
        $data['current'] = is_array($data['current'] ?? null) ? $data['current'] : null;
        $data['worker'] = is_array($data['worker'] ?? null) ? $data['worker'] : null;
        $data['batch'] = is_array($data['batch'] ?? null) ? $data['batch'] : null;
        return $data;
    }

    /**
     * read, change and write the state under an exclusive lock
     * @param callable $fn function (array &$state) => mixed
     * @return mixed result of $fn
     */
    public static function modify(callable $fn)
    {
        if (!is_dir(self::DIR)) {
            @mkdir(self::DIR, 0750, true);
        }
        $lock = fopen(self::LOCK, 'c');
        flock($lock, LOCK_EX);
        try {
            $state = self::read();
            $result = $fn($state);
            $tmp = self::FILE . '.tmp';
            file_put_contents($tmp, json_encode($state, JSON_UNESCAPED_SLASHES));
            chmod($tmp, 0640);
            rename($tmp, self::FILE);
            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * add items to the queue (an item that is queued or running already is not added twice)
     * @param array $ids item ids
     * @param string $trigger manual | scheduled | all
     * @param array $args provider arguments per id (e.g. one ISDB source)
     * @return array ids that were added
     */
    public static function enqueue(array $ids, string $trigger, array $args = []): array
    {
        return self::modify(function (array &$state) use ($ids, $trigger, $args) {
            $added = [];
            $busy = array_map(fn($q) => $q[0], $state['queue']);
            if (!empty($state['current']['id']) && self::workerAlive($state)) {
                $busy[] = $state['current']['id'];
            }
            foreach ($ids as $id) {
                if (in_array($id, $busy, true)) {
                    continue;
                }
                $state['queue'][] = [$id, $trigger, $args[$id] ?? []];
                $busy[] = $id;
                $added[] = $id;
            }
            if (count($added) > 1 || $trigger !== 'manual') {
                $state['batch'] = ['started' => time(), 'ids' => $added, 'trigger' => $trigger, 'done' => []];
            }
            return $added;
        });
    }

    /**
     * @param array $state state
     * @return bool a worker process holds the worker lock
     */
    public static function workerAlive(array $state = null): bool
    {
        $fh = @fopen(self::WORKER_LOCK, 'c');
        if ($fh === false) {
            return false;
        }
        $free = flock($fh, LOCK_EX | LOCK_NB);
        if ($free) {
            flock($fh, LOCK_UN);
        }
        fclose($fh);
        return !$free;
    }

    /**
     * take the next queued item and mark it as current
     * @return array|null [id, trigger, args]
     */
    public static function next(): ?array
    {
        return self::modify(function (array &$state) {
            $entry = array_shift($state['queue']);
            if ($entry === null) {
                $state['current'] = null;
                return null;
            }
            $state['current'] = ['id' => $entry[0], 'trigger' => $entry[1], 'started' => time()];
            return $entry;
        });
    }

    /**
     * record the result of one update
     * @param string $id item id
     * @param string $trigger manual | scheduled | all
     * @param array $result [ok => bool, skipped => bool, message => string]
     * @param float $started start time
     */
    public static function record(string $id, string $trigger, array $result, float $started): void
    {
        self::modify(function (array &$state) use ($id, $trigger, $result, $started) {
            $now = time();
            $item = $state['items'][$id] ?? [];
            $ok = !empty($result['ok']);
            $skipped = !empty($result['skipped']);
            $message = Util::redact((string)($result['message'] ?? ''));
            $throttled = !empty($result['throttled']);
            $item['last_message'] = $message;
            if ($throttled) {
                /* not run because of the rate limit of the source: no check happened */
            } elseif ($ok) {
                $item['last_attempt'] = $now;
                $item['last_trigger'] = $trigger;
                $item['last_duration'] = round(microtime(true) - $started, 1);
                if (!$skipped) {
                    $item['last_success'] = $now;
                }
                $item['last_error'] = '';
            } else {
                $item['last_attempt'] = $now;
                $item['last_trigger'] = $trigger;
                $item['last_duration'] = round(microtime(true) - $started, 1);
                $item['last_error'] = $message !== '' ? $message : 'update failed';
            }
            $history = $item['history'] ?? [];
            array_unshift($history, [
                'time' => $now, 'ok' => $ok, 'skipped' => $skipped, 'trigger' => $trigger,
                'duration' => round(microtime(true) - $started, 1), 'message' => $message,
            ]);
            $item['history'] = array_slice($history, 0, self::HISTORY);
            $state['items'][$id] = $item;
            if (is_array($state['batch']) && empty($state['batch']['finished']) &&
                in_array($id, $state['batch']['ids'] ?? [], true) && !in_array($id, $state['batch']['done'] ?? [], true)) {
                $state['batch']['done'][] = $id;
                if (count($state['batch']['done']) >= count($state['batch']['ids'])) {
                    $state['batch']['finished'] = $now;
                    if (($state['batch']['trigger'] ?? '') === 'all') {
                        $state['last_full'] = $now;
                    }
                }
            }
            if (($state['current']['id'] ?? null) === $id) {
                $state['current'] = null;
            }
        });
    }

    /**
     * a worker died while running an item (e.g. killed): put the record straight
     */
    public static function recover(): void
    {
        if (self::workerAlive()) {
            return;
        }
        self::modify(function (array &$state) {
            if (!empty($state['current']['id'])) {
                $id = $state['current']['id'];
                $item = $state['items'][$id] ?? [];
                $item['last_attempt'] = time();
                $item['last_error'] = 'the update was interrupted';
                $state['items'][$id] = $item;
                $state['current'] = null;
            }
        });
    }
}
