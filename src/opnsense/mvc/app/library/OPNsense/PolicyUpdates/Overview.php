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
 * Rows of System > Updates: provider status merged with the runner state and the schedule, health state per
 * item, summary tiles, and the small summary file read by the notification (System\Status\PolicyUpdatesStatus).
 * @package OPNsense\PolicyUpdates
 */
class Overview
{
    public const SUMMARY = State::DIR . '/summary.json';

    public static function categories(): array
    {
        return [
            Provider::SECURITY => gettext('Security services'),
            Provider::NETWORK => gettext('Network data'),
            Provider::OBJECTS => gettext('Objects'),
            Provider::SYSTEM => gettext('System'),
        ];
    }

    /**
     * @param Provider $p provider
     * @param Scheduler $scheduler scheduler
     * @param array $state runner state
     * @return array row for the list
     */
    public static function row(Provider $p, Scheduler $scheduler, array $state): array
    {
        $id = $p->id();
        $cats = self::categories();
        $run = $state['items'][$id] ?? [];
        $activity = '';
        if (($state['current']['id'] ?? null) === $id) {
            $activity = 'running';
        } elseif (in_array($id, array_map(fn($q) => $q[0], $state['queue']), true)) {
            $activity = 'queued';
        }
        $row = [
            'uuid' => $id,
            'id' => $id,
            'name' => $p->name(),
            'category' => $p->category(),
            'category_label' => $cats[$p->category()] ?? $p->category(),
            'description' => '',
            'installed' => false,
            'enabled' => false,
            'updatable' => false,
            'state' => 'not_installed',
            'activity' => $activity,
            'source' => [],
            'version' => '',
            'content_date' => null,
            'entries' => null,
            'size' => null,
            'last_check' => null,
            'last_success' => null,
            'next' => null,
            'error' => '',
            'error_details' => '',
            'diagnosis' => null,
            'warning' => '',
            'note' => '',
            'extra' => [],
            'schedule' => ['kind' => $p->scheduling(), 'label' => '', 'auto' => null, 'auto_editable' => false,
                'interval' => null, 'interval_source' => '', 'choices' => []],
            'link' => '',
            'link_label' => '',
            'run' => [
                'last_attempt' => $run['last_attempt'] ?? null,
                'last_success' => $run['last_success'] ?? null,
                'last_error' => $run['last_error'] ?? '',
                'last_message' => $run['last_message'] ?? '',
                'last_trigger' => $run['last_trigger'] ?? '',
                'last_duration' => $run['last_duration'] ?? null,
                'started' => $activity === 'running' ? ($state['current']['started'] ?? null) : null,
            ],
        ];
        try {
            $row['description'] = $p->description();
            $row['link'] = $p->link();
            $row['link_label'] = $p->linkLabel();
            $row['installed'] = $p->installed();
            if (!$row['installed']) {
                $row['note'] = $p->installHint();
                $row['source'] = $p->source();
                return $row;
            }
            $row['source'] = $p->source();
            $row['enabled'] = $p->enabled();
            $row['updatable'] = $p->updatable();
            $st = $p->status();
            foreach (['version', 'content_date', 'entries', 'size', 'last_check', 'last_success', 'error', 'warning', 'note', 'extra', 'expires'] as $key) {
                if (array_key_exists($key, $st)) {
                    $row[$key] = $st[$key];
                }
            }
            /* runner results: attempts and successes count as checks of the item */
            if (!empty($run['last_attempt'])) {
                $row['last_check'] = max((int)$row['last_check'], (int)$run['last_attempt']);
            }
            if (!empty($run['last_success'])) {
                $row['last_success'] = max((int)$row['last_success'], (int)$run['last_success']);
            }
            /* the runner's error of the latest attempt has the details (e.g. the download cause) */
            if (!empty($run['last_error']) && (int)$run['last_attempt'] >= (int)$row['last_success'] &&
                ($row['error'] !== '' || (int)$run['last_attempt'] >= (int)($st['last_check'] ?? 0) - 5)) {
                $row['error'] = $run['last_error'];
            }
            $row['error'] = Util::redact((string)$row['error']);
            $row['schedule'] = self::schedule($p, $scheduler, $row);
            $row['next'] = $row['schedule']['next'];
            $row['state'] = self::health($p, $row);
            if (!$row['enabled'] && $row['note'] === '') {
                $row['note'] = $p->disabledReason();
            }
        } catch (\Throwable $e) {
            $row['state'] = 'failed';
            $row['error'] = Util::redact($e->getMessage());
        }
        /* plain-language cause of a failed download, the original text stays in error_details */
        return Diagnose::row($row);
    }

    private static function schedule(Provider $p, Scheduler $scheduler, array $row): array
    {
        $kind = $p->scheduling();
        $result = ['kind' => $kind, 'label' => '', 'auto' => null, 'auto_editable' => false, 'interval' => null,
            'interval_source' => '', 'choices' => [], 'next' => null];
        if ($kind === 'scheduler') {
            $plan = $scheduler->plan($p);
            $result['auto'] = $plan['auto'];
            $result['auto_editable'] = true;
            $result['interval'] = $plan['interval'];
            $result['interval_source'] = $plan['source'];
            $native = $p->nativeChoices();
            $result['choices'] = $native ?: [
                3600 => gettext('Every hour'), 14400 => gettext('Every 4 hours'), 21600 => gettext('Every 6 hours'),
                43200 => gettext('Every 12 hours'), 86400 => gettext('Daily'), 604800 => gettext('Weekly'),
            ];
            $result['global_allowed'] = $native === [];
            $result['label'] = !$scheduler->general()['enabled'] ? gettext('Scheduled updates are off')
                : (!$plan['auto'] ? gettext('Manual only') : self::intervalLabel($plan['interval']) .
                    ($plan['source'] === 'global' ? ' (' . gettext('global schedule') . ')' : ''));
            if ($row['enabled']) {
                $result['next'] = $scheduler->next($p, $row['last_check'] ?: null);
            }
        } elseif ($kind === 'stock') {
            $result['label'] = $p->stockSchedule();
            $result['interval'] = $p->nativeInterval();
            $result['interval_source'] = 'module';
            $result['choices'] = $p->nativeChoices();
            $result['auto'] = true;
            $result['next'] = $row['enabled'] ? $p->stockNext() : null;
        } elseif ($kind === 'manual') {
            $result['label'] = gettext('On request');
        } else {
            $result['label'] = gettext('Information only');
        }
        return $result;
    }

    public static function intervalLabel(int $seconds): string
    {
        $map = [3600 => gettext('Every hour'), 14400 => gettext('Every 4 hours'), 21600 => gettext('Every 6 hours'),
            43200 => gettext('Every 12 hours'), 86400 => gettext('Daily'), 604800 => gettext('Weekly'),
            2592000 => gettext('Monthly')];
        if (isset($map[$seconds])) {
            return $map[$seconds];
        }
        /* the largest whole unit: minutes below an hour, hours below a day (never fractions of a day) */
        if ($seconds > 0 && $seconds % 86400 === 0) {
            return sprintf(gettext('Every %d days'), $seconds / 86400);
        }
        if ($seconds >= 3600 && $seconds % 3600 === 0) {
            return sprintf(gettext('Every %d hours'), $seconds / 3600);
        }
        if ($seconds >= 172800) {
            return sprintf(gettext('Every %d days'), (int)round($seconds / 86400));
        }
        if ($seconds >= 5400) {
            return sprintf(gettext('Every %d hours'), (int)round($seconds / 3600));
        }
        return sprintf(gettext('Every %d minutes'), max(1, (int)round($seconds / 60)));
    }

    /** ok | outdated | failed | disabled | warning | info */
    private static function health(Provider $p, array $row): string
    {
        if (!$row['enabled']) {
            return 'disabled';
        }
        /* certificates are not downloaded: they are valid, expiring or expired (renewed elsewhere) */
        if (!$p->updatable() && !empty($row['expires'])) {
            if ($row['error'] !== '') {
                return 'expired';
            }
            return $row['warning'] !== '' ? 'expiring' : 'valid';
        }
        if ($row['error'] !== '') {
            return 'failed';
        }
        if ($row['warning'] !== '') {
            return 'warning';
        }
        $age = $p->maxAge();
        $ref = $row['last_success'] ?: $row['content_date'];
        if ($age > 0 && $ref && time() - (int)$ref > $age) {
            return 'outdated';
        }
        if ($age > 0 && !$ref && $p->updatable()) {
            return 'outdated';
        }
        return $p->scheduling() === 'none' && empty($row['expires']) ? 'info' : 'ok';
    }

    /**
     * @param bool $fresh rebuild the provider list
     * @return array rows in display order
     */
    public static function rows(bool $fresh = false): array
    {
        $scheduler = new Scheduler();
        $state = State::read();
        $rows = [];
        foreach (Registry::all($fresh) as $p) {
            $rows[] = self::row($p, $scheduler, $state);
        }
        self::writeSummary($rows, $scheduler);
        return $rows;
    }

    /**
     * @param array $rows rows
     * @return array tiles: security, data, problems, last full update, next update
     */
    public static function summary(array $rows): array
    {
        $state = State::read();
        $count = function (array $cats) use ($rows) {
            $in = array_filter($rows, fn($r) => in_array($r['category'], $cats, true) && $r['installed'] && $r['enabled'] && $r['updatable']);
            $ok = array_filter($in, fn($r) => $r['state'] === 'ok');
            return ['ok' => count($ok), 'total' => count($in)];
        };
        /* next run of the update scheduler (stock jobs such as the FQDN resolution run every few minutes) */
        $next = array_filter(array_map(fn($r) => ($r['schedule']['kind'] ?? '') === 'scheduler' ? $r['next'] : null, $rows));
        $problems = array_values(array_filter($rows, fn($r) => in_array($r['state'], ['failed', 'outdated', 'warning', 'expiring', 'expired'], true)));
        $full = isset($state['last_full']) ? (int)$state['last_full'] : null;
        return [
            'security' => $count([Provider::SECURITY]),
            'data' => $count([Provider::NETWORK, Provider::OBJECTS]),
            'problems' => count($problems),
            'failed' => count(array_filter($problems, fn($r) => $r['state'] === 'failed')),
            'last_full' => $full,
            'next' => $next ? min($next) : null,
            'batch' => $state['batch'],
            'running' => !empty($state['current']) || !empty($state['queue']),
        ];
    }

    /** the notification reads this file only (it runs on every page) */
    public static function writeSummary(array $rows, Scheduler $scheduler): void
    {
        $data = [
            'time' => time(),
            'notify' => $scheduler->general()['notify'],
            'failed' => array_values(array_map(fn($r) => $r['name'], array_filter($rows, fn($r) => $r['state'] === 'failed'))),
            'outdated' => array_values(array_map(fn($r) => $r['name'], array_filter($rows, fn($r) => $r['state'] === 'outdated'))),
        ];
        if (!is_dir(State::DIR)) {
            @mkdir(State::DIR, 0750, true);
        }
        $old = Util::json(self::SUMMARY);
        unset($old['time']);
        $cmp = $data;
        unset($cmp['time']);
        if ($old !== $cmp || !is_file(self::SUMMARY)) {
            @file_put_contents(self::SUMMARY . '.tmp', json_encode($data));
            @rename(self::SUMMARY . '.tmp', self::SUMMARY);
        }
    }
}
