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
 * One scheduler for the items owned by System > Updates (Registry::OWNED): a cron job every hour at the configured
 * minute runs "configctl policy_updates schedule", which queues the items that are due.
 *
 * Interval of an item: its own setting on this page, else the interval setting of its module (e.g. DNS filter
 * update interval, web category update), else the global schedule (Automatic: the recommended interval of the
 * item; Every N hours; Daily / Weekly at hour:minute). Items with an interval of a day or more run at the
 * configured hour when the schedule is Daily or Weekly (Weekly: also on the configured weekday).
 * Items updated by stock jobs (aliases, GeoIP, bogons) keep those jobs and are only shown here.
 * @package OPNsense\PolicyUpdates
 */
class Scheduler
{
    private const SLACK = 600;

    private $mdl;
    private $general;

    public function __construct(?PolicyUpdates $mdl = null)
    {
        $this->mdl = $mdl ?? new PolicyUpdates();
        $g = $this->mdl->general;
        $this->general = [
            'enabled' => (string)$g->enabled === '1',
            'mode' => (string)$g->mode,
            'every_hours' => max(1, (int)(string)$g->every_hours),
            'hour' => (int)(string)$g->hour,
            'minute' => (int)(string)$g->minute,
            'weekday' => (int)(string)$g->weekday,
            'notify' => (string)$g->notify === '1',
        ];
    }

    public function general(): array
    {
        return $this->general;
    }

    public function model(): PolicyUpdates
    {
        return $this->mdl;
    }

    /** @return int global interval for items without one of their own */
    public function globalInterval(Provider $p): int
    {
        switch ($this->general['mode']) {
            case 'every':
                return $this->general['every_hours'] * 3600;
            case 'daily':
                return 86400;
            case 'weekly':
                return 604800;
            default:
                return $p->recommendedInterval();
        }
    }

    /**
     * @return array interval (seconds), source (item | module | global), auto (bool), auto_source (module | item)
     */
    public function plan(Provider $p): array
    {
        $own = $this->mdl->itemSettings($p->id());
        $native = $p->nativeInterval();
        if ($own['interval'] > 0 && $native === null) {
            $interval = $own['interval'];
            $source = 'item';
        } elseif ($native !== null) {
            $interval = $native;
            $source = 'module';
        } else {
            $interval = $this->globalInterval($p);
            $source = 'global';
        }
        $nativeAuto = $p->nativeAuto();
        return [
            'interval' => $interval,
            'source' => $source,
            'auto' => $nativeAuto ?? $own['auto'],
            'auto_source' => $nativeAuto === null ? 'item' : 'module',
        ];
    }

    /** @return bool daily or longer items wait for the configured hour */
    private function windowed(int $interval): bool
    {
        return $interval >= 86400 && in_array($this->general['mode'], ['daily', 'weekly'], true);
    }

    /**
     * next cron tick (hourly at the configured minute) at or after $t, optionally only at the window hour / weekday
     */
    private function tick(int $t, bool $window, bool $weekly): int
    {
        $m = $this->general['minute'];
        $c = (int)(floor($t / 60) * 60);
        $c = mktime((int)date('G', $c), $m, 0, (int)date('n', $c), (int)date('j', $c), (int)date('Y', $c));
        if ($c < $t) {
            $c += 3600;
        }
        for ($i = 0; $i < 24 * 8; $i++) {
            if (!$window || ((int)date('G', $c) === $this->general['hour'] &&
                (!$weekly || (int)date('w', $c) === $this->general['weekday']))) {
                return $c;
            }
            $c += 3600;
        }
        return $c;
    }

    /**
     * @param Provider $p owned provider
     * @param int|null $last last attempt (runner) or check (module)
     * @param int|null $now time
     * @return int|null next scheduled run, null when not scheduled
     */
    public function next(Provider $p, ?int $last, ?int $now = null): ?int
    {
        $now = $now ?? time();
        $plan = $this->plan($p);
        if (!$this->general['enabled'] || !$plan['auto']) {
            return null;
        }
        $window = $this->windowed($plan['interval']);
        $weekly = $window && $this->general['mode'] === 'weekly' && $plan['source'] === 'global';
        $base = $last ? $last + $plan['interval'] - self::SLACK : $now;
        return $this->tick(max($base, $now), $window, $weekly);
    }

    /**
     * @param Provider $p owned provider
     * @param int|null $last last attempt
     * @param int|null $now time of this cron run
     * @return bool due now
     */
    public function due(Provider $p, ?int $last, ?int $now = null): bool
    {
        $now = $now ?? time();
        $plan = $this->plan($p);
        if (!$this->general['enabled'] || !$plan['auto']) {
            return false;
        }
        if (!$last) {
            return true;
        }
        $elapsed = $now - $last;
        if ($elapsed < $plan['interval'] - self::SLACK) {
            return false;
        }
        if ($this->windowed($plan['interval'])) {
            $weekly = $this->general['mode'] === 'weekly' && $plan['source'] === 'global';
            $inWindow = (int)date('G', $now) === $this->general['hour'] &&
                (!$weekly || (int)date('w', $now) === $this->general['weekday']);
            /* missed window (e.g. powered off): catch up a day later */
            return $inWindow || $elapsed > $plan['interval'] + 86400;
        }
        return true;
    }

    /**
     * @return array ids of the owned, installed and enabled items that are due
     */
    public function dueIds(): array
    {
        $state = State::read();
        $result = [];
        foreach (Registry::all() as $id => $p) {
            try {
                if (!in_array($id, Registry::OWNED, true) || !$p->installed() || !$p->enabled() || !$p->updatable()) {
                    continue;
                }
                $status = $p->status();
                $last = max((int)($state['items'][$id]['last_attempt'] ?? 0), (int)($status['last_check'] ?? 0)) ?: null;
                if ($this->due($p, $last)) {
                    $result[] = $id;
                }
            } catch (\Throwable $e) {
                syslog(LOG_ERR, 'policy_updates: ' . $id . ': ' . Util::redact($e->getMessage()));
            }
        }
        return $result;
    }
}
