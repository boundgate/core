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

use OPNsense\Core\Backend;

/**
 * One updatable (or watched) item of System > Updates. A provider only wraps the status files and the configd
 * actions of its module, it never downloads anything itself. Providers of optional modules check their classes
 * with class_exists() and report "not installed" when the module is missing.
 *
 * scheduling():
 *   scheduler  updated by the update scheduler of this module (the module's own cron job steps aside, see
 *              policy_updates_owns() in plugins.inc.d/policy_updates.inc)
 *   stock      updated by a stock OPNsense job (alias updater, bogons cron), shown and configured only
 *   manual     only on request (e.g. the firmware check)
 *   none       information only (e.g. certificate expiry)
 * @package OPNsense\PolicyUpdates
 */
abstract class Provider
{
    public const SECURITY = 'security';
    public const NETWORK = 'network';
    public const OBJECTS = 'objects';
    public const SYSTEM = 'system';

    /** @return string unique id ([a-z0-9_], or "<kind>_<name>" for list items) */
    abstract public function id(): string;

    abstract public function name(): string;

    /** @return string one of the category constants */
    abstract public function category(): string;

    /**
     * @return array version (string), content_date (ts), entries (int), last_check (ts), last_success (ts),
     *               size (bytes), error (string), note (string), warning (string), extra (array of [label, value])
     */
    abstract public function status(): array;

    public function description(): string
    {
        return '';
    }

    /** @return array name, home, url (redacted), licence, licence_url, commercial (yes|no|unknown) */
    public function source(): array
    {
        return [];
    }

    public function installed(): bool
    {
        return true;
    }

    public function installHint(): string
    {
        return '';
    }

    /** @return bool the item is in use (e.g. referenced by a profile, the feature is turned on) */
    public function enabled(): bool
    {
        return true;
    }

    public function disabledReason(): string
    {
        return '';
    }

    /** @return array sub items: ['columns' => [[id, title], ...], 'rows' => [[...], ...]] */
    public function details(): array
    {
        return [];
    }

    public function updatable(): bool
    {
        return true;
    }

    /**
     * download / refresh now; called by the runner (scripts/policy_updates/run.php), never by a web request
     * @param bool $manual started by a user (may force a download), false for scheduled runs
     * @param array $args provider specific (e.g. ['source' => 'aws'])
     * @return array ok (bool), skipped (bool, nothing was due), message (string)
     */
    public function update(bool $manual, array $args = []): array
    {
        return ['ok' => false, 'message' => 'not supported'];
    }

    public function scheduling(): string
    {
        return 'scheduler';
    }

    /** @return int seconds between scheduled updates when the global schedule is "Automatic" */
    public function recommendedInterval(): int
    {
        return 86400;
    }

    /** @return int|null seconds, the interval setting of the module itself (it wins over the global schedule) */
    public function nativeInterval(): ?int
    {
        return null;
    }

    /** @return array seconds => label, intervals the module setting accepts ([] = no setting of its own) */
    public function nativeChoices(): array
    {
        return [];
    }

    public function setNativeInterval(int $seconds): void
    {
        throw new \InvalidArgumentException('this item has no interval setting');
    }

    /** @return bool|null automatic updates switch of the module itself, null when it has none */
    public function nativeAuto(): ?bool
    {
        return null;
    }

    public function setNativeAuto(bool $on): void
    {
        throw new \InvalidArgumentException('this item has no automatic update setting');
    }

    /** @return int|null next run of a stock job */
    public function stockNext(): ?int
    {
        return null;
    }

    /** @return string human readable schedule of a stock job */
    public function stockSchedule(): string
    {
        return '';
    }

    /** @return int content older than this (seconds) counts as outdated, 0 = never */
    public function maxAge(): int
    {
        return 0;
    }

    /** @return int seconds a manual update waits after the last attempt (rate limits of the source) */
    public function minManualInterval(): int
    {
        return 0;
    }

    /**
     * @return bool shown in the Security Updates list (and its counts, donut and the settings schedule list).
     * Unlisted items still run on their schedule: firmware has its own tab, ACME renewals live on System > Certificates.
     */
    public function listed(): bool
    {
        return true;
    }

    /** @return bool part of "Update all now" */
    public function inUpdateAll(): bool
    {
        return $this->updatable();
    }

    /** @return string page of the module (settings, profiles) */
    public function link(): string
    {
        return '';
    }

    /** @return string module page title */
    public function linkLabel(): string
    {
        return '';
    }

    /* helpers ---------------------------------------------------------------------------------------------- */

    /**
     * run a configd action and wait for it (long running downloads are fine, the runner is a background job)
     * @param string $action e.g. "policy_ips update"
     * @param array $params quoted parameters
     * @param int $timeout seconds
     * @return string output, '' on errors ("Execute error")
     */
    protected function configd(string $action, array $params = [], int $timeout = 3600): string
    {
        $backend = new Backend();
        if ($params) {
            return trim((string)$backend->configdpRun($action, $params, false, $timeout));
        }
        return trim((string)$backend->configdRun($action, false, $timeout));
    }

    /**
     * interpret JSON output of a module script: status ok | error, errors / error / messages
     * @return array ok, message
     */
    protected function jsonResult(string $out, string $what = ''): array
    {
        if ($out === '') {
            return ['ok' => false, 'message' => ($what !== '' ? $what . ': ' : '') . 'no response (the action failed or timed out)'];
        }
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => stripos($out, 'error') === false, 'message' => Util::redact(substr($out, 0, 500))];
        }
        $errors = [];
        foreach (['errors', 'messages'] as $key) {
            if (!empty($data[$key]) && is_array($data[$key])) {
                $errors = array_merge($errors, array_map('strval', $data[$key]));
            }
        }
        if (!empty($data['error']) && is_string($data['error'])) {
            $errors[] = $data['error'];
        }
        $status = strtolower((string)($data['status'] ?? ($errors ? 'error' : 'ok')));
        $ok = in_array($status, ['ok', 'done', 'unchanged', 'success'], true) && !$errors;
        if ($status === 'busy') {
            return ['ok' => false, 'message' => 'another update of this item is running'];
        }
        return ['ok' => $ok, 'message' => Util::redact(implode('; ', $errors))];
    }
}
