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

namespace OPNsense\PolicyAdmin;

use OPNsense\Core\Config;

/**
 * Sessions of administrators (System > Administrators):
 *   end()         GUI sessions (PHP session files) and SSH sessions of users that were deleted, disabled, expired
 *                 or got another profile / other trusted hosts; called by Api\AdminsController after the save
 *   userActive()  request check of ControllerRoot::doAuth (MVC pages and API calls with a session) and of the
 *                 legacy authgui.inc: a session of a user that no longer exists, is disabled or expired is ended
 *                 (stock only checks that at login)
 */
class Sessions
{
    private const SESSION_DIR = '/var/lib/php/sessions';

    /** stock user usable: exists, not disabled, not expired (as Auth\Local at login), wildcard member: wildcard too */
    public static function userActive(?string $username): bool
    {
        if ($username === null || $username === '' || $username === 'root') {
            return true;
        }
        $cnf = Config::getInstance()->object();
        $users = [];
        foreach ($cnf->system->user ?? [] as $user) {
            $users[(string)$user->name] = $user;
        }
        $usable = function ($name) use ($users) {
            $user = $users[$name] ?? null;
            if ($user === null || !empty((string)$user->disabled)) {
                return false;
            }
            $expires = (string)$user->expires;
            return $expires === '' || strtotime('-1 day') <= strtotime(date('m/d/Y', strtotime($expires)));
        };
        if (!$usable($username)) {
            return false;
        }
        /* remote administrator created by a wildcard: follows the wildcard (as Auth\PolicyRemoteAdmins) */
        $admins = $cnf->OPNsense->PolicyAdmin->admins->admin ?? [];
        foreach ($admins as $admin) {
            if ((string)$admin->username !== $username || (string)$admin->via === '') {
                continue;
            }
            foreach ($admins as $wild) {
                if ((string)$wild->attributes()['uuid'] === (string)$admin->via) {
                    return (string)$wild->type === 'wildcard' && $usable((string)$wild->username);
                }
            }
            return false;
        }
        return true;
    }

    /**
     * destroy the session of this request (ControllerRoot::doAuth refusing it): the MVC session wrapper does not
     * write its changes back when the request is refused, so the session file is removed here
     */
    public static function destroyCurrent(): void
    {
        if (session_status() == PHP_SESSION_NONE) {
            @session_start();
        }
        $_SESSION = [];
        if (session_status() == PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /** user name of a PHP session file (files handler, php serializer), exact; null without a login */
    public static function sessionUser(string $data): ?string
    {
        if (!preg_match('/(?:^|[;}])Username\|s:(\d+):"/', $data, $m, PREG_OFFSET_CAPTURE)) {
            return null;
        }
        $len = (int)$m[1][0];
        $start = $m[0][1] + strlen($m[0][0]);
        if (substr($data, $start + $len, 2) !== '";') {
            return null;
        }
        return substr($data, $start, $len);
    }

    /**
     * end the GUI and SSH sessions of users (never root, never the caller's own session)
     * @param array $usernames user names (exact)
     * @return array [user => ['gui' => n, 'ssh' => n, 'other' => n]] users with sessions / processes ended
     */
    public static function end(array $usernames): array
    {
        $names = array_values(array_unique(array_filter($usernames, fn($n) => is_string($n) && $n !== '' && $n !== 'root')));
        $result = [];
        if (empty($names)) {
            return $result;
        }
        $dir = ini_get('session.save_path') ?: self::SESSION_DIR;
        $own = session_id() !== '' ? 'sess_' . session_id() : '';
        foreach (glob(rtrim($dir, '/') . '/sess_*') ?: [] as $path) {
            if (basename($path) === $own || !is_file($path)) {
                continue;
            }
            $data = @file_get_contents($path, false, null, 0, 65536);
            $user = $data !== false ? self::sessionUser($data) : null;
            if ($user !== null && in_array($user, $names, true) && @unlink($path)) {
                $result[$user]['gui'] = ($result[$user]['gui'] ?? 0) + 1;
            }
        }
        /* SSH: the processes of the unix account and its sshd-session processes ("name [postauth]", "name@pts/0") */
        $uids = [];
        foreach (@file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $pw = explode(':', $line);
            /* OPNsense user accounts start at uid 2000, never a system account */
            if (count($pw) > 2 && in_array($pw[0], $names, true) && (int)$pw[2] >= 2000) {
                $uids[(int)$pw[2]] = $pw[0];
            }
        }
        $lines = [];
        exec('/bin/ps -axww -o pid= -o uid= -o command=', $lines);
        $self = getmypid();
        $kill = [];
        foreach ($lines as $line) {
            if (!preg_match('/^\s*(\d+)\s+(\d+)\s+(.*)$/', $line, $m) || (int)$m[1] === $self || (int)$m[1] <= 1) {
                continue;
            }
            $user = $uids[(int)$m[2]] ?? null;
            if ($user === null && preg_match('/^sshd(?:-session)?: (\S+?)(?: \[(?:priv|postauth|net)\]|@\S+)(?: \(sshd(?:-session)?\))?$/', $m[3], $sm)) {
                $user = in_array($sm[1], $names, true) ? $sm[1] : null;
            }
            if ($user !== null) {
                $kill[] = (int)$m[1];
                if (preg_match('/^sshd(?:-session)?: \S+@/', $m[3])) {
                    $result[$user]['ssh'] = ($result[$user]['ssh'] ?? 0) + 1;
                } else {
                    $result[$user]['other'] = ($result[$user]['other'] ?? 0) + 1;
                }
            }
        }
        if (!empty($kill)) {
            exec('/bin/kill -TERM ' . implode(' ', $kill) . ' 2>/dev/null');
        }
        return $result;
    }
}
