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
namespace OPNsense\PolicyUser;

/**
 * Firewall policies with users / user groups in their source (Policy field source_users, the reference's source
 * User/group): the policy matches only addresses that are currently identified as one of them (identity store:
 * Windows logon detection, web filter sign-in, later VPN / RADIUS accounting) and that lie inside its source addresses.
 *
 * Every such policy gets a pf table <osp_pu_<12 hex of its uuid>> in the "ospolicy" anchor, declared
 * "persist file" (contents kept over filter reloads) and used as the policy's source instead of the addresses.
 * identity.py sync_tables() fills it from the spec (SPEC: groups, users, source addresses) after every identity
 * change. Unidentified addresses fall through to the next policies (the login prompt is a separate, default off
 * setting). A negated source with users is not supported: the policy is skipped (logged).
 */
class PolicyTables
{
    public const SPEC = '/var/db/ospolicy_user/policy_tables.json';
    public const DIR = '/var/db/ospolicy_user/tables';
    private const IDENTITY = '/usr/local/opnsense/scripts/policy_user/identity.py';

    /** @var array table => ['groups' => [], 'users' => [], 'sources' => []] of the current compile */
    private static array $tables = [];

    public static function reset(): void
    {
        self::$tables = [];
    }

    /** @return array ['groups' => names, 'users' => names] of a policy node (empty lists: no users) */
    public static function entries($policy): array
    {
        $result = ['groups' => [], 'users' => []];
        if (!isset($policy->source_users)) {
            return $result;
        }
        foreach (array_filter(explode(',', (string)$policy->source_users), 'strlen') as $entry) {
            [$kind, $name] = array_pad(explode(':', $entry, 2), 2, '');
            if ($name !== '' && ($kind === 'group' || $kind === 'user')) {
                $result[$kind . 's'][] = $name;
            }
        }
        return $result;
    }

    public static function tableName(string $uuid): string
    {
        return 'osp_pu_' . substr(str_replace('-', '', strtolower($uuid)), 0, 12);
    }

    /**
     * Restrict a resolved source to the identified users of the policy.
     * @param object $policy policy node
     * @param array|null $src PolicyCompiler::resolveAddresses() result [addresses, negate]
     * @return array|null the source to use: unchanged without users, [['<table>'], false] with users, null when the
     *                    policy can not be matched (unresolved or negated source)
     */
    public static function restrict($policy, ?array $src): ?array
    {
        $entries = self::entries($policy);
        if (empty($entries['groups']) && empty($entries['users'])) {
            return $src;
        }
        if ($src === null) {
            return null;
        }
        $uuid = $policy->getAttribute('uuid');
        if ($src[1]) {
            syslog(LOG_WARNING, sprintf('firewall policy %s: a negated source with users is not supported, policy skipped',
                (string)$policy->sequence));
            return null;
        }
        $table = self::tableName($uuid);
        self::$tables[$table] = $entries + ['sources' => array_values(array_unique($src[0])), 'policy' => $uuid];
        return [['<' . $table . '>'], false];
    }

    /** @return array pf table declarations for the head of the anchor */
    public static function declarations(): array
    {
        $result = [];
        ksort(self::$tables);
        foreach (array_keys(self::$tables) as $table) {
            $file = self::DIR . '/' . $table . '.txt';
            if (!is_file($file)) {
                if (!is_dir(self::DIR)) {
                    @mkdir(self::DIR, 0750, true);
                }
                @file_put_contents($file, '');
            }
            $result[] = is_file($file) ? sprintf('table <%s> persist file "%s"', $table, $file) : sprintf('table <%s> persist', $table);
        }
        if (!empty($result)) {
            array_unshift($result, '# identified users of the policies with users / groups (PolicyUser\\PolicyTables)');
        }
        return $result;
    }

    /** @return array spec of the current compile (PolicyCompiler::compile() 'user_tables') */
    public static function spec(): array
    {
        return self::$tables;
    }

    /** after a successful load: write SPEC and fill the tables from the current identities */
    public static function loaded(array $spec): void
    {
        if (empty($spec) && !is_file(self::SPEC)) {
            return;
        }
        $dir = dirname(self::SPEC);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (empty($spec)) {
            @unlink(self::SPEC);
        } else {
            file_put_contents(self::SPEC . '.tmp', json_encode(['tables' => $spec], JSON_UNESCAPED_SLASHES));
            rename(self::SPEC . '.tmp', self::SPEC);
        }
        mwexecf(self::IDENTITY . ' sync', [], true);
    }
}
