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
namespace OPNsense\PolicySnmp\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\PolicySnmp\PolicySnmp;

/**
 * 1.0.0 stored a raw MIB view per community / user (mib_view: "OID included|excluded" entries, comma separated);
 * 1.0.1 stores the readable areas (read_access all|selected, read_areas, see PolicySnmp::AREAS).
 *   empty view                       Everything
 *   included subtree inside an area  that area (logged when the area is wider than the subtree)
 *   included subtree above areas     the areas with subtrees below it (logged: the areas may hold more, and
 *                                    objects below it that no area covers are no longer readable)
 *   anything else                    dropped, logged (excluded subtrees, subtrees no area covers)
 * A view with excluded subtrees only (rest of the tree readable) or with the whole tree (.1, .1.3.6.1 or above)
 * included becomes Everything (excluded subtrees dropped, logged); a view whose included
 * subtrees match no area becomes "Selected" without areas: nothing readable until areas are chosen.
 */
class M1_0_1 extends BaseModelMigration
{
    /** numeric form with a leading dot, MIB names through snmptranslate; null when unknown */
    private static function numeric(string $oid): ?string
    {
        if (preg_match('/^\.?([0-9]+(\.[0-9]+)*)$/', $oid, $m)) {
            return '.' . $m[1];
        }
        $translate = '/usr/local/bin/snmptranslate';
        if (!preg_match('/^[A-Za-z][A-Za-z0-9:.-]*$/', $oid) || !is_executable($translate)) {
            return null;
        }
        $out = [];
        $rc = 1;
        exec($translate . ' -IR -On ' . escapeshellarg($oid) . ' 2>/dev/null', $out, $rc);
        $result = trim($out[0] ?? '');
        return $rc === 0 && preg_match('/^\.[0-9.]+$/', $result) ? $result : null;
    }

    /** $oid equals $tree or lies below it */
    private static function within(string $oid, string $tree): bool
    {
        return $oid === $tree || strpos($oid, $tree . '.') === 0;
    }

    private static function log(string $message): void
    {
        syslog(LOG_WARNING, 'SNMP readable information migration: ' . $message);
    }

    /**
     * @param string $view stored mib_view
     * @param string $label "community x" / "user y"
     * @return array [read_access, read_areas]
     */
    public static function convert(string $view, string $label): array
    {
        $areas = [];
        $included = 0;
        $whole = false;
        foreach (explode(',', $view) as $item) {
            $parts = preg_split('/\s+/', trim($item));
            if ($parts[0] === '') {
                continue;
            }
            $type = $parts[1] ?? 'included';
            if ($type !== 'included') {
                self::log(sprintf('%s: excluded subtree %s dropped', $label, $parts[0]));
                continue;
            }
            $included++;
            $oid = self::numeric($parts[0]);
            $found = [];
            if ($oid !== null && self::within('.1.3.6.1', $oid)) {
                $whole = true;
                continue;
            }
            if ($oid !== null) {
                foreach (PolicySnmp::AREAS as $area => $trees) {
                    foreach ($trees as $tree) {
                        if (self::within($oid, $tree)) {
                            $found[] = $area;
                            if ($oid !== $tree) {
                                self::log(sprintf('%s: subtree %s became the whole area "%s"', $label, $parts[0], $area));
                            }
                        }
                    }
                }
                if (empty($found)) {
                    foreach (PolicySnmp::AREAS as $area => $trees) {
                        if (!empty(array_filter($trees, fn($tree) => self::within($tree, $oid)))) {
                            $found[] = $area;
                        }
                    }
                    if (!empty($found)) {
                        self::log(sprintf('%s: subtree %s became the areas "%s" (objects below it outside these areas are no longer readable)',
                            $label, $parts[0], implode('", "', $found)));
                    }
                }
            }
            if (empty($found)) {
                self::log(sprintf('%s: subtree %s matches no area, dropped', $label, $parts[0]));
            }
            $areas = array_merge($areas, $found);
        }
        $areas = array_values(array_intersect(array_keys(PolicySnmp::AREAS), $areas));
        if ($whole) {
            return ['all', ''];
        }
        if ($included === 0) {
            if (trim($view) !== '') {
                self::log(sprintf('%s: no included subtree left, everything is readable', $label));
            }
            return ['all', ''];
        }
        if (empty($areas)) {
            self::log(sprintf('%s: no area matched, nothing is readable until areas are selected', $label));
        }
        return ['selected', implode(',', $areas)];
    }

    public function run($model)
    {
        parent::run($model);
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->OPNsense->PolicySnmp)) {
            return;
        }
        $old = $cfg->OPNsense->PolicySnmp;
        foreach (['communities' => ['community', 'community'], 'users' => ['user', 'user']] as $group => [$tag, $kind]) {
            if (!isset($old->$group->$tag)) {
                continue;
            }
            foreach ($old->$group->$tag as $item) {
                $uuid = (string)$item->attributes()['uuid'];
                $node = $model->getNodeByReference($group . '.' . $tag . '.' . $uuid);
                if ($node === null) {
                    continue;
                }
                [$access, $areas] = self::convert((string)($item->mib_view ?? ''), $kind . ' ' . (string)$item->name);
                $node->read_access = $access;
                $node->read_areas = $areas;
            }
        }
    }
}
