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

namespace OPNsense\PolicyDashboard\Api;

/**
 * Widget layout of Dashboard > Status. Storage, widget metadata and ACL filtering are the stock ones
 * (one layout per user, shared with the stock dashboard page); only the default layout differs: it follows
 * the reference firewall's Status dashboard and uses our widgets (Metadata/PolicyStatus.xml).
 * @package OPNsense\PolicyDashboard\Api
 */
class DashboardController extends \OPNsense\Core\Api\DashboardController
{
    /* 12 columns, rows of widgets with similar natural heights (the page gives every widget of a row the height of
       the tallest one, Dashboard > Status layoutRows(), so a short widget next to a tall one leaves a hole);
       y is the row order */
    private const DEFAULT_WIDGETS = [
        ['id' => 'pdsysinfo', 'x' => 0, 'y' => 0, 'w' => 6],
        ['id' => 'pdupdates', 'x' => 6, 'y' => 0, 'w' => 6],
        ['id' => 'pdports', 'x' => 0, 'y' => 1, 'w' => 12],
        ['id' => 'pdcpu', 'x' => 0, 'y' => 2, 'w' => 4],
        ['id' => 'pdmemory', 'x' => 4, 'y' => 2, 'w' => 4],
        ['id' => 'pdsessions', 'x' => 8, 'y' => 2, 'w' => 4],
        ['id' => 'pdbandwidth', 'x' => 0, 'y' => 3, 'w' => 12],
        ['id' => 'pdadmins', 'x' => 0, 'y' => 4, 'w' => 3],
        ['id' => 'pdsdwan', 'x' => 3, 'y' => 4, 'w' => 4],
        ['id' => 'pdclients', 'x' => 7, 'y' => 4, 'w' => 3],
        ['id' => 'pddisk', 'x' => 10, 'y' => 4, 'w' => 2],
        ['id' => 'pdsecurity', 'x' => 0, 'y' => 5, 'w' => 6],
        ['id' => 'pdtopsrc', 'x' => 6, 'y' => 5, 'w' => 6],
        ['id' => 'pdtopdst', 'x' => 0, 'y' => 6, 'w' => 6],
        ['id' => 'pdtopapp', 'x' => 6, 'y' => 6, 'w' => 6],
    ];

    /* the same rows on 6 columns (grid narrower than 1150 px), stored like the layouts the page saves */
    private const DEFAULT_LAYOUT_6 = [
        'pdsysinfo' => [0, 0, 3], 'pdupdates' => [3, 0, 3],
        'pdports' => [0, 1, 6],
        'pdcpu' => [0, 2, 2], 'pdmemory' => [2, 2, 2], 'pdsessions' => [4, 2, 2],
        'pdbandwidth' => [0, 3, 6],
        'pdadmins' => [0, 4, 3], 'pdsdwan' => [3, 4, 3],
        'pdclients' => [0, 5, 3], 'pddisk' => [3, 5, 3],
        'pdsecurity' => [0, 6, 3], 'pdtopsrc' => [3, 6, 3],
        'pdtopdst' => [0, 7, 3], 'pdtopapp' => [3, 7, 3],
    ];

    /**
     * our default layout, only with the widgets this user may see (stock rules: endpoints in the metadata)
     */
    private function policyDefaults(array $modules): array
    {
        $ids = array_column($modules, 'id');
        $widgets = array_values(array_filter(self::DEFAULT_WIDGETS, function ($widget) use ($ids) {
            return in_array($widget['id'], $ids, true);
        }));
        foreach ($widgets as $i => $widget) {
            $widgets[$i]['type'] = $widget['id'];
        }
        $layout6 = [];
        foreach ($widgets as $widget) {
            if (isset(self::DEFAULT_LAYOUT_6[$widget['id']])) {
                [$x, $y, $w] = self::DEFAULT_LAYOUT_6[$widget['id']];
                $layout6[$widget['id']] = ['id' => $widget['id'], 'x' => $x, 'y' => $y, 'w' => $w, 'h' => 1];
            }
        }
        return ['options' => [], 'widgets' => $widgets, 'layouts' => ['6' => $layout6]];
    }

    private function hasStoredLayout(): bool
    {
        $usermdl = new \OPNsense\Auth\User();
        $node = $usermdl->getUserByName($this->getUserName());
        if ($node === null) {
            return false;
        }
        $dashboard = $node->dashboard->deserialize();
        return !empty($dashboard);
    }

    public function getDashboardAction()
    {
        $result = parent::getDashboardAction();
        if (!$this->hasStoredLayout()) {
            $result['dashboard'] = $this->policyDefaults($result['modules']);
        }
        return $result;
    }

    public function getDefaultsAction()
    {
        $result = parent::getDefaultsAction();
        $result['dashboard'] = $this->policyDefaults($result['modules']);
        return $result;
    }
}
