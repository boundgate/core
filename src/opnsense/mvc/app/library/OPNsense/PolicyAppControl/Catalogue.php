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

namespace OPNsense\PolicyAppControl;

use OPNsense\Core\Backend;

/**
 * The application catalogue (scripts/policy_appcontrol/appctl.py picks the shipped or the updated one).
 * @package OPNsense\PolicyAppControl
 */
class Catalogue
{
    private static $data = null;

    /**
     * @return array ['version', 'origin', 'categories' => [[id, name, description]], 'technologies', 'behaviors',
     *               'sources', 'apps' => [[id, name, category, vendor, risk, popularity, technology, behavior,
     *               ports, domains, protocols, signatures, isdb, description]]]
     */
    public static function data(): array
    {
        if (self::$data === null) {
            $data = json_decode((string)(new Backend())->configdRun('policy_appcontrol catalogue'), true);
            self::$data = is_array($data) && isset($data['apps']) ? $data :
                ['version' => '', 'origin' => '', 'categories' => [], 'technologies' => [], 'behaviors' => [],
                 'sources' => [], 'apps' => []];
        }
        return self::$data;
    }

    /**
     * @return array category id => name
     */
    public static function categoryNames(): array
    {
        $result = [];
        foreach (self::data()['categories'] as $cat) {
            $result[$cat['id']] = $cat['name'];
        }
        return $result;
    }

    /**
     * @return array app id => app
     */
    public static function apps(): array
    {
        $result = [];
        foreach (self::data()['apps'] as $app) {
            $result[$app['id']] = $app;
        }
        return $result;
    }
}
