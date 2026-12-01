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

namespace OPNsense\PolicyProxy\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\PolicyProxy\Catalog;

/**
 * Default profiles, like the factory profiles of the reference firewall: web filter "default" / "monitor-all",
 * read-only SSL profiles "certificate-inspection", "deep-inspection", "no-inspection", an editable
 * "custom-deep-inspection" and antivirus "default". Existing names are left untouched.
 */
class M1_0_0 extends BaseModelMigration
{
    /* applications that pin their certificates or should never be decrypted */
    public const EXEMPT_HOSTS = [
        '*.apple.com', '*.icloud.com', '*.mzstatic.com',
        '*.windowsupdate.com', '*.update.microsoft.com', 'login.microsoftonline.com', 'login.live.com',
        '*.dropbox.com', '*.whatsapp.net', '*.whatsapp.com', '*.signal.org', '*.zoom.us',
    ];

    public function run($model)
    {
        $catalog = Catalog::get();
        $all = array_map(fn($c) => $c['id'], $catalog['categories']);
        $block = $catalog['defaults']['block'] ?? [];
        $exempt = $catalog['defaults']['ssl_exempt'] ?? [];

        $names = function ($items) {
            $result = [];
            foreach ($items->iterateItems() as $item) {
                $result[] = (string)$item->name;
            }
            return $result;
        };

        $existing = $names($model->webfilters->webfilter);
        foreach ([
            ['default', implode(',', $block), '', 'Default web filtering.'],
            ['monitor-all', '', implode(',', $all), 'Monitor and log all visited URLs.'],
        ] as [$name, $blocked, $monitored, $descr]) {
            if (!in_array($name, $existing, true)) {
                $model->webfilters->webfilter->Add()->setNodes([
                    'name' => $name, 'block_categories' => $blocked, 'monitor_categories' => $monitored,
                    'url_filter' => '', 'description' => $descr,
                ]);
            }
        }

        $existing = $names($model->sslprofiles->ssl);
        foreach ([
            ['certificate-inspection', '1', 'certificate', 'Read-only SSL handshake inspection profile.'],
            ['deep-inspection', '1', 'deep', 'Read-only deep inspection profile.'],
            ['custom-deep-inspection', '0', 'deep', 'Customizable deep inspection profile.'],
            ['no-inspection', '1', 'none', 'Read-only profile that does no inspection.'],
        ] as [$name, $builtin, $mode, $descr]) {
            if (!in_array($name, $existing, true)) {
                $model->sslprofiles->ssl->Add()->setNodes([
                    'name' => $name, 'builtin' => $builtin, 'mode' => $mode, 'untrusted' => 'block',
                    'exempt_categories' => $mode == 'deep' ? implode(',', $exempt) : '',
                    'exempt_hosts' => $mode == 'deep' ? implode("\n", self::EXEMPT_HOSTS) : '',
                    'description' => $descr,
                ]);
            }
        }

        $existing = $names($model->antiviruses->antivirus);
        if (!in_array('default', $existing, true)) {
            $model->antiviruses->antivirus->Add()->setNodes([
                'name' => 'default', 'enabled' => '1', 'http' => '1', 'description' => 'Scan files and block viruses.',
            ]);
        }
    }
}
