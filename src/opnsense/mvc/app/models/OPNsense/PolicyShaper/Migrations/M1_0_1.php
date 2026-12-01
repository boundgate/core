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
namespace OPNsense\PolicyShaper\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Default shaping classes and an unattached class based profile "default" using them, so a profile can be applied
 * to an interface right away. Created only when no class / no profile of that name exists; both stay editable and
 * deletable while nothing refers to them. DSCP marks are set by the shaping policies, the names only suggest them.
 */
class M1_0_1 extends BaseModelMigration
{
    const CLASSES = [
        2 => 'Voice / real-time (EF)',
        3 => 'Video / interactive (AF41)',
        4 => 'Business critical (AF31)',
        5 => 'Default / best effort',
        6 => 'Bulk / background (CS1)',
    ];

    /* class id => [priority, guaranteed %, maximum %] */
    const PROFILE = [
        2 => ['top', 20, 100],
        3 => ['critical', 30, 100],
        4 => ['high', 30, 100],
        5 => ['medium', 15, 100],
        6 => ['low', 5, 100],
    ];

    public function run($model)
    {
        $existing = $model->classNames();
        if (empty($existing)) {
            foreach (self::CLASSES as $id => $name) {
                $model->classes->class->Add()->setNodes(['class_id' => (string)$id, 'name' => $name]);
            }
            $existing = self::CLASSES;
        }
        foreach ($model->profiles->profile->iterateItems() as $profile) {
            if ((string)$profile->name === 'default') {
                return;
            }
        }
        foreach (array_keys(self::PROFILE) as $id) {
            if (!isset($existing[$id])) {
                /* the user's own classes use these ids differently: no default profile */
                return;
            }
        }
        $entries = [];
        foreach (self::PROFILE as $id => [$priority, $guaranteed, $maximum]) {
            $entries[] = ['class_id' => $id, 'priority' => $priority, 'guaranteed' => $guaranteed, 'maximum' => $maximum];
        }
        $model->profiles->profile->Add()->setNodes([
            'name' => 'default',
            'comments' => 'Example: voice, video, business critical, best effort and bulk traffic. Not applied to any interface.',
            'default_class' => '5',
            'entries' => json_encode($entries),
        ]);
    }
}
