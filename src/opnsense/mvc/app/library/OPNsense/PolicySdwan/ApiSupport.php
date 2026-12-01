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

namespace OPNsense\PolicySdwan;

use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Policy\AutoApply;
use OPNsense\Policy\AutoApplyTrait;

/**
 * Shared by the SD-WAN API controllers: changes are applied on save (prober configuration, and a filter reload
 * when the member force routes changed), items in use can not be deleted.
 */
trait ApiSupport
{
    use AutoApplyTrait;

    /**
     * @return array apply result (see AutoApply)
     */
    public static function applyChanges(): array
    {
        $reply = trim((string)(new Backend())->configdRun('policy_sdwan reconfigure', false, 120));
        $data = json_decode($reply, true);
        if (!is_array($data) || empty($data['applied'])) {
            return ['applied' => false, 'apply_error' => $reply !== '' ? $reply : gettext('No reply from the SD-WAN apply.')];
        }
        if (!empty($data['filter_reload'])) {
            return AutoApply::filter(false);
        }
        return ['applied' => true];
    }

    protected function autoApplyRun(): array
    {
        return self::applyChanges();
    }

    /**
     * refuse deleting items other items depend on
     * @param string $uuids comma separated
     * @param string $title dialog title
     */
    protected function refuseInUse(string $uuids, string $title)
    {
        $mdl = $this->getModel();
        foreach (explode(',', $uuids) as $uuid) {
            $refs = $mdl->references(trim($uuid));
            if (!empty($refs)) {
                throw new UserException(
                    sprintf(gettext('Still in use by: %s'), implode(', ', array_slice($refs, 0, 6))),
                    $title
                );
            }
        }
    }

    /**
     * @return array interface key => "port3 (OVHWAN)" style label (device and description)
     */
    protected function interfaceLabels(): array
    {
        $result = [];
        $cfg = \OPNsense\Core\Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            $descr = !empty((string)$node->descr) ? (string)$node->descr : strtoupper($key);
            $result[$key] = $descr;
        }
        return $result;
    }
}
