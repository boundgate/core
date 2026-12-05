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

namespace OPNsense\PolicyHa;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * System > High Availability: settings every member shares (synchronised by the cluster with the rest of the
 * configuration). Settings of one member only are in Local (//OPNsense/PolicyHaLocal). See boundgate/docs-internal/ha-design.md.
 * @package OPNsense\PolicyHa
 */
class PolicyHa extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $g = $this->general;
        if ((string)$g->mode !== 'standalone') {
            if ((string)$g->group_name === '') {
                $messages->appendMessage(new Message(gettext('Enter a group name.'), 'general.group_name'));
            }
            if ((string)$g->secret === '') {
                $messages->appendMessage(new Message(gettext('Enter the HA password.'), 'general.password'));
            }
            if ((string)$g->hb_ports === '') {
                $messages->appendMessage(new Message(gettext('Select at least one heartbeat port.'), 'general.hb_ports'));
            } else {
                $assigned = [];
                foreach (\OPNsense\Core\Config::getInstance()->object()->interfaces->children() as $key => $node) {
                    $assigned[(string)$node->if] = $key;
                }
                foreach (explode(',', (string)$g->hb_ports) as $port) {
                    if (isset($assigned[$port])) {
                        $messages->appendMessage(new Message(sprintf(
                            gettext('Port %s is used by interface %s. Heartbeat ports must not be assigned to an interface.'),
                            $port,
                            $assigned[$port]
                        ), 'general.hb_ports'));
                    }
                }
            }
        }
        return $messages;
    }
}
