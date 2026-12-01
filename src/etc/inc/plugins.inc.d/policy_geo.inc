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

/**
 * Geo-IP filter of the firewall's own traffic (Security Profiles > Geo-IP Filter, "this firewall"): anchor
 * "ospolicy_geo", referenced at the head of the main ruleset before the policy anchors (policy_firewall() in
 * policy.inc calls this first). It only blocks; when loading fails it is emptied (never fail closed on the
 * management path). Not a plugin hook on purpose: the registration order decides the evaluation order.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_geo_anchor(\OPNsense\Firewall\Plugin $fw)
{
    if (!class_exists('OPNsense\\PolicyGeo\\Filter')) {
        return;
    }
    $fw->registerAnchor(\OPNsense\PolicyGeo\Filter::ANCHOR, 'fw', 0, 'head');
    try {
        \OPNsense\PolicyGeo\Filter::loadLocal(iterator_to_array($fw->getInterfaceMapping()));
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'geo-ip filter: firewall rules not loaded: ' . $e->getMessage());
        mwexecf('/sbin/pfctl -a %s -F rules', [\OPNsense\PolicyGeo\Filter::ANCHOR], true);
    }
}
