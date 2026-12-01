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

namespace OPNsense\Policy\Menu;

use OPNsense\Base\Menu\MenuContainer;
use OPNsense\Base\Menu\MenuSystem;
use OPNsense\Policy\NatObjects;

/**
 * NAT mode dependent entries of Policy & Objects, like the reference firewall:
 *  - central NAT: "Central SNAT" shown, the virtual IP page is called "DNAT & Virtual IPs",
 *  - policy-based NAT: "Central SNAT" hidden (its rules are kept, not applied), the page is called "Virtual IPs".
 * Runs at request time, before the PolicyUi collector takes its snapshot (directory order).
 */
class Menu extends MenuContainer
{
    private MenuSystem $menu;

    public function __construct(MenuSystem $menusystem)
    {
        parent::__construct($menusystem);
        $this->menu = $menusystem;
    }

    public function collect()
    {
        $menu = $this->menu;
        if (NatObjects::mode() === NatObjects::MODE_POLICY) {
            $menu->getItem('PolicyObjects.CentralSnat')?->setVisibility('delete');
            $menu->getItem('PolicyObjects.VirtualIPs')?->setFixedName(gettext('Virtual IPs'));
        } else {
            $menu->getItem('PolicyObjects.VirtualIPs')?->setFixedName(gettext('DNAT & Virtual IPs'));
        }
    }
}
