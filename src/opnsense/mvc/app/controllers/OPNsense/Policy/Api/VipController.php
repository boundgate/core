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

namespace OPNsense\Policy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\Policy\IpVersions;
use OPNsense\Policy\NatObjects;

/**
 * Virtual IPs (static destination NAT), changes are applied right away (filter reload, see AutoApply)
 *   search_vip / get_vip / add_vip / set_vip / del_vip / toggle_vip    CRUD, rows with "family", "refs", "mode"
 * @package OPNsense\Policy\Api
 */
class VipController extends ApiMutableModelControllerBase
{
    use AutoApplyTrait;

    protected static $internalModelName = 'vip';
    protected static $internalModelClass = 'OPNsense\Policy\Vip';

    public function searchVipAction()
    {
        $refs = NatObjects::vipReferences();
        $result = $this->searchBase('vips.vip', null, 'name');
        foreach ($result['rows'] as &$row) {
            $row['family'] = NatObjects::family(preg_split('#[-/]#', (string)($row['extip'] ?? ''))[0]) ?? '';
            $row['alt_family'] = NatObjects::family(preg_split('#[-/]#', (string)($row['mappedip_alt'] ?? ''))[0]) ?? '';
            $row['refs'] = $refs[$row['name']] ?? [];
        }
        unset($row);
        $result['nat_mode'] = NatObjects::mode();
        return $result;
    }

    public function getVipAction($uuid = null)
    {
        return $this->getBase('vip', 'vips.vip', $uuid);
    }

    public function addVipAction()
    {
        /* IP versions (System > Settings): no new virtual IPs of a turned off version (the NAT46 / NAT64 mapping to the
           other version, mappedip_alt, is not checked: an IPv6 virtual IP of an IPv4 server serves IPv6-only clients) */
        $post = $this->request->getPost('vip');
        $error = is_array($post) ? IpVersions::newObjectError([(string)($post['extip'] ?? ''), (string)($post['mappedip'] ?? '')]) : null;
        if ($error !== null) {
            return ['result' => 'failed', 'validations' => ['vip.extip' => $error]];
        }
        return $this->addBase('vip', 'vips.vip');
    }

    public function setVipAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('vips.vip.' . $uuid);
        $old = $node !== null ? (string)$node->name : null;
        $post = $this->request->getPost('vip');
        if ($old !== null && is_array($post) && isset($post['name']) && $post['name'] !== $old &&
            (!empty(NatObjects::vipReferences()[$old] ?? []) || \OPNsense\Policy\References::count('vip', (string)$uuid) > 0)) {
            /* policies name the virtual IP: a rename would orphan them */
            return ['result' => 'failed', 'validations' => [
                'vip.name' => gettext('The virtual IP is used by firewall policies, it can not be renamed.')
            ]];
        }
        return $this->setBase('vip', 'vips.vip', $uuid);
    }

    /**
     * status (central NAT mode): on, off or flip
     */
    public function toggleVipAction($uuid, $enabled = null)
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $node = $this->getModel()->getNodeByReference('vips.vip.' . $uuid);
            if ($node !== null) {
                $value = $enabled === '0' || $enabled === '1' ? $enabled : ((string)$node->status === '1' ? '0' : '1');
                $node->status = $value;
                $this->save(false, true);
                $result['result'] = $value === '1' ? 'Enabled' : 'Disabled';
            }
        }
        return $result;
    }

    public function delVipAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('vips.vip.' . $uuid);
        $refs = $node !== null ? (NatObjects::vipReferences()[(string)$node->name] ?? []) : [];
        if (!empty($refs)) {
            return ['result' => 'failed', 'message' => sprintf(
                gettext('The virtual IP is used by firewall policies: %s'),
                implode(', ', array_map(fn($r) => sprintf('%s (%s)', $r['name'], $r['sequence']), $refs))
            )];
        }
        /* everything else (shared where-used index: central SNAT targets, groups, ...) */
        if (($refused = \OPNsense\Policy\References::refusal('vip', (string)$uuid)) !== null) {
            return $refused;
        }
        return $this->delBase('vips.vip', $uuid);
    }
}
