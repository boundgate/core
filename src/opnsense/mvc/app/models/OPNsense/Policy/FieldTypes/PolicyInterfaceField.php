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

namespace OPNsense\Policy\FieldTypes;

use OPNsense\Base\FieldTypes\InterfaceField;
use OPNsense\Base\Validators\CallbackValidator;

/**
 * Interface selection of policies, Local-In policies and central SNAT rules: the configured interfaces plus
 * the reference firewall's "any" (all interfaces, see PolicyCompiler::expandInterfaces()). "any" can not be combined with
 * other entries, the models validate that.
 * @package OPNsense\Policy\FieldTypes
 */
class PolicyInterfaceField extends InterfaceField
{
    const ANY = 'any';
    /** SD-WAN zones (module PolicySdwan) as interfaces: "sdwan:<zone name>", see PolicyCompiler::expandInterfaces() */
    const ZONE_PREFIX = 'sdwan:';

    /** @var bool offer the SD-WAN zones (<SdwanZones>Y</SdwanZones>) */
    private $sdwanZones = false;

    /** @var bool SD-WAN member interfaces are exclusive to their zone (<SdwanExclusive>Y</SdwanExclusive>) */
    private $sdwanExclusive = false;

    /** interface zones (PolicyNet) as interfaces: "zone:<name>", see \OPNsense\PolicyNet\Zones */
    const IFZONE_PREFIX = 'zone:';

    /** @var bool offer the interface zones (<InterfaceZones>Y</InterfaceZones>) */
    private $interfaceZones = false;

    /** @var bool interface zone members are exclusive to their zone (<ZoneExclusive>Y</ZoneExclusive>) */
    private $zoneExclusive = false;

    /** IPsec dial-up tunnels (PolicyVpn\Dialup) as interfaces: "vpn:<tunnel name>", enc0 restricted to their clients */
    const VPN_PREFIX = 'vpn:';

    /** @var bool offer the IPsec dial-up tunnels (<VpnInterfaces>Y</VpnInterfaces>) */
    private $vpnInterfaces = false;

    /**
     * @param string $value Y / N
     */
    public function setVpnInterfaces($value)
    {
        $this->vpnInterfaces = trim(strtoupper((string)$value)) == 'Y';
    }

    /** @var array|null zone names, loaded once per request */
    private static $zoneNames = null;

    /**
     * @param string $value Y / N
     */
    public function setSdwanZones($value)
    {
        $this->sdwanZones = trim(strtoupper((string)$value)) == 'Y';
    }

    /**
     * @param string $value Y / N
     */
    public function setSdwanExclusive($value)
    {
        $this->sdwanExclusive = trim(strtoupper((string)$value)) == 'Y';
    }

    /**
     * @param string $value Y / N
     */
    public function setInterfaceZones($value)
    {
        $this->interfaceZones = trim(strtoupper((string)$value)) == 'Y';
    }

    /**
     * @param string $value Y / N
     */
    public function setZoneExclusive($value)
    {
        $this->zoneExclusive = trim(strtoupper((string)$value)) == 'Y';
    }

    /**
     * @return array interface key => interface zone name of the zone members
     */
    private static function ifzoneMembers(): array
    {
        return class_exists('OPNsense\\PolicyNet\\Zones') ? \OPNsense\PolicyNet\Zones::memberZones() : [];
    }

    /**
     * @return array interface key => zone name of the SD-WAN members, empty without the module
     */
    private static function memberZones(): array
    {
        return class_exists('OPNsense\\PolicySdwan\\Exclusivity') ? \OPNsense\PolicySdwan\Exclusivity::memberZones() : [];
    }

    /**
     * Member interfaces are not offered (only the zone), unless already selected (references from before).
     * @inheritdoc
     */
    public function getNodeData()
    {
        $data = parent::getNodeData();
        $hidden = array_merge(
            $this->sdwanExclusive ? array_keys(self::memberZones()) : [],
            $this->zoneExclusive ? array_keys(self::ifzoneMembers()) : []
        );
        if (!empty($hidden) && is_array($data)) {
            foreach ($hidden as $ifkey) {
                if (isset($data[$ifkey]) && empty($data[$ifkey]['selected'])) {
                    unset($data[$ifkey]);
                }
            }
        }
        return $data;
    }

    /**
     * Newly added member interfaces are refused ("use the zone"); references that were saved before stay valid.
     * @inheritdoc
     */
    public function getValidators()
    {
        $validators = parent::getValidators();
        if ($this->sdwanExclusive && $this->isFieldChanged()) {
            /* a new item has no saved value (its initial value is the first one offered) */
            $before = $this->internalInitialValue === true ? [] : array_filter(explode(',', $this->getInitialValue()), 'strlen');
            $members = self::memberZones();
            $added = array_diff($this->getValues(), $before);
            $refused = array_values(array_filter($added, fn($v) => isset($members[$v])));
            if (!empty($refused)) {
                $validators[] = new CallbackValidator(['callback' => function () use ($refused) {
                    return array_map(fn($v) => \OPNsense\PolicySdwan\Exclusivity::message($v), $refused);
                }]);
            }
        }
        if ($this->zoneExclusive && $this->isFieldChanged()) {
            $before = $this->internalInitialValue === true ? [] : array_filter(explode(',', $this->getInitialValue()), 'strlen');
            $members = self::ifzoneMembers();
            $refused = array_values(array_filter(array_diff($this->getValues(), $before), fn($v) => isset($members[$v])));
            if (!empty($refused)) {
                $validators[] = new CallbackValidator(['callback' => function () use ($refused) {
                    return array_map(fn($v) => \OPNsense\PolicyNet\Zones::message($v), $refused);
                }]);
            }
        }
        return $validators;
    }

    /**
     * @return array SD-WAN zone names, empty when the module is not installed
     */
    public static function zoneNames(): array
    {
        if (self::$zoneNames === null) {
            self::$zoneNames = [];
            if (class_exists('OPNsense\\PolicySdwan\\PolicySdwan')) {
                try {
                    self::$zoneNames = array_values((new \OPNsense\PolicySdwan\PolicySdwan())->zoneNames());
                } catch (\Throwable $e) {
                    self::$zoneNames = [];
                }
            }
        }
        return self::$zoneNames;
    }

    protected function actionPostLoadingEvent()
    {
        parent::actionPostLoadingEvent();
        /* a key no interface can have: "any" is no valid interface identifier (lan, wan, optN, groups) */
        $zones = [];
        if ($this->sdwanZones) {
            foreach (self::zoneNames() as $name) {
                $zones[self::ZONE_PREFIX . $name] = $name;
            }
        }
        if ($this->interfaceZones && class_exists('OPNsense\\PolicyNet\\Zones')) {
            foreach (\OPNsense\PolicyNet\Zones::byName() as $name => $uuid) {
                $zones[self::IFZONE_PREFIX . $name] = $name;
            }
        }
        $vpn = [];
        if ($this->vpnInterfaces && class_exists('OPNsense\\PolicyVpn\\Dialup')) {
            foreach (\OPNsense\PolicyVpn\Dialup::interfaces() as $key => $info) {
                $vpn[$key] = $info['name'];
            }
        }
        $this->internalOptionList = [self::ANY => gettext('any')] + $zones + $this->internalOptionList + $vpn;
    }
}
