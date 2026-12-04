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

namespace OPNsense\Policy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Util;

/**
 * Firewall policies: first match, evaluated per incoming x outgoing interface pair.
 * @package OPNsense\Policy
 */
class Policy extends BaseModel
{
    /**
     * The policy engine is always on: no caller can store it switched off.
     * {@inheritdoc}
     */
    public function serializeToConfig($validateFullModel = false, $disable_validation = false)
    {
        $this->general->enabled = '1';
        return parent::serializeToConfig($validateFullModel, $disable_validation);
    }

    /* prefix of the host aliases managed for FQDN destinations */
    const FQDN_ALIAS_PREFIX = 'pol_fqdn_';
    /* marks the host aliases managed for FQDN destinations, others are never touched or used */
    const FQDN_ALIAS_DESCRIPTION = 'Policy FQDN destination (managed automatically)';

    /**
     * @var array|null cached list of network names known to the firewall (any, interface nets, aliases)
     */
    private static $knownNetworks = null;

    /**
     * @return array names accepted as network reference (special nets, interface nets/addresses, aliases)
     */
    public static function knownNetworks(): array
    {
        if (self::$knownNetworks === null) {
            self::$knownNetworks = ['any', '(self)'];
            foreach (Config::getInstance()->object()->interfaces->children() as $ifname => $ifdetail) {
                self::$knownNetworks[] = $ifname;
                /* \OPNsense\Firewall\Rule only maps "<if>ip" for wan, lan and optX, others would disable the rule */
                if (preg_match('/^(wan|lan|opt[0-9]+)$/', $ifname)) {
                    self::$knownNetworks[] = $ifname . 'ip';
                }
            }
            foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
                if ((string)$alias->type != 'port') {
                    self::$knownNetworks[] = (string)$alias->name;
                }
            }
        }
        return self::$knownNetworks;
    }

    /**
     * @param array $interfaces selected interfaces
     * @return bool "any" combined with other interfaces (not allowed, "any" stands alone like on the reference firewall)
     */
    public static function anyCombined(array $interfaces): bool
    {
        return count($interfaces) > 1 && in_array(FieldTypes\PolicyInterfaceField::ANY, $interfaces, true);
    }

    /**
     * A hostname entered as destination, which is not an address, network or known name.
     * A dot is required, so mistyped alias names are rejected instead of resolved via DNS.
     * @param string $value destination entry
     * @return bool
     */
    public static function isFqdn(string $value): bool
    {
        return strpos($value, '.') !== false &&
            !Util::isIpAddress($value) &&
            !Util::isSubnet($value) &&
            !in_array($value, self::knownNetworks(), true) &&
            Util::isDomain($value);
    }

    /**
     * Deterministic, valid alias name for a FQDN destination (at most 31 characters).
     * The hash of the full name keeps names distinct when sanitising maps several FQDNs to the same
     * text (e.g. "my-site.com" and "my.site.com").
     * @param string $fqdn hostname
     * @return string alias name
     */
    public static function fqdnAliasName(string $fqdn): string
    {
        $fqdn = strtolower($fqdn);
        $sanitised = substr(trim(preg_replace('/[^a-z0-9]+/', '_', $fqdn), '_'), 0, 13);
        return self::FQDN_ALIAS_PREFIX . $sanitised . '_' . substr(md5($fqdn), 0, 8);
    }

    /**
     * @return array lowercase FQDN => alias name, for the managed FQDN aliases holding exactly that hostname
     */
    public static function fqdnAliases(): array
    {
        $result = [];
        foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
            $name = (string)$alias->name;
            if (
                strpos($name, self::FQDN_ALIAS_PREFIX) === 0 &&
                (string)$alias->description == self::FQDN_ALIAS_DESCRIPTION &&
                (string)$alias->type == 'host' &&
                !empty((string)$alias->enabled)
            ) {
                $result[strtolower(trim((string)$alias->content))] = $name;
            }
        }
        return $result;
    }

    /**
     * @return array list of all FQDN destinations used by policies (lowercase, unique)
     */
    public function fqdnDestinations(): array
    {
        $result = [];
        foreach ($this->policies->policy->iterateItems() as $policy) {
            foreach (explode(',', (string)$policy->destination) as $entry) {
                if (self::isFqdn($entry)) {
                    $result[strtolower($entry)] = true;
                }
            }
        }
        $result = array_keys($result);
        sort($result);
        return $result;
    }

    /**
     * @param object $policy policy node
     * @return array profile type (Compatibility::types()) => profile uuid, as stored in the policy
     */
    public static function profileSelections($policy): array
    {
        $result = [];
        foreach (self::PROFILE_FIELDS as $type => $field) {
            $result[$type] = isset($policy->$field) ? (string)$policy->$field : '';
        }
        return $result;
    }

    /* internet service field => direction it needs (PolicyIsdb Resolver::direction()) */
    const ISDB_FIELDS = ['internet_service_dst' => 'destination', 'internet_service_src' => 'source'];

    /**
     * @param object $policy policy node
     * @param string $field internet_service_dst | internet_service_src
     * @return array internet service / group names of the field (empty when not used)
     */
    public static function internetServices($policy, string $field): array
    {
        if (!isset($policy->$field)) {
            return [];
        }
        return array_values(array_unique(array_filter(explode(',', (string)$policy->$field), 'strlen')));
    }

    /**
     * @return bool the Internet Service Database module is installed
     */
    public static function isdbAvailable(): bool
    {
        return class_exists('OPNsense\\PolicyIsdb\\Resolver');
    }

    /**
     * Policies using internet services, for the "Ref." column and the in-use checks of the database page.
     * @return array internet service / group name => list of ['kind', 'name', 'url']
     */
    public static function internetServiceReferences(): array
    {
        $result = [];
        foreach ((new self())->policies->policy->iterateItems() as $uuid => $policy) {
            foreach (array_keys(self::ISDB_FIELDS) as $field) {
                foreach (self::internetServices($policy, $field) as $name) {
                    $result[$name][$uuid] = [
                        'kind' => gettext('Firewall policy'),
                        'name' => sprintf('%s (%s)', (string)$policy->name, (string)$policy->sequence),
                        'url' => '/ui/policy/policy_edit/' . $uuid,
                    ];
                }
            }
        }
        return array_map('array_values', $result);
    }

    /**
     * Internet services of a policy: names known, direction usable on that side, not combined with plain
     * addresses on the same side, destination services also replace the Service field.
     * Services without downloaded data are accepted (the policy then matches nothing, the editor and the
     * list show it), a broken reference is not.
     * @param object $policy policy node
     * @param \OPNsense\Base\Messages\Messages $messages
     * @param object|null $resolver \OPNsense\PolicyIsdb\Resolver, created on first use
     */
    private function validateInternetServices($policy, $messages, &$resolver): void
    {
        foreach (self::ISDB_FIELDS as $field => $direction) {
            $names = self::internetServices($policy, $field);
            if (empty($names)) {
                continue;
            }
            $ref = $policy->$field->__reference;
            if (!self::isdbAvailable()) {
                $messages->appendMessage(new Message(
                    gettext('Internet services are not available on this firewall.'),
                    $ref
                ));
                continue;
            }
            $resolver = $resolver ?? new \OPNsense\PolicyIsdb\Resolver();
            foreach ($names as $name) {
                if (!$resolver->exists($name)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Internet service %s does not exist.'), $name),
                        $ref
                    ));
                } elseif (!in_array($resolver->direction($name), [$direction, 'both'], true)) {
                    $messages->appendMessage(new Message(
                        sprintf(
                            $direction == 'destination' ?
                                gettext('Internet service %s identifies sources and can not be used as destination.') :
                                gettext('Internet service %s identifies destinations and can not be used as source.'),
                            $name
                        ),
                        $ref
                    ));
                }
            }
            if ($direction == 'destination') {
                if ((string)$policy->destination !== 'any' || !$policy->destination_not->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Internet services and destination addresses can not be combined.'),
                        $ref
                    ));
                }
                if (!$policy->services->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('The internet service defines protocols and ports, remove the services.'),
                        $policy->services->__reference
                    ));
                }
            } elseif ((string)$policy->source !== 'any' || !$policy->source_not->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Internet services and source addresses can not be combined.'),
                    $ref
                ));
            }
        }
    }

    /* profile type (PolicySecurity Compatibility) => policy field */
    const PROFILE_FIELDS = [
        'antivirus' => 'av_profile',
        'webfilter' => 'webfilter_profile',
        'dnsfilter' => 'dnsfilter_profile',
        'appcontrol' => 'appcontrol_profile',
        'ips' => 'ips_profile',
        'filefilter' => 'filefilter_profile',
        'ssl' => 'ssl_profile',
        'geoip' => 'geoip_profile',
    ];

    /**
     * Security profiles: matrix, engine availability and profile existence through the framework module
     * (PolicySecurity), DENY policies carry no profiles. Without the framework module only empty
     * selections are accepted.
     * @param object $policy policy node
     * @param \OPNsense\Base\Messages\Messages $messages
     * @param array|null $ctx live context, loaded on first use (engine status, profile lists)
     */
    private function validateProfiles($policy, $messages, &$ctx): void
    {
        $selections = self::profileSelections($policy);
        if (empty(array_filter($selections, 'strlen'))) {
            return;
        }
        $action = (string)$policy->action;
        if ($action != 'accept') {
            foreach (array_filter($selections, 'strlen') as $type => $uuid) {
                $messages->appendMessage(new Message(
                    gettext('Security profiles apply to accepted traffic only, remove them from a DENY policy.'),
                    $policy->{self::PROFILE_FIELDS[$type]}->__reference
                ));
            }
            return;
        }
        if (!class_exists('OPNsense\\PolicySecurity\\Profiles')) {
            $messages->appendMessage(new Message(
                gettext('Security profiles are not available on this firewall.'),
                $policy->inspection_mode->__reference
            ));
            return;
        }
        try {
            $ctx = $ctx ?? \OPNsense\PolicySecurity\Profiles::context();
            $errors = \OPNsense\PolicySecurity\Profiles::validateSelection(
                (string)$policy->inspection_mode,
                $action,
                $selections,
                $ctx
            );
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'firewall policy: security profile validation failed: ' . $e->getMessage());
            $errors = ['mode' => gettext('The security profiles could not be verified, try again.')];
        }
        foreach ($errors as $key => $message) {
            $field = self::PROFILE_FIELDS[$key] ?? 'inspection_mode';
            $messages->appendMessage(new Message((string)$message, $policy->$field->__reference));
        }
    }

    /**
     * {@inheritdoc}
     */
    /**
     * Switching to central NAT is refused while policies use virtual IPs or IP pools (reference behaviour), all
     * of them are listed.
     */
    private function validateNatMode(string $mode, $messages): void
    {
        $conflicts = NatObjects::switchConflicts($mode);
        if (empty($conflicts)) {
            return;
        }
        $items = [];
        foreach ($conflicts as $ref) {
            $items[] = sprintf(
                '%s (%s): %s',
                $ref['name'],
                $ref['sequence'],
                implode(', ', array_merge(
                    array_map(fn($n) => sprintf(gettext('virtual IP %s'), $n), $ref['vips']),
                    array_map(fn($n) => sprintf(gettext('IP pool %s'), $n), $ref['pools'])
                ))
            );
        }
        $messages->appendMessage(new Message(
            sprintf(
                gettext('Central NAT can not be enabled while firewall policies use virtual IPs or IP pools. Remove them from these policies first: %s'),
                implode('; ', $items)
            ),
            $this->general->nat_mode->__reference
        ));
    }

    /**
     * NAT fields of a policy (policy-based NAT mode; NAT46 / NAT64 in both modes)
     */
    private function validateNat($policy, string $mode, $messages): void
    {
        $af = (string)$policy->nat_af;
        if ($af !== '') {
            $this->validateAf($policy, $af, $mode, $messages);
        }
        $uuids = array_values(array_filter(explode(',', (string)$policy->ippools)));
        if (empty($uuids)) {
            if ($mode === NatObjects::MODE_POLICY && (string)$policy->action === 'accept' && !empty((string)$policy->nat) &&
                (string)$policy->nat_pool === 'pool') {
                $messages->appendMessage(new Message(gettext('Select at least one IP pool.'), $policy->ippools->__reference));
            }
            return;
        }
        if ($mode !== NatObjects::MODE_POLICY) {
            $messages->appendMessage(new Message(
                gettext('IP pools can only be selected in policy-based NAT mode, in central NAT mode the Central SNAT table translates.'),
                $policy->ippools->__reference
            ));
            return;
        }
        if ((string)$policy->action !== 'accept' || empty((string)$policy->nat) || (string)$policy->nat_pool !== 'pool') {
            $messages->appendMessage(new Message(
                gettext('IP pools apply to ACCEPT policies with NAT using a dynamic IP pool only.'),
                $policy->ippools->__reference
            ));
            return;
        }
        $pools = NatObjects::pools();
        $seen = [];
        $families = [];
        foreach ($uuids as $uuid) {
            $pool = $pools[$uuid] ?? null;
            if ($pool === null || $pool['family'] === null) {
                continue;
            }
            if (($pool['type'] ?? '') === 'port-block-allocation') {
                $messages->appendMessage(new Message(
                    sprintf(gettext('IP pool %s uses port block allocation, which is not supported.'), $pool['name']),
                    $policy->ippools->__reference
                ));
            }
            /* one pool per IP version and associated interface (SD-WAN: one per member) */
            $key = $pool['family'] . '|' . ($pool['interface'] ?? '');
            if (isset($seen[$key])) {
                $messages->appendMessage(new Message(
                    gettext('Select at most one IPv4 and one IPv6 IP pool per associated interface.'),
                    $policy->ippools->__reference
                ));
            }
            $seen[$key] = true;
            $families[$pool['family']][] = $pool;
        }
        if ($af !== '') {
            /* NAT64: an IPv4 pool with NAT64, NAT46: an IPv6 pool with NAT46 */
            $target = $af === 'nat64' ? 'inet' : 'inet6';
            $usable = array_filter($families[$target] ?? [], fn($p) => !empty($p[$af]));
            if (empty($usable)) {
                $messages->appendMessage(new Message(
                    $af === 'nat64'
                        ? gettext('NAT64 translates to an IPv4 pool: select an IPv4 IP pool with NAT64 enabled.')
                        : gettext('NAT46 translates to an IPv6 pool: select an IPv6 IP pool with NAT46 enabled.'),
                    $policy->ippools->__reference
                ));
            }
            return;
        }
        $wanted = ['inet' => ['inet'], 'inet6' => ['inet6']][(string)$policy->ipprotocol] ?? ['inet', 'inet6'];
        foreach ($wanted as $family) {
            if (!isset($families[$family])) {
                $messages->appendMessage(new Message(
                    $family === 'inet6'
                        ? gettext('The policy matches IPv6 traffic: select an IPv6 IP pool too, or limit the policy to IPv4.')
                        : gettext('The policy matches IPv4 traffic: select an IPv4 IP pool too, or limit the policy to IPv6.'),
                    $policy->ippools->__reference
                ));
            }
        }
    }

    /**
     * NAT46 / NAT64 of a policy
     */
    private function validateAf($policy, string $af, string $mode, $messages): void
    {
        $ref = $policy->nat_af->__reference;
        if ((string)$policy->action !== 'accept') {
            $messages->appendMessage(new Message(gettext('NAT46 / NAT64 applies to ACCEPT policies only.'), $ref));
            return;
        }
        if ($mode === NatObjects::MODE_POLICY && empty((string)$policy->nat)) {
            /* stored but inactive while the NAT switch is off (the choice belongs to the switch) */
            return;
        }
        $family = (string)$policy->ipprotocol;
        if (($af === 'nat64' && $family === 'inet') || ($af === 'nat46' && $family === 'inet6')) {
            $messages->appendMessage(new Message(
                $af === 'nat64'
                    ? gettext('NAT64 translates IPv6 clients: the policy has to match IPv6.')
                    : gettext('NAT46 translates IPv4 clients: the policy has to match IPv4.'),
                $policy->ipprotocol->__reference
            ));
        }
        if (!$policy->internet_service_src->isEmpty() || !$policy->internet_service_dst->isEmpty()) {
            $messages->appendMessage(new Message(gettext('Internet services can not be used with NAT46 / NAT64.'), $ref));
        }
        if (!$policy->destination_not->isEmpty()) {
            $messages->appendMessage(new Message(gettext('A NAT46 / NAT64 destination can not be negated.'), $policy->destination_not->__reference));
        }
        if ($af === 'nat46') {
            $found = false;
            foreach (array_filter(explode(',', (string)$policy->destination), 'strlen') as $entry) {
                $vip = NatObjects::vip($entry);
                if ($vip !== null && $vip['family'] === 'inet' && !empty(NatObjects::vipAltPairs($vip))) {
                    $found = true;
                }
            }
            if (!$found) {
                $messages->appendMessage(new Message(
                    gettext('NAT46 needs a virtual IP mapping to an IPv6 address as destination (IPv4 virtual IP with "Map to IPv6").'),
                    $policy->destination->__reference
                ));
            }
        }
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $fqdn_names = [];
        foreach ($this->fqdnDestinations() as $fqdn) {
            $fqdn_names[self::fqdnAliasName($fqdn)][] = $fqdn;
        }
        $aliases = new Alias();
        $natMode = (string)$this->general->nat_mode === NatObjects::MODE_POLICY ? NatObjects::MODE_POLICY : NatObjects::MODE_CENTRAL;
        if ($this->general->nat_mode->isFieldChanged() || $validateFullModel) {
            $this->validateNatMode($natMode, $messages);
        }
        $securityCtx = null;
        $isdbResolver = null;

        foreach ($this->policies->policy->iterateItems() as $policy) {
            if (!$validateFullModel && !$policy->isFieldChanged()) {
                continue;
            }
            foreach (['srcintf', 'dstintf'] as $field) {
                if (self::anyCombined($policy->$field->getValues())) {
                    $messages->appendMessage(new Message(
                        gettext('Interface "any" can not be combined with other interfaces.'),
                        $policy->$field->__reference
                    ));
                }
            }
            if (!$policy->gateway->isEmpty() && (string)$policy->action != 'accept') {
                $messages->appendMessage(new Message(
                    gettext('A gateway can only be set on ACCEPT policies.'),
                    $policy->gateway->__reference
                ));
            }
            $this->validateProfiles($policy, $messages, $securityCtx);
            $this->validateNat($policy, $natMode, $messages);
            $this->validateInternetServices($policy, $messages, $isdbResolver);
            $destinations = array_filter(explode(',', (string)$policy->destination), 'strlen');
            foreach ($destinations as $entry) {
                if (self::isFqdn($entry)) {
                    $name = self::fqdnAliasName($entry);
                    $alias = $aliases->getByName($name);
                    if (count(array_unique($fqdn_names[$name] ?? [])) > 1) {
                        $messages->appendMessage(new Message(
                            sprintf(
                                gettext('Hostnames %s map to the same alias name.'),
                                implode(', ', $fqdn_names[$name])
                            ),
                            $policy->destination->__reference
                        ));
                    } elseif ($alias !== null && (string)$alias->description != self::FQDN_ALIAS_DESCRIPTION) {
                        $messages->appendMessage(new Message(
                            sprintf(
                                gettext('Alias %s for hostname %s already exists and is not managed by the policies.'),
                                $name,
                                $entry
                            ),
                            $policy->destination->__reference
                        ));
                    }
                } elseif (NatObjects::vip($entry) !== null) {
                    $vip = NatObjects::vip($entry);
                    $afPolicy = (string)$policy->nat_af !== '' && ($natMode !== NatObjects::MODE_POLICY || !empty((string)$policy->nat));
                    /* virtual IPs: policy destination in policy-based NAT mode only (like the reference) */
                    if ($afPolicy) {
                        /* NAT46 / NAT64 (both modes): the mapping to the other IP version */
                        if (empty(NatObjects::vipAltPairs($vip))) {
                            $messages->appendMessage(new Message(
                                sprintf(gettext('Virtual IP %s has no mapping to the other IP version, NAT46 / NAT64 can not use it.'), $entry),
                                $policy->destination->__reference
                            ));
                        }
                    } elseif (trim((string)($vip['mappedip'] ?? '')) === '') {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('Virtual IP %s only maps to the other IP version: use it with NAT46 / NAT64.'), $entry),
                            $policy->destination->__reference
                        ));
                    } elseif ($natMode !== NatObjects::MODE_POLICY) {
                        $messages->appendMessage(new Message(
                            sprintf(
                                gettext('Virtual IP %s can only be used as destination in policy-based NAT mode. In central NAT mode enabled virtual IPs apply on their own: use the mapped address as destination.'),
                                $entry
                            ),
                            $policy->destination->__reference
                        ));
                    } elseif (!$policy->destination_not->isEmpty()) {
                        $messages->appendMessage(new Message(
                            gettext('A virtual IP can not be negated.'),
                            $policy->destination_not->__reference
                        ));
                    }
                } elseif (class_exists('OPNsense\\PolicyLb\\VirtualServers') && \OPNsense\PolicyLb\VirtualServers::byName($entry) !== null) {
                    /* virtual server (module PolicyLb) as destination, see PolicyLb\PolicyCheck */
                    foreach (\OPNsense\PolicyLb\PolicyCheck::destination($policy, $entry, $natMode) as $text) {
                        $messages->appendMessage(new Message($text, $policy->destination->__reference));
                    }
                } elseif (
                    !in_array($entry, self::knownNetworks(), true) &&
                    !Util::isIpAddress($entry) &&
                    !Util::isSubnet($entry)
                ) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is not a valid network, host, alias or hostname.'), $entry),
                        $policy->destination->__reference
                    ));
                }
            }

            foreach (['source' => $policy->source->getValues(), 'destination' => $destinations] as $field => $entries) {
                if (count($entries) > 1 && in_array('any', $entries, true)) {
                    $messages->appendMessage(new Message(
                        gettext('Any can not be combined with other entries.'),
                        $policy->$field->__reference
                    ));
                }
                $not_field = $field . '_not';
                if (count($entries) > 1 && !$policy->$not_field->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Negation is only allowed for a single entry to avoid mis-interpretations.'),
                        $policy->$not_field->__reference
                    ));
                }
            }
        }

        return $messages;
    }
}
