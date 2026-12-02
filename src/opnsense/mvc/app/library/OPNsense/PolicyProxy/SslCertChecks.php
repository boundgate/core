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

namespace OPNsense\PolicyProxy;

/**
 * One SSL/SSH inspection profile for both policy modes.
 *
 * The profile itself lives in //OPNsense/PolicyProxy/sslprofiles/ssl (inspection method, CA, untrusted
 * certificates, exemptions). Its certificate checks (malicious / expired certificates, outdated TLS, server name
 * lists, QUIC, fail mode) are kept in a certificate inspection profile of the IPS module with the SAME uuid
 * (//OPNsense/PolicyIps/certprofiles/profile), which is what flow-based policies run in their inspection
 * instance. A policy's ssl_profile therefore stays valid in either inspection mode.
 *
 * sync() keeps the pairs consistent: profiles with method "certificate" have a twin (name, comments and exempt
 * addresses copied from the profile), the others have none. Certificate inspection profiles without a
 * matching SSL/SSH profile (configurations from before the merge) are adopted: merged into the SSL/SSH profile of
 * the same name (policy references rewritten), or turned into an SSL/SSH profile of their own with their uuid.
 * @package OPNsense\PolicyProxy
 */
class SslCertChecks
{
    /** fields of the certificate check part, as offered by the SSL/SSH editor (prefixed with "cert_") */
    const FIELDS = ['bad_cert', 'expired', 'legacy_tls', 'no_sni', 'quic', 'sni_block', 'sni_monitor', 'fail_mode'];

    /** factory values of the checks (as the IPS module's own certificate-inspection profile) */
    const DEFAULTS = [
        'bad_cert' => 'block', 'expired' => 'block', 'legacy_tls' => 'allow', 'no_sni' => 'allow', 'quic' => 'allow',
        'sni_block' => '', 'sni_monitor' => '', 'sni_exempt' => '', 'fail_mode' => 'open',
    ];

    const PREFIX = 'cert_';

    /** @return bool the IPS module (certificate checks) is installed */
    public static function available(): bool
    {
        return class_exists('OPNsense\\PolicyIps\\PolicyIps');
    }

    /**
     * @return bool the inspection method uses the certificate checks (flow-based policies; full SSL inspection
     *              needs proxy-based policies, which do not run these checks)
     */
    public static function usesChecks(string $mode): bool
    {
        return $mode === 'certificate';
    }

    /**
     * host names of an exemption list (comma or newline separated) in the form the IPS model accepts
     * @return string[]
     */
    public static function hosts(string $raw): array
    {
        $result = [];
        foreach (preg_split('/[\s,]+/', $raw) as $item) {
            $item = strtolower(trim($item));
            if ($item !== '' && preg_match('/^[a-z0-9*.-]+$/', $item) && !in_array($item, $result, true)) {
                $result[] = $item;
            }
        }
        return $result;
    }

    /**
     * checks of a profile in the shape of the model (getNodes(): option fields with their choices), "cert_" keys
     * @param string|null $uuid SSL/SSH profile uuid, null: defaults
     */
    public static function record(?string $uuid): array
    {
        if (!self::available()) {
            return [];
        }
        $ips = new \OPNsense\PolicyIps\PolicyIps();
        $node = $uuid !== null ? $ips->getNodeByReference('certprofiles.profile.' . $uuid) : null;
        if ($node === null) {
            /* defaults of a new twin (not saved) */
            $node = $ips->certprofiles->profile->Add();
            $node->setNodes(self::DEFAULTS);
        }
        $result = [];
        $nodes = $node->getNodes();
        foreach (self::FIELDS as $field) {
            $result[self::PREFIX . $field] = $nodes[$field] ?? '';
        }
        return $result;
    }

    /**
     * take the "cert_" values out of a posted profile
     * @return array [profile values without them, checks (field => value)]
     */
    public static function split(array $posted): array
    {
        $checks = [];
        foreach (self::FIELDS as $field) {
            if (array_key_exists(self::PREFIX . $field, $posted)) {
                $value = $posted[self::PREFIX . $field];
                $checks[$field] = is_array($value) ? implode(',', $value) : (string)$value;
                unset($posted[self::PREFIX . $field]);
            }
        }
        foreach (['sni_block', 'sni_monitor'] as $field) {
            if (isset($checks[$field])) {
                $checks[$field] = implode(',', self::hosts($checks[$field]));
            }
        }
        return [$posted, $checks];
    }

    /**
     * validate checks without saving
     * @return array validation messages, key "cert_<field>" => message
     */
    public static function validate(array $checks): array
    {
        if (!self::available() || empty($checks)) {
            return [];
        }
        $ips = new \OPNsense\PolicyIps\PolicyIps();
        $node = $ips->certprofiles->profile->Add();
        $node->setNodes(array_merge(self::DEFAULTS, ['name' => 'validate'], $checks));
        $result = [];
        foreach ($ips->performValidation() as $msg) {
            $field = substr((string)$msg->getField(), strrpos((string)$msg->getField(), '.') + 1);
            if (in_array($field, self::FIELDS, true)) {
                $result[self::PREFIX . $field] = (string)$msg->getMessage();
            }
        }
        return $result;
    }

    /**
     * drop the certificate checks of deleted profiles (before sync(), which would adopt them as profiles)
     * @param string[] $uuids
     * @return bool something changed (serialized to the configuration, not saved)
     */
    public static function remove(array $uuids): bool
    {
        if (!self::available()) {
            return false;
        }
        $ips = new \OPNsense\PolicyIps\PolicyIps();
        $changed = false;
        foreach ($uuids as $uuid) {
            if ($ips->getNodeByReference('certprofiles.profile.' . $uuid) !== null) {
                $ips->certprofiles->profile->del($uuid);
                $changed = true;
            }
        }
        if ($changed) {
            $ips->serializeToConfig(false, true);
        }
        return $changed;
    }

    /**
     * keep the certificate check twins consistent (see class comment), store the checks of one profile
     * @param string|null $uuid SSL/SSH profile whose checks are given
     * @param array $checks field => value for $uuid
     * @param \OPNsense\PolicyProxy\PolicyProxy|null $proxy model to use (default: the configuration)
     * @return bool something changed (models serialized to the configuration, not saved)
     */
    public static function sync(?string $uuid = null, array $checks = [], $proxy = null): bool
    {
        if (!self::available()) {
            return false;
        }
        $proxy = $proxy ?? new PolicyProxy();
        $ips = new \OPNsense\PolicyIps\PolicyIps();
        $proxyChanged = false;
        $ipsChanged = false;
        $moved = [];

        $profiles = [];
        $byName = [];
        foreach ($proxy->sslprofiles->ssl->iterateItems() as $puuid => $node) {
            $profiles[$puuid] = $node;
            $byName[strtolower((string)$node->name)] = $puuid;
        }
        $twins = [];
        foreach ($ips->certprofiles->profile->iterateItems() as $cuuid => $node) {
            $twins[$cuuid] = $node;
        }

        /* certificate inspection profiles from before the merge */
        foreach ($twins as $cuuid => $cert) {
            if (isset($profiles[$cuuid])) {
                continue;
            }
            $values = self::values($cert);
            $puuid = $byName[strtolower((string)$cert->name)] ?? null;
            $target = $puuid !== null ? $profiles[$puuid] : null;
            $same = true;
            foreach (self::DEFAULTS as $field => $default) {
                $same = $same && ($values[$field] ?? '') === $default;
            }
            if (
                $target !== null && !isset($twins[$puuid]) && self::usesChecks((string)$target->mode) &&
                (empty((string)$target->builtin) || $same)
            ) {
                /* same name: one profile, the checks move to the SSL/SSH profile's uuid */
                $twin = $ips->certprofiles->profile->add($puuid);
                $twin->setNodes(array_merge($values, ['name' => (string)$target->name,
                    'description' => (string)$target->description]));
                $twins[$puuid] = $twin;
                if (empty((string)$target->builtin) && $values['sni_exempt'] !== '') {
                    $target->exempt_hosts = implode("\n", array_unique(array_merge(
                        self::hosts((string)$target->exempt_hosts),
                        self::hosts($values['sni_exempt'])
                    )));
                    $proxyChanged = true;
                }
                $ips->certprofiles->profile->del($cuuid);
                unset($twins[$cuuid]);
                $moved[$cuuid] = $puuid;
                $ipsChanged = true;
                continue;
            }
            /* a profile of its own (same uuid, policies keep their reference) */
            $name = (string)$cert->name;
            for ($i = 1; isset($byName[strtolower($name)]); $i++) {
                $suffix = $i == 1 ? '-flow' : '-flow' . $i;
                $name = substr((string)$cert->name, 0, 35 - strlen($suffix)) . $suffix;
            }
            $node = $proxy->sslprofiles->ssl->add($cuuid);
            $node->setNodes([
                'name' => $name, 'builtin' => '0', 'mode' => 'certificate', 'untrusted' => 'block',
                'exempt_categories' => '', 'exempt_hosts' => implode("\n", self::hosts($values['sni_exempt'])),
                'description' => (string)$cert->description,
            ]);
            $profiles[$cuuid] = $node;
            $byName[strtolower($name)] = $cuuid;
            $proxyChanged = true;
        }

        /* one twin per profile with certificate checks, name / comments / exemptions follow the profile */
        foreach ($profiles as $puuid => $profile) {
            if (!self::usesChecks((string)$profile->mode)) {
                if (isset($twins[$puuid])) {
                    $ips->certprofiles->profile->del($puuid);
                    unset($twins[$puuid]);
                    $ipsChanged = true;
                }
                continue;
            }
            $twin = $twins[$puuid] ?? null;
            $wanted = [
                'name' => (string)$profile->name,
                'description' => (string)$profile->description,
                'sni_exempt' => implode(',', self::hosts((string)$profile->exempt_hosts)),
            ];
            if ($twin === null) {
                $twin = $ips->certprofiles->profile->add($puuid);
                $twin->setNodes(self::DEFAULTS);
                $twins[$puuid] = $twin;
                $ipsChanged = true;
            }
            if ($puuid === $uuid && !empty($checks) && empty((string)$profile->builtin)) {
                $wanted = array_merge(array_intersect_key($checks, array_flip(self::FIELDS)), $wanted);
            }
            $current = self::values($twin);
            foreach ($wanted as $field => $value) {
                if ((string)($current[$field] ?? '') !== (string)$value) {
                    $twin->$field = $value;
                    $ipsChanged = true;
                }
            }
        }
        foreach (array_keys($twins) as $cuuid) {
            if (!isset($profiles[$cuuid])) {
                $ips->certprofiles->profile->del($cuuid);
                $ipsChanged = true;
            }
        }

        if (!empty($moved) && class_exists('OPNsense\\Policy\\Policy')) {
            $policy = new \OPNsense\Policy\Policy();
            $policyChanged = false;
            foreach ($policy->policies->policy->iterateItems() as $node) {
                $current = (string)$node->ssl_profile;
                if (isset($moved[$current])) {
                    $node->ssl_profile = $moved[$current];
                    $policyChanged = true;
                }
            }
            if ($policyChanged) {
                $policy->serializeToConfig(false, true);
            }
        }
        if ($proxyChanged) {
            $proxy->serializeToConfig(false, true);
        }
        if ($ipsChanged) {
            $ips->serializeToConfig(false, true);
        }
        return $proxyChanged || $ipsChanged || !empty($moved);
    }

    /** @return array plain values of a certificate inspection profile node */
    private static function values($node): array
    {
        $result = [];
        foreach (array_keys(self::DEFAULTS) as $field) {
            $result[$field] = (string)$node->$field;
        }
        return $result;
    }
}
