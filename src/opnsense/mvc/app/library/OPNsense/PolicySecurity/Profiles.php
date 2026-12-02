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

namespace OPNsense\PolicySecurity;

/**
 * Aggregates the profiles of the engine modules (IPS, web proxy, DNS) per profile type.
 *
 * Per source (see sources()), in this order:
 *  1. provider class OPNsense\<Module>\SecurityProfiles (SecurityProfilesProvider), profiles($type)
 *  2. the module's list endpoint, invoked in process by the API controller (a callable is passed in)
 * A source whose module is not installed is skipped; a type without any installed source is reported as
 * missing (null) so validation can tell "not installed" from "profile not found".
 * @package OPNsense\PolicySecurity
 */
class Profiles
{
    /**
     * Where each type's profiles come from. "variant" is assigned to rows that do not report one.
     * "library": [class, static method, result key] of an engine library function that lists the profiles
     * without a controller; "model": [model class, ArrayField path, variant field or null] read directly
     * (both used when the module has no provider class, before the endpoint). "modes" restricts the rows
     * of a source to inspection modes (rows that report their own modes keep them).
     * @return array type => [['module', 'endpoint', 'variant', ('modes'), ('library'), ('model')], ...]
     */
    public static function sources()
    {
        return [
            'antivirus' => [
                ['module' => 'PolicyProxy', 'endpoint' => '/api/policy_proxy/antivirus/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyProxy\\PolicyProxy', 'antiviruses.antivirus', null]],
            ],
            'webfilter' => [
                ['module' => 'PolicyProxy', 'endpoint' => '/api/policy_proxy/webfilter/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyProxy\\PolicyProxy', 'webfilters.webfilter', null]],
            ],
            'dnsfilter' => [
                ['module' => 'PolicyDns', 'endpoint' => '/api/policy_dns/profiles/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyDns\\PolicyDns', 'profiles.profile', null]],
            ],
            'appcontrol' => [
                ['module' => 'PolicyAppControl', 'endpoint' => '/api/policy_appcontrol/profiles/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyAppControl\\PolicyAppControl', 'profiles.profile', null]],
            ],
            'filefilter' => [
                ['module' => 'PolicyProxy', 'endpoint' => '/api/policy_proxy/filefilter/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyProxy\\PolicyProxy', 'filefilters.filefilter', null]],
            ],
            'geoip' => [
                ['module' => 'PolicyGeo', 'endpoint' => '/api/policy_geo/profiles/list', 'variant' => null,
                    'model' => ['OPNsense\\PolicyGeo\\PolicyGeo', 'profiles.profile', null]],
            ],
            'ips' => [
                ['module' => 'PolicyIps', 'endpoint' => '/api/policy_ips/ips/list', 'variant' => null,
                    'library' => ['OPNsense\\PolicyIps\\Engine', 'profileOptions', 'ips']],
            ],
            'ssl' => [
                /* flow-based policies: certificate inspection of the IPS module */
                ['module' => 'PolicyIps', 'endpoint' => '/api/policy_ips/certificate/list', 'variant' => 'certificate',
                    'modes' => ['flow'], 'library' => ['OPNsense\\PolicyIps\\Engine', 'profileOptions', 'cert']],
                /* proxy-based policies: the proxy's profiles (no inspection / certificate / deep, field "mode") */
                ['module' => 'PolicyProxy', 'endpoint' => '/api/policy_proxy/ssl/list', 'variant' => 'deep',
                    'modes' => ['proxy'], 'model' => ['OPNsense\\PolicyProxy\\PolicyProxy', 'sslprofiles.ssl', 'mode']],
            ],
        ];
    }

    /**
     * Call a method of a module's provider class, if there is one.
     * @param string $module e.g. PolicyIps
     * @param string $method profiles | status
     * @param array $args
     * @return mixed|null null when there is no provider or the call failed
     */
    public static function providerCall($module, $method, array $args)
    {
        if (!preg_match('/^[A-Za-z0-9]+$/', $module)) {
            return null;
        }
        $class = "OPNsense\\{$module}\\SecurityProfiles";
        try {
            if (!class_exists($class) || !method_exists($class, $method)) {
                return null;
            }
            $ref = new \ReflectionMethod($class, $method);
            return $ref->isStatic() ? $class::$method(...$args) : (new $class())->$method(...$args);
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, sprintf('policy_security: %s::%s failed: %s', $class, $method, $e->getMessage()));
            return null;
        }
    }

    /**
     * Call a static list function of an engine library (results memoized per request, failures retried).
     * @param array $spec [class, method, result key or null]
     * @return mixed|null
     */
    public static function libraryCall(array $spec)
    {
        static $memo = [];
        [$class, $method, $key] = $spec + [null, null, null];
        $id = $class . '::' . $method;
        if (!isset($memo[$id])) {
            try {
                $memo[$id] = class_exists($class) && method_exists($class, $method) ? $class::$method() : null;
            } catch (\Throwable $e) {
                syslog(LOG_WARNING, sprintf('policy_security: %s failed: %s', $id, $e->getMessage()));
                $memo[$id] = null;
            }
        }
        $data = $memo[$id];
        if ($key !== null) {
            return is_array($data) && isset($data[$key]) ? $data[$key] : null;
        }
        return $data;
    }

    /**
     * Read profile rows straight from an engine model (name, description, enabled, variant field).
     * @param array $spec [model class, ArrayField path, variant field or null]
     * @return array|null rows, null when the model is not available
     */
    public static function modelRows(array $spec)
    {
        [$class, $path, $variantField] = $spec + [null, null, null];
        try {
            if (!class_exists($class)) {
                return null;
            }
            $node = (new $class())->getNodeByReference($path);
            if ($node === null || !method_exists($node, 'iterateItems')) {
                return null;
            }
            $rows = [];
            foreach ($node->iterateItems() as $uuid => $item) {
                $row = ['uuid' => $uuid, 'name' => (string)$item->name, 'description' => (string)$item->description];
                if (isset($item->enabled)) {
                    $row['enabled'] = (string)$item->enabled;
                }
                if ($variantField !== null && isset($item->$variantField)) {
                    $row['variant'] = (string)$item->$variantField;
                }
                $rows[] = $row;
            }
            return $rows;
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, sprintf('policy_security: reading %s %s failed: %s', $class, $path, $e->getMessage()));
            return null;
        }
    }

    /**
     * Normalize a provider / endpoint result into profile rows.
     * Accepts a list, {rows: [...]}, {items: [...]}, or a map uuid => row; per row the keys uuid | id | value,
     * name | label, description | comment, variant, modes (list or "flow,proxy"), available, reason,
     * enabled ("0" = disabled: listed, not selectable).
     * @param mixed $data
     * @param string|null $variant default variant for rows without one
     * @return array list of ['uuid', 'name', 'description', ('variant'), ('modes'), ('available'), ('reason')]
     */
    public static function normalize($data, $variant = null)
    {
        if (!is_array($data)) {
            return [];
        }
        foreach (['rows', 'items', 'profiles'] as $key) {
            if (isset($data[$key]) && is_array($data[$key])) {
                $data = $data[$key];
                break;
            }
        }
        $rows = [];
        foreach ($data as $key => $row) {
            if (!is_array($row)) {
                continue;
            }
            $uuid = (string)($row['uuid'] ?? $row['id'] ?? $row['value'] ?? (is_string($key) ? $key : ''));
            if ($uuid === '') {
                continue;
            }
            $entry = [
                'uuid' => $uuid,
                'name' => (string)($row['name'] ?? $row['label'] ?? $uuid),
                'description' => (string)($row['description'] ?? $row['comment'] ?? ''),
            ];
            $rowVariant = $row['variant'] ?? $variant;
            if ($rowVariant !== null && $rowVariant !== '') {
                $entry['variant'] = (string)$rowVariant;
            }
            if (!empty($row['modes'])) {
                $modes = is_array($row['modes']) ? $row['modes'] : explode(',', (string)$row['modes']);
                $entry['modes'] = array_values(array_intersect(Compatibility::MODES, array_map('trim', $modes)));
            }
            if (isset($row['available'])) {
                $entry['available'] = !in_array($row['available'], [false, 0, '0', ''], true);
            }
            if (!empty($row['reason'])) {
                $entry['reason'] = (string)$row['reason'];
            }
            if (isset($row['enabled']) && in_array($row['enabled'], [false, 0, '0'], true)) {
                $entry['available'] = false;
                $entry['reason'] = $entry['reason'] ?? gettext('This profile is disabled.');
            }
            $rows[] = $entry;
        }
        return $rows;
    }

    /**
     * Collect the profiles of every type from the installed engine modules.
     * @param callable|null $endpointCaller fn(string $endpoint): mixed|null, in process call of a list endpoint
     * @param callable|null $moduleInstalled fn(string $module): bool (tests), default Engines::moduleInstalled
     * @param array|null $unread out: types with an installed source that could not be read (no provider,
     *                   library, model or endpoint answered), their list may be incomplete
     * @return array type => rows, or null for types without any installed source
     */
    public static function collect($endpointCaller = null, $moduleInstalled = null, &$unread = null)
    {
        $unread = [];
        $moduleInstalled = $moduleInstalled ?? [Engines::class, 'moduleInstalled'];
        $result = [];
        foreach (self::sources() as $type => $sources) {
            $rows = null;
            foreach ($sources as $source) {
                if (!$moduleInstalled($source['module'])) {
                    continue;
                }
                $rows = $rows ?? [];
                $data = self::providerCall($source['module'], 'profiles', [$type]);
                if ($data === null && !empty($source['library'])) {
                    $data = self::libraryCall($source['library']);
                }
                if ($data === null && !empty($source['model'])) {
                    $data = self::modelRows($source['model']);
                }
                if ($data === null && $endpointCaller !== null) {
                    $data = $endpointCaller($source['endpoint']);
                }
                if ($data === null) {
                    $unread[$type] = true;
                }
                foreach (self::normalize($data, $source['variant']) as $row) {
                    if (!empty($source['modes']) && empty($row['modes'])) {
                        $row['modes'] = $source['modes'];
                    }
                    /*
                     * the same profile from two sources (SSL/SSH certificate inspection: the proxy's profile and its
                     * flow-based twin of the IPS module share the uuid): usable in the modes of both
                     */
                    $prev = $rows[$row['uuid']] ?? null;
                    if ($prev !== null && !empty($prev['modes']) && !empty($row['modes'])) {
                        $row['modes'] = array_values(array_unique(array_merge($prev['modes'], $row['modes'])));
                    }
                    $rows[$row['uuid']] = $row;
                }
            }
            if ($rows !== null) {
                $rows = array_values($rows);
                usort($rows, fn($a, $b) => strcasecmp($a['name'], $b['name']));
            }
            $result[$type] = $rows;
        }
        return $result;
    }

    /**
     * Selectable profiles per type for a policy with this mode / action (the policy editor's options).
     * Hidden types and hidden profiles (e.g. deep inspection in flow mode) are left out; limited ones carry
     * the limitation as reason, unavailable ones available=false and the install hint as reason.
     * @param string $mode
     * @param string $action
     * @param array $engines Engines::status()
     * @param array $profiles collect()
     * @return array type => [['uuid', 'name', 'description', 'available', 'reason', ('variant')], ...]
     */
    public static function listFor($mode, $action, array $engines, array $profiles)
    {
        $result = [];
        foreach (array_keys(Compatibility::types()) as $type) {
            $cell = Compatibility::resolve($type, $mode, $action, $engines);
            if ($cell['state'] === Compatibility::HIDDEN) {
                continue;
            }
            $list = [];
            foreach ($profiles[$type] ?? [] as $row) {
                $variant = $row['variant'] ?? null;
                $rowCell = $variant !== null ? Compatibility::resolve($type, $mode, $action, $engines, $variant) : $cell;
                if ($rowCell['state'] === Compatibility::HIDDEN) {
                    continue;
                }
                if (!empty($row['modes']) && !in_array($mode, $row['modes'], true)) {
                    continue;
                }
                $available = $rowCell['available'] && ($row['available'] ?? true);
                if (!$rowCell['available']) {
                    $reason = $rowCell['unavailable_reason'];
                } elseif (!$available) {
                    $reason = $row['reason'] ?? gettext('This profile can not be used at the moment.');
                } else {
                    $reason = $rowCell['reason'];
                }
                $entry = [
                    'uuid' => $row['uuid'],
                    'name' => $row['name'],
                    'description' => $row['description'],
                    'available' => $available,
                    'reason' => $reason,
                ];
                if ($variant !== null) {
                    $entry['variant'] = $variant;
                }
                $list[] = $entry;
            }
            $result[$type] = $list;
        }
        return $result;
    }

    /**
     * Live context: engine status and profiles (for validation outside a controller, e.g. the policy model).
     * Without an endpoint caller provider classes, engine libraries and models are used.
     * @param callable|null $endpointCaller
     * @return array ['engines' => ..., 'profiles' => ..., 'unread' => [types whose list could not be read]]
     */
    public static function context($endpointCaller = null)
    {
        $profiles = self::collect($endpointCaller, null, $unread);
        return ['engines' => Engines::status(), 'profiles' => $profiles, 'unread' => array_keys($unread)];
    }

    /**
     * Convenience for the policy model: validate against the live box.
     * Every type with an installed engine module is checked for existence (an empty list means "profile not
     * found"); only a type whose list could not be read at all (logged) skips the existence check.
     * @param string $mode
     * @param string $action
     * @param array $selections type => uuid
     * @param array|null $ctx context() (tests), default the live box
     * @return array field => message, see Compatibility::validateSelection()
     */
    public static function validateSelection($mode, $action, array $selections, $ctx = null)
    {
        $ctx = $ctx ?? self::context();
        $errors = Compatibility::validateSelection($mode, $action, $selections, $ctx['engines'], null);
        if (!empty($errors)) {
            return $errors;
        }
        $unread = array_flip($ctx['unread'] ?? []);
        foreach (array_keys($unread) as $type) {
            if (!empty($selections[$type])) {
                syslog(LOG_WARNING, sprintf('policy_security: %s profiles could not be read, not verified', $type));
            }
        }
        /* not installed (null) is already rejected by the engine check above, keep only the readable lists */
        $known = array_filter($ctx['profiles'], fn($rows) => $rows !== null);
        $known = array_diff_key($known, $unread);
        $verify = array_intersect_key($selections, $known);
        return empty($verify) ? [] :
            Compatibility::validateSelection($mode, $action, $verify, $ctx['engines'], $known);
    }
}
