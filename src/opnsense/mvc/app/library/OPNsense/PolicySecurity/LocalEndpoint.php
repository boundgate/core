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

use OPNsense\Mvc\Controller;

/**
 * Calls a GET list endpoint of another module in process (no HTTP round trip, no second authentication),
 * using the request / session of the calling API controller. Used by Profiles::collect() for engine modules
 * without a provider class.
 *
 * Only the normalized fields (uuid, name, description, variant, modes, available, reason) leave this module,
 * so the profile names are readable with the Security Profiles privileges alone (needed by policy editors).
 * @package OPNsense\PolicySecurity
 */
class LocalEndpoint
{
    /**
     * Map /api/<module>/<controller>/<action> to [class, method].
     * @param string $endpoint e.g. /api/policy_ips/ips/list
     * @return array|null [class, method] or null for malformed input
     */
    public static function resolve($endpoint)
    {
        if (!preg_match('#^/api/([a-z0-9_]+)/([a-z0-9_]+)/([a-z0-9_]+)/?$#', (string)$endpoint, $m)) {
            return null;
        }
        $studly = fn($s) => str_replace('_', '', ucwords($s, '_'));
        return [
            "OPNsense\\" . $studly($m[1]) . "\\Api\\" . $studly($m[2]) . 'Controller',
            lcfirst($studly($m[3])) . 'Action',
        ];
    }

    /**
     * @param Controller $context calling controller (request, response, session, security are shared)
     * @return callable fn(string $endpoint): mixed|null
     */
    public static function caller(Controller $context)
    {
        return function ($endpoint) use ($context) {
            $target = self::resolve($endpoint);
            if ($target === null) {
                return null;
            }
            [$class, $method] = $target;
            try {
                if (!class_exists($class) || !method_exists($class, $method)) {
                    return null;
                }
                $ctrl = new $class();
                if (!$ctrl instanceof Controller) {
                    return null;
                }
                foreach (['session', 'request', 'response', 'security'] as $prop) {
                    if (isset($context->$prop)) {
                        $ctrl->$prop = $context->$prop;
                    }
                }
                $ctrl->initialize();
                return $ctrl->$method();
            } catch (\Throwable $e) {
                syslog(LOG_WARNING, sprintf('policy_security: %s failed: %s', $endpoint, $e->getMessage()));
                return null;
            }
        };
    }
}
