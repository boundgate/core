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
 * Optional provider an engine module ships as OPNsense\<Module>\SecurityProfiles (e.g.
 * OPNsense\PolicyIps\SecurityProfiles). Preferred over the list endpoint fallback because it runs without a
 * controller context and can be used by the policy model validation and the compiler.
 *
 * Both methods may be static or instance methods (the class is instantiated without arguments).
 * @package OPNsense\PolicySecurity
 */
interface SecurityProfilesProvider
{
    /**
     * Profiles of a type this module manages.
     * @param string $type profile type (Compatibility::types() key), e.g. "ips" or "ssl"
     * @return array list of ['uuid', 'name', 'description', optional 'variant' (ssl: certificate | deep),
     *               optional 'modes' => ['flow', 'proxy'] (default both), optional 'available' / 'reason']
     */
    public function profiles($type);

    /**
     * Status of the engine components this module manages (overrides the package check of Engines).
     * @return array component => ['available' => bool, 'reason' => string, 'install' => string,
     *               optional 'running' => bool, 'memory' => bytes]
     */
    public function status();
}
