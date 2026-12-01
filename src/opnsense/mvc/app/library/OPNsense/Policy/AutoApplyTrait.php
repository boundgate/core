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

/**
 * Apply on save for API controllers: after a mutating POST (add*, set*, del*, toggle*, move*, paste*) that
 * changed the configuration, autoApplyRun() is called and its result (applied, apply_error) is merged
 * into the response. A request with autoapply=0 (query or post) only saves and answers applied: "deferred",
 * the page sends it for all but the last call of a multi row operation.
 *
 * Controllers override autoApplyRun() for engines that apply with their own reconfigure.
 */
trait AutoApplyTrait
{
    /** @var string|false|null config.xml checksum before the action, null: no auto apply for this request */
    private $autoApplyBefore = null;

    public function beforeExecuteRoute($dispatcher)
    {
        $result = parent::beforeExecuteRoute($dispatcher);
        if (
            $result !== false && $this->request->isPost() &&
            preg_match($this->autoApplyPattern(), (string)$dispatcher->getActionName())
        ) {
            $this->autoApplyBefore = @hash_file('crc32b', '/conf/config.xml');
        }
        return $result;
    }

    public function afterExecuteRoute($dispatcher)
    {
        $data = $dispatcher->getReturnedValue();
        if ($this->autoApplyBefore !== null && is_array($data) && empty($data['validations'])) {
            clearstatcache();
            if (@hash_file('crc32b', '/conf/config.xml') !== $this->autoApplyBefore) {
                $defer = $this->request->getQuery('autoapply') === '0' || $this->request->getPost('autoapply') === '0';
                $data = array_merge($data, $defer ? ['applied' => 'deferred'] : $this->autoApplyRun());
                /* as ApiControllerBase::afterExecuteRoute(), the dispatcher offers no way to replace its value */
                $this->response->setContentType('application/json', 'UTF-8');
                $this->response->setContent($data, $this->isExternalClient());
                return $this->response->send();
            }
        }
        return parent::afterExecuteRoute($dispatcher);
    }

    /**
     * @return string regex of the action names (without "Action") that save changes
     */
    protected function autoApplyPattern(): string
    {
        return '/^(add|set|del|toggle|move|paste)/i';
    }

    /**
     * @return array ['applied' => bool, 'apply_error' => string]
     */
    protected function autoApplyRun(): array
    {
        return AutoApply::filter(true);
    }
}
