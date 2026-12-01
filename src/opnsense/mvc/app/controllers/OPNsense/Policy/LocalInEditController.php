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

use OPNsense\Base\IndexController;

/**
 * Full page create / edit form for a Local-In policy.
 *   /ui/policy/local_in_edit                  new Local-In policy
 *   /ui/policy/local_in_edit/<uuid>           edit
 *   /ui/policy/local_in_edit?clone=<uuid>     new Local-In policy, copied from <uuid>
 * @package OPNsense\Policy
 */
class LocalInEditController extends IndexController
{
    /**
     * @param mixed $value candidate uuid from the request
     * @return string lowercase uuid or empty string, the value is printed into the page script
     */
    private static function uuidOrEmpty($value): string
    {
        if (is_string($value) && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value)) {
            return strtolower($value);
        }
        return '';
    }

    public function indexAction($uuid = null)
    {
        Assets::bind($this->view);
        $this->view->pick('OPNsense/Policy/local_in_edit');
        $this->view->itemUuid = self::uuidOrEmpty($uuid);
        $this->view->cloneUuid = $this->view->itemUuid === '' ? self::uuidOrEmpty($this->request->getQuery('clone')) : '';
        /* labels and help texts of the dialog form, safe to print inside <script> */
        $this->view->formJson = json_encode(
            $this->getForm('dialogLocalIn'),
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
        );
    }

    /**
     * The router maps /ui/policy/local_in_edit/<uuid> to the action "<uuid>Action".
     * @param string $name method name
     * @param array $arguments remaining path elements
     */
    public function __call($name, $arguments)
    {
        if (substr($name, -6) == 'Action') {
            return $this->indexAction(substr($name, 0, -6));
        }
        throw new \BadMethodCallException(sprintf('%s not found', $name));
    }
}
