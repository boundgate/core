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

namespace OPNsense\PolicyReport\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;

/**
 * Saved log filters, available to everyone allowed to view the logs.
 * Only the "filters" section is reachable here, the collector settings need the settings privilege.
 * @package OPNsense\PolicyReport
 */
class FiltersController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'filter';
    protected static $internalModelClass = 'OPNsense\PolicyReport\PolicyReport';

    public function getAction()
    {
        return [];
    }

    public function setAction()
    {
        throw new UserException(gettext('Use the settings page to change the collector settings.'));
    }

    public function searchItemAction()
    {
        return $this->searchBase('filters.filter', ['name', 'view', 'query', 'timerange'], 'name');
    }

    public function getItemAction($uuid = null)
    {
        return $this->getBase('filter', 'filters.filter', $uuid);
    }

    public function addItemAction()
    {
        return $this->addBase('filter', 'filters.filter');
    }

    public function setItemAction($uuid)
    {
        return $this->setBase('filter', 'filters.filter', $uuid);
    }

    public function delItemAction($uuid)
    {
        return $this->delBase('filters.filter', $uuid);
    }
}
