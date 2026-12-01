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

namespace OPNsense\PolicyUpdates;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * City level IP locations from MaxMind GeoLite2 City (account ID + licence key of a free MaxMind account).
 * The licence key of a MaxMind GeoIP source (stock alias.geoip.url with license_key=) is used when no own key is set.
 */
class GeoCity extends BaseModel
{
    /** @return string licence key of the stock GeoIP source when it is a MaxMind URL, '' otherwise */
    public static function geoipKey(): string
    {
        if (!class_exists('\OPNsense\Firewall\Alias')) {
            return '';
        }
        $url = (string)(new \OPNsense\Firewall\Alias())->geoip->url;
        if (strpos($url, 'maxmind.com/') !== false && preg_match('/license_key=([A-Za-z0-9_]{6,64})/', $url, $m)) {
            return $m[1];
        }
        return '';
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        if ((string)$this->enabled === '1') {
            if ((string)$this->account_id === '') {
                $messages->appendMessage(new Message(gettext('Enter the MaxMind account ID.'), 'account_id'));
            }
            if ((string)$this->license_key === '' && self::geoipKey() === '') {
                $messages->appendMessage(new Message(gettext('Enter the MaxMind licence key.'), 'license_key'));
            }
        }
        return $messages;
    }
}
