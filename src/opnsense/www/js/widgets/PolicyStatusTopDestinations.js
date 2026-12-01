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

import {TopWidget, addressLine} from './PolicyStatusTop.js';
import {el} from './PolicyStatusLib.js';

/* Top destinations (last hour, by bytes): one row per host name (all addresses it was reached at), else per
   address; the flag is the country of the address contacted */
export default class PolicyStatusTopDestinations extends TopWidget {
    dimension() {
        return 'dsthost';
    }

    cell(r) {
        return el('span', {class: 'pd-top__main'}, [
            r.dst_country ? el('span', {class: 'flag-icon flag-icon-' + String(r.dst_country).toLowerCase(), title: r.dst_country}) : null,
            r.dst_country ? ' ' : null,
            el('span', {class: 'pd-ip', 'data-ospl-card': 'ip', 'data-value': r.address || r.value, tabindex: '0', text: r.value})
        ]);
    }

    sub(r) {
        return addressLine(r);
    }

    reportLink() {
        return '/ui/policy_report/top#t=1h&d=dst&m=bytes&k=forward';
    }
}
