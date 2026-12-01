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

import {HistoryWidget, resources, figure, token, formatNumber} from './PolicyStatusLib.js';

/* Firewall sessions (state table entries) history with the current count against the state table limit */
export default class PolicyStatusSessions extends HistoryWidget {
    metric() {
        return 'sessions';
    }

    series() {
        return [{key: 'states', label: this.t('sessions', 'Sessions'), color: token('--pd-series-single', '#e76624')}];
    }

    format(v) {
        return v >= 10000 ? `${Math.round(v / 1000)}k` : formatNumber(Math.round(v));
    }

    chartOptions() {
        return {suggestedMax: 10};
    }

    async live() {
        const res = await resources();
        const st = res.states;
        const pct = st.limit ? 100 * st.current / st.limit : 0;
        return {
            values: {states: st.current},
            footer: [
                figure(this.t('current', 'Current sessions'), formatNumber(st.current)),
                figure(this.t('limit', 'Table limit'), `${formatNumber(st.limit)} (${pct < 1 && pct > 0 ? '<1' : Math.round(pct)}% ${this.t('used', 'used')})`)
            ]
        };
    }
}
