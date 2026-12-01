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

import {HistoryWidget, resources, figure, token} from './PolicyStatusLib.js';

/* CPU usage history (stock health RRD, 1 min average) with the current usage */
export default class PolicyStatusCpu extends HistoryWidget {
    metric() {
        return 'cpu';
    }

    series() {
        return [{key: 'usage', label: this.t('usage', 'CPU usage'), color: token('--pd-series-single', '#e76624')}];
    }

    format(v) {
        return `${Math.round(v)}%`;
    }

    chartOptions() {
        return {max: 100};
    }

    async live() {
        const res = await resources();
        return {
            values: {usage: res.cpu.usage},
            footer: [
                figure(this.t('current', 'Current usage'), `${Math.round(res.cpu.usage)}%`),
                figure(this.t('load', 'Load average'), res.cpu.load.map((l) => l.toFixed(2)).join(', ')),
                figure(this.t('cores', 'CPUs'), String(res.cpu.count))
            ]
        };
    }
}
