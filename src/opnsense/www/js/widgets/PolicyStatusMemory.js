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

import {HistoryWidget, resources, figure, token, formatBytes} from './PolicyStatusLib.js';

/* Memory usage history (active + wired, percent of physical memory) with the current usage and swap */
export default class PolicyStatusMemory extends HistoryWidget {
    metric() {
        return 'memory';
    }

    series() {
        return [{key: 'usage', label: this.t('usage', 'Memory usage'), color: token('--pd-series-single', '#e76624')}];
    }

    format(v) {
        return `${Math.round(v)}%`;
    }

    chartOptions() {
        return {max: 100};
    }

    async live() {
        const res = await resources();
        const pct = res.memory.total ? 100 * res.memory.used / res.memory.total : 0;
        const footer = [
            figure(this.t('current', 'Current usage'), `${Math.round(pct)}%`),
            figure(this.t('used', 'Used'), `${formatBytes(res.memory.used)} / ${formatBytes(res.memory.total)}`)
        ];
        if (res.swap.total) {
            footer.push(figure(this.t('swap', 'Swap'), `${Math.round(100 * res.swap.used / res.swap.total)}%`));
        }
        return {values: {usage: pct}, footer};
    }
}
