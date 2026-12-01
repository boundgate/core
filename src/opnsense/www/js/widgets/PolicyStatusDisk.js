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

import {PolicyStatusWidget, resources, formatBytes} from './PolicyStatusLib.js';

/* Disk usage per file system as concentric activity rings (outermost = first file system) with a legend;
   a ring turns amber from 75 % and red from 90 %; rings and legend centred in the card.
   Drawing: window.OSPolicyRings (ospolicy_rings.js, loaded by the dashboard page) */
const RING_COLORS = ['var(--pd-cat-1)', 'var(--pd-cat-3)', 'var(--pd-cat-7)', 'var(--pd-cat-5)', 'var(--pd-cat-4)'];

export default class PolicyStatusDisk extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    async onWidgetTick() {
        const res = await resources();
        const disks = (res.disks || []).slice(0, RING_COLORS.length);
        window.OSPolicyRings.draw(this.root, disks.map((d, i) => {
            const pct = d.size ? Math.min(100, Math.round(100 * d.used / d.size)) : 0;
            const size = `${formatBytes(d.used)} / ${formatBytes(d.size)}`;
            return {key: d.mount, pct: pct, color: RING_COLORS[i], title: `${d.mount}: ${pct}% (${size})`,
                name: d.mount, value: `${pct}%`, detail: size};
        }));
    }
}
