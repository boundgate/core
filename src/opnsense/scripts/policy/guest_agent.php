#!/usr/local/bin/php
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

/*
 * Install / upgrade step: only the product theme ships. Set the configured theme to it when the

/*
 * Hypervisor guest agent (System > Settings, OPNsense.Policy.GuestAgent): starts the agent of the hypervisor the
 * system runs on and stops the others.
 *
 *   guest_agent.php apply    boot step (rc.syshook.d/start/30-guestagent) and configd "policy guestagent apply";
 *                            idempotent, one log line
 *   guest_agent.php status   JSON: setting, kern.vm_guest, chosen agent, which agents run
 *
 * Mode auto picks by kern.vm_guest: kvm -> QEMU guest agent (qemu-guest-agent, virtio-serial channel
 * org.qemu.guest_agent.0), vmware -> open-vm-tools (vmtoolsd), hv -> the Hyper-V daemons of the base system
 * (hv_kvp_daemon, hv_vss_daemon); anything else: none. The agents are started with onestart / directly (not
 * through rc.conf), so a stock guest agent plugin's rc.conf.d file can not start one the setting excludes for
 * longer than until this step runs after the boot's service start.
 */

require_once 'config.inc';
require_once 'util.inc';

const QGA_CHANNEL = '/dev/vtcon/org.qemu.guest_agent.0';
const QGA_RC = '/usr/local/etc/rc.d/qemu-guest-agent';
const VMW_RC = '/usr/local/etc/rc.d/vmware-guestd';
const HV_DAEMONS = ['hv_kvp_daemon' => '/dev/hv_kvp_dev', 'hv_vss_daemon' => '/dev/hv_fsvss_dev'];
const AUTO = ['kvm' => 'qemu', 'vmware' => 'vmware', 'hv' => 'hyperv'];
const MODES = ['auto', 'off', 'qemu', 'vmware', 'hyperv'];

function sh(string $cmd): int
{
    exec($cmd . ' > /dev/null 2>&1', $out, $rc);
    return $rc;
}

function running(string $process): bool
{
    return sh('/bin/pgrep -qx ' . escapeshellarg($process)) === 0;
}

function states(): array
{
    return [
        'qemu' => running('qemu-ga'),
        'vmware' => running('vmtoolsd'),
        'hyperv' => running('hv_kvp_daemon') || running('hv_vss_daemon'),
    ];
}

function stop(string $agent): void
{
    switch ($agent) {
        case 'qemu':
            if (running('qemu-ga')) {
                is_executable(QGA_RC) && sh(QGA_RC . ' onestop');
                running('qemu-ga') && sh('/bin/pkill -x qemu-ga');
            }
            break;
        case 'vmware':
            if (running('vmtoolsd')) {
                is_executable(VMW_RC) && sh(VMW_RC . ' onestop');
                running('vmtoolsd') && sh('/bin/pkill -x vmtoolsd');
            }
            break;
        case 'hyperv':
            foreach (array_keys(HV_DAEMONS) as $daemon) {
                running($daemon) && sh('/bin/pkill -x ' . $daemon);
            }
            break;
    }
}

/* returns '' when the agent runs, otherwise why it does not */
function start(string $agent): string
{
    switch ($agent) {
        case 'qemu':
            if (!is_executable(QGA_RC)) {
                return 'qemu-guest-agent is not installed';
            }
            /* the virtio console driver creates the channel device (a module on the stock kernel) */
            sh('/sbin/kldload -n virtio_console');
            for ($i = 0; $i < 30 && !file_exists(QGA_CHANNEL); $i++) {
                usleep(100000);
            }
            if (!file_exists(QGA_CHANNEL)) {
                return 'no guest agent channel (enable the QEMU guest agent in the virtual machine settings)';
            }
            running('qemu-ga') || sh(QGA_RC . ' onestart');
            return running('qemu-ga') ? '' : 'qemu-ga did not start';
        case 'vmware':
            if (!is_executable(VMW_RC)) {
                return 'open-vm-tools is not installed';
            }
            /* memory balloon driver (open-vm-kmod), best effort */
            sh('/sbin/kldload -n vmmemctl');
            running('vmtoolsd') || sh(VMW_RC . ' onestart');
            return running('vmtoolsd') ? '' : 'vmtoolsd did not start (not a VMware virtual machine?)';
        case 'hyperv':
            $started = 0;
            foreach (HV_DAEMONS as $daemon => $device) {
                if (file_exists($device) && is_executable('/usr/sbin/' . $daemon)) {
                    running($daemon) || sh('/usr/sbin/' . $daemon);
                    $started += running($daemon) ? 1 : 0;
                }
            }
            return $started > 0 ? '' : 'no Hyper-V integration service devices';
    }
    return 'unknown agent';
}

$action = $argv[1] ?? 'apply';
$mode = (string)(OPNsense\Core\Config::getInstance()->object()->OPNsense->Policy->GuestAgent->mode ?? '');
$mode = in_array($mode, MODES, true) ? $mode : 'auto';
$guest = trim((string)shell_exec('/sbin/sysctl -n kern.vm_guest 2> /dev/null'));
$agent = $mode === 'auto' ? (AUTO[$guest] ?? '') : ($mode === 'off' ? '' : $mode);

if ($action === 'status') {
    echo json_encode([
        'mode' => $mode,
        'vm_guest' => $guest,
        'agent' => $agent,
        'channel' => file_exists(QGA_CHANNEL),
        'running' => states(),
    ]) . "\n";
    exit(0);
}
if ($action !== 'apply') {
    fwrite(STDERR, "usage: guest_agent.php apply|status\n");
    exit(2);
}

foreach (array_keys(states()) as $other) {
    if ($other !== $agent) {
        stop($other);
    }
}
$why = $agent !== '' ? start($agent) : '';
$line = sprintf(
    'guest agent: mode %s, hypervisor %s: %s',
    $mode,
    $guest !== '' ? $guest : 'unknown',
    $agent === '' ? 'none' : ($why === '' ? $agent . ' running' : $agent . ' not started, ' . $why)
);
openlog('guestagent', LOG_ODELAY, LOG_USER);
syslog(LOG_NOTICE, $line);
echo $line . "\n";
