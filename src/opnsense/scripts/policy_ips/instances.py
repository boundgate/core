#!/usr/local/bin/python3

"""
    Copyright (c) 2026 Boundgate contributors
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    --------------------------------------------------------------------------------------
    Process control of the plugin managed inspection instances (never the core IDS):
      apply              configure.py, then stop removed, restart changed (yaml), reload changed (rules),
                         start missing instances (starts and reloads in the background unless --wait)
      start|stop|restart [port]
      reload [port ...]  live rule reload, one instance after the other, only with enough free memory. The lock
                         is held while the engine builds the new detection engine; the switch to it happens
                         in the worker threads with their next packet, an idle instance would stay
                         "reloading" for as long as it sees no traffic: that wait is not under the lock
                         (state "reloading", finished by status / watchdog when the engine logs it, a
                         change meanwhile is queued as reload_pending)
      status             JSON per instance: state, pid, memory, rules, action
      watchdog           start every configured instance that is not running and was not stopped on purpose
                         (crashed, failed start, never started: e.g. a boot whose start request was lost; with
                         backoff 1, 2, 4 ... min after repeated failures), run deferred reloads, refresh the
                         divert state; an instance down for more than DOWN_REPORT s is reported (syslog,
                         health.json for Log & Report, System > Status notification)
      refresh            update the divert state when it no longer matches the processes (started by status)
      hup                reopen log files
    The reset responder (responder.py: TCP resets / HTTP block pages for "reset" verdicts) runs while at
    least one instance is configured (checked by apply, start / stop and the watchdog).
    The divert state (state.json) says per port what a policy using the instance has to do:
      action "divert"  the instance is ready: divert-to <port>
      action "pass"    fail open instance that is down: pass uninspected
      action "block"   fail closed instance that is down (failed, out of memory, engine missing, starting):
                       block, the compiler emits an explicit (logged) block rule, never a divert to a dead port
    ("divert" is true for action divert only.) When it changes, every executable in <CONF_DIR>/hooks.d is
    run with the state file as argument (policy integration, test hook).
"""
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import syslog
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipslib  # noqa: E402

HOOK_DIR = ipslib.CONF_DIR + '/hooks.d'
# keep this much memory free when starting an instance (KiB)
MEMORY_RESERVE_KB = 400 * 1024
# memory estimate of an instance without a previous measurement: base + per rule (KiB)
ESTIMATE_BASE_KB = 120 * 1024
ESTIMATE_RULE_KB = 6
# retry of failed starts (start error, not enough memory): 1, 2, 4 ... minutes, at most one hour
RETRY_MIN = 60
RETRY_MAX = 3600
# an instance down this long (seconds, fail open: its traffic passes uninspected) is reported as an event
DOWN_REPORT = 90
# a start spawned by apply / watchdog that has not run yet (waits for the control lock): not started twice
START_GRACE = 300
# events for Log & Report (policylogd) and the System > Status notification
HEALTH_LOG = ipslib.LOG_DIR + '/health.json'


def health_event(port, event, entry, meta):
    """ one json line per down / up transition of an instance """
    record = {'time': time.time(), 'port': port, 'event': event, 'reason': entry.get('reason'),
              'action': entry.get('action'), 'fail_mode': entry.get('fail_mode') or meta.get('fail_mode', 'open'),
              'title': meta.get('title', ''), 'down_since': entry.get('down_since')}
    try:
        os.makedirs(ipslib.LOG_DIR, mode=0o750, exist_ok=True)
        with open(HEALTH_LOG, 'a') as fh:
            fh.write(json.dumps(record) + '\n')
    except OSError:
        pass


# a live rule reload builds the new detection engine next to the old one: wait (under the lock) until it is
# built; the worker threads switch to it with their next packet (not awaited)
RELOAD_TIMEOUT = 300


def reload_progress(port, offset):
    """ :return: 'complete' (switched), 'built' (waiting for the workers' next packet), 'failed' or '' """
    log = ipslib.instance_log_dir(port) + '/engine.txt'
    try:
        if os.path.getsize(log) < offset:
            # rotated: the reload's lines may be gone, assume it finished
            return 'complete'
        with open(log, errors='replace') as fh:
            fh.seek(offset)
            text = fh.read()
    except OSError:
        return ''
    if 'rule reload complete' in text:
        return 'complete'
    if re.search(r'reload[^\n]*fail', text, re.I):
        return 'failed'
    if 'signatures processed' in text:
        return 'built'
    return ''


def check_reloads(state):
    """ finish the reloads whose switch happened meanwhile (watchdog, apply); :return: ports still waiting """
    waiting = []
    for port, entry in state.items():
        info = entry.get('reloading') if isinstance(entry, dict) else None
        if not info or not port.isdigit():
            continue
        pid = ipslib.read_pid(int(port))
        progress = reload_progress(int(port), int(info.get('offset') or 0)) if pid is not None else 'complete'
        if pid is not None and info.get('pid') not in (None, pid):
            # restarted meanwhile: the new process loaded the current rules
            progress = 'complete'
        if progress in ('complete', 'failed'):
            entry['reloading'] = None
            if progress == 'failed':
                syslog.syslog(syslog.LOG_ERR, 'IPS instance %s rule reload failed' % port)
            elif pid is not None:
                rss, _ = ipslib.process_memory(pid)
                if rss:
                    entry['rss_kb'] = rss
                entry['rss_stale'] = None
        else:
            waiting.append(int(port))
    return waiting


def configured():
    result = {}
    if os.path.isdir(ipslib.CONF_DIR):
        for name in os.listdir(ipslib.CONF_DIR):
            if re.match(r'^i\d+$', name):
                meta = ipslib.load_json('%s/%s/instance.json' % (ipslib.CONF_DIR, name))
                if meta:
                    result[int(name[1:])] = meta
    return result


def running_ports():
    ports = set()
    if os.path.isdir(ipslib.RUN_DIR):
        for name in os.listdir(ipslib.RUN_DIR):
            match = re.match(r'^i(\d+)\.pid$', name)
            if match and ipslib.read_pid(int(match.group(1))) is not None:
                ports.add(int(match.group(1)))
    return ports


def load_state():
    return ipslib.load_json(ipslib.STATE_JSON, {}) or {}


def save_state(state):
    os.makedirs(ipslib.RUN_DIR, mode=0o750, exist_ok=True)
    ipslib.write_file(ipslib.STATE_JSON, json.dumps(state, sort_keys=True), 0o644)


def engine_summary(port):
    """ rules loaded / failed and readiness from the engine's own log """
    summary = {'loaded': None, 'failed': None, 'ready': False, 'error': None}
    try:
        with open(ipslib.instance_log_dir(port) + '/engine.txt', errors='replace') as fh:
            lines = fh.readlines()[-400:]
    except OSError:
        return summary
    for line in lines:
        match = re.search(r'(\d+) rule files? processed\. (\d+) rules successfully loaded, (\d+) rules failed', line)
        if match:
            summary['loaded'] = int(match.group(2))
            summary['failed'] = int(match.group(3))
        if 'Engine started' in line or 'engine started' in line:
            summary['ready'] = True
        if '<Error>' in line or 'Error:' in line:
            summary['error'] = line.strip()[-300:]
    return summary


def estimate_kb(port, meta, state):
    """ last measurement of this configuration (dropped by apply when rules / settings change), at least the formula """
    computed = ESTIMATE_BASE_KB + int(meta.get('rules', 0)) * ESTIMATE_RULE_KB
    measured = state.get(str(port), {}).get('rss_kb')
    return max(int(measured), computed) if measured else computed


def schedule_retry(entry, error):
    entry['error'] = error
    entry['retries'] = int(entry.get('retries') or 0) + 1
    entry['retry_at'] = int(time.time()) + min(RETRY_MIN * 2 ** (entry['retries'] - 1), RETRY_MAX)


def spawn(*args):
    """ run a command of this script detached, it waits for the control lock """
    subprocess.Popen(
        [sys.executable, os.path.abspath(__file__)] + [str(x) for x in args],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True
    )


def start(port, meta, state, wait=False):
    """ start one instance; without wait a detached helper starts it once the control lock is free """
    entry = state.setdefault(str(port), {})
    entry['stopped'] = None
    if ipslib.read_pid(port) is not None:
        return 'running'
    if not wait:
        entry['start_pending'] = int(time.time())
        spawn('start', port, '--wait')
        return 'starting'
    if not os.access(ipslib.ENGINE, os.X_OK):
        syslog.syslog(syslog.LOG_ERR, 'IPS instance %d not started: engine %s missing' % (port, ipslib.ENGINE))
        schedule_retry(entry, 'engine')
        return 'failed'
    need = estimate_kb(port, meta, state)
    free = ipslib.free_memory_kb()
    if free is not None and free - need < MEMORY_RESERVE_KB:
        syslog.syslog(syslog.LOG_ERR, 'IPS instance %d not started: needs about %d MB, %d MB free' % (
            port, need // 1024, free // 1024))
        schedule_retry(entry, 'memory')
        return 'memory'
    subprocess.run(['/sbin/kldload', '-nq', 'ipdivert'], capture_output=True)
    os.makedirs(ipslib.RUN_DIR, mode=0o750, exist_ok=True)
    os.makedirs(ipslib.instance_log_dir(port), mode=0o750, exist_ok=True)
    sock = '%s/i%d.sock' % (ipslib.RUN_DIR, port)
    for filename in (ipslib.pid_file(port), sock):
        try:
            os.unlink(filename)
        except OSError:
            pass
    # keep the engine log of the previous run for the status page, start a fresh one
    log = ipslib.instance_log_dir(port) + '/engine.txt'
    if os.path.isfile(log):
        os.replace(log, log + '.0')
    cmd = [ipslib.ENGINE, '-D', '-c', ipslib.instance_dir(port) + '/suricata.yaml', '-d', str(port),
           '--pidfile', ipslib.pid_file(port)]
    entry['error'] = None
    entry['ready'] = None
    entry['start_pending'] = None
    entry['started'] = int(time.time())
    syslog.syslog(syslog.LOG_NOTICE, 'IPS instance %d starting (%s)' % (port, meta.get('title', '')))
    entry['output'] = None
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        # errors before the engine log is open (configuration file) only show up here
        entry['output'] = (out.stderr or out.stdout or '').strip()[-300:] or None
    except subprocess.SubprocessError:
        pass
    # the divert socket is open once the engine is up (unix socket present)
    for attempt in range(600):
        # the daemonized engine writes its pid file a moment after the parent returned: a missing pid file only
        # means "died" after a grace period (lab: a start was reported failed while the engine came up)
        if os.path.exists(sock) or (attempt >= 10 and ipslib.read_pid(port) is None and
                                    not os.path.exists(ipslib.pid_file(port))):
            break
        time.sleep(0.5)
    if ipslib.read_pid(port) is None:
        schedule_retry(entry, 'start')
        syslog.syslog(syslog.LOG_ERR, 'IPS instance %d failed to start (attempt %d), see %s' % (
            port, entry['retries'], log))
        return 'failed'
    entry['ready'] = int(time.time())
    entry['rss_stale'] = None
    entry['retries'] = 0
    entry['retry_at'] = None
    # a reload deferred before is part of this start
    entry['reload_pending'] = None
    return 'running'


def stop(port):
    pid = ipslib.read_pid(port)
    if pid is None:
        return 'stopped'
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return 'stopped'
    for _ in range(300):
        time.sleep(0.1)
        if ipslib.read_pid(port) is None:
            break
    else:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for filename in (ipslib.pid_file(port), '%s/i%d.sock' % (ipslib.RUN_DIR, port)):
        try:
            os.unlink(filename)
        except OSError:
            pass
    syslog.syslog(syslog.LOG_NOTICE, 'IPS instance %d stopped' % port)
    return 'stopped'


def reload_rules(port, state):
    """
    live rule reload of one instance. The new detection engine is built next to the old one (about the
    instance's size again): without that much free memory above the reserve the reload is deferred (watchdog
    retries), builds never run in parallel and never exhaust memory. Returns once the engine is built
    ('reloaded' when the workers switched already, 'waiting' when they switch with their next packet), never
    waits for traffic; an instance whose previous reload still waits gets the change queued ('pending').
    """
    entry = state.setdefault(str(port), {})
    pid = ipslib.read_pid(port)
    if pid is None:
        entry['reload_pending'] = None
        entry['reloading'] = None
        return 'stopped'
    check_reloads({str(port): entry})
    if entry.get('reloading'):
        # one reload at a time per engine: the next one follows when the workers switched (watchdog)
        entry['reload_pending'] = entry.get('reload_pending') or int(time.time())
        return 'pending'
    rss, _ = ipslib.process_memory(pid)
    free = ipslib.free_memory_kb()
    if free is not None and free - rss < MEMORY_RESERVE_KB:
        if not entry.get('reload_pending'):
            syslog.syslog(syslog.LOG_WARNING, 'IPS instance %d rule reload deferred: needs about %d MB, %d MB free' % (
                port, rss // 1024, free // 1024))
        entry['reload_pending'] = entry.get('reload_pending') or int(time.time())
        return 'deferred'
    log = ipslib.instance_log_dir(port) + '/engine.txt'
    try:
        offset = os.path.getsize(log)
    except OSError:
        offset = 0
    os.kill(pid, signal.SIGUSR2)
    entry['reload_pending'] = None
    entry['reloading'] = {'since': int(time.time()), 'offset': offset, 'pid': pid}
    result = 'timeout'
    deadline = time.time() + RELOAD_TIMEOUT
    while time.time() < deadline:
        time.sleep(0.5)
        if ipslib.read_pid(port) is None:
            result = 'crashed'
            entry['reloading'] = None
            break
        progress = reload_progress(port, offset)
        if progress == 'complete':
            result = 'reloaded'
            check_reloads({str(port): entry})
            break
        if progress == 'built':
            # switched by the worker threads with their next packet: not awaited (an idle instance has none)
            result = 'waiting'
            break
        if progress == 'failed':
            result = 'failed'
            entry['reloading'] = None
            break
    if result not in ('reloaded', 'waiting'):
        syslog.syslog(syslog.LOG_ERR, 'IPS instance %d rule reload: %s' % (port, result))
    return result


def reload_many(ports, state):
    result = {}
    for port in ports:
        result[str(port)] = reload_rules(port, state)
        save_state(state)
    return result


def divert_out_of_date(state):
    """ :return: True when the stored divert decision (what the policies compile) no longer matches the processes """
    for port in configured():
        entry = state.get(str(port), {})
        ready = ipslib.read_pid(port) is not None and os.path.exists('%s/i%d.sock' % (ipslib.RUN_DIR, port))
        if bool(entry.get('divert')) != ready:
            return True
    return False


def reconcile():
    """ status requests: when an instance came up or went down since the last refresh, update the stored divert
        decision in the background now instead of with the next watchdog run (the hooks reload the filter) """
    if os.path.isdir(ipslib.RUN_DIR) and divert_out_of_date(load_state()):
        spawn('refresh')


def status(state=None):
    """
    One view per instance, derived from the divert decision (state.json, what the policies compile) and the
    process: "running" only while traffic is diverted to the instance, so the state and the traffic column of every
    page (IPS, Application Control, policy list) never contradict each other.
    """
    state = load_state() if state is None else state
    result = {}
    conf = configured()
    for port in sorted(set(conf) | running_ports()):
        meta = conf.get(port, {})
        pid = ipslib.read_pid(port)
        rss, vsz = ipslib.process_memory(pid) if pid else (0, 0)
        engine = engine_summary(port)
        sock = os.path.exists('%s/i%d.sock' % (ipslib.RUN_DIR, port))
        entry = state.get(str(port), {})
        fail_action = 'block' if meta.get('fail_mode') == 'closed' else 'pass'
        diverted = bool(entry.get('divert')) and entry.get('action', 'divert') == 'divert'
        if pid is None:
            err = entry.get('error')
            st = 'memory' if err == 'memory' else ('failed' if err in ('start', 'engine') and port in conf else 'stopped')
            # no process: the policies fall back to the fail mode (the next refresh switches a stale divert)
            action, divert = fail_action, False
        elif port not in conf:
            # removed from the configuration, being stopped: no policy uses it
            st, action, divert = ('running' if sock else 'starting'), fail_action, False
        elif sock and diverted:
            st, action, divert = 'running', 'divert', True
        else:
            # process up but its traffic is not diverted yet (loading rules, or the switch is pending)
            st, action, divert = 'starting', entry.get('action') or fail_action, False
            if action == 'divert':
                action = fail_action
        result[str(port)] = {
            'port': port,
            'title': meta.get('title', ''),
            'ips': meta.get('ips', ''),
            'cert': meta.get('cert', ''),
            'app': meta.get('app', ''),
            'owner': meta.get('owner', ''),
            'uuid': meta.get('uuid', ''),
            'fail_mode': meta.get('fail_mode', 'open'),
            'configured': port in conf,
            'state': st,
            'pid': pid,
            'rss_kb': rss,
            'vsz_kb': vsz,
            'rules': meta.get('rules', 0),
            'rules_loaded': engine['loaded'],
            'rules_failed': engine['failed'],
            'error': (('engine missing' if entry.get('error') == 'engine' else (engine['error'] or entry.get('output')))
                      if st == 'failed' else None),
            'memory_needed_kb': estimate_kb(port, meta, state) if st == 'memory' else None,
            'started': entry.get('started') if pid else None,
            'retry_at': entry.get('retry_at') if pid is None else None,
            'reload_pending': bool(entry.get('reload_pending')),
            # new rules built, the engine switches with the next packet (idle instance: when traffic arrives)
            'reloading': bool(entry.get('reloading')) and pid is not None and
            reload_progress(port, int(entry['reloading'].get('offset') or 0)) not in ('complete', 'failed'),
            'divert': divert,
            # divert | pass | block (fail closed instance down: the policy's traffic is blocked)
            'action': action,
            'reason': None if divert else (entry.get('reason') or ('starting' if pid else 'down')),
        }
    return result


def refresh_divert(state):
    """ update the divert flags, run the hooks when any changed """
    changed = False
    conf = configured()
    for port, meta in conf.items():
        entry = state.setdefault(str(port), {})
        pid = ipslib.read_pid(port)
        # diverting to an instance that is still loading its rules drops the packets
        running = pid is not None and os.path.exists('%s/i%d.sock' % (ipslib.RUN_DIR, port))
        if running and not entry.get('rss_stale'):
            rss, _ = ipslib.process_memory(pid)
            if rss:
                entry['rss_kb'] = rss
        fail_mode = meta.get('fail_mode', 'open')
        if running:
            action, reason = 'divert', None
        else:
            if entry.get('stopped'):
                reason = 'stopped'
            elif entry.get('error'):
                reason = entry['error']
            elif pid is not None:
                reason = 'starting'
            else:
                reason = 'down'
            action = 'block' if fail_mode == 'closed' else 'pass'
        if entry.get('action') != action or entry.get('divert') != running:
            changed = True
        if action == 'block' and entry.get('action') != 'block':
            syslog.syslog(syslog.LOG_ERR, 'IPS instance %d is %s, fail closed: traffic of its policies is blocked' % (
                port, reason))
        entry['action'] = action
        entry['reason'] = reason
        entry['divert'] = running
        entry['fail_mode'] = fail_mode
        if running:
            if entry.get('down_reported'):
                syslog.syslog(syslog.LOG_NOTICE, 'IPS instance %d is running again, its traffic is inspected' % port)
                health_event(port, 'up', entry, meta)
            entry['down_since'] = None
            entry['down_reported'] = None
        elif not entry.get('down_since'):
            entry['down_since'] = int(time.time())
    for port in list(state.keys()):
        if not port.isdigit() or int(port) not in conf:
            del state[port]
            changed = True
    save_state(state)
    if changed:
        run_hooks()
    return changed


RESPONDER = os.path.dirname(os.path.abspath(__file__)) + '/responder.py'
RESPONDER_PID = ipslib.RUN_DIR + '/responder.pid'


def responder_pid():
    try:
        with open(RESPONDER_PID) as fh:
            pid = int(fh.read().strip() or 0)
        if pid > 0:
            os.kill(pid, 0)
            return pid
    except (OSError, ValueError):
        pass
    return None


def ensure_responder():
    """ run the reset responder while instances are configured, stop it otherwise """
    pid = responder_pid()
    if configured():
        if pid is None:
            subprocess.run(['/usr/sbin/daemon', '-f', '-p', RESPONDER_PID, sys.executable, RESPONDER],
                           capture_output=True)
            syslog.syslog(syslog.LOG_NOTICE, 'IPS reset responder started')
    elif pid is not None:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass


def run_hooks():
    if not os.path.isdir(HOOK_DIR):
        return
    for name in sorted(os.listdir(HOOK_DIR)):
        path = os.path.join(HOOK_DIR, name)
        if os.path.isfile(path) and os.access(path, os.X_OK) and not name.startswith('.'):
            try:
                subprocess.run([path, ipslib.STATE_JSON], capture_output=True, timeout=120)
            except subprocess.SubprocessError as e:
                syslog.syslog(syslog.LOG_ERR, 'IPS divert hook %s failed: %s' % (name, e))


def apply(wait=False):
    out = subprocess.run(
        [sys.executable, os.path.dirname(os.path.abspath(__file__)) + '/configure.py'],
        capture_output=True, text=True
    )
    try:
        changes = json.loads(out.stdout)
    except ValueError:
        syslog.syslog(syslog.LOG_ERR, 'IPS configure failed: %s' % out.stderr.strip()[-500:])
        return {'status': 'error', 'message': out.stderr.strip()[-500:]}
    state = load_state()
    actions = {}
    wanted = {int(p) for p in changes}
    for port in running_ports() - wanted:
        actions[str(port)] = stop(port)
    # removed instances: configure.py could not drop a running instance's directory
    subprocess.run([sys.executable, os.path.dirname(os.path.abspath(__file__)) + '/configure.py'],
                   capture_output=True)
    conf = configured()
    reloads = []
    for port in sorted(wanted):
        meta = conf.get(port, {})
        change = changes[str(port)]
        entry = state.setdefault(str(port), {})
        if change['yaml_changed'] or change['rules_changed']:
            # the last measurement belongs to the old configuration, measure again after the start / reload
            entry['rss_kb'] = None
            entry['rss_stale'] = True
        if ipslib.read_pid(port) is not None:
            if change['yaml_changed']:
                stop(port)
                actions[str(port)] = start(port, meta, state, wait)
            elif change['rules_changed'] or entry.get('reload_pending'):
                reloads.append(port)
                actions[str(port)] = 'reloading'
            else:
                actions[str(port)] = 'running'
        else:
            actions[str(port)] = start(port, meta, state, wait)
    # before the (long) reloads: instances that stopped / start in the background lose their divert now
    refresh_divert(state)
    if reloads:
        if wait:
            actions.update(reload_many(reloads, state))
            refresh_divert(state)
        else:
            spawn('reload', *reloads)
    ensure_responder()
    return {'status': 'ok', 'instances': actions}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    wait = '--wait' in sys.argv
    syslog.openlog('policy_ips', facility=syslog.LOG_DAEMON)
    if cmd == 'status':
        reconcile()
        print(json.dumps(status()))
        return
    os.makedirs(ipslib.RUN_DIR, mode=0o750, exist_ok=True)
    with open(ipslib.RUN_DIR + '/.control.lock', 'w') as lck:
        fcntl.flock(lck, fcntl.LOCK_EX)
        if cmd == 'apply':
            print(json.dumps(apply(wait)))
        elif cmd in ('start', 'stop', 'restart'):
            state = load_state()
            conf = configured()
            ports = [int(arg)] if arg and arg.isdigit() else sorted(set(conf) | running_ports())
            result = {}
            for port in ports:
                if cmd in ('stop', 'restart'):
                    result[str(port)] = stop(port)
                    if cmd == 'stop':
                        # stopped on purpose, the watchdog leaves it alone
                        state.setdefault(str(port), {})['stopped'] = int(time.time())
                if cmd in ('start', 'restart') and port in conf:
                    result[str(port)] = start(port, conf[port], state, wait)
            refresh_divert(state)
            ensure_responder()
            print(json.dumps(result))
        elif cmd == 'refresh':
            state = load_state()
            if divert_out_of_date(state):
                refresh_divert(state)
            print('OK')
        elif cmd == 'reload':
            state = load_state()
            ports = [int(x) for x in sys.argv[2:] if x.isdigit()] or sorted(running_ports())
            result = reload_many(ports, state)
            refresh_divert(state)
            print(json.dumps(result))
        elif cmd == 'watchdog':
            state = load_state()
            conf = configured()
            now = int(time.time())
            restart, reloads = [], []
            waiting = check_reloads(state)
            if not os.path.exists(HEALTH_LOG):
                # Log & Report follows it from its end: it has to exist before the first event
                open(HEALTH_LOG, 'a').close()
            for port, meta in conf.items():
                entry = state.setdefault(str(port), {})
                if ipslib.read_pid(port) is None:
                    # every configured instance runs unless stopped on purpose: crashed, failed start (after its
                    # backoff), or never started (state.json lives in /var/run: empty after a reboot, e.g. when
                    # the boot's start request was lost)
                    if entry.get('stopped'):
                        continue
                    if now - int(entry.get('start_pending') or 0) < START_GRACE:
                        continue
                    if int(entry.get('retry_at') or 0) > now:
                        continue
                    # backoff for instances that keep dying: 1, 2, 4 ... minutes after starts within 10 minutes
                    if now - int(entry.get('started') or 0) < 600:
                        entry['restarts'] = int(entry.get('restarts') or 0) + 1
                        entry['retry_at'] = now + min(RETRY_MIN * 2 ** (entry['restarts'] - 1), RETRY_MAX)
                    else:
                        entry['restarts'] = 0
                    syslog.syslog(syslog.LOG_WARNING, 'IPS instance %d is not running (%s), starting it%s' % (
                        port, entry.get('error') or ('crashed' if entry.get('ready') else 'not started'),
                        ' (attempt %d)' % (entry['restarts'] + 1) if entry.get('restarts') else ''))
                    entry['start_pending'] = now
                    restart.append(port)
                elif entry.get('reload_pending') and port not in waiting:
                    reloads.append(port)
            # first take the dead instances out of the divert (fail open: pass, fail closed: block) and run
            # the hooks, then start them in the background: the start does not hold the lock of this run and
            # its own refresh puts the divert back once the engine is ready
            refresh_divert(state)
            for port, meta in conf.items():
                entry = state.get(str(port), {})
                if entry.get('down_since') and not entry.get('down_reported') and now - int(entry['down_since']) >= DOWN_REPORT:
                    entry['down_reported'] = now
                    syslog.syslog(syslog.LOG_ERR, 'IPS instance %d is down (%s) for %d s: traffic of its policies %s' % (
                        port, entry.get('reason') or 'down', now - int(entry['down_since']),
                        'is blocked (fail closed)' if entry.get('action') == 'block' else 'passes uninspected (fail open)'))
                    health_event(port, 'down', entry, meta)
            save_state(state)
            for port in restart:
                spawn('start', port, '--wait')
            if reloads:
                spawn('reload', *reloads)
            ensure_responder()
            print(json.dumps({'restarted': restart, 'reloads': reloads, 'waiting': waiting}))
        elif cmd == 'hup':
            for port in running_ports():
                pid = ipslib.read_pid(port)
                if pid:
                    os.kill(pid, signal.SIGHUP)
            print('OK')
        else:
            print('unknown command', file=sys.stderr)
            sys.exit(2)


if __name__ == '__main__':
    main()
