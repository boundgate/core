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

    Web CLI console sessions (System > CLI Console).

    Every session is a ttyd process running the OPNsense console menu (opnsense-shell) as root,
    listening on a UNIX socket only (/var/run/policy_cli/<slot>.sock). The GUI web server proxies
    /policy-cli/<slot>/<token>/ to that socket (see templates/OPNsense/PolicyCli). The token is
    random per session and is ttyd's --base-path, so every other path is refused by ttyd itself.

    A small supervisor per session (forked from "open") enforces:
      - the token is single use: ttyd runs with --once --max-clients 1, exits on disconnect
      - the browser must connect within CONNECT_TIMEOUT seconds or the session is torn down
      - idle timeout: no terminal input (tty atime, like w(1)) for <idle> minutes ends the session
    Open/close events go to the audit log (ident "audit") with GUI user and source address.

    usage:
      console.py open <gui user> <source address> <idle minutes>   -> json {slot, token, path}
      console.py close <slot> <token>                              -> json {status}
      console.py list                                              -> json {sessions: [...]}
"""

import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import syslog
import time

STATE_DIR = '/var/run/policy_cli'
LOCK_FILE = '%s/.lock' % STATE_DIR
MAX_SESSIONS = 3
CONNECT_TIMEOUT = 30
TTYD = '/usr/local/bin/ttyd'
SHELL = '/usr/local/sbin/opnsense-shell'
URL_PREFIX = '/policy-cli'
SOCKET_GROUP = 'wwwonly'
CLIENT_OPTIONS = [
    'fontSize=14',
    'fontFamily=Menlo, Consolas, "DejaVu Sans Mono", "Liberation Mono", monospace',
    'cursorBlink=true',
    'disableLeaveAlert=true',
    'disableResizeOverlay=true',
    'disableReconnect=true',
    'titleFixed=CLI Console',
    'scrollback=5000',
    'theme={"background": "#000000", "foreground": "#e6e6e6", "cursor": "#e6e6e6", '
    '"selectionBackground": "#c03e14aa"}',
]


def audit(message):
    syslog.openlog('audit', facility=syslog.LOG_LOCAL4)
    syslog.syslog(syslog.LOG_NOTICE, '[CLI Console] %s' % message)


def out(payload):
    print(json.dumps(payload))


def state_file(slot):
    return '%s/%d.json' % (STATE_DIR, slot)


def socket_file(slot):
    return '%s/%d.sock' % (STATE_DIR, slot)


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def read_state(slot):
    try:
        with open(state_file(slot)) as fhandle:
            return json.load(fhandle)
    except (OSError, ValueError):
        return None


def write_state(slot, state):
    tmp = '%s.tmp' % state_file(slot)
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fhandle:
        json.dump(state, fhandle)
    os.rename(tmp, state_file(slot))


def slot_in_use(slot):
    state = read_state(slot)
    return state is not None and pid_alive(state.get('supervisor'))


def ensure_state_dir():
    # root:wwwonly 0750: the web server (root or wwwonly) may reach the sockets, nobody else
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    os.chmod(STATE_DIR, 0o750)
    try:
        import grp
        os.chown(STATE_DIR, 0, grp.getgrnam(SOCKET_GROUP).gr_gid)
    except (KeyError, OSError):
        pass


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def tty_idle_seconds(ttyd_pid):
    """ seconds since the last input on the session tty (same source as the idle column of w(1)) """
    try:
        children = subprocess.run(
            ['/bin/pgrep', '-P', str(ttyd_pid)], capture_output=True, text=True
        ).stdout.split()
        for child in children:
            tty = subprocess.run(
                ['/bin/ps', '-o', 'tty=', '-p', child], capture_output=True, text=True
            ).stdout.strip()
            if tty and tty not in ('-', '??'):
                device = tty if tty.startswith('/dev/') else '/dev/%s' % tty
                if not os.path.exists(device) and tty.isdigit():
                    device = '/dev/pts/%s' % tty
                return time.time() - os.stat(device).st_atime
    except (OSError, ValueError):
        pass
    return None


def supervise(slot, token, user, address, idle_minutes):
    """ runs detached: start ttyd for one session and watch it until it ends """
    sock = socket_file(slot)
    base_path = '%s/%d/%s' % (URL_PREFIX, slot, token)
    started = time.time()
    state = {
        'slot': slot, 'supervisor': os.getpid(), 'ttyd': None, 'user': user, 'address': address,
        'token': token_hash(token), 'started': int(started), 'connected': None, 'idle': idle_minutes * 60
    }
    reason = {'value': 'session ended'}

    def on_term(signum, frame):
        reason['value'] = 'closed from the GUI'
        raise SystemExit()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)

    if os.path.exists(sock):
        os.unlink(sock)
    cmd = [TTYD, '--interface', sock, '--socket-owner', 'root:%s' % SOCKET_GROUP, '--base-path', base_path,
           '--writable', '--check-origin', '--once', '--max-clients', '1', '--ping-interval', '5',
           '--cwd', '/root']
    for option in CLIENT_OPTIONS:
        cmd += ['--client-option', option]
    cmd.append(SHELL)
    env = {
        'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin',
        'HOME': '/root', 'USER': 'root', 'LOGNAME': 'root', 'SHELL': '/bin/csh', 'LANG': 'C.UTF-8',
    }
    ttyd = None
    try:
        ttyd = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, env=env, cwd='/root')
        state['ttyd'] = ttyd.pid
        write_state(slot, state)
        # socket permissions: lighttpd may run as wwwonly (System > Settings > Administration)
        # and only report "ready" once ttyd accepts connections (bind and listen are not atomic)
        for _ in range(100):
            if os.path.exists(sock):
                try:
                    os.chmod(sock, 0o660)
                    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    probe.settimeout(1)
                    probe.connect(sock)
                    probe.close()
                    state['ready'] = True
                    write_state(slot, state)
                    break
                except OSError:
                    pass
            time.sleep(0.05)
        audit('session %d opened by user %s from %s (idle timeout %d min)' % (slot, user, address, idle_minutes))
        buffer = b''
        reason['value'] = 'console closed in the browser (disconnected)'
        while ttyd.poll() is None:
            ready = select.select([ttyd.stderr], [], [], 1.0)[0]
            if ready:
                chunk = os.read(ttyd.stderr.fileno(), 4096)
                if not chunk:
                    ttyd.wait()
                    break
                buffer += chunk
                while b'\n' in buffer:
                    line, buffer = buffer.split(b'\n', 1)
                    line = line.decode(errors='replace')
                    if state['connected'] is None and re.search(r'WS\s+\S+ - .*clients: 1', line):
                        state['connected'] = int(time.time())
                        write_state(slot, state)
                        audit('session %d connected for user %s from %s' % (slot, user, address))
                    elif 'refuse to serve WS client' in line or 'Origin' in line and 'not match' in line:
                        audit('session %d refused an extra/foreign client (user %s)' % (slot, user))
            now = time.time()
            if state['connected'] is None and now - started > CONNECT_TIMEOUT:
                reason['value'] = 'token expired (no connection within %d s)' % CONNECT_TIMEOUT
                break
            if state['connected'] is not None and state['idle'] > 0:
                idle = tty_idle_seconds(ttyd.pid)
                if idle is None:
                    idle = now - state['connected']
                if idle > state['idle'] and now - state['connected'] > state['idle']:
                    reason['value'] = 'idle timeout (%d min)' % idle_minutes
                    break
        if state['connected'] is None and reason['value'].startswith('console closed in the browser'):
            reason['value'] = 'ttyd exited before a client connected'
    except SystemExit:
        pass
    finally:
        if ttyd is not None and ttyd.poll() is None:
            ttyd.terminate()
            try:
                ttyd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ttyd.kill()
        for path in (sock, state_file(slot)):
            try:
                os.unlink(path)
            except OSError:
                pass
        audit('session %d closed for user %s from %s: %s (duration %d s)' % (
            slot, user, address, reason['value'], time.time() - started
        ))


def daemonize():
    """ double fork, detach from configd (stdout is configd's output file) """
    if os.fork() > 0:
        return False
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    os.closerange(3, 1024)
    os.umask(0o022)
    os.chdir('/')
    return True


def cmd_open(user, address, idle):
    if not os.access(TTYD, os.X_OK):
        return out({'status': 'error', 'message': 'ttyd is not installed'})
    try:
        idle_minutes = max(0, min(1440, int(idle)))
    except ValueError:
        idle_minutes = 15
    user = re.sub(r'[^\w@.\-]', '_', user)[:64] or 'unknown'
    address = re.sub(r'[^0-9a-fA-F.:]', '', address)[:45] or 'unknown'
    ensure_state_dir()
    with open(LOCK_FILE, 'a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        slot = None
        for candidate in range(1, MAX_SESSIONS + 1):
            if not slot_in_use(candidate):
                slot = candidate
                break
        if slot is None:
            audit('session refused for user %s from %s: maximum of %d sessions reached' % (
                user, address, MAX_SESSIONS))
            return out({'status': 'error', 'message': 'maximum of %d console sessions reached' % MAX_SESSIONS})
        token = secrets.token_urlsafe(32)
        for path in (socket_file(slot), state_file(slot)):
            if os.path.exists(path):
                os.unlink(path)
        if daemonize():
            try:
                supervise(slot, token, user, address, idle_minutes)
            finally:
                os._exit(0)
        os.wait()
        # wait (holding the lock) until ttyd listens, so the browser's first request succeeds
        for _ in range(100):
            state = read_state(slot)
            if state is not None and state.get('ready'):
                break
            time.sleep(0.05)
        else:
            return out({'status': 'error', 'message': 'console did not start'})
    out({'status': 'ok', 'slot': slot, 'token': token, 'path': '%s/%d/%s/' % (URL_PREFIX, slot, token),
         'idle': idle_minutes, 'connect_timeout': CONNECT_TIMEOUT})


def cmd_close(slot, token):
    try:
        slot = int(slot)
    except ValueError:
        return out({'status': 'error', 'message': 'invalid slot'})
    state = read_state(slot) if 1 <= slot <= MAX_SESSIONS else None
    if state is None or not secrets.compare_digest(state.get('token', ''), token_hash(token)):
        return out({'status': 'error', 'message': 'unknown session'})
    if pid_alive(state.get('supervisor')):
        os.kill(int(state['supervisor']), signal.SIGTERM)
    out({'status': 'ok'})


def cmd_list():
    sessions = []
    for slot in range(1, MAX_SESSIONS + 1):
        state = read_state(slot)
        if state is not None and pid_alive(state.get('supervisor')):
            sessions.append({key: state.get(key) for key in ('slot', 'user', 'address', 'started', 'connected')})
    out({'status': 'ok', 'max': MAX_SESSIONS, 'sessions': sessions})


if __name__ == '__main__':
    args = sys.argv[1:]
    if len(args) == 4 and args[0] == 'open':
        cmd_open(args[1], args[2], args[3])
    elif len(args) == 3 and args[0] == 'close':
        cmd_close(args[1], args[2])
    elif len(args) >= 1 and args[0] == 'list':
        cmd_list()
    else:
        out({'status': 'error', 'message': 'usage: open <user> <address> <idle> | close <slot> <token> | list'})
        sys.exit(1)
