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
    Reset responder of the inspection instances (TCP reset / HTTP block page for "reset" verdicts).

    Why: the engine's own "reject" can not work in divert mode. Its reset is written to a raw socket, leaves
    through pf, matches the state of the (diverted) connection, is diverted back into the same instance and
    dropped there with the rest of the dropped flow (eve: drop event to_client, len 40, rst true). IPv6 raw
    sockets on FreeBSD can not even carry the spoofed header. configure.py therefore writes every reject rule
    as a drop rule and lists its sid in <instance>/respond.json; this daemon follows the eve.json files and,
    for the first dropped packet of such a flow, writes a frame straight onto the client's interface (bpf,
    below pf, nothing is diverted or filtered):
      reset  TCP RST from the server to the client, sequence number = the client's next expected byte
             (ack of a dropped client packet / seq of a dropped server packet): RFC 5961 exact match
      page   (plain HTTP request dropped by the web filter) an HTTP 403 response with a block page + FIN from
             the server to the client, the request itself is never acknowledged; the browser shows the page
      page   (plain HTTP response dropped by the flow-based AntiVirus / File Filter, "page_av" / "page_ff") an
             HTTP 403 page with the file details + FIN from the server, at the client's next expected sequence
             number, when the dropped packet also carries the response headers: its payload is longer than the
             body bytes the alert reports (the client has seen nothing of the response). Otherwise part of the
             response already reached the client: a reset (the download fails, the file stays incomplete).
    The server side is not reset: its packets of the flow keep being dropped until its state times out.

    Virus scan of the flow-based AntiVirus option "scan extracted files" ("scan" in respond.json): the instance
    stores the files (filestore) and logs them (eve "fileinfo"); a worker thread sends each stored file to the
    virus scanner (clamd INSTREAM), writes detections to <log dir>/avscan.json (Log & Report: "detected, not
    blocked: flow mode") and removes the file. The file has already reached the client: detection only. The
    hash of a detected file is added to the learned part of the shared malware hash list (malware.py learn,
    thread Learner): the instances reload their rules and block the next transfer of the same file in-line.

    Option "hold files until scanned" ("hold" in respond.json, filerules.py): the packet completing a plain HTTP
    file (up to hold.max_bytes, not text / image / font types) was dropped by the hold rule, the sender retransmits
    it. Thread Holder scans these files first and writes "<flow id> <files decided> clean|infected" lines to
    hold.verdicts (read by the instance's av_hold.lua for every packet of a held flow): clean lets the
    retransmission pass, infected keeps dropping, the client gets the block page / a reset (from the hold rule's
    drop event) and the hash is learned. Scanner errors count as clean (fail open), as does a verdict that takes
    longer than hold.timeout (the Lua script passes the flow).

    respond.json: {"reset": [sid, ...], "page": [sid, ...], "profile": "<web filter profile name>",
                   "page_av": [sid, ...], "page_ff": [sid, ...], "profile_av": "...", "profile_ff": "...",
                   "scan": null | {"max_bytes": n, "clamd": "127.0.0.1:3311", "profile": uuid},
                   "hold": null | {"sid": n, "max_bytes": n, "exclude": regex, "verdicts": path, "timeout": s}}
    Usage: responder.py [--foreground]     pid file /var/run/policy_ips/responder.pid (daemon(8))
           responder.py test <iface> <client> <cport> <server> <sport> <seq>   send one reset (debug)
"""

import fcntl
import glob
import html
import ipaddress
import json
import os
import queue
import random
import re
import select
import socket
import struct
import subprocess
import sys
import syslog
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipslib  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'policy_proxy'))
try:
    import filetypes  # noqa: E402
except ImportError:
    filetypes = None

BIOCSETIF = 0x8020426c          # _IOW('B', 108, struct ifreq)
BIOCSHDRCMPLT = 0x80044275      # _IOW('B', 117, u_int)
NEIGHBOR_TTL = 60
RESCAN = 5
FLOW_KEEP = 120
MAX_FLOWS = 20000
STATS_FILE = ipslib.RUN_DIR + '/responder.json'
# client and sink of the proxy's inspection hop (PolicyProxy ProxyConfig::HOP_CLIENT / HOP_SINK)
HOP_ADDRESSES = ('127.0.0.3', '127.0.0.4')

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Web page blocked</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#eef1f5;margin:0}}
.box{{max-width:640px;margin:10vh auto;background:#fff;border-top:6px solid #c0392b;padding:28px 34px;
box-shadow:0 2px 8px rgba(0,0,0,.15)}}h1{{font-size:22px;margin:0 0 14px;color:#c0392b}}
td{{padding:4px 14px 4px 0;vertical-align:top}}td:first-child{{color:#666;white-space:nowrap}}</style></head>
<body><div class="box"><h1>Web page blocked</h1>
<p>Access to this web page is blocked by the web filter of this network.</p>
<table><tr><td>URL</td><td>{url}</td></tr><tr><td>Category</td><td>{category}</td></tr>
<tr><td>Web filter</td><td>{profile}</td></tr><tr><td>Client</td><td>{client}</td></tr></table>
<p style="color:#666;font-size:13px">Contact your network administrator if you think this is a mistake.</p>
</div></body></html>
"""


def csum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def build_packet(src, dst, sport, dport, seq, ack, flags, payload=b''):
    """ IPv4 / IPv6 packet with a TCP segment (flags: tcp flag bits) """
    s_ip, d_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq & 0xffffffff, ack & 0xffffffff, 5 << 4, flags,
                      0 if flags & 0x04 and not payload else 8192, 0, 0) + payload
    if s_ip.version == 4:
        pseudo = s_ip.packed + d_ip.packed + struct.pack('!BBH', 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
        hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), random.randint(0, 0xffff), 0x4000, 64, 6, 0,
                          s_ip.packed, d_ip.packed)
        hdr = hdr[:10] + struct.pack('!H', csum(hdr)) + hdr[12:]
        return 0x0800, hdr + tcp
    pseudo = s_ip.packed + d_ip.packed + struct.pack('!I3xB', len(tcp), 6)
    tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
    hdr = struct.pack('!IHBB16s16s', 6 << 28, len(tcp), 6, 64, s_ip.packed, d_ip.packed)
    return 0x86dd, hdr + tcp


class Neighbors:
    """ outgoing interface and link layer addresses towards a client (route + arp / ndp), cached """
    def __init__(self):
        self.cache = {}
        self.ifmac = {}

    @staticmethod
    def _run(args):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return ''

    def own_mac(self, ifname):
        if ifname not in self.ifmac:
            m = re.search(r'\n\s+ether ([0-9a-f:]{17})', self._run(['/sbin/ifconfig', ifname]))
            self.ifmac[ifname] = m.group(1) if m else None
        return self.ifmac[ifname]

    def neighbor_mac(self, addr, ifname):
        if ':' in addr:
            out = self._run(['/usr/sbin/ndp', '-n', addr])
            m = re.search(r'^\S+\s+([0-9a-f:]{17})\s+(\S+)', out, re.M)
        else:
            out = self._run(['/usr/sbin/arp', '-n', addr])
            m = re.search(r'at ([0-9a-f:]{17}) on (\S+)', out)
        if m and m.group(2) == ifname:
            return m.group(1)
        return None

    def lookup(self, client):
        now = time.time()
        entry = self.cache.get(client)
        if entry and entry[0] > now:
            return entry[1]
        result = None
        family = '-6' if ':' in client else '-4'
        out = self._run(['/sbin/route', '-n', 'get', family, client])
        m_if = re.search(r'interface: (\S+)', out)
        m_gw = re.search(r'gateway: (\S+)', out)
        if m_if:
            ifname = m_if.group(1)
            hop = client
            if m_gw and not m_gw.group(1).startswith('link#'):
                hop = m_gw.group(1).split('%', 1)[0]
            dmac, smac = self.neighbor_mac(hop, ifname), self.own_mac(ifname)
            if dmac and smac:
                result = (ifname, smac, dmac)
        if len(self.cache) > 4096:
            self.cache.clear()
        self.cache[client] = (now + (NEIGHBOR_TTL if result else 5), result)
        return result


class Injector:
    def __init__(self):
        self.fds = {}
        self.neighbors = Neighbors()

    def _bpf(self, ifname):
        fd = self.fds.get(ifname)
        if fd is None:
            fd = os.open('/dev/bpf', os.O_RDWR)
            fcntl.ioctl(fd, BIOCSETIF, struct.pack('16s16x', ifname.encode()))
            fcntl.ioctl(fd, BIOCSHDRCMPLT, struct.pack('I', 1))
            self.fds[ifname] = fd
        return fd

    def send(self, client, packets):
        """ packets: list of (ethertype, ip packet) towards client, :return: interface or None """
        hop = self.neighbors.lookup(client)
        if hop is None:
            return None
        ifname, smac, dmac = hop
        mac = lambda text: bytes(int(x, 16) for x in text.split(':'))
        try:
            fd = self._bpf(ifname)
            for ethertype, packet in packets:
                os.write(fd, mac(dmac) + mac(smac) + struct.pack('!H', ethertype) + packet)
        except OSError as e:
            syslog.syslog(syslog.LOG_ERR, 'responder: write on %s failed: %s' % (ifname, e))
            self.fds.pop(ifname, None)
            return None
        return ifname


class Instance:
    def __init__(self, port):
        self.port = port
        self.conf_stamp = None
        self.reset = set()
        self.page = set()
        self.page_av = set()
        self.page_ff = set()
        self.profile = ''
        self.profile_av = ''
        self.profile_ff = ''
        self.scan = None
        self.hold = None
        self.hold_exclude = None
        self.path = '%s/eve.json' % ipslib.instance_log_dir(port)
        self.fh = None
        self.inode = None

    def load(self):
        path = '%s/respond.json' % ipslib.instance_dir(self.port)
        try:
            stamp = os.stat(path).st_mtime
        except OSError:
            stamp = None
        if stamp == self.conf_stamp:
            return
        self.conf_stamp = stamp
        data = ipslib.load_json(path, {}) or {}
        self.reset = set(int(x) for x in data.get('reset') or [] if str(x).isdigit())
        self.page = set(int(x) for x in data.get('page') or [] if str(x).isdigit())
        self.page_av = set(int(x) for x in data.get('page_av') or [] if str(x).isdigit())
        self.page_ff = set(int(x) for x in data.get('page_ff') or [] if str(x).isdigit())
        self.profile = str(data.get('profile') or '')
        self.profile_av = str(data.get('profile_av') or '')
        self.profile_ff = str(data.get('profile_ff') or '')
        self.scan = data.get('scan') if isinstance(data.get('scan'), dict) else None
        self.hold = data.get('hold') if isinstance(data.get('hold'), dict) and self.scan is not None else None
        try:
            self.hold_exclude = re.compile(self.hold['exclude'], re.I) if self.hold else None
        except (re.error, KeyError, TypeError):
            self.hold = None

    def held(self, event):
        """ the hold rule dropped the packet that completed this file (same conditions as the rule) """
        info = event.get('fileinfo') or {}
        return (self.hold is not None and event.get('app_proto') == 'http' and info.get('state') == 'CLOSED' and
                int(info.get('size') or 0) <= int(self.hold.get('max_bytes') or 0) and
                not self.hold_exclude.search(str(info.get('magic') or '')))

    def open(self, at_end):
        try:
            st = os.stat(self.path)
        except OSError:
            return False
        if self.fh is not None and self.inode == st.st_ino and st.st_size >= self.fh.tell():
            return True
        if self.fh is not None:
            self.fh.close()
        self.fh = open(self.path, 'rb')
        self.inode = st.st_ino
        if at_end:
            self.fh.seek(0, os.SEEK_END)
        return True


class Scanner:
    """
    Virus scan of the files an instance stored (AntiVirus option "scan extracted files"): after the transfer,
    detection only. One worker thread, a bounded queue (files beyond it are skipped and removed).
    """
    QUEUE = 200
    CACHE = 4096

    def __init__(self, stats, dropped, learner=None):
        self.stats = stats
        self.learner = learner
        self.holder = None
        # (port, flow id) of the flows the responder answered: a file of a blocked transfer is not reported again
        self.dropped = dropped
        self.queue = queue.Queue(self.QUEUE)
        self.seen = {}      # sha256 => result, files repeat
        self.thread = None

    def offer(self, inst, line):
        try:
            event = json.loads(line)
        except ValueError:
            return
        info = event.get('fileinfo') or {}
        sha = str(info.get('sha256') or '')
        if not info.get('stored') or not re.match(r'^[0-9a-f]{64}$', sha):
            return
        path = '%s/filestore/%s/%s' % (ipslib.instance_log_dir(inst.port), sha[:2], sha)
        if (inst.port, event.get('flow_id')) in self.dropped:
            self.remove(path)
            return
        if self.holder is not None and inst.held(event):
            # the sender waits for this verdict: own thread, never behind the after-transfer scans
            self.holder.offer(inst, event, path)
            return
        if self.thread is None or not self.thread.is_alive():
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()
        try:
            self.queue.put_nowait((inst.port, dict(inst.scan), event, path))
        except queue.Full:
            self.stats['scan_errors'] += 1
            self.remove(path)

    @staticmethod
    def remove(path):
        try:
            os.unlink(path)
        except OSError:
            pass

    @staticmethod
    def clamd(address, path, limit):
        """ :return: (status, name): FOUND + virus name, OK, or ERROR + reason """
        host, _, port = address.rpartition(':')
        with socket.create_connection((host or '127.0.0.1', int(port)), timeout=30) as sock, open(path, 'rb') as f_in:
            sock.sendall(b'zINSTREAM\0')
            sent = 0
            while sent < limit:
                data = f_in.read(min(65536, limit - sent))
                if not data:
                    break
                sock.sendall(struct.pack('!I', len(data)) + data)
                sent += len(data)
            sock.sendall(struct.pack('!I', 0))
            answer = b''
            while not answer.endswith(b'\0'):
                data = sock.recv(4096)
                if not data:
                    break
                answer += data
        text = answer.rstrip(b'\0').decode('utf-8', 'replace')
        if text.endswith('FOUND'):
            return 'FOUND', text.rsplit(':', 1)[-1][:-len('FOUND')].strip()
        if text.endswith('OK'):
            return 'OK', ''
        return 'ERROR', text[-200:]

    def scan_file(self, scan, info, path):
        """ :return: (status, name) of a stored file, cached by hash """
        sha = info.get('sha256')
        result = self.seen.get(sha)
        if result is None:
            limit = int(scan.get('max_bytes') or 0)
            result = self.clamd(scan.get('clamd') or '127.0.0.1:3311', path, limit)
            if result[0] != 'ERROR':
                if len(self.seen) > self.CACHE:
                    self.seen.clear()
                self.seen[sha] = result
        return result

    def detected(self, port, scan, event, virus, held=False):
        info = event.get('fileinfo') or {}
        http = event.get('http') or {}
        record = {
            'timestamp': event.get('timestamp'), 'time': time.time(), 'port': port, 'profile': scan.get('profile'),
            'virus': virus, 'sha256': info.get('sha256'), 'filename': info.get('filename'), 'size': info.get('size'),
            'magic': info.get('magic'), 'proto': event.get('proto'), 'app_proto': event.get('app_proto'),
            'src_ip': event.get('src_ip'), 'src_port': event.get('src_port'), 'dest_ip': event.get('dest_ip'),
            'dest_port': event.get('dest_port'), 'hostname': http.get('hostname'), 'url': http.get('url'),
            'flow_id': event.get('flow_id'),
            # the hash goes to the learned list: the next transfer of this file is blocked
            'learned': bool(self.learner is not None and self.learner.offer(info.get('sha256'), virus)),
            # held until scanned: blocked before the client got the whole file
            'held': held,
        }
        with open('%s/avscan.json' % ipslib.instance_log_dir(port), 'a') as f_out:
            f_out.write(json.dumps(record) + '\n')
        syslog.syslog(syslog.LOG_WARNING, 'responder: %s detected in %s (flow mode: %s)' % (
            virus, info.get('filename'), 'blocked, held until scanned' if held else 'not blocked'))

    def run(self):
        while True:
            port, scan, event, path = self.queue.get()
            try:
                info = event.get('fileinfo') or {}
                sha = info.get('sha256')
                # truncated (beyond the reassembly depth) or too large: not scanned
                if sha not in self.seen and (info.get('state') != 'CLOSED' or
                                             int(info.get('size') or 0) > int(scan.get('max_bytes') or 0)):
                    continue
                result = self.scan_file(scan, info, path)
                self.stats['scanned'] += 1
                if result[0] == 'ERROR':
                    self.stats['scan_errors'] += 1
                elif result[0] == 'FOUND':
                    self.stats['detected'] += 1
                    self.detected(port, scan, event, result[1])
            except Exception as exc:  # never stop scanning on one file
                self.stats['scan_errors'] += 1
                syslog.syslog(syslog.LOG_ERR, 'responder: scan failed: %s' % exc)
            finally:
                self.remove(path)


class Holder:
    """
    verdicts of the held files (option "hold files until scanned"): one thread, FIFO (the files of a connection
    are decided in order, the Lua script counts them), verdict file per instance rewritten after each decision
    """
    KEEP = 600

    def __init__(self, responder):
        self.responder = responder
        self.queue = queue.Queue(1000)
        self.thread = None
        self.verdicts = {}      # port => {flow id: [files decided, state, time]}
        self.lock = threading.Lock()

    def offer(self, inst, event, path):
        if self.thread is None or not self.thread.is_alive():
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()
        try:
            self.queue.put_nowait((inst, event, path))
        except queue.Full:
            # nobody decides: the Lua script passes the flow after its timeout
            self.responder.stats['scan_errors'] += 1
            Scanner.remove(path)

    def write(self, inst, flow_id, state):
        now = time.time()
        with self.lock:
            table = self.verdicts.setdefault(inst.port, {})
            entry = table.get(flow_id) or [0, 'clean', now]
            if state == 'infected':
                entry = [entry[0] + 1, 'infected', now]
            elif entry[1] != 'infected':
                entry = [entry[0] + 1, 'clean', now]
            table[flow_id] = entry
            for key in [k for k, v in table.items() if now - v[2] > self.KEEP]:
                del table[key]
            content = '\n' + ''.join('%s %d %s\n' % (k, v[0], v[1]) for k, v in table.items())
            path = inst.hold.get('verdicts') or ''
            if not path.startswith(ipslib.RUN_DIR + '/'):
                return
            tmp = path + '.tmp'
            with open(tmp, 'w') as f_out:
                f_out.write(content)
            os.replace(tmp, path)

    def run(self):
        scanner = self.responder.scanner
        stats = self.responder.stats
        while True:
            inst, event, path = self.queue.get()
            flow_id = event.get('flow_id')
            try:
                info = event.get('fileinfo') or {}
                # the file store may still be writing the file
                for _ in range(100):
                    if os.path.exists(path):
                        break
                    time.sleep(0.01)
                started = time.time()
                try:
                    status, name = scanner.scan_file(inst.scan, info, path)
                except OSError as exc:
                    status, name = 'ERROR', str(exc)
                stats['scanned'] += 1
                stats['held'] += 1
                if status == 'FOUND':
                    self.write(inst, flow_id, 'infected')
                    stats['detected'] += 1
                    stats['held_blocked'] += 1
                    scanner.detected(inst.port, inst.scan, event, name, held=True)
                    http = event.get('http') or {}
                    if http.get('hostname'):
                        # block page details (the hold rule raises no alert)
                        self.responder.alerts[(inst.port, flow_id)] = (
                            http.get('hostname'), http.get('url') or '/', info.get('filename') or '', '',
                            info.get('size'))
                    self.responder.answer_held(inst, flow_id)
                else:
                    if status == 'ERROR':
                        stats['scan_errors'] += 1
                        syslog.syslog(syslog.LOG_ERR, 'responder: held file not scanned, passed: %s' % name)
                    self.write(inst, flow_id, 'clean')
                stats['hold_ms'] = int((time.time() - started) * 1000)
            except Exception as exc:  # a held flow must never wait for a dead thread
                stats['scan_errors'] += 1
                syslog.syslog(syslog.LOG_ERR, 'responder: hold verdict failed: %s' % exc)
                try:
                    self.write(inst, flow_id, 'clean')
                except Exception:
                    pass
            finally:
                Scanner.remove(path)


class Learner:
    """
    hashes of detected files => learned malware hash list (malware.py learn: dedup, retention, virus scanner
    database, rule reload of the inspection instances). One thread, detections queued meanwhile are batched.
    """
    MALWARE = os.path.dirname(os.path.abspath(__file__)) + '/malware.py'

    def __init__(self, stats):
        self.stats = stats
        self.queue = queue.Queue(1000)
        self.thread = None
        self.done = set()

    def offer(self, sha, virus):
        if sha in self.done:
            # already on its way to the list
            return True
        if self.thread is None or not self.thread.is_alive():
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()
        try:
            self.queue.put_nowait((sha, virus))
        except queue.Full:
            return False
        if len(self.done) > 4096:
            self.done.clear()
        self.done.add(sha)
        return True

    def run(self):
        while True:
            items = [self.queue.get()]
            # a short pause: detections of the same moment (several files) end in one reload
            time.sleep(2)
            while True:
                try:
                    items.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            args = ['%s=%s' % (sha, re.sub(r'[^\w.:/-]', '_', virus or '')[:64]) for sha, virus in items]
            try:
                out = subprocess.run([sys.executable, self.MALWARE, 'learn'] + args, capture_output=True, timeout=900)
                result = json.loads(out.stdout.decode() or '{}')
                self.stats['learned'] += int(result.get('added') or 0)
                syslog.syslog(syslog.LOG_NOTICE, 'responder: %d detected file hash(es) added to the malware list' % (
                    int(result.get('added') or 0)))
            except (subprocess.SubprocessError, ValueError, OSError) as exc:
                syslog.syslog(syslog.LOG_ERR, 'responder: learning hashes failed: %s' % exc)


class Responder:
    def __init__(self):
        self.instances = {}
        self.injector = Injector()
        self.flows = {}       # (port, flow_id) => time of the response (one per flow)
        self.alerts = {}      # (port, flow_id) => http host / url of the alert (for the page)
        self.stats = {'reset': 0, 'page': 0, 'failed': 0, 'started': int(time.time()), 'last': None,
                      'scanned': 0, 'detected': 0, 'scan_errors': 0, 'learned': 0, 'held': 0, 'held_blocked': 0,
                      'hold_ms': None}
        self.categories = None
        self.scanner = Scanner(self.stats, self.flows, Learner(self.stats))
        self.scanner.holder = Holder(self)
        self.hold_drops = {}  # (port, flow id) => drop event of the hold rule (sequence numbers for the answer)
        self.lock = threading.RLock()
        self.host = socket.gethostname().split('.')[0]

    def rescan(self, first=False):
        ports = set()
        for path in glob.glob(ipslib.CONF_DIR + '/i*/instance.json'):
            name = os.path.basename(os.path.dirname(path))
            if name[1:].isdigit():
                ports.add(int(name[1:]))
        for port in set(self.instances) - ports:
            inst = self.instances.pop(port)
            if inst.fh is not None:
                inst.fh.close()
        for port in ports:
            inst = self.instances.get(port)
            if inst is None:
                inst = self.instances[port] = Instance(port)
                inst.open(at_end=True)
            else:
                # rotated / recreated files are read from the start
                inst.open(at_end=False)
            inst.load()

    def category_of(self, host, path=''):
        """ category label of a host / URL (web category database of the proxy module, Web Category Overrides
            first), '' when unknown """
        try:
            if self.categories is None:
                sys.path.insert(0, '/usr/local/opnsense/scripts/policy_proxy')
                import urlcheck
                self.categories = urlcheck.Store()
            store = self.categories
            store.refresh()
            mask = store.categories(host, path if path and path.startswith('/') else '')
            cat = store.first_category(mask)
            return store.labels.get(cat, cat) if cat else ''
        except Exception:
            return ''

    def handle(self, inst, line):
        if b'"event_type":"fileinfo"' in line and inst.scan is not None:
            self.scanner.offer(inst, line)
            return
        if b'"event_type":"alert"' in line and b'"http"' in line and (inst.page or inst.page_av or inst.page_ff):
            try:
                event = json.loads(line)
            except ValueError:
                return
            http = event.get('http') or {}
            if http.get('hostname'):
                files = event.get('files') or [{}]
                meta = (event.get('alert') or {}).get('metadata') or {}
                body = files[-1].get('size')
                self.alerts[(inst.port, event.get('flow_id'))] = (
                    http.get('hostname'), http.get('url') or '/', files[-1].get('filename') or '',
                    (meta.get('ospolicy_type') or [''])[0], body if isinstance(body, int) else http.get('length'))
            return
        if b'"event_type":"drop"' not in line:
            return
        try:
            event = json.loads(line)
        except ValueError:
            return
        sid = (event.get('alert') or {}).get('signature_id')
        if inst.hold is not None and sid == inst.hold.get('sid'):
            # held packet: answered by the Holder if the file is infected
            with self.lock:
                self.hold_drops[(inst.port, event.get('flow_id'))] = (time.time(), event)
                pending = getattr(self, '_pending', {})
                if (inst.port, event.get('flow_id')) in pending:
                    pending.pop((inst.port, event.get('flow_id')))
                    self._answer(inst, event, False, 'av')
            return
        page = sid in inst.page
        file_page = 'av' if sid in inst.page_av else ('ff' if sid in inst.page_ff else None)
        if not (page or file_page or sid in inst.reset) or event.get('proto') != 'TCP':
            return
        if event.get('src_ip') in HOP_ADDRESSES or event.get('dest_ip') in HOP_ADDRESSES:
            # inspection hop of the proxy (ipshop.py answers the client with its own page)
            return
        self.answer(inst, event, page, file_page)

    def answer_held(self, inst, flow_id):
        """ infected held file (Holder thread): block page / reset with the hold rule's drop event """
        with self.lock:
            entry = self.hold_drops.get((inst.port, flow_id))
            if entry is None:
                # the drop event was not read yet: answered when it is
                if not hasattr(self, '_pending'):
                    self._pending = {}
                self._pending[(inst.port, flow_id)] = time.time()
                return
            self.answer(inst, entry[1], False, 'av')

    def answer(self, inst, event, page, file_page):
        with self.lock:
            self._answer(inst, event, page, file_page)

    def _answer(self, inst, event, page, file_page):
        drop = event.get('drop') or {}
        if drop.get('rst') or drop.get('syn'):
            return
        key = (inst.port, event.get('flow_id'))
        if key in self.flows:
            return
        self.flows[key] = time.time()
        if event.get('direction') == 'to_client':
            client, cport, server, sport = event['dest_ip'], event['dest_port'], event['src_ip'], event['src_port']
            seq, ack = drop.get('tcpseq', 0), drop.get('tcpack', 0)
            page = False
        else:
            client, cport, server, sport = event['src_ip'], event['src_port'], event['dest_ip'], event['dest_port']
            seq, ack = drop.get('tcpack', 0), drop.get('tcpseq', 0)
            # a file page replaces a response, a dropped request (upload) is reset
            file_page = None
        packets = []
        body = None
        if file_page is not None and filetypes is not None:
            host, url, name, ftype, size = (self.alerts.pop(key, None) or (server, '/', '', '', None))[:5]
            # payload of the dropped packet (eve "len": IPv4 total length, IPv6 payload length; TCP header with
            # options at most 32 bytes here): longer than the body seen so far + framing => headers included
            payload = int(drop.get('len') or 0) - (20 if ':' not in client else 0) - 32
            if isinstance(size, int) and payload > size + 32:
                body = self.file_page(file_page, inst, client, host, url, name, ftype)
        elif page:
            host, url = (self.alerts.pop(key, None) or (event.get('dest_ip'), '/'))[:2]
            body = PAGE.format(
                url=html.escape(('http://%s%s' % (host, url))[:300]), category=html.escape(self.category_of(host, url) or '-'),
                profile=html.escape(inst.profile or '-'), client=html.escape(client)
            ).encode()
        if body is not None:
            head = ('HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n'
                    'Cache-Control: no-store\r\nConnection: close\r\n\r\n' % len(body)).encode()
            payload = head + body
            # segments of at most 1200 bytes (no MSS known), the last one closes the connection (FIN)
            offset = 0
            while offset < len(payload):
                chunk = payload[offset:offset + 1200]
                last = offset + len(chunk) >= len(payload)
                packets.append(build_packet(server, client, sport, cport, seq + offset, ack,
                                            0x18 | (0x01 if last else 0), chunk))
                offset += len(chunk)
        else:
            packets.append(build_packet(server, client, sport, cport, seq, ack, 0x14))
        ifname = self.injector.send(client, packets)
        kind = 'page' if body is not None else 'reset'
        if ifname is None:
            self.stats['failed'] += 1
            syslog.syslog(syslog.LOG_WARNING, 'responder: no link layer route to %s, %s not sent' % (client, kind))
        else:
            self.stats[kind] += 1
            self.stats['last'] = int(time.time())

    def file_page(self, kind, inst, client, host, url, name, ftype):
        """ block page of a dropped plain HTTP download (AntiVirus / File Filter) """
        url = ('http://%s%s' % (host, url))[:300]
        name = os.path.basename((name or url).split('?', 1)[0].rstrip('/'))[:200]
        stamp = time.strftime('%Y-%m-%d %H:%M:%S %Z')
        if kind == 'av':
            return filetypes.block_page(
                self.host, 'AntiVirus', 'Virus blocked',
                'The file contains malware and was blocked by the security policy of this network.',
                [('File', name), ('Detection', 'malware (SHA-256 list or virus scan)'), ('URL', url),
                 ('AntiVirus', inst.profile_av), ('Client', client), ('Time', stamp)])
        label = filetypes.types().get(ftype, {}).get('label', ftype)
        return filetypes.block_page(
            self.host, 'File Filter', 'File blocked',
            'This file type may not be downloaded by the security policy of this network.',
            [('File', name), ('File type', label), ('URL', url), ('File filter', inst.profile_ff),
             ('Client', client), ('Time', stamp)])

    def sweep_filestore(self, now):
        """ stored files nobody scanned (queue full, scanner restarted, option switched off): removed after 10 min """
        if now < getattr(self, '_next_sweep', 0):
            return
        self._next_sweep = now + 60
        for path in glob.glob(ipslib.LOG_DIR + '/i*/filestore/[0-9a-f][0-9a-f]/*'):
            try:
                if now - os.stat(path).st_mtime > 600:
                    os.unlink(path)
            except OSError:
                pass

    def expire(self):
        now = time.time()
        self.sweep_filestore(now)
        with self.lock:
            if len(self.flows) > MAX_FLOWS or len(self.alerts) > MAX_FLOWS:
                keep = {k: v for k, v in self.flows.items() if now - v < FLOW_KEEP}
                # in place: the scanner holds the same dict
                self.flows.clear()
                self.flows.update(keep)
                self.alerts = dict(list(self.alerts.items())[-MAX_FLOWS // 2:])
            for key in [k for k, v in self.hold_drops.items() if now - v[0] > FLOW_KEEP]:
                self.hold_drops.pop(key, None)
            pending = getattr(self, '_pending', {})
            for key in [k for k, v in pending.items() if now - v > FLOW_KEEP]:
                pending.pop(key, None)
        try:
            with open(STATS_FILE + '.tmp', 'w') as fh:
                json.dump(self.stats, fh)
            os.replace(STATS_FILE + '.tmp', STATS_FILE)
        except OSError:
            pass

    def run(self):
        self.rescan(first=True)
        kq = select.kqueue()
        watched = {}
        next_scan = 0
        while True:
            now = time.time()
            if now >= next_scan:
                self.rescan()
                self.expire()
                next_scan = now + RESCAN
                # (re)register the eve files of all instances
                for fd in list(watched):
                    if all(i.fh is None or i.fh.fileno() != fd for i in self.instances.values()):
                        watched.pop(fd)
                for inst in self.instances.values():
                    if inst.fh is not None and inst.fh.fileno() not in watched:
                        ev = select.kevent(inst.fh.fileno(), filter=select.KQ_FILTER_VNODE,
                                           flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                                           fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND |
                                           select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME)
                        kq.control([ev], 0)
                        watched[inst.fh.fileno()] = inst
            kq.control(None, 8, 1.0)
            for inst in list(self.instances.values()):
                if inst.fh is None:
                    continue
                while True:
                    line = inst.fh.readline()
                    if not line:
                        break
                    if not line.endswith(b'\n'):
                        # incomplete line, read it again with the rest
                        inst.fh.seek(-len(line), os.SEEK_CUR)
                        break
                    try:
                        self.handle(inst, line)
                    except Exception as e:  # never die on one event
                        syslog.syslog(syslog.LOG_ERR, 'responder: %s' % e)


def main():
    syslog.openlog('policy_ips', facility=syslog.LOG_DAEMON)
    if len(sys.argv) > 1 and sys.argv[1] == 'test':
        ifname, client, cport, server, sport, seq = sys.argv[2:8]
        inj = Injector()
        print(inj.send(client, [build_packet(server, client, int(sport), int(cport), int(seq), 0, 0x14)]))
        return
    syslog.syslog(syslog.LOG_NOTICE, 'responder started')
    Responder().run()


if __name__ == '__main__':
    main()
