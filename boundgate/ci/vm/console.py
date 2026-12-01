#!/usr/bin/env python3
"""Serial console of the test VM (QEMU chardev unix socket).

  console.py SOCK                       interactive (leave with Ctrl-])
  console.py SOCK STEP [STEP ...]       scripted; steps:
      expect=<regex>[@<timeout s>]      wait for output matching regex (default timeout 300 s)
      send=<text>                       send text (\\n, \\r and \\x.. escapes are honoured)
      sleep=<s>
  Output is echoed to stdout. Exit 1 when an expect times out.
"""
import os
import re
import select
import socket
import sys
import termios
import time
import tty


def connect(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    return s


def interactive(s):
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setraw(fd)
    try:
        while True:
            r, _, _ = select.select([s, fd], [], [])
            if s in r:
                data = s.recv(4096)
                if not data:
                    break
                os.write(sys.stdout.fileno(), data)
            if fd in r:
                data = os.read(fd, 1024)
                if b"\x1d" in data:
                    break
                s.sendall(data)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def scripted(s, steps):
    buf = ""
    s.setblocking(False)

    def pump(timeout):
        nonlocal buf
        r, _, _ = select.select([s], [], [], timeout)
        if r:
            data = s.recv(65536)
            if data:
                text = data.decode("utf-8", "replace")
                sys.stdout.write(text)
                sys.stdout.flush()
                buf = (buf + text)[-20000:]

    for step in steps:
        name, _, arg = step.partition("=")
        if name == "expect":
            pat, _, tmo = arg.rpartition("@") if re.search(r"@\d+$", arg) else (arg, "", "")
            deadline = time.time() + float(tmo or 300)
            rx = re.compile(pat)
            while not rx.search(buf):
                if time.time() > deadline:
                    sys.stderr.write(f"\nconsole.py: timeout waiting for {pat!r}\n")
                    return 1
                pump(0.5)
            buf = buf[rx.search(buf).end():]
        elif name == "send":
            s.sendall(arg.encode().decode("unicode_escape").encode("latin-1"))
        elif name == "sleep":
            end = time.time() + float(arg)
            while time.time() < end:
                pump(0.2)
        else:
            raise SystemExit("unknown step " + step)
    pump(0.5)
    return 0


def main():
    s = connect(sys.argv[1])
    if len(sys.argv) == 2:
        interactive(s)
        return 0
    return scripted(s, sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
