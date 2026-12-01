#!/usr/bin/env python3
"""Boot tests of the Boundgate images under QEMU/KVM (Linux host). Called by test-images.sh.

  imagetest.py install --media FILE --kind serial|dvd --disk TARGET.qcow2 --out DIR
        boot the installer (memstick as USB disk, or ISO as CD), log in as "installer" on the serial console
        (the ISO's VGA-only loader is switched to the serial console at its prompt), install with UFS onto
        the virtio disk TARGET, power off. Saves the console transcript and the installer screens.
  imagetest.py boot --disk FILE [--cdrom] [--usb] [--uefi] --out DIR [--https]
        boot an image with a VGA display, wait for the console login prompt, take VGA screenshots;
        --https: the factory configuration's web GUI (LAN address --lan, from the factory config.xml) must show
        the Boundgate login page
        and accept the factory login.
  imagetest.py text FILE...
        brand check of console transcripts and OCR texts: no "OPNsense" except the licence credit.

Screens (VGA) are taken with the QEMU monitor (screendump), saved as PNG and read with tesseract when it is
installed. Serial screens are rendered with pyte when it is installed (else the ANSI-stripped stream).
Exit status 0 = pass.
"""
import argparse
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import ssl
import http.cookiejar
import zlib

ANSI = re.compile(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*\x07|[()][0-9A-Za-z]|[=>78DEHMc])")
# "OPNsense" may appear only in the credit / licence wording and in the kernel's build identifier, which is
# part of the upstream-signed kernel set
ALLOWED = [
    re.compile(r"based on OPNsense", re.I),
    re.compile(r"OPNsense\S* is a registered trademark", re.I),
    re.compile(r"Deciso"),
]
MEM = os.environ.get("BG_MEM", "2048")


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S", time.gmtime()), msg), flush=True)


# ------------------------------------------------------------------------------------------ QEMU VM
class Vm:
    def __init__(self, out, name):
        self.out = out
        self.name = name
        self.sock = os.path.join(out, name + ".console.sock")
        self.mon = os.path.join(out, name + ".monitor.sock")
        self.raw = open(os.path.join(out, name + ".console.raw"), "ab")
        self.proc = None
        self.con = None
        self.buf = ""
        self.text = ""
        self.screen = None
        try:
            import pyte  # noqa: F401
            self.pyte = __import__("pyte")
            self.screen = self.pyte.Screen(80, 25)
            self.stream = self.pyte.Stream(self.screen)
        except ImportError:
            self.pyte = None

    def start(self, args):
        for p in (self.sock, self.mon):
            if os.path.exists(p):
                os.unlink(p)
        cmd = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", MEM, "-smp", "2", "-name", self.name,
               "-chardev", "socket,id=con,path=%s,server=on,wait=off" % self.sock, "-serial", "chardev:con",
               "-monitor", "unix:%s,server,nowait" % self.mon, "-display", "none", "-vga", "std"] + args
        log("qemu: " + " ".join(cmd))
        self.proc = subprocess.Popen(cmd, stdout=open(os.path.join(self.out, self.name + ".qemu.log"), "ab"),
                                     stderr=subprocess.STDOUT)
        for _ in range(100):
            if os.path.exists(self.sock) and os.path.exists(self.mon):
                break
            time.sleep(0.1)
        self.con = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.con.connect(self.sock)
        self.con.setblocking(False)

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def pump(self, timeout=0.2):
        import select
        r, _, _ = select.select([self.con], [], [], timeout)
        if not r:
            return
        try:
            data = self.con.recv(65536)
        except BlockingIOError:
            return
        if not data:
            time.sleep(timeout)
            return
        self.raw.write(data)
        self.raw.flush()
        text = data.decode("utf-8", "replace")
        if self.screen is not None:
            self.stream.feed(text)
        plain = ANSI.sub("", text).replace("\r", "")
        self.text += plain
        self.buf = (self.buf + plain)[-30000:]
        sys.stdout.write(plain)
        sys.stdout.flush()

    def expect(self, pattern, timeout=300):
        rx = re.compile(pattern)
        deadline = time.time() + timeout
        while True:
            m = rx.search(self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return m
            if time.time() > deadline:
                raise RuntimeError("timeout after %d s waiting for %r" % (timeout, pattern))
            if not self.running():
                raise RuntimeError("VM stopped while waiting for %r" % pattern)
            self.pump(0.5)

    def settle(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.pump(0.2)

    def send(self, text):
        self.con.setblocking(True)
        self.con.sendall(text.encode())
        self.con.setblocking(False)

    def snap(self, name):
        """ the serial screen as text (pyte), saved as <name>.txt """
        if self.screen is not None:
            lines = [line.rstrip() for line in self.screen.display]
            content = "\n".join(lines).rstrip() + "\n"
        else:
            content = self.text[-3000:]
        with open(os.path.join(self.out, name + ".txt"), "w") as fh:
            fh.write(content)
        log("screen %s saved" % name)
        return content

    def monitor(self, command):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.mon)
        s.settimeout(10)
        time.sleep(0.1)
        try:
            s.recv(65536)
        except socket.timeout:
            pass
        s.sendall((command + "\n").encode())
        time.sleep(0.5)
        try:
            reply = s.recv(65536).decode("utf-8", "replace")
        except socket.timeout:
            reply = ""
        s.close()
        return reply

    def screendump(self, name):
        ppm = os.path.join(self.out, name + ".ppm")
        if os.path.exists(ppm):
            os.unlink(ppm)
        self.monitor("screendump " + ppm)
        for _ in range(50):
            if os.path.exists(ppm) and os.path.getsize(ppm) > 0:
                break
            time.sleep(0.1)
        time.sleep(0.3)
        png = os.path.join(self.out, name + ".png")
        width, height, pixels = read_ppm(ppm)
        write_png(png, width, height, pixels)
        text = ocr(ppm, width, height, pixels)
        os.unlink(ppm)
        with open(os.path.join(self.out, name + ".ocr.txt"), "w") as fh:
            fh.write(text)
        log("VGA screenshot %s (%dx%d), OCR %d characters" % (png, width, height, len(text)))
        return text

    def sendkeys(self, text):
        names = {" ": "spc", "=": "equal", ",": "comma", ".": "dot", "/": "slash", "-": "minus", "\n": "ret",
                 "_": "shift-minus", '"': "shift-apostrophe", ":": "shift-semicolon"}
        for ch in text:
            if ch in names:
                key = names[ch]
            elif ch.isupper():
                key = "shift-" + ch.lower()
            else:
                key = ch
            self.monitor("sendkey " + key)
            time.sleep(0.05)

    def stop(self):
        if self.running():
            try:
                self.monitor("quit")
            except OSError:
                pass
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        with open(os.path.join(self.out, self.name + ".console.txt"), "w") as fh:
            fh.write(self.text)


# ------------------------------------------------------------------------------------ images, OCR
def read_ppm(path):
    with open(path, "rb") as fh:
        data = fh.read()
    parts = []
    pos = 0
    while len(parts) < 4:
        while data[pos:pos + 1].isspace():
            pos += 1
        if data[pos:pos + 1] == b"#":
            pos = data.index(b"\n", pos) + 1
            continue
        end = pos
        while not data[end:end + 1].isspace():
            end += 1
        parts.append(data[pos:end])
        pos = end
    pos += 1
    if parts[0] != b"P6" or parts[3] != b"255":
        raise RuntimeError("unexpected screendump format %r" % parts)
    width, height = int(parts[1]), int(parts[2])
    return width, height, data[pos:pos + width * height * 3]


def write_png(path, width, height, pixels):
    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xffffffff)
    rows = b"".join(b"\x00" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
                 + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def ocr(ppm, width, height, pixels):
    """ tesseract on a 3x enlarged, inverted (dark text on white) grey copy of the screen """
    if subprocess.run(["sh", "-c", "command -v tesseract"], capture_output=True).returncode != 0:
        return ""
    scale = 3
    grey = bytearray(width * height)
    for i in range(width * height):
        r, g, b = pixels[3 * i], pixels[3 * i + 1], pixels[3 * i + 2]
        grey[i] = 255 - max(r, g, b)
    out = bytearray()
    for y in range(height):
        row = grey[y * width:(y + 1) * width]
        wide = bytes(v for v in row for _ in range(scale))
        out += wide * scale
    big = ppm + ".pgm"
    with open(big, "wb") as fh:
        fh.write(b"P5\n%d %d\n255\n" % (width * scale, height * scale) + bytes(out))
    proc = subprocess.run(["tesseract", big, "-", "--psm", "6"], capture_output=True, text=True)
    os.unlink(big)
    return proc.stdout


def brand_findings(text):
    found = []
    for line in text.splitlines():
        if "opnsense" not in line.lower():
            continue
        # command and file names (opnsense-shell, /usr/local/opnsense) are not product names
        rest = re.sub(r"opnsense[-_/.][\w./-]*|/[\w./-]*opnsense[\w./-]*", "", line, flags=re.I)
        if "opnsense" not in rest.lower():
            continue
        if any(rx.search(line) for rx in ALLOWED):
            continue
        found.append(line.strip())
    return found


def lan_net(lan):
    """ QEMU user network for the factory LAN address a.b.c.d/24: (network, host address, firewall address) """
    a, b, c, d = lan.split(".")
    return "%s.%s.%s.0/24" % (a, b, c), "%s.%s.%s.%d" % (a, b, c, 2 if d != "2" else 3), lan


# ------------------------------------------------------------------------------------------- install
def loader_to_serial(vm):
    """ stop the VGA loader menu's countdown and boot with serial + VGA console """
    log("waiting for the boot loader menu (VGA)")
    deadline = time.time() + 120
    seen = False
    n = 0
    while time.time() < deadline:
        vm.monitor("sendkey spc")
        n += 1
        if n % 6 == 0:
            text = vm.screendump("boot-loader-menu")
            if re.search(r"Boot Multi|Autoboot|Escape to loader|Boot Options", text, re.I):
                seen = True
                break
        time.sleep(0.3)
    if not seen:
        log("loader menu not recognised by OCR, continuing with the key sequence")
    vm.screendump("boot-loader-menu")
    vm.sendkeys("3")
    time.sleep(2)
    vm.sendkeys("\n")
    vm.sendkeys("set console=comconsole,vidconsole\n")
    vm.sendkeys("set boot_multicons=YES\n")
    vm.sendkeys("set comconsole_speed=115200\n")
    vm.screendump("boot-loader-prompt")
    vm.sendkeys("boot\n")


def do_install(args):
    os.makedirs(args.out, exist_ok=True)
    if not os.path.exists(args.disk):
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", args.disk, "20G"], check=True)
    vm = Vm(args.out, "install-" + args.kind)
    net, host, _ = lan_net(args.lan)
    qargs = ["-drive", "if=none,id=tgt,file=%s,format=qcow2,cache=unsafe" % args.disk,
             "-device", "virtio-blk-pci,drive=tgt,bootindex=2",
             "-netdev", "user,id=lan,net=%s,host=%s,ipv6=off,restrict=on" % (net, host),
             "-device", "virtio-net-pci,netdev=lan",
             "-netdev", "user,id=wan,ipv6=off", "-device", "virtio-net-pci,netdev=wan"]
    if args.kind == "dvd":
        qargs += ["-drive", "if=none,id=cd,media=cdrom,readonly=on,file=" + args.media,
                  "-device", "ide-cd,drive=cd,bootindex=0"]
    else:
        qargs += ["-device", "qemu-xhci", "-drive", "if=none,id=inst,format=raw,readonly=on,file=" + args.media,
                  "-device", "usb-storage,drive=inst,bootindex=0"]
    findings = []
    try:
        vm.start(qargs)
        if args.kind == "dvd":
            loader_to_serial(vm)
        vm.expect(r"login:", 900)
        vm.snap("01-live-login")
        vm.screendump("01-live-login-vga")
        vm.send("installer\r")
        vm.expect(r"Password:", 60)
        vm.send("opnsense\r")
        vm.expect(r"[Kk]eymap", 300)
        vm.settle(3)
        vm.snap("02-keymap")
        vm.send("\r")
        vm.expect(r"Choose one of the following tasks", 120)
        vm.settle(2)
        menu = vm.snap("03-main-menu")
        if "Boundgate" not in menu and vm.screen is not None:
            raise RuntimeError("installer menu does not name Boundgate")
        # first entry Install (ZFS), second Install (UFS)
        vm.send("\x1b[B")
        vm.settle(1)
        vm.send("\r")
        # memory warning below 3 GB of RAM ("Proceed anyway" is the default button)
        m = vm.expect(r"(Proceed anyway|Please select a disk)", 120)
        if m.group(1) == "Proceed anyway":
            vm.settle(2)
            vm.snap("04-memory")
            vm.send("\r")
            vm.expect(r"Please select a disk", 120)
        vm.settle(2)
        disks = vm.snap("05-disk")
        # the virtio disk is the target (the medium is da0 / cd0)
        vm.send("v")
        vm.settle(1)
        vm.send("\r")
        m = vm.expect(r"(recommended swap|Last Chance)", 120)
        if "swap" in m.group(1):
            vm.send("\r")
            vm.expect(r"Last Chance", 120)
        vm.settle(2)
        vm.snap("06-confirm")
        # default button is NO
        vm.send("\x1b[D")
        vm.settle(1)
        vm.send("\r")
        vm.expect(r"Installation Progress|Cloning current system", 300)
        vm.settle(5)
        vm.snap("07-progress")
        vm.expect(r"Final Configuration|Complete Install", 3600)
        vm.settle(3)
        vm.snap("08-final")
        vm.send("\x1b[B")
        vm.settle(1)
        vm.send("\r")
        vm.expect(r"Installation Complete|Halt now", 600)
        vm.settle(2)
        vm.snap("09-complete")
        vm.send("\x1b[B")
        vm.settle(1)
        vm.send("\r")
        deadline = time.time() + 300
        while vm.running() and time.time() < deadline:
            vm.pump(1)
            if re.search(r"(Uptime:|halted|Please press any key to reboot|power off)", vm.buf[-400:]):
                vm.settle(5)
                break
        log("installation finished")
        for name in sorted(os.listdir(args.out)):
            if name.endswith(".txt") and not name.endswith(".console.txt"):
                findings += ["%s: %s" % (name, f) for f in brand_findings(open(os.path.join(args.out, name)).read())]
        findings += ["console: " + f for f in brand_findings(vm.text)]
        del disks
    finally:
        vm.stop()
    if findings:
        print("brand check failed:\n  " + "\n  ".join(findings))
        return 1
    return 0


# ---------------------------------------------------------------------------------------------- boot
def gui_login(port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                         urllib.request.HTTPCookieProcessor(jar))
    base = "https://127.0.0.1:%d" % port
    page = ""
    deadline = time.time() + 900
    while time.time() < deadline:
        try:
            with opener.open(base + "/", timeout=20) as resp:
                page = resp.read().decode("utf-8", "replace")
                break
        except (OSError, urllib.error.URLError):
            time.sleep(10)
    if "passwordfld" not in page:
        raise RuntimeError("no web GUI login page on the factory LAN address")
    title = re.search(r"<title>(.*?)</title>", page, re.S)
    title = title.group(1).strip() if title else ""
    if "Boundgate" not in page or brand_findings(re.sub(r"<[^>]+>", " ", page)):
        raise RuntimeError("login page is not Boundgate's (title %r)" % title)
    hidden = dict(re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', page))
    hidden.update({"usernamefld": "root", "passwordfld": "opnsense", "login": "1"})
    with opener.open(base + "/", urllib.parse.urlencode(hidden).encode(), timeout=60) as resp:
        after = resp.read().decode("utf-8", "replace")
    if "passwordfld" in after:
        raise RuntimeError("factory login root / opnsense was refused")
    return "login page %r, factory login accepted" % title


def do_boot(args):
    os.makedirs(args.out, exist_ok=True)
    vm = Vm(args.out, args.name)
    disk = args.disk
    fmt = "qcow2" if disk.endswith(".qcow2") else "raw"
    net, host, lan = lan_net(args.lan)
    qargs = ["-netdev", "user,id=lan,net=%s,host=%s,ipv6=off,restrict=on,hostfwd=tcp:127.0.0.1:%d-%s:443"
             % (net, host, args.port, lan),
             "-device", "virtio-net-pci,netdev=lan",
             "-netdev", "user,id=wan,ipv6=off", "-device", "virtio-net-pci,netdev=wan"]
    if args.cdrom:
        qargs += ["-drive", "if=none,id=cd,media=cdrom,readonly=on,file=" + disk, "-device", "ide-cd,drive=cd,bootindex=0"]
    elif args.usb:
        qargs += ["-device", "qemu-xhci", "-drive", "if=none,id=d0,format=%s,readonly=on,file=%s" % (fmt, disk),
                  "-device", "usb-storage,drive=d0,bootindex=0"]
    else:
        qargs += ["-drive", "if=none,id=d0,format=%s,cache=unsafe,file=%s" % (fmt, disk),
                  "-device", "virtio-blk-pci,drive=d0,bootindex=0"]
    if args.uefi:
        code = next((p for p in ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd") if os.path.exists(p)), None)
        if not code:
            raise RuntimeError("no OVMF firmware (apt install ovmf)")
        qargs += ["-drive", "if=pflash,format=raw,readonly=on,file=" + code]
    findings = []
    result = 0
    try:
        vm.start(qargs)
        # the loader menu (brand and logo)
        shot = False
        deadline = time.time() + 120
        while time.time() < deadline and not shot:
            time.sleep(1)
            text = vm.screendump("01-loader")
            if re.search(r"Boot Multi|Autoboot|Boot Options", text, re.I) or not text and time.time() > deadline - 100:
                shot = True
        # the login prompt on the VGA console
        deadline = time.time() + 1200
        text = ""
        while time.time() < deadline:
            time.sleep(15)
            vm.pump(0.1)
            text = vm.screendump("02-console")
            if re.search(r"login:|Enter an option", text):
                break
        else:
            if subprocess.run(["sh", "-c", "command -v tesseract"], capture_output=True).returncode == 0:
                raise RuntimeError("no login prompt on the VGA console after 20 minutes")
        time.sleep(5)
        text = vm.screendump("02-console")
        if text and "Boundgate" not in text and "boundgate" not in text:
            findings.append("VGA console does not show Boundgate")
        findings += ["VGA: " + f for f in brand_findings(text)]
        if args.https:
            log(gui_login(args.port))
    except Exception as exc:  # report and fail
        log("FAIL: %s" % exc)
        result = 1
    finally:
        vm.stop()
    if findings:
        print("brand check failed:\n  " + "\n  ".join(findings))
        result = 1
    return result


def do_text(args):
    bad = 0
    for path in args.files:
        with open(path, errors="replace") as fh:
            found = brand_findings(ANSI.sub("", fh.read()))
        for f in found:
            print("%s: %s" % (path, f))
        bad += len(found)
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("install")
    p.add_argument("--media", required=True)
    p.add_argument("--kind", choices=["serial", "dvd"], required=True)
    p.add_argument("--disk", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--lan", required=True, help="factory LAN address of the firewall")
    p = sub.add_parser("boot")
    p.add_argument("--disk", required=True)
    p.add_argument("--name", default="boot")
    p.add_argument("--cdrom", action="store_true")
    p.add_argument("--usb", action="store_true")
    p.add_argument("--uefi", action="store_true")
    p.add_argument("--https", action="store_true")
    p.add_argument("--port", type=int, default=10543)
    p.add_argument("--lan", required=True, help="factory LAN address of the firewall")
    p.add_argument("--out", required=True)
    p = sub.add_parser("text")
    p.add_argument("files", nargs="+")
    args = parser.parse_args()
    return {"install": do_install, "boot": do_boot, "text": do_text}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
