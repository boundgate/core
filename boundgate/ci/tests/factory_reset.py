#!/usr/bin/env python3
"""Factory reset of System > Configuration > Restore on the CI test VM (../vm/vm.sh). Destructive: the VM's
configuration is replaced, so this runs on its own VM (or last), never against a firewall that is still needed.

usage: factory_reset.py keep | full

  keep   refusals first (GET, unknown mode, wrong host name: nothing changes), then "reset but keep network access"
         with the host name in other letter case; after the restart the firewall answers SSH and the API on the
         same LAN address with the same root key, the host name, interfaces, gateways and administrators are kept;
         firewall policies, firewall users and the setup wizard flag are gone, the new configuration is the only
         revision, the reset is in the audit log
  full   "reset everything"; after the restart (checked through the QEMU guest agent, the test SSH access is
         gone) the local database accepts root / boundgate (factory password), the LAN has the factory address,
         the setup wizard flag is set, no policies, users or revisions of the former configuration remain, the
         product's state outside the configuration is gone

Credentials and URL come from the environment (vm.sh creds), BG_VM_DIR names the VM directory.
Exit code: number of failed checks.
"""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from bgapi import call  # noqa: E402

VMSH = os.path.join(HERE, "..", "vm", "vm.sh")
VM_DIR = os.environ.get("BG_VM_DIR", "/tmp/bgvm")
FAILED = []

# configuration facts read on the firewall (python3 of the firewall, config.xml as argument)
FACTS = r'''
import sys, xml.etree.ElementTree as E
r = E.parse(sys.argv[1]).getroot()
def t(p): return (r.findtext(p) or '').strip()
print('hostname=' + t('system/hostname'))
print('lan_if=' + t('interfaces/lan/if'))
print('lan_ip=' + t('interfaces/lan/ipaddr'))
print('interfaces=' + ','.join(c.tag for c in r.find('interfaces')))
print('gateways=' + ','.join(g.findtext('name') or '' for g in r.findall('OPNsense/Gateways/gateway_item')))
print('users=' + ','.join(u.findtext('name') or '' for u in r.findall('system/user')))
print('policies=%d' % len(r.findall('OPNsense/Policy/Policy/policies/policy')))
print('fwusers=' + ','.join(u.findtext('name') or '' for u in r.findall('OPNsense/PolicyUser/users/user')))
print('wizard=%d' % (r.find('trigger_initial_wizard') is not None))
print('revision=' + t('revision/description'))
'''


def check(name, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond or not detail else ": " + str(detail)))
    if not cond:
        FAILED.append(name)


def ssh(cmd, timeout=120):
    res = subprocess.run(["sh", VMSH, "ssh", cmd], capture_output=True, text=True, timeout=timeout)
    return res.returncode, res.stdout


def facts_ssh():
    rc, out = ssh("cat > /tmp/facts.py <<'EOF'\n" + FACTS + "EOF\n/usr/local/bin/python3 /tmp/facts.py /conf/config.xml")
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line) if rc == 0 else {}


def wait_down(limit=180):
    end = time.time() + limit
    while time.time() < end:
        try:
            rc, _ = ssh("true", timeout=15)
        except subprocess.TimeoutExpired:
            rc = 1
        if rc != 0:
            return True
        time.sleep(3)
    return False


def tail_audit():
    """ follow the audit log from now on (the restart ends it; the nano image keeps /var in memory) """
    return subprocess.Popen(["sh", VMSH, "ssh", "exec tail -n 0 -F /var/log/audit/latest.log"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def audit_lines(proc):
    time.sleep(2)
    proc.kill()
    out, _ = proc.communicate()
    return [line for line in out.splitlines() if "factory reset (" in line]


def revisions_after(names, t0):
    """ every revision file (config-<epoch>.xml) was written after t0 (VM time before the reset) """
    stamps = [int(m.group(1)) for m in (re.match(r"^config-(\d+)", n) for n in names) if m]
    return bool(stamps) and min(stamps) >= t0 > 0


def reset(mode, hostname):
    return call("POST", "/api/policy_config/backup/factory_reset", {"mode": mode, "hostname": hostname})


def refusals(before):
    status, res = call("GET", "/api/policy_config/backup/factory_reset")
    check("GET refused", isinstance(res, dict) and res.get("result") == "failed", res)
    status, res = reset("everything", before["hostname"])
    check("unknown mode refused", res.get("result") == "failed" and "reset.mode" in (res.get("validations") or {}), res)
    status, res = reset("full", before["hostname"] + "x")
    check("wrong host name refused", res.get("result") == "failed" and "reset.hostname" in (res.get("validations") or {}), res)
    status, res = reset("full", "")
    check("empty host name refused", res.get("result") == "failed", res)
    _, md5 = ssh("md5 -q /conf/config.xml")
    time.sleep(5)
    _, md5b = ssh("md5 -q /conf/config.xml; test -s /conf/config.xml && echo present")
    check("configuration unchanged after refusals", md5.strip() == md5b.splitlines()[0].strip() and "present" in md5b)
    status, res = call("GET", "/api/policy_config/backup/get")
    check("page data names the host and the factory LAN", res.get("hostname") == before["hostname"]
          and re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", res.get("factory_lan", "")), res.get("factory_lan"))


def run_keep():
    before = facts_ssh()
    print("before:", before)
    check("test configuration has policies", int(before.get("policies", 0)) > 0, before.get("policies"))
    refusals(before)
    ssh("mkdir -p /var/db/ospolicy_user && touch /var/db/ospolicy_user/factory-reset-sentinel")
    t0 = int(ssh("date +%s")[1].strip() or 0)
    audit = tail_audit()
    time.sleep(3)
    status, res = reset("keep", before["hostname"].upper())
    check("keep reset accepted (host name in other case)", res.get("result") == "reset" and res.get("mode") == "keep", res)
    lines = audit_lines(audit)
    check("reset in the audit log", any("factory reset (keep network access) started by" in line for line in lines), lines)
    check("firewall goes down", wait_down())
    subprocess.run(["sh", VMSH, "wait", "900"], check=False)
    after = facts_ssh()
    print("after:", after)
    check("SSH with the same root key", bool(after))
    for key in ("hostname", "lan_if", "lan_ip", "gateways"):
        check("kept: " + key, after.get(key) == before.get(key), (before.get(key), after.get(key)))
    kept_if = [i for i in before.get("interfaces", "").split(",") if i]
    check("kept: interfaces (VPN tunnel interfaces removed)", set(after.get("interfaces", "").split(",")) <= set(kept_if)
          and {"lan", "wan"} <= set(after.get("interfaces", "").split(",")), after.get("interfaces"))
    check("kept: root", "root" in after.get("users", "").split(","))
    check("no firewall policies", after.get("policies") == "0", after.get("policies"))
    old_users = set(before.get("fwusers", "").split(",")) - {""}
    new_users = set(after.get("fwusers", "").split(",")) - {""}
    check("firewall users of the test configuration removed", len(new_users) < len(old_users) and
          not (new_users & old_users) - factory_users(), (sorted(old_users), sorted(new_users)))
    check("no setup wizard", after.get("wizard") == "0")
    _, out = ssh("ls /conf/backup; test -e /var/db/ospolicy_user/factory-reset-sentinel && echo userstate")
    lines = out.splitlines()
    check("revisions of the former configuration removed", revisions_after(lines, t0), lines)
    _, out = ssh("grep -l 'Factory reset, network access kept' /conf/backup/*.xml | wc -l")
    check("the reset configuration is a revision", out.strip() == "1", out.strip())
    check("identity state removed", "userstate" not in lines)
    status, res = call("GET", "/api/policy_config/backup/get")
    check("API answers with the kept root API key", status == 200 and res.get("hostname") == before.get("hostname"), status)


def factory_users():
    """ firewall users of the factory configuration (created by the migrations) """
    _, out = ssh("cat > /tmp/fu.py <<'EOF'\n" + FACTS + "EOF\n/usr/local/bin/python3 /tmp/fu.py /usr/local/etc/config.xml")
    return {"guest"} | set(dict(line.split("=", 1) for line in out.splitlines() if "=" in line).get("fwusers", "").split(","))


def qga_exec(script, timeout=60):
    """ run a shell script in the guest through the QEMU guest agent (the reset removes the test SSH access);
        stdout, or None when the agent does not answer """

    def request(sock, obj):
        sock.sendall((json.dumps(obj) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            buf += sock.recv(1 << 20)
        return json.loads(buf.decode()).get("return")

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(os.path.join(VM_DIR, "qga.sock"))
            token = int(time.time() * 1000) % 1000000
            sock.sendall((json.dumps({"execute": "guest-sync", "arguments": {"id": token}}) + "\n").encode())
            buf = b""
            while ('"return": %d' % token).encode() not in buf:
                buf += sock.recv(4096)
            pid = request(sock, {"execute": "guest-exec", "arguments": {
                "path": "/bin/sh", "arg": ["-c", script], "capture-output": True}})["pid"]
            end = time.time() + timeout
            while time.time() < end:
                state = request(sock, {"execute": "guest-exec-status", "arguments": {"pid": pid}})
                if state.get("exited"):
                    return base64.b64decode(state.get("out-data", "")).decode("utf-8", "replace")
                time.sleep(1)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return None


def wait_boot(limit=1500):
    """ the guest agent answers and the boot script has finished """
    end = time.time() + limit
    while time.time() < end:
        out = qga_exec("pgrep -f /usr/local/etc/rc.bootup > /dev/null || { test -s /conf/config.xml && echo booted; }", 20)
        if out and "booted" in out:
            return True
        time.sleep(10)
    return False


# the local database accepts the factory password and refuses the upstream one
AUTH = ("/usr/local/bin/php -r 'require_once(\"script/load_phalcon.php\"); "
        "$a = (new OPNsense\\Auth\\AuthenticationFactory())->get(\"Local Database\"); "
        "echo \"auth_factory=\" . ($a->authenticate(\"root\", \"boundgate\") ? \"ok\" : \"refused\") . PHP_EOL; "
        "echo \"auth_upstream=\" . ($a->authenticate(\"root\", \"opnsense\") ? \"ok\" : \"refused\") . PHP_EOL;'")


def run_full():
    before = facts_ssh()
    print("before:", before)
    refusals(before)
    ssh("mkdir -p /var/db/ospolicy_user && touch /var/db/ospolicy_user/factory-reset-sentinel")
    t0 = int(ssh("date +%s")[1].strip() or 0)
    audit = tail_audit()
    time.sleep(3)
    status, res = reset("full", before["hostname"])
    check("full reset accepted", res.get("result") == "reset" and res.get("mode") == "full", res)
    factory = res.get("address", "")
    check("factory LAN address answered", bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", factory)), factory)
    lines = audit_lines(audit)
    check("reset in the audit log", any("factory reset (reset everything) started by" in line for line in lines), lines)
    check("firewall goes down", wait_down())
    # factory configuration: the SSH access of the test configuration is gone, the checks run through the guest agent
    check("factory configuration boots", wait_boot())
    out = qga_exec("cat > /tmp/facts.py <<'EOF'\n" + FACTS + "EOF\n"
                   "/usr/local/bin/python3 /tmp/facts.py /conf/config.xml; " + AUTH + "; "
                   "echo lan_addr=$(ifconfig $(/usr/local/bin/python3 -c \"import xml.etree.ElementTree as E;"
                   "print(E.parse('/conf/config.xml').getroot().findtext('interfaces/lan/if'))\") | awk '/inet /{print $2; exit}'); "
                   "echo backups=$(ls /conf/backup 2>/dev/null | tr '\\n' ' '); "
                   "echo userstate=$(test -e /var/db/ospolicy_user/factory-reset-sentinel && echo yes || echo no)", 120) or ""
    after = dict(line.strip().split("=", 1) for line in out.splitlines() if re.match(r"^\s*[a-z_]+=", line))
    print("after:", after)
    check("root / boundgate accepted", after.get("auth_factory") == "ok", after.get("auth_factory"))
    check("upstream default password refused", after.get("auth_upstream") == "refused", after.get("auth_upstream"))
    check("factory host name", after.get("hostname") == "boundgate", after.get("hostname"))
    check("factory LAN address configured", after.get("lan_ip") == factory, after.get("lan_ip"))
    check("factory LAN address up", after.get("lan_addr") == factory, after.get("lan_addr"))
    check("setup wizard on the next sign-in", after.get("wizard") == "1")
    check("only root", after.get("users") == "root", after.get("users"))
    check("no firewall policies", after.get("policies") == "0")
    check("firewall users only the factory ones", set(after.get("fwusers", "").split(",")) <= {"", "guest"},
          after.get("fwusers"))
    check("no revisions of the former configuration", revisions_after(after.get("backups", "").split(), t0),
          after.get("backups"))
    check("identity state removed", after.get("userstate") == "no")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("keep", "full"):
        print(__doc__)
        return 2
    print("== factory reset: " + sys.argv[1])
    run_keep() if sys.argv[1] == "keep" else run_full()
    print("factory_reset: %d failed%s" % (len(FAILED), (": " + ", ".join(FAILED)) if FAILED else ""))
    return len(FAILED)


if __name__ == "__main__":
    sys.exit(main())
