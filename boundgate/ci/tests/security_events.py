#!/usr/bin/env python3
"""Security events end to end (integration check "security"): one IPS, one AntiVirus and one web filter verdict
on real traffic through a flow-based policy reach Log & Report > Security (/api/policy_report/records/search).

The test VM has no client or server behind it, so both run inside the firewall: two vnet jails (client
198.51.100.34, server 198.51.100.42) on epair links. The firewall's ends carry VLAN 100 interfaces created through
the product's interfaces API (198.51.100.33/29 and .41/29); the policy "CI security check" between them inspects
HTTP with an IPS profile, the default AntiVirus profile and a web filter profile with a URL filter rule.
The server answers with the output of "id" as root (IPS test signature 8999001, handed to the firewall's own
signature update script as the only rule of category emerging-attack_response, no download), the EICAR test file
(known-malware hash list of the AntiVirus) and a page under a blocked URL path (web filter).

usage (standalone, environment of vm.sh creds):  security_events.py [--keep]
"""
import base64
import io
import json
import os
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bgapi  # noqa: E402

VM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vm", "vm.sh")
POLICY = "CI security check"
PROFILE = "CI-security-check"
TAG = 100
CLIENT = {"dev": "bgsecc", "jail": "bgsec_c", "fw": "198.51.100.33", "host": "198.51.100.34", "descr": "SecCheckClient"}
SERVER = {"dev": "bgsecs", "jail": "bgsec_s", "fw": "198.51.100.41", "host": "198.51.100.42", "descr": "SecCheckServer"}
BLOCKED_HOST = "ci-blocked.example.com"
SID = 8999001
# own test signature (not a feed rule): the response of "id" run as root
RULE = ('alert ip any any -> any any (msg:"BOUNDGATE CI attack response test"; content:"uid=0|28|root|29|"; '
        'classtype:bad-unknown; sid:%d; rev:1; metadata:signature_severity Major;)\n' % SID)
# EICAR anti-virus test file, assembled here so this source file is not itself the test file
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
WAIT_READY = 300    # seconds for the inspection instance to start and the policy to divert
WAIT_EVENT = 60     # seconds from the request to the record in Log & Report


class Failed(Exception):
    pass


def ssh(cmd, check=True, timeout=600):
    proc = subprocess.run(["sh", VM, "ssh", cmd], capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise Failed("command failed on the firewall (exit %d): %s\n%s%s" % (
            proc.returncode, cmd[:300], proc.stdout[-2000:], proc.stderr[-2000:]))
    return proc.stdout


def flat(values):
    out = {}
    for key, val in values.items():
        if isinstance(val, dict):
            val = ",".join(o for o, d in val.items() if isinstance(d, dict) and d.get("selected"))
        elif isinstance(val, list):
            val = ",".join(str(x) for x in val)
        out[key] = val
    return out


def saved(res, what):
    if not isinstance(res, dict) or res.get("result") not in ("saved", "ok", "deleted") or res.get("validations"):
        raise Failed("%s refused: %s" % (what, json.dumps(res)[:600]))
    return res


def rows(path):
    res = bgapi.post(path, {"current": 1, "rowCount": -1})
    return res.get("rows", []) if isinstance(res, dict) else []


def by_name(path):
    return {r.get("name"): r.get("uuid") for r in rows(path)}


def all_ifs():
    out, stack = [], list(rows("/api/policy_net/interfaces/search_item"))
    while stack:
        row = stack.pop(0)
        out.append(row)
        stack.extend(row.get("_children", []))
    return out


def ifkey(descr):
    for row in all_ifs():
        if row.get("descr") == descr:
            return row["id"]
    return None


def feed_signature():
    """the test signature as the only rule set, through the firewall's own update script (as docsdemo/feeds.sh)"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = RULE.encode()
        info = tarfile.TarInfo("rules/emerging-attack_response.rules")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    script = """
import base64, json, sys
sys.argv = ["update_rules.py"]
sys.path.insert(0, "/usr/local/opnsense/scripts/policy_ips")
import update_rules as u
files = {u.ET_URL: base64.b64decode("%s"), u.ET_VERSION_URL: b"ci-security-check"}
u.fetch = lambda url, timeout=0: files.get(url, b"")
errs = u.download(True)
cat = u.build_catalog(errs)
print(json.dumps({"errors": errs, "categories": len(cat["categories"])}))
""" % base64.b64encode(buf.getvalue()).decode()
    out = ssh("/usr/local/bin/python3 - <<'PY'\n%s\nPY" % script)
    res = json.loads(out.strip().splitlines()[-1])
    if res["errors"] or res["categories"] < 1:
        raise Failed("test signature not taken by the update script: %s" % out[-400:])


def network_up():
    """epair links with the jails' ends inside the jails; HTTP server in the server jail"""
    files = {"uid.html": "uid=0(root) gid=0(wheel) groups=0(wheel)\n", "eicar.com": EICAR,
             "blocked/index.html": "blocked path\n"}
    writes = "\n".join("mkdir -p /tmp/bgsec/www/%s; echo %s | b64decode -r > /tmp/bgsec/www/%s" % (
        os.path.dirname(name) or ".", base64.b64encode(content.encode()).decode(), name)
        for name, content in files.items())
    cmds = ["set -e", "kldload -n if_epair if_vlan", "rm -rf /tmp/bgsec", writes]
    for side in (CLIENT, SERVER):
        cmds += [
            "a=$(ifconfig epair create); b=${a%a}b",
            "ifconfig $a name %s0 > /dev/null; ifconfig $b name %s1 > /dev/null; ifconfig %s0 up" % (
                side["dev"], side["dev"], side["dev"]),
            "jail -c name=%s persist vnet path=/ host.hostname=%s > /dev/null" % (side["jail"], side["jail"]),
            "ifconfig %s1 vnet %s" % (side["dev"], side["jail"]),
            "jexec %s sh -c 'ifconfig lo0 up; ifconfig %s1 up; ifconfig vlan%d create vlan %d vlandev %s1; "
            "ifconfig vlan%d inet %s/29 up; route -q add default %s'" % (
                side["jail"], side["dev"], TAG, TAG, side["dev"], TAG, side["host"], side["fw"]),
        ]
    cmds.append("jexec %s /usr/sbin/daemon -f -p /tmp/bgsec/http.pid /usr/local/bin/python3 -m http.server "
                "--bind %s --directory /tmp/bgsec/www 80 < /dev/null > /dev/null 2>&1" % (SERVER["jail"], SERVER["host"]))
    ssh("\n".join(cmds))


def network_down():
    ssh("for j in %s %s; do jail -r $j > /dev/null 2>&1; done; "
        "for i in %s0 %s0; do ifconfig $i destroy > /dev/null 2>&1; done; rm -rf /tmp/bgsec; true" % (
            CLIENT["jail"], SERVER["jail"], CLIENT["dev"], SERVER["dev"]), check=False)


def interfaces_up():
    """VLAN interfaces on the firewall's link ends, through the product's interfaces API"""
    keys = {}
    for side in (CLIENT, SERVER):
        key = ifkey(side["descr"])
        if key is None:
            form = flat(bgapi.get("/api/policy_net/interfaces/get_item/")["netif"])
            form.update({"kind": "vlan", "vlan_parent": side["dev"] + "0", "vlan_tag": str(TAG),
                         "name": side["descr"].lower(), "descr": side["descr"], "role": "lan", "enable": "1",
                         "ipv4_mode": "static", "ipv4_address": side["fw"] + "/29", "ipv6_mode": "none",
                         "admin_access": "", "admin_access6": ""})
            saved(bgapi.post("/api/policy_net/interfaces/add_item", {"netif": form}), "interface " + side["descr"])
            key = ifkey(side["descr"])
        if key is None:
            raise Failed("interface %s not listed after it was saved" % side["descr"])
        keys[side["descr"]] = key
    return keys


def profiles_up():
    """IPS profile (the test category blocked), web filter profile (URL filter block), default AntiVirus"""
    ips_have = by_name("/api/policy_ips/ips/search_profile")
    cur = flat(bgapi.get("/api/policy_ips/ips/get_profile/" + ips_have.get(PROFILE, ""))["profile"])
    cur.update({"name": PROFILE, "description": "integration check",
                "filters": json.dumps([{"categories": ["emerging-attack_response"], "severities": [], "action": "block"},
                                       {"categories": [], "severities": [], "action": "disable"}],
                                      separators=(",", ":")),
                "overrides": "%d:block" % SID})
    path = "set_profile/" + ips_have[PROFILE] if PROFILE in ips_have else "add_profile"
    saved(bgapi.post("/api/policy_ips/ips/" + path, {"profile": cur}), "IPS profile")
    wf_have = by_name("/api/policy_proxy/webfilter/search_item")
    cur = flat(bgapi.get("/api/policy_proxy/webfilter/get_item/" + wf_have.get(PROFILE, ""))["webfilter"])
    cur.update({"name": PROFILE, "description": "integration check", "block_categories": "",
                "monitor_categories": "", "url_filter": "block simple %s/blocked" % BLOCKED_HOST})
    path = "set_item/" + wf_have[PROFILE] if PROFILE in wf_have else "add_item"
    saved(bgapi.post("/api/policy_proxy/webfilter/" + path, {"webfilter": cur}), "web filter profile")
    av = by_name("/api/policy_proxy/antivirus/search_item").get("default")
    if not av:
        raise Failed("no default AntiVirus profile")
    bgapi.post("/api/policy_proxy/service/apply")
    bgapi.post("/api/policy_ips/service/reconfigure")
    return {"ips": by_name("/api/policy_ips/ips/search_profile")[PROFILE],
            "webfilter": by_name("/api/policy_proxy/webfilter/search_item")[PROFILE], "av": av}


def policy_up(keys, prof):
    services = {r["name"]: r["uuid"] for r in rows("/api/policy/service/search_service")}
    http = services.get("HTTP")
    if not http:
        raise Failed("service HTTP not found")
    have = {r["name"]: r["uuid"] for r in bgapi.get("/api/policy/policy/search_policy").get("rows", [])}
    body = {"enabled": "1", "name": POLICY, "srcintf": keys[CLIENT["descr"]], "dstintf": keys[SERVER["descr"]],
            "ipprotocol": "inet", "source": "any", "destination": "any", "services": http, "action": "accept",
            "log": "1", "nat": "0", "inspection_mode": "flow", "ips_profile": prof["ips"],
            "av_profile": prof["av"], "webfilter_profile": prof["webfilter"], "description": "integration check"}
    if POLICY in have:
        cur = flat(bgapi.get("/api/policy/policy/get_policy/" + have[POLICY])["policy"])
        cur.update(body)
        saved(bgapi.post("/api/policy/policy/set_policy/" + have[POLICY], {"policy": cur}), "policy")
    else:
        saved(bgapi.post("/api/policy/policy/add_policy", {"policy": body}), "policy")
    bgapi.post("/api/policy/policy/apply")


def teardown():
    have = {r["name"]: r["uuid"] for r in bgapi.get("/api/policy/policy/search_policy").get("rows", [])}
    if POLICY in have:
        bgapi.post("/api/policy/policy/del_policy/" + have[POLICY])
        bgapi.post("/api/policy/policy/apply")
    uuid = by_name("/api/policy_ips/ips/search_profile").get(PROFILE)
    if uuid:
        bgapi.post("/api/policy_ips/ips/del_profile/" + uuid)
        bgapi.post("/api/policy_ips/service/reconfigure")
    uuid = by_name("/api/policy_proxy/webfilter/search_item").get(PROFILE)
    if uuid:
        bgapi.post("/api/policy_proxy/webfilter/del_item/" + uuid)
        bgapi.post("/api/policy_proxy/service/apply")
    for side in (CLIENT, SERVER):
        key = ifkey(side["descr"])
        if key:
            bgapi.post("/api/policy_net/interfaces/del_item/" + key)
    network_down()


def fetch(path, host=None):
    """ one request from the client jail: (curl exit code, HTTP status, body size) """
    url = "http://%s%s" % (host or SERVER["host"], path)
    resolve = "--resolve %s:80:%s " % (host, SERVER["host"]) if host else ""
    out = ssh("jexec %s /usr/local/bin/curl -s -m 8 %s-o /dev/null -w '%%{http_code} %%{size_download}' '%s'; "
              "echo \" $?\"" % (CLIENT["jail"], resolve, url), check=False)
    parts = (out.strip() or "000 0 99").split()
    return int(parts[-1]), parts[0], int(parts[1]) if parts[1].isdigit() else 0


def events(view, since):
    res = bgapi.post("/api/policy_report/records/search", {
        "table": "security", "view": view, "from": int(since) - 5, "to": int(time.time()) + 60, "limit": 50,
        "filters": [{"field": "ip", "op": "eq", "values": [CLIENT["host"]]}]})
    if not isinstance(res, dict) or res.get("status") != "ok":
        raise Failed("Log & Report query (%s) failed: %s" % (view, json.dumps(res)[:300]))
    return res.get("rows", [])


def run(log=print):
    started = time.time()
    feed_signature()
    network_down()
    network_up()
    keys = interfaces_up()
    prof = profiles_up()
    policy_up(keys, prof)
    # the policy diverts to its inspection instance once that runs: until then the IPS test content passes
    ready = None
    while time.time() - started < WAIT_READY:
        rc, code, size = fetch("/uid.html")
        if rc == 0 and code == "200" and size > 0:
            time.sleep(5)
            continue
        ready = time.time()
        break
    if ready is None:
        raise Failed("the IPS test content still passes after %d s (inspection instance not diverted)" % WAIT_READY)
    log("  inspection active after %.0f s" % (ready - started))
    since = time.time()
    checks = {"ips": "/uid.html", "av": "/eicar.com", "webfilter": "/blocked/index.html"}
    blocked = {}
    for view, path in checks.items():
        rc, code, size = fetch(path, BLOCKED_HOST if view == "webfilter" else None)
        blocked[view] = not (rc == 0 and code == "200" and size > 0)
    if not all(blocked.values()):
        raise Failed("not blocked: %s" % ", ".join(v for v, b in blocked.items() if not b))
    found = {}
    while time.time() - since < WAIT_EVENT and len(found) < len(checks):
        for view in checks:
            if view not in found:
                hits = events(view, since)
                if hits:
                    found[view] = (hits[0].get("time", 0) - since, hits[0].get("signature", ""))
        if len(found) < len(checks):
            time.sleep(3)
    missing = [v for v in checks if v not in found]
    if missing:
        raise Failed("blocked but not in Log & Report > Security within %d s: %s" % (WAIT_EVENT, ", ".join(missing)))
    return "; ".join("%s: %s" % (view, sig[:80]) for view, (_, sig) in sorted(found.items()))


if __name__ == "__main__":
    try:
        print(run())
        code = 0
    except (Failed, bgapi.ApiError) as exc:
        print("FAIL: %s" % exc)
        code = 1
    if "--keep" not in sys.argv:
        teardown()
    sys.exit(code)
