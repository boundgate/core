#!/usr/bin/env python3
"""Integration checks of an installed Boundgate firewall (the CI test VM, see ../vm/vm.sh).

usage: integration.py [--expect-version VERSION] [--only CHECK[,CHECK...]] [--report FILE]

Checks (in this order):
  product     installed product, version, package database consistency
  repository  the platform repository under the product's name (Boundgate-Platform): pkg configuration, the
              upstream name switched off for pkg but kept for the update tools, no installed package left on
              the upstream name, firmware API names, signed set verification, pkg upgrade -n neither
              removes nor downgrades anything
  install     package install steps completed, migrations re-run cleanly
  defaults    factory defaults: policy engine and Local-In on, stock filter rules never loaded, AntiVirus always on, inspection CA,
              GeoIP country data (Geo Blocking available), the firewall resolves pkg.boundgate.org; scenario
              install also: violation logging off, session logging on, no ACME interface, security-only default
              web filter, VPN map at London; --factory (Boundgate image) also: DNS query statistics on,
              Network > DNS ISP / system DNS servers
  configd     configd knows the product's actions; read-only status actions answer
  filter      filter reload, generated rules accepted by pfctl -nf, policy anchors loaded
  api         API smoke tests of the product's modules (policies, zones, SD-WAN, IPsec, WireGuard,
              OpenVPN, Wi-Fi, users)
  match       policy match: which policy a packet would hit
  gui         login to the web GUI over HTTPS, every menu page returns 200 without PHP errors; the setup wizard
              has no menu entry and, once skipped, its page leads to the dashboard
  unit        the PHP unit tests of boundgate/tests (they need the firewall's framework)
  console     CLI console: ttyd is installed and a console session opens and answers through the web GUI
  natmode     NAT mode: a fresh factory configuration is in policy-based NAT mode (install scenario); a
              configuration with policy settings but without a NAT mode migrates to central SNAT
  nat         no stock NAT in the ruleset; a firewall policy translates only with its NAT on
  restore     System > Configuration restore of a different configuration (other host name and administrative
              access) and of the original one, with pf on: SSH and the web GUI keep answering, the policy engine
              is on, the restored Local-In is the confirmed one
  guestagent  hypervisor guest agent: on the QEMU test VM (kern.vm_guest kvm) only the QEMU guest agent runs and answers
              guest-ping through the VM's channel socket; set to Off in System > Settings it stops, back on
              Automatic it runs again
  pqc         post-quantum key exchange: web GUI negotiates X25519MLKEM768 and still X25519 / secp384r1 / TLS 1.2; sshd
              negotiates mlkem768x25519-sha256 and curve25519-sha256; an OpenVPN loopback pair with the product's
              tls-groups agrees on X25519MLKEM768 and falls back to X25519 for a classical peer; two IKEv2
              connections of charon over loopback with the product's proposals: ML-KEM hybrid, classical
              fallback, and required against classical refused (pqc_ipsec.py)
  security    security events end to end: an IPS, an AntiVirus and a web filter verdict on HTTP between two jails
              behind a flow-based policy are blocked and listed in Log & Report > Security within a minute
              (security_events.py)
  phplog      no PHP errors were logged during the run

Credentials and URL come from the environment (vm.sh creds). Exit code: number of failed checks.
"""
import argparse
import html.parser
import http.cookiejar
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bgapi  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
VM = os.path.join(HERE, "..", "vm", "vm.sh")
PHP_ERROR_MARKERS = re.compile(r"(Fatal error|Parse error|Uncaught (Error|Exception)|Stack trace:|<b>Warning</b>:|"
                               r"<b>Notice</b>:|<b>Deprecated</b>:|Volt\\Exception|Phalcon\\\\Mvc\\\\View\\\\Exception)")
RESULTS = []


class CheckFailed(Exception):
    pass


def ssh(cmd, check=True, timeout=600):
    proc = subprocess.run(["sh", VM, "ssh", cmd], capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise CheckFailed("command failed on the firewall (exit %d): %s\n%s%s" % (
            proc.returncode, cmd, proc.stdout[-2000:], proc.stderr[-2000:]))
    return proc.stdout


def expect(cond, message):
    if not cond:
        raise CheckFailed(message)


# --------------------------------------------------------------------------------------------- checks
def check_product(args):
    name = ssh("opnsense-version -n").strip()
    expect(name == "boundgate", "installed product is %r, expected 'boundgate'" % name)
    version = ssh("opnsense-version -v").strip()
    if args.expect_version:
        expect(version == args.expect_version, "installed version %s, expected %s" % (version, args.expect_version))
    info = ssh("pkg query '%n %v %R' boundgate").strip()
    expect(info.startswith("boundgate "), "pkg does not list the boundgate package: %r" % info)
    upstream = ssh("pkg info -e opnsense && echo present || echo absent").strip()
    expect(upstream.endswith("absent"), "the upstream core package is still installed next to boundgate")
    missing = ssh("pkg check -d -n 2>&1 || true")
    expect("has a missing dependency" not in missing, "missing package dependencies:\n" + missing[-2000:])
    ver = bgapi.get("/api/core/firmware/info")
    product = ver.get("product", {}) if isinstance(ver, dict) else {}
    return "boundgate %s (pkg: %s), firmware API product %s" % (
        version, info, product.get("product_name", "?") if isinstance(product, dict) else "?")


PLATFORM_REPO = "Boundgate-Platform"
REPOS_DIR = "/usr/local/etc/pkg/repos"


def repo_url(conf):
    out = ssh("sed -n 's/^[[:space:]]*url:[[:space:]]*\"\\(.*\\)\",*$/\\1/p' %s/%s" % (REPOS_DIR, conf)).strip()
    expect(out, "no url in %s/%s" % (REPOS_DIR, conf))
    return out


def check_repository(args):
    # the hook of the package install moves the installed packages in the background once pkg has ended
    ssh("I=0; while pgrep -qf platform_repository && [ $I -lt 120 ]; do sleep 2; I=$((I+2)); done", timeout=300)
    platform = ssh("jq -r .product_platform_repository /usr/local/opnsense/version/core").strip()
    expect(platform == PLATFORM_REPO, "product_platform_repository is %r, expected %r" % (platform, PLATFORM_REPO))
    # pkg: the product's name active, the upstream name switched off, same URL and keys as the upstream file
    conf = ssh("pkg -vv 2>&1")
    blocks = dict(re.findall(r"(?m)^  ([A-Za-z0-9_-]+): \{[ \t]*\n(.*?)^  \}", conf, re.S))
    expect(PLATFORM_REPO in blocks, "pkg does not know the repository %s:\n%s" % (PLATFORM_REPO, conf[-3000:]))
    expect(re.search(r"enabled\s*:\s*yes", blocks[PLATFORM_REPO]), "%s is not enabled" % PLATFORM_REPO)
    expect("OPNsense" in blocks and re.search(r"enabled\s*:\s*no", blocks["OPNsense"]),
           "the upstream repository name OPNsense is not switched off for pkg")
    expect(repo_url("%s.conf" % PLATFORM_REPO) == repo_url("OPNsense.conf"),
           "%s.conf and OPNsense.conf point to different URLs" % PLATFORM_REPO)
    keys = ssh("grep -h -e fingerprints: -e signature_type: -e priority: %s/OPNsense.conf %s/%s.conf | sort | uniq -c"
               % (REPOS_DIR, REPOS_DIR, PLATFORM_REPO))
    expect(all(line.split()[0] == "2" for line in keys.strip().splitlines()),
           "signature settings or priority differ between OPNsense.conf and %s.conf:\n%s" % (PLATFORM_REPO, keys))
    # the firmware settings writer (opnsense-update -sd via OPNsense.php) runs first, the copy follows it
    ssh("/usr/local/etc/rc.configure_firmware > /dev/null")
    expect(repo_url("%s.conf" % PLATFORM_REPO) == repo_url("OPNsense.conf"),
           "the copy did not follow the firmware settings writer")
    # no installed package pinned to the upstream name; pkg itself on the platform repository
    repos = ssh("pkg query -a '%R' | sort | uniq -c")
    expect(not re.search(r"(?m)^\s*\d+ OPNsense(-aux)?$", repos),
           "installed packages still on the upstream repository name:\n" + repos)
    pkgrepo = ssh("pkg query %R pkg").strip()
    expect(pkgrepo == PLATFORM_REPO, "pkg is annotated with repository %r" % pkgrepo)
    # the update tools: catalogue of the product's name, mirror, set signature check (opnsense-verify uses
    # OPNsense.conf by name), base and kernel set check
    out = ssh("pkg update -f 2>&1; echo EXIT=$?")
    expect("EXIT=0" in out and ("%s repository" % PLATFORM_REPO) in out and "OPNsense repository" not in out,
           "pkg update:\n" + out[-2000:])
    mirror = ssh("opnsense-update -M").strip()
    abi = ssh("opnsense-verify -a").strip()
    expanded = repo_url("%s.conf" % PLATFORM_REPO).replace("pkg+", "").replace("${ABI}", abi)
    expect(mirror and expanded.startswith(mirror + "/"),
           "opnsense-update -M %r does not match %s.conf" % (mirror, PLATFORM_REPO))
    out = ssh("/usr/local/opnsense/scripts/firmware/changelog.sh fetch 2>&1; echo EXIT=$?", timeout=300)
    expect("EXIT=0" in out, "signed changelog set did not verify (opnsense-verify):\n" + out[-2000:])
    out = ssh("opnsense-update -c -bk; echo EXIT=$?; opnsense-update -vb; opnsense-version -v base", check=False)
    expect(re.search(r"EXIT=[01]\b", out), "base / kernel set check failed:\n" + out[-2000:])
    # firmware API: sets and packages under the product's names, no upstream repository listed
    info = bgapi.get("/api/core/firmware/info")
    names = set(p.get("repository") for p in info.get("package", []) if p.get("installed", "1") == "1")
    expect("OPNsense" not in names, "firmware API lists packages of the repository OPNsense")
    sets = [p for p in info.get("package", []) if p.get("name") in ("base", "kernel")]
    expect(sets and all(p.get("repository") == PLATFORM_REPO for p in sets),
           "base / kernel sets not listed under %s: %s" % (PLATFORM_REPO, sets))
    listed = (info.get("product") or {}).get("product_repos", "")
    expect(PLATFORM_REPO in listed and not re.search(r"(^|, )OPNsense(-aux)? ", listed),
           "firmware repositories: %r" % listed)
    # an upgrade from the renamed repository neither removes nor downgrades anything
    plan = ssh("pkg upgrade -n 2>&1; true", timeout=900)
    expect(not re.search(r"(?m)^(Installed packages to be REMOVED|Installed packages to be DOWNGRADED)", plan),
           "pkg upgrade would remove or downgrade packages:\n" + plan[-3000:])
    return "%s active (OPNsense switched off for pkg); packages per repository: %s" % (
        PLATFORM_REPO, ", ".join(" ".join(l.split()[::-1]) for l in repos.strip().splitlines()))


def check_install(args):
    steps = ssh("cat /var/db/ospolicy/package-hooks.log 2>/dev/null || echo NO-LOG")
    expect("NO-LOG" not in steps, "the package install steps left no log (/var/db/ospolicy/package-hooks.log)")
    expect("FAILED " not in steps, "package install steps failed:\n" + steps[-3000:])
    out = ssh("/usr/local/opnsense/mvc/script/run_migrations.php 2>&1; echo EXIT=$?")
    expect("EXIT=0" in out, "model migrations failed on re-run:\n" + out[-2000:])
    expect(not re.search(r"(?i)(error|exception|failed)", out.replace("EXIT=0", "")),
           "model migrations reported errors on re-run:\n" + out[-2000:])
    return "package install steps ok; migrations re-run clean"


def check_configd(args):
    actions = ssh("configctl configd actions json")
    try:
        names = set(json.loads(actions).keys())
    except ValueError:
        raise CheckFailed("configd action list is not JSON: %s" % actions[:400])
    wanted = ["policy_appcontrol status", "policy_assets status", "policy_cert status", "policy_dashboard status",
              "policy_ips status", "policy_isdb status", "policy_lb status", "policy_ovpn status",
              "policy_route status", "policy_sdwan status", "policy_vpn status", "policy_wireguard status",
              "policylog status", "policywifi status"]
    missing = [a for a in wanted if a not in names]
    expect(not missing, "configd does not know: " + ", ".join(missing))
    bad = []
    for action in wanted:
        out = ssh("timeout 120 configctl %s 2>&1; echo EXIT=$?" % action, check=False)
        if "EXIT=0" not in out or re.search(r"Action not allowed|Execute error|Traceback", out):
            bad.append("%s: %s" % (action, out.strip()[-300:]))
    expect(not bad, "configd actions failed:\n" + "\n".join(bad))
    return "%d actions known, %d status actions answered" % (len(names), len(wanted))


def check_filter(args):
    out = ssh("configctl filter reload")
    expect("OK" in out, "filter reload did not report OK: %s" % out[-500:])
    out = ssh("pfctl -nf /tmp/rules.debug 2>&1; echo EXIT=$?")
    expect("EXIT=0" in out, "pfctl rejects the generated ruleset:\n" + out[-3000:])
    anchors = ssh("pfctl -sA 2>/dev/null")
    expect("ospolicy" in anchors, "no policy anchors loaded:\n" + anchors[-1000:])
    rules = ssh("for A in $(pfctl -sA | grep ospolicy); do pfctl -a \"$A\" -sr 2>/dev/null; done | wc -l").strip()
    expect(int(rules or 0) > 0, "the policy anchors hold no rules")
    return "ruleset accepted, %d rules in the policy anchors" % int(rules)


API_SMOKE = [
    # (area, method, path, expected top-level key)
    ("policies", "GET", "/api/policy/policy/search_policy", "rows"),
    ("policies", "GET", "/api/policy/policy/apply_status", None),
    ("central SNAT", "POST", "/api/policy/central_snat/search_rule", "rows"),
    ("zones", "POST", "/api/policy_net/zones/search_zone", "rows"),
    ("interfaces", "POST", "/api/policy_net/interfaces/search_item", "rows"),
    ("SD-WAN", "POST", "/api/policy_sdwan/members/search_member", "rows"),
    ("SD-WAN", "POST", "/api/policy_sdwan/zones/search_zone", "rows"),
    ("IPsec", "GET", "/api/policy_vpn/tunnels/list", "rows"),
    ("WireGuard", "GET", "/api/policy_wireguard/wireguard/list_instances", "rows"),
    ("WireGuard", "GET", "/api/policy_wireguard/wireguard/list_peers", "rows"),
    ("OpenVPN", "POST", "/api/policy_ovpn/instances/search_instance", "rows"),
    ("Wi-Fi", "POST", "/api/policy_wifi/aps/search_ap", "rows"),
    ("Wi-Fi", "POST", "/api/policy_wifi/ssids/search_ssid", "rows"),
    ("Wi-Fi", "GET", "/api/policy_wifi/aps/firmware", "rows"),
    ("users", "POST", "/api/policy_user/users/search", "rows"),
    ("users", "POST", "/api/policy_user/groups/search", "rows"),
    ("addresses", "GET", "/api/policy/address/names", None),
    ("services", "POST", "/api/policy/service/search_service", "rows"),
    ("routing", "GET", "/api/policy_route/routes/list", "rows"),
]

EXPECTED_OBJECTS = [
    # area, path, method, name field, names created by setup_config.py
    ("policies", "/api/policy/policy/search_policy", "GET", "name", ["LAN to DMZ", "LAN to Internet"]),
    ("zones", "/api/policy_net/zones/search_zone", "POST", "name", ["Internal", "Untrusted"]),
    ("IPsec", "/api/policy_vpn/tunnels/list", "GET", "name", ["Branch-Office", "Remote-Access"]),
    ("WireGuard", "/api/policy_wireguard/wireguard/list_instances", "GET", "name", ["Remote-Users"]),
    ("users", "/api/policy_user/users/search", "POST", "name", ["alice", "bob", "carol"]),
    ("SD-WAN", "/api/policy_sdwan/members/search_member", "POST", "comments", ["ISP-A", "ISP-B"]),
]


def check_api(args):
    bad = []
    for area, method, path, key in API_SMOKE:
        body = {"current": 1, "rowCount": -1} if method == "POST" else None
        status, res = bgapi.call(method, path, body)
        if status != 200:
            bad.append("%s: HTTP %d %s %s" % (area, status, method, path))
        elif not isinstance(res, (dict, list)) or (key and key not in res):
            bad.append("%s: unexpected answer from %s: %s" % (area, path, json.dumps(res)[:200]))
    if not args.no_config:
        for area, path, method, field, names in EXPECTED_OBJECTS:
            body = {"current": 1, "rowCount": -1} if method == "POST" else None
            status, res = bgapi.call(method, path, body)
            have = {r.get(field) for r in (res.get("rows", []) if isinstance(res, dict) else [])}
            missing = [n for n in names if n not in have]
            if missing:
                bad.append("%s: test objects missing after setup: %s" % (area, ", ".join(missing)))
    # read only: an unknown endpoint is a clean 404, not a PHP error page
    status, text = bgapi.call("GET", "/api/policy/policy/no_such_action", raw=True)
    if status not in (404, 400) or PHP_ERROR_MARKERS.search(text):
        bad.append("unknown endpoint answered HTTP %d: %s" % (status, text[:200]))
    expect(not bad, "API smoke tests failed:\n" + "\n".join(bad))
    return "%d endpoints answered" % len(API_SMOKE)


def check_match(args):
    if args.no_config:
        return "skipped (no test configuration loaded)"
    status, res = bgapi.call("POST", "/api/policy/policy/match_policy", {"match": {
        "srcintf": "lan", "dstintf": "wan", "protocol": "tcp", "source": "192.0.2.20", "source_port": "40000",
        "destination": "198.51.100.200", "destination_port": "443"}})
    expect(status == 200 and isinstance(res, dict) and res.get("status") == "ok",
           "policy match request failed: HTTP %d %s" % (status, json.dumps(res)[:500]))
    policies = {r["uuid"]: r["name"] for r in bgapi.get("/api/policy/policy/search_policy").get("rows", [])}
    hit = policies.get(res.get("match"), res.get("match"))
    expect(hit == "LAN to Internet" and res.get("action") == "accept",
           "LAN -> internet HTTPS matched %r (%s), expected 'LAN to Internet' (accept); trace: %s" % (
               hit, res.get("action"), json.dumps(res.get("trace", []))[:800]))
    # a guest has no way into the internal zone
    status, res2 = bgapi.call("POST", "/api/policy/policy/match_policy", {"match": {
        "srcintf": guest_ifkey(), "dstintf": "lan", "protocol": "tcp", "source": "192.0.2.170",
        "destination": "192.0.2.20", "destination_port": "445"}})
    expect(status == 200 and res2.get("action") == "deny",
           "guest -> LAN SMB was not denied: %s" % json.dumps(res2)[:800])
    hit2 = policies.get(res2.get("match"), res2.get("match"))
    return "LAN->internet: %s (%s); guest->LAN: %s (%s)" % (hit, res.get("action"), hit2, res2.get("action"))


def guest_ifkey():
    stack = list(bgapi.post("/api/policy_net/interfaces/search_item", {"current": 1, "rowCount": -1}).get("rows", []))
    while stack:
        row = stack.pop(0)
        if row.get("descr") == "Guest":
            return row["id"]
        stack.extend(row.get("_children", []))
    raise CheckFailed("interface Guest not found")


class _Form(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("type") == "hidden" and a.get("name"):
            self.hidden[a["name"]] = a.get("value", "")


def menu_urls(nodes, out):
    for node in nodes or []:
        # menu patterns ("/ui/cron/*", "/index.php*") stand for the page itself
        url = (node.get("Url") or node.get("url") or "").split("*")[0]
        if url and not url.startswith("http") and "logout" not in url and url not in out:
            out.append(url)
        menu_urls(node.get("Children") or node.get("children"), out)
    return out


def check_gui(args):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                         urllib.request.HTTPCookieProcessor(jar))
    base = bgapi.BASE

    def fetch(path, data=None):
        req = urllib.request.Request(base + path, data=data)
        try:
            with opener.open(req, timeout=120) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, path, exc.read().decode("utf-8", "replace")

    status, _, page = fetch("/")
    expect(status == 200, "login page answered HTTP %d" % status)
    form = _Form()
    form.feed(page)
    fields = dict(form.hidden)
    fields.update({"usernamefld": os.environ.get("BG_GUI_USER", "root"), "passwordfld": os.environ["BG_ROOT_PASS"], "login": "1"})
    status, url, page = fetch("/", urllib.parse.urlencode(fields).encode())
    expect(status == 200 and "passwordfld" not in page,
           "GUI login failed (HTTP %d, %s): still on the login page" % (status, url))

    tree = bgapi.get("/api/core/menu/tree")
    urls = menu_urls(tree if isinstance(tree, list) else tree.get("items", tree.get("menu", [])), [])
    expect(len(urls) > 20, "menu tree has only %d pages" % len(urls))
    bad = []
    started = time.time()
    for url in urls:
        status, final, page = fetch(url)
        if status != 200:
            bad.append("%s: HTTP %d" % (url, status))
        elif "passwordfld" in page and "usernamefld" in page:
            bad.append("%s: redirected to the login page" % url)
        else:
            m = PHP_ERROR_MARKERS.search(page)
            if m:
                start = max(0, m.start() - 80)
                bad.append("%s: PHP error in the page: %s" % (url, re.sub(r"<[^>]+>", "", page[start:m.end() + 200])
                                                              .replace("\n", " ")[:300]))
    expect(not bad, "%d of %d menu pages failed:\n%s" % (len(bad), len(urls), "\n".join(bad)))
    # the setup wizard runs once: no menu entry, and once skipped (or finished) its page leads to the dashboard
    expect(not any("/ui/policy_setup/wizard" in url for url in urls), "the menu has a Setup Wizard entry")
    res = bgapi.post("/api/policy_setup/wizard/skip")
    expect(res.get("result") == "done", "wizard skip answered %s" % json.dumps(res)[:200])
    status, final, page = fetch("/ui/policy_setup/wizard")
    expect(status == 200 and urllib.parse.urlparse(final).path in ("/", "/index.php", "/ui/core/dashboard")
           and "passwordfld" not in page,
           "after the wizard was skipped, /ui/policy_setup/wizard answered HTTP %d at %s instead of the dashboard"
           % (status, final))
    return "logged in, %d menu pages answered 200 in %d s; setup wizard: no menu entry, leads to the dashboard " \
        "once skipped" % (len(urls), time.time() - started)


def check_unit(args):
    tests = sorted(f for f in os.listdir(os.path.join(HERE, "..", "..", "tests")) if f.endswith("_test.php"))
    ssh("rm -rf /tmp/bgtests && mkdir -p /tmp/bgtests")
    for name in tests:
        subprocess.run(["sh", VM, "put", os.path.join(HERE, "..", "..", "tests", name), "/tmp/bgtests/" + name],
                       check=True, timeout=120)
    bad = []
    for name in tests:
        out = ssh("cd /tmp/bgtests && /usr/local/bin/php %s 2>&1; echo EXIT=$?" % name, check=False)
        if not out.rstrip().endswith("EXIT=0"):
            bad.append("%s:\n%s" % (name, out.strip()[-1500:]))
    expect(not bad, "PHP unit tests failed:\n" + "\n".join(bad))
    return "%d PHP unit test files passed" % len(tests)


def check_console(args):
    version = ssh("/usr/local/bin/ttyd --version 2>&1 || echo MISSING").strip()
    expect("MISSING" not in version and "ttyd" in version.lower(), "ttyd is not installed: %s" % version)
    out = ssh("configctl policy_cli open ci-test 192.0.2.2 5").strip()
    try:
        session = json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        raise CheckFailed("console open answered no JSON: %s" % out[-500:])
    expect(session.get("status") == "ok", "the console did not open: %s" % out[-500:])
    try:
        status, page = bgapi.call("GET", session["path"], raw=True)
        expect(status == 200 and "<html" in page.lower(),
               "the console page %s answered HTTP %d: %s" % (session["path"], status, page[:200]))
    finally:
        ssh("configctl policy_cli close %s %s" % (session.get("slot"), session.get("token")), check=False)
    return "%s; session opened, page served through the web GUI" % version


NAT_MODE_PHP = r"""
require_once('script/load_phalcon.php');
$mdl = new OPNsense\Policy\Policy();
echo (string)$mdl->general->nat_mode, "\n";
"""

NAT_STRIP_PHP = r"""
require_once('script/load_phalcon.php');
$cfg = OPNsense\Core\Config::getInstance();
$node = $cfg->object()->OPNsense->Policy->Policy;
unset($node->general->nat_mode);
$node['version'] = '1.0.2';
$cfg->save();
echo "stripped\n";
"""


def php(code):
    return ssh("cd /usr/local/opnsense/mvc && /usr/local/bin/php -r %s" % shell_quote(code)).strip()


def shell_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def check_natmode(args):
    mode = php(NAT_MODE_PHP).splitlines()[-1]
    if args.scenario == "install":
        expect(mode == "policy", "a fresh factory configuration is in NAT mode %r, expected 'policy'" % mode)
    ssh("cp /conf/config.xml /var/tmp/bg-natmode.xml")
    try:
        php(NAT_STRIP_PHP)
        out = ssh("/usr/local/opnsense/mvc/script/run_migrations.php 2>&1; echo EXIT=$?")
        expect("EXIT=0" in out, "migrations failed:\n" + out[-1500:])
        migrated = php(NAT_MODE_PHP).splitlines()[-1]
        expect(migrated == "central", "policy settings without a NAT mode migrated to %r, expected 'central'" % migrated)
    finally:
        ssh("cp /var/tmp/bg-natmode.xml /conf/config.xml")
    return "fresh configuration: %s; configuration without NAT mode migrated to central" % mode


RESTORE_STATE_PHP = r"""
require_once('script/load_phalcon.php');
echo OPNsense\Policy\LocalInCompiler::pending() ? "pending" : "confirmed", "\n";
"""


def upload_restore(path_on_host):
    """ POST the configuration file to System > Configuration > Restore (whole file, no reboot) """
    boundary = "----bgci%d" % int(time.time() * 1000)
    content = open(path_on_host, "rb").read()
    parts = []
    for name, value in (("areas", "[]"), ("keep_console", "1"), ("flush_history", "0"), ("reboot", "0")):
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                      % (boundary, name, value)).encode())
    parts.append(("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"config.xml\"\r\n"
                  "Content-Type: application/xml\r\n\r\n" % boundary).encode() + content + b"\r\n")
    parts.append(("--%s--\r\n" % boundary).encode())
    req = urllib.request.Request(bgapi.BASE + "/api/policy_config/backup/restore", data=b"".join(parts),
                                 method="POST", headers={"Authorization": bgapi.AUTH,
                                                         "Content-Type": "multipart/form-data; boundary=" + boundary})
    with urllib.request.urlopen(req, context=bgapi.CTX, timeout=300) as resp:
        return json.loads(resp.read().decode("utf-8", "replace") or "{}")


def restored_state(label, before, hostname):
    """ wait for the background step of the restore (config_restored.sh), then: management access with pf on,
    the restored configuration in place, policy engine on, no unapplied Local-In changes """
    deadline = time.time() + 420
    while True:
        try:
            out = ssh("grep -c 'configuration restored' /var/db/ospolicy/firstboot.log; "
                      # bracketed first letter: the pattern does not match this shell's own command line
                      "pgrep -f '[c]onfig_restored[.]sh' > /dev/null && echo BUSY || echo IDLE",
                      check=False, timeout=60)
            lines = out.strip().splitlines()
            if len(lines) >= 2 and int(lines[0] or 0) > before and lines[-1] == "IDLE":
                break
        except Exception:  # noqa: BLE001 - management access may be gone: that is what the check reports
            pass
        if time.time() > deadline:
            raise CheckFailed("%s: the firewall did not finish applying the restored configuration within 7 "
                              "minutes (or SSH no longer answers)" % label)
        time.sleep(10)
    pf = ssh("pfctl -si | head -n 1")
    expect("Enabled" in pf, "%s: pf is not enabled: %s" % (label, pf))
    # the configuration in place (a restore without reboot does not apply system settings such as the host name)
    name = ssh("sed -n 's|.*<hostname>\\(.*\\)</hostname>.*|\\1|p' /conf/config.xml | head -n 1").strip()
    expect(name == hostname, "%s: host name %r in config.xml, expected %r (configuration not in place)"
           % (label, name, hostname))
    engine = php("require_once('script/load_phalcon.php'); echo (new OPNsense\\Policy\\Policy())->general->enabled, "
                 "\"\\n\";").splitlines()[-1]
    expect(engine == "1", "%s: policy engine setting %r (always on)" % (label, engine))
    # PolicyCompiler::IMPLICIT_DENY_LABEL
    expect(ssh("pfctl -a ospolicy -sr | grep -c 00000000-0000-4000-8000-0000000000de", check=False).strip()
           not in ("", "0"),
           "%s: the firewall policy anchor has no implicit deny" % label)
    localin = php(RESTORE_STATE_PHP).splitlines()[-1]
    expect(localin == "confirmed", "%s: the restored Local-In is not the confirmed one (%s)" % (label, localin))
    info = bgapi.get("/api/core/firmware/info")
    expect(bool(info), "%s: the web GUI API did not answer" % label)


def check_restore(args):
    # a different configuration: this one with another host name and other administrative access on LAN (HTTPS
    # and SSH only), restored through System > Configuration with pf on; then the original configuration back
    import xml.etree.ElementTree as ET

    def count():
        return int(ssh("grep -c 'configuration restored' /var/db/ospolicy/firstboot.log || true").strip() or 0)

    tmp = tempfile.mkdtemp(prefix="bgci-restore-")
    try:
        original, other = os.path.join(tmp, "original.xml"), os.path.join(tmp, "other.xml")
        text = ssh("cat /conf/config.xml")
        with open(original, "w") as fh:
            fh.write(text)
        own = ssh("sed -n 's|.*<hostname>\\(.*\\)</hostname>.*|\\1|p' /conf/config.xml | head -n 1").strip()
        root = ET.fromstring(text)
        root.find("system/hostname").text = "bgci-restored"
        changed = False
        for node in root.findall("OPNsense/PolicyNet/Interfaces/interface"):
            if node.findtext("ifkey") == "lan":
                for tag in ("admin_access", "admin_access6"):
                    field = node.find(tag)
                    if field is None:
                        field = ET.SubElement(node, tag)
                    field.text = "https,ssh"
                changed = True
        expect(changed, "the configuration has no LAN entry in the interface settings")
        ET.ElementTree(root).write(other, encoding="utf-8", xml_declaration=True)
        before = count()
        res = upload_restore(other)
        expect(res.get("result") == "restored", "restore of the different configuration failed: %s"
               % json.dumps(res)[:400])
        restored_state("different configuration restored", before, "bgci-restored")
        before = count()
        res = upload_restore(original)
        expect(res.get("result") == "restored", "restore of the original configuration failed: %s"
               % json.dumps(res)[:400])
        restored_state("original configuration restored", before, own)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return "a different configuration and the original restored with pf on: management access kept, engine on, " \
        "Local-In confirmed"



def check_nat(args):
    # stock NAT (automatic / manual outbound, port forwards, 1:1, NPTv6) is never loaded; traffic is translated
    # by a firewall policy with NAT on (per-policy NAT) and nothing else
    stock = [l for l in ssh("pfctl -sn").splitlines() if re.match(r"(nat|binat) ", l)]
    expect(not stock, "stock NAT rules in the main ruleset:\n" + "\n".join(stock[:10]))
    rows = bgapi.get("/api/policy/policy/search_policy").get("rows", [])
    lan = next((r for r in rows if r.get("name") == "LAN to Internet"), None)
    expect(lan is not None, "test policy 'LAN to Internet' not found")

    def nat_rules():
        return len([l for l in ssh("pfctl -a ospolicy -sr").splitlines() if "nat-to" in l and lan["uuid"] in l])

    def set_nat(value):
        res = bgapi.post("/api/policy/policy/set_policy/" + lan["uuid"], {"policy": {"nat": value}})
        expect((res or {}).get("result") == "saved", "set NAT %s: %s" % (value, json.dumps(res)[:300]))
        bgapi.post("/api/policy/policy/apply")

    before = nat_rules()
    expect(before == 0, "the policy without NAT has %d translating rules" % before)
    try:
        set_nat("1")
        on = nat_rules()
        expect(on > 0, "the policy with NAT on has no translating (nat-to) rule in the policy anchor")
    finally:
        set_nat("0")
    after = nat_rules()
    expect(after == 0, "NAT switched off again, still %d translating rules" % after)
    return "no stock NAT; policy NAT on: %d translating rules, off: none" % on


DEFAULTS_PHP = r"""
require_once('script/load_phalcon.php');
$policy = new OPNsense\Policy\Policy();
$proxy = new OPNsense\PolicyProxy\PolicyProxy();
$ca = OPNsense\PolicyProxy\InspectionCa::current($proxy);
$wf = '';
foreach ($proxy->webfilters->webfilter->iterateItems() as $node) {
    if ((string)$node->name === 'default') {
        $wf = (string)$node->block_categories;
    }
}
$loc = new OPNsense\PolicyVpn\DeviceLocation();
$geo = @json_decode((string)@file_get_contents('/usr/local/share/GeoIP/alias.stats'), true);
$unbound = new OPNsense\Unbound\Unbound();
/* the installed factory configuration (what a new installation starts from; the CI configuration sets SSH itself) */
$sample = simplexml_load_file('/usr/local/etc/config.xml.sample');
$lanScope = 0;
foreach ((new OPNsense\PolicyNet\NetServices())->dhcp->scope->iterateItems() as $scope) {
    if ((string)$scope->interface === 'lan' && (string)$scope->v4_enabled === '1') {
        $lanScope++;
    }
}
echo json_encode([
    'factory_ssh' => $sample === false ? null : [(string)$sample->system->ssh->enabled,
        isset($sample->system->ssh->permitrootlogin), isset($sample->system->ssh->passwordauth)],
    'dhcp_lan_scope' => $lanScope,
    'dhcp_conflicts' => OPNsense\PolicyNet\DhcpSync::conflicts(),
    'stock_services' => [
        'kea4' => (string)(new OPNsense\Kea\KeaDhcpv4())->general->enabled,
        'kea6' => (string)(new OPNsense\Kea\KeaDhcpv6())->general->enabled,
        'ids' => (string)(new OPNsense\IDS\IDS())->general->enabled,
        'monit' => (string)(new OPNsense\Monit\Monit())->general->enabled,
        'gw_switch' => isset(OPNsense\Core\Config::getInstance()->object()->system->gw_switch_default) ? '1' : '0',
    ],
    'engine' => (string)$policy->general->enabled,
    'localin' => (string)(new OPNsense\Policy\LocalIn())->general->enabled,
    'deny_log' => (string)$policy->general->implicit_deny_log,
    'deny_log6' => (string)$policy->general->implicit_deny_log6,
    'session_log' => (string)(new OPNsense\PolicyReport\PolicyReport())->general->enabled,
    'acme_interfaces' => (string)(new OPNsense\PolicyCert\PolicyCert())->acme->interfaces,
    'av_engine' => (string)$proxy->general->av_engine,
    'av_failopen' => (string)$proxy->general->av_failopen,
    'webfilter_default' => $wf,
    'ca' => $ca ? $ca['descr'] : '',
    'ca_usable' => $ca ? (bool)$ca['usable'] : false,
    'dns_stats' => (string)$unbound->general->stats,
    'dns_forwarding' => (string)$unbound->forwarding->enabled,
    'dns_upstream' => (string)(new OPNsense\PolicyNet\NetServices())->dns->upstream,
    'geo_networks' => (int)($geo['address_count'] ?? 0),
    'location' => [(string)$loc->mode, (string)$loc->latitude, (string)$loc->longitude],
]), "\n";
"""

SECURITY_CATEGORIES = ["cryptojacking", "ddos", "dialer", "malware", "phishing", "stalkerware"]


def check_defaults(args):
    """Factory defaults of a new installation (scenario install); an upgrade keeps stored settings and is checked
    only for what is always true (engine on, AntiVirus on, inspection CA, GeoIP data, DNS)."""
    # SSH answers before the start scripts of the boot are through: wait for the first boot step (factory
    # defaults: inspection CA, GeoIP data) to have run and ended
    deadline = time.time() + 300
    while time.time() < deadline:
        # done in this boot: by the start script of the boot (images, any boot after the installation) or by the
        # package install steps (package installation without a reboot since)
        out = ssh("B=$(sysctl -n kern.boottime | sed 's/[^0-9]*\\([0-9]*\\).*/\\1/'); D=/var/db/ospolicy; "
                  "for F in $D/firstboot.log $D/package-hooks.log; do "
                  "[ -f $F ] && [ $(stat -f %m $F) -ge $B ] && grep -q -e '^== boot' -e '^ok factory-defaults' $F && echo DONE; "
                  "done; pgrep -f '[f]irstboot[.]sh|[f]actory_defaults[.]php' > /dev/null && echo BUSY || echo IDLE",
                  check=False)
        lines = out.strip().splitlines()
        if "DONE" in lines and lines[-1] == "IDLE":
            break
        time.sleep(5)
    d = json.loads(php(DEFAULTS_PHP).splitlines()[-1])
    bad = []

    def want(name, ok, detail):
        if not ok:
            bad.append("%s: %s" % (name, detail))

    want("policy engine", d["engine"] == "1" and d["localin"] == "1",
         "engine %r, Local-In %r (expected both on)" % (d["engine"], d["localin"]))
    # no stock NAT: nothing translates outside the firewall policies (no automatic outbound rules)
    stock = [l for l in ssh("pfctl -sn").splitlines() if re.match(r"(nat|binat) ", l)]
    want("stock NAT", not stock, "stock NAT rules in the main ruleset:\n" + "\n".join(stock[:10]))
    # stock filter rules are never loaded: a rule added through the stock API stays out of the ruleset
    probe = "bgci stock rule probe"
    res = bgapi.post("/api/firewall/filter/add_rule", {"rule": {
        "enabled": "1", "action": "pass", "interface": "lan", "direction": "in", "ipprotocol": "inet",
        "protocol": "any", "source_net": "any", "destination_net": "any", "description": probe}})
    uuid = (res or {}).get("uuid", "")
    try:
        bgapi.post("/api/firewall/filter/apply")
        ssh("configctl filter reload > /dev/null")
        debug = ssh("cat /tmp/rules.debug")
        want("stock filter rules", uuid and uuid not in debug and probe not in debug,
             "a stock filter rule (%s) is in the ruleset" % (uuid or "not created: %s" % json.dumps(res)[:200]))
    finally:
        if uuid:
            bgapi.post("/api/firewall/filter/del_rule/" + uuid)
            bgapi.post("/api/firewall/filter/apply")
    want("AntiVirus", d["av_engine"] == "1", "engine setting %r (always on)" % d["av_engine"])
    status, res = bgapi.call("GET", "/api/policy_proxy/service/get_settings")
    want("AntiVirus setting", status == 200 and "av_engine" not in (res.get("settings") or {}),
         "the settings API still offers av_engine (HTTP %d)" % status)
    want("inspection CA", d["ca"] == "Boundgate Inspection CA" and d["ca_usable"],
         "CA %r (usable %s), expected 'Boundgate Inspection CA'" % (d["ca"], d["ca_usable"]))
    status, pem = bgapi.call("GET", "/api/policy_proxy/ssl/download_ca", raw=True)
    want("inspection CA download", status == 200 and "BEGIN CERTIFICATE" in pem,
         "GET /api/policy_proxy/ssl/download_ca answered HTTP %d" % status)
    want("GeoIP", d["geo_networks"] > 100000, "%d networks loaded (Geo Blocking not available)" % d["geo_networks"])
    status, res = bgapi.call("GET", "/api/policy_security/matrix/get")
    geo = ((res or {}).get("engines") or {}).get("geoip") or {} if status == 200 and isinstance(res, dict) else {}
    want("Geo Blocking", geo.get("available") is True, "Security Profiles report %s" % json.dumps(geo)[:300])
    unbound = ssh("drill pkg.boundgate.org @127.0.0.1 2>&1", check=False)
    want("DNS (firewall resolver)", "rcode: NOERROR" in unbound and re.search(r"IN\s+A\s+\d", unbound) is not None,
         "pkg.boundgate.org through the firewall's DNS service:\n" + unbound[-800:])
    system = ssh("host -t A pkg.boundgate.org 2>&1", check=False)
    want("DNS (system resolver)", " has address " in system, "pkg.boundgate.org through resolv.conf:\n" + system[-500:])
    # System > Configuration (Backup & Restore, Revisions): user menu only, no sidebar entry; the stock pages are gone
    def shown(nodes, out):
        # visible sidebar entries (hidden nodes only give pages their title and breadcrumb)
        for node in nodes or []:
            if (node.get("Visibility") or node.get("visibility") or "") not in ("hidden", "delete"):
                out.append(node.get("Url") or node.get("url") or "")
                shown(node.get("Children") or node.get("children"), out)
        return out
    tree = bgapi.get("/api/core/menu/tree")
    urls = shown(tree if isinstance(tree, list) else tree.get("items", tree.get("menu", [])), [])
    listed = [u for u in urls if u.startswith(("/ui/policy_config", "/diag_backup.php", "/ui/core/backup/history"))]
    want("configuration pages", not listed, "in the sidebar menu: %s (expected user menu only)" % ", ".join(listed))
    status, res = bgapi.call("GET", "/api/policy_config/revisions/settings")
    want("configuration revisions", status == 200 and isinstance(res, dict) and "count" in res,
         "GET /api/policy_config/revisions/settings answered HTTP %d" % status)
    # setup wizard (validation only: an invalid host name keeps every call from saving anything)
    wiz = (bgapi.get("/api/policy_setup/wizard/get") or {}).get("setup") or {}
    want("wizard interfaces", wiz.get("wan_label") and wiz.get("lan_label"),
         "WAN / LAN names as on the Interfaces page: %r / %r" % (wiz.get("wan_label"), wiz.get("lan_label")))
    want("wizard DNS step", wiz.get("dns_mode") in ("resolver", "isp", "custom") and "dns_proto_dns" in wiz,
         "DNS step values %r (expected the Network > DNS modes and protocols)" % {k: v for k, v in wiz.items() if k.startswith("dns")})
    if args.factory:
        want("wizard DNS default", wiz.get("dns_mode") == "isp", "DNS step starts at %r (expected ISP / WAN)" % wiz.get("dns_mode"))

    def wizard_check(values):
        res = bgapi.post("/api/policy_setup/wizard/finish", {"setup": dict(values, hostname="invalid_name!")})
        return (res or {}).get("validations") or {}
    v = wizard_check({"lan_v6": "none"})
    want("wizard LAN without IPv6", "setup.dhcp6_mode" not in v and "setup.hostname" in v,
         "LAN IPv6 None with IPv6 for clients unchanged: %s" % json.dumps(v)[:300])
    other = "managed" if wiz.get("dhcp6_mode") != "managed" else "slaac"
    v = wizard_check({"lan_v6": "none", "dhcp6_mode": other})
    want("wizard IPv6 for clients", "setup.dhcp6_mode" in v, "IPv6 for clients without a LAN IPv6 address accepted: %s" % json.dumps(v)[:300])
    v = wizard_check({"dns_mode": "custom", "dns_servers": "192.0.2.53", "dns_proto_dns": "0", "dns_proto_dot": "0",
                      "dns_proto_doh": "0"})
    want("wizard DNS protocols", "setup.dns_proto_dns" in v, "no DNS protocol accepted: %s" % json.dumps(v)[:300])
    if args.factory:
        # Unbound is upstream code: on the upstream image (vmtest.sh) its first boot already stored its settings, only
        # a Boundgate image starts from the product's DNS defaults
        want("DNS statistics", d["dns_stats"] == "1", "Unbound statistics %r (expected on)" % d["dns_stats"])
        status, rec = bgapi.call("GET", "/api/policy_dns/status/query_recording")
        want("DNS statistics warning", status == 200 and isinstance(rec, dict) and rec.get("stats_enabled") is True,
             "the Security Profiles overview would warn that DNS query statistics are off: %s" % json.dumps(rec)[:200])
        want("DNS upstream", d["dns_upstream"] == "isp" and d["dns_forwarding"] == "1",
             "Network > DNS %r, Unbound forwarding %r (expected isp / on)" % (d["dns_upstream"], d["dns_forwarding"]))
    if args.scenario == "install":
        # SSH of the LAN administrative access works from the factory configuration: sshd on, root and password login
        want("factory SSH", d["factory_ssh"] == ["enabled", True, True],
             "config.xml.sample SSH enabled / root login / password login: %r (expected enabled, on, on)" % d["factory_ssh"])
        sshd = ssh("sockstat -4 -6 -l -P tcp | awk '$2 == \"sshd\"' | head -n 3", check=False).strip()
        want("sshd running", sshd != "", "no listening sshd")
        # DHCP of LAN is the product's scope (Network > Interfaces), no second DHCP / RA service on it
        want("LAN DHCP scope", d["dhcp_lan_scope"] == 1, "%d DHCPv4 scope(s) of LAN (expected 1)" % d["dhcp_lan_scope"])
        want("DHCP conflicts", not d["dhcp_conflicts"], "other DHCP / RA services: %s" % json.dumps(d["dhcp_conflicts"])[:300])
        # stock services the product replaces stay off: Kea (DHCP), stock IDS (IPS profiles), Monit, gateway switching
        # (SD-WAN moves the default route)
        on = [k for k, v in d["stock_services"].items() if v != "0"]
        want("stock services off", not on, "on: %s" % ", ".join(on))
        want("violation logging", d["deny_log"] == "0" and d["deny_log6"] == "0",
             "Log IPv4 / IPv6 Violation Traffic %r / %r (expected off)" % (d["deny_log"], d["deny_log6"]))
        want("session logging", d["session_log"] == "1", "Log & Report session logging %r (expected on)" % d["session_log"])
        want("ACME interface", d["acme_interfaces"] == "", "%r (expected none)" % d["acme_interfaces"])
        want("web filter", sorted(filter(None, d["webfilter_default"].split(","))) == SECURITY_CATEGORIES,
             "default profile blocks %r (expected the security categories only)" % d["webfilter_default"])
        want("VPN map location", d["location"] == ["manual", "51.5074", "-0.1278"],
             "%r (expected London, specified)" % d["location"])
    # Log & Report: multicast and broadcast that stays on its link is Local Traffic, never Forward Traffic
    link = ssh("cd /usr/local/opnsense/scripts/policylog && /usr/local/bin/python3 -c '"
               "from lib import enrich; e = enrich.Enricher.__new__(enrich.Enricher); e.networks = []; "
               "print([a for a in (\"224.0.0.251\", \"239.255.255.250\", \"ff02::fb\", \"255.255.255.255\") "
               "if not e.not_routed(a)], [a for a in (\"192.0.2.1\", \"2001:db8::1\") if e.not_routed(a)])' 2>&1",
               check=False).strip()
    want("multicast in Forward Traffic", link.endswith("[] []"),
         "link-local multicast / broadcast classed as forwarded (or unicast as local): %s" % link[-300:])
    # Network > Interfaces: the factory LAN and WAN carry their roles; device detection never on WAN interfaces
    if args.scenario == "install":
        for ifkey in ("lan", "wan"):
            info = (bgapi.get("/api/policy_net/interfaces/info/%s" % ifkey) or {}).get("interface") or {}
            want("interface role %s" % ifkey, info.get("role") == ifkey,
                 "role %r, alias %r (expected %s)" % (info.get("role"), info.get("descr"), ifkey))
        wan = (bgapi.get("/api/policy_net/interfaces/get_item/wan") or {}).get("netif") or {}
        want("WAN device detection", wan.get("device_detection") == "0", "%r (expected off)" % wan.get("device_detection"))
        res = bgapi.post("/api/policy_net/interfaces/set_item/wan", {"netif": {"device_detection": "1"}})
        want("WAN device detection refused", "netif.device_detection" in ((res or {}).get("validations") or {}),
             "switching it on was not refused: %s" % json.dumps(res)[:300])
    # Local-In always on, no anti-lockout rule: GUI and SSH on LAN come from its administrative access; a factory
    # configuration starts without forward policies (implicit deny only)
    rules = ssh("grep -ci 'anti-lockout' /tmp/rules.debug", check=False).strip()
    want("anti-lockout", rules == "0", "%s anti-lockout rule(s) in /tmp/rules.debug (expected none)" % rules)
    local = ssh("pfctl -a ospolicy_local -sr 2>/dev/null", check=False)
    want("LAN administrative access", "admin:lan:https" in local and "admin:lan:ssh" in local,
         "no HTTPS / SSH administrative access on LAN in the Local-In anchor:\n" + local[-600:])
    if args.scenario == "install":
        count = php("require_once('script/load_phalcon.php'); "
                    "echo count(iterator_to_array((new OPNsense\\Policy\\Policy())->policies->policy->iterateItems())), "
                    "\"\\n\";").strip().splitlines()[-1]
        want("forward policies", count == "0", "%s firewall policies (expected none: implicit deny only)" % count)
    # SD-WAN: the factory performance SLA pings the system DNS servers from every member (none at first)
    if args.scenario == "install":
        res = bgapi.post("/api/policy_sdwan/checks/search_check", {"current": 1, "rowCount": -1}) or {}
        sla = [r for r in res.get("rows") or [] if r.get("name") == "Default_DNS"]
        want("SD-WAN Default_DNS", len(sla) == 1 and sla[0].get("server_source") == "system_dns"
             and sla[0].get("protocol") == "ping" and sla[0].get("members") in ("", None)
             and sla[0].get("sla_targets") == "250:50:5" and sla[0].get("enabled") == "1",
             "performance SLAs: %s" % json.dumps([{k: r.get(k) for k in ("name", "protocol", "server_source", "members",
                                                                          "sla_targets", "enabled")}
                                                    for r in res.get("rows") or []])[:400])
    expect(not bad, "factory defaults:\n" + "\n".join(bad))
    return "engine and Local-In on, no stock rules, AV on, CA %r, %d GeoIP networks, DNS resolves pkg.boundgate.org%s" % (
        d["ca"], d["geo_networks"], "; install defaults as listed" if args.scenario == "install" else "")


def qga_ping(timeout=20):
    """guest-sync + guest-ping over the QEMU guest agent channel socket of the test VM (vm.sh: BG_VM_DIR/qga.sock)"""
    path = os.path.join(os.environ.get("BG_VM_DIR") or os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "bgvm"),
                        "qga.sock")
    expect(os.path.exists(path), "no guest agent channel socket %s" % path)
    sync_id = int(time.time()) % 100000000
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
        buf = b""
        sock.sendall(json.dumps({"execute": "guest-sync", "arguments": {"id": sync_id}}).encode() + b"\n")
        deadline = time.time() + timeout
        synced = False
        while time.time() < deadline:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    msg = json.loads(line.decode(errors="replace").strip() or "null")
                except ValueError:
                    continue
                if not synced and isinstance(msg, dict) and msg.get("return") == sync_id:
                    synced = True
                    sock.sendall(b'{"execute": "guest-ping"}\n')
                elif synced and isinstance(msg, dict) and "return" in msg:
                    return msg["return"] == {}
        return False
    except OSError as exc:
        raise CheckFailed("guest agent channel %s: %s" % (path, exc))
    finally:
        sock.close()


def guest_status():
    out = ssh("configctl policy guestagent status").strip()
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        raise CheckFailed("guest agent status answered no JSON: %s" % out[-500:])


def set_guest_agent(mode):
    res = bgapi.post("/api/policy/system_settings/set", {"settings": {"guest_agent": mode}})
    expect((res or {}).get("result") == "saved", "set guest agent %s: %s" % (mode, json.dumps(res)[:300]))


def check_guestagent(args):
    st = guest_status()
    expect(st.get("vm_guest") == "kvm", "kern.vm_guest on the QEMU test VM is %r, expected 'kvm'" % st.get("vm_guest"))
    expect(st.get("mode") == "auto", "guest agent setting %r, expected the default 'auto'" % st.get("mode"))
    expect(st.get("agent") == "qemu" and st.get("channel"), "agent %r, channel %r: expected qemu with its channel" % (
        st.get("agent"), st.get("channel")))
    run = st.get("running", {})
    expect(run.get("qemu") and not run.get("vmware") and not run.get("hyperv"),
           "after boot: running agents %s, expected only qemu" % json.dumps(run))
    expect(qga_ping(), "qemu-ga did not answer guest-ping through the channel")
    try:
        set_guest_agent("off")
        off = guest_status().get("running", {})
        expect(not any(off.values()), "setting Off: still running %s" % json.dumps(off))
    finally:
        set_guest_agent("auto")
    on = guest_status().get("running", {})
    expect(on.get("qemu"), "back on Automatic: qemu-ga does not run (%s)" % json.dumps(on))
    expect(qga_ping(), "back on Automatic: qemu-ga did not answer guest-ping")
    return "kvm: only qemu-ga runs and answers guest-ping; Off stops it, Automatic starts it again"


PQC_PHP = "require '/usr/local/opnsense/mvc/script/load_phalcon.php'; "


def pqc_php(expr):
    return ssh("/usr/local/bin/php -r %s" % shell_quote(PQC_PHP + "echo " + expr + ";")).strip()


def check_pqc(args):
    done = []
    # web GUI (lighttpd, Groups from webgui.inc)
    port = ssh("/usr/local/sbin/pluginctl -g system.webgui.port 2>/dev/null || true").strip() or "443"
    probe = ("echo Q | /usr/bin/timeout 10 openssl s_client -connect 127.0.0.1:%s %s 2>&1 | "
             "grep -E 'Negotiated TLS1.3 group|Peer Temp Key' | head -1 || true")
    for opts, want in (("", "X25519MLKEM768"), ("-groups X25519MLKEM768", "X25519MLKEM768"),
                       ("-groups SecP256r1MLKEM768", "SecP256r1MLKEM768"), ("-groups X25519", "X25519"),
                       ("-groups secp384r1", "secp384r1"), ("-tls1_2", "X25519")):
        got = ssh(probe % (port, opts)).strip()
        expect(want in got, "web GUI (port %s) with '%s': expected %s, got %r" % (port, opts or "default client", want, got))
    done.append("GUI hybrid + classical")
    # sshd (OpenSSH defaults: hybrid KEX first); only the "none" method is tried, which is no failed login
    sport = ssh("/usr/local/sbin/pluginctl -g system.ssh.port 2>/dev/null || true").strip() or "22"
    for kex in ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"):
        got = ssh("ssh -v -p %s -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                  "-o KexAlgorithms=%s -o PreferredAuthentications=none root@127.0.0.1 true 2>&1 | "
                  "grep -E 'kex: algorithm|no matching' | head -1 || true" % (sport, kex)).strip()
        expect("kex: algorithm: " + kex in got, "sshd with KexAlgorithms=%s: %r" % (kex, got))
    done.append("SSH hybrid + classical KEX")
    # OpenVPN: loopback pair (--dev null) with the product's tls-groups
    hybrid = pqc_php("OPNsense\\PolicyOvpn\\Apply::TLS_GROUPS['hybrid']")
    classical = pqc_php("OPNsense\\PolicyOvpn\\Apply::TLS_GROUPS['classical']")
    expect("X25519MLKEM768" in hybrid, "unexpected hybrid tls-groups %r" % hybrid)
    ssh("""set -e; D=/tmp/bgpqovpn; rm -rf $D; mkdir -p $D; cd $D
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -subj /CN=bgpq-ca -days 2 2>/dev/null
for n in srv cli; do openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $n.key -out $n.csr -subj /CN=bgpq-$n 2>/dev/null; done
printf 'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' > s.ext; printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > c.ext
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile s.ext 2>/dev/null
openssl x509 -req -in cli.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out cli.crt -days 2 -extfile c.ext 2>/dev/null""")
    pair = ("cd /tmp/bgpqovpn; /usr/bin/timeout 15 openvpn --dev null --proto udp4 --local 127.0.0.1 --lport 21194 "
            "--tls-server --ca ca.crt --cert srv.crt --key srv.key --dh none --tls-groups '%s' --verb 3 > s.log 2>&1 & "
            "sleep 1; /usr/bin/timeout 10 openvpn --dev null --proto udp4 --remote 127.0.0.1 21194 --nobind --tls-client "
            "--ca ca.crt --cert cli.crt --key cli.key --remote-cert-tls server --tls-groups '%s' --verb 3 > c.log 2>&1; "
            "pkill -f 'lport 21194'; sleep 1; grep -ho 'key agreement: [A-Za-z0-9]*' c.log | head -1 || true")
    try:
        got = ssh(pair % (hybrid, hybrid), check=False).strip()
        expect(got.endswith("X25519MLKEM768"), "OpenVPN hybrid pair: %r" % got)
        got = ssh(pair % (hybrid, classical), check=False).strip()
        expect(got.lower().endswith("x25519"), "OpenVPN hybrid server, classical client: %r" % got)
    finally:
        ssh("rm -rf /tmp/bgpqovpn", check=False)
    done.append("OpenVPN hybrid + fallback")
    # IKEv2 additional key exchange between two charon connections over loopback
    started = False
    if ssh("test -S /var/run/charon.vici && echo up || echo down").strip() != "up":
        ssh("/usr/local/sbin/ipsec start >/dev/null 2>&1; sleep 3", check=False)
        started = True
    try:
        subprocess.run(["sh", VM, "put", os.path.join(HERE, "pqc_ipsec.py"), "/tmp/pqc_ipsec.py"], check=True, timeout=120)
        prop = {m: pqc_php("OPNsense\\PolicyVpn\\Algorithms::ikeProposals('aes256-sha256,aes256gcm-prfsha384', '20', '%s')" % m)
                for m in ("off", "mlkem768", "mlkem768_req", "mlkem1024_req")}
        for a, b, want in (("mlkem768", "mlkem768_req", "pq"), ("mlkem768", "off", "classical"),
                           ("off", "mlkem768_req", "fail"), ("mlkem1024_req", "mlkem1024_req", "pq")):
            out = ssh("/usr/local/bin/python3 /tmp/pqc_ipsec.py %s %s %s" % (shell_quote(prop[a]), shell_quote(prop[b]), want),
                      check=False).strip().splitlines()
            res = json.loads(out[-1]) if out and out[-1].startswith("{") else {"ok": False, "detail": "\n".join(out)[-800:]}
            expect(res.get("ok"), "IKEv2 %s -> %s, expected %s: %s" % (a, b, want, res))
    finally:
        ssh("rm -f /tmp/pqc_ipsec.py", check=False)
        if started:
            ssh("/usr/local/sbin/ipsec stop >/dev/null 2>&1", check=False)
    done.append("IKEv2 ML-KEM hybrid, fallback, required")
    return "; ".join(done)


def check_security(args):
    import security_events
    try:
        return security_events.run(log=print)
    except security_events.Failed as exc:
        raise CheckFailed(str(exc))
    finally:
        try:
            security_events.teardown()
        except Exception as exc:  # cleanup problems are reported, the verdict stays the check's own
            print("    security: cleanup incomplete: %s" % exc)


def check_phplog(args):
    out = ssh("cat /var/lib/php/tmp/PHP_errors.log 2>/dev/null | tail -n 200")
    lines = [line for line in out.splitlines() if line.strip()]
    expect(not lines, "PHP errors were logged (/var/lib/php/tmp/PHP_errors.log):\n" + "\n".join(lines[-40:]))
    return "no PHP errors logged"


CHECKS = ["product", "repository", "install", "defaults", "unit", "configd", "filter", "api", "match", "gui", "console",
          "natmode", "nat", "restore", "guestagent", "pqc", "security", "phplog"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expect-version", default="")
    parser.add_argument("--only", default="")
    parser.add_argument("--skip", default="", help="checks left out (comma separated)")
    parser.add_argument("--no-config", action="store_true", help="the test configuration was not loaded")
    parser.add_argument("--report", default="")
    parser.add_argument("--scenario", default="install", help="install (fresh configuration) or upgrade")
    parser.add_argument("--factory", action="store_true",
                        help="the system was installed from a Boundgate image (factory configuration of the product)")
    args = parser.parse_args()
    checks = [c for c in (args.only.split(",") if args.only else CHECKS) if c not in args.skip.split(",")]
    failed = 0
    for name in checks:
        started = time.time()
        try:
            detail = globals()["check_" + name](args)
            ok = True
        except (CheckFailed, bgapi.ApiError) as exc:
            detail, ok = str(exc), False
        except Exception as exc:  # a broken check is a failure too, with its cause
            detail, ok = "%s: %s" % (type(exc).__name__, exc), False
        took = time.time() - started
        RESULTS.append({"check": name, "ok": ok, "seconds": round(took, 1), "detail": detail})
        print("%s %-8s %5.1fs  %s" % ("PASS" if ok else "FAIL", name, took, detail if ok else ""))
        if not ok:
            failed += 1
            print("    " + detail.replace("\n", "\n    "))
            if os.environ.get("GITHUB_ACTIONS"):
                print("::error title=Integration check %s failed::%s" % (
                    name, detail.splitlines()[0][:300] if detail else name))
    if args.report:
        with open(args.report, "w") as fh:
            json.dump(RESULTS, fh, indent=1)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write("| Check | Result | Time | Detail |\n|---|---|---|---|\n")
            for r in RESULTS:
                fh.write("| %s | %s | %ss | %s |\n" % (r["check"], "pass" if r["ok"] else "**FAIL**", r["seconds"],
                                                       r["detail"].splitlines()[0][:200].replace("|", "/")
                                                       if r["detail"] else ""))
    print("%d of %d checks failed" % (failed, len(checks)) if failed else "all %d checks passed" % len(checks))
    return min(failed, 100)


if __name__ == "__main__":
    sys.exit(main())
