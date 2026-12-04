#!/usr/bin/env python3
"""Load the CI test configuration into the firewall through the API (idempotent: existing names are kept).

usage: setup_config.py [STEP ...]     steps: cleanup interfaces zones gateways sdwan addresses services schedules
                                      vip users ipsec wireguard routes policies snat apply (default: all, in order)

Documentation ranges only (RFC 5737 / RFC 3849), neutral names. Throw-away secrets come from the environment
(vm.sh creds). Exit code 1 when an object was refused; the refused objects are listed at the end.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
import bgapi  # noqa: E402
from bgapi import get, post  # noqa: E402

DEMO = {"BGD_USER_PASS": os.environ["BG_USER_PASS"], "BGD_PSK_BRANCH": os.environ["BG_PSK_BRANCH"],
        "BGD_PSK_RA": os.environ["BG_PSK_RA"]}
FAILED = []


def ok(res, what):
    if not isinstance(res, dict) or res.get("result") not in ("saved", "ok", "deleted") or res.get("validations"):
        print(f"  !! {what}: {json.dumps(res)[:600]}")
        FAILED.append(what)
        return False
    print(f"  ok {what}")
    return True


def rows(path, body=None):
    res = post(path, body or {"current": 1, "rowCount": -1})
    return res.get("rows", []) if isinstance(res, dict) else []


# --------------------------------------------------------------------------------------------- cleanup
def cleanup():
    """remove the LAN allow rules of older factory configurations (stock rules, never loaded) and policies made from them"""
    print("cleanup")
    for r in get("/api/policy/policy/search_policy").get("rows", []):
        if r["name"].startswith("Imported: Default allow LAN"):
            ok(post("/api/policy/policy/del_policy/" + r["uuid"]), "policy " + r["name"])
    for r in rows("/api/firewall/filter/search_rule"):
        if (r.get("description") or "").startswith("Default allow LAN"):
            ok(post("/api/firewall/filter/del_rule/" + r["uuid"]), "stock rule " + r["description"])
    post("/api/firewall/filter/apply")


# --------------------------------------------------------------------------------------------- interfaces
def interfaces():
    print("interfaces")
    have = {r["id"]: r for r in all_ifs()}
    byname = {r.get("descr"): r for r in have.values()}

    def save(ident, data, label):
        if label in byname and ident is None:
            print(f"  -- {label} exists")
            return
        path = "/api/policy_net/interfaces/" + ("add_item" if ident is None else "set_item/" + ident)
        base = get("/api/policy_net/interfaces/get_item/" + (ident or ""))["netif"]
        flat = {}
        for k, v in base.items():
            if isinstance(v, dict):
                flat[k] = ",".join(o for o, d in v.items() if d.get("selected"))
            elif isinstance(v, list):
                flat[k] = ",".join(str(x) for x in v)
            else:
                flat[k] = v
        flat.update(data)
        ok(post(path, {"netif": flat}), label)

    save("lan", {"descr": "LAN", "role": "lan", "bw_up": "1000000", "bw_down": "1000000",
                 "admin_access": "https,ssh,ping", "admin_access6": "https,ssh,ping"}, "LAN (update)")
    save("wan", {"descr": "WAN", "role": "wan", "bw_up": "500000", "bw_down": "1000000",
                 "admin_access": "ping", "admin_access6": "ping"}, "WAN (update)")
    if "WAN2" not in byname:
        save("vtnet2", {"descr": "WAN2", "role": "wan", "enable": "1", "ipv4_mode": "static",
                        "ipv4_address": "198.51.100.2/28", "bw_up": "100000", "bw_down": "300000",
                        "admin_access": "ping"}, "WAN2")
    if "DMZ" not in byname:
        save("vtnet3", {"descr": "DMZ", "role": "dmz", "enable": "1", "ipv4_mode": "static",
                        "ipv4_address": "192.0.2.129/27", "ipv6_mode": "static",
                        "ipv6_address": "2001:db8:0:20::1/64", "admin_access": "ping", "admin_access6": "ping"}, "DMZ")
    for tag, name, v4, v6, access in ((30, "Guest", "192.0.2.161/27", "2001:db8:0:30::1/64", "ping"),
                                      (20, "Voice", "192.0.2.193/27", "2001:db8:0:40::1/64", "ping")):
        if name in byname:
            print(f"  -- {name} exists")
            continue
        save(None, {"kind": "vlan", "vlan_parent": "vtnet0", "vlan_tag": str(tag), "name": name.lower(), "descr": name, "role": "lan",
                    "enable": "1", "ipv4_mode": "static", "ipv4_address": v4, "ipv6_mode": "static",
                    "ipv6_address": v6, "admin_access": access, "admin_access6": access}, name)


def all_ifs():
    out = []
    stack = list(rows("/api/policy_net/interfaces/search_item"))
    while stack:
        r = stack.pop(0)
        out.append(r)
        stack.extend(r.get("_children", []))
    return out


def ifid(descr):
    for r in all_ifs():
        if r.get("descr") == descr:
            return r["id"]
    raise SystemExit("interface not found: " + descr)


# --------------------------------------------------------------------------------------------- zones
def zones():
    print("zones")
    have = {r["name"] for r in rows("/api/policy_net/zones/search_zone")}
    for name, members, block, descr in (("Internal", ["LAN", "Voice"], "1", "Office and voice networks"),
                                        ("Untrusted", ["Guest"], "1", "Guest wireless and visitor devices")):
        if name in have:
            print(f"  -- zone {name} exists")
            continue
        ok(post("/api/policy_net/zones/add_zone", {"zone": {"name": name, "members": ",".join(ifid(m) for m in members),
                                                            "block_intrazone": block, "description": descr}}),
           "zone " + name)


# --------------------------------------------------------------------------------------------- gateways
def gateways():
    print("gateways")
    have = {r["name"] for r in rows("/api/routing/settings/search_gateway")}
    if "WAN2_GW" not in have:
        ok(post("/api/routing/settings/add_gateway", {"gateway_item": {
            "disabled": "0", "name": "WAN2_GW", "descr": "ISP-B", "interface": ifid("WAN2"), "ipprotocol": "inet",
            "gateway": "198.51.100.1", "defaultgw": "0", "monitor_disable": "0", "priority": "255", "weight": "1"}}),
           "gateway WAN2_GW")
    post("/api/routing/settings/reconfigure")


# --------------------------------------------------------------------------------------------- SD-WAN
def sdwan():
    print("sdwan")
    zone = rows("/api/policy_sdwan/zones/search_zone")[0]["uuid"]
    have = {r.get("comments") for r in rows("/api/policy_sdwan/members/search_member")}
    for comment, iface, gw, prio in (("ISP-A", "wan", "203.0.113.1", "1"), ("ISP-B", ifid("WAN2"), "198.51.100.1", "2")):
        if comment in have:
            print(f"  -- member {comment} exists")
            continue
        ok(post("/api/policy_sdwan/members/add_member", {"member": {
            "enabled": "1", "interface": iface, "zone": zone, "gateway": gw, "cost": "0", "priority": prio,
            "priority6": prio, "comments": comment}}), "member " + comment)
    post("/api/policy_sdwan/settings/reconfigure")


# --------------------------------------------------------------------------------------------- addresses
ADDRESSES = [
    # display name, alias name, type, content, description
    ("Office LAN", "Office_LAN", "network", ["192.0.2.0/25", "2001:db8:0:10::/64"], "Head office workstations"),
    ("Web Server", "Web_Server", "host", ["192.0.2.130", "2001:db8:0:20::130"], "Public web site in the DMZ"),
    ("Mail Server", "Mail_Server", "host", ["192.0.2.131", "2001:db8:0:20::131"], "Mail relay in the DMZ"),
    ("Branch LAN", "Branch_LAN", "network", ["198.51.100.128/25"], "Branch office network behind Branch-Office"),
    ("Remote Users", "Remote_Users", "network", ["192.0.2.224/28", "192.0.2.240/28", "2001:db8:0:50::/64",
                                                  "2001:db8:0:60::/64"], "VPN client address pools"),
    ("Printers", "Printers", "host", ["192.0.2.50-192.0.2.59"], "Office printers"),
    ("Admin PC", "Admin_PC", "host", ["192.0.2.10"], "IT administration workstation"),
    ("Update Server", "Update_Server", "host", ["updates.example.org"], "Software update service"),
]
GROUPS = [
    ("Internal Networks", "Internal_Networks", ["Office_LAN", "Branch_LAN"], "Head office and branch networks"),
    ("DMZ Servers", "DMZ_Servers", ["Web_Server", "Mail_Server"], "Servers reachable from the internet"),
]


def addresses():
    print("addresses")
    names = get("/api/policy/address/names")
    have = set(names.keys()) if isinstance(names, dict) else set()
    for disp, name, typ, content, descr in ADDRESSES + [(g[0], g[1], "networkgroup", g[2], g[3]) for g in GROUPS]:
        if name in have:
            print(f"  -- {disp} exists")
            continue
        ok(post("/api/policy/address/add_item", {"alias": {
            "enabled": "1", "name": name, "type": typ, "content": "\n".join(content), "description": descr,
            "display_name": disp}}), "address " + disp)
    post("/api/firewall/alias/reconfigure")


# --------------------------------------------------------------------------------------------- services
def services():
    print("services")
    have = {r["name"] for r in rows("/api/policy/service/search_service")}
    if "Web-Admin" not in have:
        ok(post("/api/policy/service/add_service", {"service": {
            "name": "Web-Admin", "protocol": "TCP", "dst_ports": "8443", "category": "Web Access",
            "description": "Administration interface of the web server"}}), "service Web-Admin")
    groups = {r["name"] for r in rows("/api/policy/service/search_group")}
    svc = {r["name"]: r["uuid"] for r in rows("/api/policy/service/search_service")}
    if "Mail" not in groups:
        ok(post("/api/policy/service/add_group", {"group": {
            "name": "Mail", "members": ",".join(svc[s] for s in ("SMTP", "SMTPS", "SUBMISSION", "IMAPS")),
            "description": "Mail delivery and access"}}), "service group Mail")


# --------------------------------------------------------------------------------------------- schedules
def schedules():
    print("schedules (none: the policy uses 'always')")


# --------------------------------------------------------------------------------------------- virtual IP
def vip():
    print("virtual IPs")
    have = {r.get("name") for r in rows("/api/policy/vip/search_vip")}
    if "Web-Server-VIP" not in have:
        ok(post("/api/policy/vip/add_vip", {"vip": {
            "name": "Web-Server-VIP", "interface": "wan", "extip": "203.0.113.4/32",
            "mappedip": "192.0.2.130/32", "arp_reply": "1", "portforward": "0",
            "comments": "Public address of the web server"}}), "VIP Web Server VIP")
    if "Mail-Server-VIP" not in have:
        ok(post("/api/policy/vip/add_vip", {"vip": {
            "name": "Mail-Server-VIP", "interface": "wan", "extip": "203.0.113.5/32",
            "mappedip": "192.0.2.131/32", "arp_reply": "1", "portforward": "0",
            "comments": "Public address of the mail relay"}}), "VIP Mail-Server-VIP")


# --------------------------------------------------------------------------------------------- users
def users():
    print("users")
    have = {r["name"]: r["uuid"] for r in rows("/api/policy_user/users/search")}
    for name, mail, comment in (("alice", "alice@example.com", "Sales"), ("bob", "bob@example.com", "Engineering"),
                                ("carol", "carol@example.com", "Finance")):
        if name in have:
            print(f"  -- user {name} exists")
            continue
        ok(post("/api/policy_user/users/add", {"user": {
            "name": name, "type": "local", "password": DEMO["BGD_USER_PASS"], "password_confirm": DEMO["BGD_USER_PASS"], "enabled": "1", "email": mail,
            "comments": comment}}), "user " + name)
    have = {r["name"]: r["uuid"] for r in rows("/api/policy_user/users/search")}
    groups = {r["name"] for r in rows("/api/policy_user/groups/search")}
    for gname, typ, members, comment in (("Staff", "firewall", ["alice", "bob", "carol"], "All employees"),
                                         ("Guests", "guest", [], "Visitor accounts")):
        if gname in groups:
            if members:
                g = next(r for r in rows("/api/policy_user/groups/search") if r["name"] == gname)
                cur = get("/api/policy_user/groups/get/" + g["uuid"])["group"]
                flat = {k: (",".join(o for o, d in v.items() if d.get("selected")) if isinstance(v, dict) else v)
                        for k, v in cur.items()}
                flat["members"] = ",".join(have[m] for m in members if m in have)
                ok(post("/api/policy_user/groups/set/" + g["uuid"], {"group": flat}), "group members " + gname)
            continue
        body = {"name": gname, "type": typ, "members": ",".join(have[m] for m in members if m in have),
                "comments": comment}
        if gname == "Staff":
            body["vpn_eap"] = "1"
        ok(post("/api/policy_user/groups/add", {"group": body}), "group " + gname)
    # the VPN (MSCHAPv2) hash is stored when the password is set while the user is in a group with IKEv2 EAP:
    # set the passwords of the Staff members once more
    for name in ("alice", "bob", "carol"):
        cur = get("/api/policy_user/users/get/" + have[name])["user"]
        flat = {k: (",".join(o for o, d in v.items() if d.get("selected")) if isinstance(v, dict) else v)
                for k, v in cur.items()}
        flat.update({"password": DEMO["BGD_USER_PASS"], "password_confirm": DEMO["BGD_USER_PASS"]})
        ok(post("/api/policy_user/users/set/" + have[name], {"user": flat}), "VPN password " + name)


# --------------------------------------------------------------------------------------------- IPsec
def ipsec():
    print("ipsec")
    have = {r["name"] for r in get("/api/policy_vpn/tunnels/list").get("rows", [])}
    if "Branch-Office" not in have:
        sel = [{"uuid": "", "name": "Branch-Office", "local": "192.0.2.0/24", "remote": "198.51.100.128/25"}]
        ok(post("/api/policy_vpn/tunnels/add_tunnel", {"tunnel": {
            "enabled": "1", "name": "Branch-Office", "comments": "Site-to-site tunnel to the branch office",
            "template": "custom", "type": "static", "family": "inet", "remote_gateway": "203.0.113.50",
            "interface": "wan", "auth_method": "psk", "psk": DEMO["BGD_PSK_BRANCH"], "ike_version": "2",
            "peer_id_type": "auto", "selectors_json": json.dumps(sel)}}), "tunnel Branch-Office")
    if "Remote-Access" not in have:
        ok(post("/api/policy_vpn/tunnels/add_tunnel", {"tunnel": {
            "enabled": "1", "name": "Remote-Access", "comments": "IKEv2 remote access for staff",
            "template": "custom", "type": "dialup", "family": "inet", "interface": "wan", "auth_method": "psk",
            "psk": DEMO["BGD_PSK_RA"], "ike_version": "2", "mode_cfg": "1", "pool4": "192.0.2.240/28",
            "pool6": "2001:db8:0:60::/64", "dns_mode": "firewall", "split_tunnel": "1",
            "split_networks": "192.0.2.0/25\n192.0.2.128/27", "eap": "1", "eap_identity": "send-request",
            "user_group": "Staff", "selectors_json": json.dumps([{"uuid": "", "name": "Remote-Access", "local": "0.0.0.0/0", "remote": "0.0.0.0/0"}])}}), "tunnel Remote-Access")
    post("/api/policy_vpn/tunnels/reconfigure")


# --------------------------------------------------------------------------------------------- WireGuard
def wireguard():
    """WireGuard interface Remote-Users (remote access, address pool 192.0.2.224/28 + 2001:db8:0:50::/64, part of the
    address object Remote Users) with the device peers alice-laptop and bob-phone, linked to the users. The firewall
    generates and keeps the device keys."""
    print("wireguard")
    base = "/api/policy_wireguard/wireguard/"
    inst = {r["name"]: r for r in get(base + "list_instances").get("rows", [])}
    if "Remote-Users" not in inst:
        ok(post(base + "add_instance", {"instance": {
            "enabled": "1", "name": "Remote-Users", "interface": "wan", "port": "51820",
            "tunnel": "192.0.2.225/28\n2001:db8:0:50::1/64", "add_route": "1", "role": "server",
            "endpoint": "vpn.example.com", "dns_mode": "firewall", "client_mode": "split",
            "client_allowed": "Office_LAN\nDMZ_Servers", "client_keepalive": "25", "allowed_groups": "Staff",
            "comments": "Remote access for staff devices"}}), "interface Remote-Users")
        inst = {r["name"]: r for r in get(base + "list_instances").get("rows", [])}
    users = {u["label"]: u["value"] for u in get(base + "options").get("users", [])}
    have = {r["name"] for r in get(base + "list_peers").get("rows", [])}
    for name, user, v4, v6, comment in (("alice-laptop", "alice", "192.0.2.226", "2001:db8:0:50::226", "Sales laptop"),
                                        ("bob-phone", "bob", "192.0.2.227", "2001:db8:0:50::227", "Engineering phone")):
        if name in have:
            print(f"  -- peer {name} exists")
            continue
        ok(post(base + "add_peer", {"peer": {
            "enabled": "1", "name": name, "instance": inst["Remote-Users"]["uuid"], "kind": "device",
            "user_source": "local", "user": users.get(user, ""), "keygen": "1", "psk_mode": "generate",
            "tunnel": v4 + "\n" + v6, "dns_mode": "interface", "comments": comment}}), "peer " + name)
    print("  ", post(base + "reconfigure"))


# --------------------------------------------------------------------------------------------- policies
def policies():
    print("policies")
    have = {r["name"]: r["uuid"] for r in get("/api/policy/policy/search_policy").get("rows", [])}
    svc = {r["name"]: r["uuid"] for r in rows("/api/policy/service/search_service")}
    svc.update({r["name"]: r["uuid"] for r in rows("/api/policy/service/search_group")})

    def s(*names):
        return ",".join(svc[n] for n in names)

    lan, dmz, guest = "lan", ifid("DMZ"), ifid("Guest")
    sd = "sdwan:SD-WAN"
    plist = [
        # name, src intf, dst intf, source, destination, services, action, log, description, extra
        ("LAN to DMZ", "zone:Internal", dmz, "Office_LAN", "DMZ_Servers", s("HTTP", "HTTPS", "SSH", "Web-Admin", "Mail"),
         "accept", "1", "Office access to the DMZ servers", {}),
        ("Web server access", sd, dmz, "any", "Web_Server", s("HTTP", "HTTPS"), "accept", "1",
         "Public access to the web site", {}),
        ("Mail delivery", sd, dmz, "any", "Mail_Server", s("SMTP"), "accept", "1", "Inbound mail", {}),
        ("Guest internet", "zone:Untrusted", sd, "any", "any", s("Web Access", "DNS"), "accept", "1",
         "Web access for guests", {}),
        ("Block guests to internal", "zone:Untrusted", "zone:Internal," + dmz, "any", "any", s("ALL"), "deny", "1",
         "Guests never reach internal networks", {}),
        ("Branch to head office", "ipsec_branch", "zone:Internal," + dmz, "Branch_LAN", "Internal_Networks,DMZ_Servers",
         s("ALL"), "accept", "1", "Branch office access through Branch-Office", {}),
        ("Head office to branch", "zone:Internal", "ipsec_branch", "Office_LAN", "Branch_LAN", s("ALL"), "accept",
         "1", "Office access to the branch network", {}),
        ("Remote access to LAN", "vpn:Remote-Access", "zone:Internal," + dmz, "Remote_Users", "Office_LAN,DMZ_Servers",
         s("HTTPS", "SSH", "RDP", "Mail"), "accept", "1", "Staff working remotely", {"source_users": "group:Staff"}),
        ("WireGuard users to LAN", "wg_remote", "zone:Internal," + dmz, "Remote_Users", "Office_LAN,DMZ_Servers",
         s("HTTPS", "SSH", "RDP", "Mail", "PING"), "accept", "1", "Staff devices on Remote-Users", {"source_users": "group:Staff"}),
        ("Printers to Internet", "zone:Internal", sd, "Printers", "any", s("ALL"), "deny", "1",
         "Printers stay local", {"enabled": "0"}),
        # general rule last: policies are first match
        ("LAN to Internet", "zone:Internal", sd, "Office_LAN", "any", s("ALL"), "accept", "1",
         "Outbound internet access for the office", {}),
    ]
    tunnel_if = ""
    for t in get("/api/policy_vpn/tunnels/list").get("rows", []):
        if t["name"] == "Branch-Office":
            tunnel_if = t.get("ifkey") or ""
    wg_if = next((r.get("ifkey") or "" for r in get("/api/policy_wireguard/wireguard/list_instances").get("rows", [])
                  if r["name"] == "Remote-Users"), "")
    for name, si, di, src, dst, services_, action, log, descr, extra in plist:
        if name in have:
            print(f"  -- policy {name} exists")
            continue
        if si == "wg_remote" and not wg_if:
            print(f"  !! {name}: WireGuard interface Remote-Users has no interface yet")
            continue
        si = si.replace("wg_remote", wg_if)
        si = si.replace("ipsec_branch", tunnel_if)
        di = di.replace("ipsec_branch", tunnel_if)
        body = {"enabled": "1", "name": name, "srcintf": si, "dstintf": di, "ipprotocol": "inet46", "source": src,
                "destination": dst, "services": services_, "action": action, "log": log, "description": descr}
        body.update(extra)
        ok(post("/api/policy/policy/add_policy", {"policy": body}), "policy " + name)


def snat():
    print("central SNAT")
    have = {r["name"] for r in rows("/api/policy/central_snat/search_rule")}
    for name, src, descr in (("Internet outbound", "any", "Internal networks to the internet: outgoing interface address"),):
        if name in have:
            print(f"  -- SNAT {name} exists")
            continue
        ok(post("/api/policy/central_snat/add_rule", {"rule": {
            "enabled": "1", "name": name, "srcintf": "any", "dstintf": "sdwan:SD-WAN", "ipprotocol": "inet",
            "source": src, "destination": "any", "mode": "interface_address", "log": "0", "description": descr}}),
           "SNAT " + name)
    post("/api/policy/central_snat/apply")


def routes():
    print("static routes")
    have = {r.get("destination"): r for r in get("/api/policy_route/routes/list").get("rows", [])}
    tunnel_if = next((t.get("ifkey") for t in get("/api/policy_vpn/tunnels/list").get("rows", [])
                      if t["name"] == "Branch-Office"), "")
    if "198.51.100.128/25" not in have and tunnel_if:
        ok(post("/api/policy_route/routes/add_route", {"route": {
            "enabled": "1", "family": "inet", "dst_type": "subnet", "destination": "198.51.100.128/25",
            "interface": tunnel_if, "gateway_mode": "dynamic", "distance": "10", "priority": "1",
            "comments": "Branch office network through Branch-Office"}}), "route Branch LAN")
    for r in get("/api/policy_route/routes/list").get("rows", []):
        if r.get("default") and "taken over" in (r.get("comments") or ""):
            cur = get("/api/policy_route/routes/get_route/" + r["uuid"])["route"]
            flat = {k: (",".join(o for o, d in v.items() if d.get("selected")) if isinstance(v, dict) else v)
                    for k, v in cur.items()}
            flat["comments"] = "Default route through ISP-A"
            ok(post("/api/policy_route/routes/set_route/" + r["uuid"], {"route": flat}), "default route comment")
    res = post("/api/policy_route/routes/reconfigure")
    print("  ", res)
    token = res.get("token") if isinstance(res, dict) else None
    if token:
        print("  ", post("/api/policy_route/routes/confirm", {"token": token}))


def apply():
    print("apply")
    print("  ", post("/api/policy/policy/apply"))


STEPS = ["cleanup", "interfaces", "zones", "gateways", "sdwan", "addresses", "services", "schedules", "vip", "users", "ipsec",
         "wireguard", "routes", "policies", "snat", "apply"]

def run_step(step):
    """ a step may restart the web GUI (administrative access of an interface changes the GUI's listen
    addresses), which drops the API connection: wait for the GUI and run the step again (steps are idempotent) """
    import http.client
    import time
    import urllib.error
    for attempt in range(4):
        try:
            globals()[step]()
            return
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError) as exc:
            print(f"  .. {step}: connection lost ({exc}), the GUI restarts; retrying")
            time.sleep(15)
    globals()[step]()


if __name__ == "__main__":
    for step in sys.argv[1:] or STEPS:
        run_step(step)
    if FAILED:
        print("refused by the firewall: " + ", ".join(FAILED))
        sys.exit(1)
    print("configuration loaded")
