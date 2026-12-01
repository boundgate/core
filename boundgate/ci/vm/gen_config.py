#!/usr/bin/env python3
"""Generate the first-boot config.xml of the CI test firewall.

usage: gen_config.py SAMPLE OUT

SAMPLE is the factory configuration of the tree under test (src/etc/config.xml.sample). Only what the first
boot and the test harness need is set: host name, LAN/WAN addressing with the WAN gateway, SSH for root with
the run's key, the root password and a root API key. Everything else is created through the API by
setup_config.py, so it passes the same validation as GUI input.

Environment (throw-away values of one CI run, see vm.sh creds):
  BG_SSH_PUBKEY   path of the root SSH public key
  BG_ROOT_HASH    SHA-512 crypt hash of the root password
  BG_API_KEY      API key of root
  BG_API_HASH     SHA-512 crypt hash of the API secret

Addresses (documentation ranges, RFC 5737 / RFC 3849): LAN 192.0.2.1/25 and 2001:db8:0:10::1/64 (QEMU user
network of the runner, GUI and SSH forwarded), WAN 203.0.113.2/28, gateway 203.0.113.1 (QEMU user network
with NAT to the internet, DNS 203.0.113.3).
"""
import base64
import os
import sys
import uuid
import xml.etree.ElementTree as ET


def sub(parent, tag, text=None):
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = text
    return el


def setv(parent, tag, text):
    el = parent.find(tag)
    if el is None:
        el = sub(parent, tag)
    el.text = text
    return el


def drop(parent, *tags):
    for tag in tags:
        for el in parent.findall(tag):
            parent.remove(el)


def main():
    sample, out = sys.argv[1:3]
    tree = ET.parse(sample)
    root = tree.getroot()
    drop(root, "trigger_initial_wizard")

    system = root.find("system")
    setv(system, "hostname", "boundgate")
    setv(system, "domain", "example.com")
    setv(system, "timezone", "Etc/UTC")
    drop(system, "dnsserver")
    sub(system, "dnsserver", "203.0.113.3")
    ssh = system.find("ssh")
    setv(ssh, "enabled", "enabled")
    setv(ssh, "permitrootlogin", "1")
    setv(ssh, "group", "admins")
    for user in system.findall("user"):
        if user.findtext("name") == "root":
            key = open(os.environ["BG_SSH_PUBKEY"]).read().strip()
            setv(user, "authorizedkeys", base64.b64encode(key.encode()).decode())
            setv(user, "password", os.environ["BG_ROOT_HASH"])
            setv(user, "descr", "System Administrator")
            drop(user, "apikeys")
            sub(user, "apikeys", "%s|%s" % (os.environ["BG_API_KEY"], os.environ["BG_API_HASH"]))

    ifs = root.find("interfaces")
    wan = ifs.find("wan")
    setv(wan, "if", "vtnet1")
    setv(wan, "descr", "WAN")
    setv(wan, "ipaddr", "203.0.113.2")
    setv(wan, "subnet", "28")
    setv(wan, "gateway", "WAN_GW")
    setv(wan, "ipaddrv6", "")
    drop(wan, "blockpriv", "blockbogons", "dhcp6-ia-pd-len")
    lan = ifs.find("lan")
    setv(lan, "if", "vtnet0")
    setv(lan, "descr", "LAN")
    setv(lan, "ipaddr", "192.0.2.1")
    setv(lan, "subnet", "25")
    setv(lan, "ipaddrv6", "2001:db8:0:10::1")
    setv(lan, "subnetv6", "64")
    drop(lan, "track6-interface", "track6-prefix-id")

    dnsmasq = root.find("dnsmasq")
    if dnsmasq is not None:
        for rng in dnsmasq.findall("dhcp_ranges"):
            if rng.findtext("start_addr", "").startswith("192.168."):
                setv(rng, "start_addr", "192.0.2.100")
                setv(rng, "end_addr", "192.0.2.119")

    drop(root, "ntpd")

    opn = root.find("OPNsense")
    gws = sub(opn, "Gateways")
    gws.set("version", "1.0.0")
    item = sub(gws, "gateway_item")
    item.set("uuid", str(uuid.uuid4()))
    for tag, val in (("disabled", "0"), ("name", "WAN_GW"), ("descr", "ISP-A"), ("interface", "wan"),
                     ("ipprotocol", "inet"), ("gateway", "203.0.113.1"), ("defaultgw", "1"), ("fargw", "0"),
                     ("monitor_disable", "1"), ("monitor_noroute", "0"), ("monitor", ""), ("force_down", "0"),
                     ("priority", "255"), ("weight", "1")):
        sub(item, tag, val)

    ET.indent(tree, space="  ")
    tree.write(out, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    main()
