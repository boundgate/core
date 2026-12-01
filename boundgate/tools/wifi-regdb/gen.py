#!/usr/bin/env python3
"""
Channels per country for the WiFi controller (scripts/policy_wifi/regdb.json) from wireless-regdb's db.txt
(https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git, ISC licence, same database the
OpenWrt access points use). A 20 MHz channel is listed when it fits completely into a rule of the country.
    ./gen.py db.txt > ../../../core/src/opnsense/scripts/policy_wifi/regdb.json
"""
import json
import re
import sys

RULE = re.compile(r'^\s*\(([\d.]+)\s*-\s*([\d.]+)\s*@\s*([\d.]+)\),\s*\(([^)]*)\)(.*)$')


def channels():
    yield from (('2g', n, 2407 + 5 * n if n < 14 else 2484) for n in range(1, 15))
    five = list(range(36, 65, 4)) + list(range(100, 145, 4)) + list(range(149, 178, 4))
    yield from (('5g', n, 5000 + 5 * n) for n in five)
    yield from (('6g', n, 5950 + 5 * n) for n in range(1, 234, 4))


def main(path):
    countries = {}
    current = None
    with open(path) as f:
        for line in f:
            m = re.match(r'^country (\w\w):\s*(\S*)', line)
            if m:
                current = m.group(1)
                countries[current] = []
                continue
            m = RULE.match(line)
            if current and m:
                flags = [x.strip().split('=')[0] for x in m.group(5).split(',') if x.strip()]
                countries[current].append((float(m.group(1)), float(m.group(2)), flags))
            elif not line.strip():
                current = None
    result = {}
    for cc, rules in sorted(countries.items()):
        if cc == '00':
            continue
        bands = {'2g': [], '5g': [], '6g': []}
        for band, ch, freq in channels():
            for lo, hi, flags in rules:
                if lo <= freq - 10 and freq + 10 <= hi:
                    entry = {'ch': ch}
                    if 'DFS' in flags:
                        entry['dfs'] = True
                    if 'NO-OUTDOOR' in flags:
                        entry['indoor'] = True
                    bands[band].append(entry)
                    break
        result[cc] = bands
    print(json.dumps({'source': 'wireless-regdb db.txt (ISC licence)', 'countries': result}, separators=(',', ':')))


if __name__ == '__main__':
    main(sys.argv[1])
