#!/usr/bin/env python3
"""Country database the core package ships for Geo Blocking and the GeoIP addresses.

usage: geoip.py OUT.csv.gz

Downloads DB-IP "IP to Country Lite" (https://db-ip.com/db/download/ip-to-country-lite, Creative Commons
Attribution 4.0 International, attribution: "IP Geolocation by DB-IP"), the edition of the current month or,
early in a month before it is published, of the previous month. The address ranges are written as networks in
the gzip CSV format the firewall's GeoIP alias updater reads (header "network,country_code", one network per
line), see src/opnsense/scripts/filter/lib/alias/geoip.py and the template OPNsense/Filter/filter_geoip.conf.
Ranges without a country (ZZ) are left out.
"""
import csv
import datetime
import gzip
import io
import ipaddress
import os
import sys
import urllib.request

URL = 'https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz'
MIN_NETWORKS = 100000


def months():
    today = datetime.date.today()
    first = today.replace(day=1)
    previous = first - datetime.timedelta(days=1)
    return [today.strftime('%Y-%m'), previous.strftime('%Y-%m')]


def fetch():
    errors = []
    for month in months():
        url = URL % month
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'boundgate-build'})
            with urllib.request.urlopen(req, timeout=120) as resp:
                return url, resp.read()
        except Exception as exc:  # the next month candidate
            errors.append('%s: %s' % (url, exc))
    raise SystemExit('geoip.py: no DB-IP country database could be downloaded:\n  ' + '\n  '.join(errors))


def main():
    out = sys.argv[1]
    url, data = fetch()
    count = 0
    countries = set()
    tmp = out + '.tmp'
    with gzip.open(io.BytesIO(data), 'rt', encoding='ascii') as src, \
            gzip.open(tmp, 'wt', encoding='ascii', compresslevel=9) as dst:
        dst.write('network,country_code\n')
        for row in csv.reader(src):
            if len(row) < 3 or len(row[2]) != 2 or not row[2].isalpha() or row[2] == 'ZZ':
                continue
            first, last = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
            for net in ipaddress.summarize_address_range(first, last):
                dst.write('%s,%s\n' % (net, row[2]))
                count += 1
            countries.add(row[2])
    if count < MIN_NETWORKS:
        os.unlink(tmp)
        raise SystemExit('geoip.py: %s holds only %d networks' % (url, count))
    os.replace(tmp, out)
    print('%s: %d networks in %d countries -> %s' % (url, count, len(countries), out))


if __name__ == '__main__':
    main()
