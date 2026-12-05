#!/usr/bin/env python3
"""Regenerates the mainland China address list that sing-box subscriptions
carry inline (sing-box has no built-in GeoIP database, and a remote rule set
that fails to download stops it from starting).

The source is APNIC's public delegation file: every IPv4 and IPv6 block
allocated or assigned to CN, merged into the fewest CIDR ranges. APNIC's
conditions of use: the files are freely available for download and use, and
they record where an address was first allocated, not where it is used today.

    python3 scripts/update_china_ips.py                # download and write
    python3 scripts/update_china_ips.py --source FILE  # use a downloaded copy
"""
import argparse
import hashlib
import ipaddress
from pathlib import Path
import urllib.request

URL = 'https://ftp.apnic.net/stats/apnic/delegated-apnic-latest'
OUTPUT = Path(__file__).resolve().parents[1] / 'crates/relay-platform/src/subscription/china_ips.txt'


def networks(text):
    v4, v6, serial = [], [], None
    for line in text.splitlines():
        if line.startswith('#') or not line.strip():
            continue
        fields = line.split('|')
        if serial is None and fields[0] == '2':
            serial = fields[2]
            continue
        if len(fields) < 7 or fields[1] != 'CN' or fields[6] not in ('allocated', 'assigned'):
            continue
        if fields[2] == 'ipv4':
            start = ipaddress.IPv4Address(fields[3])
            v4.extend(ipaddress.summarize_address_range(start, start + int(fields[4]) - 1))
        elif fields[2] == 'ipv6':
            v6.append(ipaddress.IPv6Network(f'{fields[3]}/{fields[4]}'))
    return list(ipaddress.collapse_addresses(v4)), list(ipaddress.collapse_addresses(v6)), serial


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source', type=Path, help='a downloaded delegated-apnic-latest file')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.source:
        raw = args.source.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            raw = response.read()
    v4, v6, serial = networks(raw.decode('utf-8'))
    if len(v4) < 1000 or len(v6) < 100:
        raise SystemExit(f'refusing to write a suspiciously short list: {len(v4)} IPv4, {len(v6)} IPv6')
    header = [
        '# Mainland China (CN) address blocks for sing-box subscriptions.',
        f'# Source: {URL} (serial {serial}, SHA-256 {hashlib.sha256(raw).hexdigest()}),',
        '# allocated and assigned CN blocks merged by scripts/update_china_ips.py.',
        '# APNIC: freely available for download and use; it records where a block',
        '# was first allocated, not where it is in use today.',
        f'# {len(v4)} IPv4 and {len(v6)} IPv6 ranges.',
    ]
    args.output.write_text('\n'.join(header + [str(n) for n in v4 + v6]) + '\n', encoding='utf-8')
    print(f'{args.output}: {len(v4)} IPv4, {len(v6)} IPv6 (serial {serial})')


if __name__ == '__main__':
    main()
