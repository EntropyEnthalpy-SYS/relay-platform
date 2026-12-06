#!/usr/bin/env python3
"""Regenerates the mainland China domain list that Clash profiles carry inline
for mihomo clients without a bundled geosite.dat (a GEOSITE rule there would
download the database at start, and the profile fails to load when that
fails).

The source is v2fly/domain-list-community (MIT License): its `cn` list, which
V2Ray and mihomo serve as `geosite:cn`, with every inclusion resolved. Kept:
`domain:` rules, which match a domain and its subdomains. Left out: rules
marked `@!cn` (no access point in mainland China), `full:`, `keyword:` and
`regexp:` rules, and domains under another domain of the list.

    python3 scripts/update_china_domains.py               # download and write
    python3 scripts/update_china_domains.py --source DIR  # use a checkout
"""
import argparse
import io
from pathlib import Path
import tarfile
import urllib.request

URL = 'https://codeload.github.com/v2fly/domain-list-community/tar.gz/refs/heads/master'
OUTPUT = Path(__file__).resolve().parents[1] / 'crates/relay-platform/src/subscription/china_domains.txt'
KINDS = ('domain', 'full', 'keyword', 'regexp')


def parse(files):
    """`files` maps a list name to its text. Returns each list's own rules,
    as (kind, value, attributes), and its inclusions, as (name, required
    attributes, excluded attributes)."""
    rules, includes = {}, {}
    for name in files:
        rules.setdefault(name, [])
        includes.setdefault(name, [])
    for name, text in files.items():
        for raw in text.splitlines():
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            head, *marks = line.split()
            attributes = {mark[1:] for mark in marks if mark.startswith('@')}
            if head.startswith('include:'):
                wanted = {a for a in attributes if not a.startswith('-')}
                unwanted = {a[1:] for a in attributes if a.startswith('-')}
                includes[name].append((head[len('include:'):], wanted, unwanted))
                continue
            kind, value = head.split(':', 1) if head.split(':', 1)[0] in KINDS else ('domain', head)
            rule = (kind, value.lower(), frozenset(attributes))
            rules[name].append(rule)
            # An affiliation also puts the rule in the list it names.
            for mark in marks:
                if mark.startswith('&'):
                    rules.setdefault(mark[1:], []).append(rule)
                    includes.setdefault(mark[1:], [])
    return rules, includes


def resolve(name, rules, includes, seen=()):
    if name in seen:
        raise SystemExit(f'inclusion cycle through {name}')
    if name not in rules:
        raise SystemExit(f'no list {name}')
    result = set(rules[name])
    for other, wanted, unwanted in includes[name]:
        for rule in resolve(other, rules, includes, seen + (name,)):
            if wanted <= rule[2] and not unwanted & rule[2]:
                result.add(rule)
    return result


def ascii_domain(value):
    return value if value.isascii() else value.encode('idna').decode('ascii')


def domains(files):
    rules, includes = parse(files)
    kept = {ascii_domain(value) for kind, value, attributes in resolve('cn', rules, includes)
            if kind == 'domain' and '!cn' not in attributes}
    # A domain already matched through one of its parents adds nothing.
    def covered(domain):
        labels = domain.split('.')
        return any('.'.join(labels[i:]) in kept for i in range(1, len(labels)))
    return sorted((d for d in kept if not covered(d)), key=lambda d: (d.split('.')[::-1], d))


def read_source(source):
    if source:
        return {p.name: p.read_text(encoding='utf-8') for p in (source / 'data').iterdir() if p.is_file()}, None
    with urllib.request.urlopen(URL, timeout=60) as response:
        archive = tarfile.open(fileobj=io.BytesIO(response.read()), mode='r:gz')
    files = {}
    for member in archive.getmembers():
        parts = member.name.split('/')
        if member.isfile() and len(parts) == 3 and parts[1] == 'data':
            files[parts[2]] = archive.extractfile(member).read().decode('utf-8')
    # GitHub archives name their commit in the global header.
    return files, archive.pax_headers.get('comment')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source', type=Path, help='a checkout of v2fly/domain-list-community')
    parser.add_argument('--commit', help='the checkout\'s commit, for the header')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    files, commit = read_source(args.source)
    commit = args.commit or commit or 'unknown'
    listed = domains(files)
    if len(listed) < 1000:
        raise SystemExit(f'refusing to write a suspiciously short list: {len(listed)} domains')
    header = [
        '# Mainland China domains for the Clash profiles of mihomo clients without',
        '# a bundled geosite.dat, matched with their subdomains.',
        f'# Source: v2fly/domain-list-community, list `cn` (commit {commit}),',
        '# MIT License, Copyright (c) 2018-2019 V2Ray; resolved by',
        '# scripts/update_china_domains.py without @!cn, full, keyword and regexp rules.',
        f'# {len(listed)} domains.',
    ]
    args.output.write_text('\n'.join(header + listed) + '\n', encoding='utf-8')
    print(f'{args.output}: {len(listed)} domains (commit {commit})')


if __name__ == '__main__':
    main()
