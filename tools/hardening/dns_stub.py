#!/usr/bin/env python3
"""Minimal UDP DNS stub for the 1a acceptance probe.

  dns_stub.py <address> <port> <mode.json> <log.jsonl>

Answers A/AAAA queries from the "names" map in mode.json (name -> list of
addresses; a name with no address of the asked family gets an empty NOERROR,
an unknown name NXDOMAIN). mode.json is re-read for every query, so the probe
can change behaviour while it runs:
  "silent": true                  -> log the query, never answer
  "answer_after": <unix seconds>  -> answer only queries that arrive after it
Every query is appended to log.jsonl: time, client, name, type, answered.
"""
import ipaddress
import json
import socket
import struct
import sys
import time


def qname(packet, offset):
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        labels.append(packet[offset:offset + length].decode('ascii', 'replace'))
        offset += length
    return '.'.join(labels).lower(), offset


def main():
    address, port, mode_path, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    log = open(log_path, 'a', buffering=1)
    print(f'listening {address}:{port}', flush=True)
    while True:
        packet, client = sock.recvfrom(4096)
        now = time.time()
        try:
            ident, flags, qd = struct.unpack('!HHH', packet[:6])
            name, end = qname(packet, 12)
            qtype, qclass = struct.unpack('!HH', packet[end:end + 4])
        except (struct.error, IndexError):
            log.write(json.dumps({'t': now, 'client': client[0], 'malformed': True}) + '\n')
            continue
        try:
            with open(mode_path) as f:
                mode = json.load(f)
        except (OSError, ValueError):
            mode = {}
        after = mode.get('answer_after')
        answer = not mode.get('silent') and (after is None or now > after)
        log.write(json.dumps({'t': now, 'client': f'{client[0]}:{client[1]}', 'name': name,
                              'type': {1: 'A', 28: 'AAAA'}.get(qtype, qtype), 'answered': answer}) + '\n')
        if not answer:
            continue
        names = {k.lower().rstrip('.'): v for k, v in mode.get('names', {}).items()}
        question = packet[12:end + 4]
        records = []
        rcode = 0
        key = name.rstrip('.')
        if key not in names:
            key = next((k for k in names if k.startswith('*.') and key.endswith(k[1:])), None)
        if key is None:
            rcode = 3
        else:
            for value in names[key]:
                ip = ipaddress.ip_address(value)
                if (qtype == 1 and ip.version == 4) or (qtype == 28 and ip.version == 6):
                    records.append(struct.pack('!HHHIH', 0xc00c, qtype, 1, 1, len(ip.packed)) + ip.packed)
        header = struct.pack('!HHHHHH', ident, 0x8180 | (flags & 0x0100) | rcode, 1, len(records), 0, 0)
        sock.sendto(header + question + b''.join(records), client)


if __name__ == '__main__':
    main()
