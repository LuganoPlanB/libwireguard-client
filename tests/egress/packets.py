# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Bounded classic-pcap Linux SLL2 decoder for the offline observer fixture."""
import struct
import ipaddress


def packets(data):
    if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1':
        raise ValueError('Missing little-endian microsecond pcap header')
    if struct.unpack_from('<I', data, 20)[0] != 276:
        raise ValueError('Expected Linux SLL2 capture')
    offset = 24
    result = []
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError('Truncated packet record')
        seconds, micros, captured, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        if captured != original or captured > 65535 or offset + captured > len(data):
            raise ValueError('Packet truncation or invalid size')
        raw = data[offset:offset + captured]
        offset += captured
        if len(raw) < 20:
            raise ValueError('Truncated SLL2')
        protocol, _, index = struct.unpack_from('!HHI', raw)
        payload = raw[20:]
        family = 0
        extension = None
        hop_limit = None
        if protocol == 0x0800:
            if len(payload) < 20 or payload[0] >> 4 != 4 or len(payload) != int.from_bytes(payload[2:4], 'big'):
                raise ValueError('Invalid IPv4 envelope')
            size = (payload[0] & 15) * 4
            if size < 20 or size > len(payload) or int.from_bytes(payload[6:8], 'big') & 0x3fff:
                raise ValueError('Unsupported IPv4 header/fragment')
            transport = payload[9]
            addresses = [str(ipaddress.ip_address(payload[12:16])), str(ipaddress.ip_address(payload[16:20]))]
            payload = payload[size:]
            family = 4
        elif protocol == 0x86dd:
            if len(payload) < 40 or payload[0] >> 4 != 6 or len(payload) != 40 + int.from_bytes(payload[4:6], 'big'):
                raise ValueError('Invalid IPv6 envelope')
            transport = payload[6]
            hop_limit = payload[7]
            addresses = [str(ipaddress.ip_address(payload[8:24])), str(ipaddress.ip_address(payload[24:40]))]
            payload = payload[40:]
            family = 6
            if transport == 0:
                # Only the exact kernel MLD Router Alert form is understood.
                if payload[:8] != b'\x3a\x00\x05\x02\x00\x00\x01\x00':
                    raise ValueError('Unaccounted IPv6 extension')
                extension = 'MLD-router-alert'
                transport = 58
                payload = payload[8:]
        else:
            if protocol != 0x0806 or len(payload) < 28:
                raise ValueError('Unaccounted link protocol')
            result.append({'family': 0, 'interface': index, 'transport': 'ARP', 'addresses': [str(ipaddress.ip_address(payload[14:18])), str(ipaddress.ip_address(payload[24:28]))], 'source': None, 'destination': None, 'flags': 0, 'payload': payload})
            continue
        source = destination = None
        flags = 0
        if transport in (6, 17):
            if len(payload) < (20 if transport == 6 else 8):
                raise ValueError('Truncated transport')
            source, destination = struct.unpack_from('!HH', payload)
            if transport == 6:
                flags = payload[13]
        result.append({'family': family, 'interface': index, 'transport': transport, 'extension': extension, 'hopLimit': hop_limit, 'addresses': addresses, 'source': source, 'destination': destination, 'flags': flags, 'payload': payload, 'timestamp': seconds + micros / 1e6})
    return result


def mld_groups(event, memberships):
    payload = event['payload']
    if event.get('extension') != 'MLD-router-alert' or event.get('hopLimit') != 1 or event['addresses'][1] != 'ff02::16' or len(payload) < 8 or payload[:2] != b'\x8f\0':
        return None
    count = int.from_bytes(payload[6:8], 'big')
    offset = 8
    groups = []
    if not 1 <= count <= 64:
        return None
    for _ in range(count):
        if offset + 20 > len(payload):
            return None
        kind, aux, sources = struct.unpack_from('!BBH', payload, offset)
        group = str(ipaddress.ip_address(payload[offset + 4:offset + 20]))
        if kind not in (2, 4) or aux != 0 or sources != 0 or (event['interface'], group) not in memberships:
            return None
        groups.append(group)
        offset += 20
    return groups if offset == len(payload) else None


def neighbor(event, ipv6_addresses):
    payload = event['payload']
    if event.get('extension') or event.get('hopLimit') != 255 or len(payload) < 8 or payload[1] != 0 or event['addresses'][0] not in ipv6_addresses:
        return False
    if payload[0] == 133:
        return event['addresses'][1] == 'ff02::2' and len(payload) in (8, 16)
    if payload[0] not in (135, 136) or len(payload) not in (24, 32):
        return False
    target = str(ipaddress.ip_address(payload[8:24]))
    solicited = str(ipaddress.IPv6Address(int(ipaddress.IPv6Address('ff02::1:ff00:0')) | (int(ipaddress.IPv6Address(target)) & 0xffffff)))
    return target in ipv6_addresses and event['addresses'][1] in ipv6_addresses | {solicited, 'ff02::1'}


def account(events, memberships, ipv6_addresses, permitted):
    """Account every packet in this closed synthetic lab; unknowns invalidate it."""
    from collections import Counter
    counts = Counter()
    addresses = {'127.0.0.1', '127.0.0.53', '::1', '192.0.2.1', '192.0.2.2', 'fd42::1', 'fd42::2'}
    for index, event in enumerate(events):
        transport = event['transport']
        if transport in (6, 17) and index not in permitted:
            raise ValueError('Uncorrelated transport packet')
        if transport == 'ARP' and set(event['addresses']) <= {'192.0.2.1', '192.0.2.2', '0.0.0.0'}:
            kind = 'lab-ARP'
        elif transport in (6, 17) and set(event['addresses']) <= addresses:
            ports = {event['source'], event['destination']}
            if ports & ({31003, 31999} if transport == 6 else {31001, 31005}):
                kind = 'control-TCP' if transport == 6 else 'control-UDP'
            elif transport == 17 and 53 in ports:
                kind = 'delegated-DNS'
            else:
                raise ValueError('Unaccounted transport tuple')
        elif transport == 1 and set(event['addresses']) <= addresses and event['payload'][:2] == b'\x03\x03':
            kind = 'offport-ICMP'
        elif transport == 58 and event['addresses'][0] in ipv6_addresses and mld_groups(event, memberships):
            kind = 'kernel-MLDv2-membership'
        elif transport == 58 and neighbor(event, ipv6_addresses):
            kind = 'lab-IPv6-neighbor-discovery'
        elif transport == 58 and set(event['addresses']) <= addresses and event['payload'][:2] == b'\x01\x04':
            kind = 'offport-ICMPv6'
        else:
            raise ValueError('Unaccounted packet family=' + str(event['family']) + ' transport=' + str(transport) + ' addresses=' + ','.join(event['addresses']) + ' ports=' + str((event['source'], event['destination'])) + ' type=' + str(event['payload'][0] if event['payload'] else None))
        counts[kind] += 1
        event['accountedKind'] = kind
    return dict(counts)
