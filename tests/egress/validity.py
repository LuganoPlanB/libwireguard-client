# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Validate actual sanitized correlations, independently of summary flags."""
import copy
from collections import Counter
import json

from evidence import correlate, correlate_packets, operations as summarize_operations


def validate(report):
    if report.get('observerExits') != {'capture': 0, 'resolverTracer': 0, 'sink': 0}:
        raise ValueError('Observer exit failure')
    if report.get('tracerDiagnosticBytes') != {'client': 0, 'resolver': 0}:
        raise ValueError('Tracer diagnostics invalidate coverage')
    if report.get('observerFailureControls') != [0, 1]:
        raise ValueError('Missing real exited-observer controls')
    resolver = report['resolverTrace']
    roots = {item['pid'] for item in resolver['execs'] if item['path'] == '/usr/sbin/nscd'}
    reachable = set(roots)
    for _ in resolver['forks']:
        reachable |= {child for parent, child in resolver['forks'] if parent in reachable}
    if len(roots) != 1 or any(row['pid'] not in reachable or resolver['exits'].get(str(row['pid'])) not in (0, -15) for row in resolver['events']):
        raise ValueError('Incomplete resolver process provenance or exits')
    health = report.get('observerHealth', [])
    observer_pids = report.get('observerPids', {})
    if set(observer_pids) != {'capture', 'resolverTracer', 'sink'} or len(set(observer_pids.values())) != 3 or any(not isinstance(pid, int) or pid <= 0 for pid in observer_pids.values()):
        raise ValueError('Missing observer identities')
    if len(health) != 46 or any(item.get('pids') != observer_pids or set(item['statuses']) != {'capture', 'resolverTracer', 'sink'} or any(status is not None for status in item['statuses'].values()) for item in health):
        raise ValueError('Missing live observer coverage')
    if report.get('captureDrops') != 0 or report.get('unaccountedPackets') != 0 or not report.get('rawEvidenceDiscarded'):
        raise ValueError('Incomplete capture or cleanup')
    rows = report.get('packetRows', [])
    if not rows or len(rows) != report.get('captureCount') or len(rows) != report.get('rawPackets') or [row['id'] for row in rows] != list(range(len(rows))):
        raise ValueError('Capture/decoder record mismatch')
    if dict(Counter(row['kind'] for row in rows)) != report.get('packetAccounting'):
        raise ValueError('Packet accounting mismatch')
    cases = report.get('cases', [])
    interfaces = {item['name']: item['index'] for item in report['interfaces']}
    if set(interfaces) != {'lo', 'egress0'} or len(set(interfaces.values())) != 2:
        raise ValueError('Unaccounted adapter identity')
    if len(cases) != 22 or report.get('executed') != 22 or report.get('failed') != 0 or report.get('skipped') != 0:
        raise ValueError('Incomplete control matrix')
    expected = {(mode, family, path) for mode in ('udp', 'tcp', 'failed', 'offport', 'child') for family in (4, 6) for path in ('adapter', 'loopback')} | {('lookup', family, 'loopback') for family in (4, 6)}
    if {(case['mode'], case['family'], case['path']) for case in cases} != expected:
        raise ValueError('Missing control identity')
    for number, case in enumerate(cases):
        if case['case'] != number or case.get('uid') != 1000 or case.get('effectiveCapabilities') != 0:
            raise ValueError('Invalid client identity')
        expected_address = ('192.0.2.2' if case['family'] == 4 else 'fd42::2') if case['path'] == 'adapter' else ('127.0.0.1' if case['family'] == 4 else '::1')
        if case['destination'] != expected_address or case['expectedInterface'] != interfaces['egress0' if case['path'] == 'adapter' else 'lo']:
            raise ValueError('Control target or adapter mismatch')
        before, after = health[1 + 2 * number:3 + 2 * number]
        if before['phase'] != f'before-{number}' or after['phase'] != f'after-{number}' or not (case['observerReadyNs'] <= before['ns'] < case['startedNs'] < case['exitedNs'] <= after['ns'] < case['observerStoppedNs']):
            raise ValueError('Blind observation interval')
        correlate(case, report['resolverTrace'])
    if health[0]['phase'] != 'ready' or health[-1]['phase'] != 'stop' or health[-1]['ns'] <= max(c['exitedNs'] for c in cases):
        raise ValueError('Observer ended before clients')
    correlate_packets(cases, rows)


def mutations(report):
    lookup = next(i for i, c in enumerate(report['cases']) if c['mode'] == 'lookup')
    child = next(i for i, c in enumerate(report['cases']) if c['mode'] == 'child')
    def remove_event(changed, case, operation):
        rows = changed['cases'][case]['trace']['events']
        rows.remove(next(row for row in rows if row['op'] == operation))
        changed['cases'][case]['attempts'] = len(rows)
        changed['cases'][case]['attributedOperations'] = summarize_operations(rows)
    def remove_child_send(changed):
        rows = changed['cases'][child]['trace']['events']
        rows[:] = [row for row in rows if row['op'] not in ('sendto', 'sendmsg', 'sendmmsg', 'write', 'writev')]
        changed['cases'][child]['attempts'] = len(rows)
        changed['cases'][child]['attributedOperations'] = summarize_operations(rows)
    def extra_packet(changed, dns=False):
        row = copy.deepcopy(next(r for r in changed['packetRows'] if r['transport'] == 17 and bool(r.get('dns')) == dns))
        row['id'] = len(changed['packetRows'])
        row['payloadSHA256'] = 'f' * 64
        if dns:
            row['dns']['name'] = 'f' * 64
        changed['packetRows'].append(row)
        changed['captureCount'] += 1
        changed['rawPackets'] += 1
        changed['packetAccounting'][row['kind']] += 1
    def remove_dns_packet(changed):
        rows = changed['packetRows']
        rows.remove(next(row for row in rows if row.get('dns') and not row['dns']['response']))
        for index, row in enumerate(rows):
            row['id'] = index
        changed['captureCount'] = changed['rawPackets'] = len(rows)
        changed['packetAccounting'] = dict(Counter(row['kind'] for row in rows))
    def wrong_child_pid(changed):
        case = changed['cases'][child]
        for row in case['trace']['events']:
            if row['op'] in ('sendto', 'sendmsg', 'sendmmsg', 'write', 'writev'):
                row['pid'] = case['pid']
        case['attributedOperations'] = summarize_operations(case['trace']['events'])
    def extra_failed_attempt(changed):
        case = changed['cases'][0]
        row = copy.deepcopy(next(item for item in case['trace']['events'] if item['op'] == 'connect'))
        row.update(socketId=99999, address='203.0.113.1', port=80, result=-1, error='ENETUNREACH')
        case['trace']['events'].append(row)
        case['attempts'] = len(case['trace']['events'])
        case['attributedOperations'] = summarize_operations(case['trace']['events'])
    operations = {
        'emptyAttributedOperations': lambda r: r['cases'][0].update(attributedOperations={}),
        'missingResolverPids': lambda r: r['cases'][lookup].update(resolverPids=[]),
        'failedResolverObserver': lambda r: r['observerExits'].update(resolverTracer=1),
        'failedSink': lambda r: r['observerExits'].update(sink=1),
        'earlyCleanObserverExit': lambda r: r['observerHealth'][10]['statuses'].update(capture=0),
        'tracerDiagnostics': lambda r: r['tracerDiagnosticBytes'].update(client=1),
        'captureDecoderMismatch': lambda r: r.update(captureCount=r['captureCount'] + 1),
        'lostEvents': lambda r: r.update(captureDrops=1),
        'missingConnectEvent': lambda r: remove_event(r, 0, 'connect'),
        'missingSocketEvent': lambda r: remove_event(r, 0, 'socket'),
        'missingChildSend': remove_child_send,
        'wrongChildSendPid': wrong_child_pid,
        'missingChildFork': lambda r: r['cases'][child]['trace'].update(forks=[]),
        'wrongAttemptFamily': lambda r: next(x for x in r['cases'][0]['trace']['events'] if x['op'] == 'connect').update(family=6),
        'wrongAttemptEndpoint': lambda r: next(x for x in r['cases'][0]['trace']['events'] if x['op'] == 'connect').update(port=31005),
        'extraFailedAttemptWithoutPacket': extra_failed_attempt,
        'missingResolverQueryEvent': lambda r: r['resolverTrace'].update(events=[x for x in r['resolverTrace']['events'] if not x.get('dns') or x['op'] not in ('sendto', 'sendmmsg', 'sendmsg', 'write', 'writev')]),
        'missingResolverIPCEvent': lambda r: r['resolverTrace'].update(events=[x for x in r['resolverTrace']['events'] if not x.get('markers') or x['family'] != 1]),
        'missingResolverReplyEvent': lambda r: r['resolverTrace'].update(events=[x for x in r['resolverTrace']['events'] if not any(d['response'] for d in x.get('dns', []))]),
        'wrongResolverQueryFamily': lambda r: [x.update(family=6) for x in r['resolverTrace']['events'] if x.get('dns') and x['family'] == 4],
        'extraKnownPortUDP': lambda r: extra_packet(r),
        'extraKnownPortDNS': lambda r: extra_packet(r, True),
        'missingIndividualDNSPacket': remove_dns_packet,
        'unmatchedICMPQuote': lambda r: next(row for row in r['packetRows'] if row.get('quote'))['quote'].update(payloadSHA256='f' * 64),
        'missingIndividualPacket': lambda r: next(x for x in r['packetRows'] if x['transport'] == 17 and not x.get('dns')).update(payloadSHA256='f' * 64),
        'wrongPacketTransport': lambda r: next(x for x in r['packetRows'] if x['transport'] == 17).update(transport=6),
        'blindInterval': lambda r: r['cases'][0].update(observerReadyNs=r['cases'][0]['startedNs']),
        'privilegedClient': lambda r: r['cases'][0].update(uid=0),
    }
    rejected = []
    for name, operation in operations.items():
        changed = copy.deepcopy(report)
        operation(changed)
        try:
            validate(changed)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError('Invalid evidence accepted: ' + name)
    return rejected


if __name__ == '__main__':
    from packets import packets
    cases = [b'', b'\xd4\xc3\xb2\xa1' + b'\0' * 20]
    for data in cases:
        try:
            packets(data)
        except ValueError:
            continue
        raise SystemExit('Malformed capture accepted')
    print(json.dumps({'executed': len(cases), 'passed': len(cases), 'failed': 0, 'skipped': 0, 'coverage': 'decoder rejection only; live controls require explicit guest inputs'}))
