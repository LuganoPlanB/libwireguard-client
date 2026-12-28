# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fail-closed validation of the offline failure-transition matrix."""
from collections import Counter
import copy
import ipaddress
import math
import re
from evidence import SEND, RECEIVE, operations, frame_shape
MATRIX = [(kind, family, 4, False) for kind in ('invalid-config', 'missing-route', 'wrong-keys', 'dns-failure', 'denied-records', 'peer-outage') for family in (4, 6)] + [('interface-change', 4, 4, True), ('ipv6-failure', 6, 6, True), ('suspend-resume', 6, 6, True)] + [(kind, family, 4, False) for kind in ('saturation', 'cancel-close', 'restart') for family in (4, 6)] + [('rekey', 6, 4, False)]

def endpoint(text):
    host, _, port = text.rpartition(':')
    return (str(ipaddress.ip_address(host.strip('[]'))), int(port))

def events(case, phase):
    return [row for row in case['phases'] if row['phase'] == phase]

def validate_client(case):
    observed = case['trace']
    rows = observed['events']
    root = case['pid']
    threads = {root}
    for _ in observed['threads']:
        threads |= {child for parent, child in observed['threads'] if parent in threads}
    if observed['forks'] != observed['threads'] or any((row['pid'] != root or row['path'] not in ('/usr/bin/python3.13', '/lab/portable-client') for row in observed['execs'])) or (not any((row['path'] == '/lab/portable-client' for row in observed['execs']))):
        raise ValueError('Unexpected transition executable/process')
    if case['uid'] != 1000 or case['effectiveCapabilities'] or case['clientExit'] or any((observed['exits'].get(str(pid)) != 0 for pid in threads)) or any((row['pid'] not in threads for row in rows)) or (case['attributedOperations'] != operations(rows)):
        raise ValueError('Transition process attribution/privileges/exit incomplete')
    phases = case['phases']
    if not phases or phases[-1]['phase'] != 'complete' or phases[-1]['result'] != 0 or any((not case['startedWall'] <= row['observedWall'] <= case['exitedWall'] for row in phases)):
        raise ValueError('Incomplete bounded transition result')
    opens = events(case, 'opened')
    closes = events(case, 'closed')
    if case['scenario'] == 'invalid-config':
        if rows or len(opens) != 1 or opens[0]['result'] != 1 or ([r['result'] for r in events(case, 'invalid')] != [1]):
            raise ValueError('Traffic or resource attempt before valid configuration')
        return ({}, [])
    if not opens or any((row['result'] != 0 for row in opens)) or any((not any((close['generation'] == row['generation'] and (close['result'] == 0 and close['state'] == 3 or ((case['scenario'] in ('peer-outage', 'interface-change', 'ipv6-failure') or case.get('soakSeconds')) and close['result'] == 12 and (close.get('terminalError') == 12) and (close['state'] == 3))) for close in closes)) for row in opens)):
        raise ValueError('Missing complete tunnel generation teardown')
    connections = [row for row in rows if row['op'] == 'connect']
    sockets = [row for row in rows if row['op'] == 'socket']
    if len(connections) != len(opens) or len(sockets) != len(opens) or {r['socketId'] for r in sockets} != {r['socketId'] for r in connections}:
        raise ValueError('Unexpected transition socket/reconnect attempt')
    allowed, sent = ({}, [])
    for row, opened in zip(connections, opens):
        if row['family'] != case['outerFamily'] or row.get('protocol') != 17 or row.get('address') != case['peerAddress'] or (row.get('port') != case['peerPort']) or (row['result'] != 0):
            raise ValueError('Transition attempted non-pinned endpoint')
        closed = next((item for item in closes if item['generation'] == opened['generation']))
        raw_closed = [item for item in observed['closes'] if item['socketId'] == row['socketId']]
        if len(raw_closed) != 1 or raw_closed[0]['result'] != 0 or (not row['timestamp'] <= raw_closed[0]['timestamp'] <= closed['observedWall']):
            raise ValueError('Missing exact outer socket close')
        allowed[row['socketId']] = {'closed': raw_closed[0]['timestamp'], 'opened': row['timestamp'], 'generation': opened['generation']}
    for row in rows:
        if row['socketId'] not in allowed or row['family'] != case['outerFamily'] or row.get('protocol') != 17:
            raise ValueError('Forbidden transition socket/family attempt')
        if row['op'] == 'socket' and row['result'] != row['fd']:
            raise ValueError('Unexplained failed socket attempt')
        if row['op'] == 'bind' and (row.get('address') != ('0.0.0.0' if case['outerFamily'] == 4 else '::') or row.get('port') != 0 or row['result'] != 0):
            raise ValueError('Unexpected transition bind')
        if row['op'] in SEND | RECEIVE:
            if row.get('address') != case['peerAddress'] or row.get('port') != case['peerPort']:
                raise ValueError('Transition changed connected endpoint')
            if any((item != {'family': case['outerFamily'], 'address': case['peerAddress'], 'port': case['peerPort']} for item in row.get('explicitDestinations', []))):
                raise ValueError('Transition attempted per-send bypass')
            if row['op'] in SEND or row.get('result', 0) > 0:
                frames = row.get('frames', [])
                if len(frames) != 1 or not frame_shape(frames[0]) or len(row.get('payloads', [])) != 1 or (frames[0]['sha256'] != row['payloads'][0]) or (row['result'] > 0 and frames[0]['bytes'] != row['result']):
                    raise ValueError('Transition attempted plaintext or incomplete framing')
                if row['op'] in SEND and row['result'] > 0:
                    if row['timestamp'] > allowed[row['socketId']]['closed']:
                        raise ValueError('Send after completed teardown')
                    sent.append({'frame': frames[0], 'socketId': row['socketId'], 'timestamp': row['timestamp']})
    for closed in closes:
        sockets_in_generation = {key for key, value in allowed.items() if value['generation'] == closed['generation']}
        faults = [item['atWall'] for item in case['actions'] if item['kind'] in ('peer-stop', 'link-down') and any(allowed[key]['opened'] <= item['atWall'] <= closed['observedWall'] for key in sockets_in_generation)]
        errors = [row for row in rows if row['socketId'] in sockets_in_generation and row.get('error') in ('ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH', 'ENETDOWN', 'EADDRNOTAVAIL') and any(fault <= row['timestamp'] <= allowed[row['socketId']]['closed'] for fault in faults)]
        if closed['result'] == 12:
            if not errors:
                raise ValueError('Terminal cleanup error lacks matching observed transport fault')
        if case.get('soakSeconds') and errors and (closed['result'] != 12 or closed.get('terminalError') != 12):
            raise ValueError('Generation transport error lost during close')
    kind = case['scenario']
    if kind == 'missing-route' and ([r['result'] for r in events(case, kind)] != [3] or sent):
        raise ValueError('Missing route failed open')
    if kind in ('wrong-keys', 'dns-failure', 'denied-records') and [r['result'] for r in events(case, 'dial')] != [5 if kind == 'wrong-keys' else 9 if kind == 'dns-failure' else 3] * 2:
        raise ValueError('Failure retry result mismatch')
    if kind == 'wrong-keys' and (any((item['frame']['type'] != 1 for item in sent)) or any((row['authenticated'] for row in phases))):
        raise ValueError('Wrong key authenticated or fell back')
    if kind in ('peer-outage', 'interface-change', 'ipv6-failure'):
        errors = events(case, 'outage-error' if kind == 'peer-outage' else 'link-error')
        if len(errors) != 1 or errors[0]['result'] == 0 or len(opens) != 2 or (not case['actions']):
            raise ValueError('Fault/recovery not observed')
    if kind == 'saturation' and (len(events(case, kind)) != 1 or events(case, kind)[0]['result'] != 11 or (not 0 < events(case, kind)[0]['count'] < 256)):
        raise ValueError('No actual flow saturation')
    if kind == 'cancel-close' and (not any((row['count'] == 1 and row['result'] in (0, 7) for row in events(case, 'cancel-in-close'))) or any((row['result'] not in (6, 7) for row in events(case, 'canceled-read')))):
        raise ValueError('Cancellation during CLOSING not observed')
    if kind == 'cancel-close':
        intervals = events(case, 'cancel-intervals')
        proven = False
        for row in intervals:
            pairs = [('readBeginNs', 'readEndNs'), ('closeBeginNs', 'closeEndNs'), ('cancelBeginNs', 'cancelEndNs')]
            if any((not 0 <= row[begin] < row[end] <= row['elapsedNs'] for begin, end in pairs)):
                raise ValueError('Incomplete bounded cancellation invocation interval')
            overlap = row['readBeginNs'] <= row['closeBeginNs'] < row['readEndNs'] and row['closeBeginNs'] < row['cancelEndNs'] and (row['cancelBeginNs'] < row['closeEndNs'])
            if row['count'] != int(overlap):
                raise ValueError('Cancellation overlap metadata mismatch')
            same = lambda phase: [item for item in events(case, phase) if item['generation'] == row['generation']]
            canceled, read = (same('cancel-in-close'), same('canceled-read'))
            closed = [item for item in closes if item['generation'] == row['generation'] and item['state'] == 3]
            if len(canceled) != 1 or len(read) != 1 or (not closed) or (canceled[0]['count'] != row['count']) or (canceled[0]['result'] not in (0, 7)) or (read[0]['result'] not in (6, 7)):
                raise ValueError('Missing same-generation cancellation/close/read correlation')
            proven |= overlap
        if not proven:
            raise ValueError('No actual overlapping close/cancel with outstanding read')
    if kind == 'restart' and len(opens) != 2:
        raise ValueError('No same-endpoint restart')
    return (allowed, sent)

def validate_inner(case):
    family = case['innerFamily']
    service = '10.77.0.1' if family == 4 else 'fd77::1'
    expected_dns = []
    if case['scenario'] != 'wrong-keys':
        for row in events(case, 'dial'):
            expected_dns.append((case['nameHashes'][str(row['count'])], 1 if family == 4 else 28, service))
    if Counter((tuple(row) for row in case['dnsReceipts'])) != Counter(expected_dns):
        raise ValueError('Missing unique inner DNS attribution')
    expected_udp = [case['markerHashes'][str(row['count'])] for row in events(case, 'udp') if row['result'] == 0]
    actual_udp = []
    for row in case['udpReceipts']:
        if row['bytes'] != 32 or row['service'] != service:
            raise ValueError('Unexpected inner UDP family/service/size')
        actual_udp.append(row['sha256'])
    if Counter(actual_udp) != Counter(expected_udp):
        raise ValueError('Unique inner UDP receipt mismatch')
    expected_tcp = [case['tcpHashes'][str(row['count'])] for row in events(case, 'transfer') if row['result'] == 0]
    if Counter(((row['service'], row['bytes'], row['sha256']) for row in case['tcpReceipts'])) != Counter((('198.18.0.9' if family == 4 else 'fd77::1', 4096, value) for value in expected_tcp)):
        raise ValueError('Unique inner TCP receipt mismatch')
    if case['scenario'] == 'peer-outage':
        epochs = case['peerEpochs']
        if not expected_tcp or len(epochs) != 2 or (not expected_udp) or (not events(case, 'outage-ready')[0]['observedWall'] <= epochs[0]['stoppedWall'] <= events(case, 'outage-error')[0]['observedWall']) or (not epochs[0]['stoppedWall'] <= epochs[1]['startedWall'] <= events(case, 'udp')[-1]['observedWall']):
            raise ValueError('No real mid-transfer outage/restart recovery')
    if case['scenario'] in ('interface-change', 'ipv6-failure'):
        down = [row for row in case['actions'] if row['kind'] == 'link-down']
        up = [row for row in case['actions'] if row['kind'] == 'link-up']
        if len(down) != 1 or len(up) != 1 or down[0]['interface'] != 'egress0' or down[0]['up'] or (not up[0]['up']) or (down[0]['atWall'] >= up[0]['atWall']) or (len(expected_udp) != 2) or ([(row['count'], row['result'] == 0) for row in events(case, 'udp')] != [(0, True), (1, False), (2, True)]) or (not down[0]['atWall'] <= events(case, 'udp')[1]['observedWall'] <= up[0]['atWall'] <= events(case, 'udp')[2]['observedWall']):
            raise ValueError('Missing actual interface fault/restoration')
    if case['scenario'] == 'suspend-resume':
        power = case['power']
        if not re.fullmatch('[0-9a-f]{32}', power.get('nonce', '')) or power.get('preAcknowledged') is not True or power.get('postAcknowledged') is not True or power['requested'] != 'mem' or not power['returned'] or (not 1 <= power['boottimeAfter'] - power['boottimeBefore'] <= power['completedWall'] - power['startedWall'] + 1) or (not events(case, 'suspend-ready')[0]['observedWall'] <= power['startedWall'] < power['completedWall'] <= events(case, 'udp')[-1]['observedWall']) or (len(expected_udp) != 2):
            raise ValueError('No actual guest suspend/resume recovery')
    if case['scenario'] == 'rekey':
        handshakes = [row for epoch in case['peerEpochs'] for row in epoch['handshakes']]
        duration = case.get('soakSeconds', 130)
        count = duration // 10 + 1 if 'soakSeconds' in case else 131
        expected_udp = list(range(count))
        interval = 180 if duration == 7200 else 14
        if 'soakSeconds' in case:
            expected_udp = [value for number in range(count) for value in ([number, count - 1 + number // interval] if number and number % interval == 0 and number < count - 1 else [number])]
        if len(handshakes) < 2 or handshakes[-1]['Seconds'] - handshakes[0]['Seconds'] < 115 or any(row['PID'] != epoch['pid'] or row['Received'] == 0 for epoch in case['peerEpochs'] for row in epoch['handshakes']) or ([row['count'] for row in events(case, 'udp')] != expected_udp) or (events(case, 'rekey-complete')[0]['elapsedNs'] < duration * 1000000000):
            raise ValueError('Real production-timer authenticated rekey missing')
        if 'soakSeconds' in case:
            successful = ('udp', 'dial', 'transfer', 'loss-reorder', 'resources', 'baseline-resources', 'closed-resources', 'rekey-complete')
            if any(row['result'] != 0 for phase in successful for row in events(case, phase)):
                raise ValueError('Mixed workload operation or protected recovery failed')
            expected = list(range(0, count, 6))
            expected_tcp = [value for number in range(count) for value in ([number] if number % 6 == 0 else []) + ([count - 1 + number // interval] if number and number % interval == 0 and number < count - 1 else [])]
            if any([row['count'] for row in events(case, phase)] != expected for phase in ('loss-reorder', 'resources')) or any([row['count'] for row in events(case, phase)] != expected_tcp for phase in ('dial', 'transfer')) or case['controlReceipts'] != ['UDP_CONTROL operation=loss sent=6 dropped=1 duplicated=1 reordered=1'] * len(expected):
                raise ValueError('Mixed soak workload or independent loss/reorder receipts missing')
            restarts = (duration // 10 - 1) // interval
            epochs = case['peerEpochs']
            if len(epochs) != restarts + 1 or len(events(case, 'opened')) != restarts + 1 or len(events(case, 'outage-error')) != restarts or any(row['result'] == 0 for row in events(case, 'outage-error')):
                raise ValueError('Missing same-process outage/restart recovery')
            opens, closes = events(case, 'opened'), events(case, 'closed')
            if [r['generation'] for r in opens] != list(range(1, restarts + 2)) or [r['generation'] for r in closes] != list(range(1, restarts + 2)):
                raise ValueError('Missing unique ordered soak generation lifetimes')
            if closes[-1]['result'] != 0 or closes[-1]['terminalError'] != 0 or closes[-1]['state'] != 3:
                raise ValueError('Final healthy generation did not close successfully')
            for phase in ('udp', 'dial', 'transfer', 'resources', 'loss-reorder'):
                for row in events(case, phase):
                    number = row['count']
                    generation = (number - count + (2 if phase == 'udp' else 1)) if number >= count else 1 + max(0, (number - 1) // interval)
                    if row['generation'] != generation or not opens[generation-1]['observedWall'] <= row['observedWall'] <= closes[generation-1]['observedWall']:
                        raise ValueError('Mixed phase not bound to its generation lifetime')
            if any(len(epoch['handshakes']) < 2 or epoch['handshakes'][-1]['Seconds'] - epoch['handshakes'][0]['Seconds'] < 115 for epoch in epochs):
                raise ValueError('Missing independent production rekey in a sustained peer epoch')
            initial = events(case, 'baseline-resources')
            returned = events(case, 'closed-resources')
            if len(initial) != 1 or len(returned) != restarts + 1 or initial[0]['liveCppAllocations'] != 0:
                raise ValueError('Missing same-process quiescent lifecycle baselines')
            for row in returned:
                if row['liveCppAllocations'] != 0 or row['threads'] != initial[0]['threads'] or row['handles'] != initial[0]['handles'] or row['liveHeapBytes'] + row['mappedHeapBytes'] > initial[0]['liveHeapBytes'] + initial[0]['mappedHeapBytes'] + 262144:
                    raise ValueError('Soak generation resources failed to return to process baseline')
            if [r['generation'] for r in returned] != list(range(1, restarts + 2)) or any(not closes[i]['observedWall'] <= row['observedWall'] <= (opens[i+1]['observedWall'] if i < restarts else case['exitedWall']) for i, row in enumerate(returned)):
                raise ValueError('Quiescent resources not bound to each closed generation')
            for index in range(restarts):
                outage, restart = events(case, 'outage-ready')[index], events(case, 'restart-ready')[index]
                recovered = next(row for row in events(case, 'udp') if row['count'] == count + index)
                if outage['generation'] != index + 1 or restart['generation'] != index + 1 or recovered['generation'] != index + 2:
                    raise ValueError('Outage and protected recovery crossed generation identities')
                if not outage['observedWall'] <= epochs[index]['stoppedWall'] <= events(case, 'outage-error')[index]['observedWall'] <= restart['observedWall'] <= epochs[index+1]['startedWall'] <= recovered['observedWall']:
                    raise ValueError('Peer restart not correlated with active transfer and recovery')
            samples = events(case, 'resources')
            if len(samples) < 3:
                raise ValueError('Insufficient repeated quiescent resource checkpoints')
            if any(type(row.get('liveCppAllocations')) is not int or row['liveCppAllocations'] < 0 for row in samples):
                raise ValueError('Missing live allocation counts')
            warm = samples[1:]
            baseline = warm[0]
            if any(row['result'] or row.get('liveCppAllocations') != baseline.get('liveCppAllocations') or row['threads'] != baseline['threads'] or row['handles'] != baseline['handles'] or row['liveHeapBytes'] + row['mappedHeapBytes'] > baseline['liveHeapBytes'] + baseline['mappedHeapBytes'] + 262144 for row in warm):
                raise ValueError('Post-warmup live resources exceed soak bounds')
            if duration >= 7200 and len(handshakes) < 10:
                raise ValueError('Insufficient independent rekey epochs over two-hour soak')

def peer_sends(case):
    result = []
    for epoch in case['peerEpochs']:
        receipts, drains = (epoch['sends'], epoch['drains'])
        if epoch['identity'] != {'pid': epoch['pid'], 'uid': 1000, 'caps': 0}:
            raise ValueError('Independent peer ordinary process identity missing')
        if epoch['exit'] != 0 or len(drains) not in (1, 2):
            raise ValueError('Missing independent peer shutdown drain')
        final = drains[-1]
        if len(drains) == 2 and (drains[0]['PID'] != epoch['pid'] or not 1024 <= drains[0]['SourcePort'] <= 65535 or any((drains[0][field] != 0 for field in ('SentFrames', 'FailedSends', 'InFlight')))):
            raise ValueError('Nonempty peer bootstrap lifetime')
        if final['PID'] != epoch['pid'] or final['SourcePort'] != case['peerPort'] or final['SentFrames'] != len(receipts) or final['FailedSends'] or final['InFlight']:
            raise ValueError('Incomplete peer send drain')
        for index, row in enumerate(receipts):
            address, port = endpoint(row['Destination'])
            begun, completed = (row['StartedNs'] / 1000000000.0, row['CompletedNs'] / 1000000000.0)
            if row['Sequence'] != index + 1 or row['PID'] != epoch['pid'] or row['SourcePort'] != case['peerPort'] or (address != case['clientAddress']) or (not 0 < port <= 65535) or (not epoch['startedWall'] <= begun <= completed <= epoch['stoppedWall']):
                raise ValueError('Unexpected independent peer send identity/tuple/time')
            result.append({'sha256': row['SHA256'], 'bytes': row['Bytes'], 'timestamp': begun, 'stop': epoch['stoppedWall'], 'port': port})
    if [row['atWall'] for row in case['actions'] if row['kind'] == 'peer-start'] != [epoch['startedWall'] for epoch in case['peerEpochs']] or [row['atWall'] for row in case['actions'] if row['kind'] == 'peer-stop'] != [epoch['stoppedWall'] for epoch in case['peerEpochs']]:
        raise ValueError('Peer lifecycle actions do not match observed process epochs')
    return result

def validate_power(report):
    """Correlate private barriers and QMP on one host monotonic clock."""
    nonce = report.get('powerNonce', '')
    barriers = report.get('powerBarriers', [])
    power = report.get('powerEvents', [])
    suspended = [row for row in power if row.get('event') == 'SUSPEND']
    resumed = [row for row in power if row.get('event') == 'WAKEUP']
    if not re.fullmatch('[0-9a-f]{32}', nonce) or len(barriers) != 2 or [r.get('phase') for r in barriers] != ['pre', 'post'] or any(r.get('nonce') != nonce for r in barriers):
        raise ValueError('Missing/out-of-order private power barriers or nonce')
    if len(suspended) != 1 or len(resumed) != 1 or report.get('powerWakeupSucceeded') is not True or power.index(suspended[0]) >= power.index(resumed[0]):
        raise ValueError('Missing independent QMP suspend/wakeup coverage')
    pre, post = barriers
    begin, end = suspended[0]['atMonotonic'], resumed[0]['atMonotonic']
    times = [begin, end] + [r.get(k) for r in barriers for k in ('receivedAtMonotonic', 'acknowledgedAtMonotonic')]
    if any(type(n) not in (int, float) or not math.isfinite(n) or n <= 0 for n in times):
        raise ValueError('Invalid host monotonic power timestamps')
    if not (pre['receivedAtMonotonic'] <= pre['acknowledgedAtMonotonic'] <= begin < end <= post['acknowledgedAtMonotonic']
            and begin + 1 <= post['receivedAtMonotonic'] <= post['acknowledgedAtMonotonic']
            and 1 <= end - begin <= 10 and begin - pre['acknowledgedAtMonotonic'] <= 5
            and post['acknowledgedAtMonotonic'] - end <= 5
            and post['acknowledgedAtMonotonic'] - pre['acknowledgedAtMonotonic'] <= 15):
        raise ValueError('QMP events outside nonce-bound host power barriers')
    guest = [case['power'] for case in report['cases'] if case['scenario'] == 'suspend-resume']
    health = [[row for row in report['observerHealth'] if row['phase'] == phase] for phase in ('before-suspend', 'after-suspend')]
    if len(guest) != 1 or guest[0].get('nonce') != nonce or any(guest[0].get(k) is not True for k in ('preAcknowledged', 'postAcknowledged', 'returned')) or any(len(rows) != 1 for rows in health):
        raise ValueError('Guest power transition not bound to private barriers')
    before, after = health[0][0], health[1][0]
    if before['ns'] >= after['ns'] or any(row.get('powerNonce') != nonce or row['pids'] != report['observerPids'] or row['statuses'] != {'capture': None, 'resolverTracer': None} for row in (before, after)):
        raise ValueError('Missing nonce-bound healthy observer power boundaries')

def validate(report, expected_soak_seconds=None):
    if expected_soak_seconds is not None and report.get('soakSeconds', 0) != expected_soak_seconds:
        raise ValueError('Guest report does not match requested transition/soak duration')
    matrix = [('rekey', 6, 4, False)] if report.get('soakSeconds') else MATRIX
    if any((report.get(key) != value for key, value in {'executed': len(matrix), 'passed': len(matrix), 'failed': 0, 'skipped': 0}.items())):
        raise ValueError('Transition report counts incomplete')
    if report.get('classificationErrors'):
        raise ValueError('Unaccounted transition packets')
    if report['observerExits'] != {'capture': 0, 'resolverTracer': 0} or report['tracerDiagnosticBytes'] != {'client': 0, 'resolver': 0} or report['captureDrops'] or (report['captureCount'] != len(report['packetRows'])) or (not report['rawEvidenceDiscarded']) or (report['before'] != report['after']) or report['osDNSQueries']:
        raise ValueError('Incomplete transition observers/configuration')
    if 'hostBefore' in report:
        if report['hostBefore'] != report['hostAfter'] or report['hostBefore']['uid'] == 0 or report['hostBefore']['effectiveCapabilities']:
            raise ValueError('Host configuration/privileges changed')
        if not report.get('soakSeconds'):
            validate_power(report)
    resolver = report['resolverTrace']
    roots = {r['pid'] for r in resolver['execs'] if r['path'] == '/usr/sbin/nscd'}
    reachable = set(roots)
    for _ in resolver['forks']:
        reachable |= {child for parent, child in resolver['forks'] if parent in reachable}
    if len(roots) != 1 or not resolver['events'] or any((r['family'] in (4, 6) or r['pid'] not in reachable or resolver['exits'].get(str(r['pid'])) not in (0, -15) for r in resolver['events'])):
        raise ValueError('Delegated resolver observation incomplete or used')
    cases = report['cases']
    if [(c['scenario'], c['innerFamily'], c['outerFamily'], c['outerLab']) for c in cases] != matrix:
        raise ValueError('Incomplete transition matrix')
    if report.get('soakSeconds') and (cases[0].get('soakSeconds') != report['soakSeconds'] or not 130 <= report['soakSeconds'] <= 7200 or report['soakSeconds'] % 10):
        raise ValueError('Invalid soak duration identity')
    adapters = {item['name']: item['index'] for item in report['interfaces']}
    if set(adapters) != {'lo', 'egress0'} or len(set(adapters.values())) != 2 or any((type(value) is not int or value <= 0 for value in adapters.values())):
        raise ValueError('Missing authorized adapters')
    if len({case['markerHashes']['0'] for case in cases}) != len(cases) or any((len(set(case['markerHashes'].values())) != len(case['markerHashes']) for case in cases)):
        raise ValueError('Transition request identity reused')
    pids = report['observerPids']
    health = report['observerHealth']
    if set(pids) != {'capture', 'resolverTracer'} or len(set(pids.values())) != 2 or any((type(value) is not int or value <= 0 for value in pids.values())) or (not health) or (health[0]['phase'] != 'ready') or (health[-1]['phase'] != 'stop') or any((r['pids'] != pids or r['statuses'] != {'capture': None, 'resolverTracer': None} for r in health)):
        raise ValueError('Observer blind interval or identity missing')
    if not report.get('soakSeconds'):
        suspended_case = next((case for case in cases if case['scenario'] == 'suspend-resume'))
        before_suspend = [row for row in health if row['phase'] == 'before-suspend']
        after_suspend = [row for row in health if row['phase'] == 'after-suspend']
        if len(before_suspend) != 1 or len(after_suspend) != 1 or (not suspended_case['startedNs'] < before_suspend[0]['ns'] < after_suspend[0]['ns'] < suspended_case['exitedNs']):
            raise ValueError('Missing same-observer suspend/resume boundaries')
    if [r['id'] for r in report['packetRows']] != list(range(report['captureCount'])):
        raise ValueError('Missing packet identity')
    remaining, peer, receives, allowed, ports = ({}, {}, {}, {}, {})
    for index, case in enumerate(cases):
        peer_address = ('192.0.2.2' if case['outerFamily'] == 4 else 'fd42::2') if case['outerLab'] else '127.0.0.1'
        client_address = ('192.0.2.1' if case['outerFamily'] == 4 else 'fd42::1') if case['outerLab'] else '127.0.0.1'
        if case['peerPort'] != 24000 + index or case['peerAddress'] != peer_address or case['clientAddress'] != client_address or (case['interface'] != adapters['egress0' if case['outerLab'] else 'lo']):
            raise ValueError('Unexpected configured transition tuple/adapter')
        if not case.get('configurationRestored') or case.get('configurationAfter') != report['before']:
            raise ValueError('Missing per-case clean topology boundary')
        begin = [r for r in health if r['phase'] == 'before-' + str(index)]
        end = [r for r in health if r['phase'] == 'after-' + str(index)]
        maximum_seconds = case['soakSeconds'] + 60 if case.get('soakSeconds') else 150 if case['scenario'] == 'rekey' else 25
        if len(begin) != 1 or len(end) != 1 or (not health[0]['ns'] <= begin[0]['ns'] < case['startedNs'] < case['exitedNs'] <= end[0]['ns'] < health[-1]['ns']) or (case['exitedWall'] - case['startedWall'] > maximum_seconds):
            raise ValueError('Unbounded transition or missing observation interval')
        allowed[index], remaining[index] = validate_client(case)
        validate_inner(case)
        peer[index] = peer_sends(case)
        ports[index] = {}
        receives[index] = Counter((frame['sha256'] for row in case['trace']['events'] if row['op'] in RECEIVE and row.get('result', 0) > 0 for frame in row['frames']))
    if any((row['interface'] not in adapters.values() for row in report['packetRows'])):
        raise ValueError('Unaccounted capture adapter')
    udp = [row for row in report['packetRows'] if row['transport'] == 17]
    for row in udp:
        if row['markerHits'] or not frame_shape(row['frame']) or row['frame']['sha256'] != row['payloadSHA256'] or (row['frame']['bytes'] != row['payloadBytes']):
            raise ValueError('Clear canary or unexpected outer framing')
        matches = [(index, case) for index, case in enumerate(cases) if row['destination'] == case['peerPort'] and row['addresses'] == [case['clientAddress'], case['peerAddress']]]
        if not matches:
            continue
        if len(matches) != 1:
            raise ValueError('Ambiguous client packet')
        index, case = matches[0]
        if row['family'] != case['outerFamily'] or row['interface'] != case['interface']:
            raise ValueError('Unexpected client outer family/adapter')
        item = next((item for item in remaining[index] if item['frame']['sha256'] == row['payloadSHA256'] and item['timestamp'] <= row['timestamp'] <= allowed[index][item['socketId']]['closed']), None)
        if item is None:
            raise ValueError('Unattributed client packet or traffic after teardown')
        source = ports[index].setdefault(item['socketId'], row['source'])
        if source != row['source']:
            raise ValueError('Outer socket changed source tuple')
        remaining[index].remove(item)
    for row in udp:
        matches = [(index, case) for index, case in enumerate(cases) if row['source'] == case['peerPort'] and row['addresses'] == [case['peerAddress'], case['clientAddress']]]
        if not matches:
            if not any((row['destination'] == case['peerPort'] and row['addresses'] == [case['clientAddress'], case['peerAddress']] for case in cases)):
                raise ValueError('Unexplained transition UDP tuple')
            continue
        if len(matches) != 1:
            raise ValueError('Ambiguous peer packet')
        index, case = matches[0]
        if row['family'] != case['outerFamily'] or row['interface'] != case['interface'] or row['destination'] not in ports[index].values():
            raise ValueError('Unexpected peer return tuple/family/adapter')
        item = next((item for item in peer[index] if item['sha256'] == row['payloadSHA256'] and item['bytes'] == row['payloadBytes'] and (item['port'] == row['destination']) and (item['timestamp'] <= row['timestamp'] <= item['stop'])), None)
        if item is None:
            raise ValueError('Inbound frame lacks one successful causal peer send')
        peer[index].remove(item)
        receives[index][row['payloadSHA256']] -= 1
    if any(remaining.values()) or any(peer.values()) or any((any((number > 0 for number in values.values())) for values in receives.values())):
        raise ValueError('Missing client/peer datagram observation')
    used = set()
    for row in report['packetRows']:
        if row['transport'] == 17:
            continue
        if row['kind'] in ('lab-ARP', 'kernel-MLDv2-membership', 'lab-IPv6-neighbor-discovery'):
            continue
        quote = row.get('quote', {})
        if row['kind'] not in ('offport-ICMP', 'offport-ICMPv6') or row['addresses'] != list(reversed(quote.get('addresses', []))):
            raise ValueError('Unexplained transition non-UDP packet')
        triggers = [packet for packet in udp if packet['family'] == quote.get('family') and packet['addresses'] == quote.get('addresses') and (packet['source'] == quote.get('source')) and (packet['destination'] == quote.get('destination')) and (packet['payloadSHA256'] == quote.get('payloadSHA256')) and (packet['timestamp'] <= row['timestamp']) and (packet['interface'] == row['interface'])]
        if len(triggers) != 1 or triggers[0]['id'] in used:
            raise ValueError('Missing unique ICMP quotation correlation')
        packet = triggers[0]
        explained = False
        for index, case in enumerate(cases):
            if packet['source'] == case['peerPort'] and packet['addresses'] == [case['peerAddress'], case['clientAddress']]:
                explained = any((port == packet['destination'] and next((item['timestamp'] for item in case['trace']['closes'] if item['socketId'] == socket)) <= packet['timestamp'] for socket, port in ports[index].items()))
            if packet['destination'] == case['peerPort'] and packet['addresses'] == [case['clientAddress'], case['peerAddress']]:
                stops = [item['atWall'] for item in case['actions'] if item['kind'] == 'peer-stop']
                starts = [item['atWall'] for item in case['actions'] if item['kind'] == 'peer-start']
                explained = bool(stops and starts and (stops[0] <= packet['timestamp'] <= starts[-1]))
            if explained:
                break
        if not explained:
            raise ValueError('Unexplained ICMP lifecycle/fault')
        used.add(packet['id'])
    for case in cases:
        if case['scenario'] != 'rekey':
            continue
        selected = [row for row in udp if case['peerPort'] in (row['source'], row['destination'])]
        first = {row['frame']['sha256'] for row in selected if row['frame']['type'] == 1}
        second = {row['frame']['sha256'] for row in selected if row['frame']['type'] == 2}
        advertised = {row['frame'].get('senderIndex') for row in selected if row['source'] == case['peerPort'] and row['frame']['type'] in (1, 2)}
        used_indices = {row['frame'].get('receiverIndex') for row in selected if row['destination'] == case['peerPort'] and row['frame']['type'] == 4}
        if len(first) < 2 or len(second) < 2 or len(used_indices) < 2 or (None in used_indices) or (not used_indices <= advertised):
            raise ValueError('Missing actual WireGuard epoch transition in captured frames')

def mutations(report):
    if report.get('soakSeconds'):
        return soak_mutations(report)

    def first_case(r):
        return next((c for c in r['cases'] if c['scenario'] == 'restart'))

    def sending_case(r):
        return next((c for c in r['cases'] if c['scenario'] == 'saturation'))

    def outbound(r):
        case = sending_case(r)
        return next((item for item in case['trace']['events'] if item['op'] in SEND and item.get('result', 0) > 0))

    def extra_inbound(r, zero):
        case = sending_case(r)
        duplicate = copy.deepcopy(next((item for item in r['packetRows'] if item['transport'] == 17 and item['source'] == case['peerPort'])))
        duplicate['id'] = len(r['packetRows'])
        if zero:
            duplicate['timestamp'] = 0
        r['packetRows'].append(duplicate)
        r['captureCount'] += 1

    def remove_send(r):
        case = sending_case(r)
        epoch = next((e for e in case['peerEpochs'] if e['sends']))
        epoch['sends'].pop(0)
        for number, item in enumerate(epoch['sends']):
            item['Sequence'] = number + 1
        epoch['drains'][-1]['SentFrames'] = len(epoch['sends'])

    def packet_after_socket_close(r):
        case = first_case(r)
        closed = next((row for row in case['trace']['closes'] if row['family'] == case['outerFamily']))
        observed = next((row for row in case['phases'] if row['phase'] == 'closed' and row['generation'] == 1))
        send = next((row for row in case['trace']['events'] if row['op'] in SEND and row['socketId'] == closed['socketId'] and (row.get('result', 0) > 0)))
        packet = next((row for row in r['packetRows'] if row['transport'] == 17 and row['destination'] == case['peerPort'] and (row['payloadSHA256'] == send['frames'][0]['sha256'])))
        packet['timestamp'] = (closed['timestamp'] + observed['observedWall']) / 2

    def extra_connect(r):
        case = sending_case(r)
        case['trace']['events'].append(copy.deepcopy(next((item for item in case['trace']['events'] if item['op'] == 'connect'))))
        case['attributedOperations'] = operations(case['trace']['events'])
    checks = {'packetAfterSocketCloseBeforeStdout': packet_after_socket_close, 'duplicateInboundTimeZero': lambda r: extra_inbound(r, True), 'duplicateInboundInWindow': lambda r: extra_inbound(r, False), 'missingIndividualPeerSend': remove_send, 'repeatedConnect': extra_connect, 'failedOffEndpointSend': lambda r: outbound(r).update(explicitDestinations=[{'family': 4, 'address': '203.0.113.8', 'port': 9}], result=-1), 'failedPlaintextSend': lambda r: outbound(r).update(frames=[], payloads=['f' * 64], result=-1), 'nonOverlappingCancel': lambda r: next((item for item in next((c for c in r['cases'] if c['scenario'] == 'cancel-close'))['phases'] if item['phase'] == 'cancel-intervals')).update(cancelBeginNs=999999999999999), 'reusedCaseNonce': lambda r: r['cases'][1]['markerHashes'].update({'0': r['cases'][0]['markerHashes']['0']}), 'missingObserverIdentity': lambda r: r.update(observerPids={}), 'missingAdapters': lambda r: r.update(interfaces=[]), 'captureDrop': lambda r: r.update(captureDrops=1), 'observerFailed': lambda r: r['observerExits'].update(resolverTracer=1), 'missingResolverCoverage': lambda r: r['resolverTrace'].update(events=[]), 'missingTeardown': lambda r: first_case(r).update(phases=[item for item in first_case(r)['phases'] if item['phase'] != 'closed']), 'missingRekeyAuthentication': lambda r: r['cases'][-1]['peerEpochs'][0].update(handshakes=[]), 'missingSuspendObserverBoundary': lambda r: r.update(observerHealth=[row for row in r['observerHealth'] if row['phase'] != 'after-suspend']), 'missingGuestSuspend': lambda r: next((c for c in r['cases'] if c['scenario'] == 'suspend-resume'))['power'].update(returned=False), 'missingInterfaceFault': lambda r: next((c for c in r['cases'] if c['scenario'] == 'ipv6-failure')).update(actions=[]), 'perCaseRouteChange': lambda r: r['cases'][0]['configurationAfter'].update(routes4='changed'), 'routeChange': lambda r: r['after'].update(routes4='changed')}
    if 'hostBefore' in report:
        checks['missingQMPWakeup'] = lambda r: r.update(powerEvents=[])
        checks['reversedQMPTiming'] = lambda r: next((row for row in r['powerEvents'] if row['event'] == 'SUSPEND')).update(atMonotonic=next((row for row in r['powerEvents'] if row['event'] == 'WAKEUP'))['atMonotonic'] + 1)
        checks['unrelatedQMPWindow'] = lambda r: next((row for row in r['powerEvents'] if row['event'] == 'SUSPEND')).update(atMonotonic=r['powerBarriers'][0]['acknowledgedAtMonotonic'] - 10)
        checks['shortQMPInterval'] = lambda r: next((row for row in r['powerEvents'] if row['event'] == 'WAKEUP')).update(atMonotonic=next((row for row in r['powerEvents'] if row['event'] == 'SUSPEND'))['atMonotonic'] + 0.001)
        checks['wrongPowerNonce'] = lambda r: r.update(powerNonce='0' * 32 if r['powerNonce'] != '0' * 32 else '1' * 32)
        checks['missingPreBarrier'] = lambda r: r['powerBarriers'].pop(0)
        checks['postBeforeWakeup'] = lambda r: r['powerBarriers'][1].update(acknowledgedAtMonotonic=r['powerBarriers'][0]['acknowledgedAtMonotonic'])
        checks['unhealthyPowerBoundary'] = lambda r: next(row for row in r['observerHealth'] if row['phase'] == 'after-suspend')['statuses'].update(capture=1)
        checks['unacknowledgedGuestPower'] = lambda r: next(c for c in r['cases'] if c['scenario'] == 'suspend-resume')['power'].update(preAcknowledged=False)
    rejected = []
    for label, operation in checks.items():
        changed = copy.deepcopy(report)
        operation(changed)
        try:
            validate(changed)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError('Invalid transition evidence accepted: ' + label)
    return rejected

def soak_mutations(report):
    def resources(r):
        return events(r['cases'][0], 'resources')[-1]
    def failed_phase(r, phase, receipts=None):
        events(r['cases'][0], phase)[-1]['result'] = 12
        if receipts:
            r['cases'][0][receipts].pop()
    def erase_second_fault(r):
        case = r['cases'][0]
        faults = [row for row in case['trace']['events'] if row.get('error') == 'ECONNREFUSED']
        fault = faults[1] if len(faults) > 1 else faults[0]
        fault['error'] = 'EAGAIN'
    checks = {
        'failedLastUDPWithReceiptRemoved': lambda r: failed_phase(r, 'udp', 'udpReceipts'),
        'failedLastTransferWithReceiptRemoved': lambda r: failed_phase(r, 'transfer', 'tcpReceipts'),
        'failedLastDial': lambda r: failed_phase(r, 'dial'),
        'invalidLossReceipt': lambda r: r['cases'][0]['controlReceipts'].__setitem__(-1, 'invalid'),
        'failedHealthyFinalClose': lambda r: events(r['cases'][0], 'closed')[-1].update(result=12, terminalError=12),
        'wrongMixedGeneration': lambda r: events(r['cases'][0], 'transfer')[-1].update(generation=999),
        'wrongRequestedDuration': lambda r: r.update(soakSeconds=0),
        'missingRekeyAuthentication': lambda r: r['cases'][0]['peerEpochs'][0].update(handshakes=[]),
        'heapGrowth': lambda r: resources(r).update(liveHeapBytes=2**40),
        'orphanThread': lambda r: resources(r).update(threads=10000),
        'leakedHandle': lambda r: resources(r).update(handles=10000),
        'missingSlowReadIntegrity': lambda r: r['cases'][0].update(phases=[p for p in r['cases'][0]['phases'] if p['phase'] != 'transfer']),
        'missingLossReceipt': lambda r: r['cases'][0]['controlReceipts'].pop(),
        'captureDrop': lambda r: r.update(captureDrops=1),
        'missingPeerSend': lambda r: r['cases'][0]['peerEpochs'][0]['sends'].pop(),
        'missingRecovery': lambda r: r['cases'][0].update(peerEpochs=[]),
    }
    if any(row.get('error') == 'ECONNREFUSED' for row in report['cases'][0]['trace']['events']):
        checks['unrelatedGenerationFault'] = erase_second_fault
        checks['wrongFaultWindow'] = lambda r: next(row for row in r['cases'][0]['trace']['events'] if row.get('error') == 'ECONNREFUSED').update(timestamp=0)
    if events(report['cases'][0], 'outage-ready'):
        checks['wrongRecoveryGeneration'] = lambda r: next(row for row in events(r['cases'][0], 'udp') if row['count'] >= r['soakSeconds'] // 10 + 1).update(generation=1)
    rejected = []
    for label, operation in checks.items():
        changed = copy.deepcopy(report); operation(changed)
        try:
            validate(changed, expected_soak_seconds=report['soakSeconds'])
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError('Invalid soak evidence accepted: ' + label)
    return rejected
