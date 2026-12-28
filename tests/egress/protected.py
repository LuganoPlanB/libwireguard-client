# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fail-closed protected-application evidence validation; no host networking."""
import copy
from collections import Counter
from evidence import SEND, RECEIVE, operations, frame_shape


def validate_case(case):
    observed = case['trace']
    rows = observed['events']
    root = case['pid']
    threads = {root}
    for _ in observed['threads']:
        threads |= {child for parent, child in observed['threads'] if parent in threads}
    if observed['forks'] != observed['threads'] or any(item['pid'] != root or item['path'] not in ('/usr/bin/python3.13', '/lab/' + case['binary']) for item in observed['execs']) or not any(item['path'] == '/lab/' + case['binary'] for item in observed['execs']):
        raise ValueError('Unexpected process or executable')
    if case['uid'] != 1000 or case['effectiveCapabilities'] != 0 or any(observed['exits'].get(str(pid)) != 0 for pid in threads):
        raise ValueError('Client privilege or exit evidence missing')
    if not rows or case['attributedOperations'] != operations(rows) or any(row['pid'] not in threads for row in rows):
        raise ValueError('Missing process attribution')
    connects = [row for row in rows if row['op'] == 'connect']
    pinned = [row for row in connects if row['family'] == 4 and row.get('protocol') == 17 and row.get('address') == '127.0.0.1' and row.get('port') == case['peerPort'] and row['result'] == 0]
    direct = [row for row in connects if row['family'] == 4 and row.get('protocol') == 17 and row.get('address') == '127.0.0.1' and row.get('port') == 31001 and row['result'] == 0]
    if len(pinned) != 1 or len(direct) != (1 if case['mode'] == 'coexist' else 0) or len(connects) != len(pinned) + len(direct):
        raise ValueError('Unexpected host connection attempt')
    sockets = [row for row in rows if row['op'] == 'socket']
    allowed = {row['socketId']: row for row in pinned + direct}
    if len(sockets) != len(allowed) or {row['socketId'] for row in sockets} != set(allowed) or any(row['result'] != row['fd'] or row['result'] < 0 for row in sockets):
        raise ValueError('Unexpected socket attempt')
    direct_hashes, sent, received = [], [], []
    for row in rows:
        if row['family'] != 4 or row.get('protocol') != 17 or row['socketId'] not in allowed:
            raise ValueError('Forbidden host socket, resolver or family attempt')
        destination = allowed[row['socketId']]
        if row['op'] == 'bind':
            if row.get('address') != '0.0.0.0' or row.get('port') != 0 or row['result'] != 0:
                raise ValueError('Unexpected bind attempt')
        if row['op'] in SEND | RECEIVE:
            if row.get('address') != destination['address'] or row.get('port') != destination['port']:
                raise ValueError('Changed connected endpoint')
            for explicit in row.get('explicitDestinations', []):
                if explicit != {'family': 4, 'address': destination['address'], 'port': destination['port']}:
                    raise ValueError('Existing socket attempted another destination')
            if destination['port'] == 31001:
                if row['op'] not in SEND or row.get('result', 0) <= 0 or len(row.get('payloads', [])) != 1:
                    raise ValueError('Unexpected coexistence socket operation')
                direct_hashes.extend(row['payloads'])
            elif row['op'] in SEND or row.get('result', 0) > 0:
                frames = row.get('frames', [])
                if len(frames) != 1 or not frame_shape(frames[0]) or (row['result'] > 0 and frames[0]['bytes'] != row['result']) or len(row.get('payloads', [])) != 1 or frames[0]['sha256'] not in row.get('payloads', []):
                    raise ValueError('Unexpected framing case=' + str(case['mode']) + str(case['family']) + ' op=' + row['op'] + ' result=' + str(row['result']) + ' candidates=' + str(row.get('frameCandidates')))
                if row['op'] in SEND and row['result'] > 0:
                    sent.append(frames[0]['sha256'])
                elif row['op'] in RECEIVE:
                    received.append(frames[0]['sha256'])
    if case['mode'] == 'coexist':
        direct_sends = [item for item in rows if item['op'] in SEND and item.get('port') == 31001]
        if len(direct_sends) != 2 or [item['payloads'][0] for item in direct_sends] != case['directMarkers'] or not (pinned[0]['timestamp'] <= direct_sends[0]['timestamp'] < outer_close(case) < direct_sends[1]['timestamp']):
            raise ValueError('Missing same-socket before/after coexistence lifetime')
    if Counter(direct_hashes) != Counter(case['directMarkers']):
        raise ValueError('Unmatched coexistence send')
    if not sent or case['sentFrames'] != sent:
        raise ValueError('Missing successful pinned sends')
    if not received or case['receivedFrames'] != received:
        raise ValueError('Missing successful pinned receives')
    receipt = case['receipts']
    if receipt['dnsNameSHA256'] != case['nameSHA256'] or receipt['dnsType'] != (1 if case['family'] == 4 else 28) or receipt['dnsService'] != ('10.77.0.1' if case['family'] == 4 else 'fd77::1') or receipt['dnsCount'] != 1:
        raise ValueError('Unique inner DNS receipt missing')
    if case['mode'] in ('application', 'coexist'):
        if receipt['tcpSHA256'] != case['tcpSHA256'] or receipt['tcpBytes'] != 4096 or receipt['tcpService'] != ('198.18.0.9' if case['family'] == 4 else 'fd77::1'):
            raise ValueError('Unique inner TCP receipt missing')
        if case['mode'] == 'application' and (receipt['udpSHA256'] != case['idSHA256'] or receipt['udpBytes'] != 32 or receipt['udpService'] != ('10.77.0.1' if case['family'] == 4 else 'fd77::1')):
            raise ValueError('Unique inner UDP receipt missing')
    elif receipt['tlsNameSHA256'] != case['nameSHA256'] or receipt['tlsRequestSHA256'] != case['tlsRequestSHA256'] or receipt['tlsFamily'] != case['family'] or receipt['verifiedSessions'] != 1 or not receipt['tlsHostValid']:
        raise ValueError('Unique verified TLS receipt missing')
    if case['peerExit'] != 0 or case['clientExit'] != 0:
        raise ValueError('Peer/client failed')
    return sent


def outer_close(case):
    pinned = [row for row in case['trace']['events'] if row['op'] == 'connect' and row.get('port') == case['peerPort']]
    if len(pinned) != 1:
        raise ValueError('Missing pinned socket identity')
    closes = [row for row in case['trace']['closes'] if row['socketId'] == pinned[0]['socketId']]
    if len(closes) != 1 or closes[0]['result'] != 0 or closes[0]['family'] != 4 or closes[0]['protocol'] != 17 or closes[0].get('address') != '127.0.0.1' or closes[0].get('port') != case['peerPort'] or not (case['startedWall'] <= closes[0]['timestamp'] <= case['exitedWall']):
        raise ValueError('Missing successful pinned socket close')
    return closes[0]['timestamp']


def peer_sends(case):
    receipts, drains = case['peerSends'], case['peerDrains']
    if not receipts or len(drains) not in (1, 2):
        raise ValueError('Independent peer sends/shutdown drain missing peer=' + str(case['peerPort']) + ' sends=' + str(len(receipts)) + ' drains=' + str(drains))
    drain = drains[-1]
    if len(drains) == 2:
        bootstrap = drains[0]
        if bootstrap['PID'] != drain['PID'] or not (1024 <= bootstrap['SourcePort'] <= 65535) or bootstrap['SentFrames'] != 0 or bootstrap['FailedSends'] != 0 or bootstrap['InFlight'] != 0:
            raise ValueError('Nonempty or unexplained peer bootstrap lifetime')
    if drain['PID'] <= 0 or drain['SourcePort'] != case['peerPort'] or drain['SentFrames'] != len(receipts) or drain['FailedSends'] != 0 or drain['InFlight'] != 0:
        raise ValueError('Incomplete independent peer send drain')
    sends = []
    for index, row in enumerate(receipts):
        start, end = row['StartedNs'] / 1e9, row['CompletedNs'] / 1e9
        if row['Sequence'] != index + 1 or row['PID'] != drain['PID'] or row['SourcePort'] != case['peerPort'] or row['Destination'] != '127.0.0.1:' + str(case['clientPort']) or row['Bytes'] <= 0 or not (case['peerStartedWall'] <= start <= end <= case['peerStoppedWall']):
            raise ValueError('Unexpected independent peer send identity/tuple/time')
        sends.append({'sha256': row['SHA256'], 'bytes': row['Bytes'], 'timestamp': start})
    return sends


def kernel_responses(report):
    """Account only exact ICMP quotations of late peer UDP after socket close."""
    matched, used = [], set()
    for row in report['packetRows']:
        if row['kind'] != 'offport-ICMP':
            continue
        quote = row.get('quote', {})
        cases = [case for case in report['cases'] if quote.get('source') == case['peerPort'] and quote.get('destination') == case['clientPort']]
        if len(cases) != 1 or row['family'] != 4 or row['transport'] != 1 or row['interface'] != 1 or row['addresses'] != ['127.0.0.1', '127.0.0.1'] or quote.get('family') != 4 or quote.get('transport') != 17 or quote.get('addresses') != row['addresses']:
            raise ValueError('Unattributed kernel ICMP response')
        case = cases[0]
        closed = outer_close(case)
        triggers = [packet for packet in report['packetRows'] if packet['family'] == 4 and packet['transport'] == 17 and packet['interface'] == 1 and packet['addresses'] == quote['addresses'] and packet['source'] == quote['source'] and packet['destination'] == quote['destination'] and packet['payloadSHA256'] == quote['payloadSHA256'] and closed <= packet['timestamp'] <= row['timestamp']]
        if len(triggers) != 1 or triggers[0]['id'] in used or not frame_shape(triggers[0].get('frame')):
            raise ValueError('Missing unique late peer packet/close correlation')
        used.add(triggers[0]['id'])
        matched.append({'icmpPacket': row['id'], 'peerPacket': triggers[0]['id'], 'peerPort': case['peerPort'], 'closedWall': closed})
    return matched


def validate(report):
    if 'hostBefore' in report or 'runDirectory' in report:
        if not report.get('hostBefore') or report['hostBefore'] != report.get('hostAfter') or report['hostBefore']['uid'] == 0 or report['hostBefore']['effectiveCapabilities'] != 0:
            raise ValueError('Host configuration/privileges changed or missing')
    if report['observerExits'] != {'capture': 0, 'resolverTracer': 0} or report['tracerDiagnosticBytes'] != {'client': 0, 'resolver': 0} or report['captureDrops'] != 0 or report['captureCount'] != len(report['packetRows']) or not report['rawEvidenceDiscarded']:
        raise ValueError('Incomplete observer evidence')
    if report['before'] != report['after'] or report['osDNSQueries'] != 0:
        raise ValueError('Host configuration changed or OS DNS used')
    if any(row['family'] in (4, 6) for row in report['resolverTrace']['events']):
        raise ValueError('Delegated OS resolver network event')
    resolver = report['resolverTrace']
    roots = {item['pid'] for item in resolver['execs'] if item['path'] == '/usr/sbin/nscd'}
    reachable = set(roots)
    for _ in resolver['forks']:
        reachable |= {child for parent, child in resolver['forks'] if parent in reachable}
    if len(roots) != 1 or not resolver['events'] or any(row['pid'] not in reachable or resolver['exits'].get(str(row['pid'])) not in (0, -15) for row in resolver['events']):
        raise ValueError('Resolver provenance/exits missing')
    cases = report['cases']
    if [(c['mode'], c['family']) for c in cases] != [('application', 4), ('application', 6), ('tls', 4), ('tls', 6), ('coexist', 6)]:
        raise ValueError('Incomplete protected-use matrix')
    if any(len({case[field] for case in cases}) != len(cases) for field in ('idSHA256', 'nameSHA256', 'peerPort')):
        raise ValueError('Request or peer identity reused')
    if len(report['observerHealth']) != 12:
        raise ValueError('Missing observer interval')
    pids = report['observerPids']
    if set(pids) != {'capture', 'resolverTracer'} or len(set(pids.values())) != 2 or any(type(pid) is not int or pid <= 0 for pid in pids.values()):
        raise ValueError('Missing observer identity')
    for state in report['observerHealth']:
        if state['pids'] != pids or any(value is not None for value in state['statuses'].values()) or set(state['statuses']) != {'capture', 'resolverTracer'}:
            raise ValueError('Observer exited early')
    if {item['name'] for item in report['interfaces']} != {'lo', 'egress0'}:
        raise ValueError('Missing adapters')
    outgoing, incoming, expected_peer, direct_counts = {}, {}, {}, Counter()
    if report['observerHealth'][0]['phase'] != 'ready' or report['observerHealth'][-1]['phase'] != 'stop':
        raise ValueError('Missing observer start/stop')
    if [row['id'] for row in report['packetRows']] != list(range(report['captureCount'])):
        raise ValueError('Missing capture record identity')
    for index, case in enumerate(cases):
        before, after = report['observerHealth'][1 + 2 * index:3 + 2 * index]
        if before['phase'] != 'before-' + str(index) or after['phase'] != 'after-' + str(index) or not (report['observerHealth'][0]['ns'] <= before['ns'] < case['startedNs'] < case['exitedNs'] <= after['ns'] < report['observerHealth'][-1]['ns']):
            raise ValueError('Blind client interval')
        outgoing[case['peerPort']] = Counter(validate_case(case))
        outer_close(case)
        incoming[case['peerPort']] = Counter(case['receivedFrames'])
        expected_peer[case['peerPort']] = peer_sends(case)
    kernel = kernel_responses(report)
    if report['kernelClosedUDPResponses'] != kernel:
        raise ValueError('Missing kernel response accounting')
    kernel_ids = {item['icmpPacket'] for item in kernel}
    for row in report['packetRows']:
        if row['id'] in kernel_ids:
            continue
        if row['transport'] not in (6, 17):
            if row['kind'] not in ('lab-ARP', 'kernel-MLDv2-membership', 'lab-IPv6-neighbor-discovery'):
                raise ValueError('Unexpected non-WireGuard packet')
            continue
        if row['family'] != 4 or row['transport'] != 17 or row['addresses'] != ['127.0.0.1', '127.0.0.1'] or row['interface'] != 1:
            raise ValueError('Unexpected packet destination/family/adapter')
        if row['destination'] == 31001:
            coexist = cases[-1]
            if row['payloadSHA256'] not in coexist['directMarkers']:
                raise ValueError('Unmatched coexistence packet')
            direct_counts[row['payloadSHA256']] += 1
            continue
        if row['markerHits'] or not frame_shape(row['frame']) or row['frame']['bytes'] != row['payloadBytes'] or row['frame']['sha256'] != row['payloadSHA256']:
            raise ValueError('Clear canary, DNS or unexpected framing')
        if row['destination'] in outgoing:
            case = next(case for case in cases if case['peerPort'] == row['destination'])
            if row['source'] != case['clientPort'] or not (case['startedWall'] <= row['timestamp'] <= case['exitedWall']):
                raise ValueError('Unattributed client packet')
            outgoing[row['destination']][row['frame']['sha256']] -= 1
        elif row['source'] in outgoing:
            case = next(case for case in cases if case['peerPort'] == row['source'])
            if row['destination'] != case['clientPort'] or not (case['startedWall'] <= row['timestamp'] <= case['peerStoppedWall']):
                raise ValueError('Unexpected peer return tuple/time')
            candidates = expected_peer[row['source']]
            matched = next((item for item in candidates if item['sha256'] == row['frame']['sha256'] and item['bytes'] == row['payloadBytes'] and item['timestamp'] <= row['timestamp']), None)
            if matched is None:
                raise ValueError('Inbound packet lacks unique causal peer send')
            candidates.remove(matched)
            incoming[row['source']][row['frame']['sha256']] -= 1
        else:
            raise ValueError('Unexplained outer packet')
    if any(any(value != 0 for value in values.values()) for values in outgoing.values()) or any(any(value > 0 for value in values.values()) for values in incoming.values()) or any(expected_peer.values()) or direct_counts != Counter(cases[-1]['directMarkers']):
        raise ValueError('Trace/capture datagram or coexistence count mismatch')


def mutations(report):
    def row(changed):
        return next(row for row in changed['cases'][0]['trace']['events'] if row['op'] in SEND)
    def extra_failed_attempt(changed):
        case = changed['cases'][0]
        case['trace']['events'].append(dict(row(changed), op='connect', address='203.0.113.8', port=9, result=-1))
        case['attributedOperations'] = operations(case['trace']['events'])
    def missing_send_packet(changed):
        peer = changed['cases'][0]['peerPort']
        rows = changed['packetRows']
        rows.remove(next(item for item in rows if item['transport'] == 17 and item['destination'] == peer))
        for number, item in enumerate(rows):
            item['id'] = number
        changed['captureCount'] = len(rows)
    def extra_inbound(changed):
        peer = changed['cases'][0]['peerPort']
        duplicate = copy.deepcopy(next(item for item in changed['packetRows'] if item['transport'] == 17 and item['source'] == peer))
        duplicate.update(id=len(changed['packetRows']), timestamp=0)
        changed['packetRows'].append(duplicate)
        changed['captureCount'] += 1
    def extra_inbound_in_window(changed):
        extra_inbound(changed)
        changed['packetRows'][-1]['timestamp'] = next(item['timestamp'] for item in changed['packetRows'][:-1] if item['transport'] == 17 and item['source'] == changed['cases'][0]['peerPort'])
    def remove_individual_peer_send(changed):
        case = changed['cases'][0]
        case['peerSends'].pop(0)
        for index, item in enumerate(case['peerSends']):
            item['Sequence'] = index + 1
        case['peerDrains'][-1]['SentFrames'] = len(case['peerSends'])
    def nonempty_bootstrap(changed):
        case = changed['cases'][0]
        bootstrap = dict(case['peerDrains'][-1], SourcePort=54321, SentFrames=1)
        case['peerDrains'] = [bootstrap, case['peerDrains'][-1]]
    def repeated_connect(changed):
        case = changed['cases'][0]
        case['trace']['events'].append(copy.deepcopy(next(item for item in case['trace']['events'] if item['op'] == 'connect')))
        case['attributedOperations'] = operations(case['trace']['events'])
    def failed_plaintext(changed):
        row(changed).update(result=-1, frames=[], payloads=['f' * 64])
    def unmatched_kernel_response(changed):
        case = changed['cases'][0]
        changed['packetRows'].append({'id': len(changed['packetRows']), 'kind': 'offport-ICMP', 'family': 4, 'transport': 1, 'interface': 1, 'addresses': ['127.0.0.1', '127.0.0.1'], 'timestamp': case['exitedWall'] + 1, 'quote': {'family': 4, 'transport': 17, 'addresses': ['127.0.0.1', '127.0.0.1'], 'source': case['peerPort'], 'destination': case['clientPort'], 'payloadSHA256': 'f' * 64}})
        changed['captureCount'] += 1
    checks = {
        'extraInboundCapturedFrame': extra_inbound,
        'duplicateInboundDuringClient': extra_inbound_in_window,
        'repeatedSocketConnect': repeated_connect,
        'failedPlaintextSend': failed_plaintext,
        'missingIndividualPeerSend': remove_individual_peer_send,
        'nonemptyPeerBootstrap': nonempty_bootstrap,
        'missingPeerSendObservation': lambda r: r['cases'][0].update(peerSends=[]),
        'missingPeerShutdownDrain': lambda r: r['cases'][0].update(peerDrains=[]),
        'undrainedPeerSend': lambda r: r['cases'][0]['peerDrains'][-1].update(InFlight=1),
        'unmatchedKernelResponse': unmatched_kernel_response,
        'existingSocketOffPeerFailedSend': lambda r: row(r).update(explicitDestinations=[{'family': 4, 'address': '203.0.113.8', 'port': 9}], result=-1),
        'existingSocketOffPortAttempt': lambda r: row(r).update(explicitDestinations=[{'family': 4, 'address': '127.0.0.1', 'port': 53}], result=-1),
        'missingProcessAttribution': lambda r: r['cases'][0].update(attributedOperations={}),
        'missingPeerReceipt': lambda r: r['cases'][0]['receipts'].update(tcpSHA256='f' * 64),
        'wrongTLSReceipt': lambda r: r['cases'][2]['receipts'].update(tlsNameSHA256='f' * 64),
        'OSDNSQuery': lambda r: r.update(osDNSQueries=1),
        'captureDrop': lambda r: r.update(captureDrops=1),
        'missingCapturePacket': missing_send_packet,
        'failedObserver': lambda r: r['observerExits'].update(resolverTracer=1),
        'routeChange': lambda r: r['after'].update(routes='changed'),
        'extraFailedConnectNoPacket': extra_failed_attempt,
        'missingObserverIdentity': lambda r: r.update(observerPids={}),
        'incompleteResolverObservation': lambda r: r['resolverTrace'].update(events=[]),
        'invalidWireGuardType': lambda r: row(r)['frames'][0].update(type=99),
        'missingSocketClose': lambda r: r['cases'][0]['trace'].update(closes=[]),
        'inventedKernelResponse': lambda r: r.update(kernelClosedUDPResponses=[{'icmpPacket': -1}]),
        'clearCanary': lambda r: next(item for item in r['packetRows'] if item.get('frame')).update(markerHits=['f' * 64]),
    }
    if report['kernelClosedUDPResponses']:
        checks['missingICMPQuotation'] = lambda r: next(item for item in r['packetRows'] if item.get('quote')).update(quote={})
        checks['wrongICMPQuotationHash'] = lambda r: next(item for item in r['packetRows'] if item.get('quote'))['quote'].update(payloadSHA256='f' * 64)
        checks['ICMPBeforeSocketClose'] = lambda r: next(item for item in r['packetRows'] if item.get('quote')).update(timestamp=0)
    rejected = []
    for name, operation in checks.items():
        changed = copy.deepcopy(report)
        operation(changed)
        try:
            validate(changed)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError('Invalid protected evidence accepted: ' + name)
    return rejected
