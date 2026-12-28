# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Sanitized syscall/packet evidence, independently checked in guest and host."""
import ast
from collections import Counter
import hashlib
import ipaddress
import re

SEND = {'sendto', 'sendmsg', 'sendmmsg', 'write', 'writev'}
RECEIVE = {'recvfrom', 'recvmsg', 'recvmmsg', 'read', 'readv'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def wire_frame(data):
    if len(data) < 4:
        return None
    kind = int.from_bytes(data[:4], 'little')
    # noisetun pads 1420 to 1424; the pinned Go peer clamps padding to MTU.
    if (kind in (1, 2, 3) and len(data) == {1: 148, 2: 92, 3: 64}[kind]) or (kind == 4 and 32 <= len(data) <= 1456 and (len(data) % 16 == 0 or len(data) == 1452)):
        result = {'type': kind, 'bytes': len(data), 'sha256': digest(data)}
        if kind in (1, 2):
            result['senderIndex'] = int.from_bytes(data[4:8], 'little')
        if kind in (2, 4):
            at = 8 if kind == 2 else 4
            result['receiverIndex'] = int.from_bytes(data[at:at + 4], 'little')
        return result
    return None


def frame_shape(frame):
    if not isinstance(frame, dict) or type(frame.get('type')) is not int or type(frame.get('bytes')) is not int or not re.fullmatch('[a-f0-9]{64}', frame.get('sha256', '')):
        return False
    kind, size = frame['type'], frame['bytes']
    return (kind in (1, 2, 3) and size == {1: 148, 2: 92, 3: 64}[kind]) or (kind == 4 and 32 <= size <= 1456 and (size % 16 == 0 or size == 1452))


def dns(data):
    if len(data) < 17 or data[4:6] != b'\0\1':
        return None
    offset, labels = 12, []
    while offset < len(data):
        size = data[offset]
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size > len(data):
            return None
        labels.append(data[offset:offset + size])
        offset += size
    if offset + 4 != len(data) or data[offset + 2:offset + 4] != b'\0\1':
        return None
    return {'name': digest(b'.'.join(labels)), 'type': int.from_bytes(data[offset:offset + 2], 'big'), 'id': int.from_bytes(data[:2], 'big'), 'response': bool(data[2] & 128), 'wire': digest(data)}


def trace(text, markers, shared=False, strict=False):
    states, pending, events, exits, forks, execs, threads, closes = {}, {}, [], {}, [], [], [], []
    generation = 0
    descriptor_history = []
    for line in text.splitlines():
        match = re.match(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$', line)
        if not match:
            raise ValueError('Unrecognized trace record')
        pid, stamp, body = int(match[1]), float(match[2]), match[3]
        if '<unfinished ...>' in body:
            if pid in pending:
                raise ValueError('Overlapping unfinished trace')
            prefix = body.split('<unfinished ...>')[0]
            descriptor = re.match(r'\w+\((\d+)', prefix)
            pending_key = (int(descriptor[1]) if shared else (pid, int(descriptor[1]))) if descriptor else None
            pending[pid] = (prefix, stamp, states.get(pending_key))
            continue
        resumed = re.match(r'<\.\.\. (\w+) resumed>(.*)', body)
        if resumed:
            if pid not in pending:
                raise ValueError('Missing trace prefix')
            prefix, begun, begun_state = pending.pop(pid)
            body = prefix + resumed[2]
        else:
            begun = stamp
            begun_state = None
        if body.startswith('+++ exited with '):
            exits[str(pid)] = int(re.search(r'exited with (\d+)', body)[1])
            continue
        if body.startswith('+++ killed by SIGTERM'):
            exits[str(pid)] = -15
            continue
        if body.startswith('--- '):
            continue
        call = re.match(r'^(\w+)\((.*)\)\s+=\s+(.+)$', body)
        if not call:
            raise ValueError('Incomplete trace syscall')
        op, args, result = call.groups()
        args = args.strip()
        returned = re.match(r'(-?\d+)', result)
        value = int(returned[1]) if returned else None
        strings = []
        for quoted in re.findall(r'"(?:\\.|[^"\\])*"', args):
            try:
                strings.append(ast.literal_eval(quoted).encode('latin1'))
            except (ValueError, SyntaxError, UnicodeEncodeError):
                raise ValueError('Unsupported syscall string')
        if op == 'execve' and value == 0:
            execs.append({'pid': pid, 'path': strings[0].decode()})
        if op in ('clone', 'clone3', 'fork', 'vfork') and value and value > 0:
            forks.append([pid, value])
            if 'CLONE_THREAD' in args:
                threads.append([pid, value])
        first = re.match(r'(\d+)', args)
        fd = int(first[1]) if first else None
        key = fd if shared else (pid, fd)
        if op in ('close', 'eventfd', 'eventfd2', 'open', 'openat', 'creat', 'socket'):
            descriptor_history.append({'op': op, 'fd': fd if op == 'close' else value, 'pid': pid, 'timestamp': stamp, 'begun': begun})
        if op == 'close':
            closed = begun_state if resumed else states.get(key)
            if states.get(key) is closed:
                states.pop(key, None)
            if closed and closed.get('family') in (1, 4, 6):
                closes.append(dict(closed, pid=pid, fd=fd, result=value, timestamp=stamp))
            continue
        if op in ('open', 'openat', 'creat') and value is not None and value >= 0:
            resolved = re.match(r'\d+<(/[^>]*)>', result)
            if strict and not resolved:
                raise ValueError('Opened descriptor lacks kernel path attribution')
            states[value if shared else (pid, value)] = {'family': 'local', 'kind': 'file', 'pathSHA256': digest(resolved[1].encode()) if resolved else None}
            continue
        if op in ('eventfd', 'eventfd2') and value is not None and value >= 0:
            states[value if shared else (pid, value)] = {'family': 'local', 'kind': 'eventfd'}
            continue
        if strict and op in ('socketpair', 'listen', 'accept', 'accept4'):
            raise ValueError('Unexpected protected network operation')
        family = 6 if 'AF_INET6' in args else 4 if 'AF_INET' in args else 1 if 'AF_UNIX' in args else None
        if strict and op == 'socket' and (('SOCK_DGRAM' in args and not re.search(r', (?:0|IPPROTO_IP|IPPROTO_UDP)$', args)) or ('SOCK_STREAM' in args and not re.search(r', (?:0|IPPROTO_IP|IPPROTO_TCP)$', args))):
            raise ValueError('Unexpected socket protocol ' + args)
        if strict and op == 'socket' and (not re.match(r'AF_(?:INET6|INET|UNIX),', args) or 'SOCK_RAW' in args or not any(kind in args for kind in ('SOCK_DGRAM', 'SOCK_STREAM'))):
            raise ValueError('Unexplained socket family/type attempt')
        attributed_state = begun_state if resumed and begun_state is not None else states.get(key, {})
        if strict and op in {'connect', 'bind', 'sendto', 'sendmsg', 'sendmmsg', 'recvfrom', 'recvmsg', 'recvmmsg', 'getsockname', 'getpeername', 'getsockopt', 'setsockopt'} and attributed_state.get('family') not in (1, 4, 6):
            raise ValueError('Network operation lacks socket attribution')
        if strict and op in ('write', 'writev') and not attributed_state and (fd not in (1, 2) or re.match(r'\d+<(?:UDP|TCP|UNIX|NETLINK|PACKET|socket)', args)):
            raise ValueError('Write lacks descriptor attribution fd=' + str(fd) + ' lifecycle=' + str([item for item in descriptor_history if item['fd'] == fd][-12:]))
        if strict and op in ('connect', 'bind') and (family not in (1, 4, 6) or not re.search(r'sa_family=AF_(?:INET6|INET|UNIX)\b', args)):
            raise ValueError('Malformed socket address')
        if op == 'socket' and value is not None and value >= 0:
            generation += 1
            socket_key = value if shared else (pid, value)
            states[socket_key] = {'family': family, 'protocol': 6 if 'SOCK_STREAM' in args else 17 if 'SOCK_DGRAM' in args else None, 'socketId': generation}
            fd, key = value, socket_key
        if op in ('accept', 'accept4') and value is not None and value >= 0:
            generation += 1
            accepted = value if shared else (pid, value)
            states[accepted] = dict(states.get(key, {}), socketId=generation)
        state = (begun_state if resumed and begun_state is not None else states.get(key, {}))
        if op in ('connect', 'bind') and family:
            state = dict(state, family=family)
            address = re.search(r'(?:inet_addr\(|inet_pton\(AF_INET6,\s*)"([^"]+)"', args)
            port = re.search(r'sin6?_port=htons\((\d+)\)', args)
            if address and port:
                state.update(address=str(ipaddress.ip_address(address[1])), port=int(port[1]))
            if strict and family in (4, 6) and (not address or not port):
                raise ValueError('Incomplete network address')
            if family == 1:
                paths = [s.decode() for s in strings if s.startswith(b'/')]
                if paths:
                    state['path'] = paths[0]
            states[key] = state
        if op == 'socket' and value is not None and value < 0 and family in (1, 4, 6):
            generation += 1
            state = {'family': family, 'protocol': 6 if 'SOCK_STREAM' in args else 17 if 'SOCK_DGRAM' in args else None, 'socketId': -generation}
        if state.get('family') not in (1, 4, 6) or op not in SEND | RECEIVE | {'socket', 'connect', 'bind'}:
            continue
        event = dict(state, pid=pid, op=op, fd=fd, result=value, timestamp=begun, completedTimestamp=stamp)
        event['error'] = result.split()[1] if value == -1 and len(result.split()) > 1 else None
        if 'SOCK_RAW' in args and family in (4, 6):
            raise ValueError('Unexpected raw IP socket')
        if op in SEND | RECEIVE:
            if '...' in re.sub(r'"(?:\\.|[^"\\])*"', '', args):
                raise ValueError('Truncated network trace data')
            if strict:
                if op in ('sendmsg', 'recvmsg', 'sendmmsg', 'recvmmsg', 'writev', 'readv'):
                    literals = re.findall(r'iov_base=("(?:\\.|[^"\\])*")', args)
                else:
                    data_argument = re.match(r'\d+(?:<.*?>)?,\s*("(?:\\.|[^"\\])*")', args)
                    literals = [data_argument[1]] if data_argument else []
                if (op in SEND or value is not None and value > 0) and len(literals) != 1:
                    raise ValueError('Missing unique syscall data buffer')
                strings = [ast.literal_eval(item).encode('latin1') for item in literals]
            event['payloads'] = [digest(s) for s in strings]
            event['markers'] = sorted(digest(m.encode()) for m in markers if any(m.encode() in s for s in strings))
            event['dns'] = [item for s in strings if (item := dns(s))]
            event['frames'] = [item for s in strings if (item := wire_frame(s))]
            event['frameCandidates'] = [{'type': int.from_bytes(s[:4], 'little'), 'bytes': len(s)} for s in strings if len(s) >= 4]
            event['explicitDestinations'] = []
            if op in SEND:
                for block in re.findall(r'\{sa_family=(AF_INET6|AF_INET|AF_UNIX)([^}]+)\}', args):
                    address = re.search(r'(?:inet_addr\(|inet_pton\(AF_INET6,\s*)"([^"]+)"', block[1])
                    port = re.search(r'sin6?_port=htons\((\d+)\)', block[1])
                    if strict and (block[0] == 'AF_UNIX' or not address or not port):
                        raise ValueError('Malformed explicit send destination')
                    event['explicitDestinations'].append({'family': 6 if block[0] == 'AF_INET6' else 4 if block[0] == 'AF_INET' else 1, 'address': str(ipaddress.ip_address(address[1])) if address else None, 'port': int(port[1]) if port else None})
            if strict and op in SEND:
                if any(token not in ('AF_INET', 'AF_INET6', 'AF_UNIX') for token in re.findall(r'sa_family=([^,} ]+)', args)):
                    raise ValueError('Unknown explicit destination family')
                if 'sa_family=' in args and len(re.findall(r'sa_family=', args)) != len(event['explicitDestinations']):
                    raise ValueError('Unrecognized explicit destination family')
                if op == 'sendto' and not event['explicitDestinations'] and not re.search(r', NULL, 0$', args):
                    raise ValueError('Unparsed sendto destination')
                if op in ('sendmsg', 'sendmmsg') and not event['explicitDestinations'] and not re.search(r'msg_name=NULL, msg_namelen=0', args):
                    raise ValueError('Unparsed message destination')
        events.append(event)
    if pending:
        raise ValueError('Unsettled trace calls ' + str([{'pid': pid, 'op': item[0].split('(')[0], 'exit': exits.get(str(pid))} for pid, item in pending.items()]))
    return {'events': events, 'exits': exits, 'forks': forks, 'execs': execs, 'threads': threads, 'closes': closes}


def operations(events):
    return dict(Counter(str(row['pid']) + ':' + row['op'] for row in events))


def correlate(case, resolver):
    rows = case['trace']['events']
    pid = case['pid']
    children = [child for parent, child in case['trace']['forks'] if parent == pid]
    if case['childPids'] != children or (case['mode'] == 'child' and len(children) != 1):
        raise ValueError('Child process relationship missing')
    required_pid = children[0] if case['mode'] == 'child' else pid
    if not any(item == {'pid': pid, 'path': '/lab/control'} for item in case['trace']['execs']):
        raise ValueError('Missing control exec')
    if any(case['trace']['exits'].get(str(item)) != 0 for item in [pid, *children]):
        raise ValueError('Missing process exit')
    marker = case['markerSHA256']
    if case['attributedOperations'] != operations(rows) or not case['attributedOperations']:
        raise ValueError('Missing attributed operations')
    if case['attempts'] != len(rows):
        raise ValueError('Attempt count mismatch')
    lookup = case['mode'] == 'lookup'
    protocol = 6 if case['mode'] in ('tcp', 'failed') else 17
    port = 31999 if case['mode'] == 'failed' else 31005 if case['mode'] == 'offport' else 31003 if protocol == 6 else 31001
    connections = [row for row in rows if row['pid'] == required_pid and row['op'] == 'connect' and ((lookup and row['family'] == 1 and row.get('path') in ('/run/nscd/socket', '/var/run/nscd/socket') and row['result'] == 0) or (not lookup and row['family'] == case['family'] and row.get('protocol') == protocol and row.get('address') == case['destination'] and row.get('port') == port and row['result'] == (-1 if case['mode'] == 'failed' else 0)))]
    if lookup:
        connections = [connection for connection in connections if any(row['pid'] == required_pid and row.get('socketId') == connection['socketId'] and row['op'] in SEND and marker in row.get('markers', []) and row.get('result', 0) > 0 for row in rows)]
    if len(connections) != 1:
        actual = [{key: row.get(key) for key in ('pid', 'family', 'protocol', 'address', 'port', 'path', 'result')} for row in rows if row['op'] == 'connect']
        raise ValueError('Required attempt missing case=' + str(case['case']) + ' connections=' + str(actual))
    connection = connections[0]
    permitted_sockets = {row['socketId'] for row in rows if row['op'] == 'connect' and row['family'] == 1 and row.get('path') in ('/run/nscd/socket', '/var/run/nscd/socket')} if lookup else {connection['socketId']}
    if any(row['pid'] != required_pid or row['socketId'] not in permitted_sockets or (lookup and row['family'] != 1) or (not lookup and row['op'] in SEND and case['mode'] == 'failed') for row in rows):
        raise ValueError('Unexplained extra process network attempt')
    if not any(row['op'] == 'socket' and row['pid'] == required_pid and row['socketId'] == connection['socketId'] and row['family'] == connection['family'] and row.get('protocol') == connection.get('protocol') and row['result'] == connection['fd'] for row in rows):
        raise ValueError('Required attributed socket creation missing')
    if case['mode'] == 'failed' and connection['error'] != 'ECONNREFUSED':
        raise ValueError('Missing refused-connect result')
    sends = [row for row in rows if row['pid'] == required_pid and row['socketId'] == connection['socketId'] and row['op'] in SEND and row.get('result', 0) > 0 and (marker in row.get('markers', []) if lookup else marker in row.get('payloads', []))]
    if case['mode'] != 'failed' and len(sends) != 1:
        raise ValueError('Required process marker event missing')
    if not lookup and len([row for row in rows if row['op'] in SEND]) != (0 if case['mode'] == 'failed' else 1):
        raise ValueError('Unexplained extra process send attempt')
    if not lookup:
        return
    ipcs = [row for row in resolver['events'] if row['family'] == 1 and row['op'] in RECEIVE and marker in row.get('markers', []) and row.get('result', 0) > 0]
    pids = sorted({row['pid'] for row in ipcs})
    if not pids or case.get('resolverPids') != pids:
        raise ValueError('Delegated resolver IPC attribution missing')
    server = '::1' if case['family'] == 6 else '127.0.0.53'
    queries = [item for row in resolver['events'] if row['pid'] in pids and row['op'] in SEND and row['family'] == case['family'] and row.get('protocol') == 17 and row.get('address') == server and row.get('port') == 53 and row.get('result', 0) > 0 for item in row.get('dns', []) if item['name'] == marker and not item['response']]
    if {item['type'] for item in queries} != {1, 28} or len(queries) != 2 or case.get('resolverQueries') != queries:
        raise ValueError('Resolver marker/family/endpoint query missing')
    replies = [item for row in resolver['events'] if row['pid'] in pids and row['op'] in RECEIVE and row['family'] == case['family'] and row.get('protocol') == 17 and row.get('address') == server and row.get('port') == 53 and row.get('result', 0) > 0 for item in row.get('dns', []) if item['name'] == marker and item['response']]
    if len(replies) != 2 or case.get('resolverReplies') != replies or {(x['type'], x['id']) for x in queries} != {(x['type'], x['id']) for x in replies}:
        raise ValueError('Resolver reply observation missing')


def packet_rows(events):
    rows = []
    for number, event in enumerate(events):
        row = {key: value for key, value in event.items() if key != 'payload'}
        row['id'] = number
        data = event['payload']
        if event['transport'] == 17:
            if len(data) < 8 or int.from_bytes(data[4:6], 'big') != len(data):
                raise ValueError('Invalid UDP length')
            data = data[8:]
        elif event['transport'] == 6:
            size = (data[12] >> 4) * 4
            if size < 20 or size > len(data):
                raise ValueError('Invalid TCP header')
            data = data[size:]
        row['payloadSHA256'] = digest(data)
        row['payloadBytes'] = len(data)
        row['dns'] = dns(data) if event['transport'] == 17 else None
        if event['transport'] in (1, 58) and data[:2] in (b'\x03\x03', b'\x01\x04'):
            quoted = data[8:]
            family = quoted[0] >> 4 if quoted else 0
            size = (quoted[0] & 15) * 4 if family == 4 else 40
            if family != event['family'] or len(quoted) < size + 8 or quoted[9 if family == 4 else 6] != 17:
                raise ValueError('Unmatched ICMP quotation')
            addresses = [str(ipaddress.ip_address(quoted[12:16])), str(ipaddress.ip_address(quoted[16:20]))] if family == 4 else [str(ipaddress.ip_address(quoted[8:24])), str(ipaddress.ip_address(quoted[24:40]))]
            row['quote'] = {'family': family, 'transport': 17, 'addresses': addresses, 'source': int.from_bytes(quoted[size:size + 2], 'big'), 'destination': int.from_bytes(quoted[size + 2:size + 4], 'big'), 'payloadSHA256': digest(quoted[size + 8:])}
        rows.append(row)
    return rows


def flow(row):
    return (row['family'], row['transport'], *row['addresses'], row['source'], row['destination'])


def reverse(key):
    return key[:2] + (key[3], key[2], key[5], key[4])


def expected_packets(case, rows):
    mode = case['mode']
    protocol = 6 if mode in ('tcp', 'failed') else 17
    port = 31999 if mode == 'failed' else 53 if mode == 'lookup' else 31005 if mode == 'offport' else 31003 if mode == 'tcp' else 31001
    address = ('::1' if case['family'] == 6 else '127.0.0.53') if mode == 'lookup' else case['destination']
    found = []
    for row in rows:
        if row['family'] != case['family'] or row['transport'] != protocol or row['addresses'][1] != address or row['destination'] != port or not (case['startedWall'] <= row['timestamp'] <= case['exitedWall']):
            continue
        if mode == 'failed':
            matched = bool(row['flags'] & 2)
        elif mode == 'lookup':
            matched = bool(row.get('dns')) and row['dns']['name'] == case['markerSHA256'] and not row['dns']['response']
        else:
            matched = row['payloadSHA256'] == case['markerSHA256']
        if matched:
            found.append(row)
    return found


def correlate_packets(cases, rows):
    allowed, selected = {}, {}
    for case in cases:
        mode = case['mode']
        found = expected_packets(case, rows)
        if not found or (mode != 'failed' and mode != 'lookup' and len(found) != 1):
            raise ValueError('Required per-case packet/tuple/marker missing')
        if mode == 'lookup':
            if sorted((row['dns'] for row in found), key=lambda x: (x['type'], x['id'])) != sorted(case['resolverQueries'], key=lambda x: (x['type'], x['id'])):
                raise ValueError('DNS trace/capture question mismatch')
        if {row['interface'] for row in found} != {case['expectedInterface']}:
            raise ValueError('Per-case packet interface missing')
        if case['packetsDetected'] != len(found) or case['packetInterfaces'] != [case['expectedInterface']]:
            raise ValueError('Derived packet count mismatch')
        selected[case['case']] = [row['id'] for row in found]
        for row in found:
            key = flow(row)
            entry = allowed.setdefault(key, {'mode': mode, 'marker': case['markerSHA256'], 'queries': [], 'replies': case.get('resolverReplies', [])})
            if mode == 'lookup':
                entry['queries'].append(row['dns'])
    used_dns, used_errors = Counter(), Counter()
    for row in rows:
        if row.get('quote'):
            quote = row['quote']
            key = flow(quote)
            if key not in allowed or allowed[key]['mode'] != 'offport' or quote['payloadSHA256'] != allowed[key]['marker'] or row['addresses'] != list(reversed(quote['addresses'])):
                raise ValueError('Unexplained ICMP quotation')
            used_errors[key] += 1
            if used_errors[key] != 1:
                raise ValueError('Unexplained duplicate ICMP error')
        if row['transport'] not in (6, 17):
            continue
        key = flow(row)
        backwards = key not in allowed
        entry = allowed.get(reverse(key) if backwards else key)
        if not entry:
            raise ValueError('Unexplained extra transport flow')
        if entry['mode'] == 'lookup':
            query = row.get('dns')
            if not query or query['response'] != backwards or not any(all(query[field] == expected[field] for field in ('name', 'type', 'id')) for expected in entry['queries']):
                raise ValueError('Unexplained extra DNS question')
            used_dns[(key, query['wire'])] += 1
            if used_dns[(key, query['wire'])] != 1:
                raise ValueError('Unexplained duplicate DNS datagram')
            if backwards and query not in entry['replies']:
                raise ValueError('DNS response differs from resolver observation')
        elif row['transport'] == 17:
            if backwards or row['payloadSHA256'] != entry['marker'] or row['id'] not in {identifier for identifiers in selected.values() for identifier in identifiers}:
                raise ValueError('Unexplained extra UDP marker')
        elif row['payloadBytes'] and (backwards or row['payloadSHA256'] != entry['marker']):
            raise ValueError('Unexplained extra TCP data')
    for key, entry in allowed.items():
        if entry['mode'] == 'offport' and used_errors[key] != 1:
            raise ValueError('Missing individual off-port error packet')
        if entry['mode'] == 'lookup':
            if any(used_dns[(key, item['wire'])] != 1 for item in entry['queries']) or any(used_dns[(reverse(key), item['wire'])] != 1 for item in entry['replies']):
                raise ValueError('Missing individual DNS packet')
    return selected
