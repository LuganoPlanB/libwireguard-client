#!/usr/bin/python3.13
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Guest-only fault orchestration; no host configuration or credentials."""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time
from collections import Counter
from evidence import digest, operations, packet_rows, trace, wire_frame, SEND
from guest import Sinks, command, require_live, setup_network, stop_process, until
from protected_guest import remove_owned_tree, snapshot
from packets import account, packets
from transitions import MATRIX, validate, mutations

def marker(identity, number):
    return identity[:24] + format(number, '08x')

def power_exchange(descriptor, phase, nonce):
    deadline = time.monotonic() + 8
    pending = (phase + ' ' + nonce + '\n').encode()
    received = b''
    while pending or b'\n' not in received:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError('Private guest power acknowledgement deadline')
        readable, writable, _ = select.select([] if pending else [descriptor], [descriptor] if pending else [], [], remaining)
        if writable:
            pending = pending[os.write(descriptor, pending):]
        if readable:
            block = os.read(descriptor, 128)
            if not block:
                raise ValueError('Private guest power channel closed')
            received += block
            if len(received) > 128:
                raise ValueError('Overlong private guest power acknowledgement')
    if received != ('ack ' + phase + ' ' + nonce + '\n').encode():
        raise ValueError('Unexpected private guest power acknowledgement')

def main():
    if os.getuid() != 0 or not Path('/offline-egress-guest').is_file() or Path('/proc/1/comm').read_text().strip() != 'init':
        raise ValueError('Offline guest required')
    interfaces, topology, memberships = setup_network()
    soak_seconds = int(Path('/lab/soak-seconds').read_text()) if Path('/lab/soak-seconds').exists() else 0
    matrix = [('rekey', 6, 4, False)] if soak_seconds else MATRIX
    Path('/proc/sys/net/ipv6/conf/egress0/keep_addr_on_down').write_text('1\n')
    for key in ('accept_ra', 'autoconf', 'router_solicitations', 'dad_transmits'):
        Path('/proc/sys/net/ipv6/conf/egress0', key).write_text('0\n')
        command('ip', 'netns', 'exec', 'sink', '/usr/bin/python3.13', '-c', "from pathlib import Path;Path('/proc/sys/net/ipv6/conf/sink0/" + key + "').write_text('0\\n')")
    until(lambda: not any((row.get('tentative') or 'tentative' in row.get('flags', []) for item in json.loads(command('ip', '-j', '-6', 'address', 'show')) for row in item['addr_info'])))
    other = json.loads(command('ip', 'netns', 'exec', 'sink', '/usr/bin/python3.13', '-c', "import sys,json;sys.path.insert(0,'/lab');from guest import topology;print(json.dumps(topology()))"))
    interface = next((item['ifindex'] for item in interfaces if item['ifname'] == 'egress0'))
    memberships |= {(interface, group) for _, group in other['memberships']}
    ipv6 = set(topology['addresses'] + other['addresses']) | {'::'}
    ephemeral = list(map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()))
    if ephemeral[0] <= 24000 + len(MATRIX):
        raise ValueError('Peer and automatic client port ranges overlap')
    if 'mem' not in Path('/sys/power/state').read_text().split():
        raise ValueError('Guest ACPI memory suspend unavailable')
    sleep = Path('/sys/power/mem_sleep')
    if sleep.exists() and 'deep' in sleep.read_text().replace('[', '').replace(']', '').split():
        sleep.write_text('deep\n')
    Path('/run/nscd').mkdir(exist_ok=True)
    root = Path('/run/transitions')
    root.mkdir(mode=457)
    capture = resolver = peer = client_process = None
    local = Sinks(['127.0.0.1', '::1'], dns=True)

    def configuration_details():
        return {'routes6': json.loads(command('ip', '-j', '-6', 'route', 'show', 'table', 'all')), 'adapters': json.loads(command('ip', '-j', 'address', 'show'))}

    def differences(left, right, path=''):
        if isinstance(left, dict) and isinstance(right, dict):
            return [item for key in sorted(set(left) | set(right)) for item in differences(left.get(key), right.get(key), path + '/' + key)]
        if isinstance(left, list) and isinstance(right, list) and (len(left) == len(right)):
            return [item for index, (a, b) in enumerate(zip(left, right)) for item in differences(a, b, path + '/' + str(index))]
        return [] if left == right else [{'field': path, 'before': left, 'after': right}]
    cases = []
    health = []
    scans = []
    diagnostics = 0
    report = None
    before = snapshot()
    before_details = configuration_details()
    try:
        resolver = subprocess.Popen(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '65535', '-e', 'trace=network,process,read,write,writev,close', '-o', '/run/resolver.trace', '/lab/start-nscd'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/resolver-diagnostics', 'wb'))
        until(lambda: require_live({'resolverTracer': resolver}) and Path('/run/nscd/socket').exists())
        capture = subprocess.Popen(['tcpdump', '--immediate-mode', '-B', '16384', '-Z', 'root', '-i', 'any', '-nn', '-U', '-s', '65535', '-w', '/run/transitions.pcap'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/capture-errors', 'wb'))
        observers = {'capture': capture, 'resolverTracer': resolver}
        pids = {key: value.pid for key, value in observers.items()}

        def live(phase):
            health.append({'phase': phase, 'ns': time.monotonic_ns(), 'pids': pids, 'statuses': require_live(observers)})
        until(lambda: require_live(observers) and 'listening on any' in Path('/run/capture-errors').read_text())
        live('ready')
        for index, (scenario, inner, outer, lab) in enumerate(matrix):
            print('EGRESS_PROGRESS=' + json.dumps({'case': index, 'scenario': scenario, 'family': inner}), flush=True)
            private = root / str(index)
            private.mkdir(mode=448)
            os.chown(private, 1000, 1000)
            generated = subprocess.run(['/lab/interop-lab', '-mode', 'generate', '-directory', str(private)], user=1000, group=1000, extra_groups=(), capture_output=True, timeout=8)
            if generated.returncode:
                raise ValueError('Synthetic key generation failed')
            provision = json.loads((private / 'client.json').read_text())
            secrets = list(provision.values()) + list(json.loads((private / 'server.json').read_text()).values())
            identity = os.urandom(16).hex()
            port = 24000 + index
            peer_address = ('192.0.2.2' if outer == 4 else 'fd42::2') if lab else '127.0.0.1'
            client_address = ('192.0.2.1' if outer == 4 else 'fd42::1') if lab else '127.0.0.1'
            case = {'scenario': scenario, 'innerFamily': inner, 'outerFamily': outer, 'outerLab': lab, 'peerAddress': peer_address, 'clientAddress': client_address, 'peerPort': port, 'interface': interface if lab else 1, 'peerEpochs': [], 'actions': [], 'phases': [], 'markerHashes': {}, 'nameHashes': {}, 'tcpHashes': {}, 'dnsReceipts': [], 'udpReceipts': [], 'tcpReceipts': []}
            count = 131 if scenario == 'rekey' else 16 if scenario == 'cancel-close' else 3
            if soak_seconds and scenario == 'rekey':
                interval = 1800 if soak_seconds == 7200 else 140
                count = soak_seconds // 10 + 1 + (soak_seconds - 1) // interval
                case['soakSeconds'] = soak_seconds
            kind = 'nx' if scenario == 'dns-failure' else 'denied' if scenario == 'denied-records' else 'good'
            for number in range(count):
                value = marker(identity, number)
                name = 'egress-' + value + '.' + kind + '.dns.example.test'
                scans.extend([value.encode(), name.encode()])
                case['markerHashes'][str(number)] = digest(value.encode())
                case['nameHashes'][str(number)] = digest(name.encode())
                request = bytearray(((at * 37 + 16) % 256 for at in range(4096)))
                request[:32] = value.encode()
                case['tcpHashes'][str(number)] = digest(request)
            epoch = None

            def start_peer():
                nonlocal peer, epoch
                number = len(case['peerEpochs'])
                ready = private / ('ready-' + str(number) + '.json')
                log = private / ('peer-' + str(number) + '.log')
                endpoint = ('[' + peer_address + ']' if outer == 6 else peer_address) + ':' + str(port)
                args = ['/lab/interop-lab', '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready), '-listen-port', str(port), '-advertise-endpoint', endpoint, '-egress-receipts']
                prefix = ['ip', 'netns', 'exec', 'sink', '/usr/bin/python3.13', '/lab/drop.py'] if lab else ['/usr/bin/python3.13', '/lab/drop.py']
                started = time.time()
                peer = subprocess.Popen(prefix + args, start_new_session=True, stdout=open(log, 'wb'), stderr=subprocess.STDOUT)

                def ready_peer():
                    require_live({'peer': peer, **observers})
                    try:
                        value = json.loads(ready.read_text())
                    except (FileNotFoundError, json.JSONDecodeError):
                        return False
                    if value['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or value['endpoint'] != endpoint:
                        raise ValueError('Independent peer readiness mismatch')
                    return True
                until(ready_peer)
                epoch = {'pid': peer.pid, 'startedWall': started, 'log': log}
                case['actions'].append({'kind': 'peer-start', 'atWall': started})

            def finish_peer():
                nonlocal peer, epoch
                code = stop_process(peer, True)
                stopped = time.time()
                peer = None
                text = epoch.pop('log').read_text()
                if any((secret in text for secret in secrets)) or 'EGRESS_OUTER_FAILURE=' in text or 'EGRESS_HANDSHAKE_FAILURE=' in text:
                    raise ValueError('Independent peer failure or synthetic key leak')
                attestation = [json.loads(line.partition('CLIENT_IDENTITY=')[2]) for line in text.splitlines() if line.startswith('CLIENT_IDENTITY=')]
                if len(attestation) != 1 or attestation[0] != {'pid': epoch['pid'], 'uid': 1000, 'caps': 0}:
                    raise ValueError('Peer process identity missing')
                epoch.update(identity=attestation[0], exit=code, stoppedWall=stopped, sends=[json.loads(line.partition('=')[2]) for line in text.splitlines() if line.startswith('EGRESS_OUTER_SEND=')], drains=[json.loads(line.partition('=')[2]) for line in text.splitlines() if line.startswith('EGRESS_OUTER_DRAIN=')], handshakes=[json.loads(line.partition('=')[2]) for line in text.splitlines() if line.startswith('EGRESS_HANDSHAKE=')])
                case['peerEpochs'].append(epoch)
                case['actions'].append({'kind': 'peer-stop', 'atWall': stopped})
                case['dnsReceipts'].extend([[name, int(kind), service] for name, kind, service in re.findall('EGRESS_DNS name_sha256=([a-f0-9]+) type=(\\d+) service=(\\S+)', text)])
                case.setdefault('controlReceipts', []).extend(re.findall('^UDP_CONTROL operation=loss sent=6 dropped=1 duplicated=1 reordered=1$', text, re.M))
                for label, key in [('UDP_RECEIPT', 'udpReceipts'), ('RECEIPT', 'tcpReceipts')]:
                    case[key].extend(({'service': service, 'bytes': int(size), 'sha256': sha} for service, size, sha in re.findall('^' + label + ' service=(\\S+) bytes=(\\d+) sha256=([a-f0-9]+)$', text, re.M)))
            start_peer()
            args = ['/lab/portable-client', '--transition', scenario, '--family', str(inner), '--request-id', identity]
            if soak_seconds and scenario == 'rekey':
                args += ['--soak-seconds', str(soak_seconds)]
            if lab:
                args += ['--outer-lab', '--outer-family', str(outer)]
            trace_file = private / 'client.trace'
            error_file = private / 'client-errors'
            live('before-' + str(index))
            case['startedNs'] = time.monotonic_ns()
            case['startedWall'] = time.time()
            env = dict(os.environ, WG_INLINE_CRYPTO='1', HTTP_PROXY='http://proxy.invalid:9', HTTPS_PROXY='http://203.0.113.1:9', ALL_PROXY='socks5h://proxy.invalid:9', http_proxy='http://proxy.invalid:9', https_proxy='http://203.0.113.1:9', all_proxy='socks5h://proxy.invalid:9')
            client_process = subprocess.Popen(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '65535', '-e', 'trace=network,process,write,writev,close,eventfd,eventfd2,open,openat,creat', '-o', str(trace_file), '-u', 'labclient', '/usr/bin/python3.13', '/lab/launch.py', *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(error_file, 'wb'), env=env, start_new_session=True, bufsize=0)
            client_process.stdin.write((provision['private_key'] + '\n' + provision['peer_public_key'] + '\n' + str(port) + '\n').encode())
            client_process.stdin.flush()
            deadline = time.monotonic() + (150 if scenario == 'rekey' else 25)
            if soak_seconds and scenario == 'rekey':
                deadline = time.monotonic() + soak_seconds + 60
            identity_seen = False
            while True:
                require_live(observers)
                # The two-hour workload is deliberately sparse; abort before
                # observer RAM can consume the disposable guest's budget.
                if soak_seconds and ((trace_file.exists() and trace_file.stat().st_size > 64 * 1024 * 1024) or Path('/run/transitions.pcap').stat().st_size > 64 * 1024 * 1024):
                    raise ValueError('Bounded soak observer storage exhausted')
                if time.monotonic() > deadline:
                    raise ValueError('Transition client watchdog expired')
                if not select.select([client_process.stdout], [], [], 0.1)[0]:
                    continue
                raw = client_process.stdout.readline()
                if not raw:
                    break
                line = raw.decode().strip()
                if any((secret in line for secret in secrets)):
                    raise ValueError('Synthetic key leaked by client')
                if line.startswith('CLIENT_IDENTITY='):
                    value = json.loads(line.partition('=')[2])
                    case.update(pid=value['pid'], uid=value['uid'], effectiveCapabilities=value['caps'])
                    identity_seen = True
                    continue
                if not line.startswith('TRANSITION='):
                    raise ValueError('Unexpected transition output')
                phase = json.loads(line.partition('=')[2])
                phase['observedWall'] = time.time()
                case['phases'].append(phase)
                action = phase['phase']
                if action == 'resources':
                    live('quiescent-' + str(phase['count']))
                    print('EGRESS_PROGRESS=' + json.dumps({'case': index, 'phase': 'quiescent', 'round': phase['count'], 'pid': case['pid'], 'generation': phase['generation'], 'threads': phase['threads'], 'handles': phase['handles'], 'liveCppAllocations': phase['liveCppAllocations'], 'liveHeapBytes': phase['liveHeapBytes'], 'mappedHeapBytes': phase['mappedHeapBytes']}), flush=True)
                if action == 'outage-ready':
                    until(lambda: 'RECEIPT service=' in epoch['log'].read_text() and require_live(observers))
                    finish_peer()
                elif action == 'restart-ready':
                    start_peer()
                elif action in ('link-down-ready', 'link-up-ready'):
                    up = action == 'link-up-ready'
                    command('ip', 'link', 'set', 'egress0', 'up' if up else 'down')
                    if up:
                        until(lambda: not any((row.get('tentative') or 'tentative' in row.get('flags', []) for item in json.loads(command('ip', '-j', '-6', 'address', 'show')) for row in item['addr_info'])))
                    state = json.loads(command('ip', '-j', 'link', 'show', 'dev', 'egress0'))[0]
                    case['actions'].append({'kind': 'link-up' if up else 'link-down', 'atWall': time.time(), 'interface': 'egress0', 'up': 'UP' in state['flags']})
                elif action == 'suspend-ready':
                    nonce = Path('/lab/power-nonce').read_text().strip()
                    if not re.fullmatch('[0-9a-f]{32}', nonce):
                        raise ValueError('Invalid per-run guest power nonce')
                    descriptor = os.open('/dev/ttyS1', os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                    attributes = command('/usr/bin/busybox', 'stty', '-F', '/dev/ttyS1', '-g').strip()
                    try:
                        command('/usr/bin/busybox', 'stty', '-F', '/dev/ttyS1', 'raw', '-echo')
                        case['power'] = {'requested': 'mem', 'nonce': nonce, 'startedWall': time.time(), 'returned': False}
                        live('before-suspend')
                        health[-1]['powerNonce'] = nonce
                        power_exchange(descriptor, 'pre', nonce)
                        case['power'].update(preAcknowledged=True, boottimeBefore=time.clock_gettime(time.CLOCK_BOOTTIME))
                        require_live(observers)
                        Path('/sys/power/state').write_text('mem\n')
                        case['power'].update(boottimeAfter=time.clock_gettime(time.CLOCK_BOOTTIME), returned=True)
                        power_exchange(descriptor, 'post', nonce)
                        case['power'].update(postAcknowledged=True, completedWall=time.time())
                        live('after-suspend')
                        health[-1]['powerNonce'] = nonce
                    finally:
                        command('/usr/bin/busybox', 'stty', '-F', '/dev/ttyS1', attributes)
                        os.close(descriptor)
                if action == 'finish-ready':
                    client_process.stdin.write(b'finish\n')
                    client_process.stdin.close()
                if action in ('outage-ready', 'restart-ready', 'link-down-ready', 'link-up-ready', 'suspend-ready'):
                    live('action-' + str(index) + '-' + action)
                    client_process.stdin.write(b'continue\n')
                    client_process.stdin.flush()
            try:
                code = client_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                raise ValueError('Transition client exit deadline') from None
            case['exitedNs'] = time.monotonic_ns()
            case['exitedWall'] = time.time()
            case['clientExit'] = code
            client_process = None
            live('after-' + str(index))
            diagnostics += error_file.stat().st_size
            if not identity_seen or code or error_file.stat().st_size:
                observed = trace(trace_file.read_text(), [], shared=True, strict=True)
                attempts = [{key: row.get(key) for key in ('op', 'family', 'address', 'port', 'result', 'error')} for row in observed['events']]
                routes = json.loads(command('ip', '-j', '-6', 'route', 'show', 'table', 'all'))
                addresses = [{'interface': item['ifname'], 'addresses': [row['local'] for row in item['addr_info']]} for item in json.loads(command('ip', '-j', '-6', 'address', 'show'))]
                raise ValueError('Transition client failed scenario=' + scenario + ' family=' + str(inner) + ' phases=' + str([(r['phase'], r['result'], r['count']) for r in case['phases']]) + ' attempts=' + str(attempts) + ' guestIPv6=' + str(addresses) + ' guestRoutes6=' + str(routes))
            case['trace'] = trace(trace_file.read_text(), [], shared=True, strict=True)
            case['attributedOperations'] = operations(case['trace']['events'])
            finish_peer()
            clean = snapshot()
            if clean != before:
                raise ValueError('Guest topology not restored after ' + scenario + ' differences=' + str(differences(before_details, configuration_details())))
            case['configurationRestored'] = True
            case['configurationAfter'] = clean
            cases.append(case)
            remove_owned_tree(private)
        expected = Counter((frame['sha256'] for case in cases for row in case['trace']['events'] if row['op'] in SEND and row.get('result', 0) > 0 for frame in row['frames']))
        expected.update((item['SHA256'] for case in cases for epoch in case['peerEpochs'] for item in epoch['sends']))

        def drained():
            require_live(observers)
            try:
                observed = Counter((digest(item['payload'][8:]) for item in packets(Path('/run/transitions.pcap').read_bytes()) if item['transport'] == 17))
            except ValueError:
                return False
            return not any((observed[key] < value for key, value in expected.items()))
        until(drained)
        live('stop')
        capture_exit = stop_process(capture, True)
        capture = None
        resolver_exit = stop_process(resolver, True)
        resolver = None
        resolver_diagnostics = Path('/run/resolver-diagnostics').stat().st_size
        resolver_events = trace(Path('/run/resolver.trace').read_text(), [], shared=True)
        captured = packets(Path('/run/transitions.pcap').read_bytes())
        rows = packet_rows(captured)
        classification_errors = []
        for row, event in zip(rows, captured):
            if event['transport'] == 17:
                body = event['payload'][8:]
                row.update(frame=wire_frame(body), markerHits=sorted((digest(value) for value in scans if value in body)), kind='observed-UDP')
            elif event['transport'] == 6:
                raise ValueError('Unexpected host TCP packet')
            else:
                try:
                    counts = account([event], memberships, ipv6, set())
                    row['kind'] = next(iter(counts))
                except ValueError as error:
                    row['kind'] = 'UNACCOUNTED'
                    classification_errors.append({'packet': row['id'], 'error': str(error)})
        errors = Path('/run/capture-errors').read_text()
        if re.findall('(\\d+) packets captured', errors) != [str(len(rows))] or re.findall('(\\d+) packets dropped by kernel', errors) != ['0']:
            raise ValueError('Capture count/drop mismatch')
        report = {'version': 1, 'gate': 'egress-failure-transitions', 'executed': len(cases), 'passed': len(cases), 'failed': 0, 'skipped': 0, 'cases': cases, 'before': before, 'after': snapshot(), 'observerHealth': health, 'observerPids': pids, 'observerExits': {'capture': capture_exit, 'resolverTracer': resolver_exit}, 'tracerDiagnosticBytes': {'client': diagnostics, 'resolver': resolver_diagnostics}, 'resolverTrace': resolver_events, 'osDNSQueries': len(local.dns), 'captureCount': len(rows), 'captureDrops': 0, 'packetRows': rows, 'rawEvidenceDiscarded': True, 'classificationErrors': classification_errors, 'ephemeralPortRange': ephemeral, 'interfaces': [{'name': item['ifname'], 'index': item['ifindex']} for item in interfaces]}
        for path in Path('/run').glob('*.trace'):
            path.unlink()
        for file in ('transitions.pcap', 'capture-errors', 'resolver-diagnostics', 'nscd-service-errors'):
            Path('/run', file).unlink(missing_ok=True)
        if classification_errors:
            raise ValueError('Unaccounted packets: ' + str(classification_errors))
        if soak_seconds:
            report['soakSeconds'] = soak_seconds
        validate(report)
        report['rejectedMutations'] = mutations(report)
        print('EGRESS_REPORT=' + json.dumps(report, separators=(',', ':')), flush=True)
    except Exception as error:
        if report is not None:
            report.update(validation='FAILED', passed=0, failed=1)
            print('EGRESS_CANDIDATE=' + json.dumps(report, separators=(',', ':')), flush=True)
        print('EGRESS_STAGE_FAILURE=' + str(error), flush=True)
        raise
    finally:
        failures = []
        for process in (client_process, peer, capture, resolver):
            if process:
                try:
                    stop_process(process)
                except Exception as error:
                    failures.append(str(error))
        try:
            local.close()
            remove_owned_tree(root)
        except Exception as error:
            failures.append(str(error))
        if failures:
            raise ValueError('Guest cleanup failures=' + str(len(failures)))
if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('EGRESS_FAILURE=' + str(error), flush=True)
        raise SystemExit(1)
