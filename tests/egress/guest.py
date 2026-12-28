#!/usr/bin/python3.13
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Guest-only observer controls. Never run this script on the host."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

from packets import account, packets
from validity import mutations, validate
from evidence import trace as parse_trace, operations, packet_rows, correlate, correlate_packets, expected_packets, SEND, RECEIVE


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=15).stdout.decode()


def until(predicate, seconds=8):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise RuntimeError('Readiness deadline')


class Sinks:
    def __init__(self, addresses, dns=False):
        self.selector = selectors.DefaultSelector()
        self.sockets = []
        self.receipts = []
        self.streams = {}
        self.dns = []
        self.stop = threading.Event()
        for address in addresses:
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            for kind, port in ((socket.SOCK_DGRAM, 31001), (socket.SOCK_STREAM, 31003)):
                sock = socket.socket(family, kind)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, port))
                if kind == socket.SOCK_STREAM:
                    sock.listen(16)
                sock.setblocking(False)
                self.selector.register(sock, selectors.EVENT_READ, 'tcp' if kind == socket.SOCK_STREAM else 'udp')
                self.sockets.append(sock)
        if dns:
            for family, address in ((socket.AF_INET, '127.0.0.53'), (socket.AF_INET6, '::1')):
                sock = socket.socket(family, socket.SOCK_DGRAM)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, 53))
                sock.setblocking(False)
                self.selector.register(sock, selectors.EVENT_READ, 'dns')
                self.sockets.append(sock)
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            for key, _ in self.selector.select(0.05):
                if key.data == 'tcp':
                    connection, _ = key.fileobj.accept()
                    connection.setblocking(False)
                    self.selector.register(connection, selectors.EVENT_READ, 'stream')
                    self.sockets.append(connection)
                    self.streams[connection] = bytearray()
                    continue
                if key.data == 'stream':
                    data = key.fileobj.recv(4096)
                    if not data:
                        self.receipts.append(hashlib.sha256(self.streams.pop(key.fileobj)).hexdigest())
                        self.selector.unregister(key.fileobj)
                        self.sockets.remove(key.fileobj)
                        key.fileobj.close()
                        continue
                    self.streams[key.fileobj].extend(data)
                    continue
                else:
                    data, peer = key.fileobj.recvfrom(4096)
                if key.data == 'dns':
                    # Preserve the question and return NXDOMAIN, with no external resolver.
                    if len(data) < 17:
                        continue
                    self.dns.append(data)
                    response = data[:2] + b'\x81\x83' + data[4:6] + b'\0' * 6 + data[12:]
                    key.fileobj.sendto(response, peer)
                else:
                    self.receipts.append(hashlib.sha256(data).hexdigest())

    def close(self):
        self.stop.set()
        self.thread.join(2)
        if self.thread.is_alive():
            raise RuntimeError('Sink cleanup deadline')
        for sock in self.sockets:
            sock.close()
        self.selector.close()


def sink_process():
    sinks = Sinks(['192.0.2.2', 'fd42::2'])
    Path('/run/sink-topology.json').write_text(json.dumps(topology()))
    Path('/run/sink-ready').write_text('ready')
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    stop.wait(180)
    sinks.close()
    Path('/run/sink-receipts.json').write_text(json.dumps(sinks.receipts))


def topology():
    return {'addresses': [item['local'] for interface in json.loads(command('ip', '-j', '-6', 'address', 'show')) for item in interface['addr_info']],
            'memberships': [[int(line.split()[0]), str(ipaddress.ip_address(bytes.fromhex(line.split()[2])))] for line in Path('/proc/net/igmp6').read_text().splitlines()]}


def require_live(processes):
    statuses = {name: process.poll() for name, process in processes.items()}
    if any(value is not None for value in statuses.values()):
        raise ValueError('Observer exited before requested stop')
    return statuses


def stop_process(process, require_running=False):
    if require_running and process.poll() is not None:
        raise ValueError('Observer ended before requested stop')
    if process.poll() is None:
        # Every long-lived observer owns its own session, including tracees.
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=2)
        raise RuntimeError('Observer cleanup deadline')
    return process.returncode


def setup_network():
    command('ip', 'link', 'set', 'lo', 'up')
    command('ip', 'netns', 'add', 'sink')
    command('ip', 'link', 'add', 'egress0', 'type', 'veth', 'peer', 'name', 'sink0')
    command('ip', 'link', 'set', 'sink0', 'netns', 'sink')
    command('ip', 'address', 'add', '192.0.2.1/24', 'dev', 'egress0')
    command('ip', '-6', 'address', 'add', 'fd42::1/64', 'dev', 'egress0', 'nodad')
    command('ip', 'link', 'set', 'egress0', 'up')
    command('ip', 'netns', 'exec', 'sink', 'ip', 'link', 'set', 'lo', 'up')
    for family, address in (('-4', '192.0.2.2/24'), ('-6', 'fd42::2/64')):
        extra = ['nodad'] if family == '-6' else []
        command('ip', 'netns', 'exec', 'sink', 'ip', family, 'address', 'add', address, 'dev', 'sink0', *extra)
    command('ip', 'netns', 'exec', 'sink', 'ip', 'link', 'set', 'sink0', 'up')
    interfaces = json.loads(command('ip', '-j', 'link', 'show'))
    root_topology = topology()
    memberships = {tuple(pair) for pair in root_topology['memberships']}
    if {x['ifname'] for x in interfaces} != {'lo', 'egress0'}:
        raise RuntimeError('Unaccounted guest interface')
    return interfaces, root_topology, memberships


def main():
    # This file is deliberately incapable of configuring networking on a host.
    if Path('/proc/1/comm').read_text().strip() != 'init' or not Path('/offline-egress-guest').is_file():
        raise RuntimeError('Offline guest sentinel absent')
    if os.getuid() != 0:
        raise RuntimeError('Guest observer requires guest root')
    interfaces, root_topology, memberships = setup_network()
    Path('/run/nscd').mkdir(exist_ok=True)
    cases = []
    controls = []
    capture = resolver = sink = None
    health = []
    diagnostic_bytes = 0
    local = Sinks(['127.0.0.1', '::1'], dns=True)
    try:
        sink = subprocess.Popen(['ip', 'netns', 'exec', 'sink', '/usr/bin/python3.13', '/lab/guest.py', '--sink'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/sink-errors', 'wb'))
        until(lambda: Path('/run/sink-ready').exists())
        sink_topology = json.loads(Path('/run/sink-topology.json').read_text())
        egress_index = next(x['ifindex'] for x in interfaces if x['ifname'] == 'egress0')
        memberships |= {(egress_index, group) for _, group in sink_topology['memberships']}
        ipv6_addresses = set(root_topology['addresses'] + sink_topology['addresses']) | {'::'}
        resolver = subprocess.Popen(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '512', '-e', 'trace=network,process,read,write,writev,close', '-o', '/run/resolver.trace', '/lab/start-nscd'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/resolver-diagnostics', 'wb'))
        until(lambda: require_live({'resolverTracer': resolver, 'sink': sink}) and Path('/run/nscd/socket').exists())
        with open('/run/capture-errors', 'wb') as errors:
            capture = subprocess.Popen(['tcpdump', '--immediate-mode', '-Z', 'root', '-i', 'any', '-nn', '-U', '-s', '0', '-w', '/run/control.pcap'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=errors)
        observers = {'capture': capture, 'resolverTracer': resolver, 'sink': sink}
        observer_pids = {name: process.pid for name, process in observers.items()}
        until(lambda: require_live(observers) and 'listening on any' in Path('/run/capture-errors').read_text())
        ready = time.monotonic_ns()
        health.append({'phase': 'ready', 'ns': ready, 'pids': observer_pids, 'statuses': require_live(observers)})
        # Each intentionally direct executable must be rejected independently.
        for address in ('127.0.0.1', '::1', '192.0.2.2', 'fd42::2'):
            for mode in ('udp', 'tcp', 'failed', 'offport', 'child'):
                controls.append((mode, address))
        controls.append(('lookup', '127.0.0.1'))
        controls.append(('lookup', '::1'))
        run_nonce = os.urandom(8).hex()
        for number, (mode, address) in enumerate(controls):
            marker = f'egress-{run_nonce}-{number:02d}.control.invalid'
            trace = Path(f'/run/client-{number}.trace')
            if mode == 'lookup':
                server = '::1' if ':' in address else '127.0.0.53'
                Path('/etc/resolv.conf').write_text(f'nameserver {server}\noptions timeout:1 attempts:1\n')
            health.append({'phase': f'before-{number}', 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
            started = time.monotonic_ns()
            started_wall = time.time()
            result = subprocess.run(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '512', '-e', 'trace=network,process,read,write,writev,close', '-o', str(trace), '-u', 'labclient', '/lab/control', mode, address, marker], capture_output=True, timeout=12)
            ended = time.monotonic_ns()
            exited_wall = time.time()
            health.append({'phase': f'after-{number}', 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
            diagnostic_bytes += len(result.stderr)
            if result.stderr:
                raise ValueError('Client tracer diagnostic output')
            if result.returncode != 0:
                raise RuntimeError(f'Control {number} exit {result.returncode}')
            identity = re.fullmatch(r'client pid=(\d+) uid=1000 caps=0000000000000000\n', result.stdout.decode())
            if not identity:
                raise RuntimeError('Missing unprivileged client attestation')
            observed = parse_trace(trace.read_text(), [marker])
            child_pids = [child for parent, child in observed['forks'] if parent == int(identity[1])]
            rows = observed['events']
            cases.append({'case': number, 'mode': mode, 'family': 6 if ':' in address else 4,
                          'path': 'adapter' if address in ('192.0.2.2', 'fd42::2') else 'loopback',
                          'destination': address, 'pid': int(identity[1]), 'childPids': child_pids,
                          'uid': 1000, 'effectiveCapabilities': 0, 'attempts': len(rows),
                          'attributedOperations': operations(rows), 'trace': observed,
                          'observerReadyNs': ready, 'startedNs': started, 'exitedNs': ended,
                          'startedWall': started_wall, 'exitedWall': exited_wall,
                          'markerSHA256': hashlib.sha256(marker.encode()).hexdigest(), '_marker': marker})
        # Completion of the final lookup establishes a finite expected DNS count.
        # Wait for those queries AND replies to reach the independent capture.
        labels = b''.join(bytes([len(x)]) + x.encode() for x in cases[-1]['_marker'].split('.')) + b'\0'
        until(lambda: require_live(observers) and any(labels in query for query in local.dns) and Path('/run/control.pcap').read_bytes().count(labels) >= 2 * sum(labels in query for query in local.dns))
        health.append({'phase': 'stop', 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
        capture_exit = stop_process(capture, True)
        capture = None
        stopped = time.monotonic_ns()
        resolver_exit = stop_process(resolver, True)
        resolver = None
        sink_exit = stop_process(sink, True)
        sink = None
        if (capture_exit, resolver_exit, sink_exit) != (0, 0, 0):
            raise ValueError('Unexpected observer cleanup exit')
        diagnostics = Path('/run/resolver-diagnostics').stat().st_size
        if diagnostics:
            raise ValueError('Resolver tracer diagnostic output')
        raw = Path('/run/control.pcap').read_bytes()
        events = packets(raw)
        rows = packet_rows(events)
        errors = Path('/run/capture-errors').read_text()
        drops = re.findall(r'(\d+) packets dropped by kernel', errors)
        captured = re.findall(r'(\d+) packets captured', errors)
        if drops != ['0'] or captured != [str(len(events))]:
            raise ValueError('Lost capture events or decoder count mismatch')
        markers = [case['_marker'] for case in cases]
        delegated = parse_trace(Path('/run/resolver.trace').read_text(), markers, shared=True)
        receipts = local.receipts + json.loads(Path('/run/sink-receipts.json').read_text())
        expected_receipts = []
        expected_dns = []
        for case in cases:
            marker = case.pop('_marker')
            case['observerStoppedNs'] = stopped
            case['expectedInterface'] = egress_index if case['path'] == 'adapter' else next(x['ifindex'] for x in interfaces if x['ifname'] == 'lo')
            if case['mode'] == 'lookup':
                ipcs = [row for row in delegated['events'] if row['family'] == 1 and row['op'] in RECEIVE and case['markerSHA256'] in row.get('markers', []) and row.get('result', 0) > 0]
                case['resolverPids'] = sorted({row['pid'] for row in ipcs})
                server = '::1' if case['family'] == 6 else '127.0.0.53'
                case['resolverQueries'] = [item for row in delegated['events'] if row['pid'] in case['resolverPids'] and row['op'] in SEND and row['family'] == case['family'] and row.get('address') == server and row.get('port') == 53 and row.get('result', 0) > 0 for item in row.get('dns', []) if item['name'] == case['markerSHA256'] and not item['response']]
                case['resolverReplies'] = [item for row in delegated['events'] if row['pid'] in case['resolverPids'] and row['op'] in RECEIVE and row['family'] == case['family'] and row.get('address') == server and row.get('port') == 53 and row.get('result', 0) > 0 for item in row.get('dns', []) if item['name'] == case['markerSHA256'] and item['response']]
                expected_dns.extend(item['wire'] for item in case['resolverQueries'])
            elif case['mode'] in ('udp', 'tcp', 'child'):
                expected_receipts.append(case['markerSHA256'])
            correlate(case, delegated)
            found = expected_packets(case, rows)
            case['packetsDetected'] = len(found)
            case['packetInterfaces'] = sorted({event['interface'] for event in found})
        if sorted(receipts) != sorted(expected_receipts) or sorted(hashlib.sha256(query).hexdigest() for query in local.dns) != sorted(expected_dns):
            raise ValueError('Unmatched sink marker or DNS receipt')
        correlate_packets(cases, rows)
        accounting = account(events, memberships, ipv6_addresses, {row['id'] for row in rows if row['transport'] in (6, 17)})
        for row, event in zip(rows, events):
            row['kind'] = event['accountedKind']
        failure_controls = []
        for code in (0, 1):
            process = subprocess.Popen(['/bin/sh', '-c', f'exit {code}'])
            process.wait(timeout=2)
            try:
                require_live({'earlyObserver': process})
            except ValueError:
                try:
                    stop_process(process, True)
                except ValueError:
                    failure_controls.append(code)
                else:
                    raise ValueError('Exited observer accepted on stop')
            else:
                raise ValueError('Exited observer accepted as ready')
        for path in Path('/run').glob('*.trace'):
            path.unlink()
        for name in ('control.pcap', 'capture-errors', 'resolver-diagnostics', 'nscd-service-errors', 'sink-errors'):
            Path('/run', name).unlink(missing_ok=True)
        report = {'version': 2, 'gate': 'egress-positive-control-coverage', 'executed': len(cases), 'passed': len(cases), 'failed': 0, 'skipped': 0, 'total': len(cases), 'cases': cases,
                  'interfaces': [{'name': x['ifname'], 'index': x['ifindex']} for x in interfaces],
                  'observerExits': {'capture': capture_exit, 'resolverTracer': resolver_exit, 'sink': sink_exit},
                  'observerHealth': health, 'observerPids': observer_pids, 'observerFailureControls': failure_controls,
                  'tracerDiagnosticBytes': {'client': diagnostic_bytes, 'resolver': diagnostics},
                  'captureDrops': 0, 'captureCount': len(events), 'rawPackets': len(events),
                  'packetAccounting': accounting, 'packetRows': rows, 'resolverTrace': delegated,
                  'kernelMemberships': sorted(memberships), 'unaccountedPackets': 0, 'rawEvidenceDiscarded': True}
        validate(report)
        report['rejectedValidityMutations'] = mutations(report)
        print('EGRESS_REPORT=' + json.dumps(report, separators=(',', ':')), flush=True)
    except Exception as error:
        print('EGRESS_STAGE_FAILURE=' + str(error), flush=True)
        raise
    finally:
        cleanup_errors = []
        for process in (capture, resolver, sink):
            if process:
                try:
                    stop_process(process)
                except Exception as error:
                    cleanup_errors.append(str(error))
        local.close()
        for path in Path('/run').glob('*.trace'):
            path.unlink()
        for name in ('control.pcap', 'capture-errors', 'resolver-diagnostics', 'nscd-service-errors', 'sink-errors'):
            Path('/run', name).unlink(missing_ok=True)
        if cleanup_errors:
            raise RuntimeError('Observer cleanup failure count=' + str(len(cleanup_errors)))


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--sink']:
            sink_process()
        else:
            main()
    except Exception as error:
        # Exception messages contain fixed stage/case metadata only.
        print('EGRESS_FAILURE=' + str(error), flush=True)
        raise SystemExit(1)
