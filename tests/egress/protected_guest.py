#!/usr/bin/python3.13
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Synthetic protected-use lane; privileged observers exist only in this VM."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

from evidence import digest, operations, packet_rows, trace, wire_frame, SEND, RECEIVE
from guest import Sinks, command, require_live, setup_network, stop_process, until
from packets import account, packets
from protected import kernel_responses, mutations, validate


def remove_owned_tree(path):
    if not path.exists():
        return
    for directory, children, files in os.walk(path, topdown=False, followlinks=False):
        for name in files:
            Path(directory, name).unlink()
        for name in children:
            child = Path(directory, name)
            if child.is_symlink():
                child.unlink()
            else:
                child.rmdir()
    path.rmdir()


def snapshot():
    result = {}
    for label, args in [('routes4', ['ip', '-j', '-4', 'route', 'show', 'table', 'all']), ('routes6', ['ip', '-j', '-6', 'route', 'show', 'table', 'all']), ('adapters', ['ip', '-j', 'address', 'show'])]:
        value = json.loads(command(*args))
        result[label] = digest(json.dumps(value, sort_keys=True).encode())
    result['resolver'] = digest(Path('/etc/resolv.conf').read_bytes())
    return result


def main():
    if os.getuid() != 0 or not Path('/offline-egress-guest').is_file() or Path('/proc/1/comm').read_text().strip() != 'init':
        raise ValueError('Offline guest required')
    interfaces, root_topology, memberships = setup_network()
    until(lambda: not any(row.get('tentative') or 'tentative' in row.get('flags', []) for interface in json.loads(command('ip', '-j', '-6', 'address', 'show')) for row in interface['addr_info']))
    other = json.loads(command('ip', 'netns', 'exec', 'sink', '/usr/bin/python3.13', '-c', "import sys,json;sys.path.insert(0,'/lab');from guest import topology;print(json.dumps(topology()))"))
    egress_index = next(item['ifindex'] for item in interfaces if item['ifname'] == 'egress0')
    memberships |= {(egress_index, group) for _, group in other['memberships']}
    ipv6 = set(root_topology['addresses'] + other['addresses']) | {'::'}
    Path('/run/nscd').mkdir(exist_ok=True)
    root = Path('/run/protected')
    root.mkdir(mode=0o711)
    resolver = capture = peer = None
    local = Sinks(['127.0.0.1', '::1'], dns=True)
    cases, health, scans = [], [], []
    diagnostics = 0
    before = snapshot()
    try:
        resolver = subprocess.Popen(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '65535', '-e', 'trace=network,process,read,write,writev,close', '-o', '/run/resolver.trace', '/lab/start-nscd'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/resolver-diagnostics', 'wb'))
        until(lambda: require_live({'resolverTracer': resolver}) and Path('/run/nscd/socket').exists())
        capture = subprocess.Popen(['tcpdump', '--immediate-mode', '-B', '16384', '-Z', 'root', '-i', 'any', '-nn', '-U', '-s', '65535', '-w', '/run/protected.pcap'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=open('/run/capture-errors', 'wb'))
        observers = {'capture': capture, 'resolverTracer': resolver}
        observer_pids = {name: process.pid for name, process in observers.items()}
        until(lambda: require_live(observers) and 'listening on any' in Path('/run/capture-errors').read_text())
        health.append({'phase': 'ready', 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
        for index, (mode, family) in enumerate([('application', 4), ('application', 6), ('tls', 4), ('tls', 6), ('coexist', 6)]):
            private = root / str(index)
            private.mkdir(mode=0o700)
            os.chown(private, 1000, 1000)
            trust = private / 'tls'
            trust.mkdir(mode=0o700)
            os.chown(trust, 1000, 1000)
            generated = subprocess.run(['/lab/interop-lab', '-mode', 'generate', '-directory', str(private)], user=1000, group=1000, extra_groups=(), capture_output=True, timeout=8)
            if generated.returncode:
                raise ValueError('Guest synthetic key generation failed')
            client = json.loads((private / 'client.json').read_text())
            secrets = list(client.values()) + list(json.loads((private / 'server.json').read_text()).values())
            port = 40001 + index
            ready = private / 'ready.json'
            log = private / 'peer.log'
            peer_started = time.time()
            peer = subprocess.Popen(['/lab/interop-lab', '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready), '-listen-port', str(port), '-tls-directory', str(trust), '-egress-receipts'], user=1000, group=1000, extra_groups=(), start_new_session=True, stdout=open(log, 'wb'), stderr=subprocess.STDOUT)
            def peer_ready():
                require_live({'peer': peer, **observers})
                try:
                    value = json.loads(ready.read_text())
                except (FileNotFoundError, json.JSONDecodeError):
                    return False
                if value['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or value['endpoint'] != '127.0.0.1:' + str(port):
                    raise ValueError('Independent peer readiness mismatch')
                return True
            until(peer_ready)
            identity = os.urandom(16).hex()
            name = 'egress-' + identity + '.good.dns.example.test'
            direct = ['coexist-direct-' + identity + '-' + phase for phase in ('before', 'after')] if mode == 'coexist' else []
            binary = 'portable-client' if mode == 'application' else 'portable-tls' if mode == 'tls' else 'coexist'
            arguments = [identity] if mode == 'coexist' else ['--family', str(family), '--name', name, '--request-id', identity] if mode == 'application' else ['--family', str(family), '--host', name, '--path', '/egress/' + identity, '--trust', str(trust / 'root.pem')]
            scans.extend([identity.encode(), name.encode(), ('GET /egress/' + identity).encode(), *[item.encode() for item in direct]])
            app = ['/usr/bin/python3.13', '/lab/launch.py', '/lab/' + binary, *arguments]
            trace_file = private / 'client.trace'
            health.append({'phase': 'before-' + str(index), 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
            started = time.monotonic_ns()
            started_wall = time.time()
            environment = dict(os.environ, WG_INLINE_CRYPTO='1', HTTP_PROXY='http://proxy.invalid:9', HTTPS_PROXY='http://203.0.113.1:9', ALL_PROXY='socks5h://proxy.invalid:9', http_proxy='http://proxy.invalid:9', https_proxy='http://203.0.113.1:9', all_proxy='socks5h://proxy.invalid:9')
            result = subprocess.run(['strace', '-q', '-v', '-f', '-ttt', '-yy', '-s', '65535', '-e', 'trace=network,process,write,writev,close,eventfd,eventfd2,open,openat,creat', '-o', str(trace_file), '-u', 'labclient', *app], input=(client['private_key'] + '\n' + client['peer_public_key'] + '\n' + str(port) + '\n').encode(), env=environment, capture_output=True, timeout=35)
            ended, ended_wall = time.monotonic_ns(), time.time()
            health.append({'phase': 'after-' + str(index), 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
            require_live({'peer': peer})
            diagnostics += len(result.stderr)
            output = result.stdout.decode()
            if result.returncode or result.stderr or any(secret in output for secret in secrets):
                raise ValueError('Protected example failed or leaked synthetic input')
            first, _, application_output = output.partition('\n')
            attestation = json.loads(first.removeprefix('CLIENT_IDENTITY='))
            observed = trace(trace_file.read_text(), [identity, name, *direct], shared=True, strict=True)
            raw_pattern = bytes((i * 37 + (29 if mode == 'coexist' else 16)) % 256 for i in range(4096))
            request = identity.encode() + raw_pattern[32:]
            case = {'mode': mode, 'family': family, 'binary': binary, 'pid': attestation['pid'], 'uid': attestation['uid'], 'effectiveCapabilities': attestation['caps'], 'trace': observed, 'attributedOperations': operations(observed['events']), 'idSHA256': digest(identity.encode()), 'nameSHA256': digest(name.encode()), 'tcpSHA256': digest(request), 'tlsRequestSHA256': digest(('GET /egress/' + identity + ' HTTP/1.1\r\n').encode()), 'directMarkers': [digest(item.encode()) for item in direct], 'peerPort': port, 'startedNs': started, 'exitedNs': ended, 'startedWall': started_wall, 'exitedWall': ended_wall, 'clientExit': result.returncode}
            case['sentFrames'] = [frame['sha256'] for row in observed['events'] if row['op'] in SEND and row.get('port') == port and row.get('result', 0) > 0 for frame in row.get('frames', [])]
            case['receivedFrames'] = [frame['sha256'] for row in observed['events'] if row['op'] in RECEIVE and row.get('port') == port and row.get('result', 0) > 0 for frame in row.get('frames', [])]
            case['peerExit'] = stop_process(peer, True)
            case['peerStoppedWall'] = time.time()
            case['peerStartedWall'] = peer_started
            peer = None
            lines = log.read_text()
            if any(secret in lines for secret in secrets):
                raise ValueError('Synthetic key leaked in peer diagnostics')
            if 'EGRESS_OUTER_FAILURE=' in lines:
                raise ValueError('Independent peer send failed')
            case['peerSends'] = [json.loads(line.removeprefix('EGRESS_OUTER_SEND=')) for line in lines.splitlines() if line.startswith('EGRESS_OUTER_SEND=')]
            case['peerDrains'] = [json.loads(line.removeprefix('EGRESS_OUTER_DRAIN=')) for line in lines.splitlines() if line.startswith('EGRESS_OUTER_DRAIN=')]
            dns_lines = re.findall(r'EGRESS_DNS name_sha256=([a-f0-9]+) type=(\d+) service=(\S+)', lines)
            if len(dns_lines) != 1:
                raise ValueError('Unexpected independent DNS receipt count')
            received = {'dnsNameSHA256': dns_lines[0][0], 'dnsType': int(dns_lines[0][1]), 'dnsService': dns_lines[0][2], 'dnsCount': len(dns_lines)}
            if mode in ('application', 'coexist'):
                tcp = re.findall(r'^RECEIPT service=(\S+) bytes=(\d+) sha256=([a-f0-9]+)$', lines, re.M)
                if len(tcp) != 1:
                    raise ValueError('Unexpected independent TCP receipts')
                received.update(tcpService=tcp[0][0], tcpBytes=int(tcp[0][1]), tcpSHA256=tcp[0][2])
                if mode == 'application':
                    udp = re.findall(r'^UDP_RECEIPT service=(\S+) bytes=(\d+) sha256=([a-f0-9]+)$', lines, re.M)
                    if len(udp) != 1:
                        raise ValueError('Unexpected independent UDP receipts')
                    received.update(udpService=udp[0][0], udpBytes=int(udp[0][1]), udpSHA256=udp[0][2])
                if application_output.strip() != ('portable-client result=0 name=ok' if mode == 'application' else 'coexist result=0'):
                    raise ValueError('Application result mismatch')
            else:
                tls = re.findall(r'^EGRESS_TLS family=(\d+) name_sha256=([a-f0-9]+) request_sha256=([a-f0-9]+)$', lines, re.M)
                if len(tls) != 1:
                    raise ValueError('Unexpected independent TLS receipts')
                status = json.loads(application_output)
                if status['result'] != 0 or status['body'] != 9:
                    raise ValueError('Verified TLS result mismatch')
                received.update(tlsFamily=int(tls[0][0]), tlsNameSHA256=tls[0][1], tlsRequestSHA256=tls[0][2], verifiedSessions=status['verified'], tlsHostValid=('EGRESS_TLS_HOST valid=true name_sha256=' + case['nameSHA256']) in lines)
            case['receipts'] = received
            cases.append(case)
            remove_owned_tree(private)
        # Drain the final real direct datagram; every earlier client send is
        # independently checked against all captured frame hashes below.
        until(lambda: require_live(observers) and scans[-1] in Path('/run/protected.pcap').read_bytes())
        health.append({'phase': 'stop', 'ns': time.monotonic_ns(), 'pids': observer_pids, 'statuses': require_live(observers)})
        capture_exit = stop_process(capture, True); capture = None
        resolver_exit = stop_process(resolver, True); resolver = None
        resolver_diagnostics = Path('/run/resolver-diagnostics').stat().st_size
        resolver_events = trace(Path('/run/resolver.trace').read_text(), [item.decode() for item in scans], shared=True)
        events = packets(Path('/run/protected.pcap').read_bytes())
        rows = packet_rows(events)
        for row, event in zip(rows, events):
            if event['transport'] == 17:
                body = event['payload'][8:]
                row['frame'] = wire_frame(body)
                row['markerHits'] = sorted(digest(item) for item in scans if item in body)
                row['kind'] = 'observed-UDP'
            elif event['transport'] == 6:
                raise ValueError('Unexpected host TCP packet')
            else:
                counts = account([event], memberships, ipv6, set())
                row['kind'] = next(iter(counts))
        for case in cases:
            ports = {row['source'] for row in rows if row['transport'] == 17 and row['destination'] == case['peerPort']}
            if len(ports) != 1:
                raise ValueError('Missing unique client outer tuple')
            case['clientPort'] = ports.pop()
        errors = Path('/run/capture-errors').read_text()
        captured = re.findall(r'(\d+) packets captured', errors)
        dropped = re.findall(r'(\d+) packets dropped by kernel', errors)
        if captured != [str(len(rows))] or dropped != ['0']:
            raise ValueError('Capture count mismatch decoded=' + str(len(rows)) + ' captured=' + str(captured) + ' dropped=' + str(dropped))
        if sorted(local.receipts) != sorted(cases[-1]['directMarkers']):
            raise ValueError('Unrelated socket did not survive tunnel close')
        after = snapshot()
        report = {'version': 1, 'gate': 'egress-protected-use', 'executed': len(cases), 'passed': len(cases), 'failed': 0, 'skipped': 0, 'cases': cases, 'interfaces': [{'name': item['ifname'], 'index': item['ifindex']} for item in interfaces], 'before': before, 'after': after, 'observerHealth': health, 'observerPids': observer_pids, 'observerExits': {'capture': capture_exit, 'resolverTracer': resolver_exit}, 'tracerDiagnosticBytes': {'client': diagnostics, 'resolver': resolver_diagnostics}, 'resolverTrace': resolver_events, 'osDNSQueries': len(local.dns), 'captureCount': len(rows), 'captureDrops': 0, 'packetRows': rows, 'rawEvidenceDiscarded': True}
        for path in Path('/run').glob('*.trace'):
            path.unlink()
        for name in ('protected.pcap', 'capture-errors', 'resolver-diagnostics', 'nscd-service-errors'):
            Path('/run', name).unlink(missing_ok=True)
        report['kernelClosedUDPResponses'] = kernel_responses(report)
        validate(report)
        report['rejectedMutations'] = mutations(report)
        print('EGRESS_REPORT=' + json.dumps(report, separators=(',', ':')), flush=True)
    except Exception as error:
        print('EGRESS_STAGE_FAILURE=' + str(error), flush=True)
        raise
    finally:
        cleanup_errors = []
        for process in (peer, capture, resolver):
            if process:
                try:
                    stop_process(process)
                except Exception as error:
                    cleanup_errors.append(str(error))
        try:
            local.close()
            remove_owned_tree(root)
        except Exception as error:
            cleanup_errors.append(str(error))
        if cleanup_errors:
            raise ValueError('Guest cleanup failure count=' + str(len(cleanup_errors)))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('EGRESS_FAILURE=' + str(error), flush=True)
        raise SystemExit(1)
