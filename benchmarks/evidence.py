# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared, independently replayable benchmark evidence checks."""
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

PROFILES = ('normal', 'small', 'static-cxx')
TARGETS = ('benchmark_empty', 'benchmark_consumer')
WORKLOAD = {'udpRequests': 210, 'udpSamples': 200, 'tcpConnections': 8,
            'tcpBytesPerConnection': 1048576, 'bytesEachDirection': 8388608}


def schedule():
    rows = [('normal', 'empty', 0), ('static-cxx', 'empty', 0)]
    variants = [(profile, mode) for profile in PROFILES for mode in ('inline', 'workers')]
    for repeat in range(3):
        order = variants[repeat:] + variants[:repeat]
        if repeat == 1:
            order.reverse()
        rows.extend((profile, mode, repeat) for profile, mode in order)
    return rows + [('normal', 'empty', 1), ('static-cxx', 'empty', 1)]


def require(ok, text):
    if not ok:
        raise ValueError(text)


def reference(path):
    path = Path(path).resolve()
    return {'path': str(path), 'bytes': path.stat().st_size,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def inspect_elf(profile, target, binary):
    binary = Path(binary).resolve()
    dynamic = subprocess.check_output(['readelf', '-d', str(binary)], text=True)
    sections = subprocess.check_output(['readelf', '-SW', str(binary)], text=True)
    return dict(reference(binary), profile=profile, target=target,
                needed=sorted(re.findall(r'\(NEEDED\).*?\[([^]]+)\]', dynamic)),
                stripped=not re.search(r'\s\.symtab\s|\s\.debug_\w+\s', sections))


def finite(value, minimum=0):
    return type(value) in (int, float) and math.isfinite(value) and value >= minimum


def integrity(mode, consumer_text, peer_text):
    """Derive the complete fixed workload proof from retained actual logs."""
    lines = consumer_text.splitlines()
    if mode == 'empty':
        require(not lines and not peer_text, 'Empty baseline emitted workload/peer output')
        return [], []
    require([line.partition('=')[0] for line in lines] == ['STAGE', 'IDLE', 'STAGE', 'STAGE', 'IDLE', 'BENCH'], 'Incomplete/extra client phases or diagnostics')
    require([line for line in lines if line.startswith('STAGE=')] == ['STAGE=idle-before', 'STAGE=throughput', 'STAGE=idle-after'], 'Wrong client phase order')
    idle = [json.loads(line[5:]) for line in lines if line.startswith('IDLE=')]
    require([row['stage'] for row in idle] == ['idle-before', 'idle-after'], 'Missing unique idle intervals')
    for row in idle:
        require(finite(row['seconds'], 2) and row['seconds'] <= 4, 'Incomplete bounded idle interval')
        require(all(type(row[k]) is int and row[k] >= 0 for k in ('pollReturns', 'conditionReturns')), 'Invalid idle wait counts')
    metric, = [json.loads(line[6:]) for line in lines if line.startswith('BENCH=')]
    require(metric['integrity'] is True and metric['bytesEachDirection'] == WORKLOAD['bytesEachDirection'] and metric['udpSamples'] == WORKLOAD['udpSamples'], 'Incomplete exact client workload')
    require(finite(metric['seconds'], 0.000001) and metric['seconds'] <= 40 and finite(metric['MiBPerSecondEachDirection'], 0.000001), 'Invalid throughput interval/rate')
    require(abs(metric['MiBPerSecondEachDirection'] - 8/metric['seconds']) < 0.00002, 'Throughput does not match exact bytes/time')
    require(all(finite(metric[k], 0.000001) for k in ('udpP50Us', 'udpP95Us', 'udpMaxUs')) and metric['udpP50Us'] <= metric['udpP95Us'] <= metric['udpMaxUs'], 'Invalid latency samples')
    require(all(type(metric[k]) is int and metric[k] >= 0 for k in ('pollReturns', 'conditionReturns')), 'Missing workload wait counts')
    peer = peer_text.splitlines()
    udp = [line for line in peer if line.startswith('UDP_RECEIPT ')]
    digest = hashlib.sha256(bytes((i*37+7)%256 for i in range(256))).hexdigest()
    require(udp == ['UDP_RECEIPT service=10.77.0.1 bytes=256 sha256='+digest]*210, 'Missing exact independent UDP receipt')
    tcp = [line for line in peer if line.startswith('TCP_FINAL ')]
    digest = hashlib.sha256(bytes((i*37+11)%256 for i in range(4096))*256).hexdigest()
    require(tcp == ['TCP_FINAL service=10.77.0.1 bytes=1048576 sha256='+digest]*8, 'Missing exact independent TCP final receipt')
    require(peer.count('READY implementation=wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280') == 1 and peer.count('STOP forwarded_packets=0') == 1, 'Independent peer identity/shutdown missing')
    return [metric], idle


def stage_samples(report):
    expected = {'initial'} if report['mode'] == 'empty' else {'initial', 'idle-before', 'throughput', 'idle-after'}
    stages = report['stages']
    require(report['sampleIntervalSeconds'] == 0.02 and finite(report['cpuTickSeconds'],0.000001) and report['cpuTickSeconds'] <= 1, 'Missing sampling configuration')
    require(set(stages) == expected, 'Missing/extra observer stage')
    require(type(report['samples']) is int and 1 <= report['samples'] <= 2500 and sum(row['sampleCount'] for row in stages.values()) == report['samples'], 'Incomplete observer sample accounting')
    for name, row in stages.items():
        require(type(row['sampleCount']) is int and row['sampleCount'] >= (1 if name == 'initial' else 2), 'Stage lacks observer samples')
        require(finite(row['observedSeconds']) and finite(row['cpuSeconds']), 'Invalid stage CPU/time')
        if name.startswith('idle-'):
            require(row['observedSeconds'] >= 1.8 and row['sampleCount'] >= 45, 'Idle observer coverage too short/sparse')
        if name == 'throughput':
            require(row['observedSeconds'] > 0, 'No throughput observer interval')
        for field in ('rssKiBRange', 'threadsRange', 'handlesRange'):
            values = row[field]
            require(len(values) == 2 and all(type(v) is int and v > 0 for v in values) and values[0] <= values[1], 'Missing bounded '+field)
        if row['observedSeconds']:
            require(finite(row['cpuPercentOfOneCore']) and abs(row['cpuPercentOfOneCore'] - 100*row['cpuSeconds']/row['observedSeconds']) < 0.00001, 'Inconsistent stage CPU percent')
        else:
            require(row['cpuPercentOfOneCore'] is None, 'Zero-interval CPU percentage invented')
