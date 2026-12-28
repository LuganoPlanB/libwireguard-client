#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise clock-independent power correlation and private protocol ordering."""
import copy
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from qmp import Wakeup
from transitions import validate_power

nonce = '0123456789abcdef' * 2
pids = {'capture': 101, 'resolverTracer': 102}
report = {
    'powerNonce': nonce, 'powerWakeupSucceeded': True,
    'powerEvents': [{'event': 'SUSPEND', 'atMonotonic': 102.0}, {'event': 'WAKEUP', 'atMonotonic': 104.0}],
    'powerBarriers': [
        {'phase': 'pre', 'nonce': nonce, 'receivedAtMonotonic': 100.0, 'acknowledgedAtMonotonic': 101.0},
        {'phase': 'post', 'nonce': nonce, 'receivedAtMonotonic': 104.0, 'acknowledgedAtMonotonic': 105.0}],
    'cases': [{'scenario': 'suspend-resume', 'power': {'nonce': nonce, 'preAcknowledged': True, 'postAcknowledged': True, 'returned': True,
                                                    'startedWall': 1e12, 'completedWall': 1e12 + 2}}],
    'observerPids': pids,
    'observerHealth': [{'phase': phase, 'ns': index + 10, 'powerNonce': nonce, 'pids': pids,
                        'statuses': {'capture': None, 'resolverTracer': None}}
                       for index, phase in enumerate(['before-suspend', 'after-suspend'])]}
validate_power(report)
# Neither an independent guest wall clock nor diagnostic host wall timestamps
# define the correlation. Moving either cannot change the valid result.
shifted = copy.deepcopy(report)
shifted['cases'][0]['power'].update(startedWall=-1e9, completedWall=-1e9 + 2)
for row in shifted['powerEvents']:
    row['atWall'] = 1e20
validate_power(shifted)
controls = {
    'wrongNonce': lambda r: r.update(powerNonce='f' * 32),
    'wrongGuestNonce': lambda r: r['cases'][0]['power'].update(nonce='f' * 32),
    'missingPre': lambda r: r['powerBarriers'].pop(0),
    'duplicatePost': lambda r: r['powerBarriers'].append(copy.deepcopy(r['powerBarriers'][1])),
    'unacknowledgedGuest': lambda r: r['cases'][0]['power'].update(postAcknowledged=False),
    'preAfterSuspend': lambda r: r['powerBarriers'][0].update(acknowledgedAtMonotonic=103),
    'postBeforeWake': lambda r: r['powerBarriers'][1].update(acknowledgedAtMonotonic=103),
    'postReceivedTooEarly': lambda r: r['powerBarriers'][1].update(receivedAtMonotonic=102.1),
    'reversedEvents': lambda r: r['powerEvents'].reverse(),
    'unrelatedInterval': lambda r: r['powerEvents'][0].update(atMonotonic=90),
    'shortSleep': lambda r: r['powerEvents'][1].update(atMonotonic=102.01),
    'longSleep': lambda r: r['powerEvents'][1].update(atMonotonic=120),
    'missingWakeup': lambda r: r['powerEvents'].pop(),
    'latePost': lambda r: r['powerBarriers'][1].update(receivedAtMonotonic=111, acknowledgedAtMonotonic=112),
    'missingHealth': lambda r: r['observerHealth'].pop(),
    'unhealthyObserver': lambda r: r['observerHealth'][1]['statuses'].update(capture=1),
    'changedPID': lambda r: r['observerHealth'][1].update(pids={'capture': 99, 'resolverTracer': 102}),
    'reversedHealth': lambda r: r['observerHealth'][1].update(ns=1),
    'healthWrongNonce': lambda r: r['observerHealth'][1].update(powerNonce='f' * 32),
    'nonfiniteTime': lambda r: r['powerBarriers'][1].update(acknowledgedAtMonotonic=float('nan'))}
for label, mutate in controls.items():
    changed = copy.deepcopy(report)
    mutate(changed)
    try:
        validate_power(changed)
    except ValueError:
        pass
    else:
        raise AssertionError('Invalid power evidence accepted: ' + label)


def protocol(wrong_nonce=False):
    # Real private Unix streams exercise acknowledgements and the QMP parser;
    # this synthetic protocol control makes no claim to perform guest ACPI.
    with tempfile.TemporaryDirectory(prefix='wgc-power-control-') as name:
        root = Path(name)
        qmp, serial = socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX)
        qmp.bind(str(root / 'qmp')); serial.bind(str(root / 'serial'))
        qmp.listen(); serial.listen()
        errors = []
        console = root / 'console'; console.write_bytes(b'')
        class Process:
            pid = os.getpid()
            def poll(self):
                return None
        def peer():
            try:
                connection, _ = qmp.accept(); channel, _ = serial.accept()
                with connection, channel:
                    connection.settimeout(8); channel.settimeout(8)
                    reader = connection.makefile('rb')
                    acknowledgements = channel.makefile('rb')
                    def send(value):
                        connection.sendall(json.dumps(value).encode() + b'\n')
                    send({'QMP': {}})
                    assert json.loads(reader.readline())['execute'] == 'qmp_capabilities'
                    send({'return': {}, 'id': 'capabilities'})
                    value = 'f' * 32 if wrong_nonce else nonce
                    channel.sendall(('pre ' + value + '\n').encode())
                    if wrong_nonce:
                        assert channel.recv(128) == b''
                        return
                    assert acknowledgements.readline(129) == ('ack pre ' + nonce + '\n').encode()
                    send({'event': 'SUSPEND'})
                    assert json.loads(reader.readline())['execute'] == 'system_wakeup'
                    send({'event': 'WAKEUP'})
                    send({'return': {}, 'id': 'wakeup'})
                    channel.sendall(('post ' + nonce + '\n').encode())
                    assert acknowledgements.readline(129) == ('ack post ' + nonce + '\n').encode()
                    console.write_bytes(b'reboot: Power down\n')
                    assert json.loads(reader.readline())['execute'] == 'quit'
            except Exception as error:
                errors.append(repr(error))
        thread = threading.Thread(target=peer, daemon=True); thread.start()
        wake = Wakeup(root / 'qmp', Process(), root / 'evidence.json', console, root / 'serial', nonce)
        thread.join(timeout=10)
        assert not thread.is_alive() and not errors, errors
        if wrong_nonce:
            try:
                wake.finish()
            except ValueError:
                pass
            else:
                raise AssertionError('Private protocol accepted wrong nonce')
        else:
            wake.thread.join(timeout=2)
            observed, succeeded = wake.finish()
            assert succeeded and wake.quit_sent
            actual = copy.deepcopy(report)
            actual.update(powerEvents=observed, powerBarriers=wake.barriers)
            validate_power(actual)
        qmp.close(); serial.close()
protocol()
protocol(wrong_nonce=True)
print(json.dumps({'positiveCorrelations': 2, 'negativeCorrelations': len(controls), 'privateProtocolControls': 2, 'failed': 0}))
