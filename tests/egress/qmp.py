# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private control of this disposable QEMU process's guest ACPI wakeup only."""
import json
from pathlib import Path
import re
import select
import socket
import threading
import time

class Wakeup:

    def __init__(self, path, process, evidence, console, barrier_path, nonce, expect_power=True):
        self.path = path
        self.process = process
        self.evidence = evidence
        self.console = console
        self.barrier_path = barrier_path
        self.nonce = nonce
        self.expect_power = expect_power
        self.barriers = []
        self.barrier_remainder = b''
        self.events = []
        self.errors = []
        self.succeeded = False
        self.quit_sent = False
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def persist(self):
        value = {'events': self.events, 'barriers': self.barriers, 'nonce': self.nonce, 'wakeupSucceeded': self.succeeded, 'errors': self.errors, 'qemuPID': self.process.pid, 'quitAfterPowerdown': self.quit_sent}
        temporary = self.evidence.with_suffix('.tmp')
        temporary.write_text(json.dumps(value, indent=2) + '\n')
        temporary.replace(self.evidence)

    def run(self):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            deadline = time.monotonic() + 10
            while True:
                if self.process.poll() is not None:
                    raise ValueError('QEMU exited before QMP ready')
                try:
                    connection.connect(str(self.path))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if time.monotonic() > deadline:
                        raise ValueError('Private QMP readiness deadline')
                    time.sleep(0.02)
            while True:
                try:
                    channel.connect(str(self.barrier_path))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if time.monotonic() > deadline or self.process.poll() is not None:
                        raise ValueError('Private guest power channel readiness deadline')
                    time.sleep(0.02)
            channel.settimeout(0.2)
            connection.settimeout(0.2)
            buffer = b''
            barrier_buffer = b''
            pending_post = None
            enabled = False

            def send(command, identity):
                try:
                    connection.sendall((json.dumps({'execute': command, 'id': identity}) + '\n').encode())
                except BrokenPipeError:
                    # A nonsuspending soak guest can complete poweroff before
                    # the redundant QMP quit. Its process exit is checked by
                    # the caller, along with the complete guest report.
                    if command != 'quit' or self.expect_power:
                        raise

            def acknowledge(phase, received):
                # Both acknowledgements and QMP events use this host clock.
                row = {'phase': phase, 'nonce': self.nonce, 'receivedAtMonotonic': received,
                       'acknowledgedAtMonotonic': time.monotonic()}
                channel.sendall(('ack ' + phase + ' ' + self.nonce + '\n').encode())
                self.barriers.append(row)
                self.persist()

            while not self.stop.is_set():
                now = time.monotonic()
                suspended = [row for row in self.events if row['event'] == 'SUSPEND']
                resumed = [row for row in self.events if row['event'] == 'WAKEUP']
                if self.barriers and not suspended and now - self.barriers[0]['acknowledgedAtMonotonic'] > 5:
                    raise ValueError('Guest did not suspend after private pre acknowledgement')
                if suspended and not resumed and now - suspended[0]['atMonotonic'] > 10:
                    raise ValueError('Guest did not wake within the private power watchdog')
                if resumed and len(self.barriers) < 2 and now - resumed[0]['atMonotonic'] > 5:
                    raise ValueError('Guest did not complete the private post barrier')
                if pending_post is not None and resumed:
                    acknowledge('post', pending_post)
                    pending_post = None
                if enabled and (not self.quit_sent) and self.console.exists():
                    with self.console.open('rb') as recorded:
                        recorded.seek(max(0, self.console.stat().st_size - 4096))
                        tail = recorded.read()
                    if b'reboot: Power down' in tail:
                        self.quit_sent = True
                        self.persist()
                        send('quit', 'quit-after-guest-powerdown')
                ready, _, _ = select.select([connection, channel], [], [], 0.1)
                if channel in ready:
                    block = channel.recv(256)
                    if not block:
                        if self.quit_sent:
                            break
                        raise ValueError('Private guest power channel closed early')
                    barrier_buffer += block
                    if len(barrier_buffer) > 256:
                        raise ValueError('Overlong private guest power message')
                    while b'\n' in barrier_buffer:
                        line, barrier_buffer = barrier_buffer.split(b'\n', 1)
                        match = re.fullmatch(rb'(pre|post) ([0-9a-f]{32})', line)
                        if not match or match[2].decode() != self.nonce:
                            raise ValueError('Invalid private guest power nonce/message')
                        phase, received = match[1].decode(), time.monotonic()
                        if phase == 'pre':
                            if self.barriers or suspended or resumed or pending_post is not None:
                                raise ValueError('Repeated/out-of-order private pre barrier')
                            acknowledge(phase, received)
                        else:
                            if len(self.barriers) != 1 or pending_post is not None or not suspended or received - suspended[0]['atMonotonic'] < 1:
                                raise ValueError('Repeated/out-of-order private post barrier')
                            pending_post = received
                    self.barrier_remainder = barrier_buffer
                if connection not in ready:
                    continue
                try:
                    block = connection.recv(16384)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    if self.quit_sent:
                        break
                    raise
                if not block:
                    break
                buffer += block
                while b'\n' in buffer:
                    line, buffer = buffer.split(b'\n', 1)
                    if not line.strip():
                        continue
                    value = json.loads(line)
                    if 'QMP' in value:
                        send('qmp_capabilities', 'capabilities')
                    elif value.get('id') == 'capabilities':
                        if 'error' in value:
                            raise ValueError('QMP capabilities rejected')
                        enabled = True
                    elif value.get('id') == 'wakeup':
                        if 'error' in value:
                            raise ValueError('Guest ACPI wakeup rejected')
                        self.succeeded = True
                        self.persist()
                    elif 'event' in value:
                        event = value['event']
                        self.events.append({'event': event, 'atWall': time.time(), 'atMonotonic': time.monotonic()})
                        self.persist()
                        if event == 'SUSPEND':
                            if not enabled or len(self.barriers) != 1 or sum((row['event'] == 'SUSPEND' for row in self.events)) != 1:
                                raise ValueError('Unexpected guest suspend sequence')
                            time.sleep(2)
                            send('system_wakeup', 'wakeup')
                        elif event == 'WAKEUP' and (sum(row['event'] == 'SUSPEND' for row in self.events) != 1 or sum(row['event'] == 'WAKEUP' for row in self.events) != 1):
                            raise ValueError('Unexpected guest wakeup sequence')
        except Exception as error:
            self.errors.append(str(error))
            self.persist()
        finally:
            connection.close()
            channel.close()

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=1)
        if self.thread.is_alive():
            raise ValueError('Private QMP observer did not stop')
        if self.errors:
            raise ValueError('Private QMP observation failed: ' + ','.join(self.errors))
        if self.expect_power and (self.barrier_remainder or len(self.barriers) != 2 or [row['phase'] for row in self.barriers] != ['pre', 'post']):
            raise ValueError('Incomplete private guest power barriers')
        return (self.events, self.succeeded)
