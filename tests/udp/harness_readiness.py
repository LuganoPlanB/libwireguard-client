# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from independent import control_evidence, expected_controls, wait_ready


class LivePeer:
    def poll(self):
        return None


class Readiness(unittest.TestCase):
    def test_partial_json_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ready.json"
            path.write_text('{"endpoint":')
            def finish():
                time.sleep(0.03)
                path.write_text(json.dumps({"endpoint": "127.0.0.1:1234"}))
            writer = threading.Thread(target=finish)
            writer.start()
            try:
                self.assertEqual(wait_ready(path, LivePeer(), 1), {"endpoint": "127.0.0.1:1234"})
            finally:
                writer.join(timeout=1)
            self.assertFalse(writer.is_alive())

    def test_partial_json_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ready.json"
            path.write_text("{")
            start = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "readiness failed"):
                wait_ready(path, LivePeer(), 0.05)
            self.assertLess(time.monotonic() - start, 1)


class PeerControls(unittest.TestCase):
    def assert_rejected(self, mode, actual):
        result = control_evidence(mode, actual)
        self.assertTrue(result["missing"] or result["extra"] or result["orderMismatch"] or result["peerCountMismatch"])

    def test_exact_mode_controls(self):
        for mode in ("loss", "reuse", "generation", "pressure", "ownership", "cold-576", "cold-1280", "cold-1420"):
            with self.subTest(mode=mode):
                result = control_evidence(mode, expected_controls(mode))
                self.assertEqual(result["missing"], [])
                self.assertEqual(result["extra"], [])
                self.assertFalse(result["orderMismatch"])
                self.assertFalse(result["peerCountMismatch"])

    def test_missing_delayed_old_reply(self):
        self.assert_rejected("reuse", [["UDP_CONTROL operation=hold sent=2"]])

    def test_partial_late_injection(self):
        self.assert_rejected("reuse", [["UDP_CONTROL operation=hold sent=2", "UDP_CONTROL operation=late sent=1"]])

    def test_missing_hold(self):
        self.assert_rejected("reuse", [["UDP_CONTROL operation=late sent=2"]])

    def test_loss_injection_count(self):
        self.assert_rejected("loss", [["UDP_CONTROL operation=loss sent=5 dropped=1 duplicated=1 reordered=1"]])

    def test_generation_peer_identity(self):
        self.assert_rejected("generation", list(reversed(expected_controls("generation"))))

    def test_control_order(self):
        self.assert_rejected("reuse", [list(reversed(expected_controls("reuse")[0]))])


if __name__ == "__main__":
    unittest.main()
