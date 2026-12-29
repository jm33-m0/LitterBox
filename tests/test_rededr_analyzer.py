"""Unit tests for RedEdrAnalyzer ETW-TI PPL service recycling and readiness."""

import os
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from tests._stubs import install_stubs

install_stubs()

from app.analyzers.dynamic.rededr_analyzer import (  # noqa: E402
    RedEdrAnalyzer,
    _PPL_LOG_PREPARING_MARKER,
    _PPL_LOG_READING_MARKER,
    _PPL_LOG_TERMINATED_MARKER,
    _PPL_SERVICE_NAME,
)


class TestRedEdrPplLifecycle(unittest.TestCase):
    def _make_config(self, command):
        return {
            "analysis": {
                "dynamic": {
                    "rededr": {
                        "enabled": True,
                        "tool_path": r"C:\RedEdr\RedEdr.exe",
                        "command": command,
                        "timeout": 120,
                    }
                }
            }
        }

    def test_cleanup_recycles_ppl_service_with_retry_and_is_idempotent(self):
        cfg = self._make_config("{tool_path} --etw --etwti --kernel --show --trace {process_name}")
        analyzer = RedEdrAnalyzer(cfg)
        analyzer.tool_path = r"C:\RedEdr\RedEdr.exe"
        analyzer._etwti_enabled = True

        calls = []
        sc_attempts = {"count": 0}

        def fake_run(args, **kwargs):
            calls.append(args)
            res = MagicMock()
            if args[:2] == ["sc", "start"]:
                sc_attempts["count"] += 1
                # First attempt simulates STOP_PENDING; second succeeds.
                res.returncode = 1056 if sc_attempts["count"] == 1 else 0
            else:
                res.returncode = 0
            return res

        with patch("app.analyzers.dynamic.rededr_analyzer.subprocess.run", side_effect=fake_run), patch(
            "app.analyzers.dynamic.rededr_analyzer.time.sleep"
        ):
            analyzer.cleanup()
            analyzer.cleanup()  # Second call must be a no-op.

        self.assertEqual(
            calls,
            [
                [r"C:\RedEdr\RedEdr.exe", "--krnunload"],
                [r"C:\RedEdr\RedEdr.exe", "--pplstop"],
                ["sc", "start", _PPL_SERVICE_NAME],
                ["sc", "start", _PPL_SERVICE_NAME],
            ],
        )

    def test_cleanup_skips_ppl_recycle_when_etwti_disabled(self):
        cfg = self._make_config("{tool_path} --etw --kernel --show --trace {process_name}")
        analyzer = RedEdrAnalyzer(cfg)
        analyzer.tool_path = r"C:\RedEdr\RedEdr.exe"
        analyzer._etwti_enabled = False

        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            res = MagicMock()
            res.returncode = 0
            return res

        with patch("app.analyzers.dynamic.rededr_analyzer.subprocess.run", side_effect=fake_run):
            analyzer.cleanup()

        self.assertEqual(calls, [[r"C:\RedEdr\RedEdr.exe", "--krnunload"]])

    def test_ppl_etwti_log_state_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "pplservice.log")

            # Missing log file -> fail open (don't block).
            self.assertTrue(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))

            # Startup in progress (Preparing without Start reading).
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f"2026-12-28 18:14:16 - [RedEdr PPL] {_PPL_LOG_PREPARING_MARKER}\n")
            self.assertFalse(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))

            # Startup completed.
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(f"2026-12-28 18:14:20 - [RedEdr PPL] {_PPL_LOG_READING_MARKER}\n")
            self.assertTrue(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))

            # Service recycled: previous Start reading is followed by shutdown + new Preparing.
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(f"2026-12-28 18:16:00 - [RedEdr PPL] {_PPL_LOG_TERMINATED_MARKER}\n")
                fh.write(f"2026-12-28 18:16:01 - [RedEdr PPL] {_PPL_LOG_PREPARING_MARKER}\n")
            self.assertFalse(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))

            # Recycled instance finishes StartTraceW.
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(f"2026-12-28 18:16:05 - [RedEdr PPL] {_PPL_LOG_READING_MARKER}\n")
            self.assertTrue(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))

    def test_wait_for_ready_waits_for_etwti_reading_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool_path = os.path.join(tmp, "RedEdr.exe")
            log_path = os.path.join(tmp, "pplservice.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f"2026-12-28 18:14:16 - [RedEdr PPL] {_PPL_LOG_PREPARING_MARKER}\n")

            cfg = self._make_config("{tool_path} --etw --etwti --show --trace {process_name}")
            analyzer = RedEdrAnalyzer(cfg)
            analyzer.tool_path = tool_path
            analyzer._etwti_enabled = True
            analyzer.tool_process = MagicMock()
            analyzer.tool_process.poll.return_value = None
            analyzer._ready_event.set()

            def mark_reading():
                time.sleep(0.15)
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(f"2026-12-28 18:14:17 - [RedEdr PPL] {_PPL_LOG_READING_MARKER}\n")

            t = threading.Thread(target=mark_reading)
            t.start()
            try:
                t0 = time.monotonic()
                ready = analyzer.wait_for_ready(timeout=5.0)
                elapsed = time.monotonic() - t0
            finally:
                t.join()

            self.assertTrue(ready)
            self.assertGreaterEqual(elapsed, 0.1)
            self.assertTrue(RedEdrAnalyzer._ppl_etwti_is_reading(log_path))


if __name__ == "__main__":
    unittest.main()
