"""Unit tests for AnalysisManager dynamic execution windows and child process scanning."""

import unittest
from unittest.mock import MagicMock, patch

from tests._stubs import install_stubs

install_stubs()

import psutil  # noqa: E402
from app.analyzers.dynamic.process_tree import ProcessTreeTracker  # noqa: E402
from app.analyzers.dynamic.rededr_analyzer import RedEdrAnalyzer  # noqa: E402
from app.analyzers.manager import AnalysisManager  # noqa: E402


class _FakeIterProc:
    def __init__(self, info):
        self.info = info


class _FakeProcess:
    def __init__(self, table, pid):
        self._table = table
        self.pid = pid
        if pid not in table:
            raise psutil.NoSuchProcess(pid)

    def _rec(self):
        if self.pid not in self._table:
            raise psutil.NoSuchProcess(self.pid)
        return self._table[self.pid]

    def is_running(self):
        return self.pid in self._table

    def status(self):
        return self._rec().get('status', 'running')

    def ppid(self):
        return self._rec().get('ppid')

    def name(self):
        return self._rec().get('name', '')

    def exe(self):
        return self._rec().get('exe')

    def cmdline(self):
        return self._rec().get('cmdline', [])

    def create_time(self):
        return self._rec().get('create_time', 0.0)

    def terminate(self):
        self._table.pop(self.pid, None)

    def kill(self):
        self._table.pop(self.pid, None)


class _DummyPESieve:
    """Thread-safe stub analyzer recording which PIDs were scanned."""

    def __init__(self, scanned_log, findings_by_pid):
        self.scanned_log = scanned_log
        self.findings_by_pid = findings_by_pid
        self.results = {}

    def analyze(self, pid):
        self.scanned_log.append(pid)
        susp = self.findings_by_pid.get(pid, 0)
        self.results = {
            'status': 'completed',
            'findings': {
                'total_scanned': 10,
                'total_suspicious': susp,
                'implanted_pe': susp,
                'raw_output': f'PID: {pid}\nTotal suspicious: {susp}\n',
            },
            'errors': None,
        }

    def get_results(self):
        return self.results


class TestDynamicManagerChildProcesses(unittest.TestCase):
    def _base_config(self, **proc_overrides):
        proc = {
            'init_wait_time': 0.05,
            'execution_window': 0.25,
            'poll_interval': 0.05,
            'scan_on_init': True,
            'scan_new_children': True,
            'child_settle_time': 0.0,
            'max_child_processes': 16,
        }
        proc.update(proc_overrides)
        return {
            'analysis': {
                'process': proc,
                'static': {
                    'yara': {'enabled': False},
                    'checkplz': {'enabled': False},
                    'stringnalyzer': {'enabled': False},
                },
                'dynamic': {
                    'yara': {'enabled': False},
                    'pe_sieve': {'enabled': False},
                    'moneta': {'enabled': False},
                    'patriot': {'enabled': False},
                    'hsb': {'enabled': False},
                    'rededr': {'enabled': False},
                },
            }
        }

    def _patch_psutil(self, table):
        return (
            patch.object(psutil, 'Process', side_effect=lambda pid: _FakeProcess(table, pid)),
            patch.object(psutil, 'process_iter', side_effect=lambda attrs=None: [_FakeIterProc(dict(r)) for r in list(table.values())]),
            patch.object(psutil, 'wait_procs', side_effect=lambda procs, timeout=None: (procs, [])),
        )

    def test_fork_and_exit_during_init_does_not_early_terminate_and_scans_child(self):
        import time as _time
        now = _time.time()
        # Parent PID 100 already exited; child PID 200 is alive!
        table = {
            200: {'pid': 200, 'ppid': 100, 'name': 'hollowed.exe', 'create_time': now + 0.01},
        }
        scanned = []
        cfg = self._base_config(execution_window=0.1)
        mgr = AnalysisManager(cfg)
        mgr.dynamic_analyzers = {'pe_sieve': _DummyPESieve(scanned, {200: 3})}

        fake_popen = MagicMock()
        fake_popen.pid = 100
        fake_popen.communicate.return_value = ('', '')

        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3, patch('app.analyzers.manager.subprocess.Popen', return_value=fake_popen):
            result = mgr.run_dynamic_analysis(r'C:\samples\loader.exe', is_pid=False)

        self.assertNotEqual(result.get('status'), 'early_termination')
        self.assertIn(200, scanned)
        self.assertEqual(result['pe_sieve']['findings']['total_suspicious'], 3)
        self.assertTrue(result['analysis_metadata']['root_exited_early'])
        # Cleanup terminated the surviving child process
        self.assertEqual(table, {})

    def test_early_termination_when_entire_tree_exits(self):
        table = {}  # Root and zero children alive
        cfg = self._base_config(init_wait_time=0.05)
        mgr = AnalysisManager(cfg)

        fake_popen = MagicMock()
        fake_popen.pid = 100

        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3, patch('app.analyzers.manager.subprocess.Popen', return_value=fake_popen):
            result = mgr.run_dynamic_analysis(r'C:\samples\crash.exe', is_pid=False)

        self.assertEqual(result['status'], 'early_termination')
        self.assertTrue(result['analysis_metadata']['early_termination'])

    def test_scans_root_and_child_and_does_not_double_count_on_rescan(self):
        import time as _time
        now = _time.time()
        table = {
            100: {'pid': 100, 'ppid': 1, 'name': 'agent.exe', 'create_time': now},
            200: {'pid': 200, 'ppid': 100, 'name': 'bof_host.exe', 'create_time': now + 0.01},
        }
        scanned = []
        cfg = self._base_config(execution_window=0.15, scan_on_init=True)
        mgr = AnalysisManager(cfg)
        mgr.dynamic_analyzers = {'pe_sieve': _DummyPESieve(scanned, {100: 1, 200: 2})}

        fake_popen = MagicMock()
        fake_popen.pid = 100
        fake_popen.communicate.return_value = ('ok', '')

        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3, patch('app.analyzers.manager.subprocess.Popen', return_value=fake_popen):
            result = mgr.run_dynamic_analysis(r'C:\samples\agent.exe', is_pid=False)

        # Both root (100) and child (200) were scanned, and final scan replaced
        # initial snapshot so total_suspicious is 1 + 2 = 3 (not 6!).
        self.assertIn(100, scanned)
        self.assertIn(200, scanned)
        self.assertEqual(result['pe_sieve']['findings']['total_suspicious'], 3)
        self.assertEqual(len(result['pe_sieve']['per_process']), 2)
        self.assertEqual(result['analysis_metadata']['execution_window'], 0.15)
        self.assertEqual(table, {})

    def test_pid_analysis_scans_children_without_terminating(self):
        import time as _time
        now = _time.time()
        table = {
            500: {'pid': 500, 'ppid': 1, 'name': 'parent.exe', 'create_time': now},
            501: {'pid': 501, 'ppid': 500, 'name': 'child.exe', 'create_time': now + 0.1},
        }
        scanned = []
        cfg = self._base_config()
        mgr = AnalysisManager(cfg)
        mgr.dynamic_analyzers = {'pe_sieve': _DummyPESieve(scanned, {500: 0, 501: 4})}

        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3:
            result = mgr.run_dynamic_analysis('500', is_pid=True)

        self.assertEqual(scanned, [500, 501])
        self.assertEqual(result['pe_sieve']['findings']['total_suspicious'], 4)
        # Live PID analysis must NEVER kill the attached processes
        self.assertIn(500, table)
        self.assertIn(501, table)

    def test_rededr_skips_noisy_system_children_and_filters_by_tracked_pids(self):
        rededr = RedEdrAnalyzer({'analysis': {'dynamic': {'rededr': {}}}})
        rededr._traced_names = ['agent.exe']
        rededr.tool_process = MagicMock()
        rededr.tool_process.poll.return_value = None

        # Ultra-noisy Windows service hosts must never be added to RedEdr
        self.assertFalse(rededr.add_trace_target('svchost.exe'))
        self.assertFalse(rededr.add_trace_target('conhost.exe'))

        # Non-noisy child triggers POST /api/trace/start
        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.__enter__.return_value = fake_resp
        with patch('app.analyzers.dynamic.rededr_analyzer.urllib.request.urlopen', return_value=fake_resp) as mock_open:
            self.assertTrue(rededr.add_trace_target(r'C:\Windows\System32\cmd.exe'))
            self.assertEqual(mock_open.call_count, 1)
            self.assertEqual(rededr._traced_names, ['agent.exe', 'cmd.exe'])
            self.assertTrue(rededr._added_extra_targets)

        # When extra targets were added, get_results(tracked_pids=...) drops
        # unrelated PIDs sharing the child name while keeping tracked PIDs + Defender.
        rededr.collected_output = [
            '{"type":"etw","event":"ImageLoadInfo","processid":200,"etw_pid":200,"imagename":"a.dll"}',
            '{"type":"etw","event":"ImageLoadInfo","processid":9999,"etw_pid":9999,"imagename":"noise.dll"}',
            '{"type":"etw","event":"ThreatFound","etw_provider_name":"Microsoft-Antimalware-Engine","etw_pid":4,"threatname":"Trojan:Win64/Test"}',
        ]
        res = rededr.get_results(tracked_pids={100, 200})
        loaded_images = [img['image_name'] for img in res['findings']['image_loads']]
        self.assertEqual(loaded_images, ['a.dll'])
        self.assertEqual(len(res['findings']['defender_events']), 1)

    def test_dll_uses_console_runner_when_present_and_falls_back_to_rundll32(self):
        import tempfile
        import os

        with tempfile.TemporaryDirectory() as tmpdir:
            fake_runner = os.path.join(tmpdir, 'dll_runner.exe')
            with open(fake_runner, 'wb') as f:
                f.write(b'MZ')

            cfg = self._base_config(dll_runner_path=fake_runner, execution_window=0)
            mgr = AnalysisManager(cfg)
            self.assertEqual(mgr._resolve_dll_runner(), fake_runner)

            # Missing runner falls back cleanly to rundll32.exe
            cfg_missing = self._base_config(
                dll_runner_path=os.path.join(tmpdir, 'missing.exe'),
                execution_window=0,
            )
            mgr_missing = AnalysisManager(cfg_missing)
            with patch('app.analyzers.manager.os.path.isfile', return_value=False):
                self.assertEqual(mgr_missing._resolve_dll_runner(), 'rundll32.exe')

            # Verify Popen command layout for dll_runner.exe (<runner> <dll> <entry> [args...])
            table = {
                300: {'pid': 300, 'ppid': 1, 'name': 'dll_runner.exe', 'create_time': 0.0},
            }
            fake_popen = MagicMock()
            fake_popen.pid = 300
            fake_popen.communicate.return_value = ('', '')
            p1, p2, p3 = self._patch_psutil(table)
            with p1, p2, p3, patch('app.analyzers.manager.subprocess.Popen', return_value=fake_popen) as mock_popen:
                mgr._create_new_process(r'C:\Uploads\sample.dll', ['Run', 'arg1'])
                cmd = mock_popen.call_args[0][0]
                self.assertEqual(cmd, [fake_runner, r'C:\Uploads\sample.dll', 'Run', 'arg1'])

            # Verify fallback command layout for rundll32.exe
            table2 = {
                301: {'pid': 301, 'ppid': 1, 'name': 'rundll32.exe', 'create_time': 0.0},
            }
            fake_popen2 = MagicMock()
            fake_popen2.pid = 301
            p1, p2, p3 = self._patch_psutil(table2)
            with p1, p2, p3, \
                    patch('app.analyzers.manager.os.path.isfile', return_value=False), \
                    patch('app.analyzers.manager.subprocess.Popen', return_value=fake_popen2) as mock_popen2:
                mgr_missing._create_new_process(r'C:\Uploads\sample.dll', ['Run', 'arg1'])
                cmd2 = mock_popen2.call_args[0][0]
                self.assertEqual(cmd2, ['rundll32.exe', r'C:\Uploads\sample.dll,Run', 'arg1'])


if __name__ == '__main__':
    unittest.main()
