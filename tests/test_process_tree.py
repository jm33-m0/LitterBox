"""Unit tests for ProcessTreeTracker (dynamic child-process discovery & cleanup)."""

import unittest
from unittest.mock import patch

from tests._stubs import install_stubs

install_stubs()

import psutil  # noqa: E402
from app.analyzers.dynamic.process_tree import ProcessTreeTracker  # noqa: E402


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
        rec = self._rec()
        rec['terminated'] = True
        if not rec.get('ignore_terminate'):
            self._table.pop(self.pid, None)

    def kill(self):
        rec = self._rec()
        rec['killed'] = True
        self._table.pop(self.pid, None)

    def wait(self, timeout=None):
        if self.pid in self._table:
            raise psutil.TimeoutExpired()
        return 0


class TestProcessTreeTracker(unittest.TestCase):
    def _patch_psutil(self, table):
        def _make_proc(pid):
            return _FakeProcess(table, pid)

        def _iter(attrs=None):
            return [_FakeIterProc(dict(rec)) for rec in list(table.values())]

        def _wait_procs(procs, timeout=None):
            gone, alive = [], []
            for p in procs:
                if p.pid in table:
                    alive.append(p)
                else:
                    gone.append(p)
            return gone, alive

        return (
            patch.object(psutil, 'Process', side_effect=_make_proc),
            patch.object(psutil, 'process_iter', side_effect=_iter),
            patch.object(psutil, 'wait_procs', side_effect=_wait_procs),
        )

    def test_discovers_multilevel_descendants_in_one_refresh(self):
        table = {
            100: {'pid': 100, 'ppid': 1, 'name': 'loader.exe', 'exe': r'C:\loader.exe', 'cmdline': ['loader.exe'], 'create_time': 1000.0},
            200: {'pid': 200, 'ppid': 100, 'name': 'stage2.exe', 'exe': r'C:\stage2.exe', 'cmdline': ['stage2.exe'], 'create_time': 1001.0},
            300: {'pid': 300, 'ppid': 200, 'name': 'cmd.exe', 'exe': r'C:\Windows\System32\cmd.exe', 'cmdline': ['cmd.exe'], 'create_time': 1002.0},
            999: {'pid': 999, 'ppid': 1, 'name': 'unrelated.exe', 'exe': r'C:\unrelated.exe', 'cmdline': [], 'create_time': 1001.5},
        }
        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3:
            tracker = ProcessTreeTracker(100, root_create_time=1000.0)
            discovered = tracker.refresh()

        self.assertEqual([d.pid for d in discovered], [200, 300])
        self.assertEqual(tracker.live_pids(), [100, 200, 300])
        self.assertEqual(tracker.all_pids(), {100, 200, 300})
        self.assertNotIn(999, tracker.all_pids())

    def test_fork_and_exit_keeps_child_alive_and_terminates_orphans(self):
        # Root (PID 100) spawned child (PID 200) and already exited before refresh!
        table = {
            200: {'pid': 200, 'ppid': 100, 'name': 'implant.exe', 'exe': r'C:\implant.exe', 'cmdline': [], 'create_time': 1000.2},
            201: {'pid': 201, 'ppid': 200, 'name': 'worker.exe', 'exe': r'C:\worker.exe', 'cmdline': [], 'create_time': 1000.5, 'ignore_terminate': True},
        }
        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3:
            tracker = ProcessTreeTracker(100, root_create_time=1000.0)
            self.assertFalse(tracker.root_alive())
            discovered = tracker.refresh()
            self.assertEqual([d.pid for d in discovered], [200, 201])
            self.assertTrue(tracker.any_alive())
            self.assertEqual(tracker.live_pids(), [200, 201])

            tracker.terminate_all(timeout=0.1)
            self.assertFalse(tracker.any_alive())
            self.assertEqual(table, {})

    def test_pid_reuse_guard_rejects_preexisting_or_recycled_pids(self):
        table = {
            100: {'pid': 100, 'ppid': 1, 'name': 'loader.exe', 'create_time': 1000.0},
            # Pre-existing process whose ppid happens to equal 100 from an older epoch
            50: {'pid': 50, 'ppid': 100, 'name': 'old.exe', 'create_time': 900.0},
        }
        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3:
            tracker = ProcessTreeTracker(100, root_create_time=1000.0)
            discovered = tracker.refresh()
            self.assertEqual(discovered, [])
            self.assertEqual(tracker.live_pids(), [100])

            # Root exits and OS recycles PID 100 much later
            table[100] = {'pid': 100, 'ppid': 1, 'name': 'reused.exe', 'create_time': 1050.0}
            tracker.refresh()
            self.assertFalse(tracker.root_alive())
            self.assertFalse(tracker.any_alive())

    def test_max_children_caps_live_pids(self):
        table = {100: {'pid': 100, 'ppid': 1, 'name': 'root.exe', 'create_time': 1000.0}}
        for i in range(1, 10):
            table[100 + i] = {
                'pid': 100 + i,
                'ppid': 100,
                'name': f'child{i}.exe',
                'create_time': 1000.0 + i,
            }
        p1, p2, p3 = self._patch_psutil(table)
        with p1, p2, p3:
            tracker = ProcessTreeTracker(100, root_create_time=1000.0, max_children=3)
            tracker.refresh()
            self.assertEqual(tracker.live_pids(), [100, 101, 102, 103])


if __name__ == '__main__':
    unittest.main()
