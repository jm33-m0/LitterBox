# app/analyzers/dynamic/process_tree.py
"""Process-tree discovery and lifecycle tracking for dynamic analysis.

Tracks a spawned (or attached) root PID together with all of its descendant
processes across arbitrary nesting depths. Using `psutil.process_iter` with a
fixed-point PPID sweep means:
  - multi-level trees (root -> child -> grandchild) are discovered in a single
    refresh pass;
  - fork-and-exit payloads (where the parent spawns a child and exits before
    the next poll tick) are still tracked, because Windows retains the exited
    parent's PID in the child's InheritedFromUniqueProcessId (`ppid`);
  - PID reuse is guarded against via `create_time` checks;
  - cleanup terminates all surviving descendants even if the root already
    exited.
"""

from dataclasses import dataclass, field
import logging
import time
from typing import Dict, List, Optional, Set

import psutil


@dataclass
class TrackedProcess:
    pid: int
    ppid: Optional[int]
    name: str
    exe: Optional[str] = None
    cmdline: List[str] = field(default_factory=list)
    create_time: float = 0.0
    discovered_at: float = field(default_factory=time.time)
    is_root: bool = False
    alive: bool = True
    exited_at: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            'pid': self.pid,
            'ppid': self.ppid,
            'name': self.name,
            'exe': self.exe,
            'cmdline': list(self.cmdline),
            'create_time': self.create_time,
            'discovered_at': self.discovered_at,
            'is_root': self.is_root,
            'alive': self.alive,
            'exited_at': self.exited_at,
        }


class ProcessTreeTracker:
    """Tracks a root PID and all descendant processes spawned from it."""

    # Grace window (seconds) when comparing child create_time to root_create_time
    # to absorb minor clock/granularity jitter without accepting pre-existing PIDs.
    _CREATE_TIME_TOLERANCE = 1.0
    # Tolerance when verifying that a tracked PID has not been recycled by the OS.
    _REUSE_TOLERANCE = 2.0

    def __init__(
        self,
        root_pid: int,
        root_create_time: Optional[float] = None,
        max_children: int = 16,
        logger: Optional[logging.Logger] = None,
    ):
        self.root_pid = int(root_pid)
        self.max_children = max(0, int(max_children))
        self.logger = logger or logging.getLogger(__name__)
        self._processes: Dict[int, TrackedProcess] = {}
        self._known_pids: Set[int] = {self.root_pid}

        now = time.time()
        root_info = self._inspect_pid(self.root_pid)
        if root_info is not None:
            self.root_create_time = (
                root_create_time
                if root_create_time is not None
                else (root_info['create_time'] or now)
            )
            self._processes[self.root_pid] = TrackedProcess(
                pid=self.root_pid,
                ppid=root_info['ppid'],
                name=root_info['name'] or f"PID {self.root_pid}",
                exe=root_info['exe'],
                cmdline=root_info['cmdline'],
                create_time=root_info['create_time'] or self.root_create_time,
                discovered_at=now,
                is_root=True,
                alive=True,
            )
        else:
            self.root_create_time = root_create_time if root_create_time is not None else now
            self._processes[self.root_pid] = TrackedProcess(
                pid=self.root_pid,
                ppid=None,
                name=f"PID {self.root_pid}",
                create_time=self.root_create_time,
                discovered_at=now,
                is_root=True,
                alive=False,
                exited_at=now,
            )

    @staticmethod
    def _inspect_pid(pid: int) -> Optional[dict]:
        """Safely gather basic metadata for a single PID, or None if gone."""
        try:
            proc = psutil.Process(pid)
            if not proc.is_running():
                return None
            status_fn = getattr(proc, 'status', None)
            if callable(status_fn):
                try:
                    if status_fn() == getattr(psutil, 'STATUS_ZOMBIE', 'zombie'):
                        return None
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            info = {}
            for attr, default in (
                ('ppid', None),
                ('name', ''),
                ('exe', None),
                ('cmdline', []),
                ('create_time', 0.0),
            ):
                try:
                    val = getattr(proc, attr)()
                    info[attr] = val if val is not None else default
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    info[attr] = default
            if not isinstance(info['cmdline'], list):
                info['cmdline'] = list(info['cmdline']) if info['cmdline'] else []
            return info
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def _collect_system_snapshot(self) -> Dict[int, dict]:
        """Single O(N) sweep of live OS processes."""
        snapshot: Dict[int, dict] = {}
        attrs = ['pid', 'ppid', 'name', 'exe', 'cmdline', 'create_time', 'status']
        zombie_status = getattr(psutil, 'STATUS_ZOMBIE', 'zombie')
        for proc in psutil.process_iter(attrs):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            if not info:
                continue
            pid = info.get('pid')
            if pid is None:
                continue
            if info.get('status') == zombie_status:
                continue
            cmdline = info.get('cmdline')
            snapshot[int(pid)] = {
                'pid': int(pid),
                'ppid': info.get('ppid'),
                'name': info.get('name') or f"PID {pid}",
                'exe': info.get('exe'),
                'cmdline': list(cmdline) if isinstance(cmdline, (list, tuple)) else [],
                'create_time': float(info.get('create_time') or 0.0),
            }
        return snapshot

    def refresh(self) -> List[TrackedProcess]:
        """Refresh liveness for all tracked processes and discover new descendants.

        Returns the list of newly discovered child `TrackedProcess` entries.
        """
        now = time.time()
        live_map = self._collect_system_snapshot()
        newly_discovered: List[TrackedProcess] = []

        # 1. Fixed-point discovery: any live process whose ppid is in
        #    self._known_pids (and whose create_time proves it is not a
        #    pre-existing unrelated process from before root started) belongs
        #    to our process tree.
        changed = True
        while changed:
            changed = False
            for pid, info in live_map.items():
                if pid in self._known_pids:
                    continue
                ppid = info.get('ppid')
                if ppid not in self._known_pids:
                    continue
                ctime = info.get('create_time') or 0.0
                if ctime and ctime < self.root_create_time - self._CREATE_TIME_TOLERANCE:
                    continue
                rec = TrackedProcess(
                    pid=pid,
                    ppid=ppid,
                    name=info['name'],
                    exe=info['exe'],
                    cmdline=info['cmdline'],
                    create_time=ctime or now,
                    discovered_at=now,
                    is_root=False,
                    alive=True,
                )
                self._processes[pid] = rec
                self._known_pids.add(pid)
                newly_discovered.append(rec)
                changed = True
                self.logger.debug(
                    f"Discovered child process: {rec.name} (PID {rec.pid}, PPID {rec.ppid})"
                )

        # 2. Update liveness and refresh metadata for all tracked processes.
        for pid, rec in self._processes.items():
            info = live_map.get(pid)
            if info is None:
                if rec.alive:
                    rec.alive = False
                    rec.exited_at = now
                continue

            # Guard against OS PID reuse: if a tracked process exited and a new
            # process grabbed the same PID with a significantly later create_time,
            # treat the tracked process as exited.
            live_ctime = info.get('create_time') or 0.0
            if (
                rec.create_time
                and live_ctime
                and abs(live_ctime - rec.create_time) > self._REUSE_TOLERANCE
            ):
                if rec.alive:
                    rec.alive = False
                    rec.exited_at = now
                continue

            if not rec.alive and rec.exited_at is not None:
                # Already confirmed exited; do not resurrect.
                continue

            rec.alive = True
            if info.get('name') and (not rec.name or rec.name.startswith('PID ')):
                rec.name = info['name']
            if info.get('exe') and not rec.exe:
                rec.exe = info['exe']
            if info.get('cmdline') and not rec.cmdline:
                rec.cmdline = info['cmdline']
            if info.get('ppid') is not None and rec.ppid is None:
                rec.ppid = info['ppid']

        newly_discovered.sort(key=lambda r: (r.create_time, r.pid))
        return newly_discovered

    def root_alive(self) -> bool:
        root = self._processes.get(self.root_pid)
        return bool(root and root.alive)

    def any_alive(self) -> bool:
        return any(rec.alive for rec in self._processes.values())

    def get(self, pid: int) -> Optional[TrackedProcess]:
        return self._processes.get(int(pid))

    def all_pids(self) -> Set[int]:
        return set(self._known_pids)

    def live_processes(
        self,
        include_root: bool = True,
        max_count: Optional[int] = None,
    ) -> List[TrackedProcess]:
        """Return live tracked processes ordered root-first, then children by create_time."""
        result: List[TrackedProcess] = []
        root = self._processes.get(self.root_pid)
        if include_root and root and root.alive:
            result.append(root)

        children = [
            rec
            for rec in self._processes.values()
            if not rec.is_root and rec.alive
        ]
        children.sort(key=lambda r: (r.create_time, r.pid))

        child_cap = self.max_children
        if max_count is not None:
            remaining = max(0, max_count - len(result))
            child_cap = min(child_cap, remaining)
        result.extend(children[:child_cap])
        return result

    def live_pids(
        self,
        include_root: bool = True,
        max_count: Optional[int] = None,
    ) -> List[int]:
        return [rec.pid for rec in self.live_processes(include_root=include_root, max_count=max_count)]

    def snapshot(self) -> List[dict]:
        """Return a deterministic JSON-serializable snapshot of the full process tree."""
        ordered = []
        root = self._processes.get(self.root_pid)
        if root is not None:
            ordered.append(root)
        children = [rec for rec in self._processes.values() if not rec.is_root]
        children.sort(key=lambda r: (r.create_time, r.pid))
        ordered.extend(children)
        return [rec.to_dict() for rec in ordered]

    def terminate_all(self, timeout: float = 3.0) -> None:
        """Terminate all live tracked processes (children first, then root).

        Works even when the root process has already exited.
        """
        try:
            self.refresh()
        except Exception as exc:
            self.logger.debug(f"ProcessTreeTracker.terminate_all refresh failed: {exc}")

        live = [rec for rec in self._processes.values() if rec.alive]
        if not live:
            return

        # Terminate newest descendants first, root last.
        live.sort(key=lambda r: (r.is_root, -r.create_time, -r.pid))

        procs: List[psutil.Process] = []
        for rec in live:
            try:
                proc = psutil.Process(rec.pid)
                # Double-check create_time before terminating so we never kill a recycled PID.
                try:
                    live_ctime = proc.create_time()
                    if (
                        rec.create_time
                        and live_ctime
                        and abs(live_ctime - rec.create_time) > self._REUSE_TOLERANCE
                    ):
                        rec.alive = False
                        continue
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                if proc.is_running():
                    self.logger.debug(
                        f"Terminating tracked process: {rec.name} (PID {rec.pid}, is_root={rec.is_root})"
                    )
                    proc.terminate()
                    procs.append(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                self.logger.debug(f"Could not terminate PID {rec.pid}: {exc}")

        if not procs:
            return

        wait_procs = getattr(psutil, 'wait_procs', None)
        if callable(wait_procs):
            try:
                _, still_alive = wait_procs(procs, timeout=timeout)
            except Exception:
                still_alive = procs
        else:
            still_alive = []
            deadline = time.monotonic() + timeout
            for proc in procs:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    proc.wait(timeout=remaining)
                except psutil.TimeoutExpired:
                    still_alive.append(proc)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

        for proc in still_alive:
            try:
                if proc.is_running():
                    self.logger.debug(f"Force killing tracked process PID {proc.pid}")
                    proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        now = time.time()
        for rec in live:
            rec.alive = False
            if rec.exited_at is None:
                rec.exited_at = now
