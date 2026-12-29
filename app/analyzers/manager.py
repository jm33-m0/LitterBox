# app/analyzers/manager.py

import logging
import os
import subprocess
import time
import psutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Type, Optional, Tuple
from abc import ABC, abstractmethod

# Import analyzers
from .static.yara_analyzer import YaraStaticAnalyzer
from .static.checkplz_analyzer import CheckPlzAnalyzer
from .static.stringnalyzer_analyzer import StringsAnalyzer
from .dynamic.yara_analyzer import YaraDynamicAnalyzer
from .dynamic.pe_sieve_analyzer import PESieveAnalyzer
from .dynamic.moneta_analyzer import MonetaAnalyzer
from .dynamic.patriot_analyzer import PatriotAnalyzer
from .dynamic.hsb_analyzer import HSBAnalyzer
from .dynamic.rededr_analyzer import RedEdrAnalyzer
from .dynamic.process_tree import ProcessTreeTracker, TrackedProcess
from .dynamic.result_merger import merge_tool_results


class BaseAnalyzer(ABC):
    @abstractmethod
    def analyze(self, target):
        pass

    @abstractmethod
    def get_results(self):
        pass


class AnalysisManager:
    # Define analyzer mappings
    STATIC_ANALYZERS = {
        'yara': YaraStaticAnalyzer,
        'checkplz': CheckPlzAnalyzer,
        'stringnalyzer': StringsAnalyzer
    }

    DYNAMIC_ANALYZERS = {
        'yara': YaraDynamicAnalyzer,
        'pe_sieve': PESieveAnalyzer,
        'moneta': MonetaAnalyzer,
        'patriot': PatriotAnalyzer,
        'hsb': HSBAnalyzer,
        'rededr': RedEdrAnalyzer
    }

    # Analyzers that must run serially AFTER the parallel batch finishes.
    # HSB (Hunt-Sleeping-Beacons) measures the target's sleep / thread
    # timing — concurrent inspection by PE-Sieve / Moneta / Patriot
    # opens handles, walks VAD, and can briefly suspend threads, which
    # would distort the timing pattern HSB observes. Run it solo at the
    # end so its measurements are clean.
    _SERIAL_DYNAMIC_ANALYZERS = frozenset({'hsb'})

    def __init__(self, config: dict, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger(__name__)
        self.logger.debug("Initializing AnalysisManager")
        self.config = config
        self.static_analyzers: Dict[str, BaseAnalyzer] = {}
        self.dynamic_analyzers: Dict[str, BaseAnalyzer] = {}
        
        self._initialize_analyzers()

    def _initialize_analyzer(self, name: str, analyzer_class: Type[BaseAnalyzer], config_section: dict) -> Optional[BaseAnalyzer]:
        if not config_section.get('enabled', False):
            self.logger.debug(f"Analyzer {name} is disabled in config")
            return None

        self.logger.debug(f"Initializing {name}")
        try:
            analyzer = analyzer_class(self.config)
            self.logger.debug(f"{name} initialized successfully")
            return analyzer
        except Exception as e:
            self.logger.error(f"Failed to initialize {name}: {e}", exc_info=True)
            return None

    def _initialize_analyzers(self):
        self.logger.debug("Beginning analyzer initialization")
        
        # Initialize static analyzers
        static_config = self.config['analysis']['static']
        for name, analyzer_class in self.STATIC_ANALYZERS.items():
            if analyzer := self._initialize_analyzer(name, analyzer_class, static_config[name]):
                self.static_analyzers[name] = analyzer

        # Initialize dynamic analyzers
        dynamic_config = self.config['analysis']['dynamic']
        for name, analyzer_class in self.DYNAMIC_ANALYZERS.items():
            if analyzer := self._initialize_analyzer(name, analyzer_class, dynamic_config[name]):
                self.dynamic_analyzers[name] = analyzer

        self.logger.debug(f"Initialized static analyzers: {list(self.static_analyzers.keys())}")
        self.logger.debug(f"Initialized dynamic analyzers: {list(self.dynamic_analyzers.keys())}")
        self.logger.debug("Analyzer initialization completed")

    def _run_analyzers(self, analyzers: Dict[str, BaseAnalyzer], target, analysis_type: str) -> dict:
        """Run a group of analyzers and return their findings keyed by name.

        Static analyzers all run in parallel — they're independent
        subprocesses operating on the same on-disk file with their own
        output dirs / stdout. Wall time drops from sum(tools) to
        max(tools).

        Dynamic analyzers split into two groups: parallel-safe (yara,
        pe_sieve, moneta, patriot — read-only IOC scanners) and serial
        (anything in `_SERIAL_DYNAMIC_ANALYZERS`, currently just hsb,
        whose sleep-timing measurements are perturbed by concurrent
        process inspection from the others). The serial group runs AFTER
        the parallel batch completes so HSB sees a quiescent target.

        Each analyzer is wrapped so a single failure can't bring down
        the rest of the group — the failed entry gets a
        `{status: 'error', error: ...}` envelope and the others keep
        running.
        """
        results = {}
        if not analyzers:
            self.logger.warning(f"No {analysis_type} analyzers are enabled")
            return results

        # For dynamic analysis, verify process exists first
        if analysis_type == 'dynamic':
            if not self._validate_dynamic_target(target):
                return {'status': 'error', 'error': 'Process does not exist or is not running'}

        # Partition into parallel + serial groups. Static is fully
        # parallel; dynamic respects the _SERIAL_DYNAMIC_ANALYZERS set.
        if analysis_type == 'dynamic':
            parallel = {n: a for n, a in analyzers.items() if n not in self._SERIAL_DYNAMIC_ANALYZERS}
            serial   = {n: a for n, a in analyzers.items() if n in self._SERIAL_DYNAMIC_ANALYZERS}
        else:
            parallel = dict(analyzers)
            serial   = {}

        self.logger.debug(
            f"Running {analysis_type} analyzers — parallel: {list(parallel)}, "
            f"serial: {list(serial)}"
        )

        if parallel:
            results.update(self._run_in_parallel(parallel, target))
        for name, analyzer in serial.items():
            results[name] = self._run_one(name, analyzer, target)

        return results

    def _instantiate_for_run(self, analyzer: BaseAnalyzer) -> BaseAnalyzer:
        """Return a fresh analyzer instance for one (tool, target) scan so
        concurrent multi-PID scans never clobber shared `self.pid` /
        `self.results` state on the long-lived manager instances."""
        cls = type(analyzer)
        if cls in self.DYNAMIC_ANALYZERS.values() or cls in self.STATIC_ANALYZERS.values():
            try:
                return cls(self.config)
            except Exception:
                return analyzer
        return analyzer

    def _run_one(self, name: str, analyzer: BaseAnalyzer, target) -> dict:
        """Run one analyzer, catching exceptions so a single failure
        doesn't take down the rest of the batch. Logs start + completion
        with per-tool wall time so the operator can see progress in the
        debug log."""
        self.logger.debug(f"Running {name} on target {target}")
        t0 = time.monotonic()
        instance = self._instantiate_for_run(analyzer)
        try:
            instance.analyze(target)
            result = instance.get_results()
        except Exception as e:
            self.logger.error(f"Error in {name} (target {target}): {str(e)}")
            result = {'status': 'error', 'error': str(e)}
        elapsed = time.monotonic() - t0
        self.logger.debug(f"{name} (target {target}) finished in {elapsed:.2f}s")
        return result

    def _run_in_parallel(self, analyzers: Dict[str, BaseAnalyzer], target) -> dict:
        """Drive `analyzers` concurrently via a thread pool sized to the
        batch. All analyzers shell out to subprocesses, so the GIL doesn't
        bottleneck wall time — this gets us roughly max(per-tool wall
        time) instead of sum(per-tool wall time)."""
        results: Dict[str, dict] = {}
        max_workers = min(len(analyzers), 8) or 1
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix='analyzer') as pool:
            futures = {pool.submit(self._run_one, name, a, target): name
                       for name, a in analyzers.items()}
            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    results[name] = fut.result()
                except Exception as e:
                    # _run_one already swallows exceptions; this is the
                    # belt-and-braces path for anything that escapes it.
                    self.logger.error(f"Error in {name}: {str(e)}")
                    results[name] = {'status': 'error', 'error': str(e)}
        self.logger.debug(
            f"Parallel batch finished in {time.monotonic() - t0:.2f}s: {list(results)}"
        )
        return results

    def _validate_dynamic_target(self, target) -> bool:
        """Validate that the target process exists for dynamic analysis"""
        try:
            process = psutil.Process(int(target))
            return process.is_running()
        except (ValueError, psutil.NoSuchProcess):
            self.logger.error(f"Process {target} does not exist")
            return False

    def _create_metadata(self, start_time: float, **kwargs) -> dict:
        """Create analysis metadata with common fields"""
        metadata = {
            'total_duration': time.time() - start_time,
            'timestamp': time.time()
        }
        metadata.update(kwargs)
        return metadata

    def run_static_analysis(self, file_path: str) -> dict:
        start_time = time.time()
        
        try:
            results = self._run_analyzers(self.static_analyzers, file_path, 'static')
            results['analysis_metadata'] = self._create_metadata(start_time)
            
        except Exception as e:
            self.logger.error(f"Error during static analysis: {str(e)}", exc_info=True)
            results = {'analysis_metadata': self._create_metadata(start_time, error=str(e))}
        
        self.logger.debug(f"Static analysis completed in {time.time() - start_time:.2f} seconds")
        return results

    def _scan_pids(
        self,
        analyzers: Dict[str, BaseAnalyzer],
        proc_records: List[TrackedProcess],
        pid_results_store: Dict[int, Tuple[dict, Dict[str, dict]]],
        include_serial: bool = True,
    ) -> None:
        """Run `analyzers` across every live process in `proc_records`,
        updating `pid_results_store[pid] = (proc_dict, {tool: result})`.

        For each PID:
          - Parallel-safe scanners (`yara`, `pe_sieve`, `moneta`, `patriot`)
            run concurrently.
          - Serial scanners (`hsb`) run after the parallel batch when
            `include_serial=True`.
          - If a later rescan fails because the PID exited mid-scan, any
            earlier `completed` snapshot for that `(pid, tool)` is preserved;
            otherwise the newer `completed` snapshot replaces the older one so
            counters are never double-counted.
        """
        if not analyzers or not proc_records:
            return

        parallel = {n: a for n, a in analyzers.items() if n not in self._SERIAL_DYNAMIC_ANALYZERS}
        serial = (
            {n: a for n, a in analyzers.items() if n in self._SERIAL_DYNAMIC_ANALYZERS}
            if include_serial
            else {}
        )

        for rec in proc_records:
            pid = rec.pid
            proc_dict = rec.to_dict()
            if not self._validate_dynamic_target(pid):
                self.logger.debug(f"Skipping scan for PID {pid} ({rec.name}): already exited")
                continue

            self.logger.debug(
                f"Scanning {'root' if rec.is_root else 'child'} process "
                f"{rec.name} (PID {pid}) — parallel={list(parallel)}, serial={list(serial)}"
            )
            new_tool_results: Dict[str, dict] = {}
            if parallel:
                new_tool_results.update(self._run_in_parallel(parallel, pid))
            for name, analyzer in serial.items():
                if not self._validate_dynamic_target(pid):
                    self.logger.debug(f"PID {pid} exited before serial analyzer {name}")
                    break
                new_tool_results[name] = self._run_one(name, analyzer, pid)

            existing_proc, existing_tools = pid_results_store.get(pid, (proc_dict, {}))
            merged_tools = dict(existing_tools)
            for tool_name, tool_res in new_tool_results.items():
                prev = merged_tools.get(tool_name)
                if (
                    prev is not None
                    and prev.get('status') == 'completed'
                    and tool_res.get('status') != 'completed'
                ):
                    # Preserve earlier clean snapshot if process died mid-rescan.
                    continue
                merged_tools[tool_name] = tool_res
            pid_results_store[pid] = (proc_dict, merged_tools)

    def _merge_pid_results(
        self,
        analyzers: Dict[str, BaseAnalyzer],
        pid_results_store: Dict[int, Tuple[dict, Dict[str, dict]]],
        tracker: ProcessTreeTracker,
    ) -> dict:
        """Aggregate per-PID scanner results into top-level per-tool dicts."""
        ordered_pids = [p['pid'] for p in tracker.snapshot() if p['pid'] in pid_results_store]
        for pid in pid_results_store:
            if pid not in ordered_pids:
                ordered_pids.append(pid)

        merged: Dict[str, dict] = {}
        for tool_name in analyzers:
            entries = []
            for pid in ordered_pids:
                proc_dict, tool_map = pid_results_store[pid]
                if tool_name in tool_map:
                    entries.append((proc_dict, tool_map[tool_name]))
            merged[tool_name] = merge_tool_results(tool_name, entries)
        return merged

    def run_dynamic_analysis(
        self,
        target,
        is_pid: bool = False,
        cmd_args: list = None,
        exec_timeout: Optional[int] = None,
    ) -> dict:
        self.logger.debug(
            f"Starting dynamic analysis - Target: {target}, is_pid: {is_pid}, "
            f"args: {cmd_args}, exec_timeout: {exec_timeout}"
        )
        start_time = time.time()
        
        try:
            if is_pid:
                return self._run_pid_analysis(target, start_time)
            else:
                return self._run_file_analysis(
                    target, cmd_args, start_time, exec_timeout=exec_timeout
                )
                
        except Exception as e:
            self.logger.error(f"Error during dynamic analysis: {str(e)}", exc_info=True)
            return self._create_error_result(start_time, str(e), cmd_args)

    def _run_pid_analysis(self, target: str, start_time: float) -> dict:
        """Handle PID-based analysis across the target PID and its children."""
        try:
            process, pid = self._validate_process(target, True)
            proc_cfg = self.config.get('analysis', {}).get('process', {})
            max_children = int(proc_cfg.get('max_child_processes', 16))
            tracker = ProcessTreeTracker(pid, max_children=max_children, logger=self.logger)
            tracker.refresh()

            regular_analyzers = {k: v for k, v in self.dynamic_analyzers.items() if k != 'rededr'}
            pid_results_store: Dict[int, Tuple[dict, Dict[str, dict]]] = {}
            live = tracker.live_processes()
            if not live:
                return self._create_error_result(start_time, 'Process does not exist or is not running')

            self._scan_pids(regular_analyzers, live, pid_results_store, include_serial=True)
            results = self._merge_pid_results(regular_analyzers, pid_results_store, tracker)
            if 'rededr' in self.dynamic_analyzers:
                results['rededr'] = {}

            scanned_pids = [
                {
                    'pid': pid_results_store[p][0]['pid'],
                    'ppid': pid_results_store[p][0]['ppid'],
                    'name': pid_results_store[p][0]['name'],
                    'is_root': pid_results_store[p][0]['is_root'],
                }
                for p in pid_results_store
            ]
            results['analysis_metadata'] = self._create_metadata(
                start_time,
                cmd_args=[],
                root_pid=pid,
                scanned_pids=scanned_pids,
                process_tree=tracker.snapshot(),
            )
            return results
        except Exception as e:
            return self._create_error_result(start_time, str(e))

    def _run_file_analysis(
        self,
        target: str,
        cmd_args: list,
        start_time: float,
        exec_timeout: Optional[int] = None,
    ) -> dict:
        """Handle file-based analysis with RedEdr, execution window, and
        full process-tree (parent + children) scanning.

        Both RedEdr cleanup and full process-tree termination run in `finally`
        so neither an orphaned RedEdr nor orphaned child processes can outlive
        a crashed/early-terminated payload.
        """
        results = {}
        process = None
        rededr = None
        tracker: Optional[ProcessTreeTracker] = None
        response = None

        proc_cfg = self.config.get('analysis', {}).get('process', {})
        execution_window = float(
            exec_timeout if exec_timeout is not None else proc_cfg.get('execution_window', 0)
        )
        poll_interval = max(0.1, float(proc_cfg.get('poll_interval', 0.5)))
        scan_on_init = bool(proc_cfg.get('scan_on_init', True))
        scan_new_children = bool(proc_cfg.get('scan_new_children', True))
        child_settle_time = max(0.0, float(proc_cfg.get('child_settle_time', 2.0)))
        max_children = int(proc_cfg.get('max_child_processes', 16))

        try:
            # 1. Start RedEdr if enabled
            rededr = self._initialize_rededr(target, results)

            # 2. Spawn process, track full tree, and wait init_wait_time
            spawn_mono = time.monotonic()
            try:
                process, pid, tracker = self._create_new_process(
                    target, cmd_args, max_children=max_children, rededr=rededr
                )
            except Exception as e:
                response = self._handle_process_startup_error(e, start_time, cmd_args)
                return response

            root_exited_early = not tracker.root_alive()
            if root_exited_early:
                self.logger.info(
                    f"Root PID {pid} exited during init while child process(es) "
                    f"{tracker.live_pids(include_root=False)} remain active; continuing analysis"
                )

            regular_analyzers = {k: v for k, v in self.dynamic_analyzers.items() if k != 'rededr'}
            pid_results_store: Dict[int, Tuple[dict, Dict[str, dict]]] = {}

            # 3a. Optional baseline scan right after init_wait_time (catches
            #     short-lived samples that exit before execution_window ends).
            if scan_on_init and regular_analyzers:
                tracker.refresh()
                self._sync_rededr_children(rededr, tracker)
                self._scan_pids(
                    regular_analyzers,
                    tracker.live_processes(),
                    pid_results_store,
                    include_serial=True,
                )

            # 3b. Hold process tree alive for the runtime validation window,
            #     discovering new children (and optionally scanning settled
            #     children before they exit). Exits early if the entire tree dies.
            self._wait_for_execution_window(
                tracker=tracker,
                spawn_mono=spawn_mono,
                execution_window=execution_window,
                poll_interval=poll_interval,
                rededr=rededr,
                regular_analyzers=regular_analyzers,
                pid_results_store=pid_results_store,
                scan_new_children=scan_new_children,
                child_settle_time=child_settle_time,
                max_children=max_children,
            )
            actual_execution_time = round(time.monotonic() - spawn_mono, 2)

            # 3c. Final post-validation scan across all currently live PIDs
            #     (replaces per-PID snapshots with the richer post-validation
            #     state while preserving earlier snapshots of exited children).
            tracker.refresh()
            self._sync_rededr_children(rededr, tracker)
            final_live = tracker.live_processes()
            if final_live and regular_analyzers:
                need_final_scan = (
                    execution_window > 0
                    or not scan_on_init
                    or any(rec.pid not in pid_results_store for rec in final_live)
                )
                if need_final_scan:
                    self._scan_pids(
                        regular_analyzers,
                        final_live,
                        pid_results_store,
                        include_serial=True,
                    )

            if regular_analyzers:
                results.update(self._merge_pid_results(regular_analyzers, pid_results_store, tracker))

            # 4. Terminate the process tree and capture root stdout/stderr
            results['process_output'] = self._capture_process_output(process, tracker=tracker)

            # 5. Get RedEdr results — cleanup is unconditional, in finally.
            if rededr:
                self.logger.debug("Getting RedEdr events")
                results['rededr'] = rededr.get_results(tracked_pids=tracker.all_pids())

            scanned_pids = [
                {
                    'pid': pid_results_store[p][0]['pid'],
                    'ppid': pid_results_store[p][0]['ppid'],
                    'name': pid_results_store[p][0]['name'],
                    'is_root': pid_results_store[p][0]['is_root'],
                }
                for p in pid_results_store
            ]
            results['analysis_metadata'] = self._create_metadata(
                start_time,
                early_termination=False,
                analysis_started=True,
                cmd_args=cmd_args or [],
                root_pid=pid,
                root_exited_early=root_exited_early,
                execution_window=execution_window,
                actual_execution_time=actual_execution_time,
                scanned_pids=scanned_pids,
                process_tree=tracker.snapshot(),
            )
            response = results
            return response

        except Exception as e:
            response = self._create_error_result(start_time, str(e), cmd_args)
            return response

        finally:
            # Always terminate any surviving processes in the tracked tree so
            # orphaned children never outlive an error or early return.
            if tracker is not None:
                try:
                    tracker.terminate_all()
                except Exception as e:
                    self.logger.error(f"Error during process-tree cleanup: {e}")
            elif process is not None:
                try:
                    self._cleanup_process(process, False)
                except Exception as e:
                    self.logger.error(f"Error during fallback process cleanup: {e}")

            # Always tear down RedEdr — even on early return / exception —
            # so a crashed payload never leaves an orphaned RedEdr process.
            if rededr is not None:
                if isinstance(response, dict) and 'rededr' not in response:
                    try:
                        tracked = tracker.all_pids() if tracker is not None else None
                        response['rededr'] = rededr.get_results(tracked_pids=tracked)
                    except Exception as e:
                        self.logger.error(f"Failed to capture partial RedEdr telemetry: {e}")
                try:
                    self._cleanup_rededr(rededr)
                except Exception as e:
                    self.logger.error(f"Error during RedEdr cleanup: {e}")

    def _sync_rededr_children(self, rededr, tracker: ProcessTreeTracker) -> None:
        """Best-effort register all discovered child image names with RedEdr."""
        if rededr is None or not hasattr(rededr, 'add_trace_target'):
            return
        for rec in tracker.live_processes(include_root=False):
            if rec.name:
                rededr.add_trace_target(rec.name)

    def _wait_for_execution_window(
        self,
        tracker: ProcessTreeTracker,
        spawn_mono: float,
        execution_window: float,
        poll_interval: float,
        rededr,
        regular_analyzers: Dict[str, BaseAnalyzer],
        pid_results_store: Dict[int, Tuple[dict, Dict[str, dict]]],
        scan_new_children: bool,
        child_settle_time: float,
        max_children: int,
    ) -> None:
        """Keep the process tree alive until `execution_window` elapses from
        `spawn_mono` or the entire process tree exits naturally.

        Continuously polls `tracker.refresh()`, notifies RedEdr of new child
        names, and opportunistically scans settled child processes with the
        parallel read-only scanners so transient children are captured even if
        they exit before the window ends.
        """
        if execution_window <= 0:
            return

        deadline = spawn_mono + execution_window
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return

        self.logger.debug(
            f"Holding process tree alive for up to {remaining:.1f}s "
            f"(execution_window={execution_window:.0f}s)"
        )
        # Track monotonic discovery time for newly observed children so we wait
        # `child_settle_time` before scanning them.
        child_first_seen: Dict[int, float] = {}
        for rec in tracker.live_processes(include_root=False):
            child_first_seen[rec.pid] = time.monotonic()

        while time.monotonic() < deadline:
            new_children = tracker.refresh()
            now_mono = time.monotonic()

            for child in new_children:
                child_first_seen.setdefault(child.pid, now_mono)
                if rededr is not None and hasattr(rededr, 'add_trace_target'):
                    rededr.add_trace_target(child.name)

            if not tracker.any_alive():
                self.logger.debug(
                    f"Entire process tree exited after {now_mono - spawn_mono:.1f}s; "
                    f"ending execution window early"
                )
                return

            if scan_new_children and regular_analyzers:
                scanned_child_count = sum(
                    1 for pid, (pinfo, _) in pid_results_store.items()
                    if not pinfo.get('is_root')
                )
                if scanned_child_count < max_children:
                    ready_children = []
                    for rec in tracker.live_processes(include_root=False):
                        if rec.pid in pid_results_store:
                            continue
                        seen_at = child_first_seen.setdefault(rec.pid, now_mono)
                        if now_mono - seen_at >= child_settle_time:
                            ready_children.append(rec)
                            if scanned_child_count + len(ready_children) >= max_children:
                                break
                    if ready_children:
                        # Parallel scanners only during mid-window to keep the
                        # poll loop responsive; HSB runs in the final pass.
                        self._scan_pids(
                            regular_analyzers,
                            ready_children,
                            pid_results_store,
                            include_serial=False,
                        )

            sleep_for = min(poll_interval, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                time.sleep(sleep_for)

    def _initialize_rededr(self, target: str, results: dict):
        """Initialize RedEdr if enabled.

        Blocks until RedEdr logs that all providers are attached. ETW-only
        startup is typically 1-3s; the first --etwti run also provisions the
        PPL service. `analysis.dynamic.rededr.startup_timeout` (default 120s)
        bounds the wait and surfaces a diagnostic instead of hanging.
        """
        rededr_config = self.config['analysis']['dynamic'].get('rededr', {})
        if not rededr_config.get('enabled'):
            return None

        self.logger.debug("Initializing RedEdr analyzer")
        try:
            # For DLL targets we launch via our dialog-free console DLL runner
            # (`Utils/dll_runner/dll_runner.exe`, falling back to `rundll32.exe`
            # if absent). RedEdr's --trace filter takes a process name, so trace
            # the host executable running the DLL.
            if target.lower().endswith('.dll'):
                target_name = os.path.basename(self._resolve_dll_runner().replace('\\', '/'))
            else:
                target_name = target.split('\\')[-1]
            rededr = RedEdrAnalyzer(self.config)
            if not rededr.start_tool(target_name):
                self.logger.error("Failed to start RedEdr")
                results['rededr'] = {'status': 'error', 'error': 'Failed to start tool'}
                return None

            ready_start = time.monotonic()
            timeout = rededr_config.get('startup_timeout', 120)
            signaled = rededr.wait_for_ready(timeout=timeout)
            elapsed = time.monotonic() - ready_start
            if signaled and rededr.is_ready():
                self.logger.debug(
                    f"RedEdr ready in {elapsed:.2f}s (all requested sources attached)"
                )
                return rededr

            # Either the reader thread unblocked because RedEdr exited before
            # signaling readiness, the startup timeout elapsed, or RedEdr
            # logged a fatal subsystem failure. Capture whatever output we
            # collected for diagnostics.
            if getattr(rededr, 'startup_error', None):
                reason = f"RedEdr startup failed: {rededr.startup_error}"
            elif signaled:
                reason = f"RedEdr exited after {elapsed:.2f}s without signaling readiness"
            else:
                reason = f"RedEdr did not signal readiness within {timeout}s"
            self.logger.error(reason)
            try:
                rededr.cleanup()
            except Exception:
                pass
            tail = '\n'.join(rededr.collected_output[-20:]) if rededr.collected_output else ''
            results['rededr'] = {
                'status': 'error',
                'error': reason,
                'last_output': tail,
            }
            return None
        except Exception as e:
            self.logger.error(f"Error initializing RedEdr: {e}")
            results['rededr'] = {'status': 'error', 'error': str(e)}
            return None

    def _cleanup_rededr(self, rededr):
        """Cleanup RedEdr analyzer"""
        self.logger.debug("Cleaning up RedEdr")
        try:
            rededr.cleanup()
        except Exception as e:
            self.logger.error(f"Error cleaning up RedEdr: {e}")

    def _capture_process_output(self, process, tracker: Optional[ProcessTreeTracker] = None) -> dict:
        """Terminate any still-running process tree and capture root output."""
        if not process:
            return {'had_output': False, 'error': 'No process to capture output from'}

        self.logger.debug("Capturing process output")
        # Terminate surviving descendants before draining stdout/stderr so
        # children that inherited pipe handles cannot block communicate().
        if tracker is not None and tracker.any_alive():
            self.logger.debug("Stopping tracked process tree before draining output")
            tracker.terminate_all()
            killed = True
        else:
            killed = False

        try:
            stdout, stderr = process.communicate(timeout=5 if killed else 1)
            out = {
                'stdout': stdout.strip() if stdout else '',
                'stderr': stderr.strip() if stderr else '',
                'had_output': bool((stdout or '').strip() or (stderr or '').strip()),
                'output_truncated': False,
            }
            if killed:
                out['note'] = 'Process tree terminated after execution window'
            return out
        except subprocess.TimeoutExpired:
            self.logger.debug("Output capture timed out; force killing process tree")
            if tracker is not None:
                tracker.terminate_all(timeout=1.0)
            self._cleanup_process(process, False)
            try:
                stdout, stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                stdout, stderr = '', ''
            return {
                'stdout': stdout.strip() if stdout else '',
                'stderr': stderr.strip() if stderr else '',
                'had_output': bool((stdout or '').strip() or (stderr or '').strip()),
                'output_truncated': False,
                'note': 'Process killed after timeout',
            }
        except Exception as e:
            self.logger.error(f"Error capturing process output: {e}")
            return {'error': str(e), 'had_output': False, 'output_truncated': False}

    def _handle_process_startup_error(self, error: Exception, start_time: float, cmd_args: list) -> dict:
        """Handle errors during process startup"""
        error_msg = str(error)
        self.logger.error(f"Process startup failed: {error_msg}")
        
        if "terminated after" in error_msg:
            init_wait = self.config.get('analysis', {}).get('process', {}).get('init_wait_time', 5)
            return {
                'status': 'early_termination',
                'error': {
                    'message': f'Process terminated before initialization period ({init_wait}s)',
                    'details': error_msg,
                    'termination_time': error_msg.split('terminated after ')[1].split(' seconds')[0],
                    'cmd_args': cmd_args or []
                },
                'analysis_metadata': self._create_metadata(
                    start_time, 
                    early_termination=True, 
                    analysis_started=False, 
                    cmd_args=cmd_args or []
                )
            }
        else:
            return self._create_error_result(start_time, error_msg, cmd_args)

    def _create_error_result(self, start_time: float, error_msg: str, cmd_args: list = None) -> dict:
        """Create standardized error result"""
        return {
            'status': 'error',
            'error': {
                'message': 'Analysis failed',
                'details': error_msg,
                'cmd_args': cmd_args or []
            },
            'analysis_metadata': self._create_metadata(
                start_time, 
                error=error_msg, 
                early_termination=False, 
                analysis_started=False, 
                cmd_args=cmd_args or []
            )
        }

    def _validate_process(self, target, is_pid: bool, cmd_args: list = None) -> Tuple[subprocess.Popen, int]:
        if is_pid:
            return self._validate_existing_pid(target)
        else:
            process, pid, _ = self._create_new_process(target, cmd_args)
            return process, pid

    def _validate_existing_pid(self, target: str) -> Tuple[psutil.Process, int]:
        """Validate existing PID"""
        self.logger.debug(f"Validating PID: {target}")
        try:
            pid = int(target)
            process = psutil.Process(pid)
            if not process.is_running():
                raise Exception(f"Process with PID {pid} is not running")
            self.logger.debug(f"Successfully validated PID {pid}")
            return process, pid
        except (ValueError, psutil.NoSuchProcess) as e:
            self.logger.error(f"Invalid or non-existent PID {target}: {e}")
            raise Exception(f"Invalid or non-existent PID: {e}")

    def _resolve_dll_runner(self) -> str:
        """Return the configured console DLL runner path when present on disk,
        falling back to rundll32.exe otherwise."""
        proc_cfg = self.config.get('analysis', {}).get('process', {})
        configured = str(proc_cfg.get('dll_runner_path') or '').strip()
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        raw_candidates = []
        if configured:
            raw_candidates.append(configured)
        raw_candidates.append(os.path.join('Utils', 'dll_runner', 'dll_runner.exe'))

        candidates = []
        for path in raw_candidates:
            if not path:
                continue
            candidates.append(path)
            norm = os.path.normpath(path.replace('\\', os.sep))
            if not os.path.isabs(norm) and not (len(norm) >= 2 and norm[1] == ':'):
                candidates.append(os.path.join(repo_root, norm))

        for path in candidates:
            if path and os.path.isfile(path):
                return path
        self.logger.warning(
            "dll_runner.exe not found (%s); falling back to rundll32.exe",
            configured or 'Utils/dll_runner/dll_runner.exe',
        )
        return 'rundll32.exe'

    def _create_new_process(
        self,
        target: str,
        cmd_args: list,
        max_children: int = 16,
        rededr=None,
    ) -> Tuple[subprocess.Popen, int, ProcessTreeTracker]:
        """Create and validate new process. DLL targets are wrapped with
        `Utils/dll_runner/dll_runner.exe` (dialog-free console host, falling
        back to `rundll32.exe` if absent); the operator's first cmd_arg is
        treated as the exported entry point (mandatory for DLLs)."""
        if target.lower().endswith('.dll'):
            if not cmd_args:
                raise Exception(
                    "DLL execution requires an entry point as the first "
                    "command-line argument (syntax: <ExportName|#Ordinal> "
                    "[args...])"
                )
            entry, *extra = cmd_args
            runner = self._resolve_dll_runner()
            if os.path.basename(runner.replace('\\', '/')).lower() == 'rundll32.exe':
                # rundll32.exe expects: <dll>,<entry> [args...]
                command = [runner, f'{target},{entry}', *extra]
            else:
                # dll_runner.exe expects: <dll> <entry> [args...]
                command = [runner, target, entry, *extra]
            self.logger.debug(f"DLL target — wrapping with {runner}: {command}")
        else:
            command = [target]
            if cmd_args:
                command.extend(cmd_args)
            self.logger.debug(f"Starting new process: {command}")
        
        popen_kwargs = {
            'stdout': subprocess.PIPE,
            'stderr': subprocess.PIPE,
            'bufsize': 1,
            'text': True,
        }
        if hasattr(subprocess, 'STARTUPINFO'):
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
            popen_kwargs['startupinfo'] = startupinfo

        try:
            spawn_wall_time = time.time()
            process = subprocess.Popen(command, **popen_kwargs)
            pid = process.pid
            self.logger.debug(f"Process started with PID: {pid}")

            tracker = ProcessTreeTracker(
                pid,
                root_create_time=spawn_wall_time,
                max_children=max_children,
                logger=self.logger,
            )
            self._wait_for_process_initialization(process, pid, command, tracker, rededr=rededr)
            return process, pid, tracker
            
        except Exception as e:
            raise Exception(f"Failed to start process: {str(e)}")

    def _wait_for_process_initialization(
        self,
        process: subprocess.Popen,
        pid: int,
        command: list,
        tracker: ProcessTreeTracker,
        rededr=None,
    ):
        """Wait for the process tree to initialize and validate that at least
        one process (root OR any spawned child) remains running.

        Fork-and-exit / daemonizing / sacrificial-process loaders often spawn a
        child and exit the root PID within the first second; we only treat the
        run as `early_termination` if the *entire* tracked tree terminates.
        """
        try:
            init_wait = float(self.config.get('analysis', {}).get('process', {}).get('init_wait_time', 5))
            self.logger.debug(f"Waiting {init_wait} seconds for process-tree initialization")

            new_children = tracker.refresh()
            for child in new_children:
                if rededr is not None and hasattr(rededr, 'add_trace_target'):
                    rededr.add_trace_target(child.name)

            if not tracker.any_alive():
                cmd_str = ' '.join(command)
                raise Exception(
                    f"Process terminated after 0.0 seconds (Command: {cmd_str})"
                )

            wait_interval = 0.1
            start_mono = time.monotonic()
            while True:
                elapsed = time.monotonic() - start_mono
                if elapsed >= init_wait:
                    break
                time.sleep(min(wait_interval, init_wait - elapsed))
                new_children = tracker.refresh()
                for child in new_children:
                    if rededr is not None and hasattr(rededr, 'add_trace_target'):
                        rededr.add_trace_target(child.name)

                if not tracker.any_alive():
                    elapsed = time.monotonic() - start_mono
                    cmd_str = ' '.join(command)
                    raise Exception(
                        f"Process terminated after {elapsed:.1f} seconds (Command: {cmd_str})"
                    )

            tracker.refresh()
            if not tracker.any_alive():
                cmd_str = ' '.join(command)
                raise Exception(
                    f"Process terminated after {init_wait:.1f} seconds (Command: {cmd_str})"
                )

        except Exception as e:
            try:
                tracker.terminate_all()
            except Exception:
                pass
            if process:
                try:
                    process.kill()
                except Exception:
                    pass
            raise e

    def _cleanup_process(self, process, is_pid: bool):
        if process and not is_pid:
            self.logger.debug(f"Starting cleanup of process PID: {process.pid}")
            try:
                try:
                    parent = psutil.Process(process.pid)
                    if not parent.is_running():
                        self.logger.debug(f"Process {process.pid} has already terminated")
                        return
                except psutil.NoSuchProcess:
                    self.logger.debug(f"Process {process.pid} no longer exists")
                    return
                
                # Get and terminate children
                try:
                    children = parent.children(recursive=True)
                    self.logger.debug(f"Found {len(children)} child processes to terminate")
                    
                    for child in children:
                        try:
                            if child.is_running():
                                self.logger.debug(f"Terminating child process: {child.pid}")
                                child.terminate()
                                child.wait(timeout=3)
                        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                            try:
                                if child.is_running():
                                    child.kill()
                            except psutil.NoSuchProcess:
                                pass
                except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
                    self.logger.error(f"Failed to get child processes: {e}")
                
                # Terminate parent
                try:
                    if parent.is_running():
                        self.logger.debug(f"Terminating parent process: {parent.pid}")
                        parent.terminate()
                        parent.wait(timeout=3)
                        
                        if parent.is_running():
                            self.logger.debug(f"Force killing parent process: {parent.pid}")
                            parent.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired) as e:
                    self.logger.error(f"Failed to terminate parent process: {e}")
                
                self.logger.debug("Process cleanup completed")
                
            except Exception as e:
                self.logger.error(f"Error during process cleanup: {str(e)}", exc_info=True)