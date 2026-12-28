# app/analyzers/dynamic/result_merger.py
"""Merge per-PID dynamic scanner outputs into the canonical tool result shape.

Every dynamic scanner (yara, pe_sieve, moneta, patriot, hsb) operates on a
single PID per invocation. When a payload spawns child processes, we scan each
live PID in the tracked process tree and combine the results here so that:
  1. All existing consumers (risk_analyzer, json_helpers, reporting, blender,
     UI tabs) continue reading the exact same top-level keys and automatically
     account for findings in child processes.
  2. Each merged result also carries a `per_process` list preserving full
     per-PID attribution (PID, process_name, is_root, status, findings/matches).
"""

from typing import Dict, List, Optional, Tuple


_PE_SIEVE_INT_FIELDS = (
    'total_scanned',
    'skipped',
    'hooked',
    'replaced',
    'hdrs_modified',
    'iat_hooks',
    'implanted',
    'implanted_pe',
    'implanted_shc',
    'unreachable',
    'other',
    'total_suspicious',
)

_MONETA_INT_FIELDS = (
    'total_regions',
    'total_private_rx',
    'total_private_rwx',
    'total_abnormal_private_exec',
    'total_heap_executable',
    'total_modified_code',
    'total_modified_pe_header',
    'total_inconsistent_x',
    'total_unsigned_modules',
    'total_missing_peb',
    'total_mismatching_peb',
    'total_threads_non_image',
)


def _overall_status(entries: List[Tuple[dict, dict]]) -> str:
    statuses = [res.get('status') for _, res in entries if isinstance(res, dict)]
    if any(s == 'completed' for s in statuses):
        return 'completed'
    if any(s == 'timeout' for s in statuses):
        return 'timeout'
    if any(s == 'failed' for s in statuses):
        return 'failed'
    if any(s == 'exited' for s in statuses):
        return 'exited'
    return 'error'


def _combine_errors(entries: List[Tuple[dict, dict]]) -> Optional[str]:
    errs = []
    for proc, res in entries:
        err = res.get('errors') or res.get('error')
        if err:
            pid = proc.get('pid')
            name = proc.get('name') or f"PID {pid}"
            errs.append(f"[{name} (PID {pid})] {err}")
    return '\n'.join(errs) if errs else None


def _proc_label(proc: dict) -> str:
    pid = proc.get('pid')
    name = proc.get('name') or f"PID {pid}"
    role = 'root' if proc.get('is_root') else 'child'
    return f"{name} (PID {pid}, {role})"


def merge_yara(entries: List[Tuple[dict, dict]]) -> dict:
    if not entries:
        return {
            'status': 'skipped',
            'scan_info': {'target': 'No live processes', 'scanned_pids': []},
            'matches': [],
            'errors': None,
            'per_process': [],
        }

    all_matches: List[dict] = []
    per_process: List[dict] = []
    rules_file = None
    scanned_pids: List[int] = []

    for proc, res in entries:
        pid = proc.get('pid')
        name = proc.get('name') or f"PID {pid}"
        scanned_pids.append(pid)

        scan_info = res.get('scan_info') or {}
        if not rules_file and scan_info.get('rules_file'):
            rules_file = scan_info['rules_file']

        raw_matches = res.get('matches') or []
        proc_matches: List[dict] = []
        for m in raw_matches:
            if not isinstance(m, dict):
                continue
            annotated = dict(m)
            annotated['pid'] = pid
            annotated['process_name'] = name
            annotated['is_root'] = bool(proc.get('is_root'))
            proc_matches.append(annotated)
            all_matches.append(annotated)

        per_process.append({
            'pid': pid,
            'ppid': proc.get('ppid'),
            'process_name': name,
            'is_root': bool(proc.get('is_root')),
            'status': res.get('status'),
            'match_count': len(proc_matches),
            'matches': proc_matches,
            'errors': res.get('errors') or res.get('error'),
        })

    if len(scanned_pids) == 1:
        target_str = f"PID: {scanned_pids[0]}"
    else:
        pid_list = ', '.join(str(p) for p in scanned_pids)
        target_str = f"PIDs: {pid_list} ({len(scanned_pids)} processes)"

    return {
        'status': _overall_status(entries),
        'scan_info': {
            'target': target_str,
            'rules_file': rules_file,
            'scanned_pids': scanned_pids,
        },
        'matches': all_matches,
        'errors': _combine_errors(entries),
        'per_process': per_process,
    }


def merge_pe_sieve(entries: List[Tuple[dict, dict]]) -> dict:
    if not entries:
        return {
            'status': 'skipped',
            'findings': {k: 0 for k in _PE_SIEVE_INT_FIELDS} | {'raw_output': ''},
            'errors': None,
            'per_process': [],
        }

    merged_findings: Dict[str, object] = {k: 0 for k in _PE_SIEVE_INT_FIELDS}
    raw_chunks: List[str] = []
    per_process: List[dict] = []

    for proc, res in entries:
        pid = proc.get('pid')
        name = proc.get('name') or f"PID {pid}"
        findings = res.get('findings') if isinstance(res.get('findings'), dict) else {}

        for key in _PE_SIEVE_INT_FIELDS:
            merged_findings[key] = int(merged_findings[key]) + int(findings.get(key, 0) or 0)

        raw = findings.get('raw_output') or ''
        if raw:
            if len(entries) > 1:
                raw_chunks.append(f"=== {_proc_label(proc)} ===\n{raw}")
            else:
                raw_chunks.append(raw)

        per_process.append({
            'pid': pid,
            'ppid': proc.get('ppid'),
            'process_name': name,
            'is_root': bool(proc.get('is_root')),
            'status': res.get('status'),
            'findings': dict(findings),
            'errors': res.get('errors') or res.get('error'),
        })

    merged_findings['raw_output'] = '\n\n'.join(raw_chunks)

    return {
        'status': _overall_status(entries),
        'findings': merged_findings,
        'errors': _combine_errors(entries),
        'per_process': per_process,
    }


def merge_moneta(entries: List[Tuple[dict, dict]]) -> dict:
    if not entries:
        return {
            'status': 'skipped',
            'findings': {
                'process_info': None,
                'scanned_processes': [],
                'memory_regions': [],
                **{k: 0 for k in _MONETA_INT_FIELDS},
                'threads': [],
                'scan_duration': None,
                'raw_output': '',
            },
            'errors': None,
            'per_process': [],
        }

    merged: Dict[str, object] = {
        'process_info': None,
        'scanned_processes': [],
        'memory_regions': [],
        **{k: 0 for k in _MONETA_INT_FIELDS},
        'threads': [],
        'scan_duration': 0.0,
        'raw_output': '',
    }
    has_duration = False
    raw_chunks: List[str] = []
    per_process: List[dict] = []

    for proc, res in entries:
        pid = proc.get('pid')
        name = proc.get('name') or f"PID {pid}"
        findings = res.get('findings') if isinstance(res.get('findings'), dict) else {}

        pinfo = findings.get('process_info')
        if pinfo:
            if merged['process_info'] is None:
                merged['process_info'] = dict(pinfo)
            merged['scanned_processes'].append(dict(pinfo))
        else:
            merged['scanned_processes'].append({
                'name': name,
                'pid': str(pid),
                'arch': None,
                'path': proc.get('exe'),
            })

        for key in _MONETA_INT_FIELDS:
            merged[key] = int(merged[key]) + int(findings.get(key, 0) or 0)

        for region in findings.get('memory_regions') or []:
            merged['memory_regions'].append(region)

        for thread in findings.get('threads') or []:
            if isinstance(thread, dict):
                t = dict(thread)
                t.setdefault('pid', pid)
                merged['threads'].append(t)

        dur = findings.get('scan_duration')
        if isinstance(dur, (int, float)):
            merged['scan_duration'] = round(float(merged['scan_duration']) + float(dur), 4)
            has_duration = True

        raw = findings.get('raw_output') or ''
        if raw:
            raw_chunks.append(raw)

        per_process.append({
            'pid': pid,
            'ppid': proc.get('ppid'),
            'process_name': name,
            'is_root': bool(proc.get('is_root')),
            'status': res.get('status'),
            'findings': dict(findings),
            'errors': res.get('errors') or res.get('error'),
        })

    if not has_duration:
        merged['scan_duration'] = None
    # Preserve Moneta's native `name : pid : arch : path` lines verbatim so
    # BlenderAnalyzer.parse_moneta_findings() parses every scanned process.
    merged['raw_output'] = '\n\n'.join(raw_chunks)

    return {
        'status': _overall_status(entries),
        'findings': merged,
        'errors': _combine_errors(entries),
        'per_process': per_process,
    }


def merge_patriot(entries: List[Tuple[dict, dict]]) -> dict:
    if not entries:
        return {
            'status': 'skipped',
            'findings': {
                'header': {},
                'process_info': {},
                'scanned_processes': [],
                'memory_stats': {'total_regions': 0, 'private_memory': 0.0, 'executable_memory': 0.0},
                'scan_summary': {'duration': 0.0, 'total_findings': 0, 'findings_by_type': {}},
                'findings': [],
            },
            'errors': None,
            'per_process': [],
        }

    primary_header: dict = {}
    primary_proc_info: dict = {}
    scanned_processes: List[dict] = []
    total_regions = 0
    private_mem = 0.0
    exec_mem = 0.0
    total_duration = 0.0
    combined_findings: List[dict] = []
    findings_by_type: Dict[str, int] = {}
    per_process: List[dict] = []

    for proc, res in entries:
        pid = proc.get('pid')
        name = proc.get('name') or f"PID {pid}"
        data = res.get('findings') if isinstance(res.get('findings'), dict) else {}

        if not primary_header and data.get('header'):
            primary_header = dict(data['header'])

        pinfo = data.get('process_info') or {}
        if not primary_proc_info and pinfo:
            primary_proc_info = dict(pinfo)
        scanned_processes.append(
            dict(pinfo) if pinfo else {'pid': pid, 'process_name': name}
        )

        mstats = data.get('memory_stats') or {}
        total_regions += int(mstats.get('total_regions', 0) or 0)
        private_mem += float(mstats.get('private_memory', 0.0) or 0.0)
        exec_mem += float(mstats.get('executable_memory', 0.0) or 0.0)

        ssum = data.get('scan_summary') or {}
        total_duration += float(ssum.get('duration', 0.0) or 0.0)

        proc_findings = data.get('findings') or []
        for f in proc_findings:
            if not isinstance(f, dict):
                continue
            item = dict(f)
            item.setdefault('pid', pid)
            item.setdefault('process_name', name)
            item['finding_number'] = len(combined_findings) + 1
            combined_findings.append(item)
            ftype = item.get('type') or 'unknown'
            findings_by_type[ftype] = findings_by_type.get(ftype, 0) + 1

        per_process.append({
            'pid': pid,
            'ppid': proc.get('ppid'),
            'process_name': name,
            'is_root': bool(proc.get('is_root')),
            'status': res.get('status'),
            'finding_count': len(proc_findings),
            'findings': dict(data),
            'errors': res.get('errors') or res.get('error'),
        })

    return {
        'status': _overall_status(entries),
        'findings': {
            'header': primary_header,
            'process_info': primary_proc_info,
            'scanned_processes': scanned_processes,
            'memory_stats': {
                'total_regions': total_regions,
                'private_memory': round(private_mem, 2),
                'executable_memory': round(exec_mem, 2),
            },
            'scan_summary': {
                'duration': round(total_duration, 3),
                'total_findings': len(combined_findings),
                'findings_by_type': findings_by_type,
            },
            'findings': combined_findings,
        },
        'errors': _combine_errors(entries),
        'per_process': per_process,
    }


def merge_hsb(entries: List[Tuple[dict, dict]]) -> dict:
    if not entries:
        return {
            'status': 'skipped',
            'findings': {
                'summary': {
                    'duration': 0.0,
                    'has_detections': False,
                    'scanned_processes': 0,
                    'scanned_threads': 0,
                    'total_findings': 0,
                    'severity_counts': {'CRITICAL': 0, 'HIGH': 0, 'MID': 0, 'LOW': 0},
                    'max_severity': 0,
                },
                'detections': [],
            },
            'errors': None,
            'per_process': [],
        }

    all_detections: List[dict] = []
    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MID': 0, 'LOW': 0}
    total_findings = 0
    max_severity = 0
    scanned_processes = 0
    scanned_threads = 0
    total_duration = 0.0
    has_detections = False
    per_process: List[dict] = []

    for proc, res in entries:
        pid = proc.get('pid')
        name = proc.get('name') or f"PID {pid}"
        data = res.get('findings') if isinstance(res.get('findings'), dict) else {}
        summary = data.get('summary') or {}
        detections = data.get('detections') or []

        total_duration += float(summary.get('duration', 0.0) or 0.0)
        scanned_processes += int(summary.get('scanned_processes', 0) or 0)
        scanned_threads += int(summary.get('scanned_threads', 0) or 0)
        if summary.get('has_detections'):
            has_detections = True

        proc_finding_count = 0
        for det in detections:
            if not isinstance(det, dict):
                continue
            det_copy = dict(det)
            det_copy.setdefault('pid', pid)
            det_copy.setdefault('process_name', name)
            det_copy['is_root'] = bool(proc.get('is_root'))
            all_detections.append(det_copy)

            det_findings = det_copy.get('findings') or []
            proc_finding_count += len(det_findings)
            if det_findings:
                has_detections = True
            for f in det_findings:
                sev = f.get('severity', 'LOW')
                if sev in severity_counts:
                    severity_counts[sev] += 1
                total_findings += 1
            det_max = int(det_copy.get('max_severity', 0) or 0)
            if det_max > max_severity:
                max_severity = det_max

        sum_max = int(summary.get('max_severity', 0) or 0)
        if sum_max > max_severity:
            max_severity = sum_max

        per_process.append({
            'pid': pid,
            'ppid': proc.get('ppid'),
            'process_name': name,
            'is_root': bool(proc.get('is_root')),
            'status': res.get('status'),
            'finding_count': proc_finding_count,
            'errors': res.get('errors') or res.get('error'),
        })

    return {
        'status': _overall_status(entries),
        'findings': {
            'summary': {
                'duration': round(total_duration, 3),
                'has_detections': has_detections,
                'scanned_processes': scanned_processes or len(entries),
                'scanned_threads': scanned_threads,
                'total_findings': total_findings,
                'severity_counts': severity_counts,
                'max_severity': max_severity,
            },
            'detections': all_detections,
        },
        'errors': _combine_errors(entries),
        'per_process': per_process,
    }


_MERGERS = {
    'yara': merge_yara,
    'pe_sieve': merge_pe_sieve,
    'moneta': merge_moneta,
    'patriot': merge_patriot,
    'hsb': merge_hsb,
}


def merge_tool_results(tool_name: str, per_pid_entries: List[Tuple[dict, dict]]) -> dict:
    """Merge per-PID results for `tool_name` into one backward-compatible dict."""
    merger = _MERGERS.get(tool_name)
    if merger is not None:
        return merger(per_pid_entries)
    if not per_pid_entries:
        return {'status': 'skipped', 'per_process': []}
    if len(per_pid_entries) == 1:
        return per_pid_entries[0][1]
    return {
        'status': _overall_status(per_pid_entries),
        'per_process': [
            {
                'pid': proc.get('pid'),
                'process_name': proc.get('name'),
                'is_root': bool(proc.get('is_root')),
                'result': res,
            }
            for proc, res in per_pid_entries
        ],
    }
