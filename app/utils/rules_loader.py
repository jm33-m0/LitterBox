# app/utils/rules_loader.py
"""Shared YAML telemetry rules and Noisy-OR scoring loader for LitterBox.

Loads the exact same YAML schema used by emp3r0r (`Config/telemetry_rules.yaml`
by default, overridden by `LITTERBOX_DETECTION_RULES` or `Config/config.yaml`
`analysis.detection_rules_path`). Hot-reloads automatically when the file's
mtime or size changes.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any

try:
    import yaml as _yaml_mod
except ImportError:
    _yaml_mod = None


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == '' or s in ('null', 'Null', 'NULL', '~'):
        return None
    if s in ('true', 'True', 'TRUE'):
        return True
    if s in ('false', 'False', 'FALSE'):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            return json.loads(s)
        return s[1:-1].replace("''", "'")
    if s == '{}':
        return {}
    if s.startswith('{') and s.endswith('}'):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in inner.split(','):
            if ':' in part:
                k, _, v = part.partition(':')
                out[k.strip().strip('"\'')] = _parse_yaml_scalar(v)
        return out
    if s == '[]':
        return []
    if s.startswith('[') and s.endswith(']'):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_q: str | None = None
        for ch in inner:
            if in_q:
                buf.append(ch)
                if ch == in_q:
                    in_q = None
            elif ch in ('"', "'"):
                in_q = ch
                buf.append(ch)
            elif ch == ',':
                items.append(_parse_yaml_scalar(''.join(buf)))
                buf = []
            else:
                buf.append(ch)
        if buf:
            items.append(_parse_yaml_scalar(''.join(buf)))
        return items
    try:
        if s.lower().startswith('0x'):
            return int(s, 16)
        if '.' in s or 'e' in s.lower():
            return float(s)
        return int(s)
    except ValueError:
        return s


def _strip_yaml_comment(line: str) -> str:
    in_q: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_q == '"' and ch == '\\':
            escaped = True
            continue
        if in_q:
            if ch == in_q:
                in_q = None
        elif ch in ('"', "'"):
            in_q = ch
        elif ch == '#' and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _fallback_yaml_load(text: str) -> Any:
    """Minimal stdlib YAML subset parser used only when PyYAML is unavailable."""
    raw_lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(' '))
        raw_lines.append((indent, cleaned.lstrip(' ')))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(raw_lines):
            return None, idx
        indent, content = raw_lines[idx]
        if indent < min_indent:
            return None, idx
        if content.startswith('- ') or content == '-':
            arr: list[Any] = []
            while idx < len(raw_lines) and raw_lines[idx][0] == indent and (
                raw_lines[idx][1].startswith('- ') or raw_lines[idx][1] == '-'
            ):
                rest = raw_lines[idx][1][1:].strip()
                idx += 1
                if not rest:
                    val, idx = parse_block(idx, indent + 1)
                    arr.append(val)
                elif ':' in rest and not rest.startswith(('[', '"', "'")):
                    key, _, vstr = rest.partition(':')
                    item: dict[str, Any] = {}
                    vstr = vstr.strip()
                    if vstr:
                        item[key.strip()] = _parse_yaml_scalar(vstr)
                    else:
                        item[key.strip()], idx = parse_block(idx, indent + 2)
                    while idx < len(raw_lines) and raw_lines[idx][0] > indent:
                        k_ind, k_line = raw_lines[idx]
                        if k_line.startswith('- '):
                            break
                        k2, _, v2 = k_line.partition(':')
                        idx += 1
                        v2 = v2.strip()
                        if v2:
                            item[k2.strip()] = _parse_yaml_scalar(v2)
                        else:
                            item[k2.strip()], idx = parse_block(idx, k_ind + 1)
                    arr.append(item)
                else:
                    arr.append(_parse_yaml_scalar(rest))
            return arr, idx

        mapping: dict[str, Any] = {}
        while idx < len(raw_lines) and raw_lines[idx][0] == indent:
            cur_ind, line = raw_lines[idx]
            if line.startswith('- '):
                break
            key, sep, vstr = line.partition(':')
            if not sep:
                raise ValueError(f"invalid YAML line: {line!r}")
            idx += 1
            vstr = vstr.strip()
            if vstr:
                mapping[key.strip()] = _parse_yaml_scalar(vstr)
            else:
                if idx < len(raw_lines) and raw_lines[idx][0] > cur_ind:
                    mapping[key.strip()], idx = parse_block(idx, cur_ind + 1)
                else:
                    mapping[key.strip()] = None
        return mapping, idx

    result, _ = parse_block(0, 0)
    return result


def _load_yaml(text: str) -> Any:
    if _yaml_mod is not None and getattr(_yaml_mod, '__file__', None):
        return _yaml_mod.safe_load(text)
    return _fallback_yaml_load(text)

MAX_RULES_FILE_BYTES = 1 << 20
_DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / 'Config' / 'telemetry_rules.yaml'

_DEFAULT_WEIGHTS = {
    'critical': 10.0,
    'high': 4.0,
    'medium': 1.5,
    'low': 0.5,
}
_DEFAULT_BANDS = {
    'critical': (0.90, 0.98),
    'high': (0.55, 0.78),
    'medium': (0.20, 0.50),
    'low': (0.05, 0.25),
}
_DEFAULT_THRESHOLDS = {
    'critical': 0.90,
    'high': 0.70,
    'medium': 0.40,
}


def normalize_protection(raw: Any) -> str:
    """Normalize decimal or hex memory-protection values (e.g. '64' -> '0x40')."""
    if raw is None:
        return ''
    s = str(raw).strip()
    if not s:
        return ''
    low = s.lower()
    try:
        n = int(low, 0)
        if n >= 0:
            return hex(n)
    except (ValueError, TypeError):
        pass
    return low


def is_unbacked_stack(stack: Any) -> bool:
    """Return True if a RedEdr callstack summary contains an unbacked frame."""
    if not stack:
        return False
    low = str(stack).strip().lower()
    if not low:
        return False
    for marker in ('unbacked', 'unknown', '<unknown>', 'no_module', 'private'):
        if marker in low:
            return True
    for sep in (';', '|', '>'):
        low = low.replace(sep, ',')
    for part in low.split(','):
        tok = part.strip()
        if (
            tok.startswith('0x')
            and '.dll' not in tok
            and '.exe' not in tok
            and '.sys' not in tok
            and '!' not in tok
        ):
            try:
                int(tok, 16)
                return True
            except ValueError:
                pass
    return False


class ScoringProfile:
    """Parsed Noisy-OR scoring parameters."""

    def __init__(self, data: dict[str, Any] | None = None):
        cfg = data if isinstance(data, dict) else {}
        scale = float(cfg.get('extra_weight_scale') or 8.0)
        self.extra_weight_scale = scale if scale > 0 else 8.0

        act = cfg.get('actionable_severities') or ['critical', 'high', 'medium']
        self.actionable_severities = frozenset(
            str(s).strip().lower() for s in act if str(s).strip()
        )

        raw_weights = cfg.get('weights')
        if isinstance(raw_weights, dict) and raw_weights:
            self.weights = {
                str(k).strip().lower(): float(v)
                for k, v in raw_weights.items()
            }
        else:
            self.weights = dict(_DEFAULT_WEIGHTS)

        raw_bands = cfg.get('bands')
        self.bands: dict[str, tuple[float, float]] = {}
        if isinstance(raw_bands, dict) and raw_bands:
            for k, v in raw_bands.items():
                sev = str(k).strip().lower()
                if isinstance(v, dict):
                    anchor = float(v.get('anchor', 0.0))
                    ceiling = float(v.get('ceiling', anchor))
                    if not (0.0 <= anchor <= ceiling <= 1.0):
                        raise ValueError(
                            f"invalid scoring band for {sev!r}: anchor={anchor} ceiling={ceiling}"
                        )
                    self.bands[sev] = (anchor, ceiling)
        if not self.bands:
            self.bands = dict(_DEFAULT_BANDS)

        raw_thresh = cfg.get('level_thresholds')
        if isinstance(raw_thresh, dict) and raw_thresh:
            self.level_thresholds = {
                str(k).strip().lower(): float(v)
                for k, v in raw_thresh.items()
            }
        else:
            self.level_thresholds = dict(_DEFAULT_THRESHOLDS)

    def severity_weight(self, severity: str) -> float:
        return self.weights.get(str(severity or '').strip().lower(), 0.0)

    def is_actionable_weight(self, weight: float) -> bool:
        if weight <= 0:
            return False
        mins = [
            self.severity_weight(sev)
            for sev in self.actionable_severities
            if self.severity_weight(sev) > 0
        ]
        floor = min(mins) if mins else 1.5
        return weight >= floor

    def band_for_max_weight(self, max_weight: float) -> tuple[float, float]:
        if max_weight <= 0:
            return (0.0, 0.0)
        for sev in ('critical', 'high', 'medium', 'low'):
            w = self.severity_weight(sev)
            if sev == 'low' or (w > 0 and max_weight >= w):
                if sev in self.bands:
                    return self.bands[sev]
        return (0.0, 0.0)

    def confidence_level(self, confidence: float) -> str:
        if confidence >= self.level_thresholds.get('critical', 0.90):
            return 'Critical'
        if confidence >= self.level_thresholds.get('high', 0.70):
            return 'High'
        if confidence >= self.level_thresholds.get('medium', 0.40):
            return 'Medium'
        return 'Low'


def _matches_rule(match: dict[str, Any], ev: dict[str, Any]) -> bool:
    if match.get('defender_verdict') and not ev.get('defender_verdict'):
        return False
    if match.get('defender_scan') and not ev.get('defender_scan'):
        return False
    if match.get('exclude_system_path') and ev.get('is_system_path'):
        return False

    ops = match.get('operation')
    if ops:
        op = str(ev.get('operation') or '').strip().lower()
        if op not in {str(o).strip().lower() for o in ops}:
            return False

    eids = match.get('event_id')
    if eids:
        if int(ev.get('event_id') or 0) not in {int(x) for x in eids}:
            return False

    cross_req = match.get('cross_process')
    if cross_req is not None:
        actor = int(ev.get('actor_pid') or 0)
        target = int(ev.get('target_pid') or 0)
        remote = target != 0 and actor != 0 and target != actor
        if match.get('target_zero_as_remote') and target == 0:
            remote = True
        if bool(cross_req) != remote:
            return False

    mask_any = match.get('access_mask_any') or []
    mask_all = match.get('access_mask_all') or []
    if mask_any or mask_all:
        access = int(ev.get('access') or 0)
        matched_mask = False
        if access != 0:
            for mask in mask_any:
                if (access & int(mask)) != 0:
                    matched_mask = True
                    break
            if not matched_mask:
                for mask in mask_all:
                    m_int = int(mask)
                    if (access & m_int) == m_int:
                        matched_mask = True
                        break
        if not matched_mask:
            return False

    def _has_any(field_val: Any, needles: list[Any] | None) -> bool:
        if not needles:
            return True
        low = str(field_val or '').strip().lower()
        if not low:
            return False
        return any(str(n).strip().lower() in low for n in needles if str(n).strip())

    if not _has_any(ev.get('target_image'), match.get('target_image_contains')):
        return False
    if not _has_any(ev.get('image'), match.get('image_contains')):
        return False
    if not _has_any(ev.get('path'), match.get('path_contains')):
        return False
    if not _has_any(normalize_protection(ev.get('protection')), match.get('protection_contains')):
        return False
    if not _has_any(ev.get('event'), match.get('api_contains')):
        return False

    unbacked_req = match.get('unbacked_stack')
    if unbacked_req is not None:
        if bool(unbacked_req) != is_unbacked_stack(ev.get('stack')):
            return False

    min_size = int(match.get('min_size') or 0)
    max_size = int(match.get('max_size') or 0)
    if min_size > 0 or max_size > 0:
        ev_size = int(ev.get('size') or 0)
        if min_size > 0 and ev_size > 0 and ev_size < min_size:
            return False
        if max_size > 0 and ev_size > 0 and ev_size > max_size:
            return False

    return True


class TelemetryRuleSet:
    """Validated, category-indexed YAML ruleset."""

    def __init__(self, parsed: dict[str, Any], raw_yaml: str, source: str):
        version = int(parsed.get('version') or 1)
        if version != 1:
            raise ValueError(f"unsupported telemetry rules version {version} (want 1)")
        self.version = version
        self.scoring = ScoringProfile(parsed.get('scoring'))
        self.raw_yaml = raw_yaml
        self.sha256 = hashlib.sha256(raw_yaml.encode('utf-8')).hexdigest()
        self.source = source
        self.parsed_dict = parsed

        self.rules: list[dict[str, Any]] = []
        self._by_category: dict[str, list[dict[str, Any]]] = {}
        for idx, raw_rule in enumerate(parsed.get('rules') or []):
            if not isinstance(raw_rule, dict):
                continue
            rule_id = str(raw_rule.get('id') or '').strip()
            cat = str(raw_rule.get('category') or '').strip().lower()
            sev = str(raw_rule.get('severity') or '').strip().lower()
            if not rule_id or not cat:
                raise ValueError(f"rule #{idx} missing id or category")
            if sev not in ('critical', 'high', 'medium', 'low', 'info'):
                raise ValueError(f"rule {rule_id!r} has invalid severity {sev!r}")
            rule = {
                'id': rule_id,
                'category': cat,
                'severity': sev,
                'indicator': str(raw_rule.get('indicator') or ''),
                'signal': str(raw_rule.get('signal') or 'signal').strip().lower(),
                'limit': int(raw_rule.get('limit') or 0),
                'match': raw_rule.get('match') if isinstance(raw_rule.get('match'), dict) else {},
            }
            self.rules.append(rule)
            self._by_category.setdefault(cat, []).append(rule)

        self.correlations: list[dict[str, Any]] = []
        for idx, raw_corr in enumerate(parsed.get('correlations') or []):
            if not isinstance(raw_corr, dict):
                continue
            cid = str(raw_corr.get('id') or '').strip()
            sev = str(raw_corr.get('severity') or '').strip().lower()
            req_any = raw_corr.get('require_any') or []
            if not cid or not req_any:
                raise ValueError(f"correlation #{idx} missing id or require_any")
            self.correlations.append({
                'id': cid,
                'severity': sev,
                'indicator': str(raw_corr.get('indicator') or cid),
                'detail': str(raw_corr.get('detail') or ''),
                'require_any': [
                    [str(r).strip().lower() for r in combo if str(r).strip()]
                    for combo in req_any
                    if isinstance(combo, list)
                ],
            })

    def match_category(self, category: str, event_view: dict[str, Any]) -> dict[str, Any] | None:
        cat = str(category or '').strip().lower()
        for rule in self._by_category.get(cat, ()):
            if _matches_rule(rule['match'], event_view):
                return rule
        return None

    def match_correlations(self, fired_rule_ids: set[str]) -> list[dict[str, Any]]:
        fired = {str(r).strip().lower() for r in fired_rule_ids if str(r).strip()}
        matched: list[dict[str, Any]] = []
        for corr in self.correlations:
            for combo in corr['require_any']:
                if combo and all(req in fired for req in combo):
                    matched.append(corr)
                    break
        return matched


_lock = threading.RLock()
_override: TelemetryRuleSet | None = None
_cache_key: tuple[str, int, int] | None = None
_cached_ruleset: TelemetryRuleSet | None = None
_configured_path: str | None = None


def parse_rules_yaml(text: str, source: str = '<memory>') -> TelemetryRuleSet:
    if not text or not text.strip():
        raise ValueError("telemetry rules YAML is empty")
    if len(text.encode('utf-8')) > MAX_RULES_FILE_BYTES:
        raise ValueError(f"telemetry rules YAML exceeds {MAX_RULES_FILE_BYTES} bytes")
    parsed = _load_yaml(text)
    if not isinstance(parsed, dict):
        raise ValueError("telemetry rules YAML must decode to a mapping")
    return TelemetryRuleSet(parsed, text, source)


def configure_rules_path(path: str | None) -> None:
    """Set an explicit rules path from LitterBox config.yaml."""
    global _configured_path
    with _lock:
        _configured_path = str(path).strip() if path else None


def resolve_rules_path() -> Path:
    env_path = os.environ.get('LITTERBOX_DETECTION_RULES', '').strip()
    if env_path:
        return Path(os.path.expanduser(env_path))
    if _configured_path:
        p = Path(os.path.expanduser(_configured_path))
        if not p.is_absolute():
            p = _DEFAULT_RULES_PATH.parents[1] / p
        return p
    return _DEFAULT_RULES_PATH


def set_rules_override(ruleset: TelemetryRuleSet | None) -> None:
    """Override the active ruleset in-process (on-the-fly API or unit tests)."""
    global _override
    with _lock:
        _override = ruleset


def has_rules_override() -> bool:
    """Return True when an in-memory API/test override is active."""
    with _lock:
        return _override is not None


def reset_rules_override() -> None:
    set_rules_override(None)


def apply_rules_yaml(text: str, persist: bool = False, source: str = '<api>') -> TelemetryRuleSet:
    """Validate and activate custom YAML telemetry rules on the fly.

    When ``persist`` is True, atomically writes the validated YAML to the
    configured rules file path and clears any in-memory override so standard
    file-mtime hot-reload continues to work. Otherwise installs the ruleset
    live in memory immediately.
    """
    global _override, _cache_key, _cached_ruleset
    rs = parse_rules_yaml(text, source=source)
    with _lock:
        if persist:
            target = resolve_rules_path()
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + '.tmp')
            tmp.write_text(text, encoding='utf-8')
            os.replace(tmp, target)
            stat = target.stat()
            rs = TelemetryRuleSet(rs.parsed_dict, text, str(target))
            _override = None
            _cache_key = (str(target), stat.st_mtime_ns, stat.st_size)
            _cached_ruleset = rs
        else:
            _override = rs
    return rs


def get_rules(force_reload: bool = False) -> TelemetryRuleSet:
    """Return the active TelemetryRuleSet, hot-reloading when the file changes."""
    global _cache_key, _cached_ruleset
    with _lock:
        if _override is not None:
            return _override
        path = resolve_rules_path()
        stat = path.stat()
        if stat.st_size > MAX_RULES_FILE_BYTES:
            raise ValueError(f"rules file {path} exceeds {MAX_RULES_FILE_BYTES} bytes")
        key = (str(path), stat.st_mtime_ns, stat.st_size)
        if not force_reload and _cached_ruleset is not None and _cache_key == key:
            return _cached_ruleset
        text = path.read_text(encoding='utf-8')
        rs = parse_rules_yaml(text, source=str(path))
        _cache_key = key
        _cached_ruleset = rs
        return rs
