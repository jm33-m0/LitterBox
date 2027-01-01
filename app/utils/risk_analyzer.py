# app/utils/risk_analyzer.py
"""Detection confidence scoring for file, process, and BYOVD driver analyses.

For file and process analyses, this implements the shared normalized [0, 1)
severity-anchored Noisy-OR scoring model with separated real-world detection,
static hygiene, and deep memory forensics tracks:

  5. Endpoint ML classifier probability (e.g. Elastic ``endpointpe-v4-model``)
     when an EDR alert carries an above-threshold malware classification score.
  4. ``findings/detection``: actionable (medium/high/critical) real-world EDR,
     AV (Defender / CheckPLZ), dynamic YARA, and behavioral telemetry findings.
  3. ``findings/hygiene``: actionable static hygiene findings (static YARA, PE
     checksum, high-entropy sections, PE notes).
  2. ``findings/memory``: actionable deep memory-scanner findings (HSB, Moneta,
     Patriot, PE-Sieve) deduplicated across analyzers by canonical hex region
     base, scored independently so memory scanners never inflate real-world
     detection scores.
  1. ``findings/low``: residual non-actionable low-severity findings only.
  0. ``clean``: zero findings.

BYOVD driver (``.sys``) analyses retain their 0-100 exploitation-potential
scale.
"""

import math
import os
import re

from app.utils.rules_loader import get_rules


# ---------------------------------------------------------------------------
# Noisy-OR model constants
# ---------------------------------------------------------------------------

SCORE_MODEL_FINDINGS_DETECTION = 'findings/detection'
SCORE_MODEL_FINDINGS_HYGIENE = 'findings/hygiene'
SCORE_MODEL_FINDINGS_MEMORY = 'findings/memory'
SCORE_MODEL_FINDINGS_LOW = 'findings/low'
SCORE_MODEL_CLEAN = 'clean'

FINDINGS_EXTRA_WEIGHT_SCALE = 8.0

SEVERITY_WEIGHTS = {
    'critical': 10.0,
    'high': 4.0,
    'medium': 1.5,
    'low': 0.5,
}

_ACTIONABLE_SEVERITIES = frozenset({'critical', 'high', 'medium'})

# (anchor, ceiling) per maximum severity in a sensor bucket.
# Shared non-inflated bands synchronized with emp3r0r/rounds/score.go
# (Low <0.40, Medium 0.40-0.69, High 0.70-0.89, Critical >=0.90):
#   - low:      0.05 -> 0.25 (multiple lows remain Low)
#   - medium:   0.20 -> 0.50 (isolated medium = 0.20 Low; clustered mediums = Medium)
#   - high:     0.55 -> 0.78 (single high = 0.55 Medium; 2 independent highs = 0.798 High; 3 = Critical)
#   - critical: 0.90 -> 0.98 (confirmed AV/EDR/Defender/CheckPLZ verdict = Critical)
SEVERITY_BANDS = (
    (10.0, 0.90, 0.98),  # critical -> Critical (>= 0.90)
    (4.0,  0.55, 0.78),  # high     -> Medium/High
    (1.5,  0.20, 0.50),  # medium   -> Low (isolated) to Medium (clustered)
    (0.0,  0.05, 0.25),  # low      -> Low
)

_SEVERITY_RANK = {
    'critical': 0,
    'high': 1,
    'medium': 2,
    'low': 3,
    'info': 4,
}

_ELASTIC_HARNESS_CLEANUP_RULE = 'process termination followed by deletion'

_PE_SIEVE_COUNTER_NAMES = (
    'implanted_shc',
    'implanted_pe',
    'implanted',
    'replaced',
    'hdrs_modified',
    'hooked',
    'iat_hooks',
    'total_suspicious',
)

_MONETA_COUNTER_NAMES = (
    'total_private_rwx',
    'total_modified_code',
    'total_heap_executable',
    'total_modified_pe_header',
    'total_private_rx',
    'total_inconsistent_x',
    'total_missing_peb',
    'total_mismatching_peb',
    'total_threads_non_image',
)

_CLEAN_CHECKPLZ_VALUES = {
    '', 'clean', 'none', 'false', 'null', 'n/a', 'no', '0',
}

_SYSTEM_PATH_PREFIXES = (
    'c:\\windows\\',
    '\\windows\\',
    '\\systemroot\\',
    '\\device\\harddiskvolume',
)

_SYSTEM_DIR_MARKERS = (
    '\\windows\\system32\\',
    '\\windows\\syswow64\\',
    '\\windows\\winsxs\\',
    '\\windows\\microsoft.net\\',
    '\\program files\\windows defender\\',
    '\\programdata\\microsoft\\windows defender\\',
)

_REGION_HEADER_RE = re.compile(r'^(?:0x)?([0-9a-fA-F]+)\s*:\s*(?:0x)?([0-9a-fA-F]+)$')


class RiskCalculator:
    """Legacy YARA + PE risk helpers retained for direct callers."""

    SEVERITY_WEIGHTS = {
        'CRITICAL': 100,
        'HIGH': 80,
        'MEDIUM': 50,
        'LOW': 20,
        'INFO': 5,
    }

    NUMERIC_SEVERITY_MAP = {
        100: 'CRITICAL',
        80: 'HIGH',
        50: 'MEDIUM',
        20: 'LOW',
        5: 'INFO',
    }

    @classmethod
    def calculate_yara_risk(cls, matches):
        if not matches:
            return 0, None

        severity_counts = {level: 0 for level in cls.SEVERITY_WEIGHTS}

        for match in matches:
            meta = match.get('metadata') or match.get('meta') or {}
            severity = meta.get('severity', 'MEDIUM')

            if isinstance(severity, int):
                severity = cls.NUMERIC_SEVERITY_MAP.get(severity, 'MEDIUM')
            severity = str(severity).upper()

            if severity in cls.SEVERITY_WEIGHTS:
                severity_counts[severity] += 1

        total_score = 0
        risk_factors = []

        for severity, count in severity_counts.items():
            if count > 0:
                severity_score = cls.SEVERITY_WEIGHTS[severity]
                if count > 1:
                    additional_score = sum(
                        severity_score * (0.5 ** i) for i in range(1, count)
                    )
                    total_score += severity_score + additional_score
                else:
                    total_score += severity_score

                risk_factors.append(
                    f"{count} {severity.lower()} severity YARA match"
                    f"{'es' if count > 1 else ''}"
                )

        normalized_score = min(100, total_score / 2)
        return normalized_score, risk_factors

    @classmethod
    def calculate_pe_risk(cls, pe_info):
        assessment = assess_detection(
            analysis_type='file',
            file_info={'pe_info': pe_info} if pe_info else None,
        )
        return assessment['score'], assessment['factors']


def calculate_yara_risk(matches):
    """Module-level alias for RiskCalculator.calculate_yara_risk."""
    return RiskCalculator.calculate_yara_risk(matches)


def get_confidence_level(confidence):
    """Map a normalized [0, 1] detection confidence to a SOC/CVSS severity band.

    Aligned with CVSS v3/v4 and Elastic Security canonical risk_score values
    (low=21, medium=47, high=73, critical=99):
      - >= 0.90: Critical
      - >= 0.70: High
      - >= 0.40: Medium
      - <  0.40: Low
    """
    try:
        val = float(confidence or 0.0)
    except (TypeError, ValueError):
        val = 0.0
    return get_rules().scoring.confidence_level(val)


def get_risk_level(risk_score):
    """Convert a 0-100 score (confidence * 100) to a categorical level."""
    try:
        val = float(risk_score or 0.0)
    except (TypeError, ValueError):
        val = 0.0
    return get_confidence_level(val / 100.0)


def get_entropy_risk_level(entropy):
    """Map an entropy value to a risk band."""
    if entropy > 7.2:
        return 'High'
    elif entropy > 6.8:
        return 'Medium'
    return 'Low'


# ---------------------------------------------------------------------------
# Public assessment entry points
# ---------------------------------------------------------------------------


def assess_detection(analysis_type='process', file_info=None,
                     static_results=None, dynamic_results=None,
                     byovd_results=None, edr_results=None):
    """Compute the unified detection assessment dict for a file, process, or driver.

    Returns a dictionary containing:
      - ``confidence``: normalized [0, 1] score (rounded to 3 decimals)
      - ``score``: 0-100 percentage scale (``round(confidence * 100, 1)``)
      - ``score_model``: ``endpointpe-...``, ``findings/detection``,
        ``findings/hygiene``, ``byovd``, or ``clean``
      - ``threshold``: ML classifier threshold if applicable, else ``0.0``
      - ``level``: ``Critical`` / ``High`` / ``Medium`` / ``Low``
      - ``detection_score``: normalized ``findings/detection`` confidence
      - ``hygiene_score``: normalized ``findings/hygiene`` confidence
      - ``buckets``: per-sensor Noisy-OR breakdown sorted by descending confidence
      - ``factors``: concise human-readable explanations
    """
    if analysis_type == 'driver':
        if byovd_results:
            byovd_risk, byovd_factors = _calculate_byovd_risk(byovd_results)
            score = round(min(max(byovd_risk, 0), 100), 1)
            conf = round(score / 100.0, 3)
            level = get_risk_level(score)
            return {
                'score': score,
                'confidence': conf,
                'score_model': 'byovd',
                'threshold': 0.0,
                'level': level,
                'detection_score': conf,
                'detection_level': level,
                'memory_score': 0.0,
                'memory_level': 'Low',
                'memory_buckets': [],
                'memory_factors': [],
                'hygiene_score': 0.0,
                'buckets': [],
                'factors': [f"BYOVD: {factor}" for factor in byovd_factors],
            }
        return {
            'score': 0.0,
            'confidence': 0.0,
            'score_model': 'byovd',
            'threshold': 0.0,
            'level': 'Low',
            'detection_score': 0.0,
            'detection_level': 'Low',
            'memory_score': 0.0,
            'memory_level': 'Low',
            'memory_buckets': [],
            'memory_factors': [],
            'hygiene_score': 0.0,
            'buckets': [],
            'factors': ['No BYOVD analysis available'],
        }

    # 1. Endpoint ML classifier verdict takes top priority when above threshold.
    ml_model, ml_score, ml_threshold, ml_profile = _extract_edr_malware_verdict(
        edr_results
    )

    # 2. Collect structured findings separated into three tracks:
    #    - det_findings: real-world EDR, AV (Defender/CheckPLZ), dynamic YARA, telemetry
    #    - mem_findings: deep memory forensics (Moneta, PE-Sieve, Patriot, HSB)
    #    - hyg_findings: static hygiene (static YARA, PE metadata)
    det_findings = []
    mem_findings = []
    hyg_findings = []

    if edr_results:
        det_findings.extend(_extract_edr_findings(edr_results))

    if analysis_type == 'file' and static_results:
        s_det, s_hyg = _extract_static_findings(static_results)
        det_findings.extend(s_det)
        hyg_findings.extend(s_hyg)

    if dynamic_results:
        d_det, d_mem = _extract_dynamic_findings(dynamic_results, file_info)
        det_findings.extend(d_det)
        mem_findings.extend(d_mem)

    if analysis_type == 'file' and file_info and file_info.get('pe_info'):
        hyg_findings.extend(_extract_pe_info_findings(file_info['pe_info']))

    det_conf, det_buckets = _score_findings(det_findings, dedup_regions=False)
    hyg_conf, hyg_buckets = _score_findings(hyg_findings, dedup_regions=False)
    mem_conf, mem_buckets = _score_findings(mem_findings, dedup_regions=True)
    mem_factors = _format_bucket_factors(mem_buckets, prefix_mode='memory')

    ml_conf = min(max(ml_score, 0.0), 1.0) if ml_score > 0 else 0.0
    ml_meets_threshold = ml_conf > 0.0 and (
        (ml_threshold <= 0.0) or (ml_conf >= ml_threshold)
    )
    det_actionable = _buckets_have_actionable(det_buckets)
    hyg_actionable = _buckets_have_actionable(hyg_buckets)
    mem_actionable = _buckets_have_actionable(mem_buckets)

    if ml_meets_threshold and ml_conf >= det_conf:
        confidence = ml_conf
        score_model = ml_model
        threshold = round(ml_threshold, 3) if ml_threshold > 0 else 0.0
        active_buckets = det_buckets
        factors = _format_ml_factors(
            ml_profile, ml_model, confidence, threshold, det_buckets
        )
    elif det_actionable:
        confidence = max(det_conf, ml_conf) if ml_meets_threshold else det_conf
        score_model = SCORE_MODEL_FINDINGS_DETECTION
        threshold = (
            round(ml_threshold, 3)
            if (ml_meets_threshold and ml_threshold > 0)
            else 0.0
        )
        active_buckets = det_buckets
        factors = _format_bucket_factors(det_buckets, prefix_mode='detection')
    elif mem_actionable:
        confidence = mem_conf
        score_model = SCORE_MODEL_FINDINGS_MEMORY
        threshold = 0.0
        active_buckets = mem_buckets
        factors = mem_factors
    elif hyg_actionable:
        confidence = hyg_conf
        score_model = SCORE_MODEL_FINDINGS_HYGIENE
        threshold = 0.0
        active_buckets = hyg_buckets
        factors = _format_bucket_factors(hyg_buckets, prefix_mode='hygiene')
    elif det_conf > 0.0 or hyg_conf > 0.0 or mem_conf > 0.0:
        low_conf, low_buckets = _score_findings(
            det_findings + hyg_findings + mem_findings, dedup_regions=True
        )
        confidence = low_conf
        score_model = SCORE_MODEL_FINDINGS_LOW
        threshold = 0.0
        active_buckets = low_buckets
        factors = _format_bucket_factors(low_buckets, prefix_mode='detection')
    else:
        confidence = 0.0
        score_model = SCORE_MODEL_CLEAN
        threshold = 0.0
        active_buckets = []
        factors = []

    conf_rounded = round(confidence, 3)
    score_pct = round(confidence * 100.0, 1)
    det_rounded = round(det_conf, 3)
    mem_rounded = round(mem_conf, 3)

    return {
        'score': score_pct,
        'confidence': conf_rounded,
        'score_model': score_model,
        'threshold': threshold,
        'level': get_confidence_level(conf_rounded),
        'detection_score': det_rounded,
        'detection_level': get_confidence_level(det_rounded),
        'memory_score': mem_rounded,
        'memory_level': get_confidence_level(mem_rounded),
        'memory_buckets': mem_buckets,
        'memory_factors': mem_factors,
        'hygiene_score': round(hyg_conf, 3),
        'buckets': active_buckets,
        'factors': factors,
    }


def calculate_risk(analysis_type='process', file_info=None,
                   static_results=None, dynamic_results=None,
                   byovd_results=None, edr_results=None):
    """Backwards-compatible wrapper returning ``(score_0_100, factors)``."""
    assessment = assess_detection(
        analysis_type=analysis_type,
        file_info=file_info,
        static_results=static_results,
        dynamic_results=dynamic_results,
        byovd_results=byovd_results,
        edr_results=edr_results,
    )
    return assessment['score'], assessment['factors']


# ---------------------------------------------------------------------------
# Noisy-OR core
# ---------------------------------------------------------------------------


def _normalize_severity(level):
    if level is None:
        return ''
    if isinstance(level, bool):
        return ''
    if isinstance(level, (int, float)):
        num = int(level)
        if num >= 90:
            return 'critical'
        if num >= 70:
            return 'high'
        if num >= 40:
            return 'medium'
        if num > 0:
            return 'low'
        return ''
    text = str(level).strip().lower()
    if text in ('critical', '100'):
        return 'critical'
    if text in ('high', 'malicious', 'severe', '80'):
        return 'high'
    if text in ('medium', 'mid', 'moderate', 'suspect', 'suspicious', '50'):
        return 'medium'
    if text in ('low', 'minor', '20', '5'):
        return 'low'
    if text in ('info', 'informational'):
        return 'info'
    return ''


def _normalize_hex_key(value):
    if value is None:
        return ''
    if isinstance(value, int):
        return format(value, 'x') if value > 0 else ''
    cleaned = str(value).strip().lower()
    if cleaned.startswith('0x'):
        cleaned = cleaned[2:]
    if not cleaned:
        return ''
    try:
        parsed = int(cleaned, 16)
    except ValueError:
        return ''
    if parsed <= 0:
        return ''
    return format(parsed, 'x')


def _slug_rule(value):
    out = []
    dash = True
    for ch in str(value or '').strip():
        if 'A' <= ch <= 'Z':
            if not dash:
                out.append('-')
            out.append(ch.lower())
            dash = False
        elif ('a' <= ch <= 'z') or ('0' <= ch <= '9'):
            out.append(ch)
            dash = False
        else:
            if not dash:
                out.append('-')
                dash = True
    return ''.join(out).strip('-') or 'finding'


def _normalize_bucket_name(name):
    name = str(name or '').strip().lower()
    if name in ('pe-sieve', 'pe_sieve'):
        return 'pe_sieve'
    if name in ('pe-info', 'pe_info', 'pe'):
        return 'pe-info'
    return name or 'telemetry'


def _severity_band(max_weight):
    return get_rules().scoring.band_for_max_weight(max_weight)


def _bucket_confidence(raw_weight, max_weight):
    scoring = get_rules().scoring
    anchor, ceiling = scoring.band_for_max_weight(max_weight)
    if anchor <= 0:
        return 0.0
    extra = raw_weight - max_weight
    if extra <= 0:
        return anchor
    scale = scoring.extra_weight_scale or FINDINGS_EXTRA_WEIGHT_SCALE
    return anchor + (ceiling - anchor) * (
        1.0 - math.exp(-extra / scale)
    )


def _weight_to_severity(weight):
    scoring = get_rules().scoring
    for sev in ('critical', 'high', 'medium'):
        w = scoring.severity_weight(sev)
        if w > 0 and weight >= w:
            return sev
    if weight > 0:
        return 'low'
    return 'info'


def _buckets_have_actionable(buckets):
    actionable = get_rules().scoring.actionable_severities
    return any(b.get('max_severity') in actionable for b in (buckets or []))


def _parse_region_int(value):
    norm = _normalize_hex_key(value)
    if not norm:
        return 0
    try:
        return int(norm, 16)
    except ValueError:
        return 0


def _score_findings(findings, dedup_regions=False):
    """Deduplicate findings, compute per-bucket confidence, and combine via Noisy-OR."""
    scoring = get_rules().scoring
    dedup = {}
    region_items = []
    for idx, f in enumerate(findings):
        rule = str(f.get('rule') or '').strip().lower()
        if rule == 'elastic/process-termination-followed-by-deletion':
            continue
        severity = _normalize_severity(f.get('severity'))
        weight = scoring.severity_weight(severity)
        if weight <= 0:
            continue

        bucket = _normalize_bucket_name(f.get('tool'))
        region_addr = _parse_region_int(f.get('region_base')) if dedup_regions else 0
        if dedup_regions and region_addr > 0:
            region_size = _as_int(f.get('region_size'))
            region_items.append({
                'addr': region_addr,
                'size': max(region_size, 0),
                'weight': weight,
                'severity': severity,
                'stage': f.get('stage') or 'dynamic',
                'label': f.get('label') or f.get('indicator') or rule,
                'tool': bucket,
            })
            continue

        indicator = str(f.get('indicator') or '').strip().lower()
        clean_rule = rule[6:] if rule.startswith('falco/') else rule
        if not clean_rule and not indicator:
            key = f'anon:{idx}'
        else:
            key = f'{bucket}|{clean_rule}|{indicator}'
        resolved_bucket = bucket

        existing = dedup.get(key)
        if existing is not None:
            if weight > existing['weight']:
                existing['weight'] = weight
                existing['severity'] = severity
                if f.get('label'):
                    existing['label'] = f['label']
            source_tool = _normalize_bucket_name(f.get('tool'))
            if source_tool and source_tool not in existing['tools']:
                existing['tools'].append(source_tool)
        else:
            source_tool = _normalize_bucket_name(f.get('tool'))
            dedup[key] = {
                'bucket': resolved_bucket,
                'weight': weight,
                'severity': severity,
                'stage': f.get('stage') or 'dynamic',
                'label': f.get('label') or f.get('indicator') or rule,
                'tools': [source_tool] if source_tool else [],
            }

    if region_items:
        # Merge overlapping/sub-section memory findings (e.g., PE-Sieve module
        # base +0x0 and Moneta/Patriot .text +0x1000) deterministically.
        region_items.sort(key=lambda item: (item['addr'], -item['size']))
        min_module_header_span = 0x2000
        merged_regions = []
        for item in region_items:
            span = max(item['size'], min_module_header_span)
            end = item['addr'] + span
            if merged_regions and item['addr'] < merged_regions[-1]['end']:
                prev = merged_regions[-1]
                if item['weight'] > prev['weight']:
                    prev['weight'] = item['weight']
                    prev['severity'] = item['severity']
                    if item['label']:
                        prev['label'] = item['label']
                if end > prev['end']:
                    prev['end'] = end
                if item['tool'] and item['tool'] not in prev['tools']:
                    prev['tools'].append(item['tool'])
            else:
                merged_regions.append({
                    'base': item['addr'],
                    'end': end,
                    'weight': item['weight'],
                    'severity': item['severity'],
                    'stage': item['stage'],
                    'label': item['label'],
                    'tools': [item['tool']] if item['tool'] else [],
                })
        for reg in merged_regions:
            dedup[f"region:{format(reg['base'], 'x')}"] = {
                'bucket': 'memory',
                'weight': reg['weight'],
                'severity': reg['severity'],
                'stage': reg['stage'],
                'label': reg['label'],
                'tools': reg['tools'],
            }

    if not dedup:
        return 0.0, []

    buckets = {}
    for entry in dedup.values():
        bname = entry['bucket']
        acc = buckets.get(bname)
        if acc is None:
            acc = {
                'bucket': bname,
                'raw_weight': 0.0,
                'max_weight': 0.0,
                'count': 0,
                'severities': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
                'stages': set(),
                'tools': [],
                'highlights': [],
            }
            buckets[bname] = acc
        acc['raw_weight'] += entry['weight']
        if entry['weight'] > acc['max_weight']:
            acc['max_weight'] = entry['weight']
        acc['count'] += 1
        acc['severities'][entry['severity']] = (
            acc['severities'].get(entry['severity'], 0) + 1
        )
        acc['stages'].add(entry['stage'])
        for t in entry['tools']:
            if t not in acc['tools']:
                acc['tools'].append(t)
        acc['highlights'].append((entry['weight'], entry['label']))

    survive = 1.0
    bucket_summaries = []
    for bname in sorted(buckets.keys()):
        acc = buckets[bname]
        conf = _bucket_confidence(acc['raw_weight'], acc['max_weight'])
        survive *= (1.0 - conf)
        # Keep top 3 unique highlight labels by severity weight.
        acc['highlights'].sort(key=lambda item: (-item[0], str(item[1])))
        top_labels = []
        for _, lbl in acc['highlights']:
            text = str(lbl or '').strip()
            if text and text not in top_labels:
                top_labels.append(text)
            if len(top_labels) >= 3:
                break

        stage_label = 'Dynamic'
        if 'edr' in acc['stages']:
            stage_label = 'EDR'
        elif 'static' in acc['stages'] and 'dynamic' not in acc['stages']:
            stage_label = 'Static'

        bucket_summaries.append({
            'bucket': bname,
            'confidence': round(conf, 3),
            'raw_weight': round(acc['raw_weight'], 2),
            'max_severity': _weight_to_severity(acc['max_weight']),
            'count': acc['count'],
            'severities': {
                k: v for k, v in acc['severities'].items() if v > 0
            },
            'stage': stage_label,
            'tools': acc['tools'],
            'highlights': top_labels,
        })

    bucket_summaries.sort(key=lambda b: (-b['confidence'], b['bucket']))
    return 1.0 - survive, bucket_summaries


def _format_sev_counts(severities):
    parts = []
    for sev in ('critical', 'high', 'medium', 'low'):
        cnt = severities.get(sev, 0)
        if cnt:
            parts.append(f'{cnt} {sev}')
    return ', '.join(parts)


def _format_bucket_factors(buckets, prefix_mode='detection'):
    factors = []
    for b in buckets:
        if prefix_mode == 'hygiene':
            prefix = 'Hygiene'
        elif prefix_mode == 'memory':
            prefix = 'Memory'
        else:
            prefix = b['stage']
        sev_summary = _format_sev_counts(b['severities'])
        detail = ', '.join(b['highlights'])
        if b['bucket'] == 'memory' and b.get('tools'):
            scanners = '/'.join(b['tools'])
            factors.append(
                f"{prefix}: [memory] {b['confidence']:.3f} ({sev_summary} across {scanners})"
            )
        elif detail:
            factors.append(
                f"{prefix}: [{b['bucket']}] {b['confidence']:.3f} ({sev_summary} — {detail})"
            )
        else:
            factors.append(
                f"{prefix}: [{b['bucket']}] {b['confidence']:.3f} ({sev_summary})"
            )
    return factors


def _format_ml_factors(profile, ml_model, score, threshold, det_buckets):
    if threshold > 0:
        header = (
            f"EDR: [{profile}] {score:.3f} ({ml_model}, threshold {threshold:.3f})"
        )
    else:
        header = f"EDR: [{profile}] {score:.3f} ({ml_model})"
    return [header] + _format_bucket_factors(det_buckets, prefix_mode='detection')


# ---------------------------------------------------------------------------
# Per-analyzer extractors
# ---------------------------------------------------------------------------


def _extract_edr_malware_verdict(edr_results):
    if not isinstance(edr_results, dict):
        return '', 0.0, 0.0, ''
    best_model = ''
    best_score = 0.0
    best_threshold = 0.0
    best_profile = ''

    for profile_name, block in edr_results.items():
        if not isinstance(block, dict):
            continue
        alerts = block.get('alerts') or []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            raw = alert.get('raw') or {}
            file_obj = raw.get('file') if isinstance(raw, dict) else None
            ext_obj = None
            if isinstance(file_obj, dict):
                ext_obj = file_obj.get('Ext') or file_obj.get('ext')
            ml = (
                ext_obj.get('malware_classification')
                if isinstance(ext_obj, dict)
                else None
            )
            if not isinstance(ml, dict):
                continue
            ident = str(ml.get('identifier') or '').strip()
            ver = str(ml.get('version') or '').strip()
            try:
                score = float(ml.get('score') or 0.0)
            except (TypeError, ValueError):
                score = 0.0
            try:
                threshold = float(ml.get('threshold') or 0.0)
            except (TypeError, ValueError):
                threshold = 0.0
            if ident and score > best_score:
                best_model = f'{ident}@{ver}' if ver else ident
                best_score = score
                best_threshold = threshold
                best_profile = str(block.get('profile') or profile_name)
    return best_model, best_score, best_threshold, best_profile


def _extract_edr_findings(edr_results):
    if not isinstance(edr_results, dict):
        return []
    out = []
    for profile_name, block in edr_results.items():
        if not isinstance(block, dict):
            continue
        profile = str(block.get('profile') or profile_name).strip().lower() or 'edr'
        alerts = block.get('alerts') or []
        added_alert = False
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            details = alert.get('details') if isinstance(alert.get('details'), dict) else {}
            title = (
                str(alert.get('title') or '').strip()
                or str(details.get('reason') or '').strip()
                or str(details.get('rule_description') or '').strip()
                or str(details.get('event_code') or '').strip()
            )
            raw = alert.get('raw') if isinstance(alert.get('raw'), dict) else {}
            file_obj = raw.get('file') if isinstance(raw.get('file'), dict) else {}
            ext_obj = file_obj.get('Ext') or file_obj.get('ext') or {}
            ml = ext_obj.get('malware_classification') if isinstance(ext_obj, dict) else {}
            has_ml = isinstance(ml, dict) and bool(str(ml.get('identifier') or '').strip())
            if _ELASTIC_HARNESS_CLEANUP_RULE in title.lower() and not has_ml:
                continue

            severity = _normalize_severity(alert.get('severity'))
            if not severity:
                severity = _normalize_severity(details.get('risk_score'))
            if not severity:
                severity = 'medium'

            rule = f'{profile}/{_slug_rule(title or "alert")}'
            out.append({
                'stage': 'edr',
                'tool': profile,
                'rule': rule,
                'severity': severity,
                'indicator': title or 'EDR alert',
                'label': title or 'EDR alert',
            })
            added_alert = True

        summary = block.get('summary') if isinstance(block.get('summary'), dict) else {}
        execution = block.get('execution') if isinstance(block.get('execution'), dict) else {}
        status = str(block.get('status') or '').strip().lower()
        exec_status = str(execution.get('exec_status') or '').strip().lower()
        if not added_alert and (
            status == 'blocked_by_av'
            or summary.get('blocked_by_av')
            or exec_status == 'virus'
        ):
            out.append({
                'stage': 'edr',
                'tool': profile,
                'rule': f'{profile}/blocked-by-av',
                'severity': 'critical',
                'indicator': 'blocked_by_av',
                'label': f'{block.get("display_name") or profile} blocked binary (AV intercept)',
            })
    return out


def _extract_static_findings(static_results):
    det = []
    hyg = []
    if not isinstance(static_results, dict):
        return det, hyg

    # CheckPLZ AV verdicts are confirmed detections (critical, matching Defender/EDR AV verdicts).
    checkplz = static_results.get('checkplz')
    if isinstance(checkplz, dict):
        cp_findings = checkplz.get('findings')
        if isinstance(cp_findings, dict):
            for key in ('initial_threat', 'final_threat_detection'):
                threat = _checkplz_threat(cp_findings.get(key))
                if threat:
                    det.append({
                        'stage': 'edr',
                        'tool': 'checkplz',
                        'rule': key,
                        'severity': 'critical',
                        'indicator': threat,
                        'label': f'CheckPLZ {threat}',
                    })

    # Static YARA matches belong to findings/hygiene (matching classifyFinding).
    yara = static_results.get('yara')
    if isinstance(yara, dict):
        for match in yara.get('matches') or []:
            hyg.extend(_yara_match_findings(match, stage='static'))

    # stringnalyzer is context-only (not scored).
    return det, hyg


def _checkplz_threat(value):
    if value is None or value is False:
        return ''
    if value is True:
        return 'flagged'
    if isinstance(value, (int, float)):
        return '' if value == 0 else str(value)
    if isinstance(value, (list, dict)):
        return '' if not value else str(value)
    text = str(value).strip()
    if text.lower() in _CLEAN_CHECKPLZ_VALUES:
        return ''
    return text


def _yara_match_findings(match, stage='dynamic'):
    if not isinstance(match, dict):
        return []
    rule = str(match.get('rule') or '').strip()
    meta = match.get('metadata') or match.get('meta') or {}
    sev = _normalize_severity(meta.get('severity')) if isinstance(meta, dict) else ''
    if not sev:
        sev = 'medium'
    indicator = rule or 'yara_match'
    return [{
        'stage': stage,
        'tool': 'yara',
        'rule': rule or 'yara/match',
        'severity': sev,
        'indicator': indicator,
        'label': rule or 'YARA match',
    }]


def _extract_dynamic_findings(dynamic_results, file_info=None):
    """Return ``(det_findings, mem_findings)`` separating real-world detection
    signals (dynamic YARA, RedEdr Defender/telemetry) from deep memory
    forensics (HSB, Patriot, Moneta, PE-Sieve)."""
    if not isinstance(dynamic_results, dict):
        return [], []
    det = []
    mem = []

    # Dynamic YARA (real-world detection)
    yara = dynamic_results.get('yara')
    if isinstance(yara, dict):
        for match in yara.get('matches') or []:
            det.extend(_yara_match_findings(match, stage='dynamic'))

    # RedEdr (Defender verdicts + ETW-TI + audit API + process/network/file/image)
    rededr = dynamic_results.get('rededr')
    if isinstance(rededr, dict):
        payload_pids = _collect_payload_pids(dynamic_results, rededr)
        det.extend(_extract_rededr_findings(rededr, file_info, payload_pids=payload_pids))

    # Deep memory scanners (independent Memory Forensics track)
    hsb = dynamic_results.get('hsb')
    if isinstance(hsb, dict):
        mem.extend(_extract_hsb_findings(hsb))

    patriot = dynamic_results.get('patriot')
    if isinstance(patriot, dict):
        mem.extend(_extract_patriot_findings(patriot))

    moneta = dynamic_results.get('moneta')
    if isinstance(moneta, dict):
        mem.extend(_extract_moneta_findings(moneta))

    pe_sieve = dynamic_results.get('pe_sieve') or dynamic_results.get('pe-sieve')
    if isinstance(pe_sieve, dict):
        mem.extend(_extract_pe_sieve_findings(pe_sieve))

    return det, mem


def _extract_hsb_findings(block):
    findings_obj = block.get('findings')
    if not isinstance(findings_obj, dict):
        return []
    entries = list(findings_obj.get('findings') or [])
    for det in findings_obj.get('detections') or []:
        if isinstance(det, dict):
            entries.extend(det.get('findings') or [])

    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        etype = str(entry.get('type') or '').strip()
        desc = str(entry.get('description') or '').strip()
        raw_msg = str(entry.get('raw_message') or '').strip()
        kind = etype or desc
        indicator = desc or raw_msg or etype
        if not indicator:
            continue
        sev = _normalize_severity(entry.get('severity')) or 'medium'
        out.append({
            'stage': 'dynamic',
            'tool': 'hsb',
            'rule': f'hsb/{_slug_rule(kind)}',
            'severity': sev,
            'indicator': indicator,
            'label': kind or indicator,
        })
    return out


def _extract_patriot_findings(block):
    findings_obj = block.get('findings')
    if not isinstance(findings_obj, dict):
        return []
    out = []
    for entry in findings_obj.get('findings') or []:
        if not isinstance(entry, dict):
            continue
        etype = str(entry.get('type') or '').strip()
        details = str(entry.get('details') or '').strip()
        indicator = details or etype
        if not indicator:
            continue
        parsed = entry.get('parsed_details') if isinstance(entry.get('parsed_details'), dict) else {}
        base = (
            parsed.get('base')
            or parsed.get('region_address')
            or parsed.get('target')
            or ''
        )
        sev = (
            _normalize_severity(entry.get('level'))
            or _normalize_severity(entry.get('severity'))
            or 'medium'
        )
        out.append({
            'stage': 'dynamic',
            'tool': 'patriot',
            'rule': f'patriot/{_slug_rule(etype or details)}',
            'severity': sev,
            'indicator': indicator,
            'region_base': base,
            'region_size': _as_int(parsed.get('size_decimal') or parsed.get('size')),
            'label': etype or indicator,
        })
    return out


def _moneta_annotation_relevant(annotation):
    lower = str(annotation or '').strip().lower()
    if not lower or 'unsigned module' in lower:
        return False
    return (
        'abnormal' in lower
        or 'modified' in lower
        or 'executable' in lower
        or 'non-image' in lower
        or 'inconsistent' in lower
        or 'missing peb' in lower
        or 'mismatching peb' in lower
    )


def _moneta_severity(annotation_or_key, perms='', explicit_sev=''):
    if explicit_sev:
        return explicit_sev
    lower = str(annotation_or_key or '').strip().lower()
    perms_lower = str(perms or '').strip().lower()
    if (
        'rwx' in lower
        or 'rwx' in perms_lower
        or 'modified code' in lower
        or 'total_modified_code' in lower
        or 'non-image' in lower
        or 'total_threads_non_image' in lower
        or 'heap_executable' in lower
        or ('heap' in lower and 'executable' in lower)
        or 'inconsistent' in lower
        or 'abnormal private executable' in lower
        or 'total_abnormal_private_exec' in lower
        or 'total_private_rwx' in lower
    ):
        return 'high'
    return 'medium'


def _extract_moneta_findings(block):
    findings_obj = block.get('findings')
    if not isinstance(findings_obj, dict):
        return []
    explicit_sev = _normalize_severity(findings_obj.get('severity'))
    out = []

    for region in findings_obj.get('memory_regions') or []:
        if not isinstance(region, dict):
            continue
        annotation = (
            region.get('description')
            or region.get('annotation')
            or region.get('name')
            or ''
        )
        if not _moneta_annotation_relevant(annotation):
            continue
        base = region.get('base') or region.get('address') or ''
        perms = region.get('permissions') or region.get('perms') or ''
        out.append({
            'stage': 'dynamic',
            'tool': 'moneta',
            'rule': f'moneta/{_slug_rule(annotation)}',
            'severity': _moneta_severity(annotation, perms=perms, explicit_sev=explicit_sev),
            'indicator': f'{base} {annotation}'.strip(),
            'region_base': base,
            'label': str(annotation).strip(),
        })

    raw_output = findings_obj.get('raw_output')
    if isinstance(raw_output, str) and raw_output:
        for line in raw_output.splitlines():
            parts = line.split('|')
            if len(parts) < 3:
                continue
            m = _REGION_HEADER_RE.match(parts[0].strip())
            if not m:
                continue
            base_hex = _normalize_hex_key(m.group(1))
            col1 = parts[1].strip()
            annotation = ' | '.join(p.strip() for p in parts[2:] if p.strip())
            if not _moneta_annotation_relevant(annotation):
                continue
            ind_prefix = f'0x{base_hex} ' if base_hex else ''
            out.append({
                'stage': 'dynamic',
                'tool': 'moneta',
                'rule': f'moneta/{_slug_rule(annotation)}',
                'severity': _moneta_severity(annotation, perms=col1, explicit_sev=explicit_sev),
                'indicator': f'{ind_prefix}{annotation}',
                'region_base': base_hex,
                'region_size': _as_int('0x' + m.group(2)),
                'label': annotation,
            })

    # Fallback when only aggregated counters are present (e.g. unit fixtures).
    if not out:
        for key in _MONETA_COUNTER_NAMES:
            try:
                count = int(findings_obj.get(key) or 0)
            except (TypeError, ValueError):
                count = 0
            if count > 0:
                out.append({
                    'stage': 'dynamic',
                    'tool': 'moneta',
                    'rule': f'moneta/{_slug_rule(key)}',
                    'severity': _moneta_severity(key, explicit_sev=explicit_sev),
                    'indicator': f'{key}={count}',
                    'label': f'{key}={count}',
                })
    return out


_PE_SIEVE_HIGH_COUNTERS = frozenset({
    'implanted_shc',
    'implanted_pe',
    'implanted',
    'replaced',
})
_PE_SIEVE_LOW_COUNTERS = frozenset({'other'})


def _pe_sieve_dumped_bases(raw_text):
    if not isinstance(raw_text, str) or not raw_text:
        return []
    bases = []
    seen = set()
    for line in raw_text.splitlines():
        lower = line.lower()
        if 'dumped module to:' not in lower and 'dumped pe to:' not in lower:
            continue
        for token in re.split(r'[\\\s]+', line):
            tlow = token.lower()
            ext = ''
            for suffix in ('.shc', '.dll', '.exe'):
                if tlow.endswith(suffix):
                    ext = suffix
                    break
            if not ext:
                continue
            # Filenames look like "<hex>.shc" or "<hex>.name.dll"
            candidate = token[:-len(ext)].split('.')[0]
            norm = _normalize_hex_key(candidate)
            if norm and norm not in seen:
                seen.add(norm)
                bases.append((norm, ext))
    return bases


def _pe_sieve_summary_count(findings_obj, raw_text, field, label):
    val = _as_int(findings_obj.get(field))
    if val > 0:
        return val
    want = label.lower() + ':'
    for line in str(raw_text or '').splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(want):
            return _as_int(stripped[len(want):].strip())
    return 0


def _extract_pe_sieve_findings(block):
    findings_obj = block.get('findings')
    if not isinstance(findings_obj, dict):
        return []
    explicit_sev = _normalize_severity(findings_obj.get('severity'))
    raw_text = findings_obj.get('raw_output') or ''
    bases = _pe_sieve_dumped_bases(raw_text)
    if bases:
        implanted_pe = _pe_sieve_summary_count(findings_obj, raw_text, 'implanted_pe', 'Implanted PE')
        replaced = _pe_sieve_summary_count(findings_obj, raw_text, 'replaced', 'Replaced')
        hooked = _pe_sieve_summary_count(findings_obj, raw_text, 'hooked', 'Hooked')
        hdrs_mod = _pe_sieve_summary_count(findings_obj, raw_text, 'hdrs_modified', 'Hdrs Modified')
        iat_hooks = _pe_sieve_summary_count(findings_obj, raw_text, 'iat_hooks', 'IAT Hooks')
        pe_dumps_are_hooked = (
            implanted_pe == 0
            and replaced == 0
            and (hooked > 0 or hdrs_mod > 0 or iat_hooks > 0)
        )
        out = []
        for base, ext in bases:
            if ext == '.shc':
                kind = 'implanted_shc'
                sev = explicit_sev or 'high'
            elif pe_dumps_are_hooked:
                kind = 'hooked'
                sev = explicit_sev or 'medium'
            else:
                kind = 'implanted_pe'
                sev = explicit_sev or 'high'
            out.append({
                'stage': 'dynamic',
                'tool': 'pe_sieve',
                'rule': f'pe_sieve/{_slug_rule(kind)}',
                'severity': sev,
                'indicator': f'{kind} at 0x{base}',
                'region_base': base,
                'label': f'{kind} at 0x{base}',
            })
        return out

    out = []
    for name in _PE_SIEVE_COUNTER_NAMES:
        try:
            count = int(findings_obj.get(name) or 0)
        except (TypeError, ValueError):
            count = 0
        if count > 0:
            if explicit_sev:
                sev = explicit_sev
            elif name in _PE_SIEVE_HIGH_COUNTERS:
                sev = 'high'
            elif name in _PE_SIEVE_LOW_COUNTERS:
                sev = 'low'
            else:
                sev = 'medium'
            out.append({
                'stage': 'dynamic',
                'tool': 'pe_sieve',
                'rule': f'pe_sieve/{_slug_rule(name)}',
                'severity': sev,
                'indicator': f'{name}={count}',
                'label': f'{name}={count}',
            })
    return out


_SYSTEM_ROOT_RE = re.compile(
    r'^(?:[a-z]:|\\device\\harddiskvolume\d+|\\\?\?\\[a-z]:)?\\(?:windows|systemroot)\\'
)


def _is_system_windows_path(path):
    if not path:
        return False
    lower = str(path).strip().replace('/', '\\').lower()
    if any(marker in lower for marker in _SYSTEM_DIR_MARKERS):
        return True
    if _SYSTEM_ROOT_RE.match(lower):
        return True
    return False


def _collect_payload_pids(dynamic_results, rededr_block=None):
    """Collect the payload root PID and any descendant PIDs tracked by
    LitterBox so ambient system-process RedEdr events are excluded."""
    pids = set()
    if isinstance(dynamic_results, dict):
        meta = dynamic_results.get('analysis_metadata')
        if isinstance(meta, dict):
            root_pid = _as_int(meta.get('root_pid'))
            if root_pid:
                pids.add(root_pid)
            for key in ('scanned_pids', 'process_tree'):
                for entry in meta.get(key) or []:
                    if isinstance(entry, dict):
                        pid = _as_int(entry.get('pid'))
                        if pid:
                            pids.add(pid)
    if isinstance(rededr_block, dict):
        findings_obj = rededr_block.get('findings')
        if isinstance(findings_obj, dict):
            # Only fall back to RedEdr's process_info.pid when analysis_metadata
            # had no authoritative PIDs (process_info.pid comes from the first
            # ETW event and can occasionally belong to an ambient/scanner PID).
            if not pids:
                pinfo = findings_obj.get('process_info')
                if isinstance(pinfo, dict):
                    pid = _as_int(pinfo.get('pid'))
                    if pid:
                        pids.add(pid)
            if pids:
                changed = True
                while changed:
                    changed = False
                    for ev in findings_obj.get('child_processes') or []:
                        if not isinstance(ev, dict):
                            continue
                        cpid = _as_int(ev.get('pid'))
                        cppid = _as_int(ev.get('ppid') or ev.get('parent_pid'))
                        if cpid and cppid in pids and cpid not in pids:
                            pids.add(cpid)
                            changed = True
    return pids


def _etwti_operation(event_name):
    action = str(event_name or '').strip().upper()
    if action.startswith('KERNEL_THREATINT_TASK_'):
        action = action[len('KERNEL_THREATINT_TASK_'):]
    if 'WRITEVM' in action:
        return 'write'
    if 'READVM' in action:
        return 'read'
    if 'PROTECTVM' in action:
        return 'protect'
    if 'ALLOCVM' in action:
        return 'allocate'
    if 'SUSPENDRESUME' in action:
        return 'suspend'
    if 'MAPVIEW' in action:
        return 'map'
    return action.lower()


def _as_int(value):
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return 0
    try:
        return int(text, 16) if text.lower().startswith('0x') else int(text)
    except ValueError:
        return 0


def _resolve_rule_indicator(tmpl, **kwargs):
    out = str(tmpl or '')
    for k, v in kwargs.items():
        out = out.replace('{' + k + '}', str(v or ''))
    return out


def _extract_rededr_findings(block, file_info=None, payload_pids=None):
    findings_obj = block.get('findings')
    if not isinstance(findings_obj, dict):
        return []
    rules = get_rules()
    out = []

    proc_info = findings_obj.get('process_info') or {}
    root_pid = _as_int(proc_info.get('pid'))
    pids = set(payload_pids or ())
    if not pids and root_pid:
        pids.add(root_pid)
    payload_image = str(proc_info.get('image_path') or '').strip().lower()
    orig_name = (
        str((file_info or {}).get('original_name') or '').strip().lower()
    )

    # 1. Defender threat verdicts -> critical in 'defender' bucket.
    defender_events = findings_obj.get('defender_events') or []
    threat_hits = [
        e for e in defender_events
        if isinstance(e, dict) and e.get('category') == 'threat'
    ]
    if threat_hits:
        matched = rules.match_category('defender', {'defender_verdict': True, 'event': 'Defender threat verdict'})
        if matched:
            out.append({
                'stage': 'dynamic',
                'tool': 'defender',
                'rule': matched['id'],
                'severity': matched['severity'],
                'indicator': 'Defender threat verdict',
                'label': f'Microsoft Defender threat verdict ({len(threat_hits)})',
            })

    # 2. ETW-TI memory operations (grouped by caller, target, operation).
    seen_mem = set()
    mem_count = 0
    for ev in findings_obj.get('etwti_events') or []:
        if not isinstance(ev, dict):
            continue
        op = _etwti_operation(ev.get('action') or ev.get('event'))
        if not op:
            continue
        actor = _as_int(ev.get('calling_pid') or ev.get('pid'))
        target = _as_int(ev.get('target_pid'))
        if pids and actor != 0 and actor not in pids:
            continue
        matched = rules.match_category('memory', {
            'operation': op,
            'actor_pid': actor,
            'target_pid': target,
            'target_image': ev.get('target_image') or ev.get('target_process') or '',
            'protection': ev.get('protection') or ev.get('new_protection') or ev.get('allocation_protect') or '',
            'size': _as_int(ev.get('size') or ev.get('region_size')),
            'stack': ev.get('stack') or '',
        })
        if not matched:
            continue
        rule_id = matched['id']
        ind = matched['indicator'] or op
        dedupe = (rule_id, ind, target)
        if dedupe in seen_mem:
            continue
        seen_mem.add(dedupe)
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': rule_id,
            'severity': matched['severity'],
            'indicator': f'{ind}:{target}' if target else ind,
            'label': ind,
        })
        mem_count += 1
        limit = matched['limit'] or 8
        if mem_count >= limit:
            break

    # 3. Audit API calls (matching telemetry/db_collect.go via shared YAML rules).
    seen_audit = set()
    for ev in findings_obj.get('audit_api_calls') or []:
        if not isinstance(ev, dict):
            continue
        event_id = _as_int(ev.get('event_id'))
        caller = _as_int(ev.get('caller_pid') or ev.get('pid'))
        target = _as_int(ev.get('target_pid'))
        access = _as_int(ev.get('desired_access'))
        if pids and caller != 0 and caller not in pids:
            continue
        remote = target != 0 and caller != 0 and target != caller
        if event_id == 5 and not remote:
            continue
        matched = rules.match_category('audit', {
            'event': ev.get('event') or '',
            'event_id': event_id,
            'actor_pid': caller,
            'target_pid': target,
            'target_image': ev.get('target_image') or ev.get('target_process') or '',
            'access': access,
        })
        if not matched:
            continue
        audit_key = (matched['id'], matched['severity'], event_id, remote)
        if audit_key in seen_audit:
            continue
        seen_audit.add(audit_key)
        ind = matched['indicator'] or 'AuditAPI'
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': matched['id'],
            'severity': matched['severity'],
            'indicator': ind,
            'label': ind,
        })

    # 4. Child processes.
    seen_proc = set()
    for ev in findings_obj.get('child_processes') or []:
        if not isinstance(ev, dict):
            continue
        pid = _as_int(ev.get('pid'))
        ppid = _as_int(ev.get('ppid') or ev.get('parent_pid'))
        if pid and root_pid and pid == root_pid:
            continue
        if pids and ppid != 0 and ppid not in pids:
            continue
        image = str(ev.get('image_name') or '').strip()
        if orig_name and image.lower().endswith(orig_name):
            continue
        key = (pid, image.lower())
        if key in seen_proc:
            continue
        seen_proc.add(key)
        matched = rules.match_category('process', {
            'operation': 'create',
            'image': image,
        })
        if not matched:
            continue
        child_base = os.path.basename(image.replace('\\', '/')) or 'child'
        ind = matched['indicator'] or 'CreateProcessW'
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': matched['id'],
            'severity': matched['severity'],
            'indicator': f'{ind}:{child_base.lower()}',
            'label': f'{ind} ({child_base})',
        })

    # 5. Outbound network flows (up to rule limit, default 5).
    seen_net = set()
    for ev in findings_obj.get('network_activity') or []:
        if not isinstance(ev, dict):
            continue
        ev_pid = _as_int(ev.get('pid') or ev.get('process_id'))
        if pids and ev_pid != 0 and ev_pid not in pids:
            continue
        proto = str(ev.get('proto') or 'flow').lower()
        remote = f"{ev.get('remote_addr') or '?'}:{ev.get('remote_port') or 0}"
        local = f"{ev.get('local_addr') or '?'}:{ev.get('local_port') or 0}"
        key = f'{proto}|{local}->{remote}'
        if key in seen_net:
            continue
        seen_net.add(key)
        matched = rules.match_category('network', {
            'event': ev.get('event') or '',
            'stack': ev.get('stack') or '',
        })
        if not matched:
            continue
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': matched['id'],
            'severity': matched['severity'],
            'indicator': f'{proto}:{remote}',
            'label': f'network {proto} {remote}',
        })
        limit = matched['limit'] or 5
        if len(seen_net) >= limit:
            break

    # 6. Non-system file activity (up to rule limit, default 5).
    seen_files = set()
    for ev in findings_obj.get('file_operations') or []:
        if not isinstance(ev, dict):
            continue
        ev_pid = _as_int(ev.get('pid') or ev.get('process_id'))
        if pids and ev_pid != 0 and ev_pid not in pids:
            continue
        path = str(ev.get('path') or '').strip()
        is_sys = not path or _is_system_windows_path(path)
        if is_sys:
            continue
        low = path.lower()
        if low in seen_files:
            continue
        seen_files.add(low)
        op = str(ev.get('operation') or '').lower()
        file_op = 'CreateFileW'
        if 'write' in op:
            file_op = 'WriteFile'
        elif 'delete' in op:
            file_op = 'DeleteFileW'
        elif 'rename' in op:
            file_op = 'MoveFileExW'
        matched = rules.match_category('file', {
            'operation': op,
            'path': path,
            'is_system_path': is_sys,
        })
        if not matched:
            continue
        ind = _resolve_rule_indicator(matched['indicator'], file_op=file_op) or file_op
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': matched['id'],
            'severity': matched['severity'],
            'indicator': f'{ind}:{low}',
            'label': ind,
        })
        limit = matched['limit'] or 5
        if len(seen_files) >= limit:
            break

    # 7. Non-system image loads (up to rule limit, default 5).
    md5_prefix = str((file_info or {}).get('md5') or '').strip().lower()
    seen_imgs = set()
    for ev in findings_obj.get('image_loads') or []:
        if not isinstance(ev, dict):
            continue
        ev_pid = _as_int(ev.get('pid') or ev.get('process_id'))
        if pids and ev_pid != 0 and ev_pid not in pids:
            continue
        img = str(ev.get('image_name') or '').strip()
        is_sys = not img or _is_system_windows_path(img)
        if is_sys:
            continue
        low = img.lower()
        base = os.path.basename(img.replace('\\', '/')) or img
        base_low = base.lower()
        if base_low == 'dll_runner.exe':
            continue
        if payload_image and low == payload_image:
            continue
        if (orig_name and low.endswith(orig_name)) or (
            md5_prefix and base_low.startswith(f'{md5_prefix}_')
        ):
            continue
        if low in seen_imgs:
            continue
        seen_imgs.add(low)
        matched = rules.match_category('image', {
            'image': img,
            'is_system_path': is_sys,
        })
        if not matched:
            continue
        ind = _resolve_rule_indicator(matched['indicator'], base=base) or base
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': matched['id'],
            'severity': matched['severity'],
            'indicator': ind,
            'label': f'user image {ind}',
        })
        limit = matched['limit'] or 5
        if len(seen_imgs) >= limit:
            break

    # 8. Correlated behavioral chains (evaluated against fired rule IDs).
    fired_ids = {f.get('rule', '').lower() for f in out if f.get('rule')}
    for corr in rules.match_correlations(fired_ids):
        out.append({
            'stage': 'dynamic',
            'tool': 'telemetry',
            'rule': corr['id'],
            'severity': corr['severity'],
            'indicator': corr['indicator'],
            'label': corr['indicator'],
        })

    return out


def _extract_pe_info_findings(pe_info):
    """Extract static PE hygiene findings from pe_info."""
    if not isinstance(pe_info, dict):
        return []
    out = []

    checksum = pe_info.get('checksum_info')
    if isinstance(checksum, dict):
        is_valid = checksum.get('is_valid')
        needs_update = bool(checksum.get('needs_update'))
        stored = checksum.get('stored_checksum')
        calc = checksum.get('calculated_checksum')
        mismatch = (
            (is_valid is False)
            or needs_update
            or (stored is not None and calc is not None and stored != calc)
        )
        if mismatch and checksum.get('build_with') not in ('go', 'rust'):
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/checksum',
                'severity': 'medium',
                'indicator': 'PE checksum',
                'label': 'PE checksum mismatch',
            })

    for note in (pe_info.get('detection_notes') or [])[:32]:
        if not isinstance(note, str) or not note.strip():
            continue
        lower = note.lower()
        if 'checksum' in lower and any(
            w in lower for w in ('invalid', 'mismatch', 'missing')
        ):
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/checksum',
                'severity': 'medium',
                'indicator': 'PE checksum',
                'label': 'PE checksum mismatch',
            })
        elif 'non-standard pe section' in lower or 'nonstandard pe section' in lower:
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/sections',
                'severity': 'medium',
                'indicator': 'Non-standard PE sections',
                'label': 'Non-standard PE sections',
            })
        elif 'process injection' in lower:
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/injection',
                'severity': 'medium',
                'indicator': 'Process injection capabilities',
                'label': 'Process injection capabilities',
            })

    for imp in (pe_info.get('suspicious_imports') or [])[:64]:
        if not isinstance(imp, dict) or imp.get('is_runtime_import'):
            continue
        fn = str(imp.get('function') or '').strip()
        if fn:
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/import',
                'severity': 'low',
                'indicator': fn,
                'label': f'import {fn}',
            })

    for sec in (pe_info.get('sections') or [])[:64]:
        if not isinstance(sec, dict):
            continue
        name = str(sec.get('name') or '').strip()
        try:
            entropy = float(sec.get('entropy') or 0.0)
        except (TypeError, ValueError):
            entropy = 0.0
        if name and entropy >= 7.5:
            out.append({
                'stage': 'static',
                'tool': 'pe-info',
                'rule': 'pe/entropy',
                'severity': 'medium',
                'indicator': name,
                'label': f'section {name} entropy {entropy:.2f}',
            })

    return out


# ---------------------------------------------------------------------------
# BYOVD driver scoring (unchanged 0-100 exploitation potential scale)
# ---------------------------------------------------------------------------


def _calculate_byovd_risk(byovd_results):
    risk_score = 0
    risk_factors = []

    if not byovd_results:
        return 0, []

    findings = byovd_results.get('findings', {})
    summary = findings.get('summary', {})
    detailed = findings.get('detailed_analysis', {})

    is_lol = summary.get('is_loldriver', False)
    win10_blocked = summary.get('is_win10_blocked', False)
    win11_blocked = summary.get('is_win11_blocked', False)

    critical_imports = detailed.get('critical_imports', '')
    has_terminate_process = detailed.get('has_terminate_process', False)
    has_communication = detailed.get('has_communication', False)
    has_dangerous_imports = detailed.get('has_dangerous_imports', False)

    has_danger = bool(
        has_dangerous_imports or
        (isinstance(critical_imports, str) and critical_imports.strip()) or
        has_terminate_process or
        has_communication
    )

    if win11_blocked and win10_blocked:
        risk_factors.append(
            "Blocked on both Windows 10 and 11 - minimal exploitation potential"
        )
        return 0, risk_factors

    if has_danger:
        risk_score += 55
        danger_factors = []
        if has_dangerous_imports:
            danger_factors.append("critical-import flag observed")
        if critical_imports and critical_imports.strip():
            danger_factors.append("critical imports listed")
        if has_terminate_process:
            danger_factors.append("process termination capability")
        if has_communication:
            danger_factors.append("communication mechanisms")

        if danger_factors:
            risk_factors.append(
                f"Critical capabilities: {', '.join(danger_factors)}"
            )

    if not win11_blocked:
        risk_score += 25
        risk_factors.append("Not blocked on Windows 11")
    else:
        risk_score -= 50
        risk_factors.append("Blocked on Windows 11")

    if not win10_blocked:
        risk_score += 20
        risk_factors.append("Not blocked on Windows 10")
    else:
        risk_score -= 20
        risk_factors.append("Blocked on Windows 10")

    if not is_lol:
        risk_score += 10
        risk_factors.append("Not listed in LOLDrivers database")
    else:
        risk_score -= 5
        risk_factors.append("Listed in LOLDrivers database")

    final_score = max(0, min(100, risk_score))

    if detailed.get('win10_block_reason'):
        risk_factors.append(f"Win10 block reason: {detailed['win10_block_reason']}")
    if detailed.get('win11_block_reason'):
        risk_factors.append(f"Win11 block reason: {detailed['win11_block_reason']}")

    return final_score, risk_factors
