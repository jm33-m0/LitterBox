"""Unit tests for the CVSS/SOC-calibrated Noisy-OR + Endpoint-ML detection scoring system."""

import json
import math
import os
import tempfile
import unittest

from tests._stubs import install_stubs

install_stubs()

from app.services import summary_cache  # noqa: E402
from app.utils.risk_analyzer import (  # noqa: E402
    FINDINGS_EXTRA_WEIGHT_SCALE,
    SCORE_MODEL_CLEAN,
    SCORE_MODEL_FINDINGS_DETECTION,
    SCORE_MODEL_FINDINGS_HYGIENE,
    _normalize_severity,
    assess_detection,
    calculate_risk,
    get_confidence_level,
    get_risk_level,
)


class TestNoisyORDetectionScoring(unittest.TestCase):
    def test_clean_sample_scores_zero(self):
        res = assess_detection(analysis_type='file', file_info={}, static_results={}, dynamic_results={})
        self.assertEqual(res['confidence'], 0.0)
        self.assertEqual(res['score'], 0.0)
        self.assertEqual(res['score_model'], SCORE_MODEL_CLEAN)
        self.assertEqual(res['level'], 'Low')
        self.assertEqual(res['buckets'], [])
        self.assertEqual(res['factors'], [])

    def test_single_severity_anchors_and_soc_bands(self):
        # Single HSB finding at each severity matches CVSS/SOC-calibrated anchors:
        # low=0.050 (Low), single medium=0.200 (Low), high=0.700 (High), critical=0.900 (Critical).
        expected = [
            ('LOW', 0.050, 'Low'),
            ('MID', 0.200, 'Low'),
            ('HIGH', 0.700, 'High'),
            ('CRITICAL', 0.900, 'Critical'),
        ]
        for hsb_sev, want_conf, want_level in expected:
            dyn = {
                'hsb': {
                    'findings': {
                        'detections': [{
                            'pid': 100,
                            'findings': [{
                                'type': f'Rule_{hsb_sev}',
                                'description': f'desc {hsb_sev}',
                                'severity': hsb_sev,
                            }],
                        }],
                    },
                },
            }
            res = assess_detection(analysis_type='file', dynamic_results=dyn)
            self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
            self.assertAlmostEqual(res['confidence'], want_conf, places=3)
            self.assertEqual(res['level'], want_level)

    def test_clustered_medium_findings_reach_medium_band(self):
        # 6 distinct medium findings in one bucket: extra = 5 * 1.5 = 7.5
        # conf = 0.20 + 0.35 * (1 - exp(-7.5 / 8.0)) ~= 0.413 -> Medium (>= 0.40).
        dyn = {
            'hsb': {
                'findings': {
                    'detections': [{
                        'pid': 100,
                        'findings': [
                            {'type': f'MediumRule_{i}', 'severity': 'MID'}
                            for i in range(6)
                        ],
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        want = 0.20 + (0.55 - 0.20) * (1.0 - math.exp(-7.5 / FINDINGS_EXTRA_WEIGHT_SCALE))
        self.assertAlmostEqual(res['confidence'], round(want, 3), places=3)
        self.assertEqual(res['level'], 'Medium')

    def test_within_bucket_diminishing_returns_and_cross_bucket_noisy_or(self):
        # Bucket 1 (hsb): 2 HIGH findings -> max=4.0, raw=8.0, extra=4.0
        #   conf_hsb = 0.70 + (0.85 - 0.70) * (1 - exp(-4.0 / 8.0))
        # Bucket 2 (memory): 1 MEDIUM finding -> conf_mem = 0.20
        # Combined Noisy-OR = 1 - (1 - conf_hsb) * (1 - conf_mem)
        dyn = {
            'hsb': {
                'findings': {
                    'detections': [{
                        'pid': 100,
                        'findings': [
                            {'type': 'Suspicious Timer', 'severity': 'HIGH'},
                            {'type': 'Module Stomping', 'severity': 'HIGH'},
                        ],
                    }],
                },
            },
            'patriot': {
                'findings': {
                    'findings': [{
                        'type': 'elevatedUnbackedExecute',
                        'level': 'MEDIUM',
                        'details': 'Region at 0x1000',
                        'parsed_details': {'base': '0x00001000'},
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        conf_hsb = 0.70 + (0.85 - 0.70) * (1.0 - math.exp(-4.0 / FINDINGS_EXTRA_WEIGHT_SCALE))
        conf_mem = 0.20
        want = 1.0 - (1.0 - conf_hsb) * (1.0 - conf_mem)
        self.assertAlmostEqual(res['confidence'], round(want, 3), places=3)
        self.assertEqual(res['score'], round(want * 100.0, 1))
        self.assertEqual([b['bucket'] for b in res['buckets']], ['hsb', 'memory'])

    def test_cross_analyzer_memory_region_dedupes_into_single_memory_bucket(self):
        # Moneta, PE-Sieve, and Patriot all reporting 0x7ff600001000 collapse into
        # one single region:7ff600001000 entry in the 'memory' bucket (HIGH -> 0.700).
        dyn = {
            'moneta': {
                'findings': {
                    'raw_output': '0x00007FF600001000:0x1000 | RWX | Abnormal private executable memory\n',
                },
            },
            'pe_sieve': {
                'findings': {
                    'raw_output': 'Dumped module to: C:\\dumps\\7ff600001000.shc\n',
                },
            },
            'patriot': {
                'findings': {
                    'findings': [{
                        'type': 'peIntegrity',
                        'level': 'HIGH',
                        'details': 'Modified PE',
                        'parsed_details': {'region_address': '0x7ff600001000'},
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        self.assertEqual(res['confidence'], 0.700)
        self.assertEqual(res['level'], 'High')
        self.assertEqual(len(res['buckets']), 1)
        self.assertEqual(res['buckets'][0]['bucket'], 'memory')
        self.assertEqual(res['buckets'][0]['count'], 1)
        self.assertEqual(
            set(res['buckets'][0]['tools']),
            {'moneta', 'pe_sieve', 'patriot'},
        )

    def test_memory_implants_outscore_benign_telemetry(self):
        # PE-Sieve counter fallback for implanted_pe + replaced must score High (>= 0.70)
        # and include all non-zero counters (not stop at the first one).
        pesieve_dyn = {
            'pe_sieve': {
                'findings': {
                    'implanted_pe': 2,
                    'replaced': 1,
                    'hooked': 1,
                },
            },
        }
        res_ps = assess_detection(analysis_type='file', dynamic_results=pesieve_dyn)
        self.assertEqual(res_ps['level'], 'High')
        self.assertGreater(res_ps['confidence'], 0.70)
        self.assertEqual(res_ps['buckets'][0]['count'], 3)

        # Moneta RWX private memory must score High (0.70), not Medium.
        moneta_dyn = {
            'moneta': {
                'findings': {
                    'total_private_rwx': 1,
                },
            },
        }
        res_mon = assess_detection(analysis_type='file', dynamic_results=moneta_dyn)
        self.assertEqual(res_mon['confidence'], 0.700)
        self.assertEqual(res_mon['level'], 'High')

        # Benign runtime telemetry (self VirtualProtect, self SuspendThread, query-only
        # OpenProcess, single child + single network flow) must remain Low (< 0.40).
        benign_telemetry = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'PROTECTVM', 'calling_pid': 100, 'target_pid': 100},
                        {'action': 'SUSPENDRESUME', 'calling_pid': 100, 'target_pid': 100},
                        {'action': 'ALLOCVM', 'calling_pid': 100, 'target_pid': 100},
                    ],
                    'audit_api_calls': [
                        {'event_id': 5, 'caller_pid': 100, 'target_pid': 200, 'desired_access': 0x1000},
                    ],
                    'child_processes': [
                        {'pid': 101, 'image_name': r'C:\Users\alice\helper.exe'},
                    ],
                    'network_activity': [
                        {'proto': 'tcp', 'local_addr': '10.0.0.2', 'local_port': 51234, 'remote_addr': '1.1.1.1', 'remote_port': 443},
                    ],
                },
            },
        }
        res_benign = assess_detection(analysis_type='file', dynamic_results=benign_telemetry)
        self.assertEqual(res_benign['level'], 'Low')
        self.assertLess(res_benign['confidence'], 0.40)

        # True cross-process injection primitives must score High (>= 0.70).
        inject_telemetry = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'WRITEVM', 'calling_pid': 100, 'target_pid': 200},
                        {'action': 'PROTECTVM', 'calling_pid': 100, 'target_pid': 200},
                    ],
                    'audit_api_calls': [
                        {'event_id': 5, 'caller_pid': 100, 'target_pid': 200, 'desired_access': 0x1F0FFF},
                    ],
                },
            },
        }
        res_inj = assess_detection(analysis_type='file', dynamic_results=inject_telemetry)
        self.assertEqual(res_inj['level'], 'High')
        self.assertGreaterEqual(res_inj['confidence'], 0.70)

    def test_rededr_defender_verdict_and_etwti_scoring(self):
        # Defender scan events alone must score 0.
        scan_only = {
            'rededr': {
                'findings': {
                    'defender_events': [
                        {'category': 'scan', 'event': 'BmModuleLoad'},
                        {'category': 'internal', 'event': 'BmInternal'},
                    ],
                },
            },
        }
        self.assertEqual(assess_detection(analysis_type='file', dynamic_results=scan_only)['confidence'], 0.0)

        # Defender threat verdict (critical=0.900) + ETW-TI cross-process write (high=0.700)
        # => 1 - (1 - 0.90) * (1 - 0.70) = 0.970.
        combined = {
            'rededr': {
                'findings': {
                    'defender_events': [
                        {'category': 'threat', 'event': 'ThreatFound', 'verdict': 'Trojan:Win64/Test'},
                    ],
                    'etwti_events': [
                        {
                            'action': 'WRITEVM',
                            'event': 'KERNEL_THREATINT_TASK_WRITEVM',
                            'calling_pid': 100,
                            'target_pid': 200,
                        },
                    ],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=combined)
        self.assertAlmostEqual(res['confidence'], 0.970, places=3)
        self.assertEqual(res['level'], 'Critical')
        self.assertTrue(any('Defender threat verdict' in f for f in res['factors']))

    def test_endpoint_ml_verdict_monotonic_and_harness_cleanup_excluded(self):
        edr_only_cleanup = {
            'elastic': {
                'profile': 'elastic',
                'status': 'completed',
                'alerts': [{
                    'severity': 'medium',
                    'title': 'Process Termination followed by Deletion',
                    'details': {'risk_score': 47},
                }],
            },
        }
        res_clean = assess_detection(analysis_type='file', edr_results=edr_only_cleanup)
        self.assertEqual(res_clean['confidence'], 0.0)
        self.assertEqual(res_clean['score_model'], SCORE_MODEL_CLEAN)

        # Above-threshold ML score leads when it exceeds bucket det_conf.
        edr_ml = {
            'elastic': {
                'profile': 'elastic',
                'status': 'blocked_by_av',
                'alerts': [{
                    'severity': 'high',
                    'title': 'Malware Prevention Alert',
                    'details': {'risk_score': 73},
                    'raw': {
                        'file': {
                            'Ext': {
                                'malware_classification': {
                                    'identifier': 'endpointpe-v4-model',
                                    'version': '4.0.74000',
                                    'score': 0.738,
                                    'threshold': 0.580,
                                },
                            },
                        },
                    },
                }],
            },
        }
        res_ml = assess_detection(analysis_type='file', edr_results=edr_ml)
        self.assertEqual(res_ml['score_model'], 'endpointpe-v4-model@4.0.74000')
        self.assertAlmostEqual(res_ml['confidence'], 0.738, places=3)
        self.assertAlmostEqual(res_ml['threshold'], 0.580, places=3)
        self.assertEqual(res_ml['level'], 'High')

        # Sub-threshold ML score must NOT suppress stronger runtime detections.
        edr_sub_ml = {
            'elastic': {
                'profile': 'elastic',
                'status': 'completed',
                'alerts': [{
                    'severity': 'low',
                    'title': 'Informational PE Scan',
                    'raw': {
                        'file': {
                            'Ext': {
                                'malware_classification': {
                                    'identifier': 'endpointpe-v4-model',
                                    'version': '4.0.74000',
                                    'score': 0.250,
                                    'threshold': 0.580,
                                },
                            },
                        },
                    },
                }],
            },
        }
        dyn_implant = {
            'pe_sieve': {'findings': {'implanted_shc': 1}},
        }
        res_mono = assess_detection(
            analysis_type='file',
            edr_results=edr_sub_ml,
            dynamic_results=dyn_implant,
        )
        self.assertEqual(res_mono['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertGreaterEqual(res_mono['confidence'], 0.70)
        self.assertEqual(res_mono['level'], 'High')

        # blocked_by_av without indexed alerts must score Critical (0.900).
        edr_blocked = {
            'elastic': {
                'profile': 'elastic',
                'status': 'blocked_by_av',
                'alerts': [],
            },
        }
        res_blocked = assess_detection(analysis_type='file', edr_results=edr_blocked)
        self.assertEqual(res_blocked['confidence'], 0.900)
        self.assertEqual(res_blocked['level'], 'Critical')

    def test_hygiene_not_erased_by_low_telemetry_and_runtime_imports_skipped(self):
        file_info = {
            'pe_info': {
                'checksum_info': {
                    'is_valid': False,
                    'stored_checksum': 0,
                    'calculated_checksum': 1234,
                },
                'sections': [{'name': '.text', 'entropy': 7.82}],
                'suspicious_imports': [
                    {'function': 'VirtualAlloc', 'is_runtime_import': True},
                ],
            },
        }
        static_res = {
            'stringnalyzer': {'findings': {'found_suspicious_strings': ['VirtualAlloc']}},
            'yara': {'matches': [{'rule': 'CobaltStrike_Beacon', 'metadata': {'severity': 'high'}}]},
        }
        hyg = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_res,
        )
        self.assertEqual(hyg['score_model'], SCORE_MODEL_FINDINGS_HYGIENE)
        self.assertGreaterEqual(hyg['confidence'], 0.70)
        # Runtime import must have been filtered out of pe-info bucket.
        pe_bucket = next(b for b in hyg['buckets'] if b['bucket'] == 'pe-info')
        self.assertEqual(pe_bucket['count'], 2)  # checksum + entropy only

        # A single low self-alloc telemetry event must NOT wipe out the 0.70+ hygiene score.
        low_dyn = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'ALLOCVM', 'calling_pid': 100, 'target_pid': 100},
                    ],
                },
            },
        }
        kept = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_res,
            dynamic_results=low_dyn,
        )
        self.assertEqual(kept['score_model'], SCORE_MODEL_FINDINGS_HYGIENE)
        self.assertEqual(kept['confidence'], hyg['confidence'])

        # Adding CheckPLZ switches model to findings/detection and does not dilute with hygiene.
        static_with_av = dict(static_res)
        static_with_av['checkplz'] = {'findings': {'initial_threat': 'Trojan.Generic'}}
        det = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_with_av,
        )
        self.assertEqual(det['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertEqual(det['confidence'], 0.700)
        self.assertEqual(det['buckets'][0]['bucket'], 'checkplz')

    def test_normalize_severity_string_100_is_critical(self):
        self.assertEqual(_normalize_severity(100), 'critical')
        self.assertEqual(_normalize_severity('100'), 'critical')
        self.assertEqual(_normalize_severity('80'), 'high')

    def test_byovd_driver_scoring_unchanged(self):
        byovd = {
            'findings': {
                'summary': {'is_loldriver': False, 'is_win10_blocked': False, 'is_win11_blocked': False},
                'detailed_analysis': {'has_dangerous_imports': True},
            },
        }
        score, factors = calculate_risk(analysis_type='driver', byovd_results=byovd)
        self.assertEqual(score, 100.0)
        self.assertTrue(any('BYOVD:' in f for f in factors))

    def test_level_thresholds_match_cvss_soc_scale(self):
        # CVSS / Elastic Security canonical bands: <0.40 Low, 0.40-0.69 Medium,
        # 0.70-0.89 High, >=0.90 Critical.
        self.assertEqual(get_confidence_level(0.99), 'Critical')
        self.assertEqual(get_confidence_level(0.90), 'Critical')
        self.assertEqual(get_confidence_level(0.73), 'High')
        self.assertEqual(get_confidence_level(0.70), 'High')
        self.assertEqual(get_confidence_level(0.47), 'Medium')
        self.assertEqual(get_confidence_level(0.40), 'Medium')
        self.assertEqual(get_confidence_level(0.21), 'Low')
        self.assertEqual(get_confidence_level(0.00), 'Low')

        self.assertEqual(get_risk_level(90.0), 'Critical')
        self.assertEqual(get_risk_level(70.0), 'High')
        self.assertEqual(get_risk_level(40.0), 'Medium')
        self.assertEqual(get_risk_level(21.0), 'Low')
        self.assertEqual(get_risk_level(0.0), 'Low')

    def test_summary_cache_invalidates_unversioned_entries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, 'file_info.json')
            with open(src, 'w', encoding='utf-8') as f:
                json.dump({'md5': 'abc'}, f)
            stale_cache = os.path.join(tmpdir, summary_cache.CACHE_FILE)
            with open(stale_cache, 'w', encoding='utf-8') as f:
                json.dump({
                    '_version': 2,
                    '_sources': {'file_info.json': os.stat(src).st_mtime_ns},
                    'summary': {'risk_assessment': {'score': 40}},
                }, f)
            self.assertIsNone(summary_cache.get_cached(tmpdir))

            summary_cache.store(tmpdir, {'risk_assessment': {'confidence': 0.815}})
            loaded = summary_cache.get_cached(tmpdir)
            self.assertEqual(loaded['risk_assessment']['confidence'], 0.815)


if __name__ == '__main__':
    unittest.main()
