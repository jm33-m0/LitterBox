"""Unit tests for the Noisy-OR + Endpoint-ML detection scoring system."""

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

    def test_single_severity_anchors_match_emp3r0r(self):
        # Single HSB finding at each severity must match score.go anchors exactly:
        # low=0.020, medium=0.050, high=0.450, critical=0.800.
        expected = [
            ('LOW', 0.020, 'Low'),
            ('MID', 0.050, 'Medium'),
            ('HIGH', 0.450, 'High'),
            ('CRITICAL', 0.800, 'Critical'),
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

    def test_within_bucket_diminishing_returns_and_cross_bucket_noisy_or(self):
        # Bucket 1 (hsb): 2 HIGH findings -> max=4.0, raw=8.0, extra=4.0
        #   conf_hsb = 0.45 + (0.72 - 0.45) * (1 - exp(-4.0 / 8.0))
        # Bucket 2 (memory): 1 MEDIUM finding -> conf_mem = 0.05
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
        conf_hsb = 0.45 + (0.72 - 0.45) * (1.0 - math.exp(-4.0 / FINDINGS_EXTRA_WEIGHT_SCALE))
        conf_mem = 0.05
        want = 1.0 - (1.0 - conf_hsb) * (1.0 - conf_mem)
        self.assertAlmostEqual(res['confidence'], round(want, 3), places=3)
        self.assertEqual(res['score'], round(want * 100.0, 1))
        self.assertEqual([b['bucket'] for b in res['buckets']], ['hsb', 'memory'])

    def test_cross_analyzer_memory_region_dedupes_into_single_memory_bucket(self):
        # Moneta, PE-Sieve, and Patriot all reporting 0x7ff600001000 collapse into
        # one single region:7ff600001000 entry in the 'memory' bucket, keeping the
        # highest severity (Patriot HIGH -> 0.450).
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
                        'type': 'elevatedUnbackedExecute',
                        'level': 'HIGH',
                        'details': 'Unbacked execute',
                        'parsed_details': {'base': '0x7ff600001000'},
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        self.assertEqual(res['confidence'], 0.450)
        self.assertEqual(len(res['buckets']), 1)
        self.assertEqual(res['buckets'][0]['bucket'], 'memory')
        self.assertEqual(res['buckets'][0]['count'], 1)
        self.assertEqual(
            set(res['buckets'][0]['tools']),
            {'moneta', 'pe_sieve', 'patriot'},
        )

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

        # Defender threat verdict (critical=0.800) + ETW-TI cross-process write (high=0.450)
        # => 1 - (1 - 0.80) * (1 - 0.45) = 0.890.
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
        self.assertAlmostEqual(res['confidence'], 0.890, places=3)
        self.assertEqual(res['level'], 'Critical')
        self.assertTrue(any('Defender threat verdict' in f for f in res['factors']))

    def test_endpoint_ml_verdict_precedence_and_harness_cleanup_excluded(self):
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

        edr_ml = {
            'elastic': {
                'profile': 'elastic',
                'status': 'blocked_by_av',
                'alerts': [{
                    'severity': 'high',
                    'title': 'Malware Prevention Alert',
                    'details': {'risk_score': 95},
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

    def test_hygiene_model_only_used_when_no_active_detections(self):
        file_info = {
            'pe_info': {
                'checksum_info': {
                    'is_valid': False,
                    'stored_checksum': 0,
                    'calculated_checksum': 1234,
                },
                'sections': [{'name': '.text', 'entropy': 7.82}],
            },
        }
        static_res = {
            'stringnalyzer': {'findings': {'found_suspicious_strings': ['VirtualAlloc']}},
        }
        hyg = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_res,
        )
        self.assertEqual(hyg['score_model'], SCORE_MODEL_FINDINGS_HYGIENE)
        self.assertGreater(hyg['confidence'], 0.45)
        self.assertEqual(hyg['detection_score'], 0.0)

        # Adding CheckPLZ switches model to findings/detection and does not dilute with hygiene.
        static_with_av = dict(static_res)
        static_with_av['checkplz'] = {'findings': {'initial_threat': 'Trojan.Generic'}}
        det = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_with_av,
        )
        self.assertEqual(det['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertEqual(det['confidence'], 0.450)
        self.assertEqual(det['buckets'][0]['bucket'], 'checkplz')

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

    def test_level_thresholds(self):
        self.assertEqual(get_confidence_level(0.80), 'Critical')
        self.assertEqual(get_confidence_level(0.45), 'High')
        self.assertEqual(get_confidence_level(0.05), 'Medium')
        self.assertEqual(get_confidence_level(0.02), 'Low')
        self.assertEqual(get_risk_level(75.0), 'Critical')
        self.assertEqual(get_risk_level(45.0), 'High')
        self.assertEqual(get_risk_level(5.0), 'Medium')
        self.assertEqual(get_risk_level(0.0), 'Low')

    def test_summary_cache_invalidates_unversioned_entries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, 'file_info.json')
            with open(src, 'w', encoding='utf-8') as f:
                json.dump({'md5': 'abc'}, f)
            stale_cache = os.path.join(tmpdir, summary_cache.CACHE_FILE)
            with open(stale_cache, 'w', encoding='utf-8') as f:
                json.dump({
                    '_sources': {'file_info.json': os.stat(src).st_mtime_ns},
                    'summary': {'risk_assessment': {'score': 40}},
                }, f)
            self.assertIsNone(summary_cache.get_cached(tmpdir))

            summary_cache.store(tmpdir, {'risk_assessment': {'confidence': 0.815}})
            loaded = summary_cache.get_cached(tmpdir)
            self.assertEqual(loaded['risk_assessment']['confidence'], 0.815)


if __name__ == '__main__':
    unittest.main()
