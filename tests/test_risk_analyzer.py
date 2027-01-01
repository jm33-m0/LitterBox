"""Unit tests for the shared non-inflated two-track Noisy-OR + Endpoint-ML detection scoring system."""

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
    SCORE_MODEL_FINDINGS_LOW,
    SCORE_MODEL_FINDINGS_MEMORY,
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
        self.assertEqual(res['detection_score'], 0.0)
        self.assertEqual(res['memory_score'], 0.0)
        self.assertEqual(res['buckets'], [])
        self.assertEqual(res['factors'], [])

    def test_single_severity_anchors_and_soc_bands(self):
        # Single HSB finding (memory track) at each severity matches shared non-inflated anchors:
        # low=0.050 (Low -> findings/low), medium=0.200 (Low -> findings/memory),
        # high=0.550 (Medium -> findings/memory), critical=0.900 (Critical -> findings/memory).
        expected = [
            ('LOW', 0.050, 'Low', SCORE_MODEL_FINDINGS_LOW),
            ('MID', 0.200, 'Low', SCORE_MODEL_FINDINGS_MEMORY),
            ('HIGH', 0.550, 'Medium', SCORE_MODEL_FINDINGS_MEMORY),
            ('CRITICAL', 0.900, 'Critical', SCORE_MODEL_FINDINGS_MEMORY),
        ]
        for hsb_sev, want_conf, want_level, want_model in expected:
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
            self.assertEqual(res['score_model'], want_model)
            self.assertAlmostEqual(res['confidence'], want_conf, places=3)
            self.assertAlmostEqual(res['memory_score'], want_conf, places=3)
            self.assertEqual(res['detection_score'], 0.0)
            self.assertEqual(res['level'], want_level)

    def test_clustered_medium_findings_reach_medium_band(self):
        # 7 distinct medium findings in one bucket: extra = 6 * 1.5 = 9.0
        # conf = 0.20 + (0.50 - 0.20) * (1 - exp(-9.0 / 8.0)) ~= 0.403 -> Medium (>= 0.40).
        dyn = {
            'hsb': {
                'findings': {
                    'detections': [{
                        'pid': 100,
                        'findings': [
                            {'type': f'MediumRule_{i}', 'severity': 'MID'}
                            for i in range(7)
                        ],
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        want = 0.20 + (0.50 - 0.20) * (1.0 - math.exp(-9.0 / FINDINGS_EXTRA_WEIGHT_SCALE))
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertAlmostEqual(res['confidence'], round(want, 3), places=3)
        self.assertEqual(res['level'], 'Medium')

    def test_within_bucket_diminishing_returns_and_cross_bucket_noisy_or(self):
        # Memory track combines HSB (2 HIGH) + memory (1 MEDIUM) via Noisy-OR:
        #   conf_hsb = 0.55 + (0.78 - 0.55) * (1 - exp(-4.0 / 8.0)) = 0.6405
        #   conf_mem = 0.20
        #   Combined = 1 - (1 - conf_hsb) * (1 - conf_mem) = 0.7124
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
        conf_hsb = 0.55 + (0.78 - 0.55) * (1.0 - math.exp(-4.0 / FINDINGS_EXTRA_WEIGHT_SCALE))
        conf_mem = 0.20
        want = 1.0 - (1.0 - conf_hsb) * (1.0 - conf_mem)
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertAlmostEqual(res['confidence'], round(want, 3), places=3)
        self.assertAlmostEqual(res['memory_score'], round(want, 3), places=3)
        self.assertEqual(res['score'], round(want * 100.0, 1))
        self.assertEqual([b['bucket'] for b in res['buckets']], ['hsb', 'memory'])

    def test_cross_analyzer_memory_region_dedupes_into_single_memory_bucket(self):
        # Moneta, PE-Sieve, and Patriot all reporting 0x7ff600001000 collapse into
        # one single region:7ff600001000 entry in the 'memory' bucket (HIGH -> 0.550).
        dyn = {
            'moneta': {
                'findings': {
                    'raw_output': (
                        '0x00007FF600001000:0x1000 | RWX | Abnormal private executable memory\n'
                        '0x00007FF600002000:0x1000 | RX | Unsigned module\n'
                    ),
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
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(res['confidence'], 0.550)
        self.assertEqual(res['memory_score'], 0.550)
        self.assertEqual(res['detection_score'], 0.0)
        self.assertEqual(res['level'], 'Medium')
        self.assertEqual(len(res['memory_buckets']), 1)
        self.assertEqual(res['memory_buckets'][0]['bucket'], 'memory')
        self.assertEqual(res['memory_buckets'][0]['count'], 1)
        self.assertEqual(
            set(res['memory_buckets'][0]['tools']),
            {'moneta', 'pe_sieve', 'patriot'},
        )

    def test_memory_scanners_do_not_inflate_real_world_detection_score(self):
        # 3 high real-world telemetry findings (OpenProcess + SetContextThread +
        # cross-process SuspendThread) + deep memory forensics (Moneta/PE-Sieve/HSB):
        # Real-world detection stays uninflated (~0.695 Medium, never Critical!),
        # while Memory Forensics is reported separately.
        dyn = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'SUSPENDRESUME', 'calling_pid': 100, 'target_pid': 200},
                    ],
                    'audit_api_calls': [
                        {'event_id': 4, 'caller_pid': 100, 'target_pid': 200},
                        {'event_id': 5, 'caller_pid': 100, 'target_pid': 200, 'desired_access': 0x1F0FFF},
                    ],
                },
            },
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
            'hsb': {
                'findings': {
                    'detections': [{
                        'pid': 100,
                        'findings': [{'type': 'Suspicious Callstack', 'severity': 'HIGH'}],
                    }],
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        want_det = 0.55 + (0.78 - 0.55) * (1.0 - math.exp(-8.0 / FINDINGS_EXTRA_WEIGHT_SCALE))
        want_mem = 1.0 - (1.0 - 0.55) * (1.0 - 0.55)
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertAlmostEqual(res['confidence'], round(want_det, 3), places=3)
        self.assertAlmostEqual(res['detection_score'], round(want_det, 3), places=3)
        self.assertAlmostEqual(res['memory_score'], round(want_mem, 3), places=3)
        self.assertEqual(res['memory_level'], 'High')
        self.assertLess(res['detection_score'], 0.90)

        # Adding a real Defender ThreatFound verdict pushes Detection to Critical (>= 0.90).
        dyn_with_def = dict(dyn)
        dyn_with_def['rededr'] = {
            'findings': {
                **dyn['rededr']['findings'],
                'defender_events': [
                    {'category': 'threat', 'event': 'ThreatFound', 'verdict': 'Behavior:Win32/SMSDetectInWindir.A'},
                ],
            },
        }
        res_def = assess_detection(analysis_type='file', dynamic_results=dyn_with_def)
        self.assertEqual(res_def['level'], 'Critical')
        self.assertGreaterEqual(res_def['detection_score'], 0.95)

    def test_memory_implants_and_benign_telemetry_separation(self):
        # PE-Sieve counter fallback includes all non-zero counters in memory track.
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
        self.assertEqual(res_ps['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertGreater(res_ps['memory_score'], 0.65)
        self.assertEqual(res_ps['memory_buckets'][0]['count'], 3)

        # Moneta RWX private memory scores 0.550 in memory track.
        moneta_dyn = {
            'moneta': {
                'findings': {
                    'total_private_rwx': 1,
                },
            },
        }
        res_mon = assess_detection(analysis_type='file', dynamic_results=moneta_dyn)
        self.assertEqual(res_mon['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(res_mon['memory_score'], 0.550)

        # Benign runtime telemetry (self VirtualProtect, self SuspendThread, query-only
        # OpenProcess, single child + single network flow) remains Low (< 0.40).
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

        # True cross-process injection primitives (3 highs in telemetry) score ~0.695 (Medium/High).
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
        self.assertGreater(res_inj['confidence'], 0.65)
        self.assertGreater(res_inj['confidence'], res_benign['confidence'])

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

        # Defender threat verdict (critical=0.900) + ETW-TI cross-process write (high=0.550)
        # => 1 - (1 - 0.90) * (1 - 0.55) = 0.955.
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
        self.assertAlmostEqual(res['confidence'], 0.955, places=3)
        self.assertEqual(res['level'], 'Critical')
        self.assertTrue(any('Defender threat verdict' in f for f in res['factors']))

    def test_endpoint_ml_verdict_and_sub_threshold_fallback(self):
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

        # Above-threshold ML score leads as Tier 5.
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

        # Sub-threshold ML score must NOT suppress real-world detections or memory findings.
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
        res_mem = assess_detection(
            analysis_type='file',
            edr_results=edr_sub_ml,
            dynamic_results=dyn_implant,
        )
        self.assertEqual(res_mem['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(res_mem['confidence'], 0.550)

        dyn_real = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'WRITEVM', 'calling_pid': 100, 'target_pid': 200},
                    ],
                },
            },
        }
        res_det = assess_detection(
            analysis_type='file',
            edr_results=edr_sub_ml,
            dynamic_results=dyn_real,
        )
        self.assertEqual(res_det['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertGreaterEqual(res_det['confidence'], 0.55)

        # Above-threshold ML (0.59 >= 0.58) must NOT lower a stronger Critical runtime detection.
        edr_weak_ml = {
            'elastic': {
                'profile': 'elastic',
                'status': 'completed',
                'alerts': [{
                    'severity': 'medium',
                    'title': 'PE ML Alert',
                    'raw': {
                        'file': {
                            'Ext': {
                                'malware_classification': {
                                    'identifier': 'endpointpe-v4-model',
                                    'version': '4.0.74000',
                                    'score': 0.590,
                                    'threshold': 0.580,
                                },
                            },
                        },
                    },
                }],
            },
        }
        dyn_def = {
            'rededr': {
                'findings': {
                    'defender_events': [
                        {'category': 'threat', 'event': 'ThreatFound', 'verdict': 'Trojan:Win64/Test'},
                    ],
                },
            },
        }
        res_strong_det = assess_detection(
            analysis_type='file',
            edr_results=edr_weak_ml,
            dynamic_results=dyn_def,
        )
        self.assertEqual(res_strong_det['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertGreaterEqual(res_strong_det['confidence'], 0.90)
        self.assertEqual(res_strong_det['level'], 'Critical')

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

    def test_hygiene_tier_and_checkplz_critical_and_low_telemetry(self):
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
        # yara (high=0.55) + pe-info (2 mediums = 0.2513) -> Noisy-OR = 0.663
        self.assertEqual(hyg['score_model'], SCORE_MODEL_FINDINGS_HYGIENE)
        self.assertAlmostEqual(hyg['confidence'], 0.663, places=3)
        pe_bucket = next(b for b in hyg['buckets'] if b['bucket'] == 'pe-info')
        self.assertEqual(pe_bucket['count'], 2)  # checksum + entropy only

        # Memory forensics (Tier 3) wins over static hygiene (Tier 2) when
        # real-world detections are zero or low-only.
        low_dyn = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'ALLOCVM', 'calling_pid': 100, 'target_pid': 100},
                    ],
                },
            },
            'moneta': {
                'findings': {'total_private_rwx': 1},
            },
        }
        kept = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_res,
            dynamic_results=low_dyn,
        )
        self.assertEqual(kept['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(kept['confidence'], 0.550)
        self.assertEqual(kept['memory_score'], 0.550)

        # Without memory forensics, low self-alloc alone still allows findings/hygiene (Tier 2).
        low_only_dyn = {
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'ALLOCVM', 'calling_pid': 100, 'target_pid': 100},
                    ],
                },
            },
        }
        hyg_with_low_dyn = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_res,
            dynamic_results=low_only_dyn,
        )
        self.assertEqual(hyg_with_low_dyn['score_model'], SCORE_MODEL_FINDINGS_HYGIENE)
        self.assertEqual(hyg_with_low_dyn['confidence'], hyg['confidence'])

        # Once hygiene is cleared, low self-alloc alone still allows findings/memory (Tier 3).
        mem_only = assess_detection(
            analysis_type='file',
            dynamic_results=low_dyn,
        )
        self.assertEqual(mem_only['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(mem_only['confidence'], 0.550)

        # Stronger memory forensics (0.798 High) must not be buried by weak PE hygiene (0.200 Low).
        weak_hygiene_info = {
            'pe_info': {
                'checksum_info': {
                    'is_valid': False,
                    'stored_checksum': 0,
                    'calculated_checksum': 1234,
                },
            },
        }
        strong_mem_dyn = {
            'moneta': {'findings': {'total_private_rwx': 1}},
            'hsb': {
                'findings': {
                    'detections': [{
                        'pid': 100,
                        'findings': [{'type': 'Suspicious Callstack', 'severity': 'HIGH'}],
                    }],
                },
            },
        }
        res_mem_over_hyg = assess_detection(
            analysis_type='file',
            file_info=weak_hygiene_info,
            dynamic_results=strong_mem_dyn,
        )
        self.assertEqual(res_mem_over_hyg['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertAlmostEqual(res_mem_over_hyg['confidence'], 0.798, places=3)
        self.assertEqual(res_mem_over_hyg['level'], 'High')

        # Adding CheckPLZ switches model to findings/detection at Critical (0.900).
        static_with_av = dict(static_res)
        static_with_av['checkplz'] = {'findings': {'initial_threat': 'Trojan.Generic'}}
        det = assess_detection(
            analysis_type='file',
            file_info=file_info,
            static_results=static_with_av,
        )
        self.assertEqual(det['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertEqual(det['confidence'], 0.900)
        self.assertEqual(det['level'], 'Critical')
        self.assertEqual(det['buckets'][0]['bucket'], 'checkplz')

    def test_memory_region_overlap_and_pe_sieve_hooked_classification(self):
        # Module base 0x7ffbcbc80000 (pe_sieve hooked DLL) + .text at 0x7ffbcbc81000
        # (moneta modified code) must merge into ONE memory region (max=high 0.550),
        # and pe_sieve hooked=1 with implanted_pe=0 must classify as medium Hooked.
        dyn = {
            'pe_sieve': {
                'findings': {
                    'total_suspicious': 1,
                    'implanted_pe': 0,
                    'replaced': 0,
                    'hooked': 1,
                    'raw_output': (
                        'Hooked: 1\n'
                        'Implanted PE: 0\n'
                        'Dumped module to: C:\\LitterBox\\dumps\\7ffbcbc80000.sxs.dll\n'
                    ),
                },
            },
            'moneta': {
                'findings': {
                    'total_modified_code': 1,
                    'raw_output': (
                        '  0x00007ffbcbc81000:0x002e9000 | RX | Modified code\n'
                    ),
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        # Single merged region bucket (count=1, max=high => 0.550), not two regions.
        self.assertEqual(len(res['buckets']), 1)
        self.assertEqual(res['buckets'][0]['count'], 1)
        self.assertAlmostEqual(res['confidence'], 0.550, places=3)

        # Standalone hooked DLL without Moneta stays medium (0.200), not high implanted_pe (0.550).
        hooked_only = assess_detection(
            analysis_type='file',
            dynamic_results={'pe_sieve': dyn['pe_sieve']},
        )
        self.assertEqual(hooked_only['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertAlmostEqual(hooked_only['confidence'], 0.200, places=3)

    def test_cross_repo_parity_vectors(self):
        # Exact parity vectors verified against emp3r0r rounds/round_score_test.go:
        # 1. Single critical (Defender) = 0.900
        # 2. 2 independent high detection buckets (dynamic YARA + telemetry) = 0.798
        # 3. 3 independent high detection buckets (elastic + dynamic YARA + telemetry) = 0.909
        dyn_two_high = {
            'yara': {'matches': [{'rule': 'TestRule', 'metadata': {'severity': 'high'}}]},
            'rededr': {
                'findings': {
                    'etwti_events': [
                        {'action': 'WRITEVM', 'calling_pid': 100, 'target_pid': 200},
                    ],
                },
            },
        }
        res2 = assess_detection(analysis_type='file', dynamic_results=dyn_two_high)
        self.assertEqual(res2['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertAlmostEqual(res2['confidence'], 0.798, places=3)
        self.assertEqual(res2['level'], 'High')

        edr_high = {
            'elastic': {
                'profile': 'elastic',
                'status': 'completed',
                'alerts': [{'severity': 'high', 'title': 'Memory Threat'}],
            },
        }
        res3 = assess_detection(analysis_type='file', dynamic_results=dyn_two_high, edr_results=edr_high)
        self.assertEqual(res3['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertAlmostEqual(res3['confidence'], 0.909, places=3)
        self.assertEqual(res3['level'], 'Critical')

    def test_live_pid_process_scan_uses_memory_tier(self):
        dyn = {
            'moneta': {'findings': {'total_private_rwx': 1}},
            'rededr': {},
        }
        res = assess_detection(analysis_type='process', dynamic_results=dyn)
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertEqual(res['confidence'], 0.550)
        self.assertEqual(res['memory_score'], 0.550)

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

    def test_summary_cache_invalidates_older_version_entries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, 'file_info.json')
            with open(src, 'w', encoding='utf-8') as f:
                json.dump({'md5': 'abc'}, f)
            stale_cache = os.path.join(tmpdir, summary_cache.CACHE_FILE)
            with open(stale_cache, 'w', encoding='utf-8') as f:
                json.dump({
                    '_version': 3,
                    '_sources': {'file_info.json': os.stat(src).st_mtime_ns},
                    'summary': {'risk_assessment': {'score': 40}},
                }, f)
            self.assertIsNone(summary_cache.get_cached(tmpdir))

            summary_cache.store(tmpdir, {'risk_assessment': {'confidence': 0.722, 'memory_score': 0.640}})
            loaded = summary_cache.get_cached(tmpdir)
            self.assertEqual(loaded['risk_assessment']['confidence'], 0.722)
            self.assertEqual(loaded['risk_assessment']['memory_score'], 0.640)

    def test_rededr_filters_ambient_pids_and_nt_windows_temp_paths(self):
        dyn = {
            'analysis_metadata': {
                'root_pid': 6828,
                'scanned_pids': [{'pid': 6828, 'is_root': True}],
            },
            'rededr': {
                'findings': {
                    'process_info': {'pid': 6828, 'image_path': 'C:\\LitterBox\\Uploads\\sample.exe'},
                    'audit_api_calls': [
                        # Ambient PID 3544 (must be ignored)
                        {'event_id': 6, 'caller_pid': 3544, 'target_pid': 6828, 'desired_access': 0x1FFFFF},
                        {'event_id': 5, 'caller_pid': 3544, 'target_pid': 1208, 'desired_access': 0x1F0FFF},
                        # Payload PID 6828 query-only OpenProcess -> low
                        {'event_id': 5, 'caller_pid': 6828, 'target_pid': 3536, 'desired_access': 0x410},
                    ],
                    'file_operations': [
                        {'pid': 6828, 'operation': 'CreateNewFileInfo', 'path': '\\Device\\HarddiskVolume3\\Windows\\Temp\\rt-probe.txt'},
                        {'pid': 3544, 'operation': 'CreateNewFileInfo', 'path': 'C:\\Users\\Public\\ambient.txt'},
                    ],
                },
            },
            'moneta': {
                'findings': {
                    'memory_regions': [
                        {'base': '0x240012e0000', 'description': 'Abnormal private executable memory'},
                    ],
                },
            },
            'pe_sieve': {
                'findings': {
                    'implanted_shc': 2,
                    'raw_output': (
                        '[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_6828\\240012e0000.shc as VIRTUAL\n'
                        '[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_6828\\24003772000.shc as VIRTUAL\n'
                    ),
                },
            },
        }
        res = assess_detection(analysis_type='file', dynamic_results=dyn)
        # Ambient OpenThread/OpenProcess and NT \Windows\Temp writes excluded -> drops to findings/memory
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_MEMORY)
        self.assertAlmostEqual(res['detection_score'], 0.050, places=3)
        self.assertAlmostEqual(res['memory_score'], 0.640, places=3)
        self.assertAlmostEqual(res['confidence'], 0.640, places=3)

        # Ambient process_info.pid must not poison authoritative analysis_metadata PIDs,
        # and user subdirectories named '\windows\' must NOT be treated as system paths.
        dyn_edge = {
            'analysis_metadata': {
                'root_pid': 6828,
                'scanned_pids': [{'pid': 6828, 'is_root': True}],
            },
            'rededr': {
                'findings': {
                    # First ETW event belonged to ambient PID 3544
                    'process_info': {'pid': 3544, 'image_path': 'C:\\LitterBox\\Uploads\\sample.exe'},
                    'audit_api_calls': [
                        {'event_id': 5, 'caller_pid': 3544, 'target_pid': 6828, 'desired_access': 0x1F0FFF},
                    ],
                    'file_operations': [
                        {'pid': 6828, 'operation': 'WriteFile', 'path': 'C:\\Users\\alice\\windows\\drop.dll'},
                    ],
                },
            },
        }
        res_edge = assess_detection(analysis_type='file', dynamic_results=dyn_edge)
        # Ambient PID 3544 OpenProcess excluded; payload write to user subdir scored (medium = 0.200)
        self.assertEqual(res_edge['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertAlmostEqual(res_edge['detection_score'], 0.200, places=3)


if __name__ == '__main__':
    unittest.main()
