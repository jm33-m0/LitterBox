"""Unit tests for multi-PID result merging and downstream risk/count consumers."""

import unittest

from tests._stubs import install_stubs

install_stubs()

from app.analyzers.blender import BlenderAnalyzer  # noqa: E402
from app.analyzers.dynamic.result_merger import merge_tool_results  # noqa: E402
from app.utils.json_helpers import extract_detection_counts  # noqa: E402
from app.utils.risk_analyzer import calculate_risk  # noqa: E402


class TestResultMergerAndConsumers(unittest.TestCase):
    def setUp(self):
        self.root = {'pid': 100, 'ppid': 1, 'name': 'loader.exe', 'is_root': True}
        self.child = {'pid': 200, 'ppid': 100, 'name': 'notepad.exe', 'is_root': False}

    def test_merge_yara_combines_root_and_child_matches(self):
        root_res = {
            'status': 'completed',
            'scan_info': {'target': 'PID: 100', 'rules_file': 'rules.yar'},
            'matches': [],
            'errors': None,
        }
        child_res = {
            'status': 'completed',
            'scan_info': {'target': 'PID: 200', 'rules_file': 'rules.yar'},
            'matches': [{'rule': 'CobaltStrike_Beacon', 'metadata': {'severity': 90}, 'strings': []}],
            'errors': None,
        }
        merged = merge_tool_results('yara', [(self.root, root_res), (self.child, child_res)])
        self.assertEqual(merged['status'], 'completed')
        self.assertEqual(len(merged['matches']), 1)
        self.assertEqual(merged['matches'][0]['pid'], 200)
        self.assertEqual(merged['matches'][0]['process_name'], 'notepad.exe')
        self.assertEqual(merged['scan_info']['scanned_pids'], [100, 200])
        self.assertEqual(len(merged['per_process']), 2)

    def test_merge_pe_sieve_sums_counters_and_preserves_per_process(self):
        root_res = {
            'status': 'completed',
            'findings': {'total_scanned': 10, 'implanted_pe': 0, 'total_suspicious': 0, 'raw_output': 'PID: 100\n'},
            'errors': None,
        }
        child_res = {
            'status': 'completed',
            'findings': {'total_scanned': 15, 'implanted_pe': 2, 'implanted_shc': 1, 'total_suspicious': 3, 'raw_output': 'PID: 200\n'},
            'errors': None,
        }
        merged = merge_tool_results('pe_sieve', [(self.root, root_res), (self.child, child_res)])
        self.assertEqual(merged['findings']['total_scanned'], 25)
        self.assertEqual(merged['findings']['implanted_pe'], 2)
        self.assertEqual(merged['findings']['implanted_shc'], 1)
        self.assertEqual(merged['findings']['total_suspicious'], 3)
        self.assertIn('notepad.exe (PID 200, child)', merged['findings']['raw_output'])
        self.assertEqual(len(merged['per_process']), 2)

    def test_merge_moneta_sums_anomalies_and_keeps_raw_headers(self):
        root_res = {
            'status': 'completed',
            'findings': {
                'process_info': {'name': 'loader.exe', 'pid': '100', 'arch': 'x64', 'path': r'C:\loader.exe'},
                'total_regions': 20, 'total_private_rwx': 0, 'scan_duration': 1.2,
                'threads': [], 'raw_output': r'loader.exe : 100 : x64 : C:\loader.exe',
            },
            'errors': None,
        }
        child_res = {
            'status': 'completed',
            'findings': {
                'process_info': {'name': 'notepad.exe', 'pid': '200', 'arch': 'x64', 'path': r'C:\notepad.exe'},
                'total_regions': 30, 'total_private_rwx': 2, 'total_threads_non_image': 1,
                'scan_duration': 0.8, 'threads': [{'tid': '0x10'}],
                'raw_output': r'notepad.exe : 200 : x64 : C:\notepad.exe',
            },
            'errors': None,
        }
        merged = merge_tool_results('moneta', [(self.root, root_res), (self.child, child_res)])
        self.assertEqual(merged['findings']['total_regions'], 50)
        self.assertEqual(merged['findings']['total_private_rwx'], 2)
        self.assertEqual(merged['findings']['total_threads_non_image'], 1)
        self.assertEqual(merged['findings']['threads'][0]['pid'], 200)
        self.assertEqual(len(merged['findings']['scanned_processes']), 2)

    def test_merge_patriot_combines_findings_and_renumbers(self):
        root_res = {
            'status': 'completed',
            'findings': {
                'header': {}, 'process_info': {'pid': 100, 'process_name': 'loader.exe'},
                'memory_stats': {'total_regions': 10, 'private_memory': 4.0, 'executable_memory': 1.0},
                'scan_summary': {'duration': 0.5, 'total_findings': 0},
                'findings': [],
            },
            'errors': None,
        }
        child_res = {
            'status': 'completed',
            'findings': {
                'header': {}, 'process_info': {'pid': 200, 'process_name': 'notepad.exe'},
                'memory_stats': {'total_regions': 25, 'private_memory': 8.5, 'executable_memory': 2.5},
                'scan_summary': {'duration': 0.7, 'total_findings': 1},
                'findings': [{'finding_number': 1, 'level': 'HIGH', 'type': 'elevatedUnbackedExecute', 'pid': 200, 'process_name': 'notepad.exe'}],
            },
            'errors': None,
        }
        merged = merge_tool_results('patriot', [(self.root, root_res), (self.child, child_res)])
        self.assertEqual(merged['findings']['scan_summary']['total_findings'], 1)
        self.assertEqual(merged['findings']['scan_summary']['findings_by_type'], {'elevatedUnbackedExecute': 1})
        self.assertEqual(merged['findings']['findings'][0]['pid'], 200)

    def test_merge_hsb_child_only_detections_counted_by_json_helpers_and_risk(self):
        root_res = {
            'status': 'completed',
            'findings': {
                'summary': {'duration': 1.0, 'has_detections': False, 'scanned_processes': 1, 'scanned_threads': 4, 'total_findings': 0, 'severity_counts': {'CRITICAL': 0, 'HIGH': 0, 'MID': 0, 'LOW': 0}, 'max_severity': 0},
                'detections': [{'process_name': 'loader.exe', 'pid': 100, 'findings': [], 'total_findings': 0, 'max_severity': 0}],
            },
            'errors': None,
        }
        child_res = {
            'status': 'completed',
            'findings': {
                'summary': {'duration': 1.5, 'has_detections': True, 'scanned_processes': 1, 'scanned_threads': 6, 'total_findings': 2, 'severity_counts': {'CRITICAL': 0, 'HIGH': 2, 'MID': 0, 'LOW': 0}, 'max_severity': 3},
                'detections': [{
                    'process_name': 'notepad.exe', 'pid': 200,
                    'findings': [
                        {'type': 'Suspicious Timer', 'severity': 'HIGH', 'thread_id': 11},
                        {'type': 'Module Stomping', 'severity': 'HIGH', 'thread_id': 12},
                    ],
                    'total_findings': 2, 'max_severity': 3,
                }],
            },
            'errors': None,
        }
        merged_hsb = merge_tool_results('hsb', [(self.root, root_res), (self.child, child_res)])
        self.assertTrue(merged_hsb['findings']['summary']['has_detections'])
        self.assertEqual(merged_hsb['findings']['summary']['total_findings'], 2)
        self.assertEqual(len(merged_hsb['findings']['detections']), 2)

        dynamic_results = {'hsb': merged_hsb}
        counts = extract_detection_counts(dynamic_results)
        self.assertEqual(counts['hsb'], 2)

        score, factors = calculate_risk(analysis_type='file', dynamic_results=dynamic_results)
        self.assertGreater(score, 0)
        self.assertTrue(any('Dynamic:' in f for f in factors))

    def test_blender_parses_pe_sieve_per_process_child_iocs(self):
        merged = merge_tool_results('pe_sieve', [
            (self.root, {'status': 'completed', 'findings': {'implanted_pe': 0, 'total_suspicious': 0, 'raw_output': ''}}),
            (self.child, {'status': 'completed', 'findings': {'implanted_pe': 2, 'total_suspicious': 2, 'raw_output': ''}}),
        ])
        blender = object.__new__(BlenderAnalyzer)
        parsed = blender.parse_process_scanner_findings(merged, 'pe_sieve')
        self.assertIn('notepad.exe_200', parsed)
        self.assertEqual(len(parsed['notepad.exe_200']['iocs']), 1)
        self.assertEqual(parsed['notepad.exe_200']['iocs'][0]['type'], 'PE Implant')


if __name__ == '__main__':
    unittest.main()
