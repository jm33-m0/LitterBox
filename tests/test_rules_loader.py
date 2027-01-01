import os
import tempfile
import unittest
from pathlib import Path

from tests._stubs import install_stubs

install_stubs()

from app.utils.rules_loader import (  # noqa: E402
    apply_rules_yaml,
    configure_rules_path,
    get_rules,
    has_rules_override,
    parse_rules_yaml,
    reset_rules_override,
    set_rules_override,
)
from app.utils.risk_analyzer import (  # noqa: E402
    SCORE_MODEL_FINDINGS_DETECTION,
    assess_detection,
)


class TestYAMLRuleEngine(unittest.TestCase):
    def tearDown(self):
        reset_rules_override()
        configure_rules_path(None)
        os.environ.pop('LITTERBOX_DETECTION_RULES', None)

    def test_default_yaml_loads_and_matches_calibration(self):
        rs = get_rules(force_reload=True)
        self.assertEqual(rs.version, 1)
        self.assertGreater(len(rs.rules), 20)
        self.assertGreaterEqual(len(rs.correlations), 2)

        # Self-RWX is high when size >= 16KB (or omitted); tiny 4KB RWX falls through to low self-alloc.
        rwx = rs.match_category('memory', {
            'operation': 'allocate', 'actor_pid': 100, 'target_pid': 100, 'protection': '64', 'size': 65536,
        })
        self.assertEqual((rwx['id'], rwx['severity']), ('telemetry/self-rwx', 'high'))

        tiny_rwx = rs.match_category('memory', {
            'operation': 'allocate', 'actor_pid': 100, 'target_pid': 100, 'protection': '64', 'size': 4096,
        })
        self.assertEqual((tiny_rwx['id'], tiny_rwx['severity']), ('telemetry/self-alloc', 'low'))

        rx = rs.match_category('memory', {
            'operation': 'protect', 'actor_pid': 100, 'target_pid': 100, 'protection': 'PAGE_EXECUTE_READ',
        })
        self.assertEqual((rx['id'], rx['severity']), ('telemetry/self-exec-protect', 'medium'))

        rx_short = rs.match_category('memory', {
            'operation': 'protect', 'actor_pid': 100, 'target_pid': 100, 'protection': 'r-x',
        })
        self.assertEqual((rx_short['id'], rx_short['severity']), ('telemetry/self-exec-protect', 'medium'))

        # lsass PROCESS_VM_READ is high; notepad PROCESS_VM_READ is low.
        lsass = rs.match_category('audit', {
            'event_id': 5, 'actor_pid': 100, 'target_pid': 600,
            'target_image': r'C:\Windows\System32\lsass.exe', 'access': 0x0010,
        })
        self.assertEqual((lsass['id'], lsass['severity']), ('telemetry/lsass-access', 'high'))

        notepad = rs.match_category('audit', {
            'event_id': 5, 'actor_pid': 100, 'target_pid': 700,
            'target_image': r'C:\Windows\System32\notepad.exe', 'access': 0x0010,
        })
        self.assertEqual((notepad['id'], notepad['severity']), ('telemetry/process-query', 'low'))

        # Unbacked network stack is high; backed network stack is low.
        unbacked = rs.match_category('network', {'stack': '0x7ff912340000 (ws2_32.dll), 0x1a2b0000'})
        self.assertEqual((unbacked['id'], unbacked['severity']), ('telemetry/network-unbacked', 'high'))
        backed = rs.match_category('network', {'stack': '0x7ff912340000 (ws2_32.dll), 0x7ff600001234 (agent.exe)'})
        self.assertEqual((backed['id'], backed['severity']), ('telemetry/network', 'low'))

    def test_custom_yaml_override_changes_scoring_and_rules(self):
        custom_yaml = """
version: 1
scoring:
  extra_weight_scale: 8.0
  weights:
    critical: 10.0
    high: 4.0
    medium: 1.5
    low: 0.5
  bands:
    critical: { anchor: 0.95, ceiling: 0.99 }
    high: { anchor: 0.72, ceiling: 0.88 }
    medium: { anchor: 0.30, ceiling: 0.55 }
    low: { anchor: 0.05, ceiling: 0.25 }
  level_thresholds:
    critical: 0.90
    high: 0.70
    medium: 0.40
rules:
  - id: telemetry/custom-net
    category: network
    severity: high
    indicator: CustomC2
    match: {}
"""
        set_rules_override(parse_rules_yaml(custom_yaml, source='test'))
        res = assess_detection(
            analysis_type='file',
            dynamic_results={
                'rededr': {
                    'findings': {
                        'network_activity': [
                            {'proto': 'tcp', 'local_addr': '10.0.0.2', 'local_port': 50000, 'remote_addr': '1.2.3.4', 'remote_port': 443},
                        ],
                    },
                },
            },
        )
        self.assertEqual(res['score_model'], SCORE_MODEL_FINDINGS_DETECTION)
        self.assertAlmostEqual(res['confidence'], 0.720, places=3)
        self.assertEqual(res['level'], 'High')

    def test_hot_reload_via_env_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'rules.yaml'
            p.write_text('version: 1\nrules:\n  - id: telemetry/r1\n    category: network\n    severity: low\n    indicator: net\n    match: {}\n', encoding='utf-8')
            os.environ['LITTERBOX_DETECTION_RULES'] = str(p)
            rs1 = get_rules(force_reload=True)
            self.assertEqual(rs1.rules[0]['id'], 'telemetry/r1')

            p.write_text('version: 1\nrules:\n  - id: telemetry/r2\n    category: network\n    severity: high\n    indicator: net\n    match: {}\n', encoding='utf-8')
            # Bump size/mtime so hot-reload triggers without force_reload.
            st = p.stat()
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            rs2 = get_rules()
            self.assertEqual(rs2.rules[0]['id'], 'telemetry/r2')
            self.assertNotEqual(rs1.sha256, rs2.sha256)

    def test_apply_rules_yaml_and_summary_cache_invalidation(self):
        from app.services.summary_cache import (
            _active_rules_sha256,
            get_cached,
            store,
        )

        with tempfile.TemporaryDirectory() as tmp:
            store(tmp, {'score': 0.5})
            self.assertEqual(get_cached(tmp), {'score': 0.5})
            sha_before = _active_rules_sha256()

            custom_yaml = (
                "version: 1\nrules:\n  - id: telemetry/live-api\n"
                "    category: network\n    severity: high\n"
                "    indicator: LiveAPI\n    match: {}\n"
            )
            rs = apply_rules_yaml(custom_yaml, persist=False, source='test-api')
            self.assertTrue(has_rules_override())
            self.assertNotEqual(rs.sha256, sha_before)
            # Summary cache stamped with the previous rules SHA must auto-invalidate.
            self.assertIsNone(get_cached(tmp))

            reset_rules_override()
            self.assertFalse(has_rules_override())

    def test_default_yaml_matches_emp3r0r_embedded_copy(self):
        emp_yaml = Path('/app/emp3r0r/core/internal/cc/detection/model/default_rules.yaml')
        lb_yaml = Path(__file__).resolve().parents[1] / 'Config' / 'telemetry_rules.yaml'
        if emp_yaml.is_file():
            self.assertEqual(lb_yaml.read_text(encoding='utf-8'), emp_yaml.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
