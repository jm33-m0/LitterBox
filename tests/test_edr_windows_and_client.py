"""Unit tests for EDR/dynamic execution timeouts (upload-time & per-run), parent alert queries, and GrumpyCats."""

import json
import logging
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from tests._stubs import install_stubs

install_stubs()

from app.analyzers.edr.elastic_client import ElasticClient  # noqa: E402
from app.analyzers.edr.elastic_edr_analyzer import ElasticEdrAnalyzer  # noqa: E402
from app.analyzers.edr.fibratus_edr_analyzer import FibratusEdrAnalyzer  # noqa: E402
from app.analyzers.edr.profile import EdrProfile  # noqa: E402
from app.blueprints.analysis import _extract_exec_timeout, _resolve_exec_timeout  # noqa: E402
from app.blueprints.upload import _parse_upload_exec_timeout  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'GrumpyCats'))
from litterbox_client import LitterBoxClient  # noqa: E402


class TestEdrWindowsAndClient(unittest.TestCase):
    def test_edr_profile_keeps_original_sane_default_exec_timeout_60(self):
        p = EdrProfile.from_dict({
            'name': 'fibratus',
            'display_name': 'Fibratus',
            'kind': 'fibratus',
            'agent_url': 'http://127.0.0.1:8080',
        })
        self.assertEqual(p.exec_timeout_seconds, 60)

    def test_elastic_and_fibratus_honor_per_request_exec_timeout(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b'MZpayload')
            payload_path = tf.name
        try:
            for kind, cls in (('elastic', ElasticEdrAnalyzer), ('fibratus', FibratusEdrAnalyzer)):
                profile = EdrProfile(
                    name=kind,
                    display_name=kind.title(),
                    agent_url='http://127.0.0.1:8080',
                    kind=kind,
                    elastic_url='https://127.0.0.1:9200' if kind == 'elastic' else None,
                    elastic_apikey='key' if kind == 'elastic' else None,
                    exec_timeout_seconds=60,
                )
                analyzer = cls({}, profile)
                analyzer.agent = MagicMock()
                analyzer.agent.get_info.return_value = {'hostname': 'EDR-VM'}
                analyzer.agent.exec.return_value = {'status': 'ok', 'pid': 4242}
                analyzer.agent.get_execution_logs.return_value = {
                    'status': 'exited', 'exit_code': 0, 'stdout': '', 'stderr': '',
                }
                with patch.object(analyzer, '_wait_for_exit', return_value=False) as mock_wait:
                    phase_1, cont = analyzer.run_exec(payload_path, exec_timeout=480)
                    mock_wait.assert_called_once_with(480)
                self.assertEqual(phase_1['summary']['exec_timeout_seconds'], 480)
                self.assertEqual(cont['exec_timeout_seconds'], 480)
        finally:
            os.unlink(payload_path)

    def test_elastic_client_query_includes_parent_process_clauses(self):
        captured = {}

        class _Resp:
            ok = True
            status_code = 200
            text = '{}'

            def json(self):
                return {'hits': {'hits': []}}

        session = MagicMock()

        def _post(url, json=None, timeout=None, verify=None):
            captured['body'] = json
            return _Resp()

        session.post.side_effect = _post
        client = ElasticClient('https://es:9200', 'apikey', session=session)
        now = datetime.now(timezone.utc)
        client.fetch_alerts('EDR-VM', now, now, file_name='abc_payload.exe')

        filters = captured['body']['query']['bool']['filter']
        should_clauses = filters[2]['bool']['should']
        fields = [next(iter(next(iter(c.values())).keys())) for c in should_clauses]
        self.assertIn('process.parent.name', fields)
        self.assertIn('process.parent.executable', fields)
        self.assertIn('process.parent.command_line', fields)

    def test_grumpycats_upload_timeout_caching_and_no_post_retry(self):
        client = LitterBoxClient(base_url='http://127.0.0.1:1337', timeout=120)
        adapter = client.session.adapters['http://']
        self.assertNotIn('POST', adapter.max_retries.allowed_methods)

        upload_resp = MagicMock()
        upload_resp.json.return_value = {'file_info': {'md5': 'deadbeef', 'exec_timeout': 360}}

        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b'MZ')
            sample_path = tf.name
        try:
            with patch.object(client, '_make_request', return_value=upload_resp) as mock_req:
                client.upload_file(sample_path, exec_timeout=360)
                _, kwargs = mock_req.call_args
                self.assertEqual(kwargs['data'], {'exec_timeout': '360'})
        finally:
            os.unlink(sample_path)

        fake_resp = MagicMock()
        fake_resp.json.return_value = {'status': 'success'}

        # Subsequent dynamic / EDR calls for 'deadbeef' pick up cached upload
        # exec_timeout=360 to size HTTP timeout cleanly without overriding JSON.
        with patch.object(client, '_make_request', return_value=fake_resp) as mock_req:
            client.analyze_file('deadbeef', 'dynamic')
            _, kwargs = mock_req.call_args
            self.assertNotIn('exec_timeout', kwargs['json'])
            self.assertGreaterEqual(kwargs['timeout'], 360 + 240)

        with patch.object(client, '_make_request', return_value=fake_resp) as mock_req:
            client.analyze_edr('deadbeef', 'elastic')
            _, kwargs = mock_req.call_args
            self.assertNotIn('exec_timeout', kwargs['json'])
            self.assertGreaterEqual(kwargs['timeout'], 360 + 240)

        # Explicit per-run override still works and sizes HTTP timeout accordingly.
        with patch.object(client, '_make_request', return_value=fake_resp) as mock_req:
            client.analyze_edr('deadbeef', 'elastic', exec_timeout=500)
            _, kwargs = mock_req.call_args
            self.assertEqual(kwargs['json']['exec_timeout'], 500)
            self.assertGreaterEqual(kwargs['timeout'], 500 + 240)

    def test_upload_and_resolve_exec_timeout_precedence(self):
        logger = logging.getLogger('test')
        self.assertEqual(_parse_upload_exec_timeout({}), (None, None))
        self.assertEqual(_parse_upload_exec_timeout({'exec_timeout': '240'}), (240, None))
        self.assertEqual(_parse_upload_exec_timeout({'exec_timeout': '0'}), (0, None))
        self.assertIsNotNone(_parse_upload_exec_timeout({'exec_timeout': '-5'})[1])
        self.assertIsNotNone(_parse_upload_exec_timeout({'exec_timeout': '9999'})[1])
        self.assertIsNotNone(_parse_upload_exec_timeout({'exec_timeout': 'abc'})[1])

        req = MagicMock()
        req.get_json.return_value = {}
        self.assertEqual(_extract_exec_timeout(req, logger), (None, None))

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, 'file_info.json'), 'w') as f:
                json.dump({'md5': 'abc', 'exec_timeout': 240}, f)

            # Falls back to upload-time exec_timeout when POST body omits it
            req.get_json.return_value = {}
            self.assertEqual(_resolve_exec_timeout(req, tmpdir, logger), (240, None))

            # Explicit per-request value overrides upload-time value (including 0)
            req.get_json.return_value = {'exec_timeout': 0}
            self.assertEqual(_resolve_exec_timeout(req, tmpdir, logger), (0, None))

            req.get_json.return_value = {'exec_timeout': 600}
            self.assertEqual(_resolve_exec_timeout(req, tmpdir, logger), (600, None))

            for bad in (-1, 1801, True, 'notanint'):
                req.get_json.return_value = {'exec_timeout': bad}
                val, err = _resolve_exec_timeout(req, tmpdir, logger)
                self.assertIsNone(val)
                self.assertIsNotNone(err)


if __name__ == '__main__':
    unittest.main()
