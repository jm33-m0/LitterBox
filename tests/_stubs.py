"""Minimal third-party module stubs for running unit tests in stdlib-only environments.

Does nothing for any package that is actually installed in the environment.
"""

import sys
import types


def install_stubs():
    if 'yaml' not in sys.modules:
        try:
            import yaml  # noqa: F401
        except ImportError:
            yaml_mod = types.ModuleType('yaml')
            yaml_mod.YAMLError = Exception
            yaml_mod.safe_load = lambda s: {}
            sys.modules['yaml'] = yaml_mod

    if 'colorama' not in sys.modules:
        try:
            import colorama  # noqa: F401
        except ImportError:
            class _EmptyAttrs:
                def __getattr__(self, _name):
                    return ''

            colorama_mod = types.ModuleType('colorama')
            colorama_mod.Fore = _EmptyAttrs()
            colorama_mod.Style = _EmptyAttrs()
            colorama_mod.init = lambda **kwargs: None
            sys.modules['colorama'] = colorama_mod

    if 'flask' not in sys.modules:
        try:
            import flask  # noqa: F401
        except ImportError:
            flask_mod = types.ModuleType('flask')

            class _Blueprint:
                def __init__(self, name, import_name, **kwargs):
                    self.name = name

                def route(self, *args, **kwargs):
                    def _dec(fn):
                        return fn
                    return _dec

            flask_mod.Flask = object
            flask_mod.Blueprint = _Blueprint
            flask_mod.Response = object
            flask_mod.current_app = None
            flask_mod.jsonify = lambda obj: obj
            flask_mod.redirect = lambda url, **k: url
            flask_mod.render_template = lambda *a, **k: ''
            flask_mod.request = None
            flask_mod.send_file = lambda *a, **k: None
            flask_mod.url_for = lambda *a, **k: ''
            flask_mod.abort = lambda *a, **k: None
            sys.modules['flask'] = flask_mod

    if 'psutil' not in sys.modules:
        try:
            import psutil  # noqa: F401
        except ImportError:
            mod = types.ModuleType('psutil')

            class NoSuchProcess(Exception):
                pass

            class AccessDenied(Exception):
                pass

            class ZombieProcess(NoSuchProcess):
                pass

            class TimeoutExpired(Exception):
                pass

            mod.NoSuchProcess = NoSuchProcess
            mod.AccessDenied = AccessDenied
            mod.ZombieProcess = ZombieProcess
            mod.TimeoutExpired = TimeoutExpired
            mod.STATUS_ZOMBIE = 'zombie'
            mod.Process = lambda pid: None
            mod.process_iter = lambda attrs=None: []
            mod.wait_procs = lambda procs, timeout=None: ([], [])
            sys.modules['psutil'] = mod

    if 'urllib3' not in sys.modules:
        try:
            import urllib3  # noqa: F401
        except ImportError:
            urllib3_mod = types.ModuleType('urllib3')
            exc_mod = types.ModuleType('urllib3.exceptions')
            exc_mod.InsecureRequestWarning = Warning
            urllib3_mod.exceptions = exc_mod
            urllib3_mod.disable_warnings = lambda *a, **k: None
            sys.modules['urllib3'] = urllib3_mod
            sys.modules['urllib3.exceptions'] = exc_mod

    if 'requests' not in sys.modules:
        try:
            import requests  # noqa: F401
        except ImportError:
            req_mod = types.ModuleType('requests')

            class RequestException(Exception):
                pass

            class HTTPError(RequestException):
                pass

            class _Session:
                def __init__(self):
                    self.headers = {}
                    self.proxies = {}
                    self.verify = True
                    self.adapters = {}

                def mount(self, prefix, adapter):
                    self.adapters[prefix] = adapter

                def request(self, *a, **k):
                    raise NotImplementedError

                def post(self, *a, **k):
                    raise NotImplementedError

                def get(self, *a, **k):
                    raise NotImplementedError

                def close(self):
                    pass

            req_mod.RequestException = RequestException
            req_mod.exceptions = types.SimpleNamespace(
                HTTPError=HTTPError,
                RequestException=RequestException,
            )
            req_mod.Session = _Session
            req_mod.Response = object

            adapters_mod = types.ModuleType('requests.adapters')

            class Retry:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                    self.allowed_methods = kwargs.get('allowed_methods')

            class HTTPAdapter:
                def __init__(self, max_retries=None):
                    self.max_retries = max_retries

            adapters_mod.Retry = Retry
            adapters_mod.HTTPAdapter = HTTPAdapter
            req_mod.adapters = adapters_mod

            sys.modules['requests'] = req_mod
            sys.modules['requests.adapters'] = adapters_mod

    for simple_mod in ('pefile', 'magic', 'pyssdeep'):
        if simple_mod not in sys.modules:
            try:
                __import__(simple_mod)
            except ImportError:
                sys.modules[simple_mod] = types.ModuleType(simple_mod)

    if 'werkzeug' not in sys.modules:
        try:
            import werkzeug  # noqa: F401
        except ImportError:
            wz = types.ModuleType('werkzeug')
            wzu = types.ModuleType('werkzeug.utils')
            wzu.secure_filename = lambda s: s
            wz.utils = wzu
            sys.modules['werkzeug'] = wz
            sys.modules['werkzeug.utils'] = wzu

    if 'oletools' not in sys.modules:
        try:
            import oletools  # noqa: F401
        except ImportError:
            ot = types.ModuleType('oletools')
            ov = types.ModuleType('oletools.olevba')
            ov.VBA_Parser = object
            ot.olevba = ov
            sys.modules['oletools'] = ot
            sys.modules['oletools.olevba'] = ov
