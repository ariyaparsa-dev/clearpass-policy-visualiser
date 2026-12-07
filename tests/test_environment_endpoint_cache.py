"""CPV v1.7.3: offline environment isolation and atomic endpoint reload tests.

Uses the real cp_env/cp_cache modules and extracts only preload_endpoint_data
from cp_endpoint, avoiding pyclearpass, SQL and Flask initialisation.
"""
import ast
import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class EnvironmentEndpointCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cp_env = importlib.import_module('cp_env')
        cls.cp_cache = importlib.import_module('cp_cache')
        source = Path(__file__).resolve().parent.parent / 'cp_endpoint.py'
        tree = ast.parse(source.read_text(encoding='utf-8-sig'), filename=str(source))
        node = next((n for n in tree.body if isinstance(n, ast.FunctionDef)
                     and n.name == 'preload_endpoint_data'), None)
        if node is None:
            raise AssertionError('preload_endpoint_data not found in cp_endpoint.py')
        namespace = {'time': importlib.import_module('time'),
                     'logger': importlib.import_module('logging').getLogger('cpv-test'),
                     'current_state': cls.cp_env.current_state}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])),
                     str(source), 'exec'), namespace)
        cls.preload = staticmethod(namespace['preload_endpoint_data'])

    def setUp(self):
        self.ids = ('regression-env-a', 'regression-env-b')
        for env_id in self.ids:
            self.cp_env.drop_state(env_id)
        self.addCleanup(lambda: [self.cp_env.drop_state(x) for x in self.ids])

    def load(self, env_id, response=None, error=None):
        def builder():
            if error:
                raise error
            return response
        module = types.ModuleType('cp_endpoint_sql')
        module.build_fingerprint_cache_from_sql = builder
        with patch.dict(sys.modules, {'cp_endpoint_sql': module}):
            with self.cp_env.use(env_id):

                if error is not None:
                    print(
                        "\n[EXPECTED TEST FAILURE] Simulated PostgreSQL failure. "
                        "Verifying cache preservation.",
                        flush=True
                    )

                    # Suppress the expected exception traceback in test output.
                    with patch.object(self.preload.__globals__['logger'], 'exception'):
                        self.preload()
                else:
                    self.preload()

    def test_environment_states_are_independent(self):
        with self.cp_env.use(self.ids[0]):
            self.cp_cache.fingerprint_cache = {'a': 1}
        with self.cp_env.use(self.ids[1]):
            self.cp_cache.fingerprint_cache = {'b': 2}
        self.assertEqual(self.cp_env.peek_state(self.ids[0]).fingerprint_cache, {'a': 1})
        self.assertEqual(self.cp_env.peek_state(self.ids[1]).fingerprint_cache, {'b': 2})

    def test_successful_reload_updates_only_active_environment(self):
        self.load(self.ids[0], {'old': 1})
        self.load(self.ids[1], {'other': 2})
        self.load(self.ids[0], {'new': 3})
        self.assertEqual(self.cp_env.peek_state(self.ids[0]).fingerprint_cache, {'new': 3})
        self.assertEqual(self.cp_env.peek_state(self.ids[1]).fingerprint_cache, {'other': 2})

    def test_failed_reload_keeps_previous_cache(self):
        self.load(self.ids[0], {'old': 1})
        with self.assertRaises(RuntimeError):
            self.load(self.ids[0], error=RuntimeError('synthetic SQL failure'))
        self.assertEqual(self.cp_env.peek_state(self.ids[0]).fingerprint_cache, {'old': 1})

    def test_failed_reload_does_not_affect_other_environment(self):
        self.load(self.ids[0], {'a': 1})
        self.load(self.ids[1], {'b': 2})
        with self.assertRaises(RuntimeError):
            self.load(self.ids[0], error=RuntimeError('synthetic SQL failure'))
        self.assertEqual(self.cp_env.peek_state(self.ids[1]).fingerprint_cache, {'b': 2})

    def test_environment_context_restored_after_exception(self):
        before = self.cp_env.current_env_id()
        with self.assertRaises(ValueError):
            with self.cp_env.use(self.ids[0]):
                raise ValueError('synthetic')
        self.assertEqual(self.cp_env.current_env_id(), before)

    def test_dependent_caches_are_environment_scoped(self):
        with self.cp_env.use(self.ids[0]):
            self.cp_cache.endpoint_cache = [{'id': 'a'}]
            self.cp_cache.guest_cache = [{'id': 'guest-a'}]
        with self.cp_env.use(self.ids[1]):
            self.cp_cache.endpoint_cache = [{'id': 'b'}]
            self.cp_cache.guest_cache = [{'id': 'guest-b'}]
        with self.cp_env.use(self.ids[0]):
            self.cp_cache.endpoint_cache = None
            self.cp_cache.guest_cache = None
        self.assertEqual(self.cp_env.peek_state(self.ids[1]).endpoint_cache, [{'id': 'b'}])
        self.assertEqual(self.cp_env.peek_state(self.ids[1]).guest_cache, [{'id': 'guest-b'}])

if __name__ == '__main__':
    unittest.main()
