"""CPV offline regression tests for per-environment configuration and cache state."""
import os
import sys
import types
import threading
import unittest
from unittest.mock import patch

import cp_env
import cp_cache


class EnvironmentStateTests(unittest.TestCase):
    def setUp(self):
        self.a = 'test-isolation-a'
        self.b = 'test-isolation-b'
        for env in (self.a, self.b):
            cp_env.drop_state(env)
        self.addCleanup(lambda: [cp_env.drop_state(env) for env in (self.a, self.b)])

    def test_scoped_dictionary_is_isolated(self):
        cache = cp_env.ScopedDict('test_lookup')
        with cp_env.use(self.a):
            cache['key'] = 'A'
        with cp_env.use(self.b):
            cache['key'] = 'B'
        with cp_env.use(self.a):
            self.assertEqual(cache['key'], 'A')
        with cp_env.use(self.b):
            self.assertEqual(cache['key'], 'B')

    def test_cache_proxy_assignments_do_not_cross_environments(self):
        with cp_env.use(self.a):
            cp_cache.services_cache = [{'id': 'A'}]
            cp_cache.last_refresh = 'time-A'
        with cp_env.use(self.b):
            cp_cache.services_cache = [{'id': 'B'}]
            cp_cache.last_refresh = 'time-B'
        self.assertEqual(cp_env.peek_state(self.a).services_cache, [{'id': 'A'}])
        self.assertEqual(cp_env.peek_state(self.b).last_refresh, 'time-B')

    def test_drop_state_reinitialises_only_selected_environment(self):
        with cp_env.use(self.a):
            cp_cache.fingerprint_cache = {'A': 1}
        with cp_env.use(self.b):
            cp_cache.fingerprint_cache = {'B': 2}
        cp_env.drop_state(self.a)
        with cp_env.use(self.a):
            self.assertEqual(cp_cache.fingerprint_cache, {})
        with cp_env.use(self.b):
            self.assertEqual(cp_cache.fingerprint_cache, {'B': 2})

    def test_context_is_isolated_between_threads(self):
        results = {}
        barrier = threading.Barrier(2)
        def worker(env, value):
            with cp_env.use(env):
                cp_cache.role_cache = {'role': value}
                barrier.wait(timeout=3)
                results[env] = cp_cache.role_cache['role']
        threads = [threading.Thread(target=worker, args=(self.a, 'A')),
                   threading.Thread(target=worker, args=(self.b, 'B'))]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(results, {self.a: 'A', self.b: 'B'})

    def test_scoped_credentials_do_not_fall_back_to_default_environment(self):
        # A non-default environment must not inherit the default SQL password.
        with patch.dict(os.environ, {'CP_SQL_PASSWORD': 'default-only'}):
            with cp_env.use(self.a):
                fake = types.ModuleType('cp_environments')
                fake.environment_settings = lambda _env: {}
                with patch.dict(sys.modules, {'cp_environments': fake}):
                    self.assertIsNone(cp_env.getenv('CP_SQL_PASSWORD'))

    def test_default_environment_uses_environment_variable(self):
        with patch.dict(os.environ, {'CP_SQL_PASSWORD': 'default-only'}):
            with cp_env.use(cp_env.DEFAULT_ENV_ID):
                self.assertEqual(cp_env.getenv('CP_SQL_PASSWORD'), 'default-only')

if __name__ == '__main__':
    unittest.main()
