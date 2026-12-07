"""CPV v1.7.3 endpoint refresh regressions (offline; no app import).

Extracts the actual refresh functions from ../app.py using AST, so no ClearPass
connections, initialisation, database or Flask server are started.
"""
import ast
import contextlib
import copy
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock


class AbortError(Exception):
    def __init__(self, status):
        self.status = status


def load_functions(source):
    tree = ast.parse(source.read_text(encoding='utf-8-sig'), filename=str(source))
    wanted = {'refresh_cache', 'refresh_endpoints', '_begin_timings',
              '_timed', '_finish_timings', '_update_timing_step'}
    found = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
            node.decorator_list = []
            found[node.name] = node
    missing = wanted - found.keys()
    if missing:
        raise AssertionError('Missing functions in CPV app.py: ' + ', '.join(sorted(missing)))
    module = ast.fix_missing_locations(ast.Module(body=list(found.values()), type_ignores=[]))
    return compile(module, str(source), 'exec')


class EndpointRefreshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = load_functions(Path(__file__).resolve().parent.parent / 'app.py')

    def setUp(self):
        self.state = SimpleNamespace(
            fingerprint_cache={'old': {'id': 1}}, endpoint_cache={'endpoint': 1},
            guest_cache={'guest': 1}, attribute_catalog_cache={'attribute': 1},
            load_timings={'kind': 'Full load', 'total': 12.0,
                          'steps': [{'label': 'Services and Hit Counts', 'seconds': 5.0},
                                    {'label': 'Profiled endpoints', 'seconds': 7.0}]},
            pending_timings=None)
        self.env = SimpleNamespace(current_state=lambda: self.state)
        self.cache = SimpleNamespace(
            initialised=True, health_cache={'connected': True}, health_cache_time=0,
            services_cache=[], profile_reference_cache={}, role_mapping_reference_cache={},
            policy_reference_cache={}, role_cache={}, role_reference_cache={},
            impact_analysis_lookup_cache=[], unused_objects_cache=None,
            last_refresh='before')
        self.reload = Mock(side_effect=lambda: setattr(self.state, 'fingerprint_cache', {'new': {'id': 2}}))
        self.request = SimpleNamespace(form={'csrf_token': 'valid'})
        self.user = SimpleNamespace(role='Admin')
        self.session = {'_csrf': 'valid'}
        self.redirect = Mock(side_effect=lambda x: x)
        self.home_url = lambda endpoint: '/' if endpoint == 'home' else endpoint
        self.calls = []
        def timed(label):
            @contextlib.contextmanager
            def cm():
                step = {'label': label, 'detail': ''}
                try:
                    yield step
                finally:
                    self.state.pending_timings['steps'].append(dict(step, seconds=0.1))
            return cm()
        g = dict(
            cp_env=self.env, cp_cache=self.cache, preload_endpoint_data=self.reload,
            session=self.session, request=self.request, current_user=self.user,
            secrets=__import__('secrets'), threading=threading,
            abort=lambda status: (_ for _ in ()).throw(AbortError(status)),
            logger=Mock(), redirect=self.redirect, url_for=self.home_url,
            time=__import__('time'), contextmanager=contextlib.contextmanager,
            _begin_timings=lambda kind: setattr(self.state, 'pending_timings',
                {'kind': kind, 'started': 0, 'steps': []}),
            _timed=timed, _finish_timings=lambda: setattr(self.state, 'load_timings',
                dict(self.state.pending_timings, total=1.0)),
            check_clearpass=lambda: {'connected': True},
            get_all_services_with_hit_counts=lambda: [],
            build_role_cache=lambda: {}, build_profile_reference_cache=lambda: {},
            build_role_mapping_reference_cache=lambda: {}, build_role_reference_cache=lambda: {},
            get_unused_object_summary=lambda: {}, build_impact_analysis_lookup_cache=lambda: [],
            ROLE_CACHE={}, PROFILE_CACHE={}, ENFORCEMENT_POLICY_CACHE={},
            ENFORCEMENT_POLICY_LOOKUP_CACHE={}, ROLE_MAPPING_CACHE={},
            ENFORCEMENT_POLICY_CACHE_LOOKUP={},
        )
        exec(self.code, g)
        # AST execution removes decorators and module-level declarations.
        # Restore the test context manager and supply the route's module lock.
        g['_timed'] = timed
        g['_endpoint_refresh_lock'] = threading.Lock()
        self.g = g

    def test_services_refresh_does_not_reload_endpoints(self):
        self.g['refresh_cache']()
        self.reload.assert_not_called()
        self.assertEqual(self.state.fingerprint_cache, {'old': {'id': 1}})

    def test_services_refresh_retains_endpoint_timing(self):
        self.g['refresh_cache']()
        labels = [x['label'] for x in self.state.load_timings['steps']]
        self.assertIn('Profiled endpoints (not reloaded)', labels)

    def test_manual_refresh_updates_selected_environment(self):
        other = SimpleNamespace(fingerprint_cache={'other': 1}, endpoint_cache={'other': 2})
        self.g['refresh_endpoints']()
        self.reload.assert_called_once()
        self.assertEqual(self.state.fingerprint_cache, {'new': {'id': 2}})
        self.assertEqual(other.fingerprint_cache, {'other': 1})
        # This verifies the route's use of current_state; the real preload's
        # multi-environment isolation requires a separate cp_endpoint test.

    def test_success_invalidates_dependent_caches(self):
        self.g['refresh_endpoints']()
        self.assertIsNone(self.state.endpoint_cache)
        self.assertIsNone(self.state.guest_cache)
        self.assertIsNone(self.state.attribute_catalog_cache)

    def test_failure_keeps_existing_data_and_timings(self):
        self.reload.side_effect = RuntimeError('synthetic database failure')
        before = copy.deepcopy(self.state.load_timings)
        self.g['refresh_endpoints']()
        self.assertEqual(self.state.fingerprint_cache, {'old': {'id': 1}})
        self.assertEqual(self.state.load_timings, before)
        self.assertEqual(self.state.endpoint_cache, {'endpoint': 1})

    def test_timing_update_preserves_other_steps(self):
        self.g['_update_timing_step']('Profiled endpoints', 3.0, '2 endpoints')
        steps = self.state.load_timings['steps']
        self.assertEqual(steps[0], {'label': 'Services and Hit Counts', 'seconds': 5.0})
        self.assertEqual(steps[1]['seconds'], 3.0)
        self.assertEqual(self.state.load_timings['total'], 8.0)

    def test_concurrent_refresh_is_skipped_and_lock_released(self):
        lock = self.g['_endpoint_refresh_lock']
        self.assertTrue(lock.acquire(False))
        try:
            self.g['refresh_endpoints']()
            self.reload.assert_not_called()
        finally:
            lock.release()
        self.g['refresh_endpoints']()
        self.reload.assert_called_once()
        self.assertFalse(lock.locked())

    def test_non_admin_rejected(self):
        self.user.role = 'Helpdesk'
        with self.assertRaises(AbortError) as error:
            self.g['refresh_endpoints']()
        self.assertEqual(error.exception.status, 403)
        self.reload.assert_not_called()

    def test_invalid_csrf_rejected(self):
        self.request.form['csrf_token'] = 'invalid'
        with self.assertRaises(AbortError) as error:
            self.g['refresh_endpoints']()
        self.assertEqual(error.exception.status, 400)
        self.reload.assert_not_called()


if __name__ == '__main__':
    unittest.main()
