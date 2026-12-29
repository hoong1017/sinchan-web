"""Offline integration tests. Provider responses are mocked; no live API is called."""
import os
import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault('FOURK_APP_KEY', 'example-key')
os.environ.setdefault('FOURK_APP_SECRET', 'example-secret')

# Import the Vercel entrypoint so its dashboard/tutorial routes are registered.
import app as portal_entry  # noqa: E402
import api_test_app as webapp  # noqa: E402


class AppTests(unittest.TestCase):
    def setUp(self):
        self.client = portal_entry.app.test_client()

    def test_dashboard_is_public_and_old_login_method_tabs_are_gone(self):
        response = self.client.get('/help')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Everything you need', response.data)
        self.assertIn(b'Open Code Center', response.data)
        self.assertNotIn(b'LOGIN METHOD', response.data)
        self.assertNotIn(b'TELEGRAM</div>', response.data)
        self.assertIn(b'profile_compare.png', response.data)

    def test_root_redirects_to_dashboard(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], '/help')

    def test_code_center_defaults_to_verification_and_has_three_tabs(self):
        response = self.client.get('/get-code')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Get Verification Code', response.data)
        self.assertIn(b'data-code-type="verification" class="active"', response.data)
        self.assertIn(b'data-code-type="signin"', response.data)
        self.assertIn(b'data-code-type="2"', response.data)
        self.assertIn(b'/tutorial/verification', response.data)
        self.assertIn(b'name="csrf_token"', response.data)

    def test_code_center_can_open_each_tab(self):
        for kind, label in [('verification', b'Get Verification Code'), ('signin', b'Get Sign-In Code'), ('2', b'Get Household Code')]:
            response = self.client.get('/get-code?type=' + kind)
            self.assertEqual(response.status_code, 200)
            self.assertIn(label, response.data)

    def test_tutorial_pages_render_and_return_to_matching_code_tab(self):
        expected = {
            'signin': b'/get-code?type=signin',
            'verification': b'/get-code?type=verification',
            'household': b'/get-code?type=2',
        }
        for kind, target in expected.items():
            response = self.client.get('/tutorial/' + kind)
            self.assertEqual(response.status_code, 200)
            self.assertIn(target, response.data)
            self.assertIn(b'Step-by-step instructions', response.data)

    def test_legacy_routes_redirect_to_code_center(self):
        self.assertEqual(self.client.get('/verify').headers['Location'], '/get-code?type=verification')
        self.assertEqual(self.client.get('/household').headers['Location'], '/get-code?type=2')

    def test_csrf_is_required_for_code_lookup(self):
        response = self.client.post('/get-code', data={
            'api_type': 'signin', 'email': 'test@example.com', 'password': 'local-placeholder'
        })
        self.assertEqual(response.status_code, 403)

    def test_provider_wired_and_response_parsed(self):
        page = self.client.get('/get-code?type=signin')
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        now = str(int(time.time()))
        fake = {'Code': 0, 'Result': {'list': [{'Status': 1, 'result': 'Code is 1234', 'email_time': now}]}}
        with mock.patch.object(webapp, 'query_provider', side_effect=[fake, fake]) as query, \
             mock.patch.object(webapp.time, 'sleep'):
            response = self.client.post('/get-code?type=signin', data={
                'csrf_token': csrf, 'api_type': 'signin', 'email': 'test@example.com', 'password': 'local-test-password'
            })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'1234', response.data)
        self.assertEqual(query.call_count, 2)
        payload = query.call_args.args[0]
        self.assertEqual(payload['apiType'], 1)
        self.assertEqual(payload['ptType'], 'netflix')
        self.assertEqual(payload['email'], ['test@example.com----local-test-password'])
        self.assertEqual(len(payload['nonce']), 10)
        self.assertEqual(len(payload['sign']), 32)

    def test_verification_never_falls_back_to_old_cached_code(self):
        raw = {'Code': 0, 'Result': {'list': [{'Status': 1, 'result': 'Code is 1234', 'email_time': str(int(time.time()))}]}}
        with mock.patch.object(webapp.code_cache, 'get', side_effect=AssertionError('must not read old code')):
            selected, error = webapp.cached_selection(raw, 'verification', 'test@example.com', 'local-test-password', 'netflix')
        self.assertIsNone(selected)
        self.assertIn('6-digit', error)

    def test_verification_uses_current_six_digit_response(self):
        raw = {'Code': 0, 'Result': {'list': [{'Status': 1, 'result': 'Code is 123456', 'email_time': str(int(time.time()))}]}}
        with mock.patch.object(webapp.code_cache, 'get', side_effect=AssertionError('must not read cache')):
            selected, error = webapp.cached_selection(raw, 'verification', 'test@example.com', 'local-test-password', 'netflix')
        self.assertIsNone(error)
        self.assertEqual(selected[0]['code'], '123456')

    def test_verification_retries_and_stops_on_current_six_digit_result(self):
        now = int(time.time())
        four_digit = {'Code': 0, 'Result': {'list': [{'Status': 1, 'result': 'Sign-In Code: 1234', 'email_time': str(now - 3)}]}}
        six_digit = {'Code': 0, 'Result': {'list': [
            {'Status': 1, 'result': 'Sign-In Code: 1234', 'email_time': str(now - 3)},
            {'Status': 1, 'result': 'Verification Code: 654321', 'email_time': str(now - 1)}
        ]}}
        with mock.patch.object(webapp, 'query_provider', side_effect=[four_digit, six_digit]) as query, \
             mock.patch.object(webapp.time, 'sleep') as pause:
            codes, error, _raw = webapp.lookup_verification_with_retry('retry-success@example.test', 'local-test-password', 'netflix')
        self.assertIsNone(error)
        self.assertEqual(codes[0]['code'], '654321')
        self.assertEqual(query.call_count, 2)
        self.assertEqual(pause.call_count, 1)
        self.assertEqual(query.call_args.kwargs['timeout'], (2, 8))

    def test_verification_stops_after_five_attempts_when_four_digit_is_latest(self):
        now = int(time.time())
        raw = {'Code': 0, 'Result': {'list': [
            {'Status': 1, 'result': 'Verification Code: 111222', 'email_time': str(now - 10)},
            {'Status': 1, 'result': 'Sign-In Code: 3333', 'email_time': str(now - 1)}
        ]}}
        with mock.patch.object(webapp, 'query_provider', return_value=raw) as query, \
             mock.patch.object(webapp.time, 'sleep') as pause:
            codes, error, _raw = webapp.lookup_verification_with_retry('retry-exhausted@example.test', 'local-test-password', 'netflix')
        self.assertIsNone(codes)
        self.assertIn('4-digit Sign-In Code', error)
        self.assertEqual(query.call_count, 5)
        self.assertEqual(pause.call_count, 4)

    def test_verification_accepts_six_digit_result_on_first_attempt(self):
        raw = {'Code': 0, 'Result': {'list': [{'Status': 1, 'result': 'Verification Code: 777888', 'email_time': str(int(time.time()))}]}}
        with mock.patch.object(webapp, 'query_provider', return_value=raw) as query:
            codes, error, _raw = webapp.lookup_verification_with_retry('retry-first@example.test', 'local-test-password', 'netflix')
        self.assertIsNone(error)
        self.assertEqual(codes[0]['code'], '777888')
        query.assert_called_once()

    def test_sign_matches_reference_ascii_order(self):
        payload = webapp.signed_payload('abc@example.com----pass', 1, 'netflix', 'app-key', 'app-secret', 1766967000, 'abcd123456')
        params = {k: v for k, v in payload.items() if k != 'sign'}
        import hashlib
        serialized = ''.join(webapp.php_json(v) if isinstance(v, list) else str(v) for _, v in sorted(params.items()))
        self.assertTrue(webapp.hmac.compare_digest(payload['sign'], hashlib.md5((serialized + 'app-secret').encode()).hexdigest()))


if __name__ == '__main__':
    unittest.main()
