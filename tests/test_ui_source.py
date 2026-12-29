"""Static source checks for the integrated portal UI."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class UISourceTests(unittest.TestCase):
    def test_dashboard_replaces_old_login_method_tabs(self):
        html = (ROOT / 'templates' / 'dashboard.html').read_text(encoding='utf-8')
        self.assertIn('Open Code Center', html)
        self.assertNotIn('LOGIN METHOD', html)
        self.assertNotIn('TELEGRAM</div>', html)

    def test_code_center_has_three_tabs_and_verification_default(self):
        html = (ROOT / 'templates' / 'code_center.html').read_text(encoding='utf-8')
        self.assertIn('data-code-type="{{ value }}"', html)
        self.assertIn("('verification','Verification Code')", html)
        self.assertIn('id="form-response"', html)
        self.assertIn('id="tutorial-link"', html)
        js = (ROOT / 'public' / 'static' / 'api_code_page.js').read_text(encoding='utf-8')
        self.assertIn("'/tutorial/verification'", js)
        self.assertIn("window.history.pushState", js)
        self.assertIn("event.preventDefault()", js)
        self.assertIn("new FormData(form)", js)

    def test_tutorial_pages_are_separate_and_reusable(self):
        template = (ROOT / 'templates' / 'tutorial.html').read_text(encoding='utf-8')
        self.assertIn('tutorial.steps', template)
        self.assertIn('tutorial.code_url', template)
        app = (ROOT / 'app.py').read_text(encoding='utf-8')
        for route in ('signin', 'verification', 'household'):
            self.assertIn('"' + route + '"', app)

    def test_password_is_not_stored_in_web_storage(self):
        js = (ROOT / 'public' / 'static' / 'api_code_page.js').read_text(encoding='utf-8')
        self.assertIn("const password = document.getElementById('password')", js)
        self.assertNotIn('sessionStorage.setItem(password', js)
        self.assertNotIn('localStorage', js.split('// Keep form details')[1].split('(() => {')[1])

    def test_backend_retry_configuration_matches_documented_behavior(self):
        backend = (ROOT / 'api_test_app.py').read_text(encoding='utf-8')
        self.assertIn('MAX_VERIFICATION_ATTEMPTS = 5', backend)
        self.assertIn('VERIFICATION_RETRY_DELAY_SECONDS = 1.0', backend)
        self.assertIn('VERIFICATION_READ_TIMEOUT_SECONDS = 8', backend)
        self.assertIn('lookup_verification_with_retry(', backend)


if __name__ == '__main__':
    unittest.main()
