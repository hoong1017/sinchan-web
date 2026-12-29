"""Static source checks for the integrated Sinchan Shop portal UI."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class UISourceTests(unittest.TestCase):
    def test_dashboard_is_simple_and_keeps_entry_popup(self):
        html = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn("Get an Account Code", html)
        self.assertIn("Buy Now", html)
        self.assertIn('id="welcome-modal"', html)
        self.assertIn("popup_poster.webp", html)
        self.assertNotIn("PREMIUM SUPPORT", html)
        self.assertNotIn("LOGIN METHOD", html)
        self.assertNotIn('id="telegram-content"', html)

    def test_telegram_is_a_separate_page_with_original_join_details(self):
        html = (ROOT / "templates" / "telegram.html").read_text(encoding="utf-8")
        for phrase in (
            "📱 Join Telegram",
            "Untuk dapatkan Private Profile",
            "https://t.me/sinchan_shop",
            "Copy Telegram Link",
            "telegram_qr.png",
            "Tak dapat buka Telegram?",
            "Shared vs Private Profile",
            "profile_compare.webp",
        ):
            self.assertIn(phrase, html)
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn('@app.route("/telegram")', app)

    def test_code_center_has_three_tabs_and_verification_default(self):
        html = (ROOT / "templates" / "code_center.html").read_text(encoding="utf-8")
        self.assertIn('data-code-type="{{ value }}"', html)
        self.assertIn("('verification','Verification Code')", html)
        self.assertIn('id="form-response"', html)
        self.assertIn('id="tutorial-link"', html)
        self.assertIn('id="password" type="text"', html)
        self.assertNotIn('id="toggle-password"', html)
        js = (ROOT / "public" / "static" / "api_code_page.js").read_text(encoding="utf-8")
        self.assertIn("'/tutorial/verification'", js)
        self.assertIn("window.history.pushState", js)
        self.assertIn("event.preventDefault()", js)
        self.assertIn("new FormData(form)", js)

    def test_tutorial_pages_are_separate_and_reusable(self):
        template = (ROOT / "templates" / "tutorial.html").read_text(encoding="utf-8")
        self.assertIn("tutorial.steps", template)
        self.assertIn("tutorial.code_url", template)
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        for route in ("signin", "verification", "household"):
            self.assertIn('"' + route + '"', app)
        self.assertIn("assets/household-guide.webp", app)
        self.assertIn("N11CdhpSPVI", app)
        self.assertIn("tm2U_4KqJe4", app)
        self.assertIn("i.ytimg.com/vi/", template)

    def test_password_is_not_stored_in_web_storage(self):
        js = (ROOT / "public" / "static" / "api_code_page.js").read_text(encoding="utf-8")
        self.assertIn("const password = document.getElementById('password')", js)
        self.assertNotIn("sessionStorage.setItem(password", js)
        self.assertNotIn("localStorage", js.split("// Keep form details")[1].split("(() => {")[1])

    def test_popup_and_copy_scripts_are_lightweight(self):
        js = (ROOT / "public" / "static" / "portal.js").read_text(encoding="utf-8")
        self.assertIn("sinchan-welcome-popup-seen", js)
        self.assertIn("navigator.clipboard.writeText", js)
        self.assertIn("data-src", (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8"))

    def test_optimized_assets_exist(self):
        assets = ROOT / "public" / "static" / "assets"
        for name in ("popup_poster.webp", "profile_compare.webp", "tutorial.webp", "telegram_qr.png"):
            self.assertTrue((assets / name).exists(), name)
        self.assertFalse((assets / "poster.png").exists())

    def test_backend_retry_configuration_matches_documented_behavior(self):
        backend = (ROOT / "api_test_app.py").read_text(encoding="utf-8")
        self.assertIn("MAX_VERIFICATION_ATTEMPTS = 5", backend)
        self.assertIn("VERIFICATION_RETRY_DELAY_SECONDS = 1.0", backend)
        self.assertIn("VERIFICATION_READ_TIMEOUT_SECONDS = 8", backend)
        self.assertIn("lookup_verification_with_retry(", backend)


if __name__ == "__main__":
    unittest.main()
