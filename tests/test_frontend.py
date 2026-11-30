import re
import unittest
from pathlib import Path


APP_JS = Path(__file__).resolve().parents[1] / "frontend" / "static" / "js" / "app.js"


class TestScannerFormSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = APP_JS.read_text(encoding="utf-8")
        start = cls.source.index("function viewScanForm()")
        end = cls.source.index("function findingMarkup(", start)
        cls.scan_form = cls.source[start:end]

    def test_test_account_inputs_are_blank_by_default(self):
        for field_id in ("f-u1", "f-p1", "f-u2", "f-p2"):
            match = re.search(rf'<input id="{field_id}"[^>]*>', self.scan_form)
            self.assertIsNotNone(match, field_id)
            self.assertNotRegex(match.group(), r'\bvalue\s*=')

    def test_editing_target_clears_lab_credentials_and_selection(self):
        for event in ("input", "change"):
            self.assertRegex(
                self.scan_form,
                rf'target\.addEventListener\("{event}",\s*\(\) => \{{\s*'
                r'selectedLabPreset = null;\s*clearLabCredentials\(\);',
            )

    def test_credentials_are_sent_only_for_selected_matching_lab_preset(self):
        self.assertIn(
            "const credentials = labCredentials[button.dataset.preset];",
            self.scan_form,
        )
        self.assertIn(
            "credentials.forEach((credential, index) => { accountFields[index].value = credential; });",
            self.scan_form,
        )
        self.assertIn(
            'const includeLabCredentials = selectedLabUrl === value("f-url");',
            self.scan_form,
        )
        for payload_field, form_field in (
            ("username", "f-u1"),
            ("password", "f-p1"),
            ("username2", "f-u2"),
            ("password2", "f-p2"),
        ):
            self.assertIn(
                f'{payload_field}: includeLabCredentials ? value("{form_field}") : null',
                self.scan_form,
            )

    def test_scanner_summary_uses_latest_api_scan_instead_of_placeholders(self):
        self.assertIn('api("/scans?limit=1")', self.scan_form)
        for field in ("name", "status", "requests_made", "risk_level"):
            self.assertIn(f"latest.{field}", self.scan_form)
        self.assertNotIn("<strong>36</strong>", self.scan_form)
        self.assertNotIn("<strong>Local lab</strong>", self.scan_form)
        self.assertNotIn('class="risk-pill high">High', self.scan_form)

    def test_selected_request_budget_is_also_sent_with_scan(self):
        self.assertIn("const options = getScannerOptions();", self.scan_form)
        self.assertIn("options.max_requests", self.scan_form)
        self.assertIn("const scanOptions = getScannerOptions();", self.scan_form)
        self.assertIn("options: scanOptions", self.scan_form)

    def test_auth_ui_has_no_inline_script_or_style(self):
        template = (Path(__file__).resolve().parents[1] / "frontend" / "templates" / "dashboard.html").read_text(encoding="utf-8")
        self.assertNotRegex(template, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(template, r"<style\b[^>]*>")
        self.assertIn(".auth-card", (Path(__file__).resolve().parents[1] / "frontend" / "static" / "css" / "app.css").read_text(encoding="utf-8"))
        self.assertIn("function viewAuth(mode = \"login\")", APP_JS.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
