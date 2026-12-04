"""Verify the scanner and verdict publisher without credentials or repository writes."""

import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from dismissed import BLOB, RULE, SOURCE, dismissed_rust_results
from publish_trusted_codeql import CHECK, publish, verdict
from trusted_codeql import CODEQL_VERSION, LANGUAGES, REPOSITORY, RUST_VERSION


HEAD = "a" * 40
APP = 42


class TrustedCodeqlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def results(self, score=None, execution_success=True, extracted=True, age=0):
        results = [] if score is None else [{"ruleId": "test/severity", "ruleIndex": 0}]
        data = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "CodeQL", "semanticVersion": CODEQL_VERSION, "rules": [{
                "id": "test/severity", "properties": {"security-severity": score},
            }]}},
            "invocations": [{"executionSuccessful": execution_success}], "results": results,
        }]}
        reports = {}
        for language in LANGUAGES:
            run = data["runs"][0]
            run["automationDetails"] = {"id": f"/language:{language}/"}
            extractor = "rust" if language == "rust" else "js"
            run["invocations"][0]["toolExecutionNotifications"] = [{
                "descriptor": {"id": f"{extractor}/diagnostics/successfully-extracted-files"},
            }] if extracted else []
            path = self.root / f"{language}.sarif"
            path.write_text(json.dumps(data))
            reports[language] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "blocked_findings": int(score is not None and float(score) >= 7),
            }
        receipt = {"repository": REPOSITORY, "pr": 123, "head": HEAD, "analyses": reports,
                   "completed_at": int(time.time()) - age, "codeql": CODEQL_VERSION, "rust": RUST_VERSION}
        (self.root / "receipt.json").write_text(json.dumps(receipt))

    def test_publisher_requires_complete_unmodified_results(self):
        self.results()
        self.assertEqual(verdict(self.root, 123, HEAD), dict.fromkeys(LANGUAGES, 0))
        with self.assertRaisesRegex(ValueError, "different PR head"):
            verdict(self.root, 123, "b" * 40)
        (self.root / "rust.sarif").write_text("{}")
        with self.assertRaisesRegex(ValueError, "digest differs"):
            verdict(self.root, 123, HEAD)
        self.results(execution_success=False)
        with self.assertRaisesRegex(ValueError, "incomplete analysis"):
            verdict(self.root, 123, HEAD)
        self.results(extracted=False)
        with self.assertRaisesRegex(ValueError, "no successfully extracted files"):
            verdict(self.root, 123, HEAD)
        self.results(age=7201)
        with self.assertRaisesRegex(ValueError, "receipt is stale"):
            verdict(self.root, 123, HEAD)
        (self.root / "receipt.json").write_text('{"pr":1,"pr":123}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verdict(self.root, 123, HEAD)

    def test_high_findings_fail_the_app_check(self):
        self.results("7.0")
        calls = []

        def api(endpoint, payload=None):
            calls.append(endpoint)
            if endpoint == "pulls/123":
                return {"number": 123, "state": "open", "head": {"sha": HEAD},
                        "base": {"ref": "canary/codeql", "repo": {"full_name": REPOSITORY}}}
            self.assertEqual(payload["conclusion"], "failure")
            return {**payload, "app": {"id": APP}, "html_url": "https://example.test/check"}

        self.assertEqual(publish(api, APP, "canary/codeql", 123, HEAD, self.root),
                         "https://example.test/check")
        self.assertEqual(calls, ["pulls/123", "check-runs"])
        with self.assertRaisesRegex(ValueError, "expected App check"):
            publish(api, APP + 1, "canary/codeql", 123, HEAD, self.root)

    def test_dismissal_matches_report_with_implicit_end_line_and_unchanged_blob(self):
        region = {"startLine": 54, "startColumn": 44, "endColumn": 69}
        location = {"physicalLocation": {
            "artifactLocation": {"uri": SOURCE, "uriBaseId": "%SRCROOT%"}, "region": region,
        }}
        run = {"tool": {"driver": {"rules": [{"properties": {"security-severity": "9.0"}}]}},
               "results": [{"ruleId": RULE, "ruleIndex": 0, "locations": [location]}]}
        report = self.root / "rust.sarif"
        report.write_text(json.dumps({"runs": [run]}))

        def verify_blob(endpoint):
            self.assertEqual(endpoint, f"contents/{SOURCE}?ref={HEAD}")
            return {"type": "file", "path": SOURCE, "sha": BLOB}

        self.assertEqual(dismissed_rust_results(verify_blob, HEAD, self.root), 1)
        self.assertEqual(dismissed_rust_results(
            lambda _: {"type": "file", "path": SOURCE, "sha": HEAD}, HEAD, self.root), 0)
        region["endLine"] = 55
        report.write_text(json.dumps({"runs": [run]}))
        self.assertEqual(dismissed_rust_results(verify_blob, HEAD, self.root), 0)

