"""Regressions for the production publisher's artifact-failure and stale-head handling."""

from pathlib import Path
import re
import tempfile
import unittest

import publish
from trusted_codeql import LANGUAGES, REPOSITORY


HEAD = "a" * 40
APP = 42
WORKFLOW = Path(__file__).resolve().parent / ".github/workflows/scan.yml"


def pull(head=HEAD):
    return {"number": 123, "state": "open", "head": {"sha": head},
            "base": {"ref": "main", "repo": {"full_name": REPOSITORY}}}


class PublisherControlTests(unittest.TestCase):
    def test_download_failure_posts_failing_check_without_sarif(self):
        calls = []

        def api(endpoint, payload=None):
            calls.append(endpoint)
            if endpoint == "pulls/123":
                return pull()
            self.assertEqual(endpoint, "check-runs")
            self.assertEqual(payload["conclusion"], "failure")
            self.assertIn("could not be downloaded", payload["output"]["summary"])
            return {**payload, "app": {"id": APP}}

        with tempfile.TemporaryDirectory() as missing:
            self.assertFalse(publish.publish(api, APP, 123, HEAD, Path(missing) / "archive",
                                             "success", "0" * 64, "failure"))
        self.assertEqual(calls, ["pulls/123", "pulls/123", "check-runs"])
        self.assertNotIn("code-scanning/sarifs", calls)

    def test_head_change_between_uploads_stops_the_next_sarif_write(self):
        heads = iter([HEAD, "b" * 40])
        calls = []

        def api(endpoint, payload=None):
            calls.append(endpoint)
            if endpoint == "pulls/123":
                return pull(next(heads))
            self.assertEqual(endpoint, "code-scanning/sarifs")
            return {"id": "abc-1"}

        with tempfile.TemporaryDirectory() as temporary:
            reports = Path(temporary)
            for language in LANGUAGES:
                (reports / f"{language}.sarif").write_text("{}")
            with self.assertRaisesRegex(ValueError, "no longer open at this head"):
                publish.upload_reports(api, 123, HEAD, reports)
        self.assertEqual(calls, ["pulls/123", "code-scanning/sarifs", "pulls/123"])

    def test_production_workflow_passes_download_outcome_to_publisher(self):
        workflow = WORKFLOW.read_text()
        step = re.search(r"- uses: actions/download-artifact@[0-9a-f]{40}.*?(?=\n      - )", workflow, re.S)
        self.assertIsNotNone(step)
        self.assertRegex(step.group(0), r"\n        id: download\n")
        self.assertRegex(step.group(0), r"\n        continue-on-error: true\n")
        self.assertIn("DOWNLOAD_RESULT: ${{ steps.download.outcome }}", workflow)
        self.assertIn('os.environ["DOWNLOAD_RESULT"]', Path(publish.__file__).read_text())

    def test_apparmor_profile_include_has_no_trailing_comma(self):
        # apparmor_parser rejects "include <...>," (line-2 syntax error); every dispatch failed before scanning.
        workflow = WORKFLOW.read_text()
        self.assertIn("\n          include <tunables/global>\n", workflow)
        self.assertNotRegex(workflow, r"include <[^>]+>,")

    def test_new_heads_supersede_the_scan_for_the_same_pr(self):
        workflow = WORKFLOW.read_text()
        self.assertIn(
            "  group: scan-pr-${{ inputs.pr }}\n  cancel-in-progress: true\n",
            workflow,
        )

    def test_stale_scan_skips_setup_and_publication(self):
        workflow = WORKFLOW.read_text()
        scan, publish_job = workflow.split("\n  publish:\n", 1)
        self.assertIn("stale: ${{ steps.head.outputs.stale }}", scan)
        steps = scan.split("\n      - ")[1:]
        self.assertIn('echo "stale=true" >> "$GITHUB_OUTPUT"', steps[0])
        self.assertTrue(steps[1:])
        for step in steps[1:]:
            self.assertIn("if: steps.head.outputs.stale != 'true'", step)
        self.assertIn("!cancelled()", publish_job)
        self.assertIn("&& needs.scan.outputs.stale != 'true'", publish_job)


if __name__ == "__main__":
    unittest.main()
