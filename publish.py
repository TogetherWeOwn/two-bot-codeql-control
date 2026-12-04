"""Publish the trusted Actions scan for the current TWO bot PR head."""

import base64
import gzip
import hashlib
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time
from urllib.request import Request
from zipfile import BadZipFile, ZipFile

from publish_trusted_codeql import adjudicated_verdict, github
from script_intake import decode_json, no_redirect_opener, read_with_overflow
from trusted_codeql import LANGUAGES, MAX_SARIF, REPOSITORY, SHA


CHECK = "Trusted CodeQL"
FILES = {"receipt.json": 4096, **{f"{language}.sarif": MAX_SARIF for language in LANGUAGES}}
MAX_ARCHIVE = sum(FILES.values()) + 1024 * 1024
ID = re.compile(r"[0-9a-fA-F-]{1,100}")
SLUG = re.compile(r"[a-z0-9-]{1,100}")


def require_publisher(token, slug, expected_app):
    if expected_app <= 0 or expected_app in {15368, 4685085} or not SLUG.fullmatch(slug):
        raise ValueError("a dedicated GitHub publisher App is required")
    opener = no_redirect_opener(use_proxy=False)

    def metadata(endpoint):
        request = Request(f"https://api.github.com/{endpoint}", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        })
        with opener.open(request, timeout=30) as response:
            raw = read_with_overflow(response, 100_000)
        if len(raw) > 100_000:
            raise ValueError("GitHub App metadata exceeds the size limit")
        return decode_json(raw)

    app = metadata(f"apps/{slug}")
    installation = metadata("installation/repositories")
    if (app["id"], app["slug"], app["owner"]["login"]) != (expected_app, slug, "TogetherWeOwn"):
        raise ValueError("the issued token identifies a different publisher App")
    if installation["total_count"] != 1 or [repo["full_name"] for repo in installation["repositories"]] != [REPOSITORY]:
        raise ValueError("the publisher token is not scoped to the scanned repository")


def open_report_archive(archive_dir, expected_digest, output):
    (artifact,) = tuple(archive_dir.iterdir())
    if not artifact.is_file() or not 0 < artifact.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("scan archive is missing or oversized")
    with artifact.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != expected_digest:
            raise ValueError("scan archive differs from the scan job's artifact digest")
        stream.seek(0)
        with ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) != len(FILES) or {member.filename for member in members} != FILES.keys():
                raise ValueError("scan archive does not contain exactly the expected reports")
            for member in members:
                limit = FILES[member.filename]
                if not 0 < member.file_size <= limit:
                    raise ValueError("scan report is empty or oversized")
                with archive.open(member) as report:
                    contents = read_with_overflow(report, limit)
                if len(contents) != member.file_size:
                    raise ValueError("scan report size does not match the archive metadata")
                (output / member.filename).write_bytes(contents)


def require_current_pr(api, pr, head):
    pull = api(f"pulls/{pr}")
    base = pull["base"]
    if (pull["number"], pull["state"], pull["head"]["sha"], base["ref"], base["repo"]["full_name"]) != (
            pr, "open", head, "main", REPOSITORY):
        raise ValueError("PR is no longer open at this head against the protected branch")


def upload_reports(api, pr, head, directory):
    pending = set()
    for language in LANGUAGES:
        zipped = gzip.compress((directory / f"{language}.sarif").read_bytes())
        # Re-check right before each write so a push during verification or a prior upload stops it.
        require_current_pr(api, pr, head)
        upload = api("code-scanning/sarifs", {
            "commit_sha": head,
            "ref": f"refs/pull/{pr}/head",
            "sarif": base64.b64encode(zipped).decode("ascii"),
            "tool_name": "CodeQL",
        })
        sarif_id = upload["id"]
        if not ID.fullmatch(sarif_id):
            raise ValueError("unexpected GitHub SARIF upload ID")
        pending.add(sarif_id)
    deadline = time.monotonic() + 180
    while pending and time.monotonic() < deadline:
        for sarif_id in tuple(pending):
            status = api(f"code-scanning/sarifs/{sarif_id}")["processing_status"]
            if status == "complete":
                pending.remove(sarif_id)
            elif status != "pending":
                raise ValueError("GitHub did not accept the CodeQL SARIF")
        if pending:
            time.sleep(8)
    if pending:
        raise TimeoutError("GitHub did not finish processing both CodeQL reports")


def publish(api, expected_app, pr, head, archive_dir, scan_result, digest, download_result="success"):
    require_current_pr(api, pr, head)
    summary = "The trusted scanner did not complete successfully. See the control workflow."
    conclusion = "failure"
    if scan_result == "success" and download_result != "success":
        summary = "The scan reports could not be downloaded and verified. See the control workflow."
    elif scan_result == "success":
        try:
            with TemporaryDirectory(prefix="verified-codeql-") as temporary:
                reports = Path(temporary)
                open_report_archive(archive_dir, digest, reports)
                scores, accepted = adjudicated_verdict(api, reports, pr, head)
                upload_reports(api, pr, head, reports)
            summary = "\n".join(f"{language} blocking findings: {count}" for language, count in scores.items())
            if accepted:
                summary += f"\nUnchanged Rust test findings previously dismissed on main: {accepted}"
            conclusion = "failure" if any(scores.values()) else "success"
        except (BadZipFile, KeyError, OSError, TypeError, ValueError) as error:
            print(f"Report verification or upload failed with {type(error).__name__}.", file=sys.stderr)
            summary = "The reports could not be verified and uploaded. See the control workflow."
    require_current_pr(api, pr, head)
    response = api("check-runs", {
        "name": CHECK,
        "head_sha": head,
        "status": "completed",
        "conclusion": conclusion,
        "external_id": f"trusted-codeql:{pr}:{head}",
        "output": {"title": CHECK, "summary": summary},
    })
    if (response["app"]["id"], response["head_sha"], response["name"], response["conclusion"]) != (
            expected_app, head, CHECK, conclusion):
        raise ValueError("GitHub did not return the expected trusted publisher check")
    print(summary)
    return conclusion == "success"


if __name__ == "__main__":
    number, head = os.environ["PR"], os.environ["HEAD_SHA"]
    if not number.isascii() or not number.isdecimal() or not 1 <= int(number) <= 9_999_999 or not SHA.fullmatch(head):
        raise SystemExit("expected a PR number and a full commit SHA")
    token = os.environ["CODEQL_APP_TOKEN"]
    app_id = int(os.environ["CODEQL_APP_ID"])
    if not token:
        raise SystemExit("the production GitHub App is required")
    require_publisher(token, os.environ["CODEQL_APP_SLUG"], app_id)
    success = publish(lambda endpoint, body=None: github(token, endpoint, body), app_id, int(number), head,
                      Path(sys.argv[1]), os.environ["SCAN_RESULT"], os.environ["ARCHIVE_DIGEST"],
                      os.environ["DOWNLOAD_RESULT"])
    raise SystemExit(0 if success else 1)
