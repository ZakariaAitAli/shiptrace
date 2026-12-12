#!/usr/bin/env python3
"""The CI workflow keeps the properties docs/engineering/CI.md promises.

The workflow is YAML and the standard library cannot read it, so these checks are textual and
deliberately strict about the lines that matter: permissions, pinned actions, bounded time, the
signed-history inputs and the single verification entry point.
"""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
WORKFLOW = WORKFLOWS / "verify.yml"
KEY_FILE = ROOT / "ci/trusted-signing-key.asc"


def text() -> str:
    """The workflow without full-line comments, so a comment cannot satisfy or trip a check."""
    return "".join(
        line
        for line in WORKFLOW.read_text().splitlines(keepends=True)
        if not line.lstrip().startswith("#")
    )


def fingerprint_constant() -> str:
    match = re.search(
        r'^CURRENT_KEY_FINGERPRINT = "([0-9A-F]{40})"',
        (ROOT / "scripts/check_history.py").read_text(),
        re.M,
    )
    if match is None:
        raise RuntimeError("CURRENT_KEY_FINGERPRINT not found in scripts/check_history.py")
    return match.group(1)


class WorkflowTests(unittest.TestCase):
    def test_it_is_the_only_workflow(self) -> None:
        self.assertEqual(
            [path.name for path in WORKFLOWS.glob("*") if path.is_file()], ["verify.yml"]
        )

    def test_no_permission_by_default_and_read_only_contents_for_the_job(self) -> None:
        self.assertRegex(text(), r"(?m)^permissions: \{\}$")
        self.assertEqual(
            re.findall(r"^\s+permissions:\n((?:\s{6,}\S.*\n)+)", text(), re.M),
            ["      contents: read\n"],
        )
        for forbidden in ("write", "id-token", "packages", "actions:", "pull-requests", "statuses"):
            self.assertNotIn(forbidden, text(), forbidden)

    def test_no_privileged_trigger_secret_or_error_masking(self) -> None:
        body = text()
        self.assertRegex(
            body,
            r"(?m)^on:\n  pull_request:\n  push:\n    branches: \[main\]\n",
            "triggers are pull_request and push to main only",
        )
        for forbidden in (
            "pull_request_target",
            "workflow_run",
            "secrets.",
            "continue-on-error",
            "|| true",
            "--no-verify",
            "environment:",
        ):
            self.assertNotIn(forbidden, body, forbidden)

    def test_every_action_is_pinned_to_a_full_commit_sha(self) -> None:
        uses = re.findall(r"^\s*(?:- )?uses: (\S+)", text(), re.M)
        self.assertTrue(uses)
        for reference in uses:
            self.assertRegex(reference, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", reference)

    def test_checkout_tests_the_head_commit_with_full_history_and_no_stored_token(self) -> None:
        body = text()
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", body)
        self.assertIn("fetch-depth: 0", body)
        self.assertIn("persist-credentials: false", body)

    def test_every_job_is_time_bounded_and_the_runner_is_pinned(self) -> None:
        timeouts = [
            int(value) for value in re.findall(r"^    timeout-minutes: (\d+)$", text(), re.M)
        ]
        self.assertEqual(len(timeouts), len(re.findall(r"^    runs-on:", text(), re.M)))
        self.assertTrue(all(0 < value <= 60 for value in timeouts), timeouts)
        self.assertNotIn("latest", re.search(r"^    runs-on: (.+)$", text(), re.M).group(1))  # type: ignore[union-attr]
        self.assertIn("cancel-in-progress: true", text())

    def test_the_single_entry_point_is_verify_sh_and_no_database_service_is_declared(self) -> None:
        body = text()
        self.assertRegex(body, r"(?m)^        run: scripts/verify\.sh$")
        self.assertNotRegex(
            body,
            r"(?m)^\s+services:",
            "Testcontainers and the smoke script already manage PostgreSQL",
        )
        verify = (ROOT / "scripts/verify.sh").read_text()
        self.assertIn("--cov-fail-under=90", verify)
        self.assertIn("scripts/test_ci_workflow.py", verify)

    def test_uv_is_downloaded_over_https_and_checked_against_a_pinned_digest(self) -> None:
        body = text()
        self.assertRegex(body, r"(?m)^  UV_SHA256: [0-9a-f]{64}$")
        self.assertRegex(body, r"(?m)^  UV_VERSION: \d+\.\d+\.\d+$")
        self.assertIn("--proto '=https'", body)
        self.assertIn("sha256sum --check --strict", body)

    def test_uv_is_pinned_to_a_release_fixed_for_the_zip_differential_advisory(self) -> None:
        # GHSA-vjvj-3m3f-fgmm: uv 0.1.29 to 0.13.9 can install different ZIP contents than pip.
        body = text()
        version = re.search(r"(?m)^  UV_VERSION: (\d+)\.(\d+)\.(\d+)$", body)
        self.assertIsNotNone(version)
        self.assertGreaterEqual(tuple(map(int, version.groups())), (0, 13, 10))  # type: ignore[union-attr]
        digest = re.search(r"(?m)^  UV_SHA256: ([0-9a-f]{64})$", body)
        self.assertIsNotNone(digest)
        self.assertEqual(
            digest.group(1),  # type: ignore[union-attr]
            "bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c",
            "UV_SHA256 must match the linux x86_64 archive of UV_VERSION",
        )

    def test_signing_key_inputs_agree_and_never_trust_the_retired_key(self) -> None:
        pinned = re.search(r"^  SIGNING_KEY_FINGERPRINT: ([0-9A-F]{40})$", text(), re.M)
        self.assertIsNotNone(pinned)
        self.assertEqual(pinned.group(1), fingerprint_constant())  # type: ignore[union-attr]
        self.assertNotIn("9656DC342415CDB2", text())
        key = KEY_FILE.read_text()
        self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", key)
        self.assertNotIn("PRIVATE", key)
        if shutil.which("gpg"):
            listing = subprocess.run(
                ["gpg", "--batch", "--show-keys", "--with-colons", str(KEY_FILE)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            ).stdout.splitlines()
            fingerprints = [line.split(":")[9] for line in listing if line.startswith("fpr:")]
            self.assertEqual(
                fingerprints, [pinned.group(1)], "the key file holds exactly the pinned key"
            )  # type: ignore[union-attr]
            self.assertEqual(
                sum(line.startswith(("sec:", "ssb:")) for line in listing),
                0,
                "no secret key material",
            )

    def test_the_history_boundary_is_not_weakened(self) -> None:
        source = (ROOT / "scripts/check_history.py").read_text()
        self.assertIn('ROTATION_BOUNDARY = "e436568b582c0d3b43825c1bb8bb424db97b8e31"', source)
        self.assertIn('RETIRED_KEY_ID = "9656DC342415CDB2"', source)
        self.assertIn('CURRENT_STATUSES = {"G"}', source)


if __name__ == "__main__":
    unittest.main()
