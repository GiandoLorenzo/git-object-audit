"""Behavioural tests using temporary repositories and synthetic data only."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from git_secret_scanner import detect, scan
from demo import GitLab, token


GIT = os.environ.get("SCANNER_TEST_GIT") or shutil.which("git")
SCRIPT = Path(__file__).resolve().parents[1] / "git_secret_scanner.py"


@unittest.skipUnless(GIT, "Git is required; set SCANNER_TEST_GIT to its executable")
class ScannerTests(unittest.TestCase):
    def setUp(self):
        # TemporaryDirectory owns this newly created directory and cleans up only it.
        self.temporary = tempfile.TemporaryDirectory(prefix="git-secret-scanner-tests-")
        self.root = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)
        self.lab = GitLab(self.root, GIT)

    def test_five_cases_and_metadata(self):
        repo, cases = self.lab.five_cases()
        deleted, _, rebased, _, stash = cases
        old_successor = rebased["old_successor"]
        clean_successor = rebased["clean_successor"]
        index_commit = stash["index_commit"]
        state_commands = [("status", "--porcelain"), ("show-ref",),
                          ("reflog", "show", "--all"),
                          ("cat-file", "--batch-all-objects", "--batch-check")]
        before = [self.lab.git(repo, *command) for command in state_commands]
        report = scan(repo, GIT)
        self.assertEqual(before, [self.lab.git(repo, *command) for command in state_commands])
        self.assertEqual(report["summary"]["unique_findings"], 20)
        self.assertEqual(report["summary"]["findings_by_type"], {
            "aws_access_key_id": 5, "aws_secret_access_key": 5,
            "github_token": 5, "private_key": 5})

        for case in cases:
            for kind, fingerprint in case["fingerprints"].items():
                finding = next(item for item in report["findings"]
                               if item["type"] == kind and item["fingerprint_sha256"] == fingerprint)
                location = next(item for item in finding["locations"]
                                if item["object_oid"] == case["credentials_blob"])
                occurrence = next(item for item in location["commit_occurrences"]
                                  if item["commit_oid"] == case["source"])
                self.assertEqual(occurrence["path"], case["path"] + "/credentials.env")
                self.assertEqual(occurrence["author"]["name"], "Lab Author")
                recorded_date = self.lab.git(repo, "show", "-s", "--format=%aI", case["source"]).decode().strip()
                # Git versions differ in how they spell a zero UTC offset.
                self.assertEqual(occurrence["author"]["date"], recorded_date.replace("Z", "+00:00"))
                expected_reachability = ("current_refs_or_HEAD" if case is deleted else
                    "not_reachable_from_refs_or_reflogs" if case is stash else "reflog_only")
                self.assertEqual(occurrence["reachability"], expected_reachability)
                if case is rebased:
                    ids = {item["commit_oid"] for item in location["commit_occurrences"]}
                    self.assertIn(old_successor, ids)
                    self.assertNotIn(clean_successor, ids)
                if case is stash:
                    contexts = {label for item in location["commit_occurrences"] for label in item["context"]}
                    self.assertIn("stash_worktree_candidate", contexts)
                    self.assertIn("stash_index_candidate", contexts)
                    self.assertIn(index_commit, {item["commit_oid"] for item in location["commit_occurrences"]})
            key_finding = next(item for item in report["findings"]
                               if item["type"] == "private_key"
                               and item["details"]["payload_sha256"] == case["payload_sha256"])
            self.assertEqual(key_finding["locations"][0]["object_oid"], case["key_blob"])

    def test_deduplication_preserves_paths_blobs_and_authors(self):
        repo = self.lab.repository()
        value = token(10)
        for name in ("first.env", "second.env"):
            (repo / name).write_text(value, encoding="ascii")
        self.lab.git(repo, "add", "--", "first.env", "second.env")
        self.lab.git(repo, "commit", "-m", "First occurrence", env={"GIT_AUTHOR_NAME": "Alice"})
        first = self.lab.oid(repo, "HEAD")
        (repo / "third.env").write_text("Another context: " + value, encoding="ascii")
        self.lab.git(repo, "add", "--", "third.env")
        self.lab.git(repo, "commit", "-m", "New context", env={"GIT_AUTHOR_NAME": "Bob"})
        second = self.lab.oid(repo, "HEAD")
        report = scan(repo, GIT)
        self.assertEqual(report["summary"]["unique_findings"], 1)
        finding = report["findings"][0]
        self.assertNotIn("value", finding)
        self.assertNotIn("preview", finding)
        self.assertNotIn(value, json.dumps(report))
        self.assertEqual(len(finding["locations"]), 2)
        occurrences = [item for location in finding["locations"] for item in location["commit_occurrences"]]
        self.assertEqual(len(occurrences), 5)
        self.assertEqual({item["path"] for item in occurrences}, {"first.env", "second.env", "third.env"})
        self.assertEqual({(item["commit_oid"], item["author"]["name"]) for item in occurrences},
                         {(first, "Alice"), (second, "Bob")})

    def test_empty_repository_and_staged_only_secret(self):
        repo = self.lab.repository()
        self.assertEqual(scan(repo, GIT)["summary"]["unique_findings"], 0)
        (repo / "staged.env").write_text(token(11), encoding="ascii")
        self.lab.git(repo, "add", "--", "staged.env")
        location = scan(repo, GIT)["findings"][0]["locations"][0]
        self.assertEqual(location["commit_occurrences"], [])
        self.assertEqual(location["index_paths"][0]["path"], "staged.env")
        nested = repo / "nested"
        nested.mkdir()
        nested_report = scan(nested, GIT)
        self.assertEqual(Path(nested_report["repository"]["path"]), repo.resolve())
        nested_location = nested_report["findings"][0]["locations"][0]
        self.assertEqual(nested_location["index_paths"][0]["path"], "staged.env")

    def test_orphan_blob_and_tree_only_path_bytes(self):
        repo = self.lab.repository(bare=True)
        orphan = self.lab.git(repo, "hash-object", "-w", "--stdin", content=token(12).encode()).decode().strip()
        location = scan(repo, GIT)["findings"][0]["locations"][0]
        self.assertEqual(location["object_oid"], orphan)
        self.assertEqual(location["commit_occurrences"], [])
        self.assertEqual(location["tree_entries"], [])
        name = b"nonutf8-\xff-tab\t-newline\n.env"
        entry = b"100644 blob " + orphan.encode() + b"\t" + name + b"\0"
        tree = self.lab.git(repo, "mktree", "-z", content=entry).decode().strip()
        location = scan(repo, GIT)["findings"][0]["locations"][0]
        evidence = location["tree_entries"][0]
        self.assertEqual(evidence["tree_oid"], tree)
        self.assertEqual(base64.b64decode(evidence["relative_entry"]["path_bytes_base64"]), name)
        self.assertEqual(evidence["path_scope"], "relative_to_this_tree_only")

    def test_committed_path_with_tabs_newlines_and_nonutf8_bytes(self):
        repo = self.lab.repository(bare=True)
        blob = self.lab.git(repo, "hash-object", "-w", "--stdin", content=token(13).encode()).decode().strip()
        name = b"odd\tname\n\xff.env"
        tree = self.lab.git(repo, "mktree", "-z", content=b"100644 blob " + blob.encode() + b"\t" + name + b"\0").decode().strip()
        commit = self.lab.git(repo, "commit-tree", tree, content=b"Unusual path\n").decode().strip()
        self.lab.git(repo, "update-ref", "refs/heads/main", commit)
        report = scan(repo, GIT)
        occurrence = report["findings"][0]["locations"][0]["commit_occurrences"][0]
        self.assertEqual(base64.b64decode(occurrence["path_bytes_base64"]), name)
        json.dumps(report).encode("utf-8")

    def test_packed_objects_and_both_object_hash_formats(self):
        for object_format in ("sha1", "sha256"):
            with self.subTest(object_format=object_format):
                repo = self.lab.repository(name=object_format, object_format=object_format)
                self.lab.baseline(repo)
                (repo / "packed.env").write_text(token(14), encoding="ascii")
                self.lab.git(repo, "add", "--", "packed.env")
                self.lab.git(repo, "commit", "-m", "Pack this credential")
                self.lab.git(repo, "repack", "-a", "-d")
                self.assertTrue(list((repo / ".git" / "objects" / "pack").glob("*.pack")))
                report = scan(repo, GIT)
                self.assertEqual(report["repository"]["object_format"], object_format)
                self.assertEqual(report["summary"]["unique_findings"], 1)
                oid = report["findings"][0]["locations"][0]["object_oid"]
                self.assertEqual(len(oid), 40 if object_format == "sha1" else 64)

    def test_commit_and_annotated_tag_messages(self):
        repo = self.lab.repository()
        self.lab.baseline(repo)
        self.lab.git(repo, "commit", "--allow-empty", "-m", "Leaked in message: " + token(15))
        self.lab.git(repo, "tag", "-a", "lab-tag", "-m", "Leaked in tag: " + token(16))
        report = scan(repo, GIT)
        self.assertEqual(report["summary"]["unique_findings"], 2)
        locations = {item["content_kind"]: item for finding in report["findings"] for item in finding["locations"]}
        self.assertEqual(locations["commit_message"]["commit"]["author"]["name"], "Lab Author")
        self.assertEqual(locations["tag_message"]["tag"]["tagger"]["name"], "Lab Author")

    def test_cli_json_and_invalid_repository(self):
        repo = self.lab.repository()
        self.lab.baseline(repo)
        output = self.root / "report.json"
        command = [sys.executable, str(SCRIPT), str(repo), "--git", GIT, "--output", str(output)]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(json.loads(output.read_text(encoding="utf-8"))["scan_completed"])
        # A previous report or user file must never be replaced.
        output.write_bytes(b"already here")
        result = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["scan_completed"])
        self.assertEqual(output.read_bytes(), b"already here")
        command = [sys.executable, str(SCRIPT), str(self.root / "absent"), "--git", GIT]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["scan_completed"])


    def test_untracked_files_and_unstaged_edits_are_out_of_scope(self):
        repo = self.lab.repository()
        self.lab.baseline(repo)
        (repo / "README.md").write_bytes(token(21).encode("ascii"))
        (repo / "other.env").write_bytes(token(22).encode("ascii"))
        result = scan(repo, GIT)
        self.assertEqual(result["summary"]["unique_findings"], 0)

    def test_no_values_or_previews_in_synthetic_report(self):
        repo = self.lab.repository()
        self.lab.commit_case(repo, "06-synthetic", 6)
        report = scan(repo, GIT)
        self.assertFalse(report["scope"]["values_included"])
        self.assertEqual(len(report["findings"]), 4)
        rendered = json.dumps(report)
        for marker in (token(6), "A" * 38 + "06", "AKIA" + "0" * 15 + "6",
                       "-----BEGIN PRIVATE KEY-----", "unit-test-envelope-only"):
            self.assertNotIn(marker, rendered)
        for item in report["findings"]:
            self.assertNotIn("value", item)
            self.assertNotIn("preview", item)


class DetectorTests(unittest.TestCase):
    def test_wrapped_pem_payload_is_grouped_without_exporting_it(self):
        lines = [b"QUJDREVG", b"QUJD\nREVG"]
        data = b"\n".join(b"-----BEGIN PRIVATE KEY-----\n" + body +
                          b"\n-----END PRIVATE KEY-----" for body in lines)
        records = list(detect(data))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0][3], records[1][3])
        self.assertEqual(records[0][3], hashlib.sha256(b"PRIVATE KEY\0ABCDEF").hexdigest())
        self.assertNotEqual(records[0][1], records[1][1])
        self.assertNotIn("QUJD", str(records))

    def test_boundaries_context_and_invalid_private_key_envelope(self):
        invalid = (b"ghp_" + b"a" * 37 + b"\n" + b"ZAKIA" + b"0" * 16
                   + b"\n" + b"A" * 40 + b"\n-----BEGIN PRIVATE KEY-----\n!invalid!\n-----END PRIVATE KEY-----")
        self.assertEqual(list(detect(invalid)), [])

    def test_binary_content_and_fine_grained_candidate(self):
        fine_grained = b"github_pat_" + b"a" * 30
        data = b"\x00\xff" + fine_grained + b"\x00\nAWS_SECRET_ACCESS_KEY='" + b"B" * 40 + b"'\n"
        matches = list(detect(data))
        self.assertEqual({match[0] for match in matches}, {"github_token", "aws_secret_access_key"})


if __name__ == "__main__":
    unittest.main()
