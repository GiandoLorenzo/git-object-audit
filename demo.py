#!/usr/bin/env python3
"""Run the five-case demonstration in a disposable local repository."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from git_secret_scanner import scan


def token(number):
    """Build a predictable, synthetic marker for the lab and unit tests."""
    return "ghp_" + f"LABONLY{number:02d}" + "a" * 27


class GitLab:
    """Isolate Git configuration and write only inside a dedicated lab folder."""

    def __init__(self, temporary_directory, executable):
        self.root = Path(temporary_directory).resolve()
        self.executable = executable
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", LC_ALL="C",
                        GIT_AUTHOR_DATE="2026-01-15T12:00:00+00:00",
                        GIT_COMMITTER_DATE="2026-01-15T12:00:00+00:00")

    def git(self, repo, *arguments, content=None, env=None):
        if repo.resolve().parent != self.root:
            raise ValueError("Refusing to run lab commands outside the temporary directory.")
        result = subprocess.run([self.executable, "-C", str(repo), *arguments], input=content,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**self.env, **(env or {})}, check=False)
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf-8", "replace").strip())
        return result.stdout

    def oid(self, repo, revision):
        return self.git(repo, "rev-parse", revision).decode().strip()

    def repository(self, name="repository with spaces", object_format="sha1", bare=False):
        repo = (self.root / name).resolve()
        if repo.parent != self.root:
            raise ValueError("Lab directories must be new children of the temporary directory.")
        repo.mkdir()
        self.git(repo, "init", "--template=", "-b", "main", "--object-format=" + object_format,
                 *(["--bare"] if bare else []))
        for key, value in (("user.name", "Lab Author"), ("user.email", "lab@example.invalid"),
                           ("commit.gpgsign", "false"), ("tag.gpgsign", "false"),
                           ("core.autocrlf", "false"), ("gc.auto", "0"),
                           ("maintenance.auto", "false"), ("core.hooksPath", "no-hooks")):
            self.git(repo, "config", key, value)
        return repo

    def baseline(self, repo):
        (repo / "README.md").write_bytes(b"Lab baseline\n")
        self.git(repo, "add", "--", "README.md")
        self.git(repo, "commit", "-m", "Clean baseline")

    def make_case(self, repo, name, number):
        directory = repo / "cases" / name
        directory.mkdir(parents=True)
        values = {"aws_access_key_id": f"AKIA{number:016d}",
                  "aws_secret_access_key": "A" * 38 + f"{number:02d}",
                  "github_token": token(number)}
        content = ("AWS_ACCESS_KEY_ID=" + values["aws_access_key_id"] + "\n"
                   "AWS_SECRET_ACCESS_KEY=" + values["aws_secret_access_key"] + "\n"
                   "GITHUB_TOKEN=" + values["github_token"] + "\n")
        (directory / "credentials.env").write_bytes(content.encode("ascii"))
        payload = b"unit-test-envelope-only:" + str(number).encode("ascii")
        pem = (b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(payload)
               + b"\n-----END PRIVATE KEY-----\n")
        (directory / "private-key.pem").write_bytes(pem)
        fingerprints = {kind: hashlib.sha256(value.encode("ascii")).hexdigest()
                        for kind, value in values.items()}
        return {"fingerprints": fingerprints, "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "path": "cases/" + name}

    def capture(self, repo, case, revision="HEAD"):
        case["source"] = self.oid(repo, revision)
        case["credentials_blob"] = self.oid(repo, revision + ":" + case["path"] + "/credentials.env")
        case["key_blob"] = self.oid(repo, revision + ":" + case["path"] + "/private-key.pem")
        return case

    def commit_case(self, repo, name, number):
        case = self.make_case(repo, name, number)
        self.git(repo, "add", "--", case["path"])
        self.git(repo, "commit", "-m", "Add " + name)
        return self.capture(repo, case)

    def five_cases(self):
        """Create a new local history with one independent set of markers per case."""
        repo = self.repository()
        self.baseline(repo)
        deleted = self.commit_case(repo, "01-delete", 1)
        self.git(repo, "rm", "-r", "--", deleted["path"])
        self.git(repo, "commit", "-m", "Delete files")

        amended = self.commit_case(repo, "02-amend", 2)
        self.git(repo, "rm", "-r", "--", amended["path"])
        self.git(repo, "commit", "--amend", "--allow-empty", "-m", "Clean replacement")

        self.git(repo, "switch", "-c", "lab-rebase")
        rebased = self.commit_case(repo, "03-rebase", 3)
        (repo / "notes.txt").write_bytes(b"Independent work\n")
        self.git(repo, "add", "--", "notes.txt")
        self.git(repo, "commit", "-m", "Independent work")
        old_successor = self.oid(repo, "HEAD")
        self.git(repo, "rebase", "--onto", "main", rebased["source"], "lab-rebase")
        clean_successor = self.oid(repo, "HEAD")
        self.git(repo, "switch", "main")

        self.git(repo, "switch", "-c", "lab-deleted")
        branch = self.commit_case(repo, "04-branch", 4)
        self.git(repo, "switch", "main")
        self.git(repo, "branch", "-D", "lab-deleted")

        stash = self.make_case(repo, "05-stash", 5)
        self.git(repo, "add", "--", stash["path"])
        self.git(repo, "stash", "push", "-m", "Lab stash")
        self.capture(repo, stash, "refs/stash")
        index_commit = self.oid(repo, "refs/stash^2")
        self.git(repo, "stash", "drop")
        rebased.update(old_successor=old_successor, clean_successor=clean_successor)
        stash["index_commit"] = index_commit
        return repo, (deleted, amended, rebased, branch, stash)


def demo_report(executable):
    """Return a portable report without disclosing any machine-specific paths."""
    with tempfile.TemporaryDirectory(prefix="git-object-audit-") as directory:
        lab = GitLab(directory, executable)
        repo, _ = lab.five_cases()
        report = scan(repo, executable)
        report["repository"].update(path="demo", git_dir="demo/.git")
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print the full synthetic JSON report")
    args = parser.parse_args()
    executable = os.environ.get("SCANNER_TEST_GIT") or shutil.which("git")
    if not executable:
        parser.error("Git is required on PATH or in SCANNER_TEST_GIT.")
    report = demo_report(executable)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        findings = report["findings"]
        print("Git Object Audit  /  synthetic demo")
        print()
        print(f"{'Case':<12}  {'Findings':>8}  {'Snapshots':>9}  Reachability")
        for case in ("01-delete", "02-amend", "03-rebase", "04-branch", "05-stash"):
            matches, snapshots, labels = set(), set(), set()
            for item in findings:
                for location in item["locations"]:
                    for record in location.get("commit_occurrences", []):
                        if record["path"].startswith(f"cases/{case}/"):
                            matches.add(item["id"])
                            snapshots.add(record["commit_oid"])
                            labels.add(record["reachability"])
            print(f"{case:<12}  {len(matches):>8}  {len(snapshots):>9}  {', '.join(sorted(labels))}")
        print()
        print(f"{len(findings)} unique findings. Temporary repository removed.")
    return 0 if len(report["findings"]) == 20 else 1


if __name__ == "__main__":
    raise SystemExit(main())
