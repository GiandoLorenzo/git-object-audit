#!/usr/bin/env python3
"""Audit a trusted local Git repository for signs of accidental credential exposure.

Reports contain fingerprints and Git metadata. Keep reports private.
No credential values or previews are exported as findings.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


class ScanError(Exception):
    """An inspection failed; do not present the scan as complete."""


class Git:
    """Run Git with argument lists, binary output, and no lazy network fetch."""

    def __init__(self, repository, executable="git"):
        self.repository = Path(repository).expanduser().resolve()
        self.executable = executable
        self.env = os.environ.copy()
        # Do not let an inherited Git directory/index redirect this scan.
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
                     "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
            self.env.pop(name, None)
        self.env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
                        GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
        if not self.repository.is_dir():
            raise ScanError("The repository path must be an existing directory.")

    def command(self, *arguments):
        return [self.executable, "--no-pager", "-c", "core.fsmonitor=false",
                "-C", str(self.repository), *arguments]

    def run(self, *arguments, allowed_statuses=(0,)):
        result = subprocess.run(self.command(*arguments), env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False)
        if result.returncode not in allowed_statuses:
            raise ScanError(f"Git {arguments[0]} failed with status {result.returncode}.")
        return result.stdout

    @contextmanager
    def object_reader(self):
        """One batch process; read each object's exact byte length, not lines."""
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(self.command("cat-file", "--batch"),
                                       env=self.env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=errors)

            def read_object(oid):
                process.stdin.write(oid.encode("ascii") + b"\n")
                process.stdin.flush()
                header = process.stdout.readline().rstrip(b"\n").split()
                if len(header) != 3 or header[0].decode("ascii") != oid:
                    raise ScanError(f"Cannot read object {oid}.")
                size = int(header[2])
                content = process.stdout.read(size)
                separator = process.stdout.read(1)
                if len(content) != size or separator != b"\n":
                    raise ScanError(f"Truncated batch response for {oid}.")
                return content

            try:
                yield read_object
                process.stdin.close()
                if process.wait() != 0:
                    raise ScanError("Git object reader failed.")
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
                process.stdin.close()
                process.stdout.close()


@dataclass
class Commit:
    tree: str
    parents: list[str]
    author: dict | None
    committer: dict | None
    stash_message: bool


def text(data, encoding="utf-8"):
    try:
        return data.decode(encoding, "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def headers_and_message(data):
    """Continuation lines (for example signatures) are not new headers."""
    header, separator, message = data.partition(b"\n\n")
    fields = defaultdict(list)
    for line in header.split(b"\n"):
        if line and not line.startswith(b" ") and b" " in line:
            key, value = line.split(b" ", 1)
            fields[key].append(value)
    return fields, message if separator else b""


def identity(raw, encoding="utf-8"):
    match = re.fullmatch(rb"(.*) <([^<>]*)> (-?\d+) ([+-]\d{4})", raw)
    if not match:
        return None
    name, email, seconds, offset = match.groups()
    timestamp = int(seconds)
    offset_text = offset.decode("ascii")
    minutes = int(offset_text[1:3]) * 60 + int(offset_text[3:])
    minutes *= -1 if offset_text.startswith("-") else 1
    try:
        date = datetime.fromtimestamp(timestamp, timezone(timedelta(minutes=minutes)))
        date = date.isoformat()
    except (ValueError, OverflowError, OSError):
        date = None
    return {"name": text(name, encoding), "email": text(email, encoding),
            "date": date, "unix_timestamp": timestamp, "timezone": offset_text}


def parse_commit(data):
    fields, message = headers_and_message(data)
    if not fields[b"tree"]:
        raise ScanError("A stored commit has no root tree.")
    encoding = text(fields.get(b"encoding", [b"utf-8"])[0], "ascii")
    author = identity(fields.get(b"author", [b""])[0], encoding)
    committer = identity(fields.get(b"committer", [b""])[0], encoding)
    commit = Commit(text(fields[b"tree"][0], "ascii"),
                    [text(parent, "ascii") for parent in fields[b"parent"]],
                    author, committer, message.startswith((b"WIP on ", b"On ")))
    return commit, message


def path_record(path):
    # Preserve exact filename bytes even if the display text is not valid UTF-8.
    return {"path": text(path),
            "path_bytes_base64": base64.b64encode(path).decode("ascii")}


def tree_entries(data, oid_bytes):
    """Raw tree records: mode SPACE name NUL binary-object-id."""
    position = 0
    while position < len(data):
        end = data.find(b"\0", position)
        if end < 0 or end + 1 + oid_bytes > len(data):
            raise ScanError("Malformed stored tree.")
        mode, name = data[position:end].split(b" ", 1)
        oid = data[end + 1:end + 1 + oid_bytes].hex()
        yield text(mode, "ascii"), name, oid
        position = end + 1 + oid_bytes


AWS_ID = re.compile(rb"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])")
AWS_SECRET = re.compile(
    rb"(?i)(?<![A-Za-z0-9_])aws_secret_access_key[\"']?\s*[:=]\s*[\"']?"
    rb"(?P<value>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")
GITHUB = re.compile(
    rb"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{36}|"
    rb"github_pat_[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])")
PRIVATE_KEY = re.compile(
    rb"-----BEGIN (?P<label>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    rb"[ \t]*\r?\n(?P<body>.*?)-----END (?P=label)-----", re.DOTALL)


def detect(data):
    """Yield type, byte offsets, a fingerprint and recognition details."""
    for kind, pattern in (("aws_access_key_id", AWS_ID),
                          ("aws_secret_access_key", AWS_SECRET),
                          ("github_token", GITHUB)):
        for match in pattern.finditer(data):
            group = "value" if kind == "aws_secret_access_key" else 0
            digest = hashlib.sha256(match.group(group)).hexdigest()
            yield kind, match.start(group), match.end(group), digest, {
                "validation": "pattern_only_not_provider_validated"}
    for match in PRIVATE_KEY.finditer(data):
        # Support legacy PEM metadata headers without treating them as Base64.
        lines = [line.strip() for line in match.group("body").splitlines()]
        body = b"".join(line for line in lines if line and b":" not in line)
        try:
            payload = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not payload:
            continue
        label = match.group("label")
        digest = hashlib.sha256(label + b"\0" + payload).hexdigest()
        yield "private_key", match.start(), match.end(), digest, {
            "validation": "base64_envelope_only_not_cryptographically_validated",
            "format": text(label, "ascii"),
            "payload_sha256": hashlib.sha256(payload).hexdigest()}


def reachability(oid, current, with_reflogs):
    if oid in current:
        return "current_refs_or_HEAD"
    if oid in with_reflogs:
        return "reflog_only"
    return "not_reachable_from_refs_or_reflogs"


def stash_contexts(commits):
    """A structural/message heuristic, explicitly labelled as a candidate."""
    contexts = defaultdict(set)
    for oid, commit in commits.items():
        if not commit.stash_message or len(commit.parents) not in (2, 3):
            continue
        base, index = commit.parents[:2]
        if index not in commits or commits[index].parents != [base]:
            continue
        contexts[oid].add("stash_worktree_candidate")
        contexts[index].add("stash_index_candidate")
        if len(commit.parents) == 3 and commit.parents[2] in commits:
            contexts[commit.parents[2]].add("stash_untracked_candidate")
    return contexts


def scan(repository, git_executable="git"):
    """Inspect stored objects. Match values stay out of the report."""
    git = Git(repository, git_executable)
    git_dir = text(git.run("rev-parse", "--absolute-git-dir")).strip()
    object_format = text(git.run("rev-parse", "--show-object-format")).strip()
    if object_format not in ("sha1", "sha256"):
        raise ScanError(f"Unsupported object format: {object_format}")
    oid_bytes = 20 if object_format == "sha1" else 32
    bare = git.run("rev-parse", "--is-bare-repository").strip() == b"true"
    if not bare:
        # Index paths must be repository-relative even if the input is a subdirectory.
        root = text(git.run("rev-parse", "--show-toplevel")).rstrip("\r\n")
        git.repository = Path(root).resolve()
    inventory = []
    for line in git.run("cat-file", "--batch-all-objects",
                        "--batch-check=%(objectname) %(objecttype) %(objectsize)").splitlines():
        oid, kind, size = line.split()
        inventory.append((oid.decode("ascii"), kind.decode("ascii"), int(size)))
    # An unborn repository has no HEAD commit; other traversal failures are errors.
    head = git.run("rev-parse", "--verify", "--quiet", "HEAD", allowed_statuses=(0, 1)).strip()
    head_arguments = [head.decode("ascii")] if head else []
    current = set(git.run("rev-list", "--all", *head_arguments).decode("ascii").split())
    with_reflogs = set(git.run("rev-list", "--all", "--reflog").decode("ascii").split())
    findings = {}
    commits = {}
    blob_locations = defaultdict(list)
    direct_locations = []

    def collect(oid, kind, content, tag=None):
        for secret_type, start, end, digest, details in detect(content):
            key = (secret_type, digest)
            if key not in findings:
                findings[key] = {
                    "id": secret_type + ":" + digest,
                    "type": secret_type,
                    "fingerprint_sha256": digest,
                    "details": details,
                    "locations": [],
                }
            location = {"object_oid": oid, "content_kind": kind,
                        "byte_start": start, "byte_end_exclusive": end,
                        "line_start": content.count(b"\n", 0, start) + 1,
                        "line_end": content.count(b"\n", 0, end - 1) + 1}
            if kind == "blob":
                blob_locations[oid].append(location)
            else:
                if tag is not None:
                    location["tag"] = tag
                direct_locations.append(location)
            findings[key]["locations"].append(location)

    with git.object_reader() as read_object:
        for oid, kind, size in inventory:
            if kind not in ("blob", "commit", "tag"):
                continue
            data = read_object(oid)
            if len(data) != size:
                raise ScanError(f"Object {oid} changed during the scan.")
            if kind == "blob":
                collect(oid, "blob", data)
            elif kind == "commit":
                commit, message = parse_commit(data)
                commits[oid] = commit
                collect(oid, "commit_message", message)
            else:
                fields, message = headers_and_message(data)
                tag = {"name": text(fields.get(b"tag", [b""])[0]),
                       "target_oid": text(fields.get(b"object", [b""])[0], "ascii"),
                       "tagger": identity(fields.get(b"tagger", [b""])[0])}
                collect(oid, "tag_message", message, tag)

        contexts = stash_contexts(commits)

        def commit_record(oid):
            commit = commits[oid]
            return {"commit_oid": oid, "author": commit.author,
                    "committer": commit.committer,
                    "context": sorted(contexts.get(oid, {"commit_snapshot"})),
                    "reachability": reachability(oid, current, with_reflogs)}

        # A cached tree walk can serve several commits, including stash W/I.
        tree_cache = {}
        occurrences = defaultdict(list)
        if blob_locations:
            for oid, commit in sorted(commits.items()):
                if commit.tree not in tree_cache:
                    matches = []
                    listing = git.run("ls-tree", "-r", "-z", "--full-tree", commit.tree)
                    for entry in listing.split(b"\0"):
                        if not entry:
                            continue
                        header, path = entry.split(b"\t", 1)
                        mode, kind, blob_oid = header.split()
                        blob_oid = blob_oid.decode("ascii")
                        if kind == b"blob" and blob_oid in blob_locations:
                            matches.append((blob_oid, path_record(path)))
                    tree_cache[commit.tree] = matches
                for blob_oid, path in tree_cache[commit.tree]:
                    occurrences[blob_oid].append({**commit_record(oid), **path})

        index_paths = defaultdict(list)
        if not bare and blob_locations:
            for entry in git.run("ls-files", "--stage", "-z").split(b"\0"):
                if entry:
                    header, path = entry.split(b"\t", 1)
                    mode, oid, stage = header.split()
                    oid = oid.decode("ascii")
                    if oid in blob_locations:
                        index_paths[oid].append({**path_record(path), "stage": int(stage)})

        # Without a commit/index path, retain direct surviving tree-entry evidence.
        unknown_paths = set(blob_locations) - set(occurrences) - set(index_paths)
        tree_evidence = defaultdict(list)
        if unknown_paths:
            for oid, kind, size in inventory:
                if kind == "tree":
                    for mode, name, child in tree_entries(read_object(oid), oid_bytes):
                        if child in unknown_paths:
                            tree_evidence[child].append({"tree_oid": oid,
                                "relative_entry": path_record(name),
                                "path_scope": "relative_to_this_tree_only"})

    for oid, locations in blob_locations.items():
        for location in locations:
            location.update(commit_occurrences=occurrences[oid],
                            index_paths=index_paths[oid], tree_entries=tree_evidence[oid])
    for location in direct_locations:
        if location["content_kind"] == "commit_message":
            location["commit"] = commit_record(location["object_oid"])

    ordered = [findings[key] for key in sorted(findings)]
    for finding in ordered:
        finding["locations"].sort(key=lambda item: (item["object_oid"], item["byte_start"]))
    counts = Counter(item["type"] for item in ordered)
    return {"schema_version": 1, "scan_completed": True,
            "repository": {"path": str(git.repository), "git_dir": git_dir,
                           "object_format": object_format, "bare": bare},
            "scope": {"object_inventory": "all_stored_objects_including_configured_alternates",
                      "content": ["blobs", "commit_messages", "annotated_tag_messages"],
                      "index_paths": not bare, "working_tree_files": False,
                      "provider_validation": False, "values_included": False},
            "summary": {"objects_enumerated": len(inventory),
                        "objects_by_type": dict(sorted(Counter(kind for _, kind, _ in inventory).items())),
                        "unique_findings": len(ordered), "findings_by_type": dict(sorted(counts.items())),
                        "content_locations": sum(len(item["locations"]) for item in ordered)},
            "findings": ordered}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="Local worktree or bare repository directory")
    parser.add_argument("--output", type=Path, help="Write JSON to a new file (refuse to overwrite)")
    parser.add_argument("--git", default="git", help="Git executable name or full path")
    args = parser.parse_args(argv)
    try:
        report = scan(args.repository, args.git)
        rendered = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        if args.output:
            # Fail on existing paths, including symlinks. Use private Unix permissions.
            with open(args.output, "x", encoding="utf-8", newline="\n",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (ScanError, OSError, ValueError) as error:
        sys.stdout.write(json.dumps({"error": str(error), "scan_completed": False}) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
