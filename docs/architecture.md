# How Git Object Audit works

[Source](../git_secret_scanner.py) · [Example report](../examples/demo-report.json) · [Five case studies](case-studies.md) · [Offline code map in Italian](it/scanner-map.html)

A finding answers three separate questions. **What matched?** A recogniser produces a type and a fingerprint. **Where did it match?** A location records an object ID and a byte range. **What ties the content to a particular snapshot?** Tree entries, index records and commit metadata supply evidence when available.

## 1. Start with the report

Run `python demo.py --json` for a new synthetic report. To inspect the checked-in sample in PowerShell, start in the project root.

```powershell
$Report = Get-Content -LiteralPath '.\examples\demo-report.json' -Raw | ConvertFrom-Json
$Report.summary
$Report.findings | Group-Object type | Select-Object Name, Count
```

The sample contains 41 stored objects, comprising 12 blobs, 18 trees and 11 commits. Only 10 blobs contain markers. Five configuration blobs each contain three markers, and five PEM blobs each contain one. That gives **20 matched byte ranges**. Each has a different fingerprint within its type, so the sample also has 20 distinct findings. The two counts can differ in another repository.

## 2. Entry points

The command-line interface takes a local directory. It supports both working repositories and bare repositories. The Python entry point for callers is `scan(repository, git_executable="git")`. It returns a dictionary. The `main` function handles arguments, JSON output and exit statuses.

To call the scanner from PowerShell with a path containing spaces, assign each variable explicitly. Use a private report directory outside the repository. This example prompts for the paths and refuses to replace an existing report.

```powershell
$Scanner = (Resolve-Path -LiteralPath '.\git_secret_scanner.py').Path
$Repository = Read-Host 'Path to your trusted local repository'
$ReportPath = Read-Host 'Full path to a new private JSON file'
python $Scanner $Repository --output $ReportPath
if ($LASTEXITCODE -ne 0) { throw 'Scan failed. Do not rely on an earlier report.' }
$Report = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
$Report.summary
```

## 3. Execution flow

```text
main
 └─ scan
     ├─ Git.run                   repository information, inventory, reference sets
     ├─ Git.object_reader         one persistent process
     │   ├─ read_object          binary content
     │   ├─ parse_commit         metadata and message
     │   └─ collect → detect     positions and fingerprints
     ├─ stash_contexts           candidate snapshot roles
     ├─ commit_record            metadata and reachability
     ├─ path_record              historical and index paths
     └─ tree_entries             fallback for isolated entries
```

The ordering matters. The tool has to know which blobs matched before it can retain only the relevant paths. A single object can be part of many snapshots.

## 4. Git subprocesses

`Git.__init__` resolves the repository path. The child environment drops inherited Git directory, worktree, index and object-store overrides. It disables optional locks, replacement objects, lazy fetching, transport protocols and interactive prompts. `Git.command` builds an argument list. The executable runs without a shell, with the file system monitor disabled.

`Git.run` captures binary output and checks exit status. Failure includes the subcommand and status without repeating raw Git diagnostics. The directory given on the command line can be a subdirectory. For a worktree the tool resolves the top-level directory to keep index paths relative to the repository root.

The scanner relies on the local Git installation, configuration and available objects. Use trusted repositories only. Configured alternate object stores are included in scope. See [Safe handling](../SECURITY.md).

## 5. Inventory and reachability

Git's [batch object inventory](https://git-scm.com/docs/git-cat-file) supplies each available object's ID, type and content size. Git handles loose storage, packfiles and delta reconstruction. The scanner receives complete logical objects, so the same detector handles both storage layouts.

The scanner uses two additional commit walks to classify results. The first uses current references and a resolvable HEAD. The second includes retained reflogs. A new repository can have an unborn HEAD. The scanner still checks its object inventory and index.

| Label | Evidence |
| --- | --- |
| `current_refs_or_HEAD` | The first walk reached this commit. |
| `reflog_only` | Only the second walk reached it. |
| `not_reachable_from_refs_or_reflogs` | Neither walk reached it at scan time. |

A label describes a commit relative to these particular roots. An index entry, a saved object ID or a pseudoref could supply other evidence. The two walks do not limit the inventory.

## 6. Reading the right number of bytes

`Git.object_reader` is a context manager around one `git cat-file --batch` process. For each requested ID, its nested `read_object` checks the header, reads exactly the declared number of bytes and consumes the final separator. The caller also checks that the content size agrees with the inventory.

```text
header        <object-id> <type> <size> LF
content       exactly <size> bytes
separator     LF
```

A blob can contain line breaks, NUL bytes or invalid text. Reading one line of the content would truncate many objects. A temporary file captures diagnostics so a full error pipe cannot block the reader. The context manager closes the process even if inspection fails.

## 7. Recognising a candidate

`detect` examines bytes. Each yielded record contains the type, start and end offsets, SHA-256 fingerprint and recognition details. The report carries no match value or partial preview.

| Type | Recognition rule and limitations |
| --- | --- |
| `aws_access_key_id` | A supported access-key ID prefix, length, alphabet and boundaries. IDs can be public identifiers. |
| `aws_secret_access_key` | A labelled assignment with a candidate value. An unlabelled string or different field name may be missed. |
| `github_token` | A classic personal token pattern and a broader fine-grained token heuristic. New formats can fall outside these rules. |
| `private_key` | Matching PEM delimiters and a non-empty decodable Base64 payload. Cryptographic structure and key usability remain unknown. |

The scanner never calls a provider. Candidate counts can include false positives. A pair of AWS-like strings in one file does not establish a valid association between the strings.

## 8. Commits, tags and identities

`headers_and_message` splits a raw commit or annotated tag at its first blank line. It preserves repeated headers, including multiple parents, and skips continuation lines inside headers. Later blank lines remain in the message body.

`parse_commit` stores the root tree, parents, author, committer and a possible stash-message hint in a `Commit` dataclass. The commit ID is the external dictionary key. The message body is scanned separately.

`identity` reads the recorded name, email, Unix timestamp and timezone offset. It also supplies an ISO 8601 date when representable. Unrecognisable identities and out-of-range dates can be `null`. An annotated tag has a tagger. It need not have the same authorship as its target.

A containing commit can inherit a file unchanged. Its author and date alone cannot establish the first disclosure, credential creator, issuer or current owner.

## 9. From blob to historical path

```text
commit  ──►  root tree  ──►  cases/  ──►  03-rebase/  ──►  credentials.env
   │                                                        │
   └── author, committer, dates                             └── blob ID
```

A blob holds content bytes. The parent tree supplies a name and a link to the blob. A chain from a commit's root tree establishes the full historical path. A packfile offset or loose-object filename cannot supply that information.

The scanner asks Git for a [recursive tree listing](https://git-scm.com/docs/git-ls-tree) for each distinct root tree. NUL-delimited entries preserve tabs and newlines in filenames. `tree_cache` lets multiple commits share a single walk. `path_record` stores readable text and `path_bytes_base64`, a lossless representation of the original path bytes. Base64 provides no confidentiality.

For worktrees, staged paths are also matched against the index. A path may be known even when there is no commit. The index stage is a merge-related number. It does not record an author or staging date.

If neither a commit nor the index supplies a path, `tree_entries` checks direct entries of surviving trees. Each entry consists of mode, space, filename, NUL and a binary object ID. The ID is 20 bytes in SHA-1 repositories and 32 in SHA-256 repositories. The loop advances by exactly that length after the NUL and continues until the tree is exhausted.

Such a result is labelled `relative_to_this_tree_only`. If no tree survives, all three path lists can be empty. The location still records an object and a byte range.

## 10. Stash classification

The conventional two-parent stash has a worktree snapshot W and an index snapshot I, with H as the original HEAD. W points to H and I, and I points to H. Some stashes have an additional snapshot for untracked files.

`stash_contexts` checks both message conventions and parent relationships. It labels possible roles as `stash_worktree_candidate`, `stash_index_candidate` and `stash_untracked_candidate`. Unusual messages may evade classification. Unrelated commits can imitate the same shape. A missing label does not suppress detection.

## 11. Deduplication

`collect` groups records by `(type, fingerprint_sha256)`. For ordinary token candidates the fingerprint covers the matched value. For PEM envelopes it covers the label, a NUL separator and the decoded payload. Two differently wrapped envelopes can have the same fingerprint.

For example, the synthetic payload `QUJDREVG` and the same text broken into two lines after `QUJD` both decode to `ABCDEF`. The sample text has no cryptographic meaning. With the same label, the two envelopes yield one fingerprint but retain separate byte ranges.

A fingerprint of a match, a fingerprint of a decoded PEM payload and a Git object ID have different inputs. They answer different questions.

## 12. Positions and counts

- `byte_start` is inclusive and zero-based. `byte_end_exclusive` is the first byte after the match.
- `line_start` and `line_end` are one-based and count LF separators.
- Positions in a blob refer to the uncompressed file bytes. Positions for commit and tag messages start at the beginning of the message body.
- `unique_findings` counts distinct type and fingerprint pairs. `content_locations` counts matched ranges across objects. Snapshot counts may be higher.

## 13. JSON structure

| Field | Contents |
| --- | --- |
| `schema_version` | Report schema version, currently `1` |
| `scan_completed` | Whether inspection completed successfully |
| `repository` | Paths, object format and bare-repository flag |
| `scope` | Content categories, index availability and limits |
| `summary` | Inventory counts, distinct findings and matched locations |
| `findings` | One entry per type and fingerprint with details and locations |

A blob location has `commit_occurrences`, `index_paths` and `tree_entries`. Commit-message locations have `commit` instead, and annotated-tag-message locations have `tag`. Each commit occurrence includes separate author and committer fields.

## 14. Source map

To explore the individual definitions, open [the offline map](it/scanner-map.html) after downloading the project. Its Italian notes cover all 21 definitions. Switch source modes to compare the original and the [annotated version](it/scanner_annotated.py). The tests compare the two syntax trees and verify the embedded code excerpts.

## 15. Failure modes and limits

A successful run finishes with exit code `0` even if it finds candidates. Inspection and file-writing errors produce status `1` and an error JSON object on standard output. Invalid arguments produce status `2` and usage text on standard error. Treat a partial output file from a failed write as incomplete.

The inventory covers locally available Git objects. It cannot establish the state of another clone or remote. Missing objects in a partial clone may cause errors. The scanner does not recurse into submodules, inspect archive members, decrypt data or read the current worktree as files. It does not search arbitrary headers, filenames, reflog messages or Git configuration for credentials.

Tree listings, inventory, findings and metadata consume memory. Each object is read in full. Large, busy repositories can be expensive to inspect. Avoid concurrent repository changes during a scan.

## 16. Reproducible checks

Run `python -m unittest discover -v`. Tests exercise real Git in temporary directories. The suite compares status, references, reflog listings and inventory before and after the five-case scan. It also checks packed objects, unusual path bytes, both object formats, bare repositories, empty and staged states, message contents, privacy and output errors.

The fixture uses fixed synthetic identities and timestamps. Its local paths are replaced with `demo` and `demo/.git` in the sample report. Git versions can differ in the exact generated commit metadata. Compare the semantics of the results when reproducing the run.

## 17. Questions to check your understanding

1. Why can a dropped stash appear even when neither commit walk reaches it?
2. Which part of a batch response tells the reader where the object ends?
3. Which Git object supplies a filename, and which one supplies the bytes?
4. When can one finding have two content locations?
5. What can still be established if a matching blob has no containing commit?
6. Why can a stash label be ambiguous?
7. How can an invalid private key still match a PEM envelope?
8. Can a commit author be different from the person who introduced a file?
9. What does an empty result say about unstaged changes?

Trace the [last demo case](case-studies.md#5-drop-a-stash) to see how these distinctions affect the report.
