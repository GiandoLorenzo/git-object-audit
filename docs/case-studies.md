# Five changes to the same Git repository

Run `python demo.py` from the project root, or open the [portable report](../examples/demo-report.json). The demo uses a temporary repository with five separate sets of markers. All author and committer names and dates are deliberately fixed. The diagrams use local labels, so `A` means the clean starting snapshot for the case being discussed.

## Read one finding

Search the sample report for `7771393c`. This prefix identifies the synthetic GitHub-token finding from the last case.

| Field in the sample | Meaning |
| --- | --- |
| `fingerprint_sha256` begins with `7771393c` | Identifies the matched marker for grouping. |
| `locations[0].object_oid` begins with `86815f6b` | Identifies the blob holding all the bytes of the synthetic configuration file. |
| `byte_start = 115` and `byte_end_exclusive = 155` | The match occupies 40 bytes on line 3. |
| `commit_occurrences` | Two snapshots include the same path, `cases/05-stash/credentials.env`. |
| `context` | The two records describe a possible worktree snapshot and index snapshot. |
| `reachability` | Neither snapshot was reached from the references or retained reflogs at scan time. |

This gives **one finding, one byte range and two containing snapshots**. The first identifier is a fingerprint of a match. The second identifies a complete Git object. The commits have their own distinct IDs.

To inspect the same fields in PowerShell, start in the project root. This example reads only the checked-in synthetic report.

```powershell
$Report = Get-Content -LiteralPath '.\examples\demo-report.json' -Raw | ConvertFrom-Json
$Example = $Report.findings | Where-Object { $_.fingerprint_sha256 -like '7771393c*' }
$Location = $Example.locations[0]
$Location | Select-Object object_oid, line_start, byte_start, byte_end_exclusive
$Location.commit_occurrences | Select-Object commit_oid, path, context, reachability
```

## 1. Delete the file

```text
A ─── B ─── D   main
      │     └── file removed
      └──────── file added
```

Commit D removes the file from its snapshot. The path still exists in B's tree. Since D points back to B as its parent, an ordinary walk from `main` includes B. The matching content belongs to B's snapshot. D records the deletion.

## 2. Amend a commit

```text
    B       original snapshot with markers
   /
  A
   \
    B′      replacement snapshot on main
```

An amend creates B′ with the same parent as B. The reference moves to B′. In this demo the replacement has the same tree as A because the only change in B added the markers. In a real change, unrelated staged work could remain in B′.

B survives locally and is reachable through a retained reflog entry. Its original author and committer are the relevant metadata for the matching snapshot. B′ has its own metadata.

## 3. Rebase independent work

```text
    B ─── C      old snapshots, both include the same blob
   /
  A              main
   \
    C′           lab-rebase, independent notes only
```

B adds the files. C adds a separate note and inherits B's files. Replaying only the note produces C′ on top of A. The local object store still includes B and C in this experiment.

The two original trees reference the same blob. The scanner records both occurrences. C's author may have worked solely on the note, so the presence of the blob in C cannot establish who introduced it.

## 4. Delete an unmerged branch

```text
A ─── B
↑     └── former tip of lab-deleted
main
```

Switching back to `main` restores A's snapshot. Deleting the temporary branch removes its reference and its own reflog. The HEAD reflog is separate and still records the visit to B in this local demo.

The path is established by B's tree. The commit alone does not carry a reliable record of the deleted branch name.

## 5. Drop a stash

```text
W ── first parent ───► H   main
│                      ▲
└── second parent ► I ─┘
```

H is the original HEAD, I records the index and W records the working tree. All demo changes had been staged before the stash was created, so the two snapshots share the same root tree. Dropping the only stash removes the stash reference and its reflog. Both commit objects remain in the demonstration repository until it is discarded.

The tool marks these roles as candidates because the parent structure and message can also be produced by other operations. The two records do not establish two distinct exposures. See [Git's explanation of stash structure](https://git-scm.com/docs/git-stash#_discussion).

## What can change between repositories?

A reference, a reflog entry and a stored object have different lifetimes. A clone can have a different object inventory from the original machine. Maintenance may remove objects that are no longer retained. The labels above describe the example at the time it was inspected. They provide no guarantee about a different clone or a later date.

For the details of how the tool connects object IDs to paths, see [Architecture](architecture.md).
