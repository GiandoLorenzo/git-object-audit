# Git Object Audit

**What remains in a Git repository after you delete a file, rewrite a commit or drop a stash?**

I built this Python tool to study accidental credential exposure in Git. It checks a trusted local repository for a small set of credential patterns and links each finding to the objects, historical paths and recorded commit metadata that support it.

The scanner reads loose and packed objects through Git. It groups matches by fingerprint and leaves the matched values and previews out of the report. It makes no requests to credential providers.

[Try the demo](#try-the-demo) · [Read a sample report](examples/demo-report.json) · [Explore the five cases](docs/case-studies.md) · [See how it works](docs/architecture.md)

## Try the demo

Use Python 3.11 or newer and a recent version of Git with SHA-256 support. The project uses only the Python standard library. Run these commands from the project root.

```sh
git --version
python --version
python demo.py
```

The demo creates a temporary repository with a fictional author, runs five Git operations, audits the result and removes the temporary directory. The markers are synthetic. The PEM bodies contain plain test text encoded in Base64. No accounts, network access or key generation are needed.

```text
Git Object Audit  /  synthetic demo

Case          Findings  Snapshots  Reachability
01-delete            4          1  current_refs_or_HEAD
02-amend             4          1  reflog_only
03-rebase            4          2  reflog_only
04-branch            4          1  reflog_only
05-stash             4          2  not_reachable_from_refs_or_reflogs

20 unique findings. Temporary repository removed.
```

Each case contains four markers representing an AWS access key ID, a labelled AWS secret access key, a GitHub token and a private-key envelope. The two AWS components count separately.

The last row shows why this matters. In this example, the stash saved two snapshots with the same file contents. Both snapshots survived the removal of the stash reference. Each marker counts once, and its record links to both snapshots. [Follow one marker through the JSON](docs/case-studies.md#read-one-finding).

## Audit your own repository

Use this on **trusted repositories you own or have explicit permission to inspect**, including any configured alternate object stores. For a first run, try the demo above.

```sh
python git_secret_scanner.py --help
python git_secret_scanner.py ../my-project --output ../audit-report.json
```

Replace `../my-project` with the repository directory. Choose a **new file in a private directory** outside the repository. The CLI refuses to overwrite an existing file. Without `--output` it writes JSON to standard output, which shells and CI systems may log.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed. Read `summary.unique_findings` for the number of candidates. |
| `1` | Inspection or output failed. Check the error JSON on standard output. |
| `2` | Invalid arguments. The command prints usage on standard error. |

> **Keep real reports private.** They can contain local paths, filenames, email addresses, tag names, object IDs and stable fingerprints. A pattern match alone cannot establish whether a credential works or who owns it. See [Safe handling](SECURITY.md).

## How it works

```mermaid
flowchart LR
    A["Local object database"] --> B["Blobs and messages"]
    A --> C["Commit and tree metadata"]
    B --> D["Findings by fingerprint"]
    C --> E["Paths and snapshots"]
    F["Refs, reflogs and index"] --> E
    D --> G["JSON report"]
    E --> G
```

The scanner checks stored blobs, commit messages and annotated tag messages. Trees establish filenames. Commits establish which snapshots included a path. References and reflogs help explain how those snapshots relate to the current history.

It cannot inspect objects already pruned or absent from the local object database. It skips unstaged working-tree edits and untracked files unless their content already exists as a Git object. It does not unpack archives, check every credential format or confirm provider validity. Large histories can consume significant time and memory.

## Tests

```sh
python -m unittest discover -v
python demo.py --json
```

Windows users can also run `.\scripts\check.ps1`. The suite creates disposable repositories and covers the five cases, packed objects, SHA-1 and SHA-256, staged files, unusual path bytes, message scanning, output privacy and CLI failures. [GitHub Actions](.github/workflows/tests.yml) runs the suite and demo on Windows and Linux.

## Explore the project

| File | What to look for |
| --- | --- |
| [Scanner](git_secret_scanner.py) | Single-file CLI with no third-party packages |
| [Demo](demo.py) | The Git operations that produce the five histories |
| [Case studies](docs/case-studies.md) | Diagrams and an explanation of the evidence for each case |
| [Architecture](docs/architecture.md) | Object reading, deduplication, path reconstruction and report format |
| [Credential triage](docs/credential-triage.md) | Why a Git author, a credential owner and an application identity can differ |
| [Interactive code map in Italian](docs/it/scanner-map.html) | Open the downloaded file locally to explore callers, inputs and outputs |
| [Annotated source in Italian](docs/it/scanner_annotated.py) | The same executable code with study notes, checked by the tests |

## License

[MIT](LICENSE) · [Lorenzo Giandomenico](https://github.com/GiandoLorenzo)
