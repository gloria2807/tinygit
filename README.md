# TinyGit

**Git repository inspection and secret auditing, built from the ground up in Python's standard library.**

A deleted secret can still be in your Git history; TinyGit helps you find it.

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-None-success)]()
[![Code Olympics](https://img.shields.io/badge/Code%20Olympics-Winter%202026-gold)]()

## The problem

A developer accidentally commits an API key.

They notice it, delete it, commit the correction and move on. The current version of the file looks clean and the repository also looks fine.

But the secret may still exist in an earlier commit.

Git is designed to preserve history. That is one of its greatest strengths, but it also means that deleting something from today's files does not necessarily remove it from yesterday's history. Anyone with access to the repository may still be able to find what was committed.

For a developer, a small mistake can become a security incident. For a team, it can mean rotating credentials, investigating exposure and cleaning up repository history.

Finding the problem should not require installing another collection of packages or sending private source code to an external service.

**We wanted a small, self-contained tool that could look beyond the current working tree and understand what is actually stored in a Git repository.**

## What TinyGit does

TinyGit is a compact Git repository inspection and auditing tool. It reads Git's underlying object storage, follows repository history and searches reachable commits for potential secrets.

It is written in Python and uses only the standard library.

Its core capabilities include:

- **Git object storage:** Reads and writes Git objects, including blobs, trees and commits.
- **Packfile support:** Reads packed objects and resolves delta-compressed objects.
- **Repository history:** Inspects commits, trees, references, tags and reachable history.
- **Revision handling:** Resolves repository revisions and references.
- **Secret auditing:** Searches reachable repository history for potential exposed credentials, including recognised AWS access keys, private-key material, GitHub tokens and high-entropy strings.
- **Working-tree inspection:** Creates snapshots and compares repository changes.
- **HTTP serving:** Serves a repository over Git's dumb HTTP transport, allowing compatible clients to clone it.
- **Hash compatibility:** Supports repositories using SHA-1 and SHA-256 object formats.

TinyGit is not intended to replace every Git command. It focuses on understanding repository storage, inspecting history and identifying potential secret exposure in a deliberately small implementation.

## Why this approach?

We could have built a wrapper around the Git executable or relied on an existing Git library.

But we decided to implement the important parts ourselves.

That decision makes TinyGit more than a command wrapper. It requires us to understand how Git stores objects, how commits refer to trees, how references connect history, and how packed objects and deltas are reconstructed.

It also means the tool can run without third-party packages.

The constraint became part of the engineering problem: **how much useful repository functionality can we fit into 300 counted lines without hiding the work in dependencies?**

## Getting started

### Requirements

- Python 3.9 or newer
- Git for the test suite and optional interoperability checks
- No third-party Python packages

Clone the repository:

```bash
git clone https://github.com/gloria2807/tinygit.git
cd tinygit
```

On Windows, use `python` in place of `python3` in the commands below.

### Available commands

| Command | Purpose |
|---|---|
| `init [--sha256]` | Initialise a repository, optionally using SHA-256 |
| `commit -m "message" [--force]` | Snapshot the working tree and check it for secrets before committing |
| `log [N]` | Display commit history |
| `diff [A [B]]` | Compare the working tree with HEAD or compare two revisions |
| `audit` | Scan reachable repository history for potential secrets |
| `serve [PORT] [--force]` | Serve a repository over Git's dumb HTTP transport |

For example, initialise a repository and inspect its history:

```bash
python tinygit.py init
python tinygit.py log
```

A commit containing a detected secret is refused by default. The `--force` option allows an intentional override, while `audit` checks repository history independently of the current working tree.

## Two-minute demonstration

In this example, we used GitHub's documented fake AWS access key. It is a test value, not a working credential. Feel free to utilize this demo to also test the functionality of tinygit from your end.

From the TinyGit repository directory, create a separate directory for the demonstration:

```bash
mkdir tinygit-secret-demo
cd tinygit-secret-demo
```

Initialise a repository and add a file containing the fake key:

```bash
python ../tinygit.py init

echo 'key = "AKIAIOSFODNN7EXAMPLE"' > leak.py
echo 'print(1)' > app.py
```

Try to commit the files:

```bash
python ../tinygit.py commit -m "add files"
```

TinyGit detects the AWS access key and refuses the commit:

```text
tinygit: refusing to commit, possible secret at leak.py:1 AWS access key (1 found); use --force to override
```

To see tinygit's full capabilities, override the protection and allow the secret into the repository history:

```bash
python ../tinygit.py commit --force -m "add files"
```

Now delete the file and commit the correction:

```bash
rm leak.py
python ../tinygit.py commit -m "remove the key"
```

The current working tree no longer contains the key, but the earlier commit still does. Run the historical audit:

```bash
python ../tinygit.py audit
```

TinyGit reports the finding:

```text
ae1b146  leak.py:1  AWS access key  AKIA********
1 possible secret(s) found in history
```

This is the problem TinyGit is designed to catch: removing a secret from the current files does not remove it from commits that already contain it.

## Try it on a real repository

TinyGit can also inspect existing Git repositories, including repositories containing packfiles, merges, tags and packed references.

For an additional check, try it against the public test repository:

```bash
git clone https://github.com/trufflesecurity/test_keys
cd test_keys
python ../tinygit.py audit
```

The audit examines reachable repository history rather than relying only on files currently checked out.

## What TinyGit does and does not do

TinyGit detects and helps prevent secret exposure, but it does not remove secrets from Git history. When an audit finds a real credential, the credential should be revoked or rotated first, since anyone who has already cloned the repository may still have access to it.

After that, remove the exposed material from history with a dedicated tool such as `git filter-repo` or BFG Repo-Cleaner. The cleaned history will need to be force-pushed, and collaborators should re-clone the repository. Running `tinygit audit` again helps confirm whether the exposed value remains in reachable history.

## Running the tests

The repository includes a test suite covering TinyGit's behaviour and compatibility with real Git.

Run it from the repository root:

```bash
bash tests/verify.sh
```

On Windows, run the same command from Git Bash.

The suite contains 30 checks covering commit IDs against real Git, SHA-1 and SHA-256 repositories, strict object verification with `git fsck`, packed objects after `git gc`, cloning through TinyGit's HTTP server, merges, annotated tags, secret detection and invalid input.

The tests are separate from the implementation and are excluded from the Sprint line budget.

## Engineering decisions

**1. Understand Git rather than shelling out to Git**

TinyGit implements its core repository operations through Git's object model instead of relying on an external Git command to perform the work.

**2. Support packed repositories**

Git does not always store every object as an individual loose object. Packfiles and delta compression are important when inspecting real repositories, so TinyGit includes support for reconstructing packed objects.

**3. Inspect history, not just current files**

A clean working tree does not prove that a repository has never contained a secret. TinyGit follows reachable repository history when auditing, allowing it to find material that has since been deleted from the latest version.

**4. Keep the implementation self-contained**

Python's standard library provides the primitives needed for compression, hashing, parsing, filesystem operations, networking and HTTP serving. Using those built-in capabilities keeps the implementation independent of third-party packages.

**5. Make the constraints visible**

The implementation is kept separate from tests and documentation, and the project does not rely on generated or vendored code to hide functionality outside the line budget.

## Security considerations and limitations

TinyGit reports potential secret exposure. It is a detection aid, it is not a guarantee that a repository is safe.

- Pattern-based detection can miss credentials that do not match recognised formats.
- High-entropy detection is heuristic and can produce false positives.
- The `tinygit:ignore` marker can be used to exclude a known false positive.
- A finding should be investigated, and any exposed credential should be revoked or rotated.
- Removing a secret from the latest commit does not necessarily remove it from earlier history.
- References stored in Git's newer reftable format are not supported.
- `.gitignore` is not honoured when creating working-tree snapshots.
- Packfiles larger than 2 GB are not supported.
- The HTTP server uses Git's simple dumb HTTP mode and is read-only.
- Files are stored byte for byte, without Git's CRLF conversion through `autocrlf`, so Windows files with CRLF endings can hash differently from files processed by real Git.
- Commit IDs match real Git when author and date information is supplied through the corresponding `GIT_AUTHOR_*` environment variables; otherwise, TinyGit uses its default author.

## Sprint compliance

**Discipline:** Sprint  
**Language:** Python 3  
**Dependencies:** Python standard library only  
**Implementation count:** 297 lines  
**Maximum:** 300 counted lines

The official brief defines counted lines as non-blank, non-comment lines of source code. Lines longer than 120 characters count as multiple lines, while tests and documentation are excluded.

The supplied counter reports 297 implementation lines when the test file is correctly excluded.

### A note about the official counter on Windows

During development, we encountered an inconsistency in the supplied `sprint_count.py` when running it inside a Git checkout on Windows.

The counter obtains tracked paths through `git ls-files`, which returns paths using `/`. Its test-directory detection then splits paths using `os.sep`, which is `\` on Windows. Because those separators do not match, `tests/verify.sh` was incorrectly counted as source code.

When the same supplied counter runs from an extracted copy without a `.git` directory, it falls back to walking the filesystem and correctly excludes the test file.

This is a path-separator issue in the supplied counter. The competition rules exclude tests from the line budget, and the implementation itself is counted at 297 lines when the test file is excluded.

We have kept the organisers' counting script intact rather than silently modifying the competition's measurement tool.

To check the implementation count and run the test suite:

```bash
python sprint_count.py
bash tests/verify.sh
```

## How we used AI

AI tools assisted with planning, implementation, debugging and reviewing edge cases during development.

They served as development support rather than a substitute for understanding the implementation. We reviewed the code, worked through the Git object model, investigated issues encountered during testing and checked the resulting behaviour against real Git repositories.

We take responsibility for every part of the submitted implementation and can explain the engineering decisions behind it.

## Built for Code Olympics Winter Championship 2026

TinyGit was built for the Sprint discipline during the 72-hour competition window.

The goal was to build a useful, working tool within a strict implementation budget, understand the systems it depends on and make every counted line earn its place.

---

**Team:** ENYI GLORIA
**Repository:** https://github.com/gloria2807/tinygit  
**Demonstration:** [Demo Video](https://drive.google.com/file/d/19OG-J52su-0B88C5EXpV_5yHvRQFmQon/view?usp=drivesdk)
[Watch video](

https://github.com/user-attachments/assets/5e806949-a068-41b5-96b2-8bbe43e63dd8

)
