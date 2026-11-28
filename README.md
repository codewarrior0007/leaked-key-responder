# leaked-key-responder

[![CI](https://github.com/codewarrior0007/leaked-key-responder/actions/workflows/ci.yml/badge.svg)](https://github.com/codewarrior0007/leaked-key-responder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A command-line tool for the git side of a leaked API key incident: find the key
everywhere in a repo's history, harden the repo, rewrite history, verify the key
is gone, and write an incident record.

It follows the workflow in freeCodeCamp's
[How to Fix a Leaked API Key](https://www.freecodecamp.org/news/how-to-fix-a-leaked-api-key/):
**invalidate → investigate → remove → replace → prevent**.

> ⚠️ **Rotate the key at the provider first.** Once a key has been pushed, treat
> it as compromised. Rewriting history removes it from *your* repo, not from
> clones, forks, caches, CI logs or a scanner that already copied it. `scrub`
> refuses to run until you confirm rotation with `--rotated`.

## Install

Requires git and Python 3.10+ (Linux or macOS).

```bash
pip install git+https://github.com/codewarrior0007/leaked-key-responder.git
```

Or use the single file directly. It needs only the standard library, plus
`git-filter-repo` for `scrub`:

```bash
curl -O https://raw.githubusercontent.com/codewarrior0007/leaked-key-responder/main/leaked_key_responder.py
pip install git-filter-repo
python3 leaked_key_responder.py --help
```

## Usage

```bash
cd your-repo

# 1. Find every commit, branch and tag containing the key (input is hidden)
leaked-key-responder scan

# 2. Rotate the key in the provider's dashboard now.

# 3. .gitignore, untrack .env, create .env.example, pre-commit hook, Gitleaks CI
leaked-key-responder harden --commit

# 4. Back up, rewrite history, verify, then force-push all branches and tags
leaked-key-responder scrub --rotated --remove-path .env --push

# 5. Confirm, and write a Markdown incident record with the checklist
leaked-key-responder verify
leaked-key-responder report --provider "Stripe live key"
```

| Command  | What it does |
|----------|--------------|
| `scan`   | Searches every commit reachable from branches, tags and remote refs, plus files in the working tree. Runs Gitleaks too if it's installed. Exits `2` if the key is found. |
| `harden` | Adds secret-file entries to `.gitignore`, runs `git rm --cached` on `.env`/`*.pem`/etc., generates `.env.example` with placeholder values, installs a pre-commit hook that blocks common key formats, and adds a Gitleaks GitHub Actions workflow. |
| `scrub`  | Makes a mirror backup, then runs `git filter-repo`: replaces the key text with `REMOVED_SECRET` and/or deletes files (`--remove-path`). Verifies the result, and force-pushes with `--push`. Use `--dry-run` to preview. |
| `verify` | Exits `0` only if the key appears nowhere in history or the working tree. |
| `report` | Writes `incident-<repo>-<time>.md` with affected commits, a timeline table and the 23-item checklist. The key is masked. |

### Passing the secret

The key is **never** taken as a command-line argument, which would leave it in
shell history and `ps` output. It's read from one of:

- the hidden prompt (default)
- the `LEAKED_SECRET` environment variable
- `--secrets-file path` (one secret per line, for several keys)

Internally the tool searches with `git grep -f <file>`, and any temp file
holding the key is created with `0600` permissions and overwritten before it's
deleted.

## What this tool does *not* do

These steps are provider- or platform-specific and stay manual:

- revoking/rotating the key, and restricting the new one
- reviewing provider logs, billing and unexpected resources
- updating secrets in CI/CD, hosting, Docker, Kubernetes and serverless configs
- checking pull requests, forks, CI logs, build artifacts and published packages
- asking your Git host to purge cached views of old commits (on GitHub, contact Support)
- telling collaborators to **re-clone**, because commit hashes change

The mirror backup created by `scrub` still contains the key. Delete it
securely once you're satisfied.

## Development

```bash
pip install -e ".[test]"
pytest -v
```

The tests build a throwaway repo with a fake key on several branches and a
tag, then run the whole flow against a local bare remote.

## License

[MIT](LICENSE)
