#!/usr/bin/env python3
"""
leaked_key_responder.py - automate the git-side response to a leaked API key.

Follows the freeCodeCamp guide "How to Fix a Leaked API Key":
    Invalidate -> Investigate -> Remove -> Replace -> Prevent

What this tool CAN automate (git + filesystem):
    scan     find the secret in every commit, branch and tag (+ gitleaks if installed)
    harden   .gitignore entries, untrack .env, generate .env.example,
             install a pre-commit hook, add a Gitleaks GitHub Actions workflow
    scrub    mirror backup -> git filter-repo (replace text or drop files)
             -> verify -> optional force-push of all branches and tags
    verify   confirm the secret no longer exists anywhere in history
    report   write a Markdown incident record with the 23-item checklist

What it CANNOT automate (provider-specific - do these FIRST, by hand):
    revoke/rotate the key, review provider logs and billing, restrict the
    new key, update CI/CD and hosting secrets.

The secret is never accepted on the command line (it would land in shell
history and `ps`). It is read from a hidden prompt, an environment variable
(LEAKED_SECRET) or a file, held in memory, and only written to 0600 temp
files that are deleted immediately after use. Reports show a masked value.

Requires: git, Python 3.8+, and `pip install git-filter-repo` for `scrub`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

GITIGNORE_ENTRIES = [
    ".env", ".env.*", "!.env.example",
    "*.pem", "*.key", "credentials.json", "service-account.json", ".DS_Store",
]

PRE_COMMIT_HOOK = r'''#!/usr/bin/env python3
# Installed by leaked_key_responder.py - basic safety net, not a full scanner.
# Bypass (only if you are sure): git commit --no-verify
import re, subprocess, sys

PATTERNS = {
    "AWS access key":        r"AKIA[0-9A-Z]{16}",
    "GitHub token":          r"gh[pousr]_[A-Za-z0-9]{36,}",
    "Stripe live key":       r"[sr]k_live_[0-9A-Za-z]{10,}",
    "OpenAI/Anthropic key":  r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}",
    "Slack token":           r"xox[baprs]-[0-9A-Za-z\-]{10,}",
    "Google API key":        r"AIza[0-9A-Za-z_\-]{35}",
    "Private key block":     r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "Generic assignment":    r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|private[_-]?key)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
}
BLOCKED_FILES = re.compile(r"(^|/)(\.env(\..+)?|.*\.pem|.*\.key|credentials\.json|service-account\.json)$")
ALLOWED_FILES = re.compile(r"(^|/)\.env\.example$")

staged = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
                        capture_output=True, text=True).stdout.split()
problems = []
for f in staged:
    if ALLOWED_FILES.search(f):
        continue
    if BLOCKED_FILES.search(f):
        problems.append(f"{f}: secret-bearing file type should not be committed")
diff = subprocess.run(["git", "diff", "--cached", "-U0", "--diff-filter=ACM"],
                      capture_output=True, text=True, errors="replace").stdout
current = "?"
for line in diff.splitlines():
    if line.startswith("+++ b/"):
        current = line[6:]
    elif line.startswith("+") and not line.startswith("+++") and not ALLOWED_FILES.search(current):
        for name, pat in PATTERNS.items():
            if re.search(pat, line):
                problems.append(f"{current}: possible {name}")
                break
if problems:
    print("pre-commit: commit blocked - possible secrets staged:", file=sys.stderr)
    for p in sorted(set(problems)):
        print("  - " + p, file=sys.stderr)
    print("Move secrets to environment variables / .env (git-ignored).", file=sys.stderr)
    sys.exit(1)
'''

GITLEAKS_WORKFLOW = """name: Secret Scan

on:
  push:
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Scan for secrets
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
"""

CHECKLIST = [
    "Revoke or rotate the leaked key", "Create a replacement credential",
    "Restrict the replacement credential", "Review provider logs",
    "Review billing and usage", "Check for unauthorized resources",
    "Remove the key from current files", "Add secret files to .gitignore",
    "Create or update .env.example", "Search Git history",
    "Check branches and tags", "Remove the secret from Git history if necessary",
    "Verify the old secret is gone", "Force-push cleaned history if appropriate",
    "Check pull requests and forks", "Check CI and deployment logs",
    "Update local configuration", "Update staging configuration",
    "Update production configuration", "Update CI/CD secrets",
    "Run a secret scanner", "Document the incident", "Add preventive security checks",
]
# Checklist items this tool completes itself (indexes into CHECKLIST).
AUTOMATED = {7: "harden", 8: "harden", 9: "scan", 10: "scan", 11: "scrub",
             12: "verify", 13: "scrub --push", 20: "scan (gitleaks)",
             21: "report", 22: "harden"}


# --------------------------------------------------------------------------- helpers
def die(msg: str, code: int = 1) -> None:
    print(f"[x] {msg}", file=sys.stderr)
    sys.exit(code)


def info(msg: str) -> None:
    print(f"[*] {msg}")


def ok(msg: str) -> None:
    print(f"[+] {msg}")


def warn(msg: str) -> None:
    print(f"[!] {msg}")


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                          text=True, errors="replace", check=check)


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * 6}{secret[-2:]}"


def require_repo(repo: Path) -> Path:
    res = git(repo, "rev-parse", "--show-toplevel", check=False)
    if res.returncode != 0:
        die(f"{repo} is not a git repository")
    return Path(res.stdout.strip())


def read_secrets(args: argparse.Namespace) -> list[str]:
    """Secrets come from a file, env var or hidden prompt - never argv."""
    secrets: list[str] = []
    if getattr(args, "secrets_file", None):
        secrets = [l.strip() for l in Path(args.secrets_file).read_text().splitlines()
                   if l.strip() and not l.lstrip().startswith("#")]
    elif os.environ.get("LEAKED_SECRET"):
        secrets = [os.environ["LEAKED_SECRET"].strip()]
    elif sys.stdin.isatty():
        s = getpass.getpass("Paste the leaked secret (input hidden): ").strip()
        if s:
            secrets = [s]
    if not secrets:
        die("no secret provided (use the prompt, LEAKED_SECRET env var, or --secrets-file)")
    for s in secrets:
        if len(s) < 6:
            die(f"secret {mask(s)} is too short to search safely (false positives)")
        if "==>" in s or "\n" in s:
            die("secret contains '==>' or a newline; edit replacements manually")
    return secrets


def private_tempfile(content: str, suffix: str = ".txt") -> Path:
    fd, name = tempfile.mkstemp(suffix=suffix, prefix="lkr-")
    os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as fh:
        fh.write(content)
    return Path(name)


def shred(path: Path) -> None:
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(os.urandom(size))
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


# --------------------------------------------------------------------------- scan
def find_secret_in_history(repo: Path, secrets: list[str]) -> dict:
    """Return {'commits': {sha: [paths]}, 'refs': [...], 'worktree': [...]}.

    Uses `git grep -F -f <patternfile>` over every reachable commit so the
    secret never appears in any process's argv.
    """
    patfile = private_tempfile("\n".join(secrets) + "\n")
    try:
        revs = git(repo, "rev-list", "--all").stdout.split()
        commits: dict[str, list[str]] = {}
        for i in range(0, len(revs), 200):                    # batch to keep argv small
            res = git(repo, "grep", "-I", "-l", "-F", "-f", str(patfile),
                      *revs[i:i + 200], check=False)
            for line in res.stdout.splitlines():
                sha, _, path = line.partition(":")
                commits.setdefault(sha, []).append(path)

        # Which branches/tags can reach an affected commit?
        refs: set[str] = set()
        for sha in commits:
            res = git(repo, "for-each-ref", "--contains", sha,
                      "--format=%(refname:short)", "refs/heads", "refs/tags",
                      "refs/remotes", check=False)
            refs.update(r for r in res.stdout.split() if r)

        wt = git(repo, "grep", "-I", "-l", "-F", "--untracked", "-f", str(patfile),
                 check=False).stdout.split()
    finally:
        shred(patfile)
    return {"commits": commits, "refs": sorted(refs), "worktree": wt}


def run_gitleaks(repo: Path) -> int | None:
    exe = shutil.which("gitleaks")
    if not exe:
        warn("gitleaks not installed - skipping full scanner (https://github.com/gitleaks/gitleaks)")
        return None
    info("running gitleaks over full history ...")
    res = subprocess.run([exe, "detect", "--source", str(repo), "--redact", "--no-banner"],
                         capture_output=True, text=True)
    print(res.stdout[-4000:] or res.stderr[-4000:])
    return res.returncode


def cmd_scan(args: argparse.Namespace) -> int:
    repo = require_repo(Path(args.repo))
    secrets = read_secrets(args)
    info(f"searching all history in {repo} for {len(secrets)} secret(s): "
         + ", ".join(mask(s) for s in secrets))
    result = find_secret_in_history(repo, secrets)

    if result["worktree"]:
        warn("secret is in CURRENT working-tree files: " + ", ".join(result["worktree"]))
    if result["commits"]:
        warn(f"secret found in {len(result['commits'])} commit(s):")
        for sha, paths in result["commits"].items():
            subj = git(repo, "log", "-1", "--format=%h %ad %an: %s", "--date=short", sha).stdout.strip()
            print(f"      {subj}\n        files: {', '.join(sorted(set(paths)))}")
        warn("reachable from refs: " + ", ".join(result["refs"]))
    else:
        ok("secret not found in any commit reachable from branches/tags")

    if not args.no_gitleaks:
        run_gitleaks(repo)

    leaked = bool(result["commits"] or result["worktree"])
    if leaked:
        print("\nNext: rotate the key at the provider FIRST, then run `harden` and `scrub`.")
    return 2 if leaked else 0


# --------------------------------------------------------------------------- harden
def env_example_from(env_file: Path) -> str:
    out = ["# Copy to .env and fill in real values:  cp .env.example .env"]
    for line in env_file.read_text().splitlines():
        m = re.match(r"\s*(export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if m:
            out.append(f"{m.group(2)}=replace-me")
        elif line.strip().startswith("#") or not line.strip():
            out.append(line)
    return "\n".join(out) + "\n"


def cmd_harden(args: argparse.Namespace) -> int:
    repo = require_repo(Path(args.repo))

    # 1. .gitignore
    gi = repo / ".gitignore"
    existing = gi.read_text().splitlines() if gi.exists() else []
    missing = [e for e in GITIGNORE_ENTRIES if e not in existing]
    if missing:
        with gi.open("a") as fh:
            if existing and existing[-1].strip():
                fh.write("\n")
            fh.write("# Secrets - added by leaked_key_responder\n" + "\n".join(missing) + "\n")
        ok(f".gitignore: added {', '.join(missing)}")
    else:
        ok(".gitignore already covers secret files")

    # 2. Stop tracking secret files that are already committed (keeps local copy)
    tracked = git(repo, "ls-files").stdout.splitlines()
    pat = re.compile(r"(^|/)(\.env(\.[^/]+)?|[^/]*\.pem|[^/]*\.key|credentials\.json|service-account\.json)$")
    to_untrack = [f for f in tracked if pat.search(f) and not f.endswith(".env.example")]
    for f in to_untrack:
        git(repo, "rm", "--cached", "--quiet", "--", f)
        ok(f"untracked {f} (local file kept; still in OLD commits until you run scrub)")

    # 3. .env.example
    env, example = repo / ".env", repo / ".env.example"
    if env.exists() and not example.exists():
        example.write_text(env_example_from(env))
        ok("created .env.example with placeholder values")
    elif not example.exists():
        example.write_text("# Required API credential\nAPI_KEY=replace-me\n")
        ok("created starter .env.example")

    # 4. pre-commit hook
    hooks_dir = Path(git(repo, "rev-parse", "--git-path", "hooks").stdout.strip())
    if not hooks_dir.is_absolute():
        hooks_dir = repo / hooks_dir
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook = hooks_dir / "pre-commit"
    if hook.exists() and "leaked_key_responder" not in hook.read_text(errors="ignore"):
        hook.rename(hook.with_suffix(".bak"))
        warn(f"existing pre-commit hook saved as {hook.with_suffix('.bak').name}")
    hook.write_text(PRE_COMMIT_HOOK)
    hook.chmod(0o755)
    ok("installed pre-commit secret hook")

    # 5. GitHub Actions gitleaks workflow
    if not args.no_workflow:
        wf = repo / ".github" / "workflows" / "secret-scan.yml"
        if not wf.exists():
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(GITLEAKS_WORKFLOW)
            ok("added .github/workflows/secret-scan.yml (Gitleaks on push/PR)")

    if args.commit:
        files = [".gitignore", ".env.example"] + ([] if args.no_workflow
                                                  else [".github/workflows/secret-scan.yml"])
        git(repo, "add", "--", *[f for f in files if (repo / f).exists()])
        res = git(repo, "commit", "-m", "Ignore secret files and add secret scanning", check=False)
        print(res.stdout.strip() or res.stderr.strip())
    else:
        info("review with `git status` / `git diff --cached`, then commit")
    return 0


# --------------------------------------------------------------------------- scrub
def cmd_scrub(args: argparse.Namespace) -> int:
    repo = require_repo(Path(args.repo))
    if not shutil.which("git-filter-repo"):
        die("git-filter-repo not found: pip install git-filter-repo")
    if git(repo, "status", "--porcelain", "--untracked-files=no").stdout.strip():
        die("working tree has uncommitted changes - commit or stash first")
    if not args.rotated:
        die("refusing to rewrite history until you confirm the key is revoked/rotated "
            "(re-run with --rotated). Rewriting history does NOT make a leaked key safe.")

    secrets = read_secrets(args) if not args.paths_only else []
    remotes = {name: git(repo, "remote", "get-url", name).stdout.strip()
               for name in git(repo, "remote").stdout.split()}

    # 1. Mirror backup (local clone - contains the secret, so keep it private)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = Path(args.backup_dir or repo.parent) / f"{repo.name}-backup-{stamp}.git"
    info(f"mirror backup -> {backup}")
    subprocess.run(["git", "clone", "--quiet", "--mirror", str(repo), str(backup)], check=True)
    os.chmod(backup, 0o700)

    # 2. Rewrite
    cmd = ["git", "filter-repo", "--force"]
    if args.sensitive_data_removal:
        cmd.append("--sensitive-data-removal")      # git-filter-repo >= 2.47
    replace_file = None
    if secrets:
        lines = [f"{s}==>{args.placeholder}" for s in secrets]
        replace_file = private_tempfile("\n".join(lines) + "\n")
        cmd += ["--replace-text", str(replace_file)]
    for p in args.remove_path or []:
        cmd += ["--path", p]
    if args.remove_path:
        cmd.append("--invert-paths")
    if not secrets and not args.remove_path:
        die("nothing to do: give a secret and/or --remove-path")

    if args.dry_run:
        info("dry run - would execute: " + " ".join(c if c != str(replace_file) else "<replacements>"
                                                    for c in cmd))
        if replace_file:
            shred(replace_file)
        return 0

    info("rewriting history with git filter-repo ...")
    try:
        res = subprocess.run(cmd, cwd=repo, capture_output=True, text=True)
    finally:
        if replace_file:
            shred(replace_file)                      # article: delete replacements.txt
    if res.returncode != 0:
        print(res.stderr)
        die(f"git filter-repo failed - original history is safe in {backup}")
    ok("history rewritten")

    # filter-repo deletes 'origin' on purpose; restore remotes for the push step
    current = set(git(repo, "remote").stdout.split())
    for name, url in remotes.items():
        if name not in current:
            git(repo, "remote", "add", name, url)
    git(repo, "reflog", "expire", "--expire=now", "--all", check=False)
    git(repo, "gc", "--prune=now", "--aggressive", "--quiet", check=False)

    # 3. Verify
    if secrets:
        result = find_secret_in_history(repo, secrets)
        if result["commits"]:
            die(f"secret STILL present in {len(result['commits'])} commit(s) - do not push")
        ok("verified: secret no longer present in any reachable commit")
    for p in args.remove_path or []:
        if git(repo, "log", "--all", "--oneline", "--", p).stdout.strip():
            die(f"{p} still present in history - do not push")
        ok(f"verified: {p} gone from all history")

    # 4. Force-push
    if args.push:
        remote = args.remote
        if remote not in remotes:
            die(f"remote '{remote}' not configured")
        if not args.yes:
            ans = input(f"Force-push ALL branches and tags to {remote} ({remotes[remote]})? "
                        "Collaborators must re-clone. Type 'yes': ")
            if ans.strip().lower() != "yes":
                warn("push skipped")
                return 0
        for extra in (["--all"], ["--tags"]):
            r = git(repo, "push", "--force", *extra, remote, check=False)
            if r.returncode != 0:
                print(r.stderr)
                die("force-push failed (branch protection? use a temporary override)")
        ok(f"force-pushed cleaned branches and tags to {remote}")
    else:
        info(f"not pushed. When ready:  git push --force --all {args.remote} && "
             f"git push --force --tags {args.remote}")

    print("\nStill manual: tell collaborators to re-clone; check PRs, forks, CI logs, "
          "build artifacts, Docker images and packages. On GitHub, ask Support to purge "
          "cached views of old commits/PRs.")
    print(f"Backup with the ORIGINAL history (contains the secret): {backup} - delete it "
          "securely once you're satisfied.")
    return 0


# --------------------------------------------------------------------------- verify
def cmd_verify(args: argparse.Namespace) -> int:
    repo = require_repo(Path(args.repo))
    secrets = read_secrets(args)
    result = find_secret_in_history(repo, secrets)
    if result["commits"] or result["worktree"]:
        warn(f"secret still present: {len(result['commits'])} commit(s), "
             f"worktree files: {result['worktree'] or 'none'}")
        return 2
    ok("clean: secret not found in history or working tree")
    return 0


# --------------------------------------------------------------------------- report
def cmd_report(args: argparse.Namespace) -> int:
    repo = require_repo(Path(args.repo))
    secrets = read_secrets(args)
    result = find_secret_in_history(repo, secrets)
    now = dt.datetime.now().astimezone()
    lines = [
        f"# Leaked credential incident - {repo.name}",
        "",
        f"- **Generated:** {now:%Y-%m-%d %H:%M %Z}",
        f"- **Credential:** {args.provider or 'unspecified provider'} - "
        + ", ".join(mask(s) for s in secrets),
        f"- **Commits still containing secret:** {len(result['commits'])}",
        f"- **Refs affected:** {', '.join(result['refs']) or 'none'}",
        f"- **In working tree:** {', '.join(result['worktree']) or 'no'}",
        "",
    ]
    if result["commits"]:
        lines += ["## Affected commits", ""]
        for sha, paths in result["commits"].items():
            meta = git(repo, "log", "-1", "--format=%h | %ad | %an | %s",
                       "--date=iso", sha).stdout.strip()
            lines.append(f"- `{meta}` - {', '.join(sorted(set(paths)))}")
        lines.append("")
    lines += ["## Timeline", "", "| Time | Event |", "|---|---|",
              f"| {now:%Y-%m-%d %H:%M} | Incident record generated |", "",
              "## Checklist", "", "_(auto) = handled by leaked_key_responder.py_", ""]
    for i, item in enumerate(CHECKLIST):
        tag = f" _(auto: {AUTOMATED[i]})_" if i in AUTOMATED else ""
        lines.append(f"- [ ] {i + 1}. {item}{tag}")
    out = Path(args.output or f"incident-{repo.name}-{now:%Y%m%d-%H%M}.md")
    out.write_text("\n".join(lines) + "\n")
    ok(f"incident report written to {out} (secret is masked)")
    return 0


# --------------------------------------------------------------------------- CLI
def main() -> None:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser, needs_secret: bool = True) -> None:
        sp.add_argument("--repo", default=".", help="path to the git repo (default: .)")
        if needs_secret:
            sp.add_argument("--secrets-file",
                            help="file with one leaked secret per line (else prompt / $LEAKED_SECRET)")

    s = sub.add_parser("scan", help="find the secret in all commits, branches and tags")
    common(s)
    s.add_argument("--no-gitleaks", action="store_true")
    s.set_defaults(func=cmd_scan)

    h = sub.add_parser("harden", help=".gitignore, untrack .env, .env.example, hooks, CI scan")
    common(h, needs_secret=False)
    h.add_argument("--commit", action="store_true", help="commit the hardening changes")
    h.add_argument("--no-workflow", action="store_true", help="skip GitHub Actions workflow")
    h.set_defaults(func=cmd_harden)

    c = sub.add_parser("scrub", help="backup, rewrite history, verify, optionally force-push")
    common(c)
    c.add_argument("--rotated", action="store_true",
                   help="confirm the key is already revoked/rotated (required)")
    c.add_argument("--remove-path", action="append",
                   help="delete this file from ALL history (repeatable), e.g. .env")
    c.add_argument("--paths-only", action="store_true",
                   help="only remove --remove-path files; don't ask for a secret")
    c.add_argument("--placeholder", default="REMOVED_SECRET")
    c.add_argument("--backup-dir")
    c.add_argument("--sensitive-data-removal", action="store_true",
                   help="pass --sensitive-data-removal (git-filter-repo >= 2.47)")
    c.add_argument("--push", action="store_true", help="force-push all branches and tags")
    c.add_argument("--remote", default="origin")
    c.add_argument("--yes", action="store_true", help="don't prompt before force-push")
    c.add_argument("--dry-run", action="store_true")
    c.set_defaults(func=cmd_scrub)

    v = sub.add_parser("verify", help="confirm the secret is gone everywhere")
    common(v)
    v.set_defaults(func=cmd_verify)

    r = sub.add_parser("report", help="write a Markdown incident record + checklist")
    common(r)
    r.add_argument("--provider", help="e.g. 'Stripe live key'")
    r.add_argument("--output")
    r.set_defaults(func=cmd_report)

    args = p.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
