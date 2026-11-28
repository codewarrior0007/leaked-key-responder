"""End-to-end test: leak a fake key across branches/tags, then scan, harden, scrub, verify."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "leaked_key_responder.py"
FAKE = "sk_live_FAKE1234567890abcd"


def sh(cwd, *cmd, check=True, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=check, env=env)


def tool(cwd, *args, check=False):
    env = {**os.environ, "LEAKED_SECRET": FAKE}
    return sh(cwd, sys.executable, str(SCRIPT), *args, check=check, env=env)


@pytest.fixture
def leaked_repo(tmp_path):
    remote = tmp_path / "remote.git"
    app = tmp_path / "app"
    sh(tmp_path, "git", "init", "-q", "--bare", "-b", "main", str(remote))
    sh(tmp_path, "git", "init", "-q", "-b", "main", str(app))
    for k, v in (("user.email", "t@example.com"), ("user.name", "tester")):
        sh(app, "git", "config", k, v)
    sh(app, "git", "remote", "add", "origin", str(remote))
    (app / "app.py").write_text('print("hi")\n')
    sh(app, "git", "add", ".")
    sh(app, "git", "commit", "-qm", "init")
    (app / "config.js").write_text(f'const apiKey = "{FAKE}";\n')
    (app / ".env").write_text(f"API_KEY={FAKE}\nDB_URL=postgres://x\n")
    sh(app, "git", "add", ".")
    sh(app, "git", "commit", "-qm", "Fix API integration")
    sh(app, "git", "tag", "v1.0")
    sh(app, "git", "checkout", "-qb", "feature")
    (app / "app.py").write_text('print("feature")\n')
    sh(app, "git", "commit", "-qam", "feat")
    sh(app, "git", "checkout", "-q", "main")
    (app / "config.js").write_text("const apiKey = process.env.API_KEY;\n")
    sh(app, "git", "commit", "-qam", "remove key")
    sh(app, "git", "push", "-q", "--all", "origin")
    sh(app, "git", "push", "-q", "--tags", "origin")
    return app, remote


def test_scan_finds_leak(leaked_repo):
    app, _ = leaked_repo
    r = tool(app, "scan", "--no-gitleaks")
    assert r.returncode == 2
    assert "3 commit(s)" in r.stdout
    assert "v1.0" in r.stdout and "feature" in r.stdout
    assert FAKE not in r.stdout  # secret is masked in output


def test_scrub_requires_rotation(leaked_repo):
    app, _ = leaked_repo
    r = tool(app, "scrub")
    assert r.returncode == 1
    assert "--rotated" in r.stderr


def test_full_flow(leaked_repo, tmp_path):
    app, remote = leaked_repo
    assert tool(app, "harden", "--commit").returncode == 0
    assert (app / ".env.example").read_text().count("replace-me") == 2
    assert ".env" in (app / ".gitignore").read_text()

    r = tool(app, "scrub", "--rotated", "--remove-path", ".env", "--push", "--yes",
             "--backup-dir", str(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert tool(app, "verify").returncode == 0

    check = tmp_path / "check"
    sh(tmp_path, "git", "clone", "-q", str(remote), str(check))
    assert tool(check, "verify").returncode == 0
    assert "REMOVED_SECRET" in sh(check, "git", "show", "v1.0:config.js").stdout


def test_pre_commit_hook_blocks_token(leaked_repo):
    app, _ = leaked_repo
    tool(app, "harden", "--no-workflow")
    (app / "leak.py").write_text('token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"\n')
    sh(app, "git", "add", "leak.py")
    r = sh(app, "git", "commit", "-m", "bad", check=False)
    assert r.returncode != 0
    assert "GitHub token" in r.stderr


def test_report_masks_secret(leaked_repo, tmp_path):
    app, _ = leaked_repo
    out = tmp_path / "incident.md"
    assert tool(app, "report", "--output", str(out)).returncode == 0
    text = out.read_text()
    assert FAKE not in text and "Revoke or rotate" in text
