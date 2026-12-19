"""End-to-end tests for the review pipeline in demo mode.

Everything here runs offline with no API key: the demo model answers the
reviewer prompts with rule-based findings, so the tests can assert on the
exact issues planted in examples/sample_pr.diff.
"""

from pathlib import Path

import json

import pytest
from fastapi.testclient import TestClient

from review_agent.agents import SEVERITY_ORDER
from review_agent.api import app
from review_agent.cli import main
from review_agent.graph import run_review

SAMPLE_DIFF = (Path(__file__).parent.parent / "examples" / "sample_pr.diff")


@pytest.fixture(scope="module")
def result() -> dict:
    return run_review(SAMPLE_DIFF.read_text(encoding="utf-8"), demo=True,
                      source="sample")


@pytest.fixture(scope="module")
def findings(result) -> list[dict]:
    return result["review"]["findings"]


def test_demo_mode_is_flagged(result):
    assert result["demo"] is True


def test_sql_injection_is_found(findings):
    matches = [f for f in findings if "sql injection" in f["title"].lower()]
    assert matches, "planted SQL injection was not reported"
    assert matches[0]["severity"] == "critical"
    assert matches[0]["agent"] == "security"


def test_hardcoded_secret_is_found(findings):
    matches = [f for f in findings
               if "secret" in f["title"].lower()
               or "hardcoded" in f["title"].lower()]
    assert matches, "planted hardcoded API key was not reported"
    assert matches[0]["severity"] == "critical"


def test_eval_is_flagged(findings):
    matches = [f for f in findings if "eval" in f["title"].lower()]
    assert matches, "planted eval() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_exec_is_flagged():
    diff = (
        "diff --git a/app/plugins.py b/app/plugins.py\n"
        "--- a/app/plugins.py\n"
        "+++ b/app/plugins.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Plugin helpers."""\n'
        "+\n"
        "+\n"
        "+def run_plugin(code):\n"
        '+    """Run plugin code."""\n'
        "+    exec(code)\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert any("exec" in t for t in titles), "exec() call was not reported"


def test_verify_false_is_flagged():
    diff = (
        "diff --git a/app/profiles.py b/app/profiles.py\n"
        "--- a/app/profiles.py\n"
        "+++ b/app/profiles.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Profile service helpers."""\n'
        "+\n"
        "+\n"
        "+def fetch_profile(user_id):\n"
        '+    """Fetch the user profile."""\n'
        "+    return requests.get(\n"
        '+        f"https://api.example.com/users/{user_id}",\n'
        "+        verify=False,\n"
        "+    )\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "verify=false" in f["title"].lower()]
    assert matches, "verify=False call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_verify_false_in_sample_diff(findings):
    matches = [f for f in findings if "verify=false" in f["title"].lower()]
    assert matches, "planted verify=False call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_weak_hash_md5_is_flagged():
    diff = (
        "diff --git a/app/auth.py b/app/auth.py\n"
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Auth helpers."""\n'
        "+\n"
        "+\n"
        "+def hash_password(password):\n"
        '+    """Hash a password for storage."""\n'
        "+    return hashlib.md5(password.encode()).hexdigest()\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "weak hash" in f["title"].lower()]
    assert matches, "hashlib.md5() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_weak_hash_sha1_is_flagged():
    diff = (
        "diff --git a/app/auth.py b/app/auth.py\n"
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Auth helpers."""\n'
        "+\n"
        "+\n"
        "+def make_token(user_id):\n"
        '+    """Make a token for the user."""\n'
        "+    return hashlib.sha1(str(user_id).encode()).hexdigest()\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "weak hash" in f["title"].lower()]
    assert matches, "hashlib.sha1() call was not reported"
    assert matches[0]["severity"] == "high"


def test_weak_hash_in_sample_diff(findings):
    matches = [f for f in findings if "weak hash" in f["title"].lower()]
    assert matches, "planted hashlib.md5() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_debug_true_is_flagged():
    diff = (
        "diff --git a/app/server.py b/app/server.py\n"
        "--- a/app/server.py\n"
        "+++ b/app/server.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Server entry point."""\n'
        "+\n"
        "+\n"
        "+def run_dev_server(app):\n"
        '+    """Run the local development server."""\n'
        "+    app.run(debug=True)\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "debug mode" in f["title"].lower()]
    assert matches, "app.run(debug=True) was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_debug_true_in_sample_diff(findings):
    matches = [f for f in findings if "debug mode" in f["title"].lower()]
    assert matches, "planted debug=True call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_os_system_is_flagged():
    diff = (
        "diff --git a/app/avatars.py b/app/avatars.py\n"
        "--- a/app/avatars.py\n"
        "+++ b/app/avatars.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Avatar helpers."""\n'
        "+\n"
        "+\n"
        "+def convert_avatar(avatar_path):\n"
        '+    """Convert an uploaded avatar to PNG."""\n'
        '+    os.system(f"convert {avatar_path} /tmp/avatar.png")\n'
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "os.system" in f["title"].lower()]
    assert matches, "os.system() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_os_system_in_sample_diff(findings):
    matches = [f for f in findings if "os.system" in f["title"].lower()]
    assert matches, "planted os.system() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_random_token_is_flagged():
    diff = (
        "diff --git a/app/auth.py b/app/auth.py\n"
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Auth helpers."""\n'
        "+\n"
        "+\n"
        "+def make_reset_token(user_id):\n"
        '+    """Create a password reset token for the user."""\n'
        "+    reset_token = random.randint(100000, 999999)\n"
        "+    return reset_token\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "predictable randomness" in f["title"].lower()]
    assert matches, "random.randint() reset token was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_random_token_in_sample_diff(findings):
    matches = [f for f in findings
               if "predictable randomness" in f["title"].lower()]
    assert matches, "planted random.randint() token was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_secrets_token_and_plain_random_are_not_flagged():
    diff = (
        "diff --git a/app/auth.py b/app/auth.py\n"
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -0,0 +1,10 @@\n"
        '+"""Auth helpers."""\n'
        "+\n"
        "+\n"
        "+def make_reset_token(user_id):\n"
        '+    """Create a password reset token for the user."""\n'
        "+    reset_token = secrets.token_urlsafe(32)\n"
        "+    return reset_token\n"
        "+\n"
        "+\n"
        "+def pick_sample(rows):\n"
        '+    """Pick a random row for the daily sample."""\n'
        "+    return random.choice(rows)\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("predictable randomness" in t for t in titles), \
        "secrets.token_urlsafe() / non-security random.choice() was " \
        "wrongly flagged"


def test_mktemp_is_flagged():
    diff = (
        "diff --git a/app/exports.py b/app/exports.py\n"
        "--- a/app/exports.py\n"
        "+++ b/app/exports.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Export helpers."""\n'
        "+\n"
        "+\n"
        "+def export_path():\n"
        '+    """Return a path for the export file."""\n'
        '+    return tempfile.mktemp(suffix=".csv")\n'
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "mktemp" in f["title"].lower()]
    assert matches, "tempfile.mktemp() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_mktemp_in_sample_diff(findings):
    matches = [f for f in findings if "mktemp" in f["title"].lower()]
    assert matches, "planted tempfile.mktemp() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_named_temporary_file_is_not_flagged():
    diff = (
        "diff --git a/app/exports.py b/app/exports.py\n"
        "--- a/app/exports.py\n"
        "+++ b/app/exports.py\n"
        "@@ -0,0 +1,7 @@\n"
        '+"""Export helpers."""\n'
        "+\n"
        "+\n"
        "+def export_path():\n"
        '+    """Return a path for the export file."""\n'
        "+    with tempfile.NamedTemporaryFile(delete=False) as handle:\n"
        "+        return handle.name\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("mktemp" in title for title in titles), \
        "tempfile.NamedTemporaryFile() was wrongly flagged"


def test_request_without_timeout_is_flagged():
    diff = (
        "diff --git a/app/profiles.py b/app/profiles.py\n"
        "--- a/app/profiles.py\n"
        "+++ b/app/profiles.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Profile helpers."""\n'
        "+\n"
        "+\n"
        "+def fetch_profile(user_id):\n"
        '+    """Fetch the user profile."""\n'
        '+    return requests.get(f"https://example.com/users/{user_id}")\n'
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "without a timeout" in f["title"].lower()]
    assert matches, "requests.get() without a timeout was not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["agent"] == "bug_hunter"


def test_request_without_timeout_in_sample_diff(findings):
    matches = [f for f in findings
               if "without a timeout" in f["title"].lower()]
    assert matches, "sample diff avatar fetch has no timeout but was " \
        "not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["file"] == "app/users.py"


def test_request_with_timeout_is_not_flagged():
    diff = (
        "diff --git a/app/profiles.py b/app/profiles.py\n"
        "--- a/app/profiles.py\n"
        "+++ b/app/profiles.py\n"
        "@@ -0,0 +1,9 @@\n"
        '+"""Profile helpers."""\n'
        "+\n"
        "+\n"
        "+def fetch_profile(user_id):\n"
        '+    """Fetch the user profile."""\n'
        "+    return requests.get(\n"
        '+        f"https://example.com/users/{user_id}",\n'
        "+        timeout=10,\n"
        "+    )\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("without a timeout" in t for t in titles), \
        "requests.get() with timeout=10 was wrongly flagged"


def test_subprocess_run_list_is_not_flagged():
    diff = (
        "diff --git a/app/avatars.py b/app/avatars.py\n"
        "--- a/app/avatars.py\n"
        "+++ b/app/avatars.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Avatar helpers."""\n'
        "+\n"
        "+\n"
        "+def convert_avatar(avatar_path):\n"
        '+    """Convert an uploaded avatar to PNG."""\n'
        '+    subprocess.run(["convert", avatar_path, "/tmp/avatar.png"])\n'
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("os.system" in t for t in titles), \
        "subprocess.run() with an argument list was wrongly flagged"


def test_debug_false_is_not_flagged():
    diff = (
        "diff --git a/app/server.py b/app/server.py\n"
        "--- a/app/server.py\n"
        "+++ b/app/server.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Server entry point."""\n'
        "+\n"
        "+\n"
        "+def run_server(app):\n"
        '+    """Run the production server."""\n'
        "+    app.run(debug=False)\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("debug mode" in t for t in titles), \
        "debug=False was wrongly flagged"


def test_weak_hash_usedforsecurity_false_is_not_flagged():
    diff = (
        "diff --git a/app/files.py b/app/files.py\n"
        "--- a/app/files.py\n"
        "+++ b/app/files.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""File helpers."""\n'
        "+\n"
        "+\n"
        "+def checksum(data):\n"
        '+    """Checksum a file for change detection."""\n'
        "+    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("weak hash" in t for t in titles), \
        "md5 with usedforsecurity=False was wrongly flagged"


def test_strong_hash_is_not_flagged():
    diff = (
        "diff --git a/app/auth.py b/app/auth.py\n"
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Auth helpers."""\n'
        "+\n"
        "+\n"
        "+def hash_password(password):\n"
        '+    """Hash a password for storage."""\n'
        "+    return hashlib.sha256(password.encode()).hexdigest()\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("weak hash" in t for t in titles), \
        "hashlib.sha256() was wrongly flagged"


def test_open_without_context_manager_is_flagged():
    diff = (
        "diff --git a/app/notes.py b/app/notes.py\n"
        "--- a/app/notes.py\n"
        "+++ b/app/notes.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Note helpers."""\n'
        "+\n"
        "+\n"
        "+def read_notes(path):\n"
        '+    """Read notes from disk."""\n'
        "+    return open(path).read()\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "context manager" in f["title"].lower()]
    assert matches, "open() without a with statement was not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["agent"] == "bug_hunter"


def test_open_with_context_manager_is_not_flagged():
    diff = (
        "diff --git a/app/notes.py b/app/notes.py\n"
        "--- a/app/notes.py\n"
        "+++ b/app/notes.py\n"
        "@@ -0,0 +1,7 @@\n"
        '+"""Note helpers."""\n'
        "+\n"
        "+\n"
        "+def read_notes(path):\n"
        '+    """Read notes from disk."""\n'
        "+    with open(path) as handle:\n"
        "+        return handle.read()\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("context manager" in t for t in titles), \
        "open() inside a with statement was wrongly flagged"


def test_open_without_context_manager_in_sample_diff(findings):
    matches = [f for f in findings
               if "context manager" in f["title"].lower()]
    assert matches, "planted open() without a with statement was not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["file"] == "app/users.py"


def test_extractall_without_filter_is_flagged():
    diff = (
        "diff --git a/app/imports.py b/app/imports.py\n"
        "--- a/app/imports.py\n"
        "+++ b/app/imports.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"\"\"\"Import helpers.\"\"\"\n'
        "+\n"
        "+\n"
        "+def import_archive(archive_path, dest):\n"
        '+    \"\"\"Extract an uploaded archive into dest.\"\"\"\n'
        "+    tarfile.open(archive_path).extractall(dest)\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "extractall" in f["title"].lower()]
    assert matches, "extractall() without a filter was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["agent"] == "security"


def test_extractall_without_filter_in_sample_diff(findings):
    matches = [f for f in findings if "extractall" in f["title"].lower()]
    assert matches, "planted extractall() call was not reported"
    assert matches[0]["severity"] == "high"
    assert matches[0]["file"] == "app/users.py"


def test_extractall_with_data_filter_is_not_flagged():
    diff = (
        "diff --git a/app/imports.py b/app/imports.py\n"
        "--- a/app/imports.py\n"
        "+++ b/app/imports.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"\"\"\"Import helpers.\"\"\"\n'
        "+\n"
        "+\n"
        "+def import_archive(archive_path, dest):\n"
        '+    \"\"\"Extract an uploaded archive into dest.\"\"\"\n'
        "+    tarfile.open(archive_path).extractall(dest, filter='data')\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("extractall" in t for t in titles), \
        "extractall() with filter='data' was wrongly flagged"


def test_naive_utcnow_is_flagged():
    diff = (
        "diff --git a/app/clock.py b/app/clock.py\n"
        "--- a/app/clock.py\n"
        "+++ b/app/clock.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Clock helpers."""\n'
        "+\n"
        "+\n"
        "+def created_at():\n"
        '+    """Return the creation timestamp."""\n'
        "+    return datetime.utcnow()\n"
    )
    result = run_review(diff, demo=True)
    matches = [f for f in result["review"]["findings"]
               if "utcnow" in f["title"].lower()]
    assert matches, "datetime.utcnow() was not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["agent"] == "bug_hunter"


def test_naive_utcnow_in_sample_diff(findings):
    matches = [f for f in findings if "utcnow" in f["title"].lower()]
    assert matches, "planted datetime.utcnow() call was not reported"
    assert matches[0]["severity"] == "medium"
    assert matches[0]["file"] == "app/users.py"


def test_timezone_aware_now_is_not_flagged():
    diff = (
        "diff --git a/app/clock.py b/app/clock.py\n"
        "--- a/app/clock.py\n"
        "+++ b/app/clock.py\n"
        "@@ -0,0 +1,6 @@\n"
        '+"""Clock helpers."""\n'
        "+\n"
        "+\n"
        "+def created_at():\n"
        '+    """Return the creation timestamp."""\n'
        "+    return datetime.now(timezone.utc)\n"
    )
    result = run_review(diff, demo=True)
    titles = [f["title"].lower() for f in result["review"]["findings"]]
    assert not any("utcnow" in t or "naive" in t for t in titles), \
        "timezone-aware datetime.now(timezone.utc) was wrongly flagged"


def test_none_dereference_and_bare_except_are_found(findings):
    titles = " ".join(f["title"].lower() for f in findings)
    assert "none" in titles
    assert "bare except" in titles


def test_findings_are_ranked_by_severity(findings):
    ranks = [SEVERITY_ORDER[f["severity"]] for f in findings]
    assert ranks == sorted(ranks), "findings are not in severity order"
    assert findings[0]["severity"] == "critical"


def test_verdict_is_request_changes(result):
    assert result["review"]["verdict"] == "request changes"


def test_markdown_mentions_verdict_and_top_issue(result):
    markdown = result["markdown"]
    assert "Request changes" in markdown
    assert "SQL injection" in markdown


def test_clean_diff_is_approved():
    clean = (
        "diff --git a/app/math_utils.py b/app/math_utils.py\n"
        "--- a/app/math_utils.py\n"
        "+++ b/app/math_utils.py\n"
        "@@ -1,2 +1,5 @@\n"
        " def add(a, b):\n"
        '+    """Add two numbers and return the result."""\n'
        "     return a + b\n"
    )
    result = run_review(clean, demo=True)
    assert result["review"]["verdict"] == "approve"
    assert result["review"]["findings"] == []


def test_api_review_endpoint():
    client = TestClient(app)
    response = client.post(
        "/review",
        json={"diff": SAMPLE_DIFF.read_text(encoding="utf-8"),
              "demo": True, "source": "test"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["review"]["verdict"] == "request changes"
    assert payload["demo"] is True


def test_api_health_endpoint():
    client = TestClient(app)
    assert client.get("/health").json() == {"status": "ok"}


def test_min_severity_filters_findings(findings):
    result = run_review(SAMPLE_DIFF.read_text(encoding="utf-8"), demo=True,
                        min_severity="high")
    kept = result["review"]["findings"]
    assert kept, "expected at least the critical findings to survive"
    assert all(f["severity"] in ("critical", "high") for f in kept)
    assert len(kept) < len(findings), "filter dropped nothing"
    assert result["review"]["verdict"] == "request changes"


def test_min_severity_critical_only():
    result = run_review(SAMPLE_DIFF.read_text(encoding="utf-8"), demo=True,
                        min_severity="critical")
    kept = result["review"]["findings"]
    assert kept, "expected the planted critical findings to survive"
    assert all(f["severity"] == "critical" for f in kept)


def test_min_severity_rejects_unknown_level():
    with pytest.raises(ValueError):
        run_review("diff --git a/x b/x\n", demo=True, min_severity="blocker")


def test_api_min_severity():
    client = TestClient(app)
    response = client.post(
        "/review",
        json={"diff": SAMPLE_DIFF.read_text(encoding="utf-8"),
              "demo": True, "min_severity": "high"})
    assert response.status_code == 200
    kept = response.json()["review"]["findings"]
    assert kept and all(f["severity"] in ("critical", "high") for f in kept)


def test_api_min_severity_rejects_unknown_level():
    client = TestClient(app)
    response = client.post(
        "/review",
        json={"diff": "diff --git a/x b/x\n", "demo": True,
              "min_severity": "blocker"})
    assert response.status_code == 422


def test_cli_json_stdout_is_valid_json(capsys):
    code = main(["--diff", str(SAMPLE_DIFF), "--demo", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "request changes"
    assert payload["findings"]


def test_cli_json_output_file_matches_stdout(tmp_path, capsys):
    out = tmp_path / "review.json"
    code = main(["--diff", str(SAMPLE_DIFF), "--demo", "--json",
                 "--output", str(out)])
    assert code == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert written == printed
    assert written["verdict"] == "request changes"


def test_cli_markdown_output_file(tmp_path):
    out = tmp_path / "review.md"
    code = main(["--diff", str(SAMPLE_DIFF), "--demo",
                 "--output", str(out)])
    assert code == 0
    assert out.read_text(encoding="utf-8").startswith("## Code Review")


def test_cli_post_comment_without_pr_fails_fast(tmp_path, capsys):
    out = tmp_path / "review.md"
    code = main(["--diff", str(SAMPLE_DIFF), "--demo", "--post-comment",
                 "--output", str(out)])
    assert code == 1
    assert not out.exists(), "no review should run when --pr is missing"
    assert "--post-comment only works together with --pr" in \
        capsys.readouterr().err
