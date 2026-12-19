# Changelog

All notable changes to the AI Code Review Agent, newest first.

## 2026-12-19

- New demo-mode bug rule: the Bug Hunter now flags naive UTC
  timestamps from `datetime.utcnow()` and
  `datetime.utcfromtimestamp()` as a medium-severity finding. Both
  return a datetime with no timezone attached (and are deprecated
  since Python 3.12), so comparing them with timezone-aware values
  raises `TypeError` and code that assumes local time silently
  shifts the timestamp. Guidance points to
  `datetime.now(timezone.utc)` and
  `datetime.fromtimestamp(ts, tz=timezone.utc)`.
- Planted a `datetime.utcnow()` creation stamp in
  `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 18 findings: 2 critical,
  10 high, 3 medium, 3 low).
- Added tests: a standalone diff with `datetime.utcnow()` is
  flagged as a medium-severity Bug Hunter finding, the planted
  sample-diff call is caught too, and timezone-aware
  `datetime.now(timezone.utc)` is not flagged.
- README and the Bug Hunter prompt now mention the new rule, and
  the README example counts were corrected to match the sample.

## 2026-12-17

- New demo-mode security rule: the Security reviewer now flags
  archive extraction with `extractall()` and no `filter=` as a
  high-severity finding. A crafted tar can carry `../` or absolute
  member paths (or symlinks pointing outside the destination), so
  extracting an uploaded archive that way can overwrite files
  anywhere the process can write. Guidance points to
  `filter='data'` (Python 3.12+) or validating that every member's
  resolved path stays inside the destination.
- Planted an `archive.extractall(...)` import helper in
  `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 17 findings: 2 critical,
  10 high, 2 medium, 3 low).
- Added tests: a standalone diff with `extractall()` and no filter
  is flagged as a high-severity Security finding, the planted
  sample-diff call is caught too, and `extractall(dest,
  filter='data')` is not flagged.
- README and the Security prompt now mention the new rule.

## 2026-12-15

- New demo-mode security rule: the Security reviewer now flags
  `tempfile.mktemp()` as a high-severity finding. It only invents a
  predictable path without creating the file, so another process can
  pre-create that path (or a symlink at it) before it is opened.
  Guidance points to `tempfile.NamedTemporaryFile()` or
  `tempfile.mkstemp()`, which create the file atomically.
- Planted a `tempfile.mktemp()` export path in
  `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 16 findings: 2 critical, 9 high,
  2 medium, 3 low).
- Added tests: a standalone diff with `tempfile.mktemp()` is flagged
  as a high-severity Security finding, the planted sample-diff call
  is caught too, and `tempfile.NamedTemporaryFile()` is not flagged.
- README and the Security prompt now mention the new rule.

## 2026-12-13

- New demo-mode security rule: the Security reviewer now flags
  predictable randomness — `random.randint()`, `random.choice()` and
  friends used for a token, password, secret, OTP, session, or API
  key — as a high-severity finding, with guidance to use the
  `secrets` module (`secrets.token_urlsafe()`,
  `secrets.randbelow()`) instead. Non-security uses of `random`
  (sampling, shuffling) are not flagged.
- Planted a `random.randint()` password reset token in
  `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 15 findings: 2 critical, 8 high,
  2 medium, 3 low).
- Added tests: a standalone diff with a `random.randint()` reset
  token is flagged as a high-severity Security finding, the planted
  sample-diff token is caught too, and `secrets.token_urlsafe()` plus
  a non-security `random.choice()` are not flagged.
- README and the Security prompt now mention the new rule.

## 2026-12-11

- New demo-mode bug rule: the Bug Hunter now flags `requests.*` HTTP
  calls made without a `timeout=` as a medium-severity finding, with
  guidance to pass an explicit timeout so a hung server cannot block
  the caller forever. The check reads multi-line calls, so a
  `timeout=` on a later line of the call still counts.
- The sample diff's avatar fetch already made a `requests.get()` call
  with no timeout, so `examples/expected_review.md` now reports it
  (14 findings: 2 critical, 7 high, 2 medium, 3 low).
- Added tests: a standalone diff with `requests.get()` and no timeout
  is flagged as a medium-severity Bug Hunter finding, the sample
  diff's avatar fetch is caught too, and a multi-line call with
  `timeout=10` is not flagged.
- README and the Bug Hunter prompt now mention the new rule.

## 2026-12-09

- New demo-mode security rule: the Security reviewer now flags shell
  command execution with `os.system()` as a high-severity finding,
  with guidance to use `subprocess.run()` with a list of arguments
  instead so no shell interprets the values.
- Planted an `os.system(f"convert {avatar_path} ...")` call in
  `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 13 findings: 2 critical, 7 high,
  1 medium, 3 low).
- Added tests: the planted `os.system()` is caught as a high-severity
  Security finding, a standalone diff with `os.system()` is flagged
  too, and `subprocess.run()` with an argument list is not flagged.
- README: the Security reviewer description and the sample-diff
  walkthrough now mention the new rule.

## 2026-12-07

- New demo-mode security rule: the Security reviewer now flags a web
  server started with `debug=True` as a high-severity finding, with
  guidance to read the flag from an environment variable and keep it
  off in every deployed environment.
- Planted an `app.run(debug=True)` call in `examples/sample_pr.diff`
  and refreshed `examples/expected_review.md` (now 12 findings: 2
  critical, 6 high, 1 medium, 3 low).
- Added tests: the planted `debug=True` is caught as a high-severity
  Security finding, a standalone diff with `app.run(debug=True)` is
  flagged too, and `debug=False` is not flagged.
- README: the Security reviewer description and the sample-diff
  walkthrough now mention the new rule.

## 2026-12-05

- New demo-mode security rule: the Security reviewer now flags weak
  hashing with `hashlib.md5()` and `hashlib.sha1()` as a high-severity
  finding, with guidance to use a slow, salted password hash (bcrypt,
  scrypt, or argon2). `usedforsecurity=False` marks a non-security
  checksum and is not flagged, and `hashlib.sha256()` is not flagged.
- Planted a `hashlib.md5()` password hash in `examples/sample_pr.diff`
  and refreshed `examples/expected_review.md` (now 11 findings: 2
  critical, 5 high, 1 medium, 3 low).
- Added tests: the planted `md5()` is caught as a high-severity
  Security finding, a standalone diff with `sha1()` is flagged too,
  and `md5(..., usedforsecurity=False)` and `sha256()` are not flagged.
- README: the Security reviewer description and the sample-diff
  walkthrough now mention the new rule.

## 2026-12-03

- Fixed `--output` writing Markdown even when `--json` was set: the
  output file now holds exactly what `--json` prints (the JSON review),
  and Markdown otherwise. `--post-comment` without `--pr` now fails
  immediately, before the diff is fetched or the review runs, instead
  of erroring out after the review finished.
- Added CLI tests: `--json` stdout parses as JSON, `--json --output`
  writes the same JSON it prints, plain `--output` still writes
  Markdown, and `--post-comment` without `--pr` exits without running
  a review.
- README: the CLI examples now show `--json --output review.json`.

## 2026-12-01

- New demo-mode bug rule: the Bug Hunter now flags files opened with
  `open()` outside a `with` statement as a medium-severity finding,
  with guidance to use a context manager so the handle is closed even
  when an error is raised.
- Planted an unclosed `open()` call in `examples/sample_pr.diff` and
  refreshed `examples/expected_review.md` (now 10 findings: 2 critical,
  4 high, 1 medium, 3 low).
- Added tests: the planted `open()` is caught as a medium-severity
  Bug Hunter finding, a standalone diff with `open()` is flagged too,
  and `open()` inside a `with` statement is not flagged.
- README: the Bug Hunter description and the sample-diff walkthrough
  now mention the new rule.

## 2026-11-29

- New demo-mode security rule: the Security reviewer now flags HTTP
  requests made with `verify=False` as a high-severity finding, with
  guidance to verify the server's certificate (or pass a private CA
  bundle) instead of disabling TLS verification.
- Planted a `verify=False` call in `examples/sample_pr.diff` and
  refreshed `examples/expected_review.md` (now 9 findings: 2 critical,
  4 high, 3 low).
- Added tests: the planted `verify=False` is caught as a high-severity
  Security finding, and a standalone diff with `verify=False` is
  flagged too.
- README: the Security reviewer description and the sample-diff
  walkthrough now mention the new rule.

## 2026-11-27

- New demo-mode security rule: the Security reviewer now flags dynamic
  code execution with `eval()` and `exec()` as a high-severity finding,
  with guidance to parse caller input into a fixed set of operations
  (or use `ast.literal_eval` for plain data) instead of evaluating it.
- Planted an `eval()` call in `examples/sample_pr.diff` and refreshed
  `examples/expected_review.md` (now 8 findings: 2 critical, 3 high,
  3 low).
- Added tests: the planted `eval()` is caught as a high-severity
  Security finding, and a standalone diff with `exec()` is flagged too.
- README: the Security reviewer description and the sample-diff
  walkthrough now mention the new rule.

## 2026-11-25

- Added a `--min-severity` CLI filter (and matching `min_severity`
  field on `POST /review`): only findings at the given severity or
  above are reported, and the verdict follows the filtered set.
- Added a GitHub Actions CI workflow running the test suite on
  Python 3.11 and 3.12.
- Added the MIT license.
- Added README badges (CI status, Python version, license).
