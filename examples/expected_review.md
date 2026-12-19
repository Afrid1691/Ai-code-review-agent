## Code Review — sample

**Verdict: Request changes**

This change needs work before it merges: 2 critical, 10 high, 3 medium, 3 low finding(s) across the three reviewers. The most urgent item is "Hardcoded secret committed to source code" in app/config.py. Fix the critical and high severity items, address or reply to the rest, and the change should be in good shape for another pass.

**Findings:** 18 (2 critical, 10 high, 3 medium, 3 low)

### 1. [CRITICAL] Hardcoded secret committed to source code
*app/config.py:8 — reported by Security*

The API_KEY is assigned a literal value in the source. Anyone with repo access (and anyone the repo leaks to) now has the credential, and it lives in git history even after it is removed.

**Suggested fix:** Read the value from an environment variable or a secrets manager, and rotate the exposed credential.

### 2. [CRITICAL] SQL injection via string-formatted query
*app/users.py:20 — reported by Security*

The query is built by formatting user-controlled values directly into the SQL string. An attacker can break out of the quoted value and run arbitrary SQL.

**Suggested fix:** Use a parameterized query: cursor.execute("SELECT ... WHERE name = %s", (name,)) and let the database driver handle escaping.

### 3. [HIGH] Possible None dereference: return value used without a None check
*app/users.py:26 — reported by Bug Hunter*

`user` comes from a function that returns None when there is no result, and it is dereferenced on the next line with no `if user` guard. A missing record turns into an AttributeError at runtime.

**Suggested fix:** Check for None first: `if user is None: ...` and handle the missing case explicitly.

### 4. [HIGH] Bare except clause swallows all errors
*app/users.py:35 — reported by Bug Hunter*

A bare `except:` catches everything, including KeyboardInterrupt and real bugs, and the empty handler hides the failure completely. Callers see a normal return and have no way to tell something went wrong.

**Suggested fix:** Catch the specific exceptions you expect (for example ValueError or requests.RequestException), log the error, and re-raise or return an explicit failure value.

### 5. [HIGH] Dynamic code execution with eval()
*app/users.py:41 — reported by Security*

eval() and exec() run whatever string they are given as Python code, so any value that reaches them from outside the codebase becomes arbitrary code execution.

**Suggested fix:** Do not evaluate caller-supplied strings. Parse the input into a fixed set of operations instead (for example a mapping of named filters), or use ast.literal_eval for plain data.

### 6. [HIGH] TLS verification disabled with verify=False
*app/users.py:48 — reported by Security*

Disabling certificate verification turns an HTTPS request into a plain-text one for anyone in the middle: a man-in-the-middle can read or rewrite the request and the response, including any credentials it carries.

**Suggested fix:** Remove verify=False and let the client verify the server's certificate. If the server uses a private CA, pass its certificate bundle with verify=<path> instead.

### 7. [HIGH] Weak hash function hashlib.md5()
*app/users.py:60 — reported by Security*

MD5 and SHA-1 are broken for security use: collisions can be crafted cheaply, so a password or token hashed with hashlib.md5() can be attacked far faster than its digest length suggests.

**Suggested fix:** Hash passwords with a slow, salted password hash such as bcrypt, scrypt, or argon2. For non-security checksums, keep the weak hash but pass usedforsecurity=False to say so explicitly.

### 8. [HIGH] Debug mode enabled with debug=True
*app/users.py:65 — reported by Security*

Running a web server with debug=True turns on the interactive debugger and the automatic reloader. The debugger exposes a code-execution console to anyone who can reach the server, and tracebacks leak internals.

**Suggested fix:** Disable debug mode outside local development: read the flag from an environment variable and keep it off in every deployed environment.

### 9. [HIGH] Command execution with os.system()
*app/users.py:70 — reported by Security*

os.system() runs the string through a shell, so any interpolated value becomes a command-injection risk: a path or filename containing shell metacharacters can run an arbitrary command with the process's privileges.

**Suggested fix:** Use subprocess.run() with a list of arguments instead, so no shell interprets the values.

### 10. [HIGH] Predictable randomness for a security value: random.randint()
*app/users.py:75 — reported by Security*

The random module is a Mersenne Twister seeded for simulation, not security: its outputs can be predicted from earlier values, so a token, password, or one-time code built with it can be guessed by an attacker who collects a few samples.

**Suggested fix:** Use the secrets module instead, for example secrets.token_urlsafe(32) for tokens or secrets.randbelow(1000000) for numeric codes; it draws from the operating system's cryptographic randomness.

### 11. [HIGH] Insecure temporary file with tempfile.mktemp()
*app/users.py:81 — reported by Security*

tempfile.mktemp() only invents a name and does not create the file, so between choosing the path and opening it an attacker can predict the name and pre-create it (or a symlink at it) and redirect the write to a file they control.

**Suggested fix:** Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead: both create the file atomically with safe permissions, so there is no window for another process to claim the path first.

### 12. [HIGH] Archive extraction with extractall() and no path filter
*app/users.py:87 — reported by Security*

extractall() trusts the member names inside the archive. A crafted tar can contain ../ or absolute paths (or symlinks pointing outside the destination), so extracting an uploaded archive this way can overwrite files anywhere the process can write.

**Suggested fix:** Pass filter='data' to tarfile's extractall() (Python 3.12+) so dangerous members are rejected, or validate that every member's resolved path stays inside the destination directory before extracting it.

### 13. [MEDIUM] HTTP request without a timeout: requests.get()
*app/users.py:46 — reported by Bug Hunter*

requests waits forever by default, so a hung or slow server blocks this call (and whatever thread or worker is running it) indefinitely instead of failing and letting the caller recover.

**Suggested fix:** Pass an explicit timeout, for example timeout=10, sized to what the endpoint should reasonably take, and handle requests.Timeout where the call is made.

### 14. [MEDIUM] File opened without a context manager
*app/users.py:54 — reported by Bug Hunter*

open() outside a with statement leaves the file handle to be closed by the garbage collector, which may run late or never in a long-lived process, and an exception between the open and the close leaks the handle outright.

**Suggested fix:** Open the file with a context manager: with open(path) as f: ... so the handle is closed as soon as the block exits, even when an error is raised.

### 15. [MEDIUM] Naive UTC timestamp with datetime.utcnow()
*app/users.py:92 — reported by Bug Hunter*

datetime.utcnow() returns a naive datetime with no timezone attached, even though the value is in UTC. Comparing or subtracting it against timezone-aware datetimes raises TypeError, and any code that later assumes local time silently shifts the timestamp. Both methods are also deprecated since Python 3.12.

**Suggested fix:** Use timezone-aware values instead: datetime.now(timezone.utc) for the current time, or datetime.fromtimestamp(ts, tz=timezone.utc) for a Unix timestamp.

### 16. [LOW] Public function 'find_users_by_name' has no docstring
*app/users.py:18 — reported by Style & Quality*

Public functions without a docstring force readers to reverse-engineer the contract from the body, which slows down every future change.

**Suggested fix:** Add a one-line docstring that says what the function returns and when it returns None or raises.

### 17. [LOW] Public function 'get_user_email' has no docstring
*app/users.py:24 — reported by Style & Quality*

Public functions without a docstring force readers to reverse-engineer the contract from the body, which slows down every future change.

**Suggested fix:** Add a one-line docstring that says what the function returns and when it returns None or raises.

### 18. [LOW] Debug print left in production code
*app/users.py:33 — reported by Style & Quality*

A print() call writes straight to stdout, bypassing the logging setup and making the output impossible to filter or silence in production.

**Suggested fix:** Use the module logger (logger.debug/info) instead.
