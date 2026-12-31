# CodeSentinel Quality Report (`report`)

- **Version:** 0.1.0
- **Scope:** `full-scan`
- **Files analyzed:** 3
- **Summary:** Analyzed 3 file(s) in full-scan mode. Found 9 issue(s): 1 critical, 5 high, 2 medium, 1 low, 0 informational.

## Findings

| ID | Severity | Confidence | Certainty | Category | Location | Title |
|---|---|---|---|---|---|---|
| `CS-SEC-001` | CRITICAL | high | likely | security | `examples/vulnerable_python.py:17` | Potential SQL injection via dynamic query formatting |
| `CS-LOG-001` | HIGH | high | likely | logic | `examples/buggy_typescript.ts:9` | Assignment inside conditional expression |
| `CS-LOG-002` | HIGH | high | confirmed | logic | `examples/vulnerable_python.py:22` | Always-truthy literal in boolean `or` condition |
| `CS-BUG-001` | HIGH | high | confirmed | bug | `examples/vulnerable_python.py:27` | Mutable default argument in 'append_tag()' |
| `CS-SEC-002` | HIGH | high | confirmed | security | `examples/vulnerable_python.py:33` | subprocess invoked with shell=True |
| `CS-SEC-003` | HIGH | medium | potential | security | `examples/buggy_typescript.ts:5` | Unsafe HTML sink (innerHTML / outerHTML / document.write) |
| `CS-BUG-002` | MEDIUM | high | likely | bug | `examples/buggy_typescript.ts:16` | Async callback inside Array.prototype.forEach() |
| `CS-ERR-001` | MEDIUM | high | likely | error_handling | `examples/buggy_typescript.ts:24` | Empty catch block silently swallows errors |
| `CS-MNT-001` | LOW | medium | potential | maintainability | `examples/buggy_typescript.ts:23` | Double assertion through unknown/any bypasses type checker |

### CS-SEC-001: Potential SQL injection via dynamic query formatting

- **Severity:** CRITICAL | **Confidence:** high | **Certainty:** likely | **Category:** security
- **Location:** `examples/vulnerable_python.py:17` (source: `python-ast`, rule: `PY-SEC-SQLI`)
- **Why it matters:** A SQL query appears to be built with string interpolation/concatenation instead of bound parameters.
- **Recommendation:** Use parameterized queries (e.g., `cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).
- **References:** https://cwe.mitre.org/data/definitions/89.html, https://docs.astral.sh/ruff/rules/hardcoded-sql-expression

```text
14: 
15: def find_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
16:     cursor = conn.cursor()
17:     cursor.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
18:     return cursor.fetchall()
19: 
20:
```

### CS-LOG-001: Assignment inside conditional expression

- **Severity:** HIGH | **Confidence:** high | **Certainty:** likely | **Category:** logic
- **Location:** `examples/buggy_typescript.ts:9` (source: `js-ts-builtin`, rule: `JS-LOGIC-ASSIGN-COND`)
- **Why it matters:** A single '=' inside `if (...)` assigns a value instead of comparing, which is a common logic bug.
- **Recommendation:** Use strict equality (`===`) unless assignment inside the condition is intentional and documented.

```text
6: }
7: 
8: export function checkStatus(status: string): boolean {
9:   if (status = "active") {
10:     return true;
11:   }
12:   return false;
```

### CS-LOG-002: Always-truthy literal in boolean `or` condition

- **Severity:** HIGH | **Confidence:** high | **Certainty:** confirmed | **Category:** logic
- **Location:** `examples/vulnerable_python.py:22` (source: `python-ast`, rule: `PY-LOGIC-TRUTHY-OR`)
- **Why it matters:** Literal 'owner' evaluates to True regardless of the comparison on the left (e.g., `if x == 'a' or 'b':`).
- **Recommendation:** Use `in` with a tuple/set (e.g., `if x in ('a', 'b'):`) or repeat the full comparison.

```text
19: 
20: 
21: def is_admin(role: str) -> bool:
22:     if role == "admin" or "owner":
23:         return True
24:     return False
25:
```

### CS-BUG-001: Mutable default argument in 'append_tag()'

- **Severity:** HIGH | **Confidence:** high | **Certainty:** confirmed | **Category:** bug
- **Location:** `examples/vulnerable_python.py:27` (source: `python-ast`, rule: `PY-BUG-MUTABLE-DEFAULT`)
- **Why it matters:** Mutable default values (list, dict, set) are created once at function definition time and shared across calls.
- **Recommendation:** Default to `None` and initialize a new collection inside the function body.
- **References:** https://docs.astral.sh/ruff/rules/mutable-argument-default

```text
24:     return False
25: 
26: 
27: def append_tag(tag: str, tags: list[str] = []) -> list[str]:
28:     tags.append(tag)
29:     return tags
30:
```

### CS-SEC-002: subprocess invoked with shell=True

- **Severity:** HIGH | **Confidence:** high | **Certainty:** confirmed | **Category:** security
- **Location:** `examples/vulnerable_python.py:33` (source: `python-ast`, rule: `PY-SEC-SHELL-TRUE`)
- **Why it matters:** Passing shell=True invokes a shell interpreter and enables command injection when inputs are untrusted.
- **Recommendation:** Pass command arguments as a list and set shell=False.
- **References:** https://cwe.mitre.org/data/definitions/78.html, https://docs.astral.sh/ruff/rules/subprocess-popen-with-shell-equals-true

```text
30: 
31: 
32: def run_ping(host: str) -> int:
33:     return subprocess.run(f"ping -c 1 {host}", shell=True, check=False).returncode
```

### CS-SEC-003: Unsafe HTML sink (innerHTML / outerHTML / document.write)

- **Severity:** HIGH | **Confidence:** medium | **Certainty:** potential | **Category:** security
- **Location:** `examples/buggy_typescript.ts:5` (source: `js-ts-builtin`, rule: `JS-SEC-XSS-DOM`)
- **Why it matters:** Writing dynamic data to raw HTML sinks can introduce cross-site scripting (XSS) vulnerabilities.
- **Recommendation:** Use textContent for plain text or sanitize untrusted HTML with a vetted sanitizer such as DOMPurify.
- **References:** https://cwe.mitre.org/data/definitions/79.html

```text
2: // Do not execute in production.
3: 
4: export function renderComment(target: HTMLElement, userHtml: string): void {
5:   target.innerHTML = userHtml;
6: }
7: 
8: export function checkStatus(status: string): boolean {
```

### CS-BUG-002: Async callback inside Array.prototype.forEach()

- **Severity:** MEDIUM | **Confidence:** high | **Certainty:** likely | **Category:** bug
- **Location:** `examples/buggy_typescript.ts:16` (source: `js-ts-builtin`, rule: `JS-BUG-ASYNC-FOREACH`)
- **Why it matters:** forEach() ignores returned Promises, so awaited work completes out of order and rejections may go unhandled.
- **Recommendation:** Use `for (const item of items) { await ... }` for sequential work or `await Promise.all(items.map(...))` for concurrent work.

```text
13: }
14: 
15: export async function processItems(items: string[], work: (s: string) => Promise<void>): Promise<void> {
16:   items.forEach(async (item) => {
17:     await work(item);
18:   });
19: }
```

### CS-ERR-001: Empty catch block silently swallows errors

- **Severity:** MEDIUM | **Confidence:** high | **Certainty:** likely | **Category:** error_handling
- **Location:** `examples/buggy_typescript.ts:24` (source: `js-ts-builtin`, rule: `JS-ERR-EMPTY-CATCH`)
- **Why it matters:** An empty `catch` block discards runtime exceptions without logging, recovery, or rethrowing.
- **Recommendation:** Log the error with context, return a typed fallback explicitly, or rethrow the exception.

```text
21: export function safeLookup(value: string): string {
22:   try {
23:     return JSON.parse(value) as any;
24:   } catch (err) {}
25:   return "";
26: }
```

### CS-MNT-001: Double assertion through unknown/any bypasses type checker

- **Severity:** LOW | **Confidence:** medium | **Certainty:** potential | **Category:** maintainability
- **Location:** `examples/buggy_typescript.ts:23` (source: `yaml-rules`, rule: `TS-BUG-ANY-CAST-001`)
- **Why it matters:** Casting via 'as unknown as' or 'as any' defeats static type guarantees and can mask runtime mismatches.
- **Recommendation:** Prefer explicit type guards, narrowed interfaces, or schema validation (e.g., Zod) at system boundaries.

```text
20: 
21: export function safeLookup(value: string): string {
22:   try {
23:     return JSON.parse(value) as any;
24:   } catch (err) {}
25:   return "";
26: }
```

## Regression Test Plan

### Changed Files Without Matching Test File
- `examples/buggy_typescript.ts`
- `examples/clean_python.py`
- `examples/vulnerable_python.py`

### Recommended Scenarios
- **TP-001** (`critical`, `security`) — **Verify fix for CS-SEC-001: Potential SQL injection via dynamic query formatting** (`examples/vulnerable_python.py`): Guards against security risk at examples/vulnerable_python.py:17.
  - Input containing quotes/SQL metacharacters (e.g., `' OR '1'='1`) must be treated strictly as literal data.
  - Empty and oversized parameter values return expected validation errors.
- **TP-002** (`high`, `regression`) — **Verify fix for CS-LOG-001: Assignment inside conditional expression** (`examples/buggy_typescript.ts`): Guards against logic risk at examples/buggy_typescript.ts:9.
  - Add a focused test exercising the code path around examples/buggy_typescript.ts:9.
- **TP-003** (`high`, `regression`) — **Verify fix for CS-LOG-002: Always-truthy literal in boolean `or` condition** (`examples/vulnerable_python.py`): Guards against logic risk at examples/vulnerable_python.py:22.
  - Add a focused test exercising the code path around examples/vulnerable_python.py:22.
- **TP-004** (`high`, `regression`) — **Verify fix for CS-BUG-001: Mutable default argument in 'append_tag()'** (`examples/vulnerable_python.py`): Guards against bug risk at examples/vulnerable_python.py:27.
  - Calling the function twice without arguments must not leak state between calls.
- **TP-005** (`high`, `security`) — **Verify fix for CS-SEC-002: subprocess invoked with shell=True** (`examples/vulnerable_python.py`): Guards against security risk at examples/vulnerable_python.py:33.
  - Crafted shell/code metacharacters must never execute outside intended arguments.
- **TP-006** (`high`, `security`) — **Verify fix for CS-SEC-003: Unsafe HTML sink (innerHTML / outerHTML / document.write)** (`examples/buggy_typescript.ts`): Guards against security risk at examples/buggy_typescript.ts:5.
  - Add a focused test exercising the code path around examples/buggy_typescript.ts:5.
- **TP-007** (`medium`, `regression`) — **Verify fix for CS-BUG-002: Async callback inside Array.prototype.forEach()** (`examples/buggy_typescript.ts`): Guards against bug risk at examples/buggy_typescript.ts:16.
  - Verify awaited side effects actually complete and rejected promises are surfaced.
- **TP-008** (`medium`, `regression`) — **Verify fix for CS-ERR-001: Empty catch block silently swallows errors** (`examples/buggy_typescript.ts`): Guards against error_handling risk at examples/buggy_typescript.ts:24.
  - Simulate downstream exception and assert it is logged, handled, or re-raised appropriately.
- **TP-009** (`low`, `regression`) — **Verify fix for CS-MNT-001: Double assertion through unknown/any bypasses type checker** (`examples/buggy_typescript.ts`): Guards against maintainability risk at examples/buggy_typescript.ts:23.
  - Add a focused test exercising the code path around examples/buggy_typescript.ts:23.
- **TP-010** (`medium`, `unit`) — **Add baseline unit tests for examples/buggy_typescript.ts** (`examples/buggy_typescript.ts`): No matching existing test file was discovered for this changed module.
  - Cover primary happy-path behavior.
  - Cover empty/null/boundary inputs and expected error responses.
- **TP-011** (`medium`, `unit`) — **Add baseline unit tests for examples/clean_python.py** (`examples/clean_python.py`): No matching existing test file was discovered for this changed module.
  - Cover primary happy-path behavior.
  - Cover empty/null/boundary inputs and expected error responses.
- **TP-012** (`medium`, `unit`) — **Add baseline unit tests for examples/vulnerable_python.py** (`examples/vulnerable_python.py`): No matching existing test file was discovered for this changed module.
  - Cover primary happy-path behavior.
  - Cover empty/null/boundary inputs and expected error responses.

> Tests were NOT executed automatically by CodeSentinel (read-only safety mode).
> Review and run relevant test suites manually after validating repository trust.

## Analyzer Status

| Tool | Kind | Status | Executed | Findings | Notes |
|---|---|---|---|---|---|
| `python-ast` | builtin | completed | yes | 4 | Parsed 2 Python file(s) with AST. |
| `js-ts-builtin` | builtin | completed | yes | 4 | Analyzed 1 JS/TS file(s) with comment-aware built-in checks. |
| `yaml-rules` | builtin | completed | yes | 1 | Applied 14 declarative YAML rule(s). |
| `secret-scanner` | builtin | completed | yes | 0 | Scanned 3 file(s) for hardcoded secrets. |
| `ruff` | external | completed | yes | 3 | Checked 2 Python file(s) with ruff. |
| `bandit` | external | missing | no | 0 | bandit is not installed on system PATH. (`pip install bandit`) |
| `eslint` | external | skipped | no | 0 | Skipped eslint for TypeScript files in safe mode (--no-config-lookup has no TS parser). Built-in JS/TS analyzer still checked them. |
| `tsc` | external | missing | no | 0 | tsc is not installed on system PATH. (`npm install -g typescript`) |
| `semgrep` | external | disabled | no | 0 | Disabled via configuration. |
| `ai-provider` | ai_provider | disabled | no | 0 | External AI analysis disabled (running in local static-analysis mode). |

## Transparent Limitations

- Static analysis cannot prove absence of bugs or discover all business-logic vulnerabilities.
- JavaScript/TypeScript built-in checks are pattern-based without full cross-file type/dataflow resolution.
- Optional external tools (ruff, bandit, eslint, tsc, semgrep) run only when installed on PATH.
- Default mode is read-only and never executes target repository code, tests, or repo ESLint/TS configs.
