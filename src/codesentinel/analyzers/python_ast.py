"""Deterministic Python AST analyzer focusing on high-signal bugs and security issues."""

from __future__ import annotations

import ast
from typing import Any

from codesentinel.analyzers.base import (
    AnalyzerContext,
    AnalyzerResult,
    BaseAnalyzer,
    SourceFile,
    is_line_in_scope,
)
from codesentinel.models.finding import (
    Category,
    Certainty,
    Confidence,
    Finding,
    Severity,
    ToolStatus,
)
from codesentinel.utils.fs import extract_snippet

_SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "alter ", "where ")
_TERMINAL_STMTS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_dynamic_sql_expr(node: ast.AST) -> bool:
    """Detect f-strings, %, .format(), or + concatenation containing SQL keywords."""
    if isinstance(node, ast.JoinedStr):
        literal = " ".join(
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
        has_expr = any(isinstance(v, ast.FormattedValue) for v in node.values)
        return has_expr and any(kw in literal.lower() for kw in _SQL_KEYWORDS)
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, (ast.Add, ast.Mod))
        and isinstance(node.left, ast.Constant)
        and isinstance(node.left.value, str)
    ):
        left_lower = node.left.value.lower()
        if any(kw in left_lower for kw in _SQL_KEYWORDS):
            return not isinstance(node.right, ast.Constant)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        return any(kw in node.func.value.value.lower() for kw in _SQL_KEYWORDS)
    return False


def _is_none_check(test: ast.AST) -> tuple[str | None, bool]:
    """Return (var_name, checks_is_none) for simple `x is None` / `x is not None` tests."""
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
        and isinstance(test.left, ast.Name)
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value is None
    ):
        if isinstance(test.ops[0], ast.Is):
            return test.left.id, True
        if isinstance(test.ops[0], ast.IsNot):
            return test.left.id, False
    return None, False


def _block_always_exits(stmts: list[ast.stmt]) -> bool:
    return any(isinstance(s, _TERMINAL_STMTS) for s in stmts)


def _references_attr_or_subscript(node: ast.AST, var_name: str) -> list[int]:
    """Find line numbers where `var_name.<attr>` or `var_name[...]` is accessed."""
    hits: list[int] = []

    class _Finder(ast.NodeVisitor):
        def visit_FunctionDef(self, _n: ast.FunctionDef) -> None:
            return

        def visit_AsyncFunctionDef(self, _n: ast.AsyncFunctionDef) -> None:
            return

        def visit_Lambda(self, _n: ast.Lambda) -> None:
            return

        def visit_Attribute(self, n: ast.Attribute) -> None:
            if isinstance(n.value, ast.Name) and n.value.id == var_name:
                hits.append(n.lineno)
            self.generic_visit(n)

        def visit_Subscript(self, n: ast.Subscript) -> None:
            if isinstance(n.value, ast.Name) and n.value.id == var_name:
                hits.append(n.lineno)
            self.generic_visit(n)

    _Finder().visit(node)
    return hits


def _var_reassigned(stmt: ast.stmt, var_name: str) -> bool:
    if isinstance(stmt, ast.Assign):
        return any(isinstance(t, ast.Name) and t.id == var_name for t in stmt.targets)
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return stmt.target.id == var_name
    if isinstance(stmt, ast.NamedExpr):
        return stmt.target.id == var_name
    return False


def _var_guarded_in_test(test: ast.AST, var_name: str) -> bool:
    name, checks_none = _is_none_check(test)
    if name == var_name and not checks_none:
        return True
    return isinstance(test, ast.Name) and test.id == var_name


class _PythonASTVisitor(ast.NodeVisitor):
    """Collects high-precision findings for a single Python module."""

    def __init__(self, src: SourceFile, *, diff_only: bool, context_lines: int) -> None:
        self.src = src
        self.diff_only = diff_only
        self.context_lines = context_lines
        self.findings: list[Finding] = []
        self._in_async = False
        self._async_funcs: set[str] = set()
        self._seen_keys: set[tuple[str, int]] = set()

    def _collect_async_funcs(self, tree: ast.Module) -> None:
        # Only collect module-level async functions to avoid colliding with class method names.
        for stmt in tree.body:
            if isinstance(stmt, ast.AsyncFunctionDef):
                self._async_funcs.add(stmt.name)

    def _branch_reassigned_vars(self, stmts: list[ast.stmt], tracked: set[str]) -> set[str]:
        found: set[str] = set()
        for stmt in stmts:
            for var_name in tracked:
                if _var_reassigned(stmt, var_name):
                    found.add(var_name)
        return found

    def _add(
        self,
        *,
        rule_id: str,
        category: Category,
        severity: Severity,
        confidence: Confidence,
        certainty: Certainty,
        title: str,
        description: str,
        line: int,
        recommendation: str,
        references: list[str] | None = None,
    ) -> None:
        if not is_line_in_scope(self.src, line, diff_only=self.diff_only):
            return
        key = (rule_id, line)
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        self.findings.append(
            Finding(
                id="CS-PY-TMP",
                category=category,
                severity=severity,
                confidence=confidence,
                certainty=certainty,
                title=title,
                description=description,
                file=self.src.rel_path,
                line=line,
                evidence=extract_snippet(self.src.content, line, self.context_lines),
                recommendation=recommendation,
                source="python-ast",
                rule_id=rule_id,
                references=references or [],
            )
        )

    def inspect(self, tree: ast.Module) -> list[Finding]:
        self._collect_async_funcs(tree)
        self.visit(tree)
        return self.findings

    def _check_block_flow(self, stmts: list[ast.stmt]) -> None:
        # 1) Unreachable statements after unconditional terminal statement.
        for idx, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, _TERMINAL_STMTS):
                next_stmt = stmts[idx + 1]
                self._add(
                    rule_id="PY-BUG-UNREACHABLE",
                    category=Category.LOGIC,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    certainty=Certainty.CONFIRMED,
                    title="Unreachable code after control-flow exit",
                    description="Statements following return, raise, break, or continue in the same block will never execute.",
                    line=next_stmt.lineno,
                    recommendation="Remove the dead code or fix the surrounding conditional branch.",
                )
                break

        # 2) Conservative None-dereference tracking.
        known_none: dict[str, int] = {}
        for stmt in stmts:
            # Check dereference before reassignment (skip simple `if x is not None:` guards).
            if isinstance(stmt, ast.If):
                var_name, checks_none = _is_none_check(stmt.test)
                if var_name and not checks_none:
                    pass
                else:
                    for tracked in list(known_none):
                        if not _var_guarded_in_test(stmt.test, tracked):
                            for line in _references_attr_or_subscript(stmt.test, tracked):
                                self._add(
                                    rule_id="PY-BUG-NONE-DEREF",
                                    category=Category.BUG,
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    certainty=Certainty.LIKELY,
                                    title=f"Potential None dereference on '{tracked}'",
                                    description=f"Variable '{tracked}' may be None (from line {known_none[tracked]}) before attribute or subscript access.",
                                    line=line,
                                    recommendation=f"Guard '{tracked}' with `if {tracked} is not None:` or return early before accessing it.",
                                )
                if (
                    var_name
                    and checks_none
                    and not _block_always_exits(stmt.body)
                    and not stmt.orelse
                ):
                    known_none[var_name] = stmt.lineno
                if var_name and checks_none and _block_always_exits(stmt.body):
                    known_none.pop(var_name, None)
                # Clear vars reassigned in branches conservatively to prevent false positives.
                if known_none:
                    tracked_set = set(known_none)
                    in_body = self._branch_reassigned_vars(stmt.body, tracked_set)
                    in_else = self._branch_reassigned_vars(stmt.orelse, tracked_set)
                    for cleared in in_body & in_else:
                        known_none.pop(cleared, None)
                    # Also clear if reassigned inside a branch whose other branch exits.
                    if _block_always_exits(stmt.orelse):
                        for cleared in in_body:
                            known_none.pop(cleared, None)
                    if _block_always_exits(stmt.body):
                        for cleared in in_else:
                            known_none.pop(cleared, None)
                continue

            if isinstance(
                stmt, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)
            ):
                # Conservatively forget variables reassigned anywhere inside compound control blocks.
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.stmt):
                        for tracked in list(known_none):
                            if _var_reassigned(sub, tracked):
                                known_none.pop(tracked, None)
                continue

            if isinstance(stmt, ast.Assign):
                for line in _check_rhs_none_access(stmt.value, known_none):
                    self._add(
                        rule_id="PY-BUG-NONE-DEREF",
                        category=Category.BUG,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        certainty=Certainty.LIKELY,
                        title="Potential None dereference",
                        description="A variable known to be None is accessed before being assigned a non-None value.",
                        line=line,
                        recommendation="Verify the variable is not None before accessing attributes or items.",
                    )
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if isinstance(stmt.value, ast.Constant) and stmt.value.value is None:
                            known_none[target.id] = stmt.lineno
                        else:
                            known_none.pop(target.id, None)
                continue

            for tracked in list(known_none):
                if _var_reassigned(stmt, tracked):
                    known_none.pop(tracked, None)
                    continue
                for line in _references_attr_or_subscript(stmt, tracked):
                    self._add(
                        rule_id="PY-BUG-NONE-DEREF",
                        category=Category.BUG,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        certainty=Certainty.LIKELY,
                        title=f"Potential None dereference on '{tracked}'",
                        description=f"Variable '{tracked}' may be None (from line {known_none[tracked]}) before attribute or subscript access.",
                        line=line,
                        recommendation=f"Check `if {tracked} is not None:` before dereferencing '{tracked}'.",
                    )

        # 3) Unclosed open() calls assigned inside the block without `with`.
        opened: dict[str, int] = {}
        closed_or_transferred: set[str] = set()
        for stmt in stmts:
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and isinstance(stmt.value, ast.Call)
                and _dotted_name(stmt.value.func) == "open"
            ):
                opened[stmt.targets[0].id] = stmt.lineno
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "close"
                    and isinstance(sub.func.value, ast.Name)
                ):
                    closed_or_transferred.add(sub.func.value.id)
                elif isinstance(sub, (ast.Return, ast.Yield)) and isinstance(sub.value, ast.Name):
                    closed_or_transferred.add(sub.value.id)
        for var_name, line in opened.items():
            if var_name not in closed_or_transferred:
                self._add(
                    rule_id="PY-BUG-RESOURCE-LEAK",
                    category=Category.BUG,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    certainty=Certainty.LIKELY,
                    title=f"File handle '{var_name}' opened without context manager",
                    description="Calling open() without a `with` statement or guaranteed close() can leak file descriptors on exceptions or early returns.",
                    line=line,
                    recommendation="Use `with open(...) as handle:` so the file is always closed reliably.",
                )

    def visit_Module(self, node: ast.Module) -> None:
        self._check_block_flow(node.body)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_mutable_defaults(node)
        self._check_block_flow(node.body)
        prev = self._in_async
        self._in_async = False
        self.generic_visit(node)
        self._in_async = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_mutable_defaults(node)
        self._check_block_flow(node.body)
        prev = self._in_async
        self._in_async = True
        self.generic_visit(node)
        self._in_async = prev

    def _check_mutable_defaults(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        all_defaults = list(node.args.defaults) + [
            d for d in node.args.kw_defaults if d is not None
        ]
        for default in all_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add(
                    rule_id="PY-BUG-MUTABLE-DEFAULT",
                    category=Category.BUG,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    certainty=Certainty.CONFIRMED,
                    title=f"Mutable default argument in '{node.name}()'",
                    description="Mutable default values (list, dict, set) are created once at function definition time and shared across calls.",
                    line=default.lineno,
                    recommendation="Default to `None` and initialize a new collection inside the function body.",
                )

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        is_bare = node.type is None
        is_broad = isinstance(node.type, ast.Name) and node.type.id in {
            "Exception",
            "BaseException",
        }
        only_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)

        if is_bare:
            self._add(
                rule_id="PY-ERR-BARE-EXCEPT",
                category=Category.ERROR_HANDLING,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                certainty=Certainty.CONFIRMED,
                title="Bare except clause catches system-exiting exceptions",
                description="A bare `except:` catches KeyboardInterrupt, SystemExit, and programming errors, masking real failures.",
                line=node.lineno,
                recommendation="Catch the most specific exception type expected (e.g., `except ValueError:`).",
            )
        elif is_broad and only_pass:
            self._add(
                rule_id="PY-ERR-SWALLOW-EXCEPT",
                category=Category.ERROR_HANDLING,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title="Broad exception silently swallowed",
                description="Catching Exception/BaseException and executing only `pass` hides failures and makes debugging difficult.",
                line=node.lineno,
                recommendation="Handle specific exceptions explicitly, log contextual details, or re-raise the error.",
            )
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        self._check_truthy_or_bug(node.test)
        self._check_block_flow(node.body)
        if node.orelse:
            self._check_block_flow(node.orelse)
        self.generic_visit(node)

    def _check_truthy_or_bug(self, test: ast.AST) -> None:
        # Catches `if x == "a" or "b":` which always evaluates to True!
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            has_compare = any(isinstance(v, ast.Compare) for v in test.values)
            if has_compare:
                for val in test.values[1:]:
                    if (
                        isinstance(val, ast.Constant)
                        and bool(val.value)
                        and isinstance(val.value, (str, bytes, int, float))
                    ):
                        self._add(
                            rule_id="PY-LOGIC-TRUTHY-OR",
                            category=Category.LOGIC,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            certainty=Certainty.CONFIRMED,
                            title="Always-truthy literal in boolean `or` condition",
                            description=f"Literal {val.value!r} evaluates to True regardless of the comparison on the left (e.g., `if x == 'a' or 'b':`).",
                            line=val.lineno,
                            recommendation="Use `in` with a tuple/set (e.g., `if x in ('a', 'b'):`) or repeat the full comparison.",
                        )
                        break

    def visit_Compare(self, node: ast.Compare) -> None:
        # Identity check against literals (`is 1`, `is "foo"`).
        for op, comparator in zip(node.ops, node.comparators, strict=False):
            if (
                isinstance(op, (ast.Is, ast.IsNot))
                and isinstance(comparator, ast.Constant)
                and isinstance(comparator.value, (str, bytes, int, float))
                and not isinstance(comparator.value, bool)
            ):
                self._add(
                    rule_id="PY-LOGIC-IS-LITERAL",
                    category=Category.LOGIC,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    certainty=Certainty.CONFIRMED,
                    title="Identity comparison (`is`/`is not`) with literal value",
                    description="Using `is` compares object identity rather than equality and produces unreliable results for literals.",
                    line=node.lineno,
                    recommendation="Use `==` or `!=` when comparing values against literals.",
                )
        # Self-comparison (`x == x` / `x != x`).
        if (
            len(node.ops) == 1
            and len(node.comparators) == 1
            and isinstance(node.left, ast.Name)
            and isinstance(node.comparators[0], ast.Name)
            and node.left.id == node.comparators[0].id
        ):
            self._add(
                rule_id="PY-LOGIC-SELF-COMPARE",
                category=Category.LOGIC,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title=f"Self-comparison on '{node.left.id}'",
                description="Comparing a variable to itself is usually a typo (unless intentionally testing NaN).",
                line=node.lineno,
                recommendation="Check whether one side should reference a different variable or use `math.isnan()`.",
            )
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if (
            isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod))
            and isinstance(node.right, ast.Constant)
            and isinstance(node.right.value, (int, float))
            and not isinstance(node.right.value, bool)
            and node.right.value == 0
        ):
            self._add(
                rule_id="PY-BUG-ZERO-DIV",
                category=Category.BUG,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                certainty=Certainty.CONFIRMED,
                title="Division or modulo by literal zero",
                description="Dividing by constant zero will unconditionally raise ZeroDivisionError at runtime.",
                line=node.lineno,
                recommendation="Fix the divisor or add explicit zero handling before performing division.",
            )
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        seen_keys: dict[Any, int] = {}
        for key in node.keys:
            if isinstance(key, ast.Constant) and isinstance(
                key.value, (str, bytes, int, float, bool)
            ):
                # Python dict keys collide by equality + hash (so 1 == True and 0 == False).
                ident = key.value
                if ident in seen_keys:
                    self._add(
                        rule_id="PY-LOGIC-DUP-KEY",
                        category=Category.LOGIC,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        certainty=Certainty.CONFIRMED,
                        title=f"Duplicate dictionary key {key.value!r}",
                        description=f"Key {key.value!r} silently overwrites an earlier entry defined on line {seen_keys[ident]}.",
                        line=key.lineno,
                        recommendation="Remove the duplicate key or merge the intended values.",
                    )
                else:
                    seen_keys[ident] = key.lineno
        self.generic_visit(node)

    def visit_Expr(self, node: ast.Expr) -> None:
        # Unawaited call to a locally defined async def function.
        if (
            isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id in self._async_funcs
        ):
            self._add(
                rule_id="PY-BUG-UNAWAITED-CORO",
                category=Category.BUG,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                certainty=Certainty.CONFIRMED,
                title=f"Coroutine '{node.value.func.id}()' called without await",
                description="Calling an async function without `await` creates a coroutine object that never executes.",
                line=node.lineno,
                recommendation=f"Use `await {node.value.func.id}(...)` inside an async function or schedule it explicitly.",
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)

        # eval / exec
        if name in {"eval", "exec"}:
            self._add(
                rule_id="PY-SEC-EXEC",
                category=Category.SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title=f"Dynamic code execution via {name}()",
                description=f"Calling {name}() can execute arbitrary code if any input originates from an untrusted source.",
                line=node.lineno,
                recommendation="Replace eval()/exec() with ast.literal_eval() for literals or an explicit dispatch table.",
                references=["https://cwe.mitre.org/data/definitions/95.html"],
            )

        # pickle.loads / pickle.load
        if name in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads"}:
            self._add(
                rule_id="PY-SEC-PICKLE",
                category=Category.SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title=f"Unsafe deserialization via {name}()",
                description="Unpickling untrusted data can execute arbitrary code during deserialization.",
                line=node.lineno,
                recommendation="Use JSON or another data-only serialization format for untrusted payloads.",
                references=["https://cwe.mitre.org/data/definitions/502.html"],
            )

        # subprocess(..., shell=True)
        if name.startswith(("subprocess.", "os.system", "os.popen")):
            if name in {"os.system", "os.popen"}:
                self._add(
                    rule_id="PY-SEC-CMD-INJECTION",
                    category=Category.SECURITY,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    certainty=Certainty.LIKELY,
                    title=f"Shell command execution via {name}()",
                    description=f"{name}() invokes a system shell, creating command-injection risks with dynamic input.",
                    line=node.lineno,
                    recommendation="Use subprocess.run([...], shell=False) with an explicit argument list.",
                    references=["https://cwe.mitre.org/data/definitions/78.html"],
                )
            else:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        self._add(
                            rule_id="PY-SEC-SHELL-TRUE",
                            category=Category.SECURITY,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            certainty=Certainty.CONFIRMED,
                            title="subprocess invoked with shell=True",
                            description="Passing shell=True invokes a shell interpreter and enables command injection when inputs are untrusted.",
                            line=node.lineno,
                            recommendation="Pass command arguments as a list and set shell=False.",
                            references=["https://cwe.mitre.org/data/definitions/78.html"],
                        )

        # Potential SQL injection in .execute() / .executemany()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany"}
            and node.args
            and _is_dynamic_sql_expr(node.args[0])
        ):
            self._add(
                rule_id="PY-SEC-SQLI",
                category=Category.SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title="Potential SQL injection via dynamic query formatting",
                description="A SQL query appears to be built with string interpolation/concatenation instead of bound parameters.",
                line=node.lineno,
                recommendation="Use parameterized queries (e.g., `cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).",
                references=["https://cwe.mitre.org/data/definitions/89.html"],
            )

        # Blocking calls inside async def
        if self._in_async and name in {
            "time.sleep",
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
        }:
            self._add(
                rule_id="PY-ASYNC-BLOCKING",
                category=Category.PERFORMANCE,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                certainty=Certainty.LIKELY,
                title=f"Blocking call '{name}()' inside async function",
                description="Calling synchronous blocking I/O or sleep inside an async coroutine stalls the event loop for all concurrent tasks.",
                line=node.lineno,
                recommendation="Use asyncio.sleep() or an async HTTP client (e.g., httpx.AsyncClient) instead.",
            )

        self.generic_visit(node)


def _check_rhs_none_access(expr: ast.AST, known_none: dict[str, int]) -> list[int]:
    hits: list[int] = []
    for tracked in known_none:
        hits.extend(_references_attr_or_subscript(expr, tracked))
    return hits


class PythonASTAnalyzer(BaseAnalyzer):
    """Runs AST-based static checks on Python files without executing target code."""

    name = "python-ast"
    kind = "builtin"
    supported_languages = frozenset({"python"})

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        py_files = [f for f in context.files if f.language == "python"]
        findings: list[Finding] = []
        syntax_errors = 0

        for src in py_files:
            try:
                tree = ast.parse(src.content, filename=src.rel_path)
            except SyntaxError as exc:
                syntax_errors += 1
                line = exc.lineno or 1
                if is_line_in_scope(src, line, diff_only=context.diff_only):
                    findings.append(
                        Finding(
                            id="CS-PY-TMP",
                            category=Category.BUG,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            certainty=Certainty.CONFIRMED,
                            title="Python syntax error",
                            description=f"Unable to parse Python file: {exc.msg}",
                            file=src.rel_path,
                            line=line,
                            evidence=extract_snippet(
                                src.content, line, context.config.analysis.context_lines
                            ),
                            recommendation="Fix the syntax error before running further Python checks.",
                            source=self.name,
                            rule_id="PY-BUG-SYNTAX",
                        )
                    )
                continue

            visitor = _PythonASTVisitor(
                src,
                diff_only=context.diff_only,
                context_lines=context.config.analysis.context_lines,
            )
            findings.extend(visitor.inspect(tree))

        msg = f"Parsed {len(py_files)} Python file(s) with AST."
        if syntax_errors:
            msg += f" Encountered {syntax_errors} syntax error(s)."
        return AnalyzerResult(
            status=ToolStatus(
                name=self.name,
                kind="builtin",
                available=True,
                executed=True,
                status="completed",
                findings_count=len(findings),
                message=msg,
            ),
            findings=findings,
        )
