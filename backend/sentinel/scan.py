"""Shift-left scanner: finds PII reaching logs (and PII tables without retention) in source code.

Reuses the runtime rule catalogue, so a finding carries the same rule id, DPDPA clause and
remediation the live dashboard would show. Intended for pre-commit and CI.

    dpdpa-scan src/ --fail-on high
    dpdpa-scan . --format sarif --output dpdpa.sarif --fail-on never

Suppress a reviewed line with a `dpdpa-ignore` comment on it, or `dpdpa-ignore-next-line` above it.
"""
from __future__ import annotations

import argparse
import ast
import bisect
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__
from .config import Config, ConfigError, load_config, norm
from .detectors import scan_text
from .engine import EVALUATORS, render

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PY_EXT = {".py"}
SQL_EXT = {".sql"}
CLIKE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".scala", ".swift"}

EXCLUDE_DIRS = {"node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build", ".git", "site-packages",
                ".tox", ".mypy_cache", ".pytest_cache", "vendor", "target"}
EXCLUDE_FILES = ["*.min.js", "*.d.ts"]
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata"}
TEST_FILES = ["test_*.py", "*_test.py", "conftest.py", "*.test.*", "*.spec.*", "*_test.go", "*Test.java"]

_IGNORE = "dpdpa-ignore"
_IGNORE_NEXT = "dpdpa-ignore-next-line"
# Names that look sensitive but almost never are when logged.
_NOISE_NAMES = {"uid", "user_uid", "guid"}
_NOISE_RX = re.compile(r"^health_?(check|status|url|endpoint|z|probe|monitor|ok)")
# Wrapping a value in one of these means it is masked, hashed or reduced before logging.
_MASKING = re.compile(r"(mask|redact|hash|sha\d*|md5|encrypt|token|anonym|obfuscat|last4|last_four|digest|hmac|scrub|"
                      r"sanitiz|censor|pseudonym)", re.I)
_SAFE_FUNCS = {"len", "bool", "type", "isinstance", "hasattr", "callable", "id"}
_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
_LITERAL_TYPES = {"aadhaar": "PII-LOG-001", "pan": "PII-LOG-002", "card": "PII-LOG-003", "mobile": "PII-LOG-004"}


@dataclass
class Finding:
    file: str
    line: int
    col: int
    rule_id: str
    title: str
    severity: str
    clause: str
    message: str
    remediation: str
    snippet: str
    evidence: str


# ---------------------------------------------------------------------------- rule mapping
def rule_for_name(name: str, cfg: Config) -> str | None:
    """Which runtime rule covers a variable / field of this name when it is logged."""
    n = norm(name)
    if not n or n in _NOISE_NAMES or _NOISE_RX.match(n):
        return None
    cls = cfg.classify(name)
    if cls == "aadhaar":
        return "PII-LOG-001"
    if cls == "pan":
        return "PII-LOG-002"
    if cls == "financial":
        return "PII-LOG-003"
    if cls == "contact":
        return "PII-LOG-005" if "email" in n else "PII-LOG-004"
    if cls in ("identity", "biometric", "health"):
        return "PII-LOG-006"
    return None


class Collector:
    def __init__(self, cfg: Config, display: str, lines: list[str]):
        self.cfg, self.display, self.lines = cfg, display, lines
        self.findings: list[Finding] = []
        self._seen: set[tuple] = set()

    def suppressed(self, *linenos: int) -> bool:
        for ln in linenos:
            if 1 <= ln <= len(self.lines):
                text = self.lines[ln - 1]
                if _IGNORE in text.replace(_IGNORE_NEXT, ""):
                    return True
            if ln >= 2 and _IGNORE_NEXT in self.lines[ln - 2]:
                return True
        return False

    def add(self, rule_id: str, line: int, col: int, message: str, evidence: str, call_line: int | None = None) -> None:
        rule = self.cfg.rule(rule_id)
        key = (rule_id, line, evidence)
        if rule is None or key in self._seen or self.suppressed(line, call_line or line):
            return
        self._seen.add(key)
        values = {"masked": f"<masked {evidence}>", "fields": evidence, "table": evidence, "purpose": "", "endpoint": "",
                  "stores": "", "detail": ""}
        self.findings.append(Finding(
            file=self.display, line=line, col=col, rule_id=rule.id, title=rule.title, severity=rule.severity,
            clause=rule.clause, message=message, remediation=render(rule.remediation, values),
            snippet=render(rule.snippet, values), evidence=evidence))


# ---------------------------------------------------------------------------- hardcoded literals
def scan_literals(text_lines: list[str], col: Collector) -> None:
    for i, line in enumerate(text_lines, 1):
        if len(line) > 600 or _IGNORE in line:
            continue
        for f in scan_text(line):
            need = 0.9 if f.type == "mobile" else 0.85
            if f.type in _LITERAL_TYPES and f.confidence >= need:
                col.add(_LITERAL_TYPES[f.type], i, f.start + 1,
                        f"hardcoded {f.type} value ({f.masked}) in source - real personal data must not live in code",
                        f.masked)


# ---------------------------------------------------------------------------- Python (AST)
def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _dotted(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    if isinstance(node, ast.Subscript):
        return _dotted(node.value)
    return ""


def _leaf(func: ast.AST) -> str:
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""


def _is_log_call(call: ast.Call) -> bool:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id in {"print", "pprint"}
    if isinstance(f, ast.Attribute) and f.attr in _LOG_METHODS:
        base = _dotted(f.value).lower()
        return any(x in base for x in ("log", "logger", "logging"))
    return False


def _is_masked(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        leaf = _leaf(node.func)
        return bool(_MASKING.search(leaf)) or leaf in _SAFE_FUNCS
    return isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)


def _refs(node: ast.AST | None, out: list[tuple[str, int, int]]) -> None:
    """Names a logged expression could reveal. Masked sub-expressions are skipped."""
    if node is None or isinstance(node, ast.Constant) or _is_masked(node):
        return
    if isinstance(node, ast.Name):
        out.append((node.id, node.lineno, node.col_offset + 1))
    elif isinstance(node, ast.Attribute):
        out.append((node.attr, node.lineno, node.col_offset + 1))
    elif isinstance(node, ast.Subscript):
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            out.append((node.slice.value, node.lineno, node.col_offset + 1))
        else:
            _refs(node.value, out)
    elif isinstance(node, ast.Call):
        for a in node.args:
            _refs(a, out)
        for k in node.keywords:
            _kw(k, out)
    elif isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if v is None or _is_masked(v):
                continue
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and not isinstance(v, ast.Constant):
                out.append((k.value, k.lineno, k.col_offset + 1))
            _refs(v, out)
    else:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                _refs(child, out)


def _kw(k: ast.keyword, out: list[tuple[str, int, int]]) -> None:
    if k.arg and not isinstance(k.value, ast.Constant) and not _is_masked(k.value):
        out.append((k.arg, k.value.lineno, k.value.col_offset + 1))
    _refs(k.value, out)


def scan_python(source: str, col: Collector) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_log_call(node):
            out: list[tuple[str, int, int]] = []
            for a in node.args:
                _refs(a, out)
            for k in node.keywords:
                _kw(k, out)
            for name, line, c in out:
                rid = rule_for_name(name, col.cfg)
                if rid:
                    col.add(rid, line, c, f"'{name}' is written to a log call", name, call_line=node.lineno)
    return True


# ---------------------------------------------------------------------------- JS / Java / Go / etc. (heuristic)
_LOG_CALL = re.compile(
    r"(?:\b(?:\w+\.)*\w*(?:logger|log|logging|slog)\w*\.(?:debug|info|warn|warning|error|fatal|trace|log|critical|"
    r"printf?|println|infof|errorf|debugf|warnf|d|i|w|e|v)\b"
    r"|\bconsole\.\w+|\bSystem\.(?:out|err)\.print\w*|\bfmt\.F?[Pp]rint\w*|\bprintln|\bputs|\berror_log|\bprint)\s*\(",
    re.I,
)
_STRING = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`')
_INTERP = re.compile(r"\$\{([^}]*)\}|\{([^{}]*)\}")
_MASK_CALL = re.compile(r"\b\w*(?:mask|redact|hash|sha\d*|md5|encrypt|token|anonym|obfuscat|last4|digest|scrub|sanitiz|"
                        r"censor|pseudonym)\w*\s*\((?:[^()]|\([^()]*\))*\)", re.I)
_REDUCE = re.compile(r"\w+(?:\.\w+)*\.(?:slice|substring|substr|takeLast|last)\s*\([^)]*\)|\w+(?:\.\w+)*\[[^\]]*:[^\]]*\]")
_TOKEN = re.compile(r"[A-Za-z_]\w*")


def _call_args(text: str, start: int, limit: int = 4000) -> str:
    depth, i, quote = 1, start, None
    end = min(len(text), start + limit)
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:end]


def _arg_names(args: str) -> list[str]:
    def keep_interpolations(m: re.Match) -> str:
        inner = [g for part in _INTERP.findall(m.group()) for g in part if g]
        return " " + " ".join(inner) + " "

    s = _STRING.sub(keep_interpolations, args)
    for _ in range(2):
        s = _MASK_CALL.sub(" ", s)
    s = _REDUCE.sub(" ", s)
    names = []
    for m in _TOKEN.finditer(s):
        rest = s[m.end():].lstrip()
        if not rest.startswith("("):  # a called function's name is not a value being logged
            names.append(m.group())
    return list(dict.fromkeys(names))


def scan_clike(source: str, col: Collector) -> None:
    newlines = [i for i, ch in enumerate(source) if ch == "\n"]
    for m in _LOG_CALL.finditer(source):
        line = bisect.bisect_left(newlines, m.start()) + 1
        for name in _arg_names(_call_args(source, m.end())):
            rid = rule_for_name(name, col.cfg)
            if rid:
                col.add(rid, line, m.start() - (newlines[line - 2] + 1 if line > 1 else 0) + 1,
                        f"'{name}' is written to a log call", name)


# ---------------------------------------------------------------------------- SQL DDL
_CREATE = re.compile(r"CREATE\s+(?:UNLOGGED\s+|TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"\[\]\w.]+)\s*\(", re.I)
_RETENTION_COL = re.compile(r"(retention|expir|ttl|purge|delete_?after|deleted_?at|erase)", re.I)


def _split_columns(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def scan_sql(source: str, col: Collector) -> None:
    for m in _CREATE.finditer(source):
        depth, i = 1, m.end()
        while i < len(source) and depth:
            depth += {"(": 1, ")": -1}.get(source[i], 0)
            i += 1
        body = source[m.end(): i - 1]
        names = []
        for part in _split_columns(body):
            first = part.split()[0].strip('`"[]') if part.split() else ""
            if first.upper() not in {"PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "KEY", "INDEX", "CHECK"}:
                names.append(first)
        pii = [n for n in names if col.cfg.classify(n) in (col.cfg.sensitive_classes | {"contact", "demographic", "location"})]
        if pii and not any(_RETENTION_COL.search(n) for n in names):
            line = source.count("\n", 0, m.start()) + 1
            table = m.group(1).strip('`"[]')
            col.add("RET-001", line, 1, f"table '{table}' stores personal data ({', '.join(pii)}) with no retention/expiry column",
                    table)


# ---------------------------------------------------------------------------- discovery and driver
def excluded(path: Path, include_tests: bool, extra: list[str]) -> bool:
    parts = set(path.parts[:-1])
    if parts & EXCLUDE_DIRS or any(fnmatch.fnmatch(path.name, p) for p in EXCLUDE_FILES):
        return True
    posix = path.as_posix()
    if any(fnmatch.fnmatch(posix, g) or fnmatch.fnmatch(posix, "*/" + g) or fnmatch.fnmatch(path.name, g) for g in extra):
        return True
    if not include_tests and (parts & TEST_DIRS or any(fnmatch.fnmatch(path.name, p) for p in TEST_FILES)):
        return True
    return False


def discover(targets: list[str], include_tests: bool, extra: list[str]) -> list[Path]:
    exts = PY_EXT | SQL_EXT | CLIKE_EXT
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_file():
            if p.suffix.lower() in exts and not excluded(p, include_tests, extra):
                files.append(p)
        elif p.is_dir():
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
                for n in names:
                    fp = Path(root) / n
                    if fp.suffix.lower() in exts and not excluded(fp, include_tests, extra):
                        files.append(fp)
    return sorted(set(files))


def scan_file(path: Path, cfg: Config, display: str | None = None) -> list[Finding]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if "\x00" in source[:1000]:
        return []
    col = Collector(cfg, display or path.as_posix(), source.splitlines())
    ext = path.suffix.lower()
    if ext in PY_EXT:
        if not scan_python(source, col):
            scan_clike(source, col)
    elif ext in SQL_EXT:
        scan_sql(source, col)
    else:
        scan_clike(source, col)
    if ext not in SQL_EXT:
        scan_literals(source.splitlines(), col)
    return sorted(col.findings, key=lambda f: (f.line, f.col, f.rule_id))


def scan_paths(targets: list[str], cfg: Config, include_tests: bool = False, extra: list[str] | None = None) -> list[Finding]:
    cwd = Path.cwd()
    out: list[Finding] = []
    for f in discover(targets, include_tests, extra or []):
        try:
            shown = f.resolve().relative_to(cwd).as_posix()
        except ValueError:
            shown = f.as_posix()
        out.extend(scan_file(f, cfg, shown))
    return out


# ---------------------------------------------------------------------------- reporting
def to_text(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        lines.append(f"{f.file}:{f.line}:{f.col}  [{f.severity.upper()}] {f.rule_id}  {f.clause}  {f.message}")
        lines.append(f"    fix: {f.remediation}")
    return "\n".join(lines)


def to_sarif(findings: list[Finding], cfg: Config) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    used = sorted({f.rule_id for f in findings})
    rules = []
    for rid in used:
        r = cfg.rule(rid)
        rules.append({"id": rid, "name": r.title, "shortDescription": {"text": r.title},
                      "fullDescription": {"text": f"{r.clause}: {r.clause_text}"}, "help": {"text": r.remediation},
                      "defaultConfiguration": {"level": level[r.severity]}})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "dpdpa-sentinel-scan", "version": __version__, "rules": rules}},
            "results": [{
                "ruleId": f.rule_id, "level": level[f.severity],
                "message": {"text": f"{f.message}. {f.remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                    "region": {"startLine": f.line, "startColumn": f.col}}}],
            } for f in findings],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dpdpa-scan", description="Find PII reaching logs in source code (DPDPA Sec. 8(5)).")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", help="write the report to this file instead of stdout")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"], default="high",
                    help="exit 1 if a finding at or above this severity exists (default: high)")
    ap.add_argument("--config-dir", help="directory with rules.yaml / purposes.yaml")
    ap.add_argument("--include-tests", action="store_true", help="also scan test and fixture files")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="extra path glob to skip (repeatable)")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config_dir, known_kinds=set(EVALUATORS))
    except ConfigError as exc:
        print(f"dpdpa-scan: configuration error: {exc}", file=sys.stderr)
        return 2

    findings = scan_paths(args.paths, cfg, args.include_tests, args.exclude)
    if args.format == "json":
        report = json.dumps({"version": __version__, "count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2)
    elif args.format == "sarif":
        report = json.dumps(to_sarif(findings, cfg), indent=2)
    else:
        report = to_text(findings)
    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    elif report:
        print(report)

    worst = max((SEV_RANK[f.severity] for f in findings), default=0)
    if args.format == "text" or args.output:
        by = {s: sum(1 for f in findings if f.severity == s) for s in SEV_RANK}
        print(f"dpdpa-scan: {len(findings)} finding(s) " + ", ".join(f"{n} {s}" for s, n in by.items() if n)
              if findings else "dpdpa-scan: no findings", file=sys.stderr)
    if args.fail_on != "never" and worst >= SEV_RANK[args.fail_on]:
        return 1
    return 0


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
