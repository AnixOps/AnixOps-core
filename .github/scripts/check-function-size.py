#!/usr/bin/env python3
"""Function size hint (never fails): warn about long or branch-heavy functions touched by a pull request.

Scope: functions of counted source files (same source set as .github/code-limits.toml) whose body overlaps
a line added or changed by `git diff -U0 BASE...HEAD`. Languages: Rust and Go (brace matching on a masked copy
of the text in which strings, raw strings, chars and comments are blanked out) and Python (`ast`).
Other counted languages are not analysed.

A function is flagged when it
  * is longer than `function_lines` lines (signature to closing brace), or
  * has more than `function_branches` branches (`[limits]` of the config).
Branches: Rust `if` (so `else if` too), `match` arms (`=>`), `for`, `while`, `loop`, `&&`, `||`; the `?` operator
is NOT a branch. Go: `if`, `for`, `case`, `&&`, `||`. Python: `if`/`elif`, `for`, `while`, `and`/`or`, `case`, conditional
expressions. A nested function or closure counts towards its enclosing function and, for named inner `fn`s,
also on its own.

Test functions (Rust `#[test]`-style attributes, Go `Test*`/`Benchmark*`/`Fuzz*`/`Example*` in `_test.go`,
Python `test_*`) are skipped: they are long tables by nature. Helper functions in test code are checked.

Each flagged function gets a `::warning file=...,line=...` annotation and a row in `$GITHUB_STEP_SUMMARY`.
The exit code is always 0 (parse problems are printed and skipped).

Usage: check-function-size.py BASE HEAD | --self-test
"""
import ast
import importlib.util
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

CONFIG = ".github/code-limits.toml"
MAX_ANNOTATIONS = 40
OPERAND_END = re.compile(r"[A-Za-z0-9_)\]?\"}]")
IDENT = re.compile(r"[A-Za-z0-9_]")


# ---------------------------------------------------------------- masking

def mask(text, lang):
    """Return text of the same length with comments, string and char contents replaced by spaces.

    Newlines are kept. String delimiters (`"`) are kept so that a string still reads as an operand.
    """
    out = list(text)
    n = len(text)
    i = 0

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j) and lang == "rust":
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif lang == "rust" and c in "rb" and (i == 0 or not IDENT.match(text[i - 1])) and re.compile(r'b?r(#*)"').match(text, i):
            m = re.compile(r'b?r(#*)"').match(text, i)
            end = text.find('"' + m.group(1), m.end())
            end = n if end < 0 else end + 1 + len(m.group(1))
            blank(m.start(), end)
            i = end
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
        elif c == "`" and lang == "go":
            j = text.find("`", i + 1)
            j = n - 1 if j < 0 else j
            blank(i + 1, j)
            i = j + 1
        elif c == "'":
            if text[i + 1:i + 2] == "\\":
                j = text.find("'", i + 2)
                j = i + 1 if j < 0 else j
                blank(i + 1, j)
                i = j + 1
            elif text[i + 2:i + 3] == "'" and text[i + 1:i + 2] != "\n":
                blank(i + 1, i + 2)
                i += 3
            else:
                i += 1  # Rust lifetime
        else:
            i += 1
    return "".join(out)


def line_of(offsets, pos):
    """1-based line number of character offset pos (offsets: sorted newline offsets)."""
    lo, hi = 0, len(offsets)
    while lo < hi:
        mid = (lo + hi) // 2
        if offsets[mid] < pos:
            lo = mid + 1
        else:
            hi = mid
    return lo + 1


def newline_offsets(text):
    return [m.start() for m in re.finditer("\n", text)]


def match_brace(masked, open_pos):
    depth = 0
    for k in range(open_pos, len(masked)):
        ch = masked[k]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return k
    return None


# ---------------------------------------------------------------- Rust and Go

def count_ops(body, lang):
    """Count branches in masked body text."""
    count = len(re.findall(r"\bif\b", body)) + len(re.findall(r"\bwhile\b", body))
    count += len(re.findall(r"\bfor\b(?!\s*<)", body)) if lang == "rust" else len(re.findall(r"\bfor\b", body))
    if lang == "rust":
        count += len(re.findall(r"\bloop\b", body)) + body.count("=>")
    else:
        count += len(re.findall(r"\bcase\b", body))
    for op in ("&&", "||"):
        for m in re.finditer(re.escape(op), body):
            prev = body[:m.start()].rstrip()[-1:]
            # `||` after an operator or an opening bracket is a closure without arguments, `&&` a double reference.
            if prev and OPERAND_END.match(prev):
                count += 1
    return count


def find_functions(text, lang):
    """Yield (name, start_line, end_line, branches, is_test) for every function with a body."""
    masked = mask(text, lang)
    offsets = newline_offsets(text)
    lines = text.splitlines()
    pattern = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)") if lang == "rust" else re.compile(r"^func\b[^\n]*", re.M)
    for m in pattern.finditer(masked):
        name = m.group(1) if lang == "rust" else None
        pos = m.end() if lang == "rust" else m.start() + 4
        depth = 0
        k = pos
        body_open = None
        while k < len(masked):
            ch = masked[k]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and ch == ";" and lang == "rust":
                break
            elif depth == 0 and ch == "{":
                prefix = masked[:k].rstrip()
                if lang == "go" and re.search(r"\b(?:interface|struct)$", prefix):
                    close = match_brace(masked, k)
                    if close is None:
                        break
                    k = close + 1
                    continue
                body_open = k
                break
            elif depth == 0 and lang == "go" and ch == "\n" and not masked[pos:k].strip():
                break
            k += 1
        if body_open is None:
            continue
        close = match_brace(masked, body_open)
        if close is None:
            continue
        if lang == "go":
            head = masked[m.start():body_open]
            nm = re.match(r"func\s*(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)", head)
            name = nm.group(1) if nm else "(anonymous)"
        start = line_of(offsets, m.start())
        end = line_of(offsets, close)
        branches = count_ops(masked[body_open:close + 1], lang)
        yield name, start, end, branches, is_test_function(lines, start, name, lang)


def is_test_function(lines, start, name, lang):
    if lang == "go":
        return bool(re.match(r"(?:Test|Benchmark|Fuzz|Example)(?:[A-Z0-9_]|$)", name))
    k = start - 2
    while k >= 0:
        stripped = lines[k].strip()
        if stripped.startswith(("#[", "//")):
            if re.search(r"#\[(?:[\w:]*::)?(?:test|test_case|rstest|quickcheck)\b", stripped):
                return True
            k -= 1
            continue
        break
    return False


# ---------------------------------------------------------------- Python

def python_functions(text):
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            branches = 0
            for sub in ast.walk(node):
                if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.match_case)):
                    branches += 1
                elif isinstance(sub, ast.BoolOp):
                    branches += len(sub.values) - 1
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            yield node.name, start, node.end_lineno, branches, node.name.startswith("test")


def analyse(path, text):
    if path.endswith(".rs"):
        return list(find_functions(text, "rust"))
    if path.endswith(".go"):
        return list(find_functions(text, "go"))
    if path.endswith(".py"):
        return list(python_functions(text))
    return []


# ---------------------------------------------------------------- diff and report

def added_lines(diff):
    """Return {path: set of changed line numbers on the HEAD side} from a `-U0` diff."""
    result, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:].removeprefix("b/") if line[4:] != "/dev/null" else None
            if path:
                result.setdefault(path, set())
        elif line.startswith("@@") and path:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if m:
                first, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                result[path].update(range(first, first + count) if count else (first, first + 1))
    return result


def flagged(functions, touched, max_lines, max_branches):
    """Functions touched by the change that are over a limit: list of (name, start, length, branches)."""
    rows = []
    for name, start, end, branches, is_test in functions:
        if is_test or not any(start <= ln <= end for ln in touched):
            continue
        length = end - start + 1
        if length > max_lines or branches > max_branches:
            rows.append((name, start, length, branches))
    return rows


def load_source_filter():
    spec = importlib.util.spec_from_file_location("check_code_limits", Path(__file__).with_name("check-code-limits.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.in_source_set


def run(base, head):
    with open(CONFIG, "rb") as handle:
        config = tomllib.load(handle)
    max_lines = config["limits"]["function_lines"]
    max_branches = config["limits"]["function_branches"]
    in_source_set = load_source_filter()
    diff = subprocess.run(
        ["git", "diff", "--no-color", "-M", "-U0", f"{base}...{head}"],
        check=True, capture_output=True, text=True, errors="replace",
    ).stdout
    findings = []
    for path, touched in sorted(added_lines(diff).items()):
        if not touched or not in_source_set(path, config) or not path.endswith((".rs", ".go", ".py")):
            continue
        shown = subprocess.run(["git", "show", f"{head}:{path}"], capture_output=True, text=True, errors="replace")
        if shown.returncode != 0:
            continue
        try:
            functions = analyse(path, shown.stdout)
        except (SyntaxError, ValueError, RecursionError) as error:
            print(f"function size: skipped {path}: {error}")
            continue
        for name, start, length, branches in flagged(functions, touched, max_lines, max_branches):
            findings.append((path, name, start, length, branches))
    report(findings, max_lines, max_branches)
    return 0


def report(findings, max_lines, max_branches):
    print(f"function size: {len(findings)} touched function(s) over {max_lines} lines or {max_branches} branches")
    for path, name, start, length, branches in findings[:MAX_ANNOTATIONS]:
        print(
            f"::warning file={path},line={start}::function `{name}` has {length} lines and {branches} branches "
            f"(hint limits: {max_lines} lines, {max_branches} branches); consider splitting it"
        )
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and findings:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"### Function size (hint)\n\nFunctions touched by this pull request over {max_lines} lines or {max_branches} branches:\n\n")
            handle.write("| File | Function | Line | Lines | Branches |\n| --- | --- | --- | --- | --- |\n")
            for path, name, start, length, branches in findings:
                handle.write(f"| `{path}` | `{name}` | {start} | {length} | {branches} |\n")


# ---------------------------------------------------------------- self-test

RUST_SAMPLE = '''
use std::fmt;
const RAW: &str = r#"fn fake() { if x { } } // not code"#;
trait T { fn decl(&self); fn with_default(&self) { if true { } } }
/// docs with { brace
fn small<'a>(x: &'a str) -> char {
    let c = '{'; let d = '\\''; /* } */ let _ = "}";
    if x.is_empty() { return c; } // }
    d
}
fn branchy(a: bool, b: bool, v: Option<u8>) -> Result<(), ()> {
    let f = || 1;
    let g = |x: u8| x;
    let r = &&a;
    if a && b || !a { }
    else if b { }
    match v { Some(1) => {}, Some(_) => {}, None => {} }
    for _ in 0..1 {} while a {} loop { break; }
    let z = v.ok_or(())?;
    let _ = (f, g, r, z);
    Ok(())
}
#[test]
fn long_test() {
%s
}
fn long_one() {
%s
}
'''

GO_SAMPLE = '''package p
var raw = `func Fake() { if x {} }`
func (s *S) Get(m map[string]interface{}) interface{} {
	if m == nil && s != nil || s == nil {
		return nil
	}
	for range m {
		switch {
		case true:
		case false:
		default:
		}
	}
	return struct{}{}
}
func TestThing(t *testing.T) { if t == nil { } }
'''

PY_SAMPLE = '''
def f(a, b):
    if a and b or a:
        for x in a:
            pass
    return 1 if b else 2

def test_x():
    if True:
        pass
'''


def self_test():
    body = "    let x = 1;\n" * 85
    funcs = {n: (s, e, b, t) for n, s, e, b, t in find_functions(RUST_SAMPLE % (body, body), "rust")}
    assert "fake" not in funcs and "decl" not in funcs, funcs
    assert funcs["with_default"][2] == 1, funcs["with_default"]
    assert funcs["small"][2] == 1, funcs["small"]  # the char '{', the block comment and the string do not count
    assert funcs["branchy"][2] == 10, funcs["branchy"]  # 2 ifs (one is else-if), &&, ||; 3 arms; for, while, loop; `?` and closures are not branches
    assert funcs["long_test"][3] and not funcs["long_one"][3], funcs
    start, end, _, _ = funcs["long_one"]
    assert end - start + 1 == 88, (start, end)
    rows = flagged(find_functions(RUST_SAMPLE % (body, body), "rust"), set(range(1, 400)), 80, 20)
    assert [r[0] for r in rows] == ["long_one"], rows  # the test function is skipped
    assert flagged(find_functions(RUST_SAMPLE % (body, body), "rust"), {2}, 80, 20) == []  # untouched
    assert [r[0] for r in flagged(find_functions(RUST_SAMPLE % (body, body), "rust"), set(range(1, 400)), 80, 3)] == ["branchy", "long_one"]

    go = {n: (s, e, b, t) for n, s, e, b, t in find_functions(GO_SAMPLE, "go")}
    assert set(go) == {"Get", "TestThing"}, go
    assert go["Get"][2] == 1 + 2 + 1 + 2, go["Get"]  # if, &&, ||; for; two case labels
    assert go["TestThing"][3] and not go["Get"][3]

    py = {n: (s, e, b, t) for n, s, e, b, t in python_functions(PY_SAMPLE)}
    assert py["f"][2] == 1 + 2 + 1 + 1 and py["test_x"][3], py

    diff = "\n".join([
        "diff --git a/a.rs b/a.rs", "--- a/a.rs", "+++ b/a.rs", "@@ -1,2 +10,3 @@", "@@ -9 +20 @@", "@@ -30,2 +40,0 @@",
        "diff --git a/gone.rs b/gone.rs", "--- a/gone.rs", "+++ /dev/null", "@@ -1 +0,0 @@",
    ])
    assert added_lines(diff) == {"a.rs": {10, 11, 12, 20, 40, 41}}, added_lines(diff)
    print("check-function-size self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 3:
        print(__doc__)
        return 2
    return run(argv[1], argv[2])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
