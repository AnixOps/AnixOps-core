#!/usr/bin/env python3
"""Enforce the mesh-native Rust source budget from mesh-native.md §0.7."""

import argparse
import re
from pathlib import Path
from tempfile import TemporaryDirectory

LIMIT = 6000
CORE_SRC = Path(__file__).resolve().parents[2] / "crates/mesh-native-core/src"

# Only these tokens can hide Rust comment delimiters or module declarations.
RUST_TOKEN = re.compile(
    r"(?P<line>//[^\n]*)|(?P<block>/\*)|(?P<raw>(?<!\w)(?:br|cr|r)(?P<hashes>\#*)\")"
    r"|(?P<string>\")|(?P<char>'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n]))')"
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")
STRING_CHUNK = re.compile(r'[^"\\]+|\\[\s\S]')
MODULE_OR_ATTRIBUTE = re.compile(
    r"(?P<attribute>#\s*(?P<inner>!)?\s*\[)|\b(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+"
    r"(?P<name>(?:r#)?[^\W\d]\w*)\s*(?P<end>[{;])"
)
TEST_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(\s*test\s*,?\s*\)\s*\]")
PATH_ATTRIBUTE = re.compile(r"#\s*\[\s*path\s*=\s*\]")
RAW_PATH = re.compile(r'r(?P<hashes>\#*)"(?P<path>.*)"(?P=hashes)', re.DOTALL)
PATH_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]+)\}|([\\\"nt0r])|\n\s*)")
PATH_ESCAPES = dict(zip('\\"nt0r', '\\"\n\t\0\r'))


def blank(text):
    """Preserve line breaks and offsets while hiding a span."""
    return re.sub(r"[^\n]", " ", text)


def token_end(source, token):
    kind = token.lastgroup
    end = token.end()
    if kind == "block":
        depth = 1
        for delimiter in BLOCK_DELIMITER.finditer(source, end):
            depth += 1 if delimiter[0] == "/*" else -1
            if not depth:
                return delimiter.end()
        return len(source)
    if kind == "raw":
        terminator = '"' + token["hashes"]
        closing = source.find(terminator, end)
        return len(source) if closing < 0 else closing + len(terminator)
    if kind == "string":
        while chunk := STRING_CHUNK.match(source, end):
            end = chunk.end()
        return min(end + 1, len(source))
    return end


def rust_views(source):
    """Get a view for module discovery and a view for counting code lines."""
    syntax = list(source)
    code = list(source)
    offset = 0
    while token := RUST_TOKEN.search(source, offset):
        offset = token_end(source, token)
        start = token.start()
        hidden = blank(source[start:offset])
        syntax[start:offset] = hidden
        if token.lastgroup in ("line", "block"):
            code[start:offset] = hidden
    return "".join(syntax), code


def closing_delimiters(syntax):
    ends = {}
    stack = []
    for match in re.finditer(r"[{}\[\]]", syntax):
        if match[0] in "{[":
            stack.append(match)
        elif stack and (stack[-1][0], match[0]) in (("{", "}"), ("[", "]")):
            ends[stack.pop().start()] = match.end()
    return ends


def path_value(syntax, source, start, end):
    if not PATH_ATTRIBUTE.fullmatch(syntax[start:end]):
        return None
    value = source[syntax.index("=", start, end) + 1:end - 1].strip()
    if raw := RAW_PATH.fullmatch(value):
        return raw["path"]
    if value.startswith('"') and value.endswith('"'):
        return PATH_ESCAPE.sub(decode_path_escape, value[1:-1])
    return None


def decode_path_escape(match):
    if match[1] or match[2]:
        return chr(int((match[1] or match[2]).replace("_", ""), 16))
    return PATH_ESCAPES.get(match[3], "")


def scan_source(file):
    """Count a file's code and identify modules that live in other files."""
    source = file.read_text(encoding="utf-8-sig")
    syntax, code = rust_views(source)
    ends = closing_delimiters(syntax)
    directory = file.parent if file.name in ("lib.rs", "main.rs", "mod.rs") else file.with_suffix("")
    # Each inline module contributes a scope even when only its descendants are out of line.
    inline_modules = []
    normal = set()
    tests = set()
    attributes = []
    file_prefix = True
    test_file = False
    offset = 0
    while item := MODULE_OR_ATTRIBUTE.search(syntax, offset):
        start = item.start()
        while inline_modules and start >= inline_modules[-1][0]:
            inline_modules.pop()
        if syntax[offset:start].strip():
            attributes.clear()
            file_prefix = False
        offset = item.end()
        if item["attribute"]:
            offset = ends.get(offset - 1, offset)
            if item["inner"]:
                if file_prefix and TEST_ATTRIBUTE.fullmatch(syntax[start:offset]):
                    test_file = True
                attributes.clear()
                continue
            file_prefix = False
            attributes.append((start, offset))
            continue

        file_prefix = False
        name = item["name"].removeprefix("r#")
        test_attribute = any(TEST_ATTRIBUTE.fullmatch(syntax[a:b]) for a, b in attributes)
        test_module = test_attribute or bool(inline_modules and inline_modules[-1][2])
        base = inline_modules[-1][1] if inline_modules else directory
        path_base = base if inline_modules else file.parent
        path = next((path for a, b in attributes if (path := path_value(syntax, source, a, b)) is not None), None)

        if item["end"] == "{":
            end = ends.get(offset - 1)
            if end is not None:
                inline_modules.append((end, path_base / path if path is not None else base / name, test_module))
                if test_attribute:
                    code[attributes[0][0]:end] = blank(source[attributes[0][0]:end])
        else:
            targets = tests if test_module else normal
            if path is None:
                targets.update((base / f"{name}.rs", base / name / "mod.rs"))
            else:
                targets.add((path_base / path).resolve())
            if test_attribute:
                code[attributes[0][0]:offset] = blank(source[attributes[0][0]:offset])
        attributes.clear()

    lines = sum(bool(line.strip()) for line in "".join(code).split("\n"))
    return lines, normal, tests, test_file


def reachable_modules(roots, references, blocked=frozenset()):
    visited = set()
    pending = set(roots)
    while pending:
        path = pending.pop()
        if path in references and path not in visited and path not in blocked:
            visited.add(path)
            pending.update(references[path] - visited)
    return visited


def count_core_lines(src):
    counts = {}
    references = {}
    test_roots = set()
    test_files = set()
    # Cargo's build-script output directory and the crate-level tests, benches and examples
    # are outside src. Count every .rs file here, without relying on ignore or naming rules.
    for file in sorted(src.rglob("*.rs")):
        if file.is_file():
            counts[file], references[file], tests, test_file = scan_source(file)
            test_roots.update(tests)
            if test_file:
                test_files.add(file)

    tests = reachable_modules(test_roots | test_files, references)
    # Keep files also reached by an ordinary declaration, even if tests reuse them.
    roots = (counts.keys() - tests) | {src / "lib.rs", src / "main.rs"}
    production = reachable_modules(roots, references, blocked=test_files)
    return sum(counts[file] for file in production)


def check(src, report=print):
    lines = count_core_lines(src)
    result = f"Mesh native core: {lines} Rust code lines (limit: {LIMIT})."
    if lines > LIMIT:
        report(f"::error::{result}")
        return 1
    report(result)
    return 0


def self_test():
    with TemporaryDirectory() as work:
        crate = Path(work)
        src = crate / "src"
        src.mkdir()
        root = src / "lib.rs"
        root.write_text(
            '#![forbid(unsafe_code)]\n// Comment\n\n/* Outer\n /* Nested */\n*/\n'
            'fn stable() {} // Inline comment\n'
            'const TEXT: &str = r#"/*\n#[cfg(test)] mod fake {}\n*/"#;\n'
            "const QUOTE: char = '\\'';\n"
            '#[cfg(test)] mod inline { fn helper() {} mod child; } fn shared_line() {}\n'
            '#[allow(dead_code)]\n#[cfg( /* comment */ test, )]\nmod external;\n'
            '#[cfg(test)] #[path = r#"helpers/alternate.rs"#] mod alternate;\n'
            '#[path = "helpers/shared.rs"] mod shared;\n'
            '#[cfg(test)] #[path = "helpers/shared.rs"] mod shared_in_test;\n'
            'mod gated;\n',
            encoding="utf-8",
        )
        paths = {
            src / "external.rs": "mod child;\nfn helper() {}\n",
            src / "external/child.rs": "fn helper() {}\n",
            src / "inline/child.rs": "fn helper() {}\n",
            src / "gated.rs": "//! Test helpers.\n#![allow(dead_code)]\n#![cfg(test)]\nmod child;\n",
            src / "gated/child.rs": "fn helper() {}\n",
            src / "helpers/alternate.rs": "fn helper() {}\n",
            src / "helpers/shared.rs": "fn shared() {}\n",
            src / "note.txt": "fn ignored() {}\n",
            crate / "tests/integration.rs": "fn ignored() {}\n",
            crate / "benches/bench.rs": "fn ignored() {}\n",
            crate / "examples/example.rs": "fn ignored() {}\n",
            crate / "target/out/generated.rs": "fn ignored() {}\n",
        }
        for file, content in paths.items():
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content, encoding="utf-8")
        fixture_lines = 10
        assert count_core_lines(src) == fixture_lines

        extra = src / "extra.rs"
        at_limit = "fn line() {}\n" * (LIMIT - fixture_lines)
        messages = []
        extra.write_text(at_limit, encoding="utf-8")
        assert check(src, messages.append) == 0
        assert f"{LIMIT} Rust code lines" in messages[-1]
        extra.write_text(at_limit + "fn over() {}\n", encoding="utf-8")
        assert check(src, messages.append) == 1
        assert f"{LIMIT + 1} Rust code lines" in messages[-1]
    print("Mesh native core line budget self-test passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not CORE_SRC.is_dir():
        parser.error("missing crates/mesh-native-core/src")
    return check(CORE_SRC)


if __name__ == "__main__":
    raise SystemExit(main())
