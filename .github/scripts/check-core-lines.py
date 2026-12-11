#!/usr/bin/env python3
"""Enforce the mesh-native Rust source budget from mesh-native.md §0.7."""

import argparse
import json
import re
import runpy
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

LIMIT = 6000
CORE_SRC = Path(__file__).resolve().parents[2] / "crates/mesh-native-core/src"

# Only these tokens can hide Rust comment delimiters or module declarations.
RUST_TOKEN = re.compile(
    r"(?P<line>//[^\n]*)|(?P<block>/\*)|(?P<raw>(?<!\w)(?:br|cr|r)(?P<hashes>\#*)\")"
    r"|(?P<string>\")|(?P<char>'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n]))')"
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")
STRING_CHUNK = re.compile(r'[^"\\]+|\\[\s\S]')
IDENTIFIER = r"(?:r#)?[^\W\d]\w*"
SOURCE_ITEM = re.compile(
    r"(?P<attribute>#\s*(?P<inner>!)?\s*\[)|\b(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+"
    rf"(?P<name>{IDENTIFIER})\s*(?P<end>[{{;])"
    rf"|\b(?:macro_rules\s*!\s*{IDENTIFIER}|(?P<macro>{IDENTIFIER})\s*!)\s*"
    r"(?P<macro_body>[(\[{])"
)
TEST_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(\s*test\s*,?\s*\)\s*\]")
INNER_ATTRIBUTE = re.compile(r"\s*#\s*!\s*\[")
PATH_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*path\s*=")
CONDITIONAL_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*cfg_attr\s*\(")
PATH_ASSIGNMENT = re.compile(r"\bpath\s*=")
PATH_LITERAL = re.compile(r'\s*(?:r(?P<hashes>#*)"(?P<raw>.*?)"(?P=hashes)|"(?P<cooked>(?:[^"\\]|\\.)*)")', re.DOTALL)
PATH_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]+)\}|([\\\"nt0r])|\n\s*)")
PATH_ESCAPES = dict(zip('\\"nt0r', '\\"\n\t\0\r'))


class Reference(NamedTuple):
    candidates: tuple[Path, ...]
    uses_stem: bool = False
    default_lookup: bool = False
    test: bool = False
    uncertain: bool = False
    macro: bool = False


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
    """Mask Rust tokens for discovery while retaining literals for path attributes."""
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
    return "".join(syntax), "".join(code)


def closing_delimiters(syntax):
    ends = {}
    stack = []
    for match in re.finditer(r"[(){}\[\]]", syntax):
        if match[0] in "{[(":
            stack.append(match)
        elif stack and (stack[-1][0], match[0]) in (("{", "}"), ("[", "]"), ("(", ")")):
            ends[stack.pop().start()] = match.end()
    return ends


def path_value(source, start, end):
    if literal := PATH_LITERAL.match(source, start, end):
        return literal["raw"] if literal["raw"] is not None else PATH_ESCAPE.sub(decode_path_escape, literal["cooked"])
    return None


def decode_path_escape(match):
    if match[1] or match[2]:
        return chr(int((match[1] or match[2]).replace("_", ""), 16))
    return PATH_ESCAPES.get(match[3], "")


def module_paths(attributes, syntax, uncommented):
    custom, alternatives = None, []
    for start, end in attributes:
        if attribute := PATH_ATTRIBUTE.match(syntax, start, end):
            custom = path_value(uncommented, attribute.end(), end) or ""
        elif CONDITIONAL_ATTRIBUTE.match(syntax, start, end):
            alternatives.extend(path_value(uncommented, match.end(), end)
                                for match in PATH_ASSIGNMENT.finditer(syntax, start, end))
    return custom, alternatives


def inner_attributes(syntax, ends, offset):
    while attribute := INNER_ATTRIBUTE.match(syntax, offset):
        end = ends.get(attribute.end() - 1)
        if end is None:
            break
        yield syntax.index("#", offset, end), end
        offset = end


def test_only(attributes, syntax):
    return any(TEST_ATTRIBUTE.fullmatch(syntax[a:b]) for a, b in attributes)


def source_items(syntax, ends, offset):
    """Yield module and macro headers with the attributes that apply to the item."""
    attributes = []
    while item := SOURCE_ITEM.search(syntax, offset):
        start = item.start()
        if syntax[offset:start].strip():
            attributes.clear()
        offset = item.end()
        if item["attribute"]:
            offset = ends.get(offset - 1, offset)
            if item["inner"]:
                attributes.clear()
            else:
                attributes.append((start, offset))
            continue
        if item["macro_body"]:
            offset = ends.get(offset - 1, len(syntax))
        elif item["end"] == "{":
            attributes.extend(inner_attributes(syntax, ends, offset))
        yield item, attributes, offset
        attributes = []


def external_references(directory, name, uses_stem, path_stem, custom, alternatives, test):
    if custom is None:
        candidates = (directory / f"{name}.rs", directory / name / "mod.rs")
        yield Reference(candidates, uses_stem, default_lookup=True, test=test, uncertain=bool(alternatives))
    else:
        candidates = (directory / custom,) if custom else ()
        yield Reference(candidates, path_stem, test=test, uncertain=not custom)
    for alternative in alternatives:
        candidates = (directory / alternative,) if alternative else ()
        yield Reference(candidates, path_stem, test=test, uncertain=True)


def macro_references(item, end, syntax, uncommented):
    if item["macro"] == "include":
        path = path_value(uncommented, item.end(), end - 1)
        yield Reference((Path(path),) if path else (), uncertain=True, macro=True)
    elif re.search(r"\b(?:mod\b|include\s*!)", syntax[item.end():end - 1]):
        # A macro can emit a production reference. Its expansion has no fixed file context here.
        yield Reference((), uncertain=True, macro=True)


def scan_source(source):
    """Strip exact test-only module items and collect references to external Rust files."""
    syntax, uncommented = rust_views(source)
    ends = closing_delimiters(syntax)
    prefix = 0
    if syntax.startswith("#!") and not INNER_ATTRIBUTE.match(syntax):
        prefix = syntax.find("\n") + 1
    stripped, scopes, references = list(source), [], []
    for item, attributes, offset in source_items(syntax, ends, prefix):
        while scopes and item.start() >= scopes[-1][0]:
            scopes.pop()
        uses_stem, directory, enclosing_test = scopes[-1][1:] if scopes else (True, Path(), False)
        gated = test_only(attributes, syntax)
        test = enclosing_test or gated
        if item["macro_body"]:
            if not test:
                references.extend(macro_references(item, offset, syntax, uncommented))
            continue

        name = item["name"].removeprefix("r#")
        custom, alternatives = module_paths(attributes, syntax, uncommented)
        path_stem = uses_stem and bool(scopes)
        if item["end"] == "{":
            end = ends.get(offset - 1)
            if end is None:
                continue
            scope_stem = uses_stem if custom is None else path_stem
            scopes.append((end, scope_stem, directory / (custom or name), test))
            if alternatives or custom == "":
                references.append(Reference((), test=test, uncertain=True))
        else:
            end = offset
            references.extend(external_references(directory, name, uses_stem, path_stem, custom, alternatives, test))
        if gated:
            first = min(attributes[0][0], item.start())
            stripped[first:end] = blank(source[first:end])
    return "".join(stripped), references, test_only(inner_attributes(syntax, ends, prefix), syntax)


def walk_modules(seeds, files):
    production, tests, keep, visited = set(), set(), set(), set()
    pending = list(seeds)
    while pending:
        file, default_context, inherited_test = state = pending.pop()
        if state in visited:
            continue
        visited.add(state)
        _, references, test_file = files[file]
        test = inherited_test or test_file
        (tests if test else production).add(file)
        for reference in references:
            if reference.macro and test:
                continue
            base = file.with_suffix("") if reference.uses_stem and default_context else file.parent
            targets = [path for candidate in reference.candidates if (path := (base / candidate).resolve()) in files]
            target_test = test or reference.test
            if len(targets) > 1 or reference.uncertain:
                keep.update(targets if reference.candidates else files)
                target_test = False
            # A file loaded via #[path] resolves children beside the selected file.
            pending.extend((target, reference.default_lookup and target.name != "mod.rs", target_test)
                           for target in targets)
    return production, tests, keep


def production_sources(src):
    """Return stripped Rust sources, keeping files shared with production or unresolved."""
    src = src.resolve()
    files = {file: scan_source(file.read_text(encoding="utf-8-sig"))
             for file in sorted(src.rglob("*.rs")) if file.is_file()}
    roots = {src / "lib.rs", src / "main.rs", *src.glob("bin/*.rs"), *src.glob("bin/*/main.rs")}
    seeds = [(file, False, False) for file in roots & files.keys()]
    production, tests, keep = walk_modules(seeds, files)
    # Files outside the known crate module tree still count, unless they explicitly gate themselves on tests.
    other = files.keys() - production - tests
    extra = [(file, file.name != "mod.rs", False) for file in other]
    other_production, _, other_keep = walk_modules(extra, files)
    included = production | other_production | keep | other_keep
    return {file: files[file][0] for file in sorted(included)}


def tokei_count(directory):
    output = subprocess.check_output(
        ["tokei", "--output", "json", "--hidden", "--no-ignore", "."], cwd=directory, text=True
    )
    files = set(directory.rglob("*.rs"))
    data = json.loads(output)
    if not files and "Rust" not in data:
        return 0
    rust = data["Rust"]
    reported = {directory / item["name"] for item in rust["reports"]}
    if rust["inaccurate"] or reported != files:
        raise ValueError("tokei did not account for every Rust source file")
    return rust["code"]


def check(src, counter=tokei_count, report=print):
    with TemporaryDirectory() as work:
        directory = Path(work)
        for file, source in production_sources(src).items():
            copy = directory / file.relative_to(src)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_text(source, encoding="utf-8")
        lines = counter(directory)
    result = f"Mesh native core: {lines} Rust code lines (limit: {LIMIT})."
    report(f"::error::{result}" if lines > LIMIT else result)
    return int(lines > LIMIT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        fixture = Path(__file__).with_name("test_core_lines.py")
        runpy.run_path(str(fixture))["self_test"](production_sources, check, LIMIT)
        return 0
    if not CORE_SRC.is_dir():
        parser.error("missing crates/mesh-native-core/src")
    return check(CORE_SRC)


if __name__ == "__main__":
    raise SystemExit(main())
