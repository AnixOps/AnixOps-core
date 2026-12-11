"""Offline regression fixtures for check-core-lines.py --self-test."""

import shutil
from pathlib import Path
from tempfile import TemporaryDirectory


def check_modules(src, production_sources):
    root = src / "lib.rs"
    root.write_text(
        '#![forbid(unsafe_code)]\n// Comment\n\n/* Outer\n /* Nested */\n*/\n'
        'fn stable() {} // Inline comment\n'
        'const TEXT: &str = r#"/*\n#[cfg(test)] mod fake {}\n*/"#;\n'
        "const QUOTE: char = '\\'';\n"
        '#[cfg(test)] mod inline { fn helper() {} mod child; } fn shared_line() {}\n'
        'mod inner { #![allow(dead_code)] #![cfg(test)] fn helper() {} mod child; }\n'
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
        src / "inner/child.rs": "fn helper() {}\n",
        src / "gated.rs": "//! Test helpers.\n#![allow(dead_code)]\n#![cfg(test)]\nmod child;\n",
        src / "gated/child.rs": "fn helper() {}\n",
        src / "helpers/alternate.rs": "mod child; mod shared;\n",
        src / "helpers/child.rs": "fn helper() {}\n",
        src / "helpers/alternate/child.rs": "fn unrelated() {}\n",
        src / "helpers/shared.rs": "mod production_child;\n",
        src / "helpers/production_child.rs": "fn retained() {}\n",
        src / "helpers/shared/production_child.rs": "fn test_child() {}\n",
        src / "note.txt": "fn ignored() {}\n",
        src.parent / "tests/integration.rs": "fn ignored() {}\n",
        src.parent / "benches/bench.rs": "fn ignored() {}\n",
        src.parent / "examples/example.rs": "fn ignored() {}\n",
        src.parent / "target/out/generated.rs": "fn ignored() {}\n",
    }
    for file, content in paths.items():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
    copied = production_sources(src)
    expected = {root, src / "helpers/shared.rs", src / "helpers/production_child.rs",
                src / "helpers/alternate/child.rs"}
    assert set(copied) == expected, set(copied) ^ expected
    assert 'fn shared_line() {}' in copied[root] and 'fn helper() {}' not in copied[root]
    assert 'mod inner' not in copied[root] and 'mod external' not in copied[root]
    assert '#[cfg(test)] mod fake {}' in copied[root] and '/* Nested */' in copied[root]

    # If cfg_attr selects the same file in production, its children count too.
    with root.open("a", encoding="utf-8") as handle:
        handle.write('#[cfg_attr(unix, path = "helpers/alternate.rs")] mod maybe_shared;\n')
    (src / "maybe_shared.rs").touch()
    shared = production_sources(src)
    assert src / "helpers/alternate.rs" in shared and src / "helpers/child.rs" in shared

    root.write_text('macro_rules! load { () => { mod gated_by_caller; }; }\nload!();\n'
                    '#[cfg(test)] #[path="gated_by_caller.rs"] mod fixture;', encoding="utf-8")
    beside_root = src / "gated_by_caller.rs"
    beside_root.write_text("fn used_in_production() {}\n", encoding="utf-8")
    assert beside_root in production_sources(src)


def check_real_counter(src, check, limit):
    if not shutil.which("tokei"):
        print("SKIP real Rust code count fixture: tokei is unavailable.")
        return
    src.mkdir()
    (src / "lib.rs").write_text(
        "// comment\n\n/* block\n   comment */\nfn first() {} // trailing comment\n"
        "#[cfg(test)] mod tests { fn skipped() {} }\nfn second() {}\n", encoding="utf-8"
    )
    messages = []
    assert check(src, report=messages.append) == 0
    assert messages == [f"Mesh native core: 2 Rust code lines (limit: {limit})."]


def self_test(production_sources, check, limit):
    with TemporaryDirectory() as work:
        crate = Path(work)
        src = crate / "src"
        src.mkdir()
        check_modules(src, production_sources)
        messages = []
        assert check(src, lambda _: limit, messages.append) == 0
        assert f"{limit} Rust code lines" in messages[-1]
        assert check(src, lambda _: limit + 1, messages.append) == 1
        assert f"{limit + 1} Rust code lines" in messages[-1]
        check_real_counter(crate / "real-counter", check, limit)
    print("Mesh native core line budget self-test passed.")
