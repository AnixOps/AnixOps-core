"""Exercise the macOS job's ordering and failure paths with stand-in scripts on Linux."""

import runpy
import subprocess
import tempfile
from pathlib import Path

run = runpy.run_path(str(Path(__file__).with_name("ci-mesh-macos.py")))["run"]
targets = ["aarch64-apple-darwin", "x86_64-apple-darwin"]


def exercise(failure):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, action in [
            ("build-mesh-node", 'if [[ "$1" == aarch64-* ]]; then step native; else step intel; fi'),
            ("mesh-device-smoke-macos", 'test -f "$root/native"; step smoke'),
            ("mesh-node-installer-test", 'test -f "$root/smoke"; step installer'),
        ]:
            script = root / f"{name}.sh"
            script.write_text(f"""#!/usr/bin/env bash
set -eu
root="$(dirname "$0")"
step() {{
    if [[ "$1" == "{failure}" ]]; then exit 17; fi
    if [[ "$1" == installer && "{failure}" == timeout ]]; then sleep 20; fi
    touch "$root/$1"
}}
{action}
""")
            script.chmod(0o755)
        try:
            run(root, targets, root, installer_timeout=1)
        except subprocess.CalledProcessError as error:
            assert failure in ("native", "intel", "smoke", "installer") and error.returncode == 17
        except subprocess.TimeoutExpired:
            assert failure == "timeout"
        else:
            assert not failure
            assert all((root / stage).exists() for stage in ("native", "intel", "smoke", "installer"))


for case in ("", "native", "intel", "smoke", "installer", "timeout"):
    exercise(case)
