"""Build Intel while testing the completed arm64 binary on the same Mac."""

import os
import signal
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def child(command, **kwargs):
    # The build script starts Cargo and the installers launch helpers. Reap the
    # whole process group on timeout, cancellation or a failed sibling.
    with subprocess.Popen(command, start_new_session=True, **kwargs) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def check(process, timeout=None):
    if process.wait(timeout=timeout):
        raise subprocess.CalledProcessError(process.returncode, process.args)


def run(scripts, targets, work, installer_timeout=8 * 60):
    if targets != ["aarch64-apple-darwin", "x86_64-apple-darwin"]:
        raise ValueError(f"unexpected macOS targets: {targets}")
    native, intel = targets
    dist = Path("dist/mesh-node")
    build = scripts / "build-mesh-node.sh"
    binary = dist.resolve() / f"anixops-mesh-ci-{native}"
    subprocess.run([build, native, "ci", dist], check=True)
    # Cargo writes a different target and dist filename. Keep launchd tests
    # serial and give the cross-build its own log to avoid mixing groups.
    with tempfile.TemporaryFile() as log:
        try:
            with child([build, intel, "ci", dist], stdout=log, stderr=subprocess.STDOUT) as cross:
                with child([scripts / "mesh-device-smoke-macos.sh", binary, work / "mesh-device"]) as smoke:
                    check(smoke)
                with child([scripts / "mesh-node-installer-test.sh", binary, work / "mesh-node-installer"]) as install:
                    check(install, installer_timeout)
                check(cross)
        finally:
            print(f"::group::{intel}")
            log.seek(0)
            print(log.read().decode(errors="replace"))
            print("::endgroup::")


if __name__ == "__main__":
    run(Path(__file__).resolve().parent, os.environ["TARGETS"].split(), Path(os.environ["RUNNER_TEMP"]))
