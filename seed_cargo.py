"""Populate the scan cache without running Cargo in the candidate checkout."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

from trusted_codeql import SHA, STATIC_FIXTURE, SYSTEM_PATH, checkout


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?")
DIGEST = re.compile(r"[a-f0-9]{64}")


def registry_packages(source):
    packages = {}
    for lock in sorted(source.rglob("Cargo.lock")):
        if lock.relative_to(source).is_relative_to(STATIC_FIXTURE):
            continue
        if lock.stat().st_size > 2_000_000:
            raise ValueError("a Cargo lockfile exceeds the size limit")
        for package in tomllib.loads(lock.read_text())["package"]:
            if "source" not in package:
                continue
            name, version, digest = (package[key] for key in ("name", "version", "checksum"))
            if (package["source"] != REGISTRY or not NAME.fullmatch(name)
                    or not VERSION.fullmatch(version) or not DIGEST.fullmatch(digest)):
                raise ValueError("the trusted scan supports only locked crates.io registry dependencies")
            filename = f"{name}-{version}.crate"
            if packages.setdefault((name, version, filename), digest) != digest:
                raise ValueError("Cargo lockfiles disagree on the crate checksum")
    return packages


def verify_archive(cache, filename, digest):
    archives = list((cache / "registry/cache").glob(f"index.crates.io-*/{filename}"))
    if not archives:
        return False
    for archive in archives:
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("registry archive differs from the locked checksum")
    return True


def seed(pr, head, cache, temp):
    with TemporaryDirectory(prefix="cargo-locks-", dir=temp) as path:
        root = Path(path)
        home = root / "home"
        home.mkdir()
        env = {"PATH": SYSTEM_PATH, "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
        source = checkout(pr, head, root, env)
        if any(config.is_file() for cargo in source.rglob(".cargo")
               for config in (cargo / "config", cargo / "config.toml")):
            raise ValueError("candidate Cargo configuration requires scanner review")
        packages = registry_packages(source)
        missing = [(name, version, filename, digest)
                   for (name, version, filename), digest in packages.items()
                   if not verify_archive(cache, filename, digest)]
        if len(missing) > 100:
            raise ValueError("too many registry dependencies missing from the trusted cache")
        # Cargo receives only validated registry coordinates. Its cwd and HOME have no
        # candidate configuration, source files, token, or build outputs.
        tool_bin = Path(os.environ["TRUSTED_RUST_TOOLCHAIN"]) / "bin"
        cargo_env = {**env, "PATH": f"{tool_bin}:{SYSTEM_PATH}", "CARGO_HOME": str(cache)}
        for name, version, filename, digest in missing:
            subprocess.run([tool_bin / "cargo", "info", "--quiet", "--registry", "crates-io", f"{name}@{version}"],
                           cwd=home, env=cargo_env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True, timeout=30)
            if not verify_archive(cache, filename, digest):
                raise ValueError("Cargo did not cache the exact locked crate")


if __name__ == "__main__":
    number, sha, cache_dir, temp_dir = sys.argv[1:]
    if not number.isascii() or not number.isdecimal() or not 1 <= int(number) <= 9_999_999 or not SHA.fullmatch(sha):
        raise SystemExit("expected a PR number and a full commit SHA")
    seed(int(number), sha, Path(cache_dir), Path(temp_dir))
