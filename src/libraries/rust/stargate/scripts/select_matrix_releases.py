#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Select the supported releases whose binaries the release matrix runs.

Reads the JSON written by select_compatibility_baseline.py on stdin and prints
one tag per line. The selection keeps the first supported release (by
publication order) for each distinct Stargate/Pylon wire contract, plus the
newest supported release. The oldest supported release is always first.
Contract files must be readable at every tag; fetch the tags first.
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys


CONTRACT_PATHS = (
    "src/libraries/rust/stargate/crates/proto/proto/stargate.proto",
    "src/libraries/rust/stargate/crates/protocol/quic.capnp",
    "src/libraries/rust/stargate/crates/protocol/src/tunnel_contract.rs",
)

# D-DSC-06, D-TST-02 (SRD SVC-04): since the L2 shim, crates/protocol re-exports the wire code of
# `dynamo-pool-link`, so the two tunnel paths above are absent and say nothing about the wire.
# For a tag in that layout the contract is the shim, its released-contract test, and pool-link's
# own wire contract, read from the dependency's source: its Cap'n Proto schema, its
# tunnel_contract.rs, and every top-level constant item of its src/wire.rs, src/wire/control.rs,
# src/wire/protocol.rs and (when present) src/wire/stream.rs: PROTOCOL_VERSION,
# MIN_SUPPORTED_PROTOCOL_VERSION, the control-frame caps such as MAX_DRAIN_NAMES and
# MAX_DRAIN_NAME_BYTES, and the request-path caps such as MAX_HANDSHAKE_BYTES,
# MAX_REQUEST_HEAD_BYTES and the reader options (hashing a constant that is not wire-affecting
# only over-selects, which is harmless). pool-link's crate version does not follow its wire, so it is not hashed. The source
# is a path dependency's directory (as the tag's workspace manifest names it, relative to the
# workspace in this checkout) or a registry source unpacked under CARGO_HOME. When neither
# applies (a git source), the lock entry, whose source names the commit, stands for it. These
# inputs are added only when the lock has the entry, so tags from before the shim hash exactly as
# they always did.
#
# Limitation: a path dependency is not pinned by the tag. Its files are read from whatever the
# sibling checkout holds now, so every tag with the path layout gets the digest of the current
# pool-link, and two such tags built against different pool-link wires look like one contract.
# This is inherent to the POC's path dependency (no released tag uses it); it ends when pool-link
# becomes a git or registry dependency, which the workspace Cargo.toml requires before merging.
SHIM_CONTRACT_PATHS = (
    "src/libraries/rust/stargate/crates/protocol/src/lib.rs",
    "src/libraries/rust/stargate/crates/protocol/tests/released_contract_fixtures.rs",
)
CARGO_LOCK_PATH = "src/libraries/rust/stargate/Cargo.lock"
WORKSPACE_DIR = "src/libraries/rust/stargate"
WORKSPACE_MANIFEST_PATH = f"{WORKSPACE_DIR}/Cargo.toml"
POOL_LINK_PACKAGE = "dynamo-pool-link"
POOL_LINK_CONTRACT_FILES = ("schema/pool_link.capnp", "src/wire/tunnel_contract.rs")
POOL_LINK_CONSTANT_FILES = ("src/wire.rs", "src/wire/control.rs", "src/wire/protocol.rs")
# Hashed when present; marked absent otherwise.
POOL_LINK_OPTIONAL_CONSTANT_FILES = ("src/wire/stream.rs",)
# The start of a top-level constant item: `const`, `pub const` or `pub(...) const`, at column 0,
# with an upper-case name (so `const fn` is not one).
CONSTANT_START = re.compile(r"^(?:pub(?:\([^)]*\))? )?const [A-Z][A-Z0-9_]*\b", re.MULTILINE)


def constant_items(text):
    """Every top-level constant item of Rust source `text`, from its `const` to the `;` that ends
    it outside brackets, string literals and line comments, so a block-valued item is whole."""
    items = []
    position = 0
    for start in CONSTANT_START.finditer(text):
        if start.start() < position:
            continue
        end = constant_item_end(text, start.end())
        items.append(text[start.start():end + 1])
        position = end + 1
    return items


def constant_item_end(text, index):
    """The index of the `;` that ends the constant item whose body starts at `index`."""
    depth = 0
    while index < len(text):
        char = text[index]
        if char == '"':
            index += 1
            while index < len(text) and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = len(text) if newline < 0 else newline
            continue
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == ";" and depth == 0:
            return index
        index += 1
    raise ValueError("unterminated constant item")


def select_matrix(supported_tags, contract_digest):
    if not supported_tags:
        raise ValueError("no supported releases to select from")
    selected = []
    seen = set()
    for tag in supported_tags:
        digest = contract_digest(tag)
        if digest not in seen:
            seen.add(digest)
            selected.append(tag)
    if supported_tags[-1] not in selected:
        selected.append(supported_tags[-1])
    return selected


def pool_link_lock_entry(lock_text):
    """The `version`, `source` and `checksum` lines of the pool-link package, or None."""
    for block in lock_text.split("[[package]]"):
        lines = [line.strip() for line in block.strip().splitlines()]
        if f'name = "{POOL_LINK_PACKAGE}"' in lines:
            return "\n".join(
                line for line in lines
                if line.startswith(("version = ", "source = ", "checksum = "))
            )
    return None


def pool_link_path(manifest_text):
    """The `path` of the workspace's `dynamo-pool-link` dependency, or None."""
    for line in manifest_text.splitlines():
        entry = re.match(rf"\s*{re.escape(POOL_LINK_PACKAGE)}\s*=\s*{{(.*)}}", line)
        if entry:
            path = re.search(r'path\s*=\s*"([^"]+)"', entry.group(1))
            return path.group(1) if path else None
    return None


def lock_field(lock_entry, field):
    """The value of `field` in a lock entry from pool_link_lock_entry, or None."""
    match = re.search(rf'^{field} = "([^"]*)"$', lock_entry, re.MULTILINE)
    return match.group(1) if match else None


def pool_link_source_dir(tag, lock_entry):
    """Where pool-link's source is for `tag`, or None when it cannot be read (a git source)."""
    manifest = subprocess.run(["git", "show", f"refs/tags/{tag}:{WORKSPACE_MANIFEST_PATH}"],
                              capture_output=True, text=True, check=False)
    path = pool_link_path(manifest.stdout) if manifest.returncode == 0 else None
    if path is not None:
        root = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True,
                              text=True, check=True).stdout.strip()
        return (pathlib.Path(root) / WORKSPACE_DIR / path).resolve()
    source = lock_field(lock_entry, "source") or ""
    version = lock_field(lock_entry, "version")
    if source.startswith("registry+") and version:
        cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
        for candidate in sorted((cargo_home / "registry" / "src").glob(
                f"*/{POOL_LINK_PACKAGE}-{version}")):
            return candidate
        raise ValueError(f"{POOL_LINK_PACKAGE} {version} is not unpacked under {cargo_home}; "
                         "fetch the tag's dependencies first")
    return None


def pool_link_contract(source_dir):
    """The digest lines of pool-link's wire contract in `source_dir`."""
    lines = []
    for relative in POOL_LINK_CONTRACT_FILES:
        file = source_dir / relative
        if not file.is_file():
            raise ValueError(f"{POOL_LINK_PACKAGE} contract file missing: {file}")
        lines.append(f"{POOL_LINK_PACKAGE}:{relative}="
                     f"{hashlib.sha256(file.read_bytes()).hexdigest()}\n")
    for relative in (*POOL_LINK_CONSTANT_FILES, *POOL_LINK_OPTIONAL_CONSTANT_FILES):
        file = source_dir / relative
        if not file.is_file():
            if relative in POOL_LINK_OPTIONAL_CONSTANT_FILES:
                lines.append(f"{POOL_LINK_PACKAGE}:{relative}=absent\n")
                continue
            raise ValueError(f"{POOL_LINK_PACKAGE} contract file missing: {file}")
        constants = constant_items(file.read_text())
        if relative == "src/wire.rs" and not any(
                item.startswith("pub const PROTOCOL_VERSION:") for item in constants):
            raise ValueError(f"no PROTOCOL_VERSION constant in {file}")
        lines.extend(f"{POOL_LINK_PACKAGE}:{relative}:{item}\n" for item in constants)
    return lines


def git_contract_digest(tag):
    digest = hashlib.sha256()
    for path in CONTRACT_PATHS:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}:{path}"],
            capture_output=True, text=True, check=False,
        )
        # A contract file that did not exist yet is part of that release's contract.
        digest.update(f"{path}={result.stdout.strip() or 'absent'}\n".encode())
    lock = subprocess.run(["git", "show", f"refs/tags/{tag}:{CARGO_LOCK_PATH}"],
                          capture_output=True, text=True, check=False)
    pool_link = pool_link_lock_entry(lock.stdout) if lock.returncode == 0 else None
    if pool_link is not None:
        for path in SHIM_CONTRACT_PATHS:
            result = subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}:{path}"],
                capture_output=True, text=True, check=False,
            )
            digest.update(f"{path}={result.stdout.strip() or 'absent'}\n".encode())
        source_dir = pool_link_source_dir(tag, pool_link)
        if source_dir is None:
            digest.update(f"{POOL_LINK_PACKAGE}={pool_link}\n".encode())
        else:
            for line in pool_link_contract(source_dir):
                digest.update(line.encode())
    if not subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
                          capture_output=True, check=False).returncode == 0:
        raise ValueError(f"release tag is not fetched: {tag}")
    return digest.hexdigest()


def main():
    baseline = json.load(sys.stdin)
    for tag in select_matrix(baseline["supported_tags"], git_contract_digest):
        print(tag)


if __name__ == "__main__":
    main()
