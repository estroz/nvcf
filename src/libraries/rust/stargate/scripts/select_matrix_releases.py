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
import subprocess
import sys


CONTRACT_PATHS = (
    "src/libraries/rust/stargate/crates/proto/proto/stargate.proto",
    "src/libraries/rust/stargate/crates/protocol/quic.capnp",
    "src/libraries/rust/stargate/crates/protocol/src/tunnel_contract.rs",
)

# D-DSC-06, D-TST-02 (SRD SVC-04): since the L2 shim, crates/protocol re-exports the wire code of
# `dynamo-pool-link`, so the two tunnel paths above are absent and say nothing about the wire.
# For a tag in that layout the contract is the shim, its released-contract test, and the pinned
# `dynamo-pool-link` entry of Cargo.lock; a wire change in pool-link must bump its version, which
# changes the digest. These inputs are added only when the lock has the entry, so tags from before
# the shim hash exactly as they always did.
SHIM_CONTRACT_PATHS = (
    "src/libraries/rust/stargate/crates/protocol/src/lib.rs",
    "src/libraries/rust/stargate/crates/protocol/tests/released_contract_fixtures.rs",
)
CARGO_LOCK_PATH = "src/libraries/rust/stargate/Cargo.lock"
POOL_LINK_PACKAGE = "dynamo-pool-link"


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
        digest.update(f"{POOL_LINK_PACKAGE}={pool_link}\n".encode())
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
