#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import os
import pathlib
import subprocess
import tempfile
import unittest

import select_matrix_releases
from select_matrix_releases import (
    CARGO_LOCK_PATH, CONTRACT_PATHS, SHIM_CONTRACT_PATHS, WORKSPACE_MANIFEST_PATH, select_matrix)


class SelectMatrixTest(unittest.TestCase):
    def test_keeps_first_release_per_contract_and_the_newest(self):
        digests = {"a": "1", "b": "1", "c": "2", "d": "2", "e": "1"}
        self.assertEqual(select_matrix(list("abcde"), digests.__getitem__), ["a", "c", "e"])
        self.assertEqual(select_matrix(list("abcd"), digests.__getitem__), ["a", "c", "d"])

    def test_single_release_and_unchanged_contract(self):
        self.assertEqual(select_matrix(["a"], lambda tag: "x"), ["a"])
        self.assertEqual(select_matrix(["a", "b", "c"], lambda tag: "x"), ["a", "c"])

    def test_empty_inventory_fails(self):
        with self.assertRaises(ValueError):
            select_matrix([], lambda tag: "x")


class GitDigestTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.TemporaryDirectory()
        self.addCleanup(self.repo.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.repo.name)
        self.addCleanup(os.chdir, self.cwd)
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
        self.git = lambda *args: subprocess.run(["git", *args], check=True, capture_output=True,
                                                env={**os.environ, **env})
        self.git("init", "-q")

    def commit_and_tag(self, tag, contents):
        for path in (*CONTRACT_PATHS, *SHIM_CONTRACT_PATHS, CARGO_LOCK_PATH,
                     WORKSPACE_MANIFEST_PATH):
            file = pathlib.Path(path)
            if path in contents:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(contents[path])
            elif file.exists():
                file.unlink()
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", tag)
        self.git("tag", tag)

    def test_digest_tracks_every_contract_file_and_absence(self):
        proto, capnp, tunnel = CONTRACT_PATHS
        self.commit_and_tag("v1", {proto: "a", capnp: "b"})
        self.commit_and_tag("v2", {proto: "a", capnp: "b"})
        self.commit_and_tag("v3", {proto: "a", capnp: "b", tunnel: "c"})
        self.commit_and_tag("v4", {proto: "a2", capnp: "b", tunnel: "c"})
        digest = select_matrix_releases.git_contract_digest
        self.assertEqual(digest("v1"), digest("v2"))
        self.assertNotEqual(digest("v2"), digest("v3"))
        self.assertNotEqual(digest("v3"), digest("v4"))
        self.assertEqual(select_matrix(["v1", "v2", "v3", "v4"], digest), ["v1", "v3", "v4"])

    def test_tags_before_the_shim_hash_as_they_always_did(self):
        # The digest of a tag without the pool-link lock entry must stay the one the three-path
        # algorithm produced, whatever else Cargo.lock holds.
        proto, capnp, tunnel = CONTRACT_PATHS
        lock = 'version = 3\n\n[[package]]\nname = "capnp"\nversion = "0.23.2"\n'
        self.commit_and_tag("v1", {proto: "a", capnp: "b", tunnel: "c", CARGO_LOCK_PATH: lock})
        expected = hashlib.sha256()
        for path, content in ((proto, "a"), (capnp, "b"), (tunnel, "c")):
            blob = subprocess.run(["git", "hash-object", "--stdin"], input=content.encode(),
                                  capture_output=True, check=True).stdout.decode().strip()
            expected.update(f"{path}={blob}\n".encode())
        self.assertEqual(select_matrix_releases.git_contract_digest("v1"), expected.hexdigest())

    def test_shim_layout_digest_tracks_pool_link_version_and_shim_files(self):
        proto, _, _ = CONTRACT_PATHS
        lib, fixtures = SHIM_CONTRACT_PATHS

        def lock(version, other="1"):
            return (f'[[package]]\nname = "capnp"\nversion = "{other}"\n\n'
                    f'[[package]]\nname = "dynamo-pool-link"\nversion = "{version}"\n'
                    'dependencies = [\n "bytes",\n]\n')

        base = {proto: "a", lib: "pub use x;", fixtures: "t", CARGO_LOCK_PATH: lock("1.8.0")}
        self.commit_and_tag("v1", base)
        self.commit_and_tag("v2", {**base, CARGO_LOCK_PATH: lock("1.8.0", other="2")})
        self.commit_and_tag("v3", {**base, CARGO_LOCK_PATH: lock("1.9.0")})
        self.commit_and_tag("v4", {**base, fixtures: "t2"})
        self.commit_and_tag("v5", {proto: "a"})
        digest = select_matrix_releases.git_contract_digest
        # An unrelated lock change does not matter; a pool-link version bump, a changed shim test
        # and the move to the shim layout each do.
        self.assertEqual(digest("v1"), digest("v2"))
        self.assertNotEqual(digest("v1"), digest("v3"))
        self.assertNotEqual(digest("v1"), digest("v4"))
        self.assertNotEqual(digest("v1"), digest("v5"))
        self.assertEqual(select_matrix(["v1", "v2", "v3"], digest), ["v1", "v3"])

    def write_pool_link(self, capnp="schema", contract="contract", version=3, min_version=1,
                        drain_names=64, handshake_bytes=65536, nesting=8, stream=None,
                        other="x"):
        source = pathlib.Path("pool-link")
        wire = (f"// {other}\npub const PROTOCOL_VERSION: u16 = {version};\n"
                "pub const LEGACY_PROTOCOL_VERSION: u16 = 1;\n"
                f"pub const MIN_SUPPORTED_PROTOCOL_VERSION: u16 = {min_version};\n"
                "fn helper() {}\n")
        control = (f"// {other}\npub const MAX_DRAIN_NAMES: usize = {drain_names};\n"
                   "const OPTIONS: Options = Options {\n    limit: Some(8),\n};\n"
                   "const fn stat_bit(field: u32) -> u64 {\n    1 << field\n}\n")
        protocol = (f"// {other}\npub const MAX_HANDSHAKE_BYTES: usize = {handshake_bytes};\n"
                    "const HANDSHAKE_READER_OPTIONS: Options = Options {\n"
                    "    traversal_limit_in_words: Some(MAX_HANDSHAKE_BYTES / 8), // words\n"
                    f"    nesting_limit: {nesting}," "\n};\n")
        for relative, text in (
                ("schema/pool_link.capnp", capnp),
                ("src/wire/tunnel_contract.rs", contract),
                ("src/wire.rs", wire),
                ("src/wire/control.rs", control),
                ("src/wire/protocol.rs", protocol)):
            file = source / relative
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        stream_file = source / "src/wire/stream.rs"
        if stream is None:
            stream_file.unlink(missing_ok=True)
        else:
            stream_file.write_text(stream)

    def test_path_dependency_hashes_pool_link_contract_files(self):
        # The workspace manifest names pool-link by path (relative to the workspace); its schema,
        # tunnel_contract.rs and the constants of its wire.rs and wire/control.rs make the
        # contract, not its crate version.
        proto, _, _ = CONTRACT_PATHS
        lib, fixtures = SHIM_CONTRACT_PATHS
        manifest = ('[workspace.dependencies]\n'
                    'dynamo-pool-link = { path = "../../../../pool-link", version = "=1.8.0" }\n')

        def lock(version):
            return f'[[package]]\nname = "dynamo-pool-link"\nversion = "{version}"\n'

        base = {proto: "a", lib: "pub use x;", fixtures: "t", CARGO_LOCK_PATH: lock("1.8.0"),
                WORKSPACE_MANIFEST_PATH: manifest}
        self.commit_and_tag("v1", base)
        self.commit_and_tag("v2", {**base, CARGO_LOCK_PATH: lock("1.9.0")})
        digest = select_matrix_releases.git_contract_digest
        self.write_pool_link()
        first = digest("v1")
        self.assertEqual(first, digest("v2"), "the crate version is not the contract")
        self.write_pool_link(other="an unrelated line")
        self.assertEqual(digest("v1"), first, "only constant items of the wire files count")
        for change in ({"version": 4}, {"min_version": 2}, {"drain_names": 32},
                       {"handshake_bytes": 1024}, {"nesting": 4},
                       {"stream": "pub const MAX_FRAME: usize = 1;\n"},
                       {"capnp": "schema2"}, {"contract": "contract2"}):
            self.write_pool_link(**change)
            self.assertNotEqual(digest("v1"), first, change)
        self.write_pool_link()
        self.assertEqual(digest("v1"), first)

    def test_constant_items_span_lines(self):
        items = select_matrix_releases.constant_items(
            "pub const A: u16 = 1;\nconst OPTIONS: Options = Options {\n    limit: 8,\n};\n"
            "const fn f() -> u8 {\n    1\n}\npub(crate) const B: u8 = 2;\nlet x = 3;\n"
            "const BLOCK: u32 = {\n    let x = 1; // inner;\n    x + 1\n};\n"
            'const S: &str = "a; {b";\n'
            "    const NESTED: u8 = 3;\n")
        self.assertEqual(items, ["pub const A: u16 = 1;",
                                 "const OPTIONS: Options = Options {\n    limit: 8,\n};",
                                 "pub(crate) const B: u8 = 2;",
                                 "const BLOCK: u32 = {\n    let x = 1; // inner;\n    x + 1\n};",
                                 'const S: &str = "a; {b";'])

    def test_missing_pool_link_source_fails(self):
        proto, _, _ = CONTRACT_PATHS
        manifest = 'dynamo-pool-link = { path = "../../../../absent", version = "=1.8.0" }\n'
        lock = '[[package]]\nname = "dynamo-pool-link"\nversion = "1.8.0"\n'
        self.commit_and_tag("v1", {proto: "a", CARGO_LOCK_PATH: lock,
                                   WORKSPACE_MANIFEST_PATH: manifest})
        with self.assertRaises(ValueError):
            select_matrix_releases.git_contract_digest("v1")

    def test_pool_link_path(self):
        path = select_matrix_releases.pool_link_path
        self.assertEqual(
            path('x = 1\ndynamo-pool-link = { path = "../p", version = "=1.8.0" }\n'), "../p")
        self.assertIsNone(path('dynamo-pool-link = { git = "https://x", rev = "abc" }\n'))
        self.assertIsNone(path('capnp = "=0.23.2"\n'))

    def test_pool_link_lock_entry(self):
        entry = select_matrix_releases.pool_link_lock_entry
        self.assertIsNone(entry('[[package]]\nname = "capnp"\nversion = "1"\n'))
        self.assertEqual(
            entry('[[package]]\nname = "a"\nversion = "0"\n\n[[package]]\n'
                  'name = "dynamo-pool-link"\nversion = "1.8.0"\nsource = "git+x"\n'
                  'checksum = "c"\ndependencies = [\n "b",\n]\n'),
            'version = "1.8.0"\nsource = "git+x"\nchecksum = "c"')

    def test_missing_tag_fails(self):
        self.commit_and_tag("v1", {})
        with self.assertRaises(ValueError):
            select_matrix_releases.git_contract_digest("v9")


if __name__ == "__main__":
    unittest.main()
