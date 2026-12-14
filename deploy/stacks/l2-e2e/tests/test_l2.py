# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline tests for scripts/l2.py (no Docker, k3d or cluster needed).

D-TST-01 (SRD PRC-01): topology constants, cluster ownership rules, state-dir
safety. D-SEC-04 (SRD PSA-03, PSA-05): the generated issuer registry is checked
against a Python mirror of l2/auth's `IssuerRegistryConfig::validate`. D-TST-03
(SRD RES-05): scenario helpers.

Run from the repository root:
    python3 -m unittest discover -s deploy/stacks/l2-e2e/tests
"""

import contextlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

STACK = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("l2", STACK / "scripts" / "l2.py")
l2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(l2)

# A canned JWKS as `kubectl get --raw /openid/v1/jwks` returns it on k3s (RS256).
CANNED_JWKS = {"keys": [{"use": "sig", "kty": "RSA", "kid": "k1", "alg": "RS256",
                         "n": "v7stvWfGac0ofZpYPOpE3-GeaHdX6h3ZNl804IwrKHO5MZXrbrkqF6JNazBDzO18mjLbeCpAGH9aVajcUijHchHDdP2GgTs7LB9bRRZtR7IJVN0kCs5siKGN91neSa572hKsTBEClTomwg2vGl9hUphbkuO51MyjFSSBE-gFfAYsbF6q_uAfjFaTFjP_hCaiE6w",
                         "e": "AQAB"}]}


# ---- APPROXIMATION of l2/auth's registry schema (crates/stargate/src/auth/issuer_registry.rs,
# docs/pool-authentication.md). The real check is `l2.py issuers --check`, which runs the
# built Stargate's own parser; this mirror only guards the document offline, so it can drift.
# Every struct there is deny_unknown_fields. ---------------------------------------------------
ROOT = {"version", "clusters"}
CLUSTER = {"cluster_id", "region", "scopes", "issuer", "jwks", "audiences",
           "max_token_lifetime_secs", "namespaces", "ingress_callers"}
JWKS = {"url", "pinned", "ca_cert_path", "refresh_interval_secs", "max_key_age_secs"}
AUD = {"pool", "upstream"}
NAMESPACE = {"name", "models", "routing_keys", "identities"}
IDENTITY = {"service_account", "rights", "publishes_for"}
DNS1123 = re.compile(r"^[a-z0-9]([a-z0-9.\-]*[a-z0-9])?$")  # first and last char alphanumeric


def allowlist_ok(values) -> bool:
    """models / routing_keys: "*" alone allows all; no surrounding whitespace."""
    if values is None:
        return True
    if "*" in values and len(values) != 1:
        return False
    return all(v == v.strip() for v in values)


def validate_registry(doc: dict) -> None:
    """Raise ValueError where l2/auth's validate() would reject `doc`."""
    def unknown(obj, allowed, where):
        extra = set(obj) - allowed
        if extra:
            raise ValueError(f"{where}: unknown field(s) {sorted(extra)}")

    unknown(doc, ROOT, "root")
    if doc.get("version") != 1:
        raise ValueError(f"unsupported issuer registry version {doc.get('version')}")
    ids, issuers = set(), set()
    for c in doc.get("clusters", []):
        unknown(c, CLUSTER, "cluster")
        cid = c["cluster_id"]
        if c.get("max_token_lifetime_secs", 3600) <= 0:
            raise ValueError(f"{cid}: max_token_lifetime_secs must be > 0")
        if not cid.strip() or "/" in cid or cid in ids:
            raise ValueError(f"bad cluster_id {cid!r}")
        ids.add(cid)
        if not c["issuer"].strip() or c["issuer"] in issuers or not c["region"].strip():
            raise ValueError(f"bad issuer/region for {cid}")
        issuers.add(c["issuer"])
        jwks = c["jwks"]
        unknown(jwks, JWKS, "jwks")
        if ("url" in jwks) == ("pinned" in jwks):
            raise ValueError(f"{cid}: jwks must set exactly one of url or pinned")
        if "pinned" in jwks:
            keys = jwks["pinned"].get("keys") if isinstance(jwks["pinned"], dict) else None
            usable = [k for k in keys or [] if (k.get("kty") == "RSA" and k.get("n") and k.get("e"))
                      or (k.get("kty") == "EC" and k.get("x") and k.get("y"))]
            if not usable:
                raise ValueError(f"{cid}: jwks.pinned has no usable RSA or EC signing key")
        aud = c.get("audiences", {})
        unknown(aud, AUD, "audiences")
        pool = aud.get("pool", ["stargate"])
        upstream = aud.get("upstream", ["stargate-ingress"])
        if not pool or set(pool) & set(upstream):
            raise ValueError(f"{cid}: audiences invalid")
        names = set()
        for ns in c.get("namespaces", []):
            unknown(ns, NAMESPACE, "namespace")
            if not allowlist_ok(ns.get("models")) or not allowlist_ok(ns.get("routing_keys")) \
                    or any(m == "" for m in ns.get("models") or []):
                raise ValueError(f"{cid}/{ns['name']}: bad models/routing_keys allowlist")
            if ns["name"] in names or not DNS1123.match(ns["name"]) or len(ns["name"]) > 63:
                raise ValueError(f"{cid}: bad namespace {ns['name']!r}")
            names.add(ns["name"])
            sas = set()
            for ident in ns.get("identities", []):
                unknown(ident, IDENTITY, "identity")
                sa = ident["service_account"]
                if sa in sas or not DNS1123.match(sa) or len(sa) > 253 or not ident["rights"] \
                        or set(ident["rights"]) - {"serve", "publish"}:
                    raise ValueError(f"{cid}/{ns['name']}: bad identity {sa!r}")
                sas.add(sa)
            # D-SEC-05 (SRD PSA-08, PSA-10), wire protocol 4: a relay identity has exactly [publish] and
            # names the proxies' account of the same namespace, which serves and is no relay itself.
            by_sa = {i["service_account"]: i for i in ns.get("identities", [])}
            for ident in ns.get("identities", []):
                target = ident.get("publishes_for")
                if target is None:
                    continue
                if ident["rights"] != ["publish"]:
                    raise ValueError(f"{cid}/{ns['name']}: publishes_for needs exactly [publish]")
                if target not in by_sa or "serve" not in by_sa[target]["rights"] or by_sa[target].get("publishes_for"):
                    raise ValueError(f"{cid}/{ns['name']}: publishes_for {target!r} is not a serving identity")


class TopologyTest(unittest.TestCase):
    def test_five_clusters_with_distinct_ports_and_contexts(self):
        self.assertEqual([c.name for c in l2.CLUSTERS], ["l2-a", "l2-b", "pool-dyn", "pool-pylon", "pool-alt"])
        self.assertEqual(len({c.api_port for c in l2.CLUSTERS}), 5)
        self.assertEqual(len({c.context for c in l2.CLUSTERS}), 5)
        self.assertEqual(len({c.issuer for c in l2.CLUSTERS}), 5)

    def test_region_a_has_two_pools_so_keys_choose_between_them(self):
        # SRD SEL-06: with one pool per region every keyed placement would have one candidate.
        by_region = {}
        for c in l2.POOL_CLUSTERS:
            by_region.setdefault(c.region, []).append(c.name)
        self.assertEqual(by_region, {"a": ["pool-dyn", "pool-alt"], "b": ["pool-pylon"]})
        self.assertEqual(l2.BY_NAME["l2-a"].replicas, 2)
        # no pool name is a prefix of another (legacy replica IDs are matched by prefix)
        names = [c.name for c in l2.POOL_CLUSTERS]
        self.assertFalse([(x, y) for x in names for y in names if x != y and y.startswith(x)])

    def test_replica_and_backend_counts(self):
        self.assertEqual(l2.BY_NAME["l2-a"].replicas, 2)
        self.assertEqual(l2.BY_NAME["l2-b"].replicas, 1)
        self.assertEqual(l2.TOTAL_BACKENDS, 4)
        self.assertEqual(l2.TOTAL_STARGATE_REPLICAS, 3)

    def test_pool_seeds_cover_both_regions(self):
        self.assertEqual({c.seed_region for c in l2.POOL_CLUSTERS}, {"a", "b"})

    def test_pool_identity_per_auth_mode(self):
        pc = l2.BY_NAME["pool-pylon"]
        with mock.patch.object(l2, "operators_mode", lambda: False):
            self.assertEqual(l2.pool_identity(pc, "legacy"), "pool-pylon")
            self.assertEqual(l2.pool_identity(pc, "projected"), "pool-pylon/l2-e2e/pool-proxy")
        # operator mode: the identity the operator chose, `pylon-<endpoint>` or `<dgd>-l2`
        with mock.patch.object(l2, "operators_mode", lambda: True), \
                mock.patch.object(l2, "get_dyn_pool", lambda: "dynamo"):
            self.assertEqual(l2.pool_identity(pc, "projected"), "pool-pylon/l2-e2e/pylon-pool-pylon")
            self.assertEqual(l2.pool_identity(l2.BY_NAME["pool-dyn"], "projected"), "pool-dyn/l2-e2e/pool-dyn-l2")
            self.assertEqual(l2.pool_identity(pc, "legacy"), "pool-pylon")


class ParserTest(unittest.TestCase):
    def test_active_servers_regex_accepts_both_prefixes(self):
        body = ('stargate_active_inference_servers{model="l2-model",routing_key="l2-e2e"} 3\n'
                'llm_request_router_active_inference_servers{model="other",routing_key=""} 1\n')
        self.assertEqual([v for _, v in l2.ACTIVE_RE.findall(body)], ["3", "1"])


class IssuerRegistryTest(unittest.TestCase):
    """D-SEC-04: the generated file is the format l2/auth reads."""

    def entries(self):
        return [{"cluster_id": c.name, "region": c.region, "issuer": c.issuer, "jwks": CANNED_JWKS}
                for c in l2.POOL_CLUSTERS]

    def test_generated_registry_matches_the_auth_schema(self):
        doc = l2.build_issuer_registry(self.entries())
        validate_registry(doc)
        self.assertEqual(doc["version"], 1)
        c = doc["clusters"][0]
        self.assertEqual(c["jwks"], {"pinned": CANNED_JWKS})
        self.assertNotIn("jwks_uri", c)
        ns = c["namespaces"][0]
        self.assertEqual(ns["routing_keys"], [l2.ROUTING_KEY])  # exactly one: else ambiguous_routing_key
        self.assertEqual(ns["models"], [l2.MODEL])
        self.assertEqual(ns["identities"], [{"service_account": l2.POOL_SERVICE_ACCOUNT,
                                             "rights": ["serve", "publish"]}])

    def test_the_round_1_format_is_rejected_by_the_mirror(self):
        old = {"version": 0, "clusters": [{"cluster_id": "pool-dyn", "region": "a", "issuer": "https://x",
                                           "jwks_uri": "https://x/jwks", "jwks": CANNED_JWKS}]}
        with self.assertRaises(ValueError):
            validate_registry(old)

    def test_pool_service_account_matches_the_registry(self):
        out = subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-x",
             "--set", "modelName=m", "--set", "workerToken=t", "--set", "auth.mode=projected",
             "--set", "images.mockDynamo=a", "--set", "images.pylon=b",
             "--set", "stargate.seedAddress=http://192.0.2.1:50071"],
            capture_output=True, text=True, check=True).stdout if shutil.which("helm") else None
        if out is None:
            self.skipTest("helm not installed")
        self.assertIn(f"serviceAccountName: {l2.POOL_SERVICE_ACCOUNT}", out)
        self.assertIn(f'audience: "{l2.POOL_TOKEN_AUDIENCE}"', out)
        self.assertNotIn("worker-credentials", out)

    def test_stargate_patch_sets_registry_path_env(self):
        patch = l2.stargate_registry_patch("helm-nvcf-llm-request-router")
        container = patch["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["name"], "helm-nvcf-llm-request-router")
        env = {e["name"]: e["value"] for e in container["env"]}
        self.assertEqual(env["STARGATE_ISSUER_REGISTRY_PATH"], f"{l2.REGISTRY_MOUNT}/registry.json")
        self.assertEqual(container["volumeMounts"][0]["mountPath"], l2.REGISTRY_MOUNT)


class OwnershipTest(unittest.TestCase):
    """Review finding 1: never delete a cluster the harness did not create."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name))
        p.start()
        self.addCleanup(p.stop)
        self.deleted, self.created = [], []
        for name, repl in {
            "existing_clusters": lambda: set(self.existing),
            "cluster_owned": lambda c: c.name in self.owned,
            "create_cluster": lambda c: self.created.append(c.name),
            "delete_cluster": lambda c: self.deleted.append(c.name),
            "write_kubeconfig": lambda: None,
            "cluster_healthy": lambda c: self.healthy(c.name),
        }.items():
            q = mock.patch.object(l2, name, repl)
            q.start()
            self.addCleanup(q.stop)
        q = mock.patch.object(l2, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
        q.start()
        self.addCleanup(q.stop)
        self.existing, self.owned = set(), set()
        self.healthy = lambda name: True

    def test_foreign_cluster_with_a_harness_name_stops_the_run(self):
        self.existing = {"l2-a"}
        with self.assertRaises(l2.L2Error) as cm:
            l2.ensure_clusters()
        self.assertIn("not created by this harness", str(cm.exception))
        self.assertEqual(self.deleted, [])

    def test_unhealthy_reused_cluster_is_never_deleted(self):
        self.existing = {c.name for c in l2.CLUSTERS}
        self.owned = set(self.existing)
        self.healthy = lambda name: name != "l2-b"
        with self.assertRaises(l2.L2Error) as cm:
            l2.ensure_clusters()
        self.assertIn("down", str(cm.exception))
        self.assertEqual(self.deleted, [])

    def test_unhealthy_cluster_created_now_is_recreated_once(self):
        calls = {"n": 0}

        def healthy(name):
            if name == "l2-a":
                calls["n"] += 1
                return calls["n"] > 1  # fails right after creation, fine after the recreate
            return True
        self.healthy = healthy
        self.owned = {"l2-a"}  # labelled by create_cluster in the real flow
        l2.ensure_clusters()
        self.assertEqual(self.deleted, ["l2-a"])
        self.assertEqual(self.created.count("l2-a"), 2)

    def test_second_failure_after_recreate_gives_up(self):
        self.healthy = lambda name: name != "l2-a"
        self.owned = {"l2-a"}
        with self.assertRaises(l2.L2Error):
            l2.ensure_clusters()
        self.assertEqual(self.deleted, ["l2-a"])  # exactly one delete

    def test_real_delete_cluster_refuses_an_unlabelled_cluster(self):
        mock.patch.stopall()
        with mock.patch.object(l2, "cluster_owned", lambda c: False), \
                mock.patch.object(l2, "run") as run:
            with self.assertRaises(l2.L2Error):
                l2.delete_cluster(l2.BY_NAME["l2-a"])
            run.assert_not_called()

    def test_down_leaves_unlabelled_resources_alone(self):
        mock.patch.stopall()
        runs = []
        with mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name)), \
                mock.patch.object(l2, "require_tools", lambda *a: None), \
                mock.patch.object(l2, "existing_clusters", lambda: {"l2-a", "pool-dyn"}), \
                mock.patch.object(l2, "cluster_owned", lambda c: c.name == "pool-dyn"), \
                mock.patch.object(l2, "docker_exists", lambda kind, name: True), \
                mock.patch.object(l2, "registry_owned", lambda: False), \
                mock.patch.object(l2, "network_owned", lambda: False), \
                mock.patch.object(l2, "run", lambda cmd, **k: runs.append(list(map(str, cmd)))
                                  or subprocess.CompletedProcess(cmd, 0, "", "")):
            l2.cmd_down(mock.Mock(purge=False))
        deleted = [c[3] for c in runs if c[:3] == ["k3d", "cluster", "delete"]]
        self.assertEqual(deleted, ["pool-dyn"])
        self.assertFalse(any(c[:3] == ["k3d", "registry", "delete"] for c in runs))
        self.assertFalse(any(c[:3] == ["docker", "network", "rm"] for c in runs))


class DockerLabelTest(unittest.TestCase):
    """The label lookup must read the field Docker actually uses per object kind."""

    def label_for(self, kind):
        seen = []

        def fake_run(cmd, **k):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, json.dumps({l2.HARNESS_LABEL: "1"}), "")
        with mock.patch.object(l2, "run", fake_run):
            value = l2.docker_label(kind, "x")
        return value, seen[0]

    def test_container_labels_come_from_config(self):
        value, cmd = self.label_for("container")
        self.assertEqual(value, "1")
        self.assertIn("{{json .Config.Labels}}", cmd)

    def test_network_labels_come_from_labels(self):
        value, cmd = self.label_for("network")
        self.assertEqual(value, "1")
        self.assertIn("{{json .Labels}}", cmd)


class MirrorSelfTest(unittest.TestCase):
    """The approximation must at least reject what l2/auth rejects for the cases it models."""

    def doc(self, **ns):
        d = l2.build_issuer_registry([{"cluster_id": "p", "region": "a", "issuer": "https://p", "jwks": CANNED_JWKS}])
        d["clusters"][0]["namespaces"][0].update(ns)
        return d

    def test_rejects_bad_names_allowlists_and_keys(self):
        for bad in ({"name": "-x"}, {"name": "x-"}, {"routing_keys": ["*", "a"]}, {"models": [" m"]},
                    {"models": [""]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                validate_registry(self.doc(**bad))
        d = self.doc()
        d["clusters"][0]["jwks"] = {"pinned": {"keys": [{"kty": "oct"}]}}
        with self.assertRaises(ValueError):
            validate_registry(d)
        d = self.doc()
        d["clusters"][0]["max_token_lifetime_secs"] = 0
        with self.assertRaises(ValueError):
            validate_registry(d)


class RegistryCheckTest(unittest.TestCase):
    """check_registry maps Stargate's startup output to a status (D-SEC-04)."""

    def run_check(self, output_lines):
        class FakeProc:
            def __init__(self, *a, **k):
                self.stdout = iter(l + "\n" for l in output_lines)

            def wait(self, timeout=None):
                return 0
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(l2, "STATE_DIR", Path(tmp) / "s"), \
                mock.patch.object(l2, "registry_host_port", lambda: "5055"), \
                mock.patch.object(l2.subprocess, "Popen", FakeProc), \
                mock.patch.object(l2, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", "")):
            f = Path(tmp) / "r.json"
            f.write_text("{}")
            return l2.check_registry(f, timeout=2)

    def test_ok_when_stargate_logs_the_registry_loaded(self):
        status, _ = self.run_check(["x starting stargate", "INFO issuer registry loaded path=/r clusters=2"])
        self.assertEqual(status, "ok")

    def test_invalid_reports_the_parser_error(self):
        status, detail = self.run_check(["Error: unsupported issuer registry version 0 (expected 1)"])
        self.assertEqual(status, "invalid")
        self.assertIn("version 0", detail)

    def test_unsupported_for_an_image_without_the_flag(self):
        status, _ = self.run_check(["error: unexpected argument '--issuer-registry-path' found"])
        self.assertEqual(status, "unsupported")


class BuildLayoutTest(unittest.TestCase):
    """The Stargate workspace's relative path dependency must resolve in the container."""

    CARGO = ('[workspace.dependencies]\ndynamo-pool-link = { path = '
             '"../../../../../../ai-dynamo/dynamo-l2/lib/global/pool-link", version = "=1.8.0" }\n')

    def test_path_dependency_resolves_to_the_staged_pool_link(self):
        stargate_dir, dynamo_root, rel = l2.pool_link_layout(self.CARGO)
        resolved = os.path.normpath(os.path.join(stargate_dir, rel))
        self.assertEqual(resolved, f"{dynamo_root}/lib/global/pool-link")
        self.assertEqual(dynamo_root, "/b/ai-dynamo/dynamo-l2")

    def test_branch_without_the_dependency_builds_as_is(self):
        self.assertEqual(l2.pool_link_layout("[workspace]\n")[2], None)

    def test_staging_copies_only_root_manifest_and_pool_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "dynamo"
            (root / "lib/global/pool-link/src").mkdir(parents=True)
            (root / "lib/global/pool-link/target").mkdir()
            (root / "lib/other").mkdir(parents=True)
            for f in ("Cargo.toml", "Cargo.lock", "lib/global/pool-link/Cargo.toml", "lib/global/pool-link/target/x",
                      "lib/other/big"):
                (root / f).write_text("x")
            dest = Path(tmp) / "stage"
            with mock.patch.object(l2, "POOL_LINK_SRC", root):
                l2.stage_pool_link(dest)
            files = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
            self.assertEqual(files, ["Cargo.toml", "lib/global/pool-link/Cargo.toml"])

    def test_missing_pool_link_checkout_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(l2, "POOL_LINK_SRC", Path(tmp)):
            with self.assertRaises(l2.L2Error) as cm:
                l2.stage_pool_link(Path(tmp) / "s")
            self.assertIn("L2_POOL_LINK_SRC", str(cm.exception))


class ScenarioWindowTest(unittest.TestCase):
    """D-TST-03 (SRD RES-05): the scenarios' window and bound logic, on synthetic results.
    Results are (t, ok, status, x-inference-server-id, error, x-stargate-cluster-id)."""

    POOL = "pool-pylon/l2-e2e/pool-proxy"
    OTHER = "pool-dyn/l2-e2e/pool-proxy"

    def r(self, t, server="pool-pylon-1", pool=None, ok=True):
        return (t, ok, 200 if ok else 503, server, None if ok else "x", pool or self.POOL)

    def test_window_excludes_the_grace_before_and_the_rejoin_after(self):
        res = [self.r(100.5), self.r(102.9), self.r(103.0), self.r(110.0), self.r(129.4), self.r(129.5)]
        # delete at 100, replacement counted from 131: window [103, 129.5)
        got = l2.shutdown_window(res, 100.0, 131.0, self.POOL, now=500.0)
        self.assertEqual([x[0] for x in got], [103.0, 110.0, 129.4])

    def test_window_keeps_only_successful_requests_of_the_pool(self):
        res = [self.r(110.0, ok=False), self.r(111.0, pool=self.OTHER), self.r(112.0)]
        self.assertEqual([x[0] for x in l2.shutdown_window(res, 100.0, 140.0, self.POOL, now=500.0)], [112.0])

    def test_without_a_rejoin_the_window_runs_to_now(self):
        res = [self.r(150.0)]
        self.assertEqual(len(l2.shutdown_window(res, 100.0, None, self.POOL, now=200.0)), 1)
        self.assertEqual(len(l2.shutdown_window(res, 100.0, None, self.POOL, now=149.0)), 0)

    def test_empty_window_has_too_few_sibling_requests(self):
        window = l2.shutdown_window([self.r(101.0)], 100.0, 120.0, self.POOL, now=500.0)
        on_sibling = [r for r in window if r[3] == "pool-pylon-1"]
        self.assertTrue(len(on_sibling) < l2.MIN_SIBLING_REQUESTS)

    def test_a_victim_request_in_the_window_is_found(self):
        res = [self.r(105.0, server="pool-pylon-0"), self.r(106.0)]
        window = l2.shutdown_window(res, 100.0, 140.0, self.POOL, now=500.0)
        self.assertEqual([r[3] for r in window if r[3] == "pool-pylon-0"], ["pool-pylon-0"])

    def test_requests_after_the_drop_stop_at_the_restore(self):
        res = [self.r(50.0), self.r(60.5), self.r(61.5), self.r(70.0), self.r(80.0), self.r(75.0, ok=False)]
        got = l2.requests_after_drop(res, dropped=60.0, t_restore=75.0)
        self.assertEqual([x[0] for x in got], [61.5, 70.0])
        self.assertEqual(l2.requests_after_drop(res, None, 75.0), [])

    def test_withdraw_lag_is_bounded_well_inside_the_lease(self):
        self.assertIsNone(l2.withdraw_lag_problem(100.0, 100.4))
        self.assertIsNone(l2.withdraw_lag_problem(100.0, 99.5))  # sampled before the 503
        self.assertIsNone(l2.withdraw_lag_problem(100.0, 110.0))
        self.assertIn("lease", l2.withdraw_lag_problem(100.0, 125.0))  # a 30 s lease expiry fails
        self.assertIsNone(l2.withdraw_lag_problem(None, 125.0))  # reported separately

    def test_pylon_cross_check_catches_a_mislabelled_pool(self):
        before = {"pool-dyn": 10, "pool-pylon": 20}
        self.assertEqual(l2.pylon_cross_check(before, {"pool-dyn": 18, "pool-pylon": 36}, {"pool-dyn": 8, "pool-pylon": 16}), [])
        bad = l2.pylon_cross_check(before, {"pool-dyn": 12, "pool-pylon": 40}, {"pool-dyn": 8, "pool-pylon": 16})
        self.assertEqual(len(bad), 1)
        self.assertIn("pool-dyn", bad[0])

    def test_coverage_clear_needs_a_present_fully_reached_entry(self):
        ok = {"pool_id": "p", "listed": 3, "reached": 3, "pending": 0, "missing": [], "truncated": False}
        self.assertTrue(l2.coverage_clear(ok))
        self.assertFalse(l2.coverage_clear({}))  # absent entry is not "cleared"
        self.assertFalse(l2.coverage_clear({**ok, "reached": 2}))
        self.assertFalse(l2.coverage_clear({**ok, "missing": [{"stargate_id": "b/x", "missing_for_ms": 1}]}))
        self.assertFalse(l2.coverage_clear({**ok, "pending": 1}))
        state = {"replica_discovery": {"coverage": {"pools": [ok]}}}
        self.assertEqual(l2.coverage_entry(state, "p"), ok)
        self.assertEqual(l2.coverage_entry(state, "q"), {})
        self.assertEqual(l2.coverage_entry({}, "p"), {})

    def test_settled_needs_every_replica_read_at_the_expected_count(self):
        full = {"a/1": 2, "a/2": 2, "b/1": 2}
        self.assertTrue(l2.settled_at([full, full, full], 2, 3))
        self.assertTrue(l2.settled_at([{"a/1": 2, "a/2": None, "b/1": 2}, full], 2, 3))  # a missed read
        self.assertFalse(l2.settled_at([{"a/1": 2, "a/2": None, "b/1": 2}], 2, 3))  # a replica never read
        self.assertFalse(l2.settled_at([full, {"a/1": 1, "a/2": 2, "b/1": 2}], 2, 3))
        self.assertFalse(l2.settled_at([], 2, 3))

    def test_pylon_request_count_sums_all_series(self):
        body = ('pylon_request_duration_seconds_count{model="m",status="complete"} 5\n'
                'pylon_request_duration_seconds_count{model="m",status="error"} 2\n'
                'pylon_request_duration_seconds_bucket{le="1"} 99\n')
        self.assertEqual(l2.pylon_request_count(body), 7)


class PylonMembershipTest(unittest.TestCase):
    """D-TST-03 (SRD RES-05): the readiness and membership readings of l2/pylon-3 (offline)."""

    BODY = (
        "# TYPE pylon_l2_joined gauge\n"
        "pylon_l2_joined 1\n"
        'pylon_l2_stargate_member{stargate="a/stargate-0"} 1\n'
        'pylon_l2_stargate_member{stargate="a/stargate-1"} 0\n'
        'pylon_l2_stargate_member{stargate="b/stargate-0"} 1\n'
        "pylon_request_duration_seconds_count{status=\"ok\"} 4\n"
    )

    def test_parses_joined_and_per_stargate_members(self):
        joined, members = l2.pylon_membership(self.BODY)
        self.assertTrue(joined)
        self.assertEqual(members, {"a/stargate-0": 1.0, "a/stargate-1": 0.0, "b/stargate-0": 1.0})

    def test_absent_metrics_read_as_unknown_not_member(self):
        joined, members = l2.pylon_membership("pylon_request_duration_seconds_count 1\n")
        self.assertIsNone(joined)
        self.assertEqual(members, {})

    def test_not_yet_joined(self):
        self.assertFalse(l2.pylon_membership("pylon_l2_joined 0\n")[0])

    def test_series_of_other_metrics_are_not_members(self):
        _, members = l2.pylon_membership('pylon_l2_stargate_member_total{stargate="x"} 3\npylon_l2_joined_x 1\n')
        self.assertEqual(members, {})

    def test_withdraw_needs_a_pylon_503_and_a_frontend_that_stays_ready(self):
        self.assertIsNotNone(l2.withdraw_unready_problem("pylon", None))
        self.assertIsNone(l2.withdraw_unready_problem("pylon", 100.0))
        self.assertIsNone(l2.withdraw_unready_problem("dynamo", None))
        self.assertIn("sticky", l2.withdraw_unready_problem("dynamo", 100.0))

    def test_proof_reads_the_pylon_side_membership_on_the_l2_path(self):
        pool = l2.BY_NAME["pool-pylon"]

        class Fwd:
            def __enter__(self_):
                return {9089: 1}

            def __exit__(self_, *a):
                return False

        def fake_get(url, timeout=5):
            return self.BODY if url.endswith("/metrics") else "ok"

        with mock.patch.object(l2, "l2_path", return_value=True), \
                mock.patch.object(l2, "forward", return_value=Fwd()), \
                mock.patch.object(l2, "http_get", side_effect=fake_get):
            proof = l2.pylon_proof(pool, "pool-pylon-0-0")
        self.assertTrue(proof["ready"])
        self.assertTrue(proof["joined"])
        self.assertEqual(proof["stargate_members"]["b/stargate-0"], 1.0)
        self.assertEqual(proof["requests_completed"], 4)

    def test_members_of_reads_every_pylon_pod(self):
        pool = l2.BY_NAME["pool-pylon"]

        class Fwd:
            def __enter__(self_):
                return {9089: 1}

            def __exit__(self_, *a):
                return False

        with mock.patch.object(l2, "forward", return_value=Fwd()), \
                mock.patch.object(l2, "http_get", return_value=self.BODY):
            got = l2.pylon_members_of([(pool, "pool-pylon-0-0"), (pool, "pool-pylon-1-0")], "a/stargate-1")
            absent = l2.pylon_members_of([(pool, "pool-pylon-0-0")], "a/gone")
        self.assertEqual(got, {"pool-pylon-0-0": 0.0, "pool-pylon-1-0": 0.0})
        self.assertEqual(absent, {"pool-pylon-0-0": None})


class DynamoPoolTest(unittest.TestCase):
    """The Dynamo-frontend pool (proxy.kind dynamo): option, values, staging and chart (D-PXY-01, BKD-04)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()

    def test_off_by_default_and_only_on_the_l2_path(self):
        self.assertEqual(l2.get_dyn_pool(), "pylon")
        l2.set_dyn_pool("dynamo")
        self.assertEqual(l2.get_dyn_pool(), "pylon")  # legacy auth: the file is ignored
        l2.set_auth_mode("projected")
        self.assertEqual(l2.get_dyn_pool(), "dynamo")
        self.assertEqual(l2.pool_kind(l2.BY_NAME["pool-dyn"]), "dynamo")
        self.assertEqual(l2.pool_kind(l2.BY_NAME["pool-pylon"]), "pylon")  # only pool-dyn changes
        l2.set_pool_path("grpc")
        self.assertEqual(l2.pool_kind(l2.BY_NAME["pool-dyn"]), "pylon")

    def test_up_refuses_the_option_without_the_l2_path(self):
        args = mock.Mock(auth=None, pool_path=None, dyn_pool="dynamo", skip_images=True, prune_build_cache=False,
                         no_deploy=True, operators=False)
        with mock.patch.object(l2, "require_tools", lambda *a: None), \
                mock.patch.object(l2, "OPENSSL", "/bin/sh"):
            with self.assertRaises(l2.L2Error) as cm:
                l2.cmd_up(args)
        self.assertIn("L2 pool path", str(cm.exception))

    def test_values_select_the_dynamo_kind_declaration_and_model(self):
        l2.set_auth_mode("projected")
        l2.set_dyn_pool("dynamo")
        imgs = {"mock-dynamo": "m", "pylon": "p", "dynamo": "reg/dynamo@sha256:abc"}
        with mock.patch.object(l2, "credentials", lambda: {"workerToken": "t"}):
            dyn = l2.pool_values(l2.BY_NAME["pool-dyn"], imgs, "172.21.0.4")
            pyl = l2.pool_values(l2.BY_NAME["pool-pylon"], imgs, "172.21.0.7")
        self.assertEqual(dyn["proxy"], {"kind": "dynamo"})
        self.assertEqual(dyn["images"]["dynamo"], "reg/dynamo@sha256:abc")
        self.assertEqual(dyn["declaration"]["backend_kind"], "dynamo")
        self.assertEqual(dyn["dynamo"]["model"], {"name": l2.MODEL, "configMap": l2.MODEL_CONFIGMAP})
        self.assertEqual(dyn["l2"], {"discoverySeed": "http://172.21.0.4:50071"})
        self.assertNotIn("proxy", pyl)
        self.assertEqual(pyl["declaration"]["backend_kind"], "openai_http")

    def test_frontend_counter_sums_successes_only(self):
        body = ('dynamo_frontend_requests_total{endpoint="chat_completions",error_type="",model="m",request_type="stream",status="success"} 4\n'
                'dynamo_frontend_requests_total{endpoint="responses",error_type="",model="m",request_type="stream",status="success"} 2\n'
                'dynamo_frontend_requests_total{endpoint="chat_completions",error_type="validation",model="m",request_type="stream",status="error"} 3\n'
                'dynamo_frontend_other_total{status="success"} 9\n')
        self.assertEqual(l2.frontend_request_count(body), 6)

    def test_readiness_endpoint_per_proxy_kind(self):
        l2.set_auth_mode("projected")
        self.assertEqual(l2.readiness_endpoint(l2.BY_NAME["pool-dyn"]), (9089, "/ready"))
        l2.set_dyn_pool("dynamo")
        self.assertEqual(l2.readiness_endpoint(l2.BY_NAME["pool-dyn"]), (8000, "/health"))
        self.assertEqual(l2.readiness_endpoint(l2.BY_NAME["pool-pylon"]), (9089, "/ready"))

    def test_request_counters_come_from_the_right_proxy(self):
        l2.set_auth_mode("projected")
        l2.set_dyn_pool("dynamo")
        seen = []

        def fake_forward(ctx, pod, ports):
            seen.append((pod, ports[0]))
            import contextlib
            return contextlib.nullcontext({ports[0]: 1})
        bodies = {8000: 'dynamo_frontend_requests_total{status="success"} 5\n',
                  9089: 'pylon_request_duration_seconds_count{status="complete"} 7\n'}
        with mock.patch.object(l2, "forward", fake_forward), \
                mock.patch.object(l2, "http_get", lambda url, timeout=5: bodies[8000] if ":1/" in url and seen[-1][1] == 8000 else bodies[9089]):
            counts = l2.pylon_pool_requests()
        self.assertEqual(counts, {"pool-dyn": 5, "pool-pylon": 14, "pool-alt": 7})
        self.assertIn(("pool-dyn-0-0", 8000), seen)
        self.assertIn(("pool-pylon-0-0", 9089), seen)
        self.assertIn(("pool-alt-0-0", 9089), seen)   # the second region-a pool is a Pylon pool

    def make_checkout(self):
        """A git checkout with tracked build inputs and untracked or out-of-tree extras."""
        src = Path(self.tmp.name) / "dynamo"
        tracked = ("lib/bindings/python/Cargo.toml", "lib/frontend/llm/src/x.rs",
                   "components/src/dynamo/frontend/main.py", "Cargo.toml", "pyproject.toml", "hatch_build.py",
                   "docs/big.md", "container/x")
        for f in tracked:
            (src / f).parent.mkdir(parents=True, exist_ok=True)
            (src / f).write_text("x")
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": os.environ["PATH"], "HOME": self.tmp.name}
        (src / "lib/frontend/llm/src/inside-link.rs").symlink_to("x.rs")
        for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "t"]):
            subprocess.run(["git", "-C", str(src), *cmd], check=True, env=env, capture_output=True)
        # untracked extras after the commit: none of these may be staged
        for f in ("lib/frontend/llm/target/junk", "lib/frontend/llm/.env", "lib/.cargo/config.toml",
                  "lib/bindings/python/.venv/bin/python", "components/src/dynamo/__pycache__/a.pyc",
                  "components/src/dynamo/_core.so", "lib/new_untracked.rs"):
            (src / f).parent.mkdir(parents=True, exist_ok=True)
            (src / f).write_text("secret")
        return src, env

    def test_stage_copies_only_tracked_lib_components_and_build_files(self):
        src, _ = self.make_checkout()
        dest = Path(self.tmp.name) / "stage"
        l2.stage_dynamo_src(dest, src)
        files = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file() or p.is_symlink())
        self.assertEqual(files, ["Cargo.toml", "components/src/dynamo/frontend/main.py", "hatch_build.py",
                                 "lib/bindings/python/Cargo.toml", "lib/frontend/llm/src/inside-link.rs",
                                 "lib/frontend/llm/src/x.rs", "pyproject.toml"])

    def test_stage_keeps_inside_symlinks_and_never_follows_one_out_of_the_tree(self):
        src, env = self.make_checkout()
        outside = Path(self.tmp.name) / "outside-secret.txt"
        outside.write_text("do not copy")
        (src / "lib/escape.rs").symlink_to(outside)
        (src / "lib/escape-dir").symlink_to(Path(self.tmp.name))
        subprocess.run(["git", "-C", str(src), "add", "-A"], check=True, env=env, capture_output=True)
        dest = Path(self.tmp.name) / "stage"
        l2.stage_dynamo_src(dest, src)
        self.assertTrue((dest / "lib/frontend/llm/src/inside-link.rs").is_symlink())
        self.assertEqual(os.readlink(dest / "lib/frontend/llm/src/inside-link.rs"), "x.rs")
        self.assertFalse(os.path.lexists(dest / "lib/escape.rs"))
        self.assertFalse(os.path.lexists(dest / "lib/escape-dir"))
        self.assertNotIn("do not copy", "".join(p.read_text() for p in dest.rglob("*") if p.is_file()))

    def test_stage_refuses_a_checkout_that_is_not_a_git_repository(self):
        src = Path(self.tmp.name) / "plain"
        for f in ("lib/bindings/python/Cargo.toml", "components/src/dynamo/a.py", "Cargo.toml", "pyproject.toml"):
            (src / f).parent.mkdir(parents=True, exist_ok=True)
            (src / f).write_text("x")
        with self.assertRaises(l2.L2Error) as cm:
            l2.stage_dynamo_src(Path(self.tmp.name) / "stage", src)
        self.assertIn("git", str(cm.exception))

    def test_stage_refuses_something_that_is_not_a_dynamo_checkout(self):
        with self.assertRaises(l2.L2Error) as cm:
            l2.stage_dynamo_src(Path(self.tmp.name) / "stage", Path(self.tmp.name))
        self.assertIn("L2_DYNAMO_SRC", str(cm.exception))

    def test_prune_marks_cover_the_dynamo_target_cache(self):
        self.assertEqual(sorted(l2.BUILD_MARKS), sorted([l2.BUILD_MARK, 'with id "/l2e2e-dynamo-target"',
                                                          'with id "/l2e2e-dynamo-relay-target"']))

    def test_prune_leaves_the_shared_cargo_registry_and_git_mounts_of_the_dynamo_run(self):
        run_text = "exec /bin/sh -c set -eux; cd /src/lib/bindings/python; maturin build --release"
        du = (f'ID: reg\nDescription: cached mount /usr/local/cargo/registry from {run_text} with id "//usr/local/cargo/registry"\n\n'
              f'ID: git\nDescription: cached mount /usr/local/cargo/git from {run_text} with id "//usr/local/cargo/git"\n\n'
              f'ID: tgt\nDescription: cached mount /opt/dynamo-target from {run_text} with id "/l2e2e-dynamo-target"\n')
        calls = []

        def fake_run(cmd, **k):
            calls.append(list(map(str, cmd)))
            return subprocess.CompletedProcess(cmd, 0, du if cmd[2] == "du" else "", "")
        with mock.patch.object(l2, "run", fake_run):
            l2.prune_build_cache()
        self.assertEqual([c for c in calls if c[2] == "prune"], [c for c in calls if c[2] == "prune" and "id=tgt" in c])
        self.assertEqual(len([c for c in calls if c[2] == "prune"]), 1)

    BASE = ["--set", "clusterId=pool-x", "--set", "modelName=l2-model", "--set", "workerToken=t",
            "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
            "--set", "auth.mode=projected", "--set", "l2.discoverySeed=http://1.2.3.4:50071",
            "--set", "declaration.models[0].name=l2-model"]
    DYN = ["--set", "proxy.kind=dynamo", "--set", "images.dynamo=img", "--set", "dynamo.model.configMap=m",
           "--set", "declaration.backend_kind=dynamo"]

    def helm(self, *extra):
        return subprocess.run(["helm", "template", "t", str(STACK / "charts/l2-pool"), *self.BASE, *extra],
                              capture_output=True, text=True)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_renders_a_frontend_and_a_mocker_with_the_l2_flags(self):
        r = self.helm(*self.DYN)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        for needle in ("name: frontend", "name: mocker", "command: [python, -m, dynamo.frontend]",
                       "command: [python, -m, dynamo.mocker]", "--l2-discovery-seed=http://1.2.3.4:50071",
                       "--l2-pool-config=/etc/l2/pool/pool.json", "--l2-token-file=/var/run/l2/auth/token",
                       "--l2-tls-ca-path=/var/run/l2/tls/ca.crt",
                       "--discovery-backend=kubernetes", "--model-path=/models/l2-model", "--model-name=l2-model",
                       "httpGet: {path: /health, port: http}", "mountPath: /models/l2-model",
                       # D-PXY-15: the feed, the pod UID as the replica ID, Kubernetes discovery for the relay
                       "DYN_L2_FEED_LISTEN", "DYN_L2_FEED_RELAY_ACCOUNT", "default/pool-relay",
                       "command: [dynamo-l2-relay]", "L2_RELAY_DYNAMO_NAMESPACES", "DYN_KUBE_DISCOVERY_MODE"):
            self.assertIn(needle, out)
        self.assertNotIn("- --l2-replica-id", out)  # with the feed the replica ID is the pod UID
        self.assertNotIn("DYN_FILE_KV", out)
        self.assertNotIn("- --l2-tls-insecure", out)
        self.assertNotIn("name: pylon", out)
        decl = json.loads(json.loads(re.search(r"pool\.json: (\".*\")", out).group(1)))
        self.assertEqual(decl["backend_kind"], "dynamo")
        self.assertEqual(decl["models"], [{"name": "l2-model"}])

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_gives_the_frontend_the_pylon_capacity_by_default(self):
        out = self.helm(*self.DYN).stdout
        self.assertIn("--l2-input-tps-capacity=1000", out)
        self.assertIn("--initial-input-tps=1000", self.helm().stdout)  # the Pylon pool's seed
        # follows pylon.initialInputTps unless dynamo.inputTpsCapacity says otherwise
        self.assertIn("--l2-input-tps-capacity=2500", self.helm(*self.DYN, "--set", "pylon.initialInputTps=2500").stdout)
        self.assertIn("--l2-input-tps-capacity=4000", self.helm(
            *self.DYN, "--set", "pylon.initialInputTps=2500", "--set", "dynamo.inputTpsCapacity=4000").stdout)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_refuses_a_capacity_that_is_not_a_positive_number(self):
        for bad in ("0", "-5", "abc"):
            r = self.helm(*self.DYN, "--set", f"dynamo.inputTpsCapacity={bad}")
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertIn("positive number", r.stderr)
        self.assertNotIn("input-tps-capacity", self.helm().stdout)  # a Pylon pool takes no such flag

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_default_kind_is_still_pylon(self):
        out = self.helm().stdout
        self.assertIn("name: pylon", out)
        self.assertNotIn("name: frontend", out)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_refuses_inconsistent_dynamo_settings(self):
        def err(*extra, base=None):
            r = subprocess.run(["helm", "template", "t", str(STACK / "charts/l2-pool"), *(base or self.BASE), *extra],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, extra)
            return r.stderr
        self.assertIn("needs images.dynamo", err("--set", "proxy.kind=dynamo", "--set", "declaration.backend_kind=dynamo"))
        self.assertIn("dynamo.model.configMap", err("--set", "proxy.kind=dynamo", "--set", "images.dynamo=i",
                                                     "--set", "declaration.backend_kind=dynamo"))
        self.assertIn("declaration.models must be exactly", err(*self.DYN, "--set", "dynamo.model.name=other"))
        self.assertIn("backend_kind dynamo", err("--set", "proxy.kind=dynamo", "--set", "images.dynamo=i",
                                                 "--set", "dynamo.model.configMap=m"))
        self.assertIn("needs proxy.kind dynamo", err("--set", "declaration.backend_kind=dynamo"))
        self.assertIn("proxy.kind must be pylon or dynamo", err("--set", "proxy.kind=other"))
        self.assertIn("l2.discoverySeed only", err(*self.DYN, "--set", "l2.discoverySeed=", "--set",
                                                    "l2.seeds={1.2.3.4:50072=a.test}"))
        grpc = ["--set", "clusterId=x", "--set", "modelName=m", "--set", "workerToken=t",
                "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "proxy.kind=dynamo",
                "--set", "images.dynamo=i", "--set", "dynamo.model.configMap=m"]
        self.assertIn("needs path l2", err(base=grpc))


class L2PathTest(unittest.TestCase):
    """The L2 pool path (D-PXY-01, D-DSC-01, D-SG-11): modes, registry, patch, chart."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()

    def test_projected_defaults_to_the_l2_path_and_legacy_stays_grpc(self):
        self.assertEqual((l2.get_auth_mode(), l2.get_pool_path(), l2.l2_path()), ("legacy", "grpc", False))
        l2.set_auth_mode("projected")
        self.assertEqual((l2.get_pool_path(), l2.l2_path()), ("l2", True))
        l2.set_pool_path("grpc")
        self.assertFalse(l2.l2_path())

    def test_stale_l2_path_file_cannot_leak_into_legacy(self):
        l2.set_auth_mode("projected")
        l2.set_pool_path("l2")
        l2.set_auth_mode("legacy")
        self.assertEqual(l2.get_pool_path(), "grpc")

    def test_registry_trusts_the_stargate_clusters_as_discovery_only(self):
        pools = [{"cluster_id": c.name, "region": c.region, "issuer": c.issuer, "jwks": CANNED_JWKS}
                 for c in l2.POOL_CLUSTERS]
        stargates = [{"cluster_id": c.name, "region": c.region, "issuer": c.issuer, "jwks": CANNED_JWKS}
                     for c in l2.L2_CLUSTERS]
        doc = l2.build_issuer_registry(pools, stargates)
        validate_registry(doc)
        by_id = {c["cluster_id"]: c for c in doc["clusters"]}
        ns = by_id["l2-a"]["namespaces"][0]
        self.assertEqual(ns["identities"], [{"service_account": l2.STARGATE_SA, "rights": ["publish"]}])
        self.assertNotIn("routing_keys", ns)  # no key and no models: reads the list, serves nothing
        self.assertNotIn("models", ns)
        self.assertEqual(by_id["pool-dyn"]["namespaces"][0]["routing_keys"], [l2.ROUTING_KEY])

    def test_patch_adds_the_watch_token_only_for_federation(self):
        plain = l2.stargate_registry_patch("c")["spec"]["template"]["spec"]
        fed = l2.stargate_registry_patch("c", federation=True)["spec"]["template"]["spec"]
        self.assertEqual([v["name"] for v in plain["volumes"]], ["issuer-registry"])
        self.assertEqual([v["name"] for v in fed["volumes"]], ["issuer-registry", "watch-token"])
        env = {e["name"]: e["value"] for e in fed["containers"][0]["env"]}
        self.assertEqual(env["STARGATE_WATCH_CLIENT_TOKEN_PATH"], f"{l2.WATCH_TOKEN_MOUNT}/token")
        aud = fed["volumes"][1]["projected"]["sources"][0]["serviceAccountToken"]["audience"]
        self.assertEqual(aud, l2.POOL_TOKEN_AUDIENCE)

    def test_removal_covers_the_watch_token(self):
        d = {"spec": {"template": {"spec": {
            "volumes": [{"name": "issuer-registry"}, {"name": "x"}, {"name": "watch-token"}],
            "containers": [{"name": "c", "env": [{"name": "STARGATE_ISSUER_REGISTRY_PATH"}, {"name": "A"},
                                                 {"name": "STARGATE_WATCH_CLIENT_TOKEN_PATH"}],
                            "volumeMounts": [{"name": "watch-token"}, {"name": "issuer-registry"}]}]}}}}
        paths = [o["path"] for o in l2.registry_removal_ops(d, "c")]
        self.assertEqual(paths, ["/spec/template/spec/containers/0/env/2",
                                 "/spec/template/spec/containers/0/env/0",
                                 "/spec/template/spec/containers/0/volumeMounts/1",
                                 "/spec/template/spec/containers/0/volumeMounts/0",
                                 "/spec/template/spec/volumes/2", "/spec/template/spec/volumes/0"])

    def test_lb_config_refuses_stateful_requests_with_first_turn_placement(self):
        model = l2.LB_MODEL_CONFIG["models"][l2.MODEL]
        self.assertEqual(model, {"algorithm": "first-turn-rendezvous", "stateful_requests": "refuse"})

    def test_region_a_seeds_name_the_router_and_the_replica_sni(self):
        # a relay dials ONE replica or the list, so the coverage scenario fixes it to the first region-a replica
        with mock.patch.object(l2, "node_ip", lambda c: "172.21.0.4"), \
                mock.patch.object(l2, "stargate_pods", lambda c: ["p2", "p1"]):
            self.assertEqual(l2.region_a_seeds(), ["172.21.0.4:50072=p1.router.a.l2-e2e.test"])
            self.assertEqual(l2.relay_replica_target(), ("172.21.0.4:50072", "p1.router.a.l2-e2e.test", "p1"))

    def test_patch_leaves_replica_ingress_and_sni_to_the_chart(self):
        env = [e["name"] for e in l2.stargate_registry_patch("c", federation=True)["spec"]["template"]["spec"]["containers"][0]["env"]]
        for name in ("STARGATE_REPLICA_INGRESS_ADDRESS", "STARGATE_REPLICA_SNI_NAME", "L2E2E_POD_NAME"):
            self.assertNotIn(name, env)

    def test_never_below_flags_a_dip_on_a_named_replica_only(self):
        samples = [(1.0, {"a": 2, "b": 2, "v": 2}), (2.0, {"a": 2, "b": None, "v": 0}), (3.0, {"a": 1, "b": 2, "v": 2})]
        self.assertEqual(l2.never_below(samples, ["a", "b"], 2, 0.0), (3.0, "a", 1))
        self.assertIsNone(l2.never_below(samples, ["b"], 2, 0.0))  # a missed read is not a dip
        self.assertIsNone(l2.never_below(samples, ["a"], 2, 3.5, min_valid=0))  # only samples after the delete count

    def test_never_below_fails_a_blind_probe(self):
        blind = [(float(t), {"a": None, "b": 2}) for t in range(10)]
        got = l2.never_below(blind, ["a", "b"], 2, 0.0, min_valid=3)
        self.assertEqual(got[1], "blind:a")  # every read of "a" was missed: nothing is shown
        self.assertIsNone(l2.never_below(blind, ["b"], 2, 0.0, min_valid=3))
        sparse = [(0.0, {"a": 2}), (1.0, {"a": None}), (2.0, {"a": None})]
        self.assertEqual(l2.never_below(sparse, ["a"], 2, 0.0, min_valid=2)[1], "blind:a")
        self.assertEqual(l2.never_below([], ["a"], 2, 0.0, min_valid=1)[1], "blind:a")

    def test_removal_still_cleans_up_envs_patched_by_older_harness_versions(self):
        d = {"spec": {"template": {"spec": {"volumes": [], "containers": [{"name": "c", "env": [
            {"name": "STARGATE_REPLICA_SNI_NAME"}, {"name": "L2E2E_POD_NAME"}, {"name": "A"}]}]}}}}
        self.assertEqual(len(l2.registry_removal_ops(d, "c")), 2)

    def test_pool_metric_parsing(self):
        body = ('stargate_pool_members{pool_id="pool-dyn/l2-e2e/pool-proxy"} 1\n'
                'stargate_pool_members{pool_id="pool-pylon/l2-e2e/pool-proxy"} 2\n'
                'stargate_pool_coverage_missing_stargates{pool_id="pool-dyn/l2-e2e/pool-proxy"} 1\n')
        self.assertEqual(l2.metric_series(body, "pool_members"),
                         {"pool-dyn/l2-e2e/pool-proxy": 1.0, "pool-pylon/l2-e2e/pool-proxy": 2.0})
        self.assertEqual(l2.metric_series(body, "pool_coverage_missing_stargates"),
                         {"pool-dyn/l2-e2e/pool-proxy": 1.0})

    def test_listed_replicas_reads_the_debug_state(self):
        state = {"replica_discovery": {"list": {"replicas": [{"stargate_id": "b/x"}, {"stargate_id": "a/y"}]}}}
        self.assertEqual(l2.listed_replicas(state), ["a/y", "b/x"])
        self.assertEqual(l2.listed_replicas({}), [])

    def test_debug_state_is_read_from_the_operator_port(self):
        # D-API-06 (SRD OBS-05, SEC-L2-09): /debug/state is only on Stargate's restricted operator
        # listener, so the harness reads it through the forward's STARGATE_DEBUG_PORT.
        urls = []
        with mock.patch.dict(l2.DEBUG_PORTS, {41000: 41001}, clear=True), \
                mock.patch.object(l2, "http_get", lambda url, timeout=5: urls.append(url) or "{}"):
            l2.replica_state(41000)
            l2.replica_state(42000)
        self.assertEqual(urls, ["http://127.0.0.1:41001/debug/state", "http://127.0.0.1:42000/debug/state"])
        self.assertEqual(l2.STARGATE_DEBUG_PORT, 8001)

    def test_a_closed_forward_forgets_its_debug_port(self):
        fwd = l2.Forward.__new__(l2.Forward)
        fwd.ports = {8000: 41000, l2.STARGATE_DEBUG_PORT: 41001}
        fwd.proc = mock.Mock()
        fwd.proc.stdout = mock.Mock()
        with mock.patch.dict(l2.DEBUG_PORTS, {41000: 41001, 43000: 43001}, clear=True):
            fwd.close()
            self.assertEqual(l2.DEBUG_PORTS, {43000: 43001})

    def test_l2_only_scenarios_refuse_legacy_mode(self):
        for name in ("conversation", "region-placement", "replica-shutdown", "pool-withdraw", "stateful", "coverage"):
            with self.assertRaises(l2.L2Error, msg=name) as cm:
                l2.SCENARIOS[name][0](mock.Mock())
            self.assertIn("L2 pool path", str(cm.exception))

    def test_conversation_turn_builders(self):
        first, second = l2.first_turn("hi"), l2.second_turn("hi")
        self.assertEqual(second[0], first[0])  # same first message: same conversation key
        self.assertEqual([m["role"] for m in second], ["user", "assistant", "user"])

    def helm_l2(self, count=2, seed="http://1.2.3.4:50071"):
        seed_args = ["--set", f"l2.discoverySeed={seed}"] if seed else []
        return subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-x",
             "--set", "modelName=m", "--set", "workerToken=t", f"--set=backendCount={count}",
             "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
             "--set", "auth.mode=projected", *seed_args,
             "--set", "declaration.models[0].name=m", "--set", "declaration.routing_key=l2-e2e"],
            capture_output=True, text=True, check=True).stdout

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_renders_the_pool_path_flags_and_declaration(self):
        out = self.helm_l2()
        for flag in ("--l2-pool-config=/etc/l2/pool/pool.json", "--l2-token-file=/var/run/l2/auth/token",
                     "--l2-discovery-seed=http://1.2.3.4:50071", "PYLON_L2_FEED_LISTEN", "PYLON_L2_FEED_CERT_PATH",
                     "PYLON_L2_FEED_KEY_PATH", "PYLON_L2_FEED_RELAY_ACCOUNT", "default/pool-relay", "name: POD_UID",
                     "command: [pylon-relay]", "L2_RELAY_ENGINE_URL", "L2_RELAY_PROXY_SERVICE", "name: t-proxy"):
            self.assertIn(flag, out)
        self.assertNotIn("- --l2-replica-id", out)  # with the feed the replica ID is the pod UID
        for gone in ("--stargate-address", "--cluster-id", "--backend-connectivity", "--tunnel-protocol",
                     "--auth-token-file", "--quic-insecure", "--l2-seed"):
            self.assertNotIn(f"- {gone}", out)  # as an argument (the comments may name them)
        self.assertIn("--tls-cert-path=/var/run/l2/tls/ca.crt", out)
        self.assertIn("path: /ready", out)
        self.assertIn("kind: ConfigMap", out)
        decl = json.loads(json.loads(re.search(r"pool\.json: (\".*\")", out).group(1)))
        self.assertEqual(decl["backend_kind"], "openai_http")
        self.assertEqual(decl["models"], [{"name": "m"}])
        self.assertEqual(decl["routing_key"], "l2-e2e")

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_refuses_the_pool_path_without_a_seed_models_or_projected_auth(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.helm_l2(seed=None)
        no_models = subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
             "--set", "workerToken=t", "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
             "--set", "auth.mode=projected", "--set", "l2.discoverySeed=http://1.2.3.4:50071"], capture_output=True, text=True)
        self.assertNotEqual(no_models.returncode, 0)
        self.assertIn("declaration.models", no_models.stderr)
        bad_seed = subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
             "--set", "workerToken=t", "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
             "--set", "auth.mode=projected", "--set", "l2.discoverySeed=nonsense",
             "--set", "declaration.models[0].name=m"], capture_output=True, text=True)
        self.assertNotEqual(bad_seed.returncode, 0)
        self.assertIn("l2.discoverySeed", bad_seed.stderr)
        both = subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
             "--set", "workerToken=t", "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
             "--set", "auth.mode=projected", "--set", "l2.discoverySeed=http://1.2.3.4:50071",
             "--set", "l2.seeds={1.2.3.4:50072=a.test}", "--set", "declaration.models[0].name=m"],
            capture_output=True, text=True)
        self.assertNotEqual(both.returncode, 0)
        self.assertIn("not both", both.stderr)
        bad = subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
             "--set", "workerToken=t", "--set", "images.mockDynamo=a", "--set", "images.pylon=b",
             "--set", "path=l2", "--set", "l2.discoverySeed=http://1.2.3.4:50071"], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("projected", bad.stderr)


SPAN_LOG = """2026-12-05T01:47:05.369Z\tinfo\tTracesExporter\t{"kind": "exporter", "data_type": "traces", "name": "debug", "resource spans": 1}
Resource SchemaURL:
Span #0
    Trace ID       : aa
    Parent ID      : 
    ID             : b1
    Name           : proxy_openai_request
    Kind           : Server
Attributes:
     -> selected_cluster.id: Str(pool-dyn/l2-e2e/pool-proxy)
     -> routing.placement: Str(home)
     -> selected_inst.max_input_tps: Double(1000)
     -> selected_inst.pulsar_weight_source: Str(max-input-tps)
     -> request.input_tokens: Int(12)
     -> request.cache_affinity_key_present: Bool(true)
Span #1
    Trace ID       : aa
    Parent ID      : b1
    ID             : c2
    Name           : connect_upstream
Attributes:
     -> selected_cluster.id: Str(pool-dyn/l2-e2e/pool-proxy)
Span #2
    Name           : proxy_openai_request
Attributes:
     -> selected_cluster.id: Str(pool-pylon/l2-e2e/pool-proxy)
     -> routing.placement: Str(walk)
     -> selected_inst.max_input_tps: Double(1000)
     -> selected_inst.pulsar_weight_source: Str(max-input-tps)
Span #3
    Name           : proxy_openai_request
Attributes:
     -> selected_cluster.id: Str(pool-pylon/l2-e2e/pool-proxy)
     -> routing.placement: Str(hint)
Span #4
    Name           : proxy_openai_request
Attributes:
     -> selected_cluster.id: Str(pool-dyn/l2-e2e/pool-proxy)
     -> routing.placement: Str(spill)
     -> selected_inst.last_mean_input_tps: Double(310.5)
     -> selected_inst.pulsar_weight_source: Str(default)
"""
DYN_ID = "pool-dyn/l2-e2e/pool-proxy"
PYL_ID = "pool-pylon/l2-e2e/pool-proxy"
ALT_ID = "pool-alt/l2-e2e/pool-proxy"


class TraceWeightTest(unittest.TestCase):
    """The weight and weight-source report from Stargate's request spans (offline, canned collector log)."""

    def test_parses_spans_attributes_and_types(self):
        spans = l2.parse_collector_spans(SPAN_LOG)
        self.assertEqual(len(spans), 5)
        a = spans[0]["attrs"]
        self.assertEqual(spans[0]["name"], "proxy_openai_request")
        self.assertEqual(a["selected_inst.max_input_tps"], 1000.0)
        self.assertEqual(a["request.input_tokens"], 12)
        self.assertIs(a["request.cache_affinity_key_present"], True)
        self.assertEqual(a["selected_inst.pulsar_weight_source"], "max-input-tps")
        self.assertEqual(spans[1]["name"], "connect_upstream")

    def test_log_lines_before_the_first_span_are_ignored(self):
        self.assertEqual(l2.parse_collector_spans("a log line\n     -> x: Str(1)\n"), [])

    def test_weights_count_only_the_weighted_placement_steps_of_request_spans(self):
        rep = l2.placement_weights(l2.parse_collector_spans(SPAN_LOG))
        self.assertEqual(set(rep), {DYN_ID, PYL_ID})  # the connect_upstream span is not a request span
        self.assertEqual(rep[PYL_ID]["placements"], {"walk": 1, "hint": 1})
        self.assertEqual(rep[PYL_ID]["sources"], {"max-input-tps": 1})  # the hint step carries no source
        self.assertEqual(rep[DYN_ID]["weights"], [1000.0, 310.5])

    def test_a_pool_on_the_default_or_a_mean_weight_is_a_problem(self):
        rep = l2.placement_weights(l2.parse_collector_spans(SPAN_LOG))
        problems = l2.weight_problems(rep, [PYL_ID, DYN_ID])
        self.assertEqual(len(problems), 1)
        self.assertIn(DYN_ID, problems[0])
        self.assertIn("default", problems[0])

    def test_a_pool_never_placed_by_weight_is_a_problem(self):
        rep = l2.placement_weights(l2.parse_collector_spans(SPAN_LOG))
        self.assertIn("no request span placed by weight", l2.weight_problems(rep, ["pool-x"])[0])
        hint_only = l2.placement_weights([{"name": l2.SPAN_NAME, "attrs": {"selected_cluster.id": "p", "routing.placement": "hint"}}])
        self.assertTrue(l2.weight_problems(hint_only, ["p"]))

    def test_clean_report_has_no_problems_and_prints_every_pool(self):
        spans = [s for s in l2.parse_collector_spans(SPAN_LOG) if s["attrs"].get("routing.placement") != "spill"]
        rep = l2.placement_weights(spans)
        self.assertEqual(l2.weight_problems(rep, [PYL_ID, DYN_ID]), [])
        lines = l2.weight_lines(rep, [PYL_ID, DYN_ID, "pool-x"])
        self.assertIn("weight [1000.0]", lines[0])
        self.assertIn("max-input-tps", lines[1])
        self.assertIn("no request span", lines[2])

    def test_collector_manifests_are_locked_down_and_export_to_the_debug_exporter(self):
        objs = l2.collector_manifests("reg/otel-collector@sha256:abc")
        self.assertEqual([o["kind"] for o in objs], ["ConfigMap", "Deployment", "Service"])
        cfg = objs[0]["data"]["config.yaml"]
        self.assertIn("0.0.0.0:4317", cfg)
        self.assertIn("verbosity: detailed", cfg)
        ctr = objs[1]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(ctr["image"], "reg/otel-collector@sha256:abc")
        self.assertTrue(ctr["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(ctr["securityContext"]["capabilities"], {"drop": ["ALL"]})
        self.assertTrue(objs[1]["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"])
        self.assertTrue(l2.OTEL_SOURCE.startswith("otel/opentelemetry-collector@sha256:"))

    def test_stargate_exports_spans_to_the_collector_only_on_the_l2_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        written = {}

        def fake_write(name, values):
            written[name] = values
            return Path(tmp.name) / "v.json"
        imgs = {"stargate": "r/stargate@sha256:a", "stargate-dev-auth": "r/auth@sha256:b", "otel-collector": "r/o@sha256:c"}
        a, b = l2.BY_NAME["l2-a"], l2.BY_NAME["l2-b"]
        for path, tracing in (("l2", True), ("grpc", False)):
            written.clear()
            with mock.patch.object(l2, "l2_path", return_value=path == "l2"), \
                    mock.patch.object(l2, "write_values", fake_write), \
                    mock.patch.object(l2, "node_ip", lambda c: "172.21.0.4"), \
                    mock.patch.object(l2, "credentials", lambda: {"serviceToken": "s", "workerToken": "w"}), \
                    mock.patch.object(l2, "helm"), mock.patch.object(l2, "deploy_collector") as collector, \
                    mock.patch.object(l2, "strip_registry_patch"):
                l2.deploy_l2(a, imgs, b, None)
            values = written[f"{a.name}-router"]["llmRequestRouter"]
            self.assertEqual("observability" in values, tracing)
            self.assertEqual(collector.called, tracing)
            if tracing:
                self.assertEqual(values["observability"]["tracing"],
                                 {"enabled": True, "endpoint": l2.COLLECTOR_ENDPOINT})

    def test_spread_problems_name_every_pool_without_a_placed_conversation(self):
        self.assertEqual(l2.spread_problems({DYN_ID: 11, PYL_ID: 13}, [DYN_ID, PYL_ID]), [])
        one_sided = l2.spread_problems({PYL_ID: 24}, [DYN_ID, PYL_ID])
        self.assertEqual(len(one_sided), 1)
        self.assertIn(DYN_ID, one_sided[0])
        self.assertEqual(len(l2.spread_problems({}, [DYN_ID, PYL_ID])), 2)
        self.assertEqual(len(l2.spread_problems({DYN_ID: 1, PYL_ID: 5}, [DYN_ID, PYL_ID], minimum=2)), 1)


REGION_SPAN_LOG = """\
Span #0
    Name           : proxy_openai_request
Attributes:
     -> request.id: Str(region-turn2-0-aa)
     -> selected_cluster.id: Str(pool-dyn/l2-e2e/pool-proxy)
     -> selected_cluster.region: Str(a)
     -> routing.placement: Str(hint)
Span #1
    Name           : connect_upstream
Attributes:
     -> request.id: Str(region-turn3-0-bb)
     -> selected_cluster.region: Str(b)
     -> routing.placement: Str(home)
Span #2
    Name           : proxy_openai_request
Attributes:
     -> request.id: Str(region-turn3-0-bb)
     -> selected_cluster.id: Str(pool-pylon/l2-e2e/pool-proxy)
     -> selected_cluster.region: Str(b)
     -> routing.placement: Str(home)
Span #3
    Name           : proxy_openai_request
Attributes:
     -> request.id: Str(region-full-0-cc)
     -> selected_cluster.id: Str(pool-dyn/l2-e2e/pool-proxy)
     -> selected_cluster.region: Str(a)
     -> routing.placement: Str(spill)
"""


class RegionPlacementTest(unittest.TestCase):
    """D-SG-12 (SRD SEL-05, SEL-07): the region expectations of smoke check 3, the conversation scenario
    and the region-placement scenario (offline)."""

    def setUp(self):
        p = mock.patch.object(l2, "operators_mode", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def test_each_region_places_on_the_pools_the_registry_puts_there(self):
        self.assertEqual({c.name: c.region for c in l2.POOL_CLUSTERS},
                         {"pool-dyn": "a", "pool-pylon": "b", "pool-alt": "a"})
        self.assertEqual(l2.region_placement_pools("a", "projected"), {DYN_ID, ALT_ID})
        self.assertEqual(l2.region_placement_pools("b", "projected"), {PYL_ID})
        # a region without a pool places on every pool (they are all remote, placement widens)
        self.assertEqual(l2.region_placement_pools("c", "projected"), {DYN_ID, PYL_ID, ALT_ID})

    def test_served_problems_name_a_missed_pool_and_a_pool_outside_the_region(self):
        self.assertEqual(l2.served_problems("l2-a/p", {DYN_ID, None}, {DYN_ID}), [])
        outside = l2.served_problems("l2-a/p", {DYN_ID, PYL_ID}, {DYN_ID})
        self.assertEqual(len(outside), 1)
        self.assertIn(f"on {PYL_ID}, outside", outside[0])
        never = l2.served_problems("l2-b/p", set(), {PYL_ID})
        self.assertEqual(never, [f"l2-b/p: never served from {PYL_ID}"])

    def test_unhinted_turns_follow_the_local_first_order(self):
        turns = lambda pools, regions: l2.conversation_turn_problems(7, pools, regions, mode="projected")
        self.assertEqual(turns((DYN_ID, DYN_ID), ("a", "a")), [])
        self.assertEqual(turns((ALT_ID, ALT_ID), ("a", "a")), [])
        self.assertEqual(turns((ALT_ID, PYL_ID), ("a", "b")), [])
        self.assertEqual(turns((PYL_ID, ALT_ID), ("b", "a")), [])
        # region a has two pools: the key, not the replica, chooses, so both turns are on one of them
        self.assertIn("both turns through region a", turns((DYN_ID, ALT_ID), ("a", "a"))[0])
        self.assertEqual(turns((PYL_ID, PYL_ID), ("b", "b")), [])
        self.assertEqual(turns((DYN_ID, PYL_ID), ("a", "b")), [])
        self.assertEqual(turns((PYL_ID, DYN_ID), ("b", "a")), [])
        stayed = turns((DYN_ID, DYN_ID), ("a", "b"))
        self.assertEqual(len(stayed), 1)
        self.assertIn("local-first", stayed[0])
        self.assertIn("turn 1 through region a", turns((PYL_ID, PYL_ID), ("a", "a"))[0])
        self.assertIn("both turns through region a", turns((DYN_ID, PYL_ID), ("a", "a"))[0])

    def test_hinted_turns_stay_on_the_hinted_pool_in_any_region(self):
        hinted = lambda pools, regions: l2.conversation_turn_problems(3, pools, regions, DYN_ID, "projected")
        self.assertEqual(hinted((DYN_ID, DYN_ID), ("b", "a")), [])
        self.assertEqual(hinted((DYN_ID, DYN_ID), ("b", "b")), [])
        self.assertIn("hinted to", hinted((DYN_ID, PYL_ID), ("a", "b"))[0])
        self.assertIn("hinted to", hinted((PYL_ID, PYL_ID), ("b", "b"))[0])

    def test_region_spans_need_the_step_and_the_region_of_each_request(self):
        spans = l2.parse_collector_spans(REGION_SPAN_LOG)
        self.assertEqual(spans[0]["attrs"]["selected_cluster.region"], "a")
        placed, hint = ("home", "walk"), ("hint",)
        self.assertEqual(l2.region_span_problems(spans, {
            "region-turn2-0-aa": (hint, "a"), "region-turn3-0-bb": (placed, "b")}), [])
        problems = l2.region_span_problems(spans, {
            "region-turn2-0-aa": (placed, "a"),    # the hint is not a placed step
            "region-turn3-0-bb": (placed, "a"),    # the wrong region (the connect span does not count)
            "region-full-0-cc": (placed, "a"),     # a spill is not the widened rendezvous
            "region-missing": (placed, "a")})
        self.assertEqual(len(problems), 4)
        self.assertIn("placement step hint", problems[0])
        self.assertIn("selected_cluster.region 'b', want 'a'", problems[1])
        self.assertIn("placement step spill", problems[2])
        self.assertIn("no request span", problems[3])

    @staticmethod
    def streams(count: int, pool: str, start: float = 0.0, step: float = 0.1, length: float = 12.0,
                status: int = 200) -> list:
        return [{"pool": pool, "started": start + k * step, "ended": start + k * step + length,
                 "status": status, "done": status == 200} for k in range(count)]

    def test_in_flight_counts_the_streams_of_the_pools_running_at_a_time(self):
        streams = self.streams(25, PYL_ID) + self.streams(1, DYN_ID, start=2.5)
        self.assertEqual(l2.in_flight(streams, {PYL_ID}, 2.5), 25)
        self.assertEqual(l2.in_flight(streams, {PYL_ID}, 12.05), 24)  # the first one ended at 12.0
        self.assertEqual(l2.in_flight(streams, {PYL_ID}, 30.0), 0)
        self.assertEqual(l2.in_flight(streams, {DYN_ID}, 3.0), 1)

    def test_the_region_is_left_only_when_full_and_while_full_probes_go_to_the_other_region(self):
        streams = self.streams(25, PYL_ID) + self.streams(1, DYN_ID, start=2.5)
        probes = [(3.0, DYN_ID, True), (3.5, DYN_ID, True), (20.0, PYL_ID, True)]  # the last one after the streams
        problems, counted = l2.region_fill_problems(streams, (2.5, DYN_ID), probes, {PYL_ID}, {DYN_ID}, 25)
        self.assertEqual((problems, counted), ([], 2))
        # left with headroom: fewer streams in flight than the engine concurrency
        problems, _ = l2.region_fill_problems(self.streams(10, PYL_ID), (1.0, DYN_ID), probes, {PYL_ID}, {DYN_ID}, 25)
        self.assertTrue(any("only 10 stream(s)" in p_ for p_ in problems))
        # unknown concurrency (a Dynamo pool): the count is not judged
        problems, _ = l2.region_fill_problems(self.streams(10, PYL_ID), (1.0, DYN_ID), probes, {PYL_ID}, {DYN_ID}, None)
        self.assertEqual(problems, [])
        # a probe sent while full that stays in the region
        problems, _ = l2.region_fill_problems(streams, (2.5, DYN_ID), [(3.0, PYL_ID, True)], {PYL_ID}, {DYN_ID}, 25)
        self.assertIn("landed on " + PYL_ID, problems[0])
        # a failed probe, a failed fill stream, a switch to no pool
        problems, _ = l2.region_fill_problems(streams + self.streams(1, PYL_ID, status=503), (2.5, None),
                                              [(3.0, None, False)], {PYL_ID}, {DYN_ID}, 25)
        self.assertEqual(len(problems), 3)

    def test_a_slow_fill_still_judges_the_probes_while_the_region_is_full(self):
        # 30 streams over 11.6 s: the first ones end soon after the switch, so fewer than at the
        # switch are in flight when the probes run, but still the region's engine concurrency.
        streams = self.streams(30, PYL_ID, step=0.4) + self.streams(1, DYN_ID, start=11.7)
        probes = [(12.5, DYN_ID, True), (13.0, DYN_ID, True)]
        self.assertEqual(l2.in_flight(streams, {PYL_ID}, 11.7), 30)
        self.assertEqual(l2.in_flight(streams, {PYL_ID}, 12.5), 28)
        problems, counted = l2.region_fill_problems(streams, (11.7, DYN_ID), probes, {PYL_ID}, {DYN_ID}, 25)
        self.assertEqual((problems, counted), ([], 2))
        # without a known concurrency the count at the switch is the threshold
        _, counted = l2.region_fill_problems(streams, (11.7, DYN_ID), probes, {PYL_ID}, {DYN_ID}, None)
        self.assertEqual(counted, 0)

    def test_the_full_threshold_is_the_concurrency_capped_by_the_count_at_the_switch(self):
        self.assertEqual(l2.full_threshold(30, 25), 25)
        self.assertEqual(l2.full_threshold(10, 25), 10)
        self.assertEqual(l2.full_threshold(30, None), 30)

    def test_a_region_that_never_fills_or_no_probe_while_full_is_a_problem(self):
        problems, counted = l2.region_fill_problems(self.streams(5, PYL_ID), None, [], {PYL_ID}, {DYN_ID}, 25)
        self.assertEqual(counted, 0)
        self.assertIn("never filled", problems[0])
        streams = self.streams(25, PYL_ID)
        problems, _ = l2.region_fill_problems(streams, (2.5, DYN_ID), [(13.0, PYL_ID, True)], {PYL_ID}, {DYN_ID}, 25)
        self.assertEqual(problems, ["no new conversation was sent while the region was full: the check did not run"])

    def test_engine_concurrency_is_known_for_pylon_pools_only(self):
        pylon = l2.BY_NAME["pool-pylon"]
        self.assertEqual(l2.region_engine_concurrency([pylon]), l2.PYLON_ENGINE_CONCURRENCY)
        self.assertIsNone(l2.region_engine_concurrency([]))
        with mock.patch.object(l2, "get_dyn_pool", lambda: "dynamo"):
            self.assertIsNone(l2.region_engine_concurrency([l2.BY_NAME["pool-dyn"]]))

    def test_the_engine_concurrency_constant_is_the_charts(self):
        values = (STACK / "charts" / "l2-pool" / "values.yaml").read_text()
        self.assertRegex(values, rf"maxEngineConcurrency: {l2.PYLON_ENGINE_CONCURRENCY}\b")

    def test_long_streams_record_each_landing_as_its_headers_arrive(self):
        def fake_chat(port, rid, on_headers=None, **kw):
            on_headers({"x-stargate-cluster-id": PYL_ID, "x-inference-server-id": "uid-1"})
            return {"status": 200, "done": True}
        with mock.patch.object(l2, "chat", fake_chat):
            streams = l2.LongStreams()
            self.assertEqual(streams.start(1234), "uid-1")
            streams.join(5)
        self.assertEqual([(pool, server) for _, pool, server in streams.landings], [(PYL_ID, "uid-1")])
        self.assertEqual(streams.results[0]["pool"], PYL_ID)

    def test_the_scenario_is_registered(self):
        self.assertIn("region-placement", l2.SCENARIOS)
        self.assertIn("region", l2.SCENARIOS["region-placement"][1])


class DrainRegionTest(unittest.TestCase):
    """D-SG-12 (SRD SEL-07): the drain scenarios send a pool's traffic through the replicas of its region."""

    def setUp(self):
        for name, value in (("operators_mode", False), ("get_auth_mode", "projected")):
            p = mock.patch.object(l2, name, lambda value=value: value)
            p.start()
            self.addCleanup(p.stop)
        self.a, self.b = l2.BY_NAME["l2-a"], l2.BY_NAME["l2-b"]
        self.entries = [(self.a, "sg-a-0", 1), (self.a, "sg-a-1", 2), (self.b, "sg-b-0", 3)]

    def test_region_entries_are_the_replicas_of_the_pools_region(self):
        dyn, pylon = l2.BY_NAME["pool-dyn"], l2.BY_NAME["pool-pylon"]
        self.assertEqual(l2.region_entries(self.entries, dyn), self.entries[:2])
        self.assertEqual(l2.region_entries(self.entries, pylon), self.entries[2:])
        # no replica of the pool's region: every replica (they all widen to it)
        self.assertEqual(l2.region_entries(self.entries[:2], pylon), self.entries[:2])
        self.assertEqual(l2.region_pools("a"), (dyn, pylon))
        self.assertEqual(l2.region_pools("b"), (pylon, dyn))

    def test_conversations_are_found_through_a_replica_of_each_pools_region(self):
        calls = []

        def fake_find(port, want):
            calls.append((port, want))
            return {pid: [f"text-{pid}"] * n for pid, n in want.items()}
        dyn, pylon = l2.BY_NAME["pool-dyn"], l2.BY_NAME["pool-pylon"]
        with mock.patch.object(l2, "find_conversations", fake_find):
            found = l2.find_pool_conversations(self.entries, {pylon: 2, dyn: 1})
        self.assertEqual(calls, [(3, {PYL_ID: 2}), (1, {DYN_ID: 1})])
        self.assertEqual(found, {PYL_ID: [f"text-{PYL_ID}"] * 2, DYN_ID: [f"text-{DYN_ID}"]})

    def test_turns_of_a_conversation_go_through_the_replicas_of_its_pools_region(self):
        routes = l2.pool_routes(self.entries, (l2.BY_NAME["pool-dyn"], l2.BY_NAME["pool-pylon"]))
        self.assertEqual(routes, {DYN_ID: self.entries[:2], PYL_ID: self.entries[2:]})

        def fake_chat(port, rid, messages=None, **kw):
            return {"status": 200, "done": True, "events": 1, "headers": {"x-stargate-cluster-id": f"via-{port}"}}
        with mock.patch.object(l2, "chat", fake_chat):
            with l2.Turns(self.entries, {"t-dyn": DYN_ID, "t-pyl": PYL_ID}, interval=0.01, routes=routes) as turns:
                time.sleep(0.2)
            with l2.Turns(self.entries, {"t-any": DYN_ID}, interval=0.01) as unrouted:
                time.sleep(0.1)
        self.assertEqual({r["via"] for r in turns.of(DYN_ID)}, {"l2-a/sg-a-0", "l2-a/sg-a-1"})
        self.assertEqual({r["via"] for r in turns.of(PYL_ID)}, {"l2-b/sg-b-0"})
        self.assertEqual({r["via"] for r in unrouted.records}, {"l2-a/sg-a-0", "l2-a/sg-a-1", "l2-b/sg-b-0"})


class WithdrawReferenceTest(unittest.TestCase):
    def test_dynamo_lag_is_measured_from_the_file_disappearing_not_the_readiness(self):
        t, what, bound = l2.withdraw_reference("dynamo", None, 100.0)
        self.assertEqual((t, bound), (100.0, l2.WITHDRAW_BOUND_DYNAMO_S))
        self.assertIn("file", what)
        self.assertIsNone(l2.withdraw_lag_problem(t, 109.0, bound, what))
        self.assertIsNone(l2.withdraw_lag_problem(t, 114.5, bound, what))
        late = l2.withdraw_lag_problem(t, 131.0, bound, what)  # a 30 s lease expiry
        self.assertIn("31s", late)
        self.assertIn("file", late)

    def test_pylon_lag_keeps_the_readiness_reference_and_the_ten_second_bound(self):
        t, what, bound = l2.withdraw_reference("pylon", 100.0, None)
        self.assertEqual((t, bound), (100.0, l2.WITHDRAW_BOUND_S))
        self.assertIsNotNone(l2.withdraw_lag_problem(t, 111.0, bound, what))
        self.assertIsNone(l2.withdraw_lag_problem(t, 109.0, bound, what))

    def test_pool_withdraw_takes_a_pool_argument_defaulting_to_pool_dyn(self):
        seen = []
        with mock.patch.dict(l2.SCENARIOS, {"pool-withdraw": (lambda a: seen.append(a.pool), "x")}):
            self.assertEqual(l2.main(["scenario", "pool-withdraw"]), 0)
            self.assertEqual(l2.main(["scenario", "pool-withdraw", "--pool", "pool-pylon"]), 0)
        # no default in the parser: each scenario picks its own (pool-withdraw pool-dyn, the relay ones pool-pylon)
        self.assertEqual(seen, [None, "pool-pylon"])
        with self.assertRaises(SystemExit):
            l2.main(["scenario", "pool-withdraw", "--pool", "l2-a"])

    def test_membership_changes_lists_only_the_changes_from_t0(self):
        samples = [(99.0, {"a": 2, "b": 2}), (100.0, {"a": 2, "b": 2}), (100.3, {"a": 2, "b": 2}),
                   (112.5, {"a": -1, "b": -1}), (112.8, {"a": -1, "b": -1}), (113.5, {"a": 1, "b": 1})]
        self.assertEqual(l2.membership_changes(samples, 100.0),
                         [(0.0, {"a": 2, "b": 2}), (12.5, {"a": -1, "b": -1}), (13.5, {"a": 1, "b": 1})])
        self.assertEqual(l2.membership_changes(samples, 100.0, until=112.6)[-1][0], 12.5)

    def test_withdraw_frames_reads_the_counters_by_result(self):
        body = ('stargate_pool_control_frames_total{frame="withdraw",result="applied"} 3\n'
                'stargate_pool_control_frames_total{frame="withdraw",result="stale"} 0\n'
                'stargate_pool_control_frames_total{frame="pool_hello",result="applied"} 9\n')
        self.assertEqual(l2.withdraw_frames(body), {"applied": 3, "stale": 0})

    def test_the_dynamo_bound_stays_under_the_lease_and_over_two_declaration_polls(self):
        self.assertGreaterEqual(l2.WITHDRAW_BOUND_DYNAMO_S, 10.0)
        self.assertLess(l2.WITHDRAW_BOUND_DYNAMO_S, 30.0)

    def test_http_status_reads_a_503_and_a_dead_port(self):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self_):
                self_.send_response(503 if self_.path == "/down" else 200)
                self_.end_headers()

            def log_message(self_, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        self.assertEqual(l2.http_status(f"http://127.0.0.1:{port}/down"), 503)
        self.assertEqual(l2.http_status(f"http://127.0.0.1:{port}/up"), 200)
        srv.shutdown()
        srv.server_close()
        self.assertIsNone(l2.http_status(f"http://127.0.0.1:{port}/up", timeout=1))


class ImageWorkflowTest(unittest.TestCase):
    """`images`, `dynamo-image` and `deploy` agree on images.json (review finding 3)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()
        l2.set_auth_mode("projected")

    def four(self):
        return {r: f"reg/{r}@sha256:{r}" for r in (*l2.IMAGES.values(), l2.OTEL_REPO)}

    def test_record_images_merges_and_keeps_other_entries(self):
        l2.record_images({"dynamo": "reg/dynamo@sha256:d"})
        l2.record_images({"stargate": "reg/stargate@sha256:new"})
        got = l2.load_images()
        self.assertEqual(got["dynamo"], "reg/dynamo@sha256:d")
        self.assertEqual(got["stargate"], "reg/stargate@sha256:new")

    def test_images_builds_the_dynamo_image_too_when_pool_dyn_is_a_dynamo_pool(self):
        l2.set_dyn_pool("dynamo")
        with mock.patch.object(l2, "build_images", lambda: l2.record_images(self.four())), \
                mock.patch.object(l2, "build_dynamo_image", return_value="reg/dynamo@sha256:d") as dyn:
            l2.cmd_images(mock.Mock())
        dyn.assert_called_once()
        self.assertEqual(l2.load_images()["dynamo"], "reg/dynamo@sha256:d")
        self.assertEqual(sorted(l2.load_images()), sorted([*self.four(), "dynamo"]))

    def test_images_builds_no_dynamo_image_for_the_default_pool(self):
        with mock.patch.object(l2, "build_images", lambda: l2.record_images(self.four())), \
                mock.patch.object(l2, "build_dynamo_image") as dyn:
            l2.cmd_images(mock.Mock())
        dyn.assert_not_called()
        self.assertNotIn("dynamo", l2.load_images())

    def test_a_standalone_dynamo_image_records_its_digest_and_keeps_the_rest(self):
        l2.record_images(self.four())
        with mock.patch.object(l2, "build_dynamo_image", return_value="reg/dynamo@sha256:d"):
            l2.cmd_dynamo_image(mock.Mock(no_push=False, features="", prune_build_cache=False))
        got = l2.load_images()
        self.assertEqual(got["dynamo"], "reg/dynamo@sha256:d")
        self.assertIn("stargate", got)

    def test_a_local_only_dynamo_image_is_not_recorded(self):
        with mock.patch.object(l2, "build_dynamo_image", return_value="l2e2e-dynamo:local"):
            l2.cmd_dynamo_image(mock.Mock(no_push=True, features="", prune_build_cache=False))
        self.assertFalse(l2.images_file().exists())

    def test_the_recorded_digest_is_the_one_the_registry_serves_not_the_local_index_digest(self):
        """A pulled multi-arch image pushed from a single-platform store is stored under another
        digest than `docker image inspect` reports; the pool Pod could not pull the recorded one."""
        import http.server
        import threading
        served = "sha256:" + "6a" * 32

        class H(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self_):
                self_.send_response(200)
                self_.send_header("Docker-Content-Digest", served)
                self_.end_headers()

            def log_message(self_, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = str(srv.server_address[1])
        calls = []
        local_index = "sha256:" + "62" * 32
        with mock.patch.object(l2, "run", lambda cmd, **k: calls.append(list(map(str, cmd))) or
                               subprocess.CompletedProcess(cmd, 0, json.dumps([f"127.0.0.1:{port}/x@{local_index}"]), "")):
            ref = l2.push_and_digest(f"127.0.0.1:{port}/x:l2e2e", "x", port)
        self.assertEqual(ref, f"{l2.REGISTRY_CONTAINER}:{l2.REGISTRY_PORT_IN_NETWORK}/x@{served}")
        self.assertEqual(calls, [["docker", "push", f"127.0.0.1:{port}/x:l2e2e"]])

    def test_required_images_follow_the_mode_and_missing_names_unrecorded_ones(self):
        self.assertEqual(sorted(l2.required_images()), sorted(self.four()))
        l2.set_dyn_pool("dynamo")
        self.assertIn("dynamo", l2.required_images())
        l2.record_images(self.four())

        class Resp:
            def close(self_):
                pass
        with mock.patch.object(l2, "registry_host_port", return_value="5055"), \
                mock.patch.object(l2.urllib.request, "urlopen", lambda *a, **k: Resp()):
            self.assertEqual(l2.images_missing(), ["dynamo"])
            l2.record_images({"dynamo": "reg/dynamo@sha256:d"})
            self.assertEqual(l2.images_missing(), [])

    def test_the_sequence_images_then_deploy_finds_every_image(self):
        l2.set_dyn_pool("dynamo")
        with mock.patch.object(l2, "build_images", lambda: l2.record_images(self.four())), \
                mock.patch.object(l2, "build_dynamo_image", return_value="reg/dynamo@sha256:d"):
            l2.cmd_images(mock.Mock())

        class Resp:
            def close(self_):
                pass
        with mock.patch.object(l2, "registry_host_port", return_value="5055"), \
                mock.patch.object(l2.urllib.request, "urlopen", lambda *a, **k: Resp()), \
                mock.patch.object(l2, "deploy_all") as deploy:
            l2.cmd_deploy(mock.Mock(auth=None, pool_path=None))
        deploy.assert_called_once()


class FenceHarnessTest(unittest.TestCase):
    """D-PRL-02 (SRD PRL-02): declaration generations, per-replica declarations and the fence checks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()
        l2.set_auth_mode("projected")
        self.pyl, self.dyn = l2.BY_NAME["pool-pylon"], l2.BY_NAME["pool-dyn"]
        self.imgs = {"mock-dynamo": "m", "pylon": "p", "dynamo": "reg/dynamo@sha256:abc"}

    def values(self, c, **k):
        with mock.patch.object(l2, "credentials", lambda: {"workerToken": "t"}):
            return l2.pool_values(c, self.imgs, "172.21.0.4", **k)

    # ---- generations
    def test_a_generation_is_a_millisecond_time_stamped_once_and_kept_across_redeploys(self):
        self.assertIsNone(l2.get_generation(self.pyl))
        t0 = int(time.time() * 1000)
        g = l2.stamped_generation(self.pyl)
        self.assertTrue(t0 <= g <= t0 + 5000, g)
        self.assertEqual(l2.stamped_generation(self.pyl), g)  # a redeploy keeps the declaration unchanged
        self.assertIsNone(l2.get_generation(self.dyn))  # per pool

    def test_a_new_generation_orders_after_the_last_one_and_after_the_floor(self):
        g1 = l2.new_generation(self.pyl)
        g2 = l2.new_generation(self.pyl)  # same millisecond or not, strictly above
        self.assertGreater(g2, g1)
        far = g2 + 10 ** 9
        self.assertEqual(l2.new_generation(self.pyl, floor=far), far + 1)
        self.assertEqual(l2.get_generation(self.pyl), far + 1)
        self.assertEqual(stat.S_IMODE(l2.generation_file(self.pyl).stat().st_mode), 0o600)

    def test_values_stamp_the_generation_as_a_string_into_the_declaration_of_both_kinds(self):
        for c, kind in ((self.pyl, "openai_http"), (self.dyn, "openai_http")):
            v = self.values(c)
            self.assertEqual(v["declaration"]["generation"], str(l2.get_generation(c)))
            self.assertIsInstance(v["declaration"]["generation"], str)  # Helm would print a float in exponent form
            self.assertEqual(v["declaration"]["backend_kind"], kind)
        l2.set_dyn_pool("dynamo")
        dv = self.values(self.dyn)
        self.assertEqual(dv["declaration"]["backend_kind"], "dynamo")
        self.assertEqual(dv["declaration"]["generation"], str(l2.get_generation(self.dyn)))

    def test_a_declaration_per_relay_replica_only_when_asked_for(self):
        # the proxies always mount the shared declaration; each relay replica gets its own copy only with
        # relay_copies (the pool-withdraw scenario's test device)
        self.assertNotIn("perReplica", self.values(self.pyl)["declaration"])
        self.assertTrue(self.values(self.pyl, relay_copies=True)["declaration"]["perReplica"])
        self.assertEqual(l2.declaration_names(self.pyl), ["pool-pylon-declaration"])
        self.assertEqual(l2.declaration_names(self.pyl, relays=True),
                         ["pool-pylon-declaration-relay-0", "pool-pylon-declaration-relay-1"])
        self.assertEqual(l2.declaration_names(self.dyn), ["pool-dyn-declaration"])

    def test_the_grpc_path_has_no_declaration_and_stamps_nothing(self):
        v = self.values(self.pyl, path="grpc")
        self.assertNotIn("declaration", v)
        self.assertIsNone(l2.get_generation(self.pyl))

    def test_declaration_text_is_compact_sorted_json_with_an_integer_generation(self):
        text = l2.declaration_text(self.pyl, 1764900000123)
        self.assertEqual(json.loads(text)["generation"], 1764900000123)
        self.assertNotIn(" ", text)
        self.assertEqual(list(json.loads(text)), sorted(json.loads(text)))

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_the_chart_renders_what_the_harness_writes_for_a_recreation(self):
        v = self.values(self.pyl, relay_copies=True)
        vf = Path(self.tmp.name) / "v.json"
        vf.write_text(json.dumps(v))
        r = subprocess.run(["helm", "template", "pool-pylon", str(STACK / "charts/l2-pool"), "-f", str(vf)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rendered = []
        for doc in r.stdout.split("\n---\n"):
            m = re.search(r"kind: ConfigMap\n.*?name: (pool-pylon-declaration[-a-z0-9]*)\n.*?pool\.json: (\".*\")", doc, re.S)
            if m:
                rendered.append(m.groups())
        self.assertEqual(sorted(n for n, _ in rendered),
                         sorted([*l2.declaration_names(self.pyl), *l2.declaration_names(self.pyl, relays=True)]))
        gen = int(v["declaration"]["generation"])
        for _, text in rendered:
            self.assertEqual(json.loads(json.loads(text)), json.loads(l2.declaration_text(self.pyl, gen)))
            self.assertNotIn("perReplica", json.loads(text))
        # one relay Deployment per relay replica, each mounting its own copy; the proxies mount the shared one
        self.assertEqual(len(re.findall(r"^\s+name: pool-pylon-declaration-relay-[01]$", r.stdout, re.M)), 4)  # 2 maps, 2 mounts
        self.assertEqual(len(re.findall(r"^kind: Deployment$", r.stdout, re.M)), 2)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_the_chart_refuses_a_generation_that_is_not_a_digit_string(self):
        base = ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
                "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2",
                "--set", "auth.mode=projected", "--set", "l2.discoverySeed=http://1.2.3.4:50071",
                "--set", "declaration.models[0].name=m"]
        ok = subprocess.run([*base, "--set-string", "declaration.generation=1764900000123"], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn('\\"generation\\":1764900000123', ok.stdout)  # an integer, not 1.7649e+12
        for bad in ("0", "-3", "abc", "1.7e12"):
            r = subprocess.run([*base, "--set-string", f"declaration.generation={bad}"], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertIn("decimal digits", r.stderr)

    # ---- patching the declaration
    def test_patch_declaration_removes_or_writes_the_key_per_replica(self):
        calls = []
        with mock.patch.object(l2, "kubectl", lambda ctx, *a, **k: calls.append((ctx, list(a)))):
            l2.patch_declaration(self.pyl, "remove", relays=True)
            l2.patch_declaration(self.pyl, "add", replicas=[1], generation=1764900000999, relays=True)
        self.assertEqual([c[1][4] for c in calls], ["pool-pylon-declaration-relay-0", "pool-pylon-declaration-relay-1",
                                                    "pool-pylon-declaration-relay-1"])
        for c in calls:
            self.assertEqual(c[1][5:7], ["--type", "merge"])
        self.assertEqual(json.loads(calls[0][1][-1]), {"data": {"pool.json": None}})  # null removes the key
        add = json.loads(calls[2][1][-1])["data"]["pool.json"]
        self.assertEqual(json.loads(add)["generation"], 1764900000999)
        self.assertEqual(add, l2.declaration_text(self.pyl, 1764900000999))

    # ---- the checks over samples
    S = [(10.0, {"a": 2, "b": 2}), (10.4, {"a": -1, "b": -1}), (10.8, {"a": -1, "b": -1}), (11.2, {"a": -1, "b": None}),
         (11.6, {"a": -1, "b": -1})]

    def test_sampling_gaps_counts_the_edges_too(self):
        self.assertAlmostEqual(l2.sampling_gaps(self.S, 10.4, 11.6), 0.4)
        self.assertAlmostEqual(l2.sampling_gaps(self.S, 10.4, 12.6), 1.0)  # the tail after the last sample
        self.assertEqual(l2.sampling_gaps([], 0, 5), float("inf"))

    def test_readmissions_finds_a_pool_that_comes_back_and_ignores_missed_reads(self):
        self.assertEqual(l2.readmissions(self.S, 10.4, 11.6), [])
        back = self.S + [(12.0, {"a": -1, "b": 1}), (12.4, {"a": 0, "b": -1})]
        got = l2.readmissions(back, 10.4, 13.0)
        self.assertEqual([t for t, _ in got], [1.6, 2.0])
        self.assertEqual(got[0][1], {"a": -1, "b": 1})  # a leased pool (0) is still in the view

    def test_unroutable_windows_bound_a_gap_between_good_samples(self):
        good = {"a": 2, "b": 2}
        samples = [(0.0, good), (0.5, good), (1.0, {"a": 2, "b": -1}), (1.5, {"a": 0, "b": 2}), (2.0, good), (2.5, good)]
        self.assertEqual(l2.unroutable_windows(samples, 0.0, 2.5), [(1.0, 1.5, 1.5)])
        self.assertEqual(l2.unroutable_windows(samples[:2] + samples[4:], 0.0, 2.5), [])
        self.assertEqual(l2.unroutable_windows(samples[:3], 0.0, 1.0)[0][:2], (1.0, 1.0))  # ends in a bad one

    def test_a_pool_that_stays_at_one_member_is_routable(self):
        samples = [(t / 10, {"a": 1, "b": 1}) for t in range(30)]
        self.assertEqual(l2.unroutable_windows(samples, 0.0, 3.0), [])

    # ---- readiness windows, redials, markers
    def test_status_windows_list_every_non_200_stretch_per_pod(self):
        samples = [(0.0, {"a": 200, "b": 200}), (0.5, {"a": 503, "b": 200}), (1.0, {"a": 503, "b": 200}),
                   (1.5, {"a": 200, "b": None}), (2.0, {"a": 200, "b": None})]
        self.assertEqual(l2.status_windows(samples, 0.0, 2.0), {"a": [(0.5, 1.5)], "b": [(1.5, 2.0)]})  # open at t1
        self.assertEqual(l2.status_windows(samples, 1.5, 2.0), {"b": [(0.0, 0.5)]})
        self.assertEqual(l2.status_windows([(0.0, {"a": 200})], 0.0, 1.0), {})

    def test_readiness_tracker_samples_in_the_background(self):
        flip = {"n": 0}

        def probe():
            flip["n"] += 1
            return 503 if flip["n"] > 2 else 200
        with l2.ReadinessTracker({"p": probe}, interval=0.01) as tr:
            deadline = time.monotonic() + 5
            while len(tr.samples) < 6 and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertGreaterEqual(len(tr.samples), 6)
        self.assertEqual(tr.samples[0][1], {"p": 200})
        self.assertEqual(tr.samples[5][1], {"p": 503})

    def test_redial_lines_find_a_pool_proxy_connecting_and_nothing_else(self):
        text = (
            "\x1b[2mt\x1b[0m reverse handshake authenticated inference_server_id=pool-pylon-0 routing_key=Some(\"l2-e2e\")\n"
            "t reverse tunnel v2 established; awaiting its control stream pool_id=pool-pylon/l2-e2e/pool-proxy replica_id=pool-pylon-1\n"
            "t reverse handshake authenticated inference_server_id=pool-dyn-0 routing_key=x\n"
            "t reverse tunnel v2 established; awaiting its control stream pool_id=pool-dyn/l2-e2e/pool-proxy replica_id=pool-dyn-0\n"
            "t pool announcement applied pool_id=pool-pylon/l2-e2e/pool-proxy replica_id=pool-pylon-0\n"
            "t reverse handshake authenticated inference_server_id=pool-pylon-10 routing_key=x\n")
        got = l2.redial_lines(text, "pool-pylon/l2-e2e/pool-proxy", ["pool-pylon-0", "pool-pylon-1"])
        self.assertEqual(len(got), 2)  # the two of this pool; not pool-dyn, not an announcement, not pool-pylon-10
        self.assertEqual(l2.redial_lines(text, "pool-x", ["pool-x-0"]), [])

    def test_proxy_withdrew_reads_the_log_of_the_proxy_container_of_the_pool_kind(self):
        calls = []

        def fake_kubectl(ctx, *a, **k):
            calls.append(list(a))
            return subprocess.CompletedProcess(a, 0, "\x1b[33m WARN\x1b[0m L2 pool declaration deleted; withdrawing the pool\n", "")
        with mock.patch.object(l2, "kubectl", fake_kubectl):
            self.assertTrue(l2.proxy_withdrew(self.pyl, "pool-pylon-0-0", 30))
            l2.set_dyn_pool("dynamo")
            self.assertTrue(l2.proxy_withdrew(self.dyn, "pool-dyn-0-0", 30))
        self.assertIn("pylon", calls[0])
        self.assertIn("frontend", calls[1])
        with mock.patch.object(l2, "kubectl", lambda *a, **k: subprocess.CompletedProcess(a, 0, "ordinary line\n", "")):
            self.assertFalse(l2.proxy_withdrew(self.pyl, "pool-pylon-0-0", 30))
        for line in ("a Stargate replica refuses this pool as withdrawn; closing the L2 tunnels",
                     "Stargate refuses this pool's announcement: the pool was withdrawn; withdrawing it"):
            with mock.patch.object(l2, "kubectl", lambda *a, line=line, **k: subprocess.CompletedProcess(a, 0, line, "")):
                self.assertTrue(l2.proxy_withdrew(self.pyl, "pool-pylon-0-0", 30), line)

    def test_pool_withdraw_takes_a_replica_count(self):
        seen = []
        with mock.patch.dict(l2.SCENARIOS, {"pool-withdraw": (lambda a: seen.append((a.pool, a.replicas)), "x")}):
            self.assertEqual(l2.main(["scenario", "pool-withdraw", "--pool", "pool-dyn", "--replicas", "2"]), 0)
            self.assertEqual(l2.main(["scenario", "pool-withdraw"]), 0)
        self.assertEqual(seen, [("pool-dyn", 2), (None, None)])

    # ---- the Stargate log and metrics
    LOG = (
        "\x1b[2m2026-12-05T02:23:20Z\x1b[0m \x1b[32m INFO\x1b[0m pool announcement applied pool_id=pool-pylon/l2-e2e/pool-proxy "
        "replica_id=pool-pylon-0 incarnation=7 revision=3 backend_kind=openai_http weight=None connected_stargates=3 "
        "declaration_generation=Some(1764900000123)\n"
        "2026-12-05T02:23:21Z  INFO pool announcement applied pool_id=pool-pylon/l2-e2e/pool-proxy replica_id=pool-pylon-1 "
        "declaration_generation=None\n"
        "2026-12-05T02:23:22Z  INFO pool declaration withdrawn; holding its tombstone pool_id=pool-pylon/l2-e2e/pool-proxy "
        "replica_id=pool-pylon-1 from_member=true declaration_generation=Some(1764900000123)\n"
        "2026-12-05T02:23:23Z  INFO something else entirely\n")

    def test_parse_pool_log_reads_announcements_and_withdrawals(self):
        ev = l2.parse_pool_log(self.LOG)
        self.assertEqual([e["event"] for e in ev], ["announced", "announced", "withdrawn"])
        self.assertEqual(ev[0], {"event": "announced", "pool_id": "pool-pylon/l2-e2e/pool-proxy",
                                 "replica_id": "pool-pylon-0", "generation": 1764900000123, "weight": None})
        self.assertIsNone(ev[1]["generation"])
        self.assertEqual(l2.announced_replicas(ev, "pool-pylon/l2-e2e/pool-proxy", 1764900000123), {"pool-pylon-0"})
        self.assertEqual(l2.announced_replicas(ev, "pool-pylon/l2-e2e/pool-proxy", 1), set())

    def test_parse_pool_log_reads_the_announced_weight(self):
        line = ("2026-12-07T18:43:27Z  INFO reverse_tunnel_connection: pool announcement applied "
                "pool_id=pool-pylon/l2-e2e/pylon-pool-pylon replica_id=pylon-pool-pylon-x revision=1 weight=Some(50) "
                "declaration_generation=Some(1796668552345) addr=0.0.0.0:50072")
        none = line.replace("weight=Some(50)", "weight=None")
        ev = l2.parse_pool_log(line + "\n" + none)
        self.assertEqual([e["weight"] for e in ev], [50, None])
        ids = {"pylon-pool-pylon-x"}
        self.assertEqual(l2.pool_log_weight(ev, "pool-pylon/l2-e2e/pylon-pool-pylon", ids, 50), ids)
        self.assertEqual(l2.pool_log_weight(ev, "pool-pylon/l2-e2e/pylon-pool-pylon", set(), 50), set())

    def test_fence_metrics_reads_the_tombstone_gauge_and_refusals_by_reason(self):
        body = ("stargate_pool_withdraw_tombstones 1\n"
                'stargate_pool_withdraw_refusals_total{reason="generation"} 4\n'
                'stargate_pool_withdraw_refusals_total{reason="incarnation"} 0\n'
                'stargate_pool_members{pool_id="x"} 2\n')
        self.assertEqual(l2.fence_metrics(body), {"tombstones": 1, "refused:generation": 4, "refused:incarnation": 0})


class PruneTest(unittest.TestCase):
    def test_prunes_only_records_with_the_harness_marker(self):
        cmd = "exec /bin/sh -c set -eux; cargo build"
        du = ("ID: aaa\nDescription: cached mount /usr/src/stargate/target from exec cargo build --release\n\n"
              f"ID: ccc\nDescription: cached mount /usr/local/cargo/registry from {cmd} with id \"l2e2e-registry\"\n\n"
              f"ID: bbb\nDescription: cached mount /b/d0/target from {cmd} {l2.BUILD_MARK}\n")
        calls = []

        def fake_run(cmd, **k):
            calls.append(list(map(str, cmd)))
            return subprocess.CompletedProcess(cmd, 0, du if cmd[2] == "du" else "", "")
        with mock.patch.object(l2, "run", fake_run):
            l2.prune_build_cache()
        prunes = [c for c in calls if c[2] == "prune"]
        self.assertEqual(len(prunes), 1)
        self.assertIn("id=bbb", prunes[0])


class ModeSwitchTest(unittest.TestCase):
    def deployment(self):
        return {"spec": {"template": {"spec": {
            "volumes": [{"name": "tls"}, {"name": "issuer-registry"}],
            "containers": [{"name": "side"}, {"name": "chart",
                           "env": [{"name": "A"}, {"name": "STARGATE_ISSUER_REGISTRY_PATH"}],
                           "volumeMounts": [{"name": "issuer-registry"}, {"name": "tls"}]}]}}}}

    def test_removal_ops_target_only_the_registry_entries_of_the_chart_container(self):
        ops = l2.registry_removal_ops(self.deployment(), "chart")
        self.assertEqual(sorted(o["path"] for o in ops), sorted([
            "/spec/template/spec/containers/1/env/1",
            "/spec/template/spec/containers/1/volumeMounts/0",
            "/spec/template/spec/volumes/1"]))

    def test_no_ops_for_a_legacy_deployment(self):
        d = self.deployment()
        d["spec"]["template"]["spec"]["volumes"] = [{"name": "tls"}]
        d["spec"]["template"]["spec"]["containers"][1] = {"name": "chart", "env": [{"name": "A"}]}
        self.assertEqual(l2.registry_removal_ops(d, "chart"), [])

    def test_down_forgets_the_auth_mode_and_recorded_images(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(l2, "STATE_DIR", Path(tmp) / "s"):
            l2.ensure_state_dir()
            l2.set_auth_mode("projected")
            l2.images_file().write_text("{}")
            with mock.patch.object(l2, "require_tools", lambda *a: None), \
                    mock.patch.object(l2, "existing_clusters", lambda: set()), \
                    mock.patch.object(l2, "docker_exists", lambda kind, name: False):
                l2.cmd_down(mock.Mock(purge=False))
            self.assertEqual(l2.get_auth_mode(), "legacy")
            self.assertFalse(l2.images_file().exists())


class StateDirTest(unittest.TestCase):
    def test_marker_is_not_written_into_a_non_empty_foreign_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "precious.txt").write_text("mine")
            with mock.patch.object(l2, "STATE_DIR", Path(tmp)):
                with self.assertRaises(l2.L2Error):
                    l2.ensure_state_dir()
                self.assertFalse((Path(tmp) / l2.STATE_MARKER).exists())
                with self.assertRaises(l2.L2Error):
                    l2.purge_state()
            self.assertTrue((Path(tmp) / "precious.txt").exists())

    def test_marker_goes_into_an_empty_existing_dir(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(l2, "STATE_DIR", Path(tmp)):
            l2.ensure_state_dir()
            self.assertTrue((Path(tmp) / l2.STATE_MARKER).exists())

    def test_purge_refuses_a_custom_dir_without_the_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(l2, "STATE_DIR", Path(tmp)):
                with self.assertRaises(l2.L2Error):
                    l2.purge_state()
                self.assertTrue(Path(tmp).exists())

    def test_purge_removes_a_marked_dir(self):
        tmp = tempfile.mkdtemp()
        with mock.patch.object(l2, "STATE_DIR", Path(tmp) / "state"):
            l2.ensure_state_dir()
            self.assertTrue((Path(tmp) / "state" / l2.STATE_MARKER).exists())
            l2.purge_state()
            self.assertFalse((Path(tmp) / "state").exists())
        shutil.rmtree(tmp, ignore_errors=True)

    def test_down_purge_with_unmarked_custom_dir_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(l2, "STATE_DIR", Path(tmp)), \
                mock.patch.object(l2, "require_tools", lambda *a: None), \
                mock.patch.object(l2, "run") as run:
            with self.assertRaises(l2.L2Error):
                l2.cmd_down(mock.Mock(purge=True))
            run.assert_not_called()

    def test_values_files_are_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(l2, "STATE_DIR", Path(tmp) / "s"):
            path = l2.write_values("x", {"workerToken": "t"})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(path.parent).st_mode), 0o700)


class WatcherTest(unittest.TestCase):
    def test_every_replica_reached_requires_all_replicas(self):
        w = l2.FleetWatcher()
        w._fwds = {"a": None, "b": None, "c": None}
        w.samples = [(1.0, {"a": 3, "b": 3, "c": 3}), (2.0, {"a": 2, "b": 3, "c": 3}),
                     (3.0, {"a": 2, "b": 2, "c": 3})]
        self.assertFalse(w.every_replica_reached(2, 0))
        w.samples.append((4.0, {"a": 2, "b": 2, "c": 2}))
        self.assertTrue(w.every_replica_reached(2, 0))
        self.assertFalse(w.every_replica_reached(2, 4.5))
        self.assertEqual(w.first(w.all_equal(2), 0), 4.0)


@unittest.skipUnless(shutil.which("helm"), "helm not installed")
class OperatorModeTest(unittest.TestCase):
    """Operator mode (`up --operators`): identities, owner resources, operator values and helpers
    (D-TST-01, D-DEP-03, D-DEP-08, D-DEP-09)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()
        l2.set_auth_mode("projected")
        l2.set_dyn_pool("dynamo")
        l2.set_operators_mode(True)
        self.dyn, self.pylon = l2.BY_NAME["pool-dyn"], l2.BY_NAME["pool-pylon"]
        self.imgs = {"pylon": "reg:5000/pylon@sha256:" + "a" * 64, "mock-dynamo": "reg:5000/mock-dynamo@sha256:" + "b" * 64,
                     "dynamo": "reg:5000/dynamo@sha256:" + "c" * 64, "pylon-operator": "reg:5000/pylon-operator:d1",
                     "dynamo-operator": "reg:5000/dynamo-operator:d2"}

    def test_mode_is_recorded_and_forgotten(self):
        self.assertTrue(l2.operators_mode())
        l2.set_operators_mode(False)
        self.assertFalse(l2.operators_mode())

    def test_identities_are_the_operators_choice(self):
        # InferenceEndpoint pylon-<name>, DynamoGraphDeployment <name>-l2; the owner is named after the cluster
        self.assertEqual(l2.operator_service_account(self.pylon), "pylon-pool-pylon")
        self.assertEqual(l2.operator_service_account(self.dyn), "pool-dyn-l2")
        self.assertEqual(l2.pool_identity(self.pylon), "pool-pylon/l2-e2e/pylon-pool-pylon")
        self.assertEqual(l2.pool_identity(self.dyn), "pool-dyn/l2-e2e/pool-dyn-l2")
        self.assertEqual(l2.owner_kind(self.pylon), "inferenceendpoint")
        self.assertEqual(l2.owner_kind(self.dyn), "dynamographdeployment")
        self.assertEqual(l2.declaration_configmap(self.pylon), "pylon-pool-pylon-l2")
        self.assertEqual(l2.declaration_configmap(self.dyn), "pool-dyn-l2")

    def test_registry_binds_the_operator_identities_and_one_routing_key(self):
        jwks = {"keys": []}
        entries = [{"cluster_id": c.name, "region": c.region, "issuer": c.issuer, "jwks": jwks,
                    "service_account": l2.operator_service_account(c)} for c in l2.POOL_CLUSTERS]
        doc = l2.build_issuer_registry(entries)
        by = {c["cluster_id"]: c for c in doc["clusters"]}
        self.assertEqual(by["pool-pylon"]["namespaces"][0]["identities"][0]["service_account"], "pylon-pool-pylon")
        self.assertEqual(by["pool-dyn"]["namespaces"][0]["identities"][0]["service_account"], "pool-dyn-l2")
        for c in by.values():
            ns = c["namespaces"][0]
            self.assertEqual((ns["name"], ns["routing_keys"]), ("l2-e2e", ["l2-e2e"]))
        # without a service account in the entry the chart's identity is kept
        plain = l2.build_issuer_registry([{"cluster_id": "x", "region": "a", "issuer": "i", "jwks": jwks}])
        self.assertEqual(plain["clusters"][0]["namespaces"][0]["identities"][0]["service_account"], l2.POOL_SERVICE_ACCOUNT)

    def test_pod_selectors_and_replica_ids(self):
        self.assertEqual(l2.pool_pod_selector(self.pylon), "app.kubernetes.io/name=pylon,pylon.nvidia.com/endpoint=pool-pylon")
        self.assertIn("nvidia.com/dynamo-component-type=frontend", l2.pool_pod_selector(self.dyn))
        pod = {"metadata": {"name": "pylon-pool-pylon-abc", "uid": "u-1"}}
        # with the relay's feed (D-PXY-15) both proxies' replica ID is the Pod UID: the roster keys on it
        self.assertEqual(l2.server_id(self.pylon, pod), "u-1")
        self.assertEqual(l2.server_id(self.dyn, pod), "u-1")
        l2.set_operators_mode(False)
        self.assertEqual(l2.pool_pods(self.pylon), ["pool-pylon-0-0", "pool-pylon-1-0"])
        self.assertEqual(l2.pool_pod_selector(self.pylon), "app.kubernetes.io/instance=pool-pylon,l2-e2e/role=proxy")

    def test_inference_endpoint_carries_only_what_the_owner_sets(self):
        ie = l2.inference_endpoint(self.pylon, {"weight": 50})
        self.assertEqual((ie["apiVersion"], ie["kind"]), ("pylon.nvidia.com/v1alpha1", "InferenceEndpoint"))
        self.assertEqual(ie["spec"]["l2"], {"weight": 50})
        self.assertEqual(ie["spec"]["service"], {"name": l2.BACKEND_NAME, "port": l2.BACKEND_PORT})
        text = json.dumps(ie)
        for operator_owned in ("routing", "generation", "token", "seed", "serviceAccount"):
            self.assertNotIn(operator_owned, text)
        self.assertNotIn("l2", l2.inference_endpoint(self.pylon)["spec"])

    def test_dynamo_graph_is_a_frontend_and_a_mocker_with_spec_l2(self):
        dgd = l2.dynamo_graph(self.dyn, self.imgs, l2={})
        self.assertEqual((dgd["apiVersion"], dgd["kind"]), ("nvidia.com/v1beta1", "DynamoGraphDeployment"))
        self.assertEqual(dgd["spec"]["l2"], {})
        comps = {c["name"]: c for c in dgd["spec"]["components"]}
        self.assertEqual({c["type"] for c in comps.values()}, {"frontend", "decode"})
        for c in comps.values():
            self.assertTrue(c["runtimeVersionOverride"])  # the image tag is a digest-derived name, not a version
            self.assertEqual(c["podTemplate"]["spec"]["containers"][0]["image"], self.imgs["dynamo"])
        text = json.dumps(comps["Frontend"])
        # the operator owns the frontend's L2 environment, arguments and service account
        for owned in ("DYN_L2_", "--l2-", "serviceAccount"):
            self.assertNotIn(owned, text)
        self.assertNotIn("l2", l2.dynamo_graph(self.dyn, self.imgs)["spec"])

    def test_pylon_operator_values_use_the_platform_settings(self):
        with mock.patch.object(l2, "node_ip", lambda c: "172.18.0.7"):
            v = l2.pylon_operator_values(self.pylon, self.imgs)
            fixed = l2.pylon_operator_values(self.pylon, self.imgs, seeds=["172.18.0.4:50072=a.router"], replicas=3)
        self.assertEqual(v["clusterId"], "pool-pylon")
        self.assertEqual(v["transport"]["replicas"], 2)
        self.assertEqual(v["watchNamespaces"], ["l2-e2e"])
        self.assertEqual(v["image"], {"repository": "reg:5000/pylon-operator", "tag": "d1", "pullPolicy": "IfNotPresent"})
        self.assertEqual(v["pylon"]["image"]["tag"], "sha256:" + "a" * 64)  # a digest tag, as the chart expects
        self.assertEqual(v["l2"]["discoverySeed"], "http://172.18.0.7:50071")
        self.assertEqual((v["l2"]["caConfigMap"], v["l2"]["inputTPSCapacity"]), ("l2-ca", 1000))
        self.assertNotIn("seeds", v["l2"])
        # D-PXY-15: the relay verifies the feed against the harness's feed CA; production checks off (http seed)
        self.assertEqual((v["l2"]["feedCAConfigMap"], v["l2"]["productionConfigCheck"]), ("l2-feed-ca", False))
        self.assertNotIn("feedTLSInsecure", v["l2"])
        self.assertEqual(fixed["l2"]["seeds"], ["172.18.0.4:50072=a.router"])
        self.assertNotIn("discoverySeed", fixed["l2"])
        self.assertEqual(fixed["transport"]["replicas"], 3)

    def test_dynamo_operator_values(self):
        with mock.patch.object(l2, "node_ip", lambda c: "172.18.0.4"):
            v = l2.dynamo_operator_values(self.dyn, self.imgs)
        self.assertEqual(v["l2"]["clusterID"], "pool-dyn")
        self.assertEqual(v["l2"]["discoverySeed"], "http://172.18.0.4:50071")
        self.assertEqual(v["discoveryBackend"], "kubernetes")
        self.assertEqual(v["controllerManager"]["manager"]["image"]["tag"], "d2")
        self.assertIs(v["l2"]["productionConfigCheck"], False)   # the harness's seed is plaintext http
        self.assertNotIn("insecure", v["l2"].get("feed", {}))     # the feed is verified: the CA comes by --set-file

    def test_split_ref_reads_tags_and_digests(self):
        self.assertEqual(l2.split_ref("reg:5000/x@sha256:abc"), ("reg:5000/x", "sha256:abc"))
        self.assertEqual(l2.split_ref("reg:5000/x:d1"), ("reg:5000/x", "d1"))

    def test_pods_unchanged_ignores_terminating_pods_only_for_the_after_side(self):
        a = {"p1": {"uid": "1", "restarts": 0, "deleting": False}}
        self.assertTrue(l2.pods_unchanged(a, {"p1": {"uid": "1", "restarts": 0, "deleting": False}}))
        self.assertFalse(l2.pods_unchanged(a, {"p1": {"uid": "1", "restarts": 1, "deleting": False}}))
        self.assertFalse(l2.pods_unchanged(a, {"p1": {"uid": "2", "restarts": 0, "deleting": False}}))
        self.assertFalse(l2.pods_unchanged(a, {"p1": {"uid": "1", "restarts": 0, "deleting": True}}))

    def test_pod_track_finds_the_first_pod_going(self):
        t = l2.PodTrack(self.pylon)
        t.samples = [(1.0, {"a": {"deleting": False}, "b": {"deleting": False}}),
                     (2.0, {"a": {"deleting": False}, "b": {"deleting": False}}),
                     (3.0, {"a": {"deleting": True}, "b": {"deleting": False}}),
                     (4.0, {})]
        self.assertEqual(t.first_pod_going(0.0), 3.0)   # a gets its deletionTimestamp
        self.assertEqual(t.first_pod_going(3.5), 4.0)   # a and b vanished
        self.assertEqual(t.first_empty(0.0), 4.0)
        t.samples = t.samples[:2]
        self.assertIsNone(t.first_pod_going(0.0))       # nothing was ever going

    def test_owner_events_parse_wall_clock_and_sort(self):
        out = json.dumps({"items": [
            {"reason": "PoolWithdrawn", "type": "Normal", "message": "m2", "lastTimestamp": "2026-12-07T19:00:10Z",
             "metadata": {"creationTimestamp": "2026-12-07T19:00:10Z"}},
            {"reason": "PoolWithdrawing", "type": "Normal", "message": "m1", "eventTime": "2026-12-07T19:00:01.123456Z",
             "metadata": {"creationTimestamp": "2026-12-07T19:00:01Z"}}]})
        with mock.patch.object(l2, "kubectl", lambda *a, **k: mock.Mock(stdout=out, returncode=0)):
            ev = l2.owner_events(self.pylon)
        self.assertEqual([e["reason"] for e in ev], ["PoolWithdrawing", "PoolWithdrawn"])
        self.assertAlmostEqual(ev[1]["time"] - ev[0]["time"], 9.0, delta=0.01)

    def test_flicker_events_pick_warnings_of_a_returning_pool_in_the_window(self):
        ev = [{"type": "Warning", "reason": "NotRoutable", "time": 100.0, "message": ""},      # during the withdrawal
              {"type": "Warning", "reason": "Pending", "time": 111.0, "message": ""},         # flicker
              {"type": "Normal", "reason": "Pending", "time": 111.0, "message": ""},          # not a Warning
              {"type": "Warning", "reason": "DeclarationNotApplied", "time": 112.0, "message": ""},  # another failure
              {"type": "Warning", "reason": "ProxyNotRunning", "time": 130.0, "message": ""}]  # after
        got = l2.flicker_events(ev, 110.0, 115.0)
        self.assertEqual([e["reason"] for e in got], ["Pending"])
        self.assertEqual(set(l2.FLICKER_REASONS), {"NotMember", "Pending", "NoReplicas", "ProxyNotRunning", "NotRoutable"})

    def test_pylon_operator_image_uses_bazel_and_falls_back_to_the_dockerfile(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(map(str, cmd)))
            return mock.Mock(returncode=1 if cmd[0] == "bazel" else 0, stdout="", stderr="boom\nanalysis failed")
        with mock.patch.object(l2, "run", fake_run), mock.patch.object(l2.shutil, "which", lambda n: "/usr/bin/bazel"):
            self.assertEqual(l2.build_pylon_operator_image(), "l2e2e-pylon-operator:local")  # Bazel failed: Dockerfile
        self.assertEqual(calls[0][:2], ["bazel", "run"])
        self.assertEqual(calls[1][:2], ["docker", "build"])
        calls.clear()

        def ok_run(cmd, **kw):
            calls.append(list(map(str, cmd)))
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(l2, "run", ok_run), mock.patch.object(l2.shutil, "which", lambda n: "/usr/bin/bazel"):
            self.assertEqual(l2.build_pylon_operator_image(), l2.PYLON_OPERATOR_BAZEL_IMAGE)
        self.assertEqual(len(calls), 1)
        calls.clear()
        with mock.patch.dict(os.environ, {"L2_PYLON_OPERATOR_BUILD": "docker"}), mock.patch.object(l2, "run", ok_run):
            self.assertEqual(l2.build_pylon_operator_image(), "l2e2e-pylon-operator:local")
        self.assertEqual(calls[0][:2], ["docker", "build"])

    def test_up_operators_refuses_the_chart_paths(self):
        for kw in ({"auth": "legacy"}, {"pool_path": "grpc"}, {"dyn_pool": "pylon"}):
            args = mock.Mock(auth=None, pool_path=None, dyn_pool=None, skip_images=True, prune_build_cache=False,
                             no_deploy=True, operators=True)
            for k, v in kw.items():
                setattr(args, k, v)
            with mock.patch.object(l2, "require_tools", lambda *a: None), \
                    mock.patch.object(l2, "OPENSSL", "/bin/sh"):
                with self.assertRaises(l2.L2Error) as cm:
                    l2.cmd_up(args)
            self.assertIn("--operators", str(cm.exception))

    def test_operator_images_are_required_only_in_operator_mode(self):
        self.assertTrue(set(l2.OPERATOR_REPOS) <= set(l2.required_images()))
        l2.set_operators_mode(False)
        self.assertFalse(set(l2.OPERATOR_REPOS) & set(l2.required_images()))

    def test_backend_service_is_the_endpoints_target(self):
        items = l2.backend_manifests(self.imgs, "other")
        self.assertEqual({i["kind"] for i in items}, {"Deployment", "Service"})
        self.assertEqual({i["metadata"]["namespace"] for i in items}, {"other"})
        svc = next(i for i in items if i["kind"] == "Service")
        self.assertEqual(svc["metadata"]["name"], l2.BACKEND_NAME)
        self.assertEqual(svc["spec"]["ports"][0]["port"], l2.BACKEND_PORT)


class PoolChartTest(unittest.TestCase):
    def render(self, count):
        return subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-x",
             "--set", "modelName=m", "--set", "workerToken=t", f"--set=backendCount={count}",
             "--set", "images.mockDynamo=a", "--set", "images.pylon=b",
             "--set", "stargate.seedAddress=http://192.0.2.1:50071"],
            capture_output=True, text=True, check=True).stdout

    def test_backends_share_cluster_id_and_have_distinct_server_ids(self):
        out = self.render(2)
        self.assertEqual(out.count("--cluster-id=pool-x"), 2)
        self.assertIn("--inference-server-id=pool-x-0", out)
        self.assertIn("--inference-server-id=pool-x-1", out)
        self.assertNotIn("pool-x-2", out)

    def test_backends_are_statefulsets_so_a_replacement_waits_for_the_old_pod(self):
        out = self.render(1)
        self.assertIn("kind: StatefulSet", out)
        self.assertNotIn("kind: Deployment", out)


class DrainHarnessTest(unittest.TestCase):
    """D-SG-23 (SRD MDL-07, DSC-11, RES-12, UC-3): the drain entry builders, the readers of
    /debug/state and metrics, and the analysis the drain scenarios run on their samples."""

    PYL, DYN = "pool-pylon/l2-e2e/pool-proxy", "pool-dyn/l2-e2e/pool-proxy"

    def test_times_are_rfc3339_utc_with_milliseconds_and_round_trip(self):
        self.assertEqual(l2.rfc3339_utc(0), "1970-01-01T00:00:00.000Z")
        self.assertEqual(l2.rfc3339_utc(1796810400.25), "2026-12-09T10:00:00.250Z")
        for t in (0.0, 1796810400.25, 1796810400.999):
            self.assertAlmostEqual(l2.parse_rfc3339(l2.rfc3339_utc(t)), t, places=3)
        self.assertEqual(l2.parse_rfc3339("2026-12-09T10:00:00Z"), 1796810400.0)
        self.assertEqual(l2.parse_rfc3339("2026-12-09T12:00:00+02:00"), 1796810400.0)
        self.assertEqual(l2.parse_rfc3339("2026-12-09T08:30:00-01:30"), 1796810400.0)
        for bad in ("", "2026-12-09", "2026-12-09T10:00:00", "soon"):
            with self.assertRaises(ValueError):
                l2.parse_rfc3339(bad)

    def test_entry_yaml_has_the_documented_fields(self):
        text = l2.drain_entry_yaml("driver upgrade, INC-1", {"pools": [self.PYL], "regions": ["b", "c"]},
                                   deadline=1796810400.0, ends_at="2026-12-09T18:00:00Z")
        self.assertEqual(text, 'reason: "driver upgrade, INC-1"\nselect:\n'
                               f'  pools: ["{self.PYL}"]\n  regions: ["b", "c"]\n'
                               'deadline: "2026-12-09T10:00:00.000Z"\nendsAt: "2026-12-09T18:00:00Z"\n')
        bare = l2.drain_entry_yaml("r", {"clusters": ["c"]})
        self.assertNotIn("deadline", bare)
        self.assertNotIn("endsAt", bare)

    def test_entry_yaml_parses_as_yaml_when_pyyaml_is_there(self):
        yaml = None
        try:
            import yaml  # noqa: F811
        except ImportError:
            self.skipTest("PyYAML is not installed")
        text = l2.drain_entry_yaml('quote " and \\ and: colon', {"models": ["a/b"], "routingKeys": [""]},
                                   deadline=100.5, ends_at=200.0, extra={"unknown": ["x"]})
        doc = yaml.safe_load(text)
        self.assertEqual(doc["reason"], 'quote " and \\ and: colon')
        self.assertEqual(doc["select"], {"models": ["a/b"], "routingKeys": [""]})
        self.assertEqual(doc["deadline"], "1970-01-01T00:01:40.500Z")
        self.assertEqual(doc["endsAt"], "1970-01-01T00:03:20.000Z")
        self.assertEqual(doc["unknown"], ["x"])
        self.assertEqual(yaml.safe_load(l2.drain_entry_yaml("r", {}))["select"], {})
        self.assertNotIn("reason", yaml.safe_load(l2.drain_entry_yaml(None, {"pools": ["p"]})))

    def test_malformed_times_and_unknown_fields_can_be_written_for_the_invalid_cases(self):
        text = l2.drain_entry_yaml("r", {"pools": ["p"]}, deadline="tomorrow", extra={"deadlin": "x"})
        self.assertIn('deadline: "tomorrow"', text)
        self.assertIn('deadlin: "x"', text)

    def test_keys_manifests_and_patches(self):
        self.assertEqual(l2.drain_key("e2e-a"), "e2e-a.yaml")
        self.assertEqual(l2.drain_key("e2e-a.yaml"), "e2e-a.yaml")
        m = l2.drain_configmap_manifest("breakglass", {"e2e-a.yaml": "x: 1\n"})
        self.assertEqual((m["kind"], m["metadata"]["name"], m["metadata"]["namespace"]),
                         ("ConfigMap", "l2-drains-breakglass", l2.NAMESPACE))
        self.assertEqual(m["data"], {"e2e-a.yaml": "x: 1\n"})
        self.assertEqual(l2.drain_configmap_manifest("managed")["metadata"]["name"], "l2-drains")
        self.assertNotIn("data", l2.drain_configmap_manifest("managed"))
        self.assertEqual(l2.drain_merge_patch({"e2e-a.yaml": None, "e2e-b.yaml": "t"}),
                         {"data": {"e2e-a.yaml": None, "e2e-b.yaml": "t"}})

    def test_the_configmap_names_are_the_charts_defaults(self):
        values = (l2.REPO_ROOT / "deploy/helm/llm-request-router/llm-request-router/values.yaml").read_text()
        for name in l2.DRAIN_CONFIGMAPS.values():
            self.assertIn(name, values)

    def test_patch_creates_the_configmap_when_it_is_missing_and_never_otherwise(self):
        a = l2.BY_NAME["l2-a"]
        calls = []

        def kubectl(ctx, *args, **kw):
            calls.append(args)
            return subprocess.CompletedProcess(args, 1, "", 'Error from server (NotFound): configmaps "l2-drains" not found')
        with mock.patch.object(l2, "kubectl", kubectl), mock.patch.object(l2, "apply_json") as apply_json:
            l2.drain_set(a, "managed", "e2e-x", "reason: r\n")
            created = apply_json.call_args[0][1]
        self.assertEqual(created["data"], {"e2e-x.yaml": "reason: r\n"})
        self.assertEqual(calls[0][:5], ("-n", l2.NAMESPACE, "patch", "configmap", "l2-drains"))
        self.assertEqual(json.loads(calls[0][calls[0].index("-p") + 1]), {"data": {"e2e-x.yaml": "reason: r\n"}})
        with mock.patch.object(l2, "kubectl", lambda *a_, **k: subprocess.CompletedProcess(a_, 0, "", "")), \
                mock.patch.object(l2, "apply_json") as apply_json:
            l2.drain_remove(a, "managed", "e2e-x")
        apply_json.assert_not_called()
        with mock.patch.object(l2, "kubectl", lambda *a_, **k: subprocess.CompletedProcess(a_, 1, "", "Forbidden")), \
                mock.patch.object(l2, "apply_json"):
            with self.assertRaises(l2.L2Error):
                l2.drain_set(a, "managed", "e2e-x", "t")

    def test_clear_removes_only_the_harness_keys(self):
        a = l2.BY_NAME["l2-a"]
        data = {"managed": {"e2e-a.yaml": "x", "argo.yaml": "y"}, "breakglass": {"e2e-nosuffix": "z"}}
        patches = []
        with mock.patch.object(l2, "drain_get", lambda c, source: data[source]), \
                mock.patch.object(l2, "drain_patch", lambda c, source, ch: patches.append((source, ch))):
            removed = l2.drain_clear(a)
        self.assertEqual(removed, ["e2e-a.yaml", "e2e-nosuffix"])
        self.assertEqual(patches, [("managed", {"e2e-a.yaml": None}), ("breakglass", {"e2e-nosuffix": None})])

    STATE = {"drains": {"enabled": True, "synced": True, "models_without_capacity": [],
                        "entries": [{"name": "e2e-a", "source": "managed", "state": "in_force", "reason": "r"},
                                    {"name": "e2e-bad", "source": "managed", "state": "invalid", "error": "unknown field"}],
                        "pools": [{"pool_id": PYL, "draining": True, "deadline": "2026-12-09T10:00:00Z", "names": ["e2e-a"],
                                   "members": 2, "in_flight": 0, "complete": True},
                                  {"pool_id": DYN, "draining": False, "deadline": None, "names": [], "members": 1,
                                   "in_flight": 0, "complete": False}]}}

    def test_state_readers(self):
        st = self.STATE
        self.assertEqual(l2.draining_pools(st), {self.PYL})
        self.assertTrue(l2.pool_is_draining(st, self.PYL))
        self.assertFalse(l2.pool_is_draining(st, self.DYN))
        self.assertFalse(l2.pool_is_draining(st, "not/a/pool"))
        self.assertIsNone(l2.drain_pool(st, "not/a/pool"))
        self.assertEqual(l2.drain_entry(st, "e2e-a")["state"], "in_force")
        self.assertIsNone(l2.drain_entry(st, "bad"))                      # exact names only ...
        self.assertEqual(l2.drain_entry(st, "bad", partial=True)["name"], "e2e-bad")   # ... unless asked (a key without the suffix)
        self.assertIsNone(l2.drain_entry(st, "e2e-missing"))
        self.assertEqual(l2.draining_pools({}), set())
        self.assertEqual(l2.drains_of(None), {})

    def test_the_complete_flag_follows_its_rule(self):
        deadline = "2026-12-09T10:00:00Z"
        t = l2.parse_rfc3339(deadline)

        def row(**kw):
            return {"draining": True, "deadline": deadline, "in_flight": 3, "complete": False, **kw}
        check = l2.drain_complete_consistent
        self.assertTrue(check(row(), t - 30))                              # running requests, before the deadline
        self.assertFalse(check(row(complete=True), t - 30))                # complete with work in flight
        self.assertTrue(check(row(in_flight=0, complete=True), t - 30))    # nothing in flight
        self.assertFalse(check(row(in_flight=0), t - 30))                  # nothing in flight but not complete
        self.assertTrue(check(row(complete=True), t + 5))                  # the deadline passed
        self.assertFalse(check(row(), t + 5))
        self.assertTrue(check(row(in_flight=None), t - 30))                # unknown count: only the deadline counts
        self.assertTrue(check(row(in_flight=None, complete=True), t - 30))
        self.assertTrue(check(row(complete=True), t - 0.5))                # inside the 1 s clock margin either way
        self.assertTrue(check(row(), t - 0.5))
        self.assertTrue(check({"draining": False, "complete": False}, t))
        self.assertTrue(check(None, t))

    BODY = (
        "# HELP stargate_l2_drain_entries x\n"
        'stargate_l2_drain_entries{source="managed",state="in_force"} 1\n'
        'stargate_l2_drain_entries{source="managed",state="invalid"} 3\n'
        'stargate_l2_drain_entries{source="breakglass",state="expired"} 1\n'
        "stargate_l2_pools_draining 2\n"
        "stargate_l2_drain_synced 1\n"
        'stargate_l2_drain_watch_errors_total{source="managed"} 0\n'
        'stargate_pool_members{pool_id="a/b/c"} 2\n')

    def test_metric_readers(self):
        self.assertEqual(l2.drain_entry_gauges(self.BODY),
                         {("managed", "in_force"): 1, ("managed", "invalid"): 3, ("breakglass", "expired"): 1})
        self.assertEqual(l2.metric_value(self.BODY, "l2_pools_draining"), 2)
        self.assertEqual(l2.metric_value(self.BODY, "l2_drain_entries", source="managed"), 4)
        self.assertEqual(l2.metric_value(self.BODY, "l2_drain_entries", source="managed", state="invalid"), 3)
        self.assertEqual(l2.metric_value(self.BODY, "l2_models_without_capacity"), 0)    # never set: no series
        self.assertEqual(l2.metric_value(self.BODY, "l2_drain_synced"), 1)
        self.assertEqual(l2.drain_entry_gauges("llm_request_router_l2_drain_entries{source=\"managed\",state=\"in_force\"} 2\n"),
                         {("managed", "in_force"): 2})
        self.assertEqual(l2.metric_value(self.BODY, "pool_members", pool_id="a/b/c"), 2)

    def result(self, t, pool, ok=True):
        return (t, ok, 200 if ok else 503, "srv", None, pool)

    def test_landing_lag_is_measured_from_the_apply_and_ignores_what_came_before_or_after(self):
        rows = [self.result(1, self.PYL), self.result(10.5, self.PYL), self.result(12, self.DYN),
                self.result(11.2, self.PYL), self.result(40, self.PYL)]
        self.assertAlmostEqual(l2.last_landing_lag(rows, self.PYL, 10.0, until=30), 1.2)
        self.assertAlmostEqual(l2.last_landing_lag(rows, self.PYL, 10.0), 30.0)
        self.assertIsNone(l2.last_landing_lag(rows, self.PYL, 41.0))
        self.assertEqual(len(l2.landings(rows, self.PYL, 10.0, 11.2)), 1)
        self.assertEqual(len(l2.landings([self.result(5, self.PYL, ok=False)], self.PYL)), 1)   # a refused request still shows where it went

    def test_late_landings_use_each_replicas_own_time_and_a_replica_that_never_showed_it_counts_from_zero(self):
        a_rows = [self.result(5.5, self.PYL), self.result(6.5, self.PYL)]
        b_rows = [self.result(5.5, self.PYL)]
        late = l2.landings_late([a_rows, b_rows], self.PYL, {"l2-a/x": 5.0, "l2-b/y": None}, ["l2-a/x", "l2-b/y"])
        self.assertEqual([(k, r[0]) for k, r in late], [("l2-a/x", 6.5), ("l2-b/y", 5.5)])
        self.assertEqual(l2.landings_late([a_rows], self.PYL, {"l2-a/x": 5.0}, ["l2-a/x"], until=6.0), [])

    def test_percentile(self):
        self.assertIsNone(l2.percentile([], 0.99))
        self.assertEqual(l2.percentile([3.0], 0.99), 3.0)
        self.assertEqual(l2.percentile([1, 2, 3, 4, 5], 0.5), 3)
        self.assertEqual(l2.percentile([5, 1], 1.0), 5)
        self.assertAlmostEqual(l2.percentile([0, 10], 0.99), 9.9)

    def turn(self, t, pool, ok=True):
        return {"t": t, "pool": pool, "ok": ok, "status": 200 if ok else 503}

    def test_turns_stay_on_the_pool_until_the_deadline_and_move_after_it(self):
        good = [self.turn(t, self.PYL) for t in (0, 20, 55)] + [self.turn(t, self.DYN) for t in (64, 70)]
        problems, summary = l2.turn_problems(good, self.PYL, 60.0)
        self.assertEqual(problems, [])
        self.assertEqual((summary["last_on"], summary["first_off"], summary["turns"]), (-5.0, 4.0, 5))
        # the margins: 3 s before the deadline and 5 s after are not asserted
        edge = [self.turn(58, self.DYN), self.turn(64, self.PYL)]
        self.assertEqual(l2.turn_problems(edge, self.PYL, 60.0)[0], [])
        early = l2.turn_problems([self.turn(20, self.DYN)], self.PYL, 60.0)[0]
        self.assertEqual(len(early), 1)
        self.assertIn("before the deadline went to", early[0])
        late = l2.turn_problems([self.turn(70, self.PYL)], self.PYL, 60.0)[0]
        self.assertEqual(len(late), 1)
        self.assertIn("after the deadline still went to", late[0])
        failed = l2.turn_problems([self.turn(10, None, ok=False)], self.PYL, 60.0)[0]
        self.assertEqual(len(failed), 1)
        self.assertIn("failed", failed[0])

    def test_an_eject_has_no_turns_allowed_after_the_bound(self):
        before = [self.turn(1, self.PYL), self.turn(9.9, self.PYL)]
        after = [self.turn(10.5, self.DYN), self.turn(11, self.DYN)]
        self.assertEqual(l2.turn_problems(before + after, self.PYL, 10.0, before=0.0, after=5.0)[0], [])
        self.assertEqual(len(l2.turn_problems(before + [self.turn(16, self.PYL)], self.PYL, 10.0, before=0.0, after=5.0)[0]), 1)
        self.assertEqual(len(l2.turn_problems([self.turn(9.0, self.DYN)], self.PYL, 10.0, before=0.0, after=5.0)[0]), 1)

    @staticmethod
    def selects(select, pool):
        """A mirror of the documented selector semantics (D-SG-23): values ORed within a field, set
        fields ANDed, `models` matches a pool serving any listed model."""
        def field(key, value):
            return not select.get(key) or value in select[key]
        return (field("pools", pool["pool_id"]) and field("clusters", pool["cluster"]) and field("regions", pool["region"])
                and field("routingKeys", pool["routing_key"])
                and (not select.get("models") or any(m in select["models"] for m in pool["models"])))

    IDS = {"pool-pylon": PYL, "pool-dyn": DYN, "pool-alt": "pool-alt/l2-e2e/pool-proxy"}

    def test_selector_cases_expect_what_the_documented_semantics_select(self):
        pylon, dyn = l2.BY_NAME["pool-pylon"], l2.BY_NAME["pool-dyn"]
        pools = [{"pool_id": self.IDS[c.name], "cluster": c.name, "region": c.region, "routing_key": l2.ROUTING_KEY,
                  "models": [l2.MODEL]} for c in l2.POOL_CLUSTERS]
        cases = l2.selector_cases(pylon, dyn, self.IDS)
        self.assertGreaterEqual(len(cases), 8)
        for label, select, expected in cases:
            got = {p["pool_id"] for p in pools if self.selects(select, p)}
            self.assertEqual(got, expected, label)
        fields = {f for _, select, _ in cases for f in select}
        self.assertEqual(fields, {"pools", "clusters", "regions", "models", "routingKeys"})
        sizes = {len(e) for _, _, e in cases}
        self.assertTrue({0, 1, 2, len(l2.POOL_CLUSTERS)} <= sizes, sizes)   # none, one, a region's two, every pool
        self.assertNotEqual(pylon.region, dyn.region)

    def test_every_selector_case_is_a_valid_entry(self):
        yaml = None
        try:
            import yaml  # noqa: F811
        except ImportError:
            self.skipTest("PyYAML is not installed")
        pylon, dyn = l2.BY_NAME["pool-pylon"], l2.BY_NAME["pool-dyn"]
        for label, select, _ in l2.selector_cases(pylon, dyn, self.IDS):
            doc = yaml.safe_load(l2.drain_entry_yaml("r", select))
            self.assertEqual(doc["select"], select, label)

    def test_the_drain_scenarios_are_registered_and_the_deadline_stub_is_replaced(self):
        for name in ("drain-topdown", "drain-eject", "drain-breakglass", "drain-selector", "drain-restart", "drain-deadline"):
            self.assertIn(name, l2.SCENARIOS)
            self.assertNotIn("skeleton", (l2.SCENARIOS[name][0].__doc__ or ""))
        self.assertIs(l2.SCENARIOS["drain"][0], l2.scenario_drain)   # the SIGTERM drain is unchanged
        for name in ("drain-topdown", "drain-eject", "drain-breakglass", "drain-selector", "drain-restart", "drain-deadline"):
            doc = l2.SCENARIOS[name][0].__doc__
            self.assertIn("D-TST-03 (SRD", doc)
            self.assertIn("D-SG-23 (SRD", doc)

    def test_the_bounds_match_the_contract(self):
        self.assertEqual(l2.DRAIN_NEW_BOUND_S, 10.0)
        self.assertEqual(l2.DRAIN_BREAKGLASS_MAX_S, 4 * 3600)
        self.assertLess(l2.DRAIN_BREAKGLASS_S, l2.DRAIN_BREAKGLASS_MAX_S)

    def test_the_l2_path_turns_drains_on_in_both_clusters_and_the_grpc_path_does_not(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        written = {}

        def fake_write(name, values):
            written[name] = values
            return Path(tmp.name) / "v.json"
        imgs = {"stargate": "r/stargate@sha256:a", "stargate-dev-auth": "r/auth@sha256:b", "otel-collector": "r/o@sha256:c"}
        a, b = l2.BY_NAME["l2-a"], l2.BY_NAME["l2-b"]
        for path in (True, False):
            for c, peer in ((a, b), (b, a)):
                written.clear()
                with mock.patch.object(l2, "l2_path", return_value=path), \
                        mock.patch.object(l2, "write_values", fake_write), \
                        mock.patch.object(l2, "node_ip", lambda c_: "172.21.0.4"), \
                        mock.patch.object(l2, "credentials", lambda: {"serviceToken": "s", "workerToken": "w"}), \
                        mock.patch.object(l2, "helm"), mock.patch.object(l2, "deploy_collector"), \
                        mock.patch.object(l2, "strip_registry_patch"):
                    l2.deploy_l2(c, imgs, peer, None)
                values = written[f"{c.name}-router"]["llmRequestRouter"]
                self.assertEqual(values.get("drains"), {"enabled": True} if path else None, (c.name, path))

    def test_the_declaration_no_longer_carries_a_desired_state(self):
        for c in l2.POOL_CLUSTERS:
            decl = l2.declaration_for(c, 123)
            self.assertNotIn("desired_state", decl)
            self.assertNotIn("desired_state", l2.declaration_text(c, 123))
        self.assertNotIn("desired_state", (STACK / "charts/l2-pool/values.yaml").read_text())
        self.assertNotIn("desired_state", (STACK / "charts/l2-pool/templates/declaration.yaml").read_text())


class DrainOperatorViewTest(unittest.TestCase):
    """D-SG-23 (SRD MDL-20, UC-3) and D-API-06 (SRD OBS-05): the pool attributes, model impact and drain frame as
    the final /debug/state and metrics show them."""

    PYL = "pool-pylon/l2-e2e/pool-proxy"

    def row(self, **kw):
        return {"pool_id": self.PYL, "cluster": "pool-pylon", "region": "b", "routing_key": l2.ROUTING_KEY,
                "models": [l2.MODEL], "members": 2, "in_view": True, "draining": True, **kw}

    def test_pool_attributes_are_compared_with_what_the_harness_deployed(self):
        pylon = l2.BY_NAME["pool-pylon"]
        self.assertEqual(l2.pool_attribute_problems(self.row(), pylon, [l2.MODEL], l2.ROUTING_KEY), [])
        bad = l2.pool_attribute_problems(self.row(region="a", in_view=False, models=["x"]), pylon, [l2.MODEL], l2.ROUTING_KEY)
        self.assertEqual(len(bad), 3)
        self.assertEqual(l2.pool_attribute_problems(None, pylon, [l2.MODEL], None), ["the pool has no row in drains.pools"])

    def test_model_rows(self):
        st = {"drains": {"models": [{"model": "m", "pools": 2, "pools_draining": 1, "drained_pool_share": 0.5}]}}
        self.assertEqual(l2.drain_model(st, "m")["pools_draining"], 1)
        self.assertIsNone(l2.drain_model(st, "other"))
        self.assertIsNone(l2.drain_model({}, "m"))

    def test_drain_frames_are_read_by_frame_and_result(self):
        body = ('stargate_pool_control_frames_total{frame="drain",result="sent"} 4\n'
                'stargate_pool_control_frames_total{frame="drain",result="error"} 1\n'
                'stargate_pool_control_frames_total{frame="go_away",result="sent"} 9\n')
        self.assertEqual(l2.drain_frames_sent(body), 4)
        self.assertEqual(l2.drain_frames_sent(""), 0)

    def test_proxy_drain_log_lines(self):
        text = ("\x1b[2m2026\x1b[0m INFO L2 pool drain started: Stargate places no new conversations\n"
                "INFO unrelated\nINFO L2 pool drain ended: no live control stream says this pool drains\n")
        lines = l2.drain_log_lines(text)
        self.assertEqual(len(lines), 2)
        self.assertNotIn("\x1b", lines[0])
        self.assertEqual(l2.drain_log_lines(""), [])

    def test_the_proxy_container_follows_the_deployment_mode(self):
        pylon, dyn = l2.BY_NAME["pool-pylon"], l2.BY_NAME["pool-dyn"]
        with mock.patch.object(l2, "pool_kind", lambda c: "dynamo" if c is dyn else "pylon"):
            with mock.patch.object(l2, "operators_mode", return_value=False):
                self.assertEqual((l2.proxy_container(pylon), l2.proxy_container(dyn)), ("pylon", "frontend"))
            with mock.patch.object(l2, "operators_mode", return_value=True):
                self.assertEqual((l2.proxy_container(pylon), l2.proxy_container(dyn)), ("pylon", "main"))

    def test_pool_in_view_is_not_the_same_as_known(self):
        st = {"drains": {"pools": [self.row(in_view=False)]}}
        self.assertTrue(l2.pool_is_draining(st, self.PYL))
        self.assertFalse(l2.drain_pool(st, self.PYL)["in_view"])


class DrainReviewFixesTest(unittest.TestCase):
    """D-SG-23 (SRD MDL-07, MDL-20, DSC-11, RES-12, UC-3): the clock skew, the Role rule that is held back, the
    ConfigMap errors that must not be swallowed, and the stale-state cleanup the scenario runner does."""

    def test_skew_is_the_cluster_stamp_minus_the_middle_of_the_write(self):
        self.assertAlmostEqual(l2.skew_from_sync("2026-12-09T10:00:00.500Z", 1796810400.0, 1796810401.0), 0.0)
        self.assertAlmostEqual(l2.skew_from_sync("2026-12-09T10:00:03.000Z", 1796810400.0, 1796810401.0), 2.5)
        self.assertAlmostEqual(l2.skew_from_sync("2026-12-09T09:59:57.000Z", 1796810400.0, 1796810401.0), -3.5)

    def test_deadlines_and_checks_use_the_cluster_clock(self):
        with mock.patch.object(l2, "CLOCK_SKEW_S", 7.0):
            self.assertAlmostEqual(l2.cluster_time(100.0), 107.0)
            self.assertAlmostEqual(l2.cluster_time() - time.time(), 7.0, places=1)
            # an instant 30 s ahead on the cluster's clock is 23 s ahead on the host's
            self.assertAlmostEqual(l2.wall_to_mono(l2.cluster_time() + 30) - time.monotonic(), 30.0, places=1)
            t = time.monotonic() - 5
            self.assertAlmostEqual(l2.mono_to_wall(t), l2.cluster_time() - 5, places=1)
        with mock.patch.object(l2, "CLOCK_SKEW_S", 0.0):
            self.assertAlmostEqual(l2.wall_to_mono(time.time() + 12) - time.monotonic(), 12.0, places=1)

    def test_the_drain_rule_is_the_only_one_removed_from_the_role(self):
        pods = {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]}
        drains = {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["l2-drains", "l2-drains-breakglass"],
                  "verbs": ["get", "list", "watch"]}
        other_cm = {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["something-else"], "verbs": ["get"]}
        self.assertEqual(l2.rules_without_drains([pods, drains, other_cm]), [pods, other_cm])
        self.assertEqual(l2.rules_without_drains([pods]), [pods])

    def test_revoke_keeps_the_original_rules_and_restore_puts_them_back(self):
        a = l2.BY_NAME["l2-a"]
        pods = {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]}
        drains = {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["l2-drains"], "verbs": ["get"]}
        role = {"metadata": {"name": "llm-request-router-pod-reader"}, "rules": [pods, drains]}
        patches = []

        def kubectl(ctx, *args, **kw):
            if args[:3] == ("-n", l2.NAMESPACE, "get"):
                return subprocess.CompletedProcess(args, 0, json.dumps({"items": [role]}), "")
            patches.append(json.loads(args[args.index("-p") + 1]))
            return subprocess.CompletedProcess(args, 0, "", "")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.object(l2, "STATE_DIR", Path(tmp.name)), mock.patch.object(l2, "kubectl", kubectl):
            self.assertFalse(l2.drain_rbac_restore(a))                       # nothing revoked: nothing to do
            self.assertEqual(l2.drain_rbac_revoke(a), "llm-request-router-pod-reader")
            self.assertEqual(patches[-1], {"rules": [pods]})
            self.assertTrue(l2.drain_rbac_file(a).exists())
            self.assertTrue(l2.drain_rbac_restore(a))
            self.assertEqual(patches[-1], {"rules": [pods, drains]})
            self.assertFalse(l2.drain_rbac_file(a).exists())

    def test_revoke_without_the_rule_is_an_error(self):
        a = l2.BY_NAME["l2-a"]
        role = {"metadata": {"name": "r"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]}
        with mock.patch.object(l2, "kubectl", lambda *a_, **k: subprocess.CompletedProcess(a_, 0, json.dumps({"items": [role]}), "")):
            with self.assertRaises(l2.L2Error):
                l2.drain_rbac_revoke(a)

    def test_a_kubectl_error_other_than_not_found_is_not_an_empty_configmap(self):
        a = l2.BY_NAME["l2-a"]
        def fake(stderr, code=1):
            return lambda *a_, **k: subprocess.CompletedProcess(a_, code, "{}", stderr)
        with mock.patch.object(l2, "kubectl", fake('Error from server (NotFound): configmaps "l2-drains" not found')):
            self.assertEqual(l2.drain_get(a, "managed"), {})
        with mock.patch.object(l2, "kubectl", fake("Unable to connect to the server: net/http: request canceled")):
            with self.assertRaises(l2.L2Error):
                l2.drain_get(a, "managed")
        with mock.patch.object(l2, "kubectl", lambda *a_, **k: subprocess.CompletedProcess(a_, 0, json.dumps({"data": {"k": "v"}}), "")):
            self.assertEqual(l2.drain_get(a, "managed"), {"k": "v"})
        self.assertTrue(l2.is_not_found('Error from server (NotFound): x'))
        self.assertFalse(l2.is_not_found("Error from server (Forbidden): configmaps is forbidden"))

    def test_cleanup_never_raises_over_the_real_failure(self):
        with mock.patch.object(l2, "drain_clear", side_effect=RuntimeError("boom")):
            l2.drain_clear_all()   # no exception

    def test_the_runner_clears_stale_drain_state_before_every_scenario_but_the_operator_ones(self):
        calls = []
        ran = []
        args = mock.Mock(name_="x")
        for name, expect in (("conversation", True), ("drain-eject", True), ("op-status", False)):
            calls.clear()
            args.name = name
            with mock.patch.object(l2, "clear_stale_drain_state", lambda: calls.append(1)), \
                    mock.patch.dict(l2.SCENARIOS, {name: (lambda a_: ran.append(name), "x")}):
                l2.cmd_scenario(args)
            self.assertEqual(bool(calls), expect, name)

    def test_stale_state_cleanup_restores_the_role_then_clears_entries_on_the_l2_path_only(self):
        order = []
        with mock.patch.object(l2, "drain_rbac_restore_all", lambda: order.append("rbac")), \
                mock.patch.object(l2, "drain_clear_all", lambda: order.append("entries")):
            with mock.patch.object(l2, "l2_path", return_value=True):
                l2.clear_stale_drain_state()
            self.assertEqual(order, ["rbac", "entries"])
            order.clear()
            with mock.patch.object(l2, "l2_path", return_value=False):
                l2.clear_stale_drain_state()
            self.assertEqual(order, [])

    def test_withdraw_checks_read_the_proxy_container_of_the_mode(self):
        pool = l2.BY_NAME["pool-dyn"]
        seen = []

        def kubectl(ctx, *args, **kw):
            seen.append(args[args.index("-c") + 1])
            return subprocess.CompletedProcess(args, 0, "L2 pool declaration deleted", "")
        with mock.patch.object(l2, "pool_kind", return_value="dynamo"), mock.patch.object(l2, "kubectl", kubectl):
            with mock.patch.object(l2, "operators_mode", return_value=True):
                self.assertTrue(l2.proxy_withdrew(pool, "pod", 10))
            with mock.patch.object(l2, "operators_mode", return_value=False):
                self.assertTrue(l2.proxy_withdrew(pool, "pod", 10))
        self.assertEqual(seen, ["main", "frontend"])

    def test_the_watch_outage_scenario_is_registered_and_tagged(self):
        self.assertIn("drain-watch-outage", l2.SCENARIOS)
        doc = l2.scenario_drain_watch_outage.__doc__
        self.assertIn("D-TST-03 (SRD RES-05)", doc)
        self.assertIn("D-SG-23 (SRD", doc)
        self.assertGreater(l2.WATCH_OUTAGE_WAIT_S, 290)   # the apiserver ends an open watch after 290 s at most

    def test_no_drain_tag_cites_an_srd_id_the_design_item_does_not_cover(self):
        text = (STACK / "scripts/l2.py").read_text() + (STACK / "tests/test_l2.py").read_text()
        for line in text.splitlines():
            if "D-SG-23 (SRD" in line:
                ids = line.split("D-SG-23 (SRD", 1)[1].split(")", 1)[0]
                for srd in re.findall(r"[A-Z]+-\d+", ids):
                    self.assertIn(srd, {"MDL-07", "MDL-20", "DSC-11", "RES-12", "SLO-07", "MDL-08", "UC-3"}, line)
            self.assertNotRegex(line, r"D-TST-03 \(SRD RES-05, RES-12")

    def test_the_replacement_prober_records_what_it_reads(self):
        class Fwd:
            ports = {8000: 1, 9090: 2}

            def close(self):
                pass
        pool = "p/n/s"
        state = {"drains": {"synced": True, "pools": [{"pool_id": pool, "in_view": True, "draining": True}]}}
        body = "stargate_l2_drain_synced 1\nstargate_l2_drain_watch_errors_total{source=\"managed\"} 3\n"
        with contextlib.ExitStack() as stack:
            rep = l2.Replacement(l2.BY_NAME["l2-a"], ("old",), pool, stack)
            with mock.patch.object(l2, "stargate_pods", return_value=["old", "new"]), \
                    mock.patch.object(l2, "Forward", lambda *a_, **k: Fwd()), \
                    mock.patch.object(l2, "http_status", return_value=200), \
                    mock.patch.object(l2, "replica_state", return_value=state), \
                    mock.patch.object(l2, "http_get", return_value=body), \
                    mock.patch.object(l2, "chat", return_value={"headers": {"x-stargate-cluster-id": "other", "x-stargate-error-code": "c"},
                                                               "status": 503, "error": "body"}), \
                    mock.patch.object(l2.time, "sleep"):
                self.assertTrue(rep.poll())
        self.assertEqual(rep.pod, "new")
        p = rep.probes[0]
        self.assertEqual((p["ready"], p["synced"], p["synced_metric"], p["watch_errors"], p["pool"]), (200, True, 1.0, 3.0, "other"))
        self.assertEqual((p["healthz"], p["synced_after"], p["status"], p["code"], p["body"]), (200, True, 503, "c", "body"))
        self.assertEqual((p["enforced"], p["enforced_after"], p["refusals"]), (False, False, 0.0))
        self.assertTrue(rep.t_first and rep.t_synced and rep.t_in_view and rep.t_ready)


class SyncGateTest(unittest.TestCase):
    """D-SG-23 (SRD RES-12, UC-3): a Stargate replica that has not read the drain ConfigMaps refuses every
    inference request with 503 drains_not_synced, names no pool, and still answers /healthz, /debug/state and /metrics."""

    POOL = "pool-pylon/l2-e2e/pool-proxy"

    def probe(self, **kw):
        base = {"t": 0.0, "ready": 503, "healthz": 200, "state": True, "synced": False, "synced_after": False,
                "enforced": False, "enforced_after": False, "refusals": 3.0,
                "row": None, "synced_metric": 0.0, "watch_errors": 5.0, "pool": None, "server": None, "status": 503,
                "code": "drains_not_synced", "retry_after": "5", "body": '{"error":{"code":"drains_not_synced"}}'}
        base.update(kw)
        return base

    def synced(self, **kw):
        return self.probe(ready=200, synced=True, synced_after=True, enforced=True, enforced_after=True, synced_metric=1.0, status=200, code=None,
                          retry_after=None, body=None, pool="pool-dyn/l2-e2e/pool-proxy", server="pool-dyn-0", **kw)

    def test_a_refusal_needs_503_the_code_and_retry_after_5(self):
        self.assertTrue(l2.refused_not_synced(self.probe()))
        self.assertTrue(l2.refused_not_synced(self.probe(code=None)))                      # the code in the body is enough
        self.assertTrue(l2.refused_not_synced(self.probe(body=None)))                      # so is the header
        self.assertFalse(l2.refused_not_synced(self.probe(code=None, body='{"error":"x"}')))
        self.assertFalse(l2.refused_not_synced(self.probe(status=200)))
        self.assertFalse(l2.refused_not_synced(self.probe(status=502)))
        self.assertFalse(l2.refused_not_synced(self.probe(retry_after=None)))
        self.assertFalse(l2.refused_not_synced(self.probe(retry_after="30")))

    def test_a_clean_run_has_no_problems_and_counts_the_probes(self):
        probes = [self.probe() for _ in range(25)] + [self.synced() for _ in range(5)]
        problems, counts = l2.sync_gate_problems(probes, self.POOL, min_unsynced=20)
        self.assertEqual(problems, [])
        self.assertEqual(counts, {"probes": 30, "unsynced": 25, "synced": 5, "refused": 25})

    def test_an_unsynced_replica_that_serves_or_names_a_pool_fails(self):
        served = self.probe(status=200, code=None, retry_after=None, body=None, pool=self.POOL, server="pool-pylon-0")
        problems, _ = l2.sync_gate_problems([self.probe(), served], self.POOL)
        self.assertEqual(len(problems), 2)
        self.assertIn("1 of 2 inference request(s) to an unsynced replica were not refused", problems[0])
        self.assertIn("served-by", problems[1])
        refused_with_pool = self.probe(pool="pool-dyn/l2-e2e/pool-proxy")
        self.assertTrue(any("served-by" in p for p in l2.sync_gate_problems([refused_with_pool], self.POOL)[0]))

    def test_readyz_must_be_503_while_unsynced(self):
        problems, _ = l2.sync_gate_problems([self.probe(ready=200)], self.POOL)
        self.assertEqual(problems, ["/readyz was 200 on 1 probe(s) of an unsynced replica, want 503"])

    def test_synced_but_not_yet_enforced_is_still_gated(self):
        read_not_applied = self.probe(synced=True, synced_after=True)     # the set is read, not yet applied to every pool
        self.assertFalse(l2.gate_open(read_not_applied))
        self.assertTrue(l2.gate_open(self.synced()))
        self.assertEqual(l2.sync_gate_problems([read_not_applied], self.POOL)[1]["unsynced"], 1)
        served = dict(read_not_applied, status=200, code=None, retry_after=None, body=None, pool=self.POOL)
        self.assertTrue(l2.sync_gate_problems([served], self.POOL)[0])    # serving before enforcement fails
        enforced_not_synced = self.probe(enforced=True, enforced_after=True)
        self.assertFalse(l2.gate_open(enforced_not_synced))

    def test_an_enforcement_between_the_two_state_reads_decides_nothing(self):
        mixed = self.probe(synced=True, synced_after=True, enforced=False, enforced_after=True, status=200, code=None,
                           retry_after=None, body=None, pool=self.POOL)
        self.assertEqual(l2.sync_gate_problems([mixed], self.POOL)[1]["unsynced"], 0)
        self.assertEqual(l2.sync_gate_problems([mixed], self.POOL)[0], [])

    def test_a_sync_between_the_two_state_reads_decides_nothing(self):
        mixed = self.probe(synced_after=True, enforced_after=True, status=200, code=None, retry_after=None, body=None,
                           pool=self.POOL)
        self.assertEqual(l2.sync_gate_problems([mixed], self.POOL), ([], {"probes": 1, "unsynced": 0, "synced": 0, "refused": 0}))

    def test_a_synced_replica_never_refuses_with_the_code_and_never_reaches_the_drained_pool(self):
        wrongly = self.synced()
        wrongly.update(status=503, code="drains_not_synced")
        on_pool = self.synced()
        on_pool["pool"] = self.POOL
        problems, _ = l2.sync_gate_problems([wrongly, on_pool], self.POOL)
        self.assertEqual(len(problems), 2)
        self.assertIn("refused with drains_not_synced", problems[0])
        self.assertIn("reached the drained pool", problems[1])
        self.assertEqual(l2.sync_gate_problems([self.synced()], self.POOL)[0], [])

    def test_healthz_state_and_metrics_must_answer_once_the_replica_has_answered(self):
        starting = self.probe(state=False, healthz=None, synced_metric=None, status=0, code=None, retry_after=None, body=None)
        self.assertEqual(l2.sync_gate_problems([starting, self.probe()], self.POOL)[0], [])   # before it answered: fine
        down = [self.probe(), self.probe(healthz=500, state=False, synced_metric=None)]
        problems, _ = l2.sync_gate_problems(down, self.POOL)
        self.assertEqual(len(problems), 3)
        self.assertTrue(any("/healthz" in p for p in problems) and any("/debug/state" in p for p in problems)
                        and any("/metrics" in p for p in problems))

    def test_too_few_unsynced_probes_means_the_gate_was_not_exercised(self):
        problems, _ = l2.sync_gate_problems([self.probe() for _ in range(5)], self.POOL, min_unsynced=20)
        self.assertEqual(len(problems), 1)
        self.assertIn("only 5 probe(s) of an unsynced replica (want at least 20)", problems[0])
        self.assertEqual(l2.sync_gate_problems([self.synced()], self.POOL, min_unsynced=0)[0], [])

    def test_the_endpoint_sampler_records_when_the_pod_was_listed(self):
        a = l2.BY_NAME["l2-a"]
        answers = iter([set(), {"p"}, {"p", "q"}, set()])
        with mock.patch.object(l2, "endpoint_pods", lambda c, ready=True: next(answers, set())):
            sampler = l2.EndpointSampler(a, lambda: "p", interval=0.01)
            with sampler:
                time.sleep(0.2)
        self.assertGreaterEqual(sampler.samples, 4)
        self.assertEqual(len(sampler.listed), 2)

    def test_the_endpoint_sampler_skips_while_no_pod_is_known(self):
        sampler = l2.EndpointSampler(l2.BY_NAME["l2-a"], lambda: None, interval=0.01)
        with mock.patch.object(l2, "endpoint_pods", side_effect=AssertionError("must not be called")):
            with sampler:
                time.sleep(0.05)
        self.assertEqual((sampler.samples, sampler.listed), (0, []))


class RelayHarnessTest(unittest.TestCase):
    """D-PRL-09, D-PXY-15, D-DEP-09/10 (SRD PRL-01, PXY-07, PSA-08): what the harness gives the separate relay,
    and the relay-aware readers and checks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(l2, "STATE_DIR", Path(self.tmp.name) / "s")
        p.start()
        self.addCleanup(p.stop)
        l2.ensure_state_dir()
        l2.set_auth_mode("projected")
        self.pyl, self.dyn = l2.BY_NAME["pool-pylon"], l2.BY_NAME["pool-dyn"]

    # ---- identities and names
    def test_registry_lists_proxies_with_serve_and_the_relay_with_publish_for(self):
        e = {"cluster_id": "p", "region": "a", "issuer": "https://p", "jwks": CANNED_JWKS,
             "relay_service_account": "pool-relay"}
        doc = l2.build_issuer_registry([e])
        validate_registry(doc)
        ids = doc["clusters"][0]["namespaces"][0]["identities"]
        self.assertEqual(ids, [{"service_account": "pool-proxy", "rights": ["serve"]},
                               {"service_account": "pool-relay", "rights": ["publish"], "publishes_for": "pool-proxy"}])
        plain = l2.build_issuer_registry([{k: v for k, v in e.items() if k != "relay_service_account"}])
        self.assertEqual(plain["clusters"][0]["namespaces"][0]["identities"],
                         [{"service_account": "pool-proxy", "rights": ["serve", "publish"]}])  # gRPC path: unchanged

    def test_the_mirror_refuses_a_relay_that_names_no_serving_identity(self):
        doc = l2.build_issuer_registry([{"cluster_id": "p", "region": "a", "issuer": "https://p", "jwks": CANNED_JWKS,
                                         "relay_service_account": "pool-relay"}])
        ids = doc["clusters"][0]["namespaces"][0]["identities"]
        ids[1]["publishes_for"] = "nobody"
        with self.assertRaises(ValueError):
            validate_registry(doc)
        ids[1]["publishes_for"] = "pool-proxy"
        ids[1]["rights"] = ["publish", "serve"]
        with self.assertRaises(ValueError):
            validate_registry(doc)

    def test_operator_identities_follow_the_operators_naming(self):
        l2.set_auth_mode("projected")
        l2.set_pool_path("l2")
        l2.set_dyn_pool("dynamo")
        l2.set_operators_mode(True)
        self.assertEqual(l2.relay_service_account(self.dyn), "pool-dyn-l2-relay")
        self.assertEqual(l2.relay_service_account(self.pyl), "pylon-pool-pylon-l2-relay")
        self.assertEqual(l2.proxy_service(self.dyn), "pool-dyn-frontend")
        self.assertEqual(l2.proxy_service(self.pyl), "pylon-pool-pylon")
        self.assertEqual(l2.feed_secret_name(self.dyn), "pool-dyn-l2-feed-tls")
        self.assertEqual(l2.feed_secret_name(self.pyl), "pylon-pool-pylon-l2-feed-tls")
        l2.set_operators_mode(False)
        self.assertEqual(l2.relay_service_account(self.pyl), "pool-relay")
        self.assertEqual(l2.proxy_service(self.pyl), "pool-pylon-proxy")
        self.assertEqual(l2.feed_dns_name(self.pyl), "pool-pylon-proxy.l2-e2e.svc")

    @unittest.skipUnless(os.path.exists(l2.OPENSSL) or shutil.which(l2.OPENSSL), "openssl not installed")
    def test_feed_certificates_come_from_a_feed_ca_of_their_own_and_name_the_proxy_service(self):
        l2.set_pool_path("l2")
        l2.ensure_feed_pki()
        sd = l2.STATE_DIR
        for c in l2.POOL_CLUSTERS:
            ok = subprocess.run([l2.OPENSSL, "verify", "-CAfile", sd / "feed-ca.crt", sd / f"feed-{c.name}.crt"],
                                capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            text = subprocess.run([l2.OPENSSL, "x509", "-noout", "-text", "-in", sd / f"feed-{c.name}.crt"],
                                  capture_output=True, text=True).stdout
            self.assertIn(f"DNS:{c.name}-proxy.l2-e2e.svc", text)
            self.assertNotIn("DNS:*", text)
        self.assertFalse((sd / "ca.crt").exists())  # the L2 CA is not the feed CA

    # ---- relay metrics
    BODY = ('# HELP l2_relay_withdrawn x\nl2_relay_withdrawn{cause="deleted"} 0\nl2_relay_withdrawn{cause="refused"} 1\n'
            'l2_relay_withdrawn{cause="undeclared"} 0\nl2_relay_proxies{state="expected"} 2\nl2_relay_proxies{state="fresh"} 1\n'
            'l2_relay_stargate_replicas{refusal="",state="member"} 3\nl2_relay_stargate_replicas{refusal="other",state="not_member"} 2\n'
            'l2_relay_events_total{event="pool_state"} 41\n')

    def test_relay_series_are_read_by_name_and_labels(self):
        self.assertEqual(l2.relay_sample(self.BODY, "l2_relay_proxies", state="expected"), 2.0)
        self.assertEqual(l2.relay_sample(self.BODY, "l2_relay_proxies", state="fresh"), 1.0)
        self.assertIsNone(l2.relay_sample(self.BODY, "l2_relay_proxies", state="connected"))
        self.assertEqual(l2.relay_sample(self.BODY, "l2_relay_events_total", event="pool_state"), 41.0)
        self.assertEqual(l2.relay_withdrawn_cause(self.BODY), "refused")
        self.assertIsNone(l2.relay_withdrawn_cause(self.BODY.replace('cause="refused"} 1', 'cause="refused"} 0')))
        self.assertEqual(l2.relay_member_count(self.BODY), 3)  # the member series, not the refusal one

    def test_relay_members_are_gone_at_zero_or_absent(self):
        with mock.patch.object(l2, "relay_members", lambda pid: (lambda port: {1: 2, 2: 0, 3: -1}[port])):
            extract = l2.relay_members_or_gone("p")
            self.assertEqual([extract(1), extract(2), extract(3)], [2, -1, -1])

    def test_view_age_and_missing_extractors_read_the_pool_and_signal(self):
        body = ('stargate_l2_pool_view_age_seconds{pool_id="p",signal="load"} 1.5\n'
                'stargate_l2_pool_view_age_seconds{pool_id="p",signal="readiness"} 9\n'
                'stargate_l2_pool_view_age_seconds{pool_id="q",signal="load"} 7\n'
                'stargate_l2_pool_view_missing{pool_id="p",signal="load"} 0\n')
        with mock.patch.object(l2, "http_get", lambda url, timeout=5: body):
            self.assertEqual(l2.view_age_ms("p")(1), 1500)
            self.assertEqual(l2.view_age_ms("p", "readiness")(1), 9000)
            self.assertEqual(l2.view_age_ms("none")(1), -1)
            self.assertEqual(l2.view_missing("p")(1), 0)
            self.assertEqual(l2.view_missing("none")(1), -1)

    def test_unannounced_tunnel_lines_name_the_pool(self):
        text = ("\x1b[2m2026\x1b[0m INFO serving tunnel accepted but not routed until its pool's relay announces the pool "
                "pool_id=a/b/c replica_id=1\nINFO serving tunnel accepted but not routed until its pool's relay announces "
                "the pool pool_id=x/y/z replica_id=2\nINFO something else pool_id=a/b/c\n")
        self.assertEqual(len(l2.unannounced_lines(text, "a/b/c")), 1)

    def test_drain_events_are_the_relays(self):
        with mock.patch.object(l2, "relay_pods", lambda c: ["r1", "r2"]), \
                mock.patch.object(l2, "kubectl", lambda *a, **k: mock.Mock(stdout="x L2 pool drain started: y\nother\n")):
            ev = l2.relay_drain_events(self.pyl, 10)
        self.assertEqual(sorted(ev), ["r1", "r2"])
        self.assertTrue(all("drain started" in lines[0] for lines in ev.values()))

    # ---- replica IDs and selectors
    def test_replica_ids_are_pod_uids_on_the_l2_path_and_names_on_grpc(self):
        l2.set_pool_path("l2")
        self.assertEqual(l2.server_id(self.pyl, {"metadata": {"name": "pool-pylon-0-0", "uid": "u0"}}), "u0")
        self.assertEqual(l2.pool_pod_selector(self.pyl), "app.kubernetes.io/instance=pool-pylon,l2-e2e/role=proxy")
        l2.set_pool_path("grpc")
        self.assertEqual(l2.server_id(self.pyl, "pool-pylon-1-0"), "pool-pylon-1")

    # ---- the chart
    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_renders_one_relay_deployment_with_its_own_identity_and_tokens(self):
        base = ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-x", "--set", "modelName=m",
                "--set", "images.mockDynamo=a", "--set", "images.pylon=b", "--set", "path=l2", "--set", "auth.mode=projected",
                "--set", "l2.discoverySeed=http://1.2.3.4:50071", "--set", "declaration.models[0].name=m"]
        out = subprocess.run(base, capture_output=True, text=True, check=True).stdout
        self.assertEqual(len(re.findall(r"^kind: Deployment$", out, re.M)), 1)
        for needle in ("replicas: 2", "maxUnavailable: 0, maxSurge: 1", "serviceAccountName: pool-relay", "command: [pylon-relay]",
                       "audience: \"stargate\"", "audience: \"l2-feed\"", "L2_RELAY_FEED_CA", "L2_RELAY_ENGINE_URL",
                       "system:auth-delegator", "kind: NetworkPolicy", "l2-e2e/role: relay", "name: t-engine"):
            self.assertIn(needle, out)
        self.assertNotIn("name: pool-relay-token", out)
        # the relay never gets the proxies' account, and the proxies have no relay env
        self.assertEqual(out.count("serviceAccountName: pool-proxy"), 1)
        # a fixed Stargate replica for the relay (the coverage scenario) replaces the replica list
        fixed = subprocess.run([*base, "--set", "relay.stargate.address=1.2.3.4:50072", "--set",
                                "relay.stargate.serverName=s.test"], capture_output=True, text=True, check=True).stdout
        self.assertIn("L2_RELAY_STARGATE_SERVER_NAME", fixed)
        self.assertIn("1.2.3.4:50072", fixed)
        self.assertNotIn("L2_RELAY_SEED", fixed)
        # relay replicas 0 renders a Deployment of zero (the join-rule scenario)
        zero = subprocess.run([*base, "--set", "relay.replicas=0"], capture_output=True, text=True, check=True).stdout
        self.assertIn("replicas: 0", zero)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_chart_does_not_render_a_relay_on_the_grpc_path(self):
        out = subprocess.run(["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=x", "--set", "modelName=m",
                              "--set", "workerToken=t", "--set", "images.mockDynamo=a", "--set", "images.pylon=b",
                              "--set", "stargate.seedAddress=http://1.2.3.4:50071"], capture_output=True, text=True, check=True).stdout
        for gone in ("pylon-relay", "kind: Deployment", "NetworkPolicy", "l2-feed", "tokenreview"):
            self.assertNotIn(gone, out)

    @unittest.skipUnless(shutil.which("helm"), "helm not installed")
    def test_dynamo_chart_has_discovery_service_and_worker_role_with_update(self):
        out = subprocess.run(["helm", "template", "pool-dyn", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-dyn",
                              "--set", "modelName=l2-model", "--set", "path=l2", "--set", "auth.mode=projected",
                              "--set", "proxy.kind=dynamo", "--set", "declaration.backend_kind=dynamo",
                              "--set", "declaration.models[0].name=l2-model", "--set", "l2.discoverySeed=http://1.2.3.4:50071",
                              "--set", "images.dynamo=d", "--set", "images.pylon=p", "--set", "images.mockDynamo=m",
                              "--set", "dynamo.model.configMap=cm"], capture_output=True, text=True, check=True).stdout
        self.assertIn("nvidia.com/dynamo-discovery-backend: kubernetes", out)
        self.assertIn("publishNotReadyAddresses: true", out)
        self.assertIn("verbs: [get, list, watch, create, update, patch, delete]", out)  # the worker's registration replaces its CR
        self.assertIn("command: [dynamo-l2-relay]", out)
        self.assertIn("L2_RELAY_DYNAMO_NAMESPACES", out)
        self.assertNotIn("L2_RELAY_ENGINE_URL", out)

    # ---- the images
    def test_dynamo_stage_includes_the_other_workspace_members_and_the_lockfile(self):
        self.assertIn("Cargo.lock", l2.DYNAMO_STAGE_FILES)
        self.assertIn("examples", l2.DYNAMO_STAGE_TREES)
        self.assertIn("deploy/inference-gateway", l2.DYNAMO_STAGE_TREES)

    def test_dockerfiles_build_both_relays_into_their_images(self):
        pylon = (STACK / "docker/Dockerfile").read_text()
        self.assertIn("-p pylon-relay", pylon)
        self.assertIn("COPY --from=builder /out/pylon-relay /usr/local/bin/pylon-relay", pylon)
        dyn = (STACK / "docker/Dockerfile.dynamo").read_text()
        self.assertIn("-p dynamo-l2-relay", dyn)
        self.assertIn("dynamo-l2-relay --help", dyn)  # a missing shared library fails the build, not the Pod

    # ---- scenarios registered
    def test_relay_scenarios_are_registered_and_the_pool_option_has_no_parser_default(self):
        for name in ("relay-failover", "relay-outage", "proxy-leaves-roster", "join-rule", "silent-proxy", "drain-proxy-shutdown"):
            self.assertIn(name, l2.SCENARIOS)
        seen = []
        with mock.patch.dict(l2.SCENARIOS, {"relay-outage": (lambda a: seen.append(a.pool), "x")}):
            self.assertEqual(l2.main(["scenario", "relay-outage"]), 0)
        self.assertEqual(seen, [None])
        self.assertEqual(l2.scenario_pool(mock.Mock(pool=None)).name, "pool-pylon")
        self.assertEqual(l2.scenario_pool(mock.Mock(pool="pool-dyn")).name, "pool-dyn")

    def test_membership_problem_compares_relays_and_proxies_apart(self):
        ok = {"a": 2, "b": 2}
        self.assertIsNone(l2.membership_problem(ok, {"a": 1, "b": 1}, 1))     # one proxy, two relays: fine
        self.assertIsNone(l2.membership_problem(ok, {"a": 2, "b": 2}, 2))
        self.assertIn("relay", l2.membership_problem({"a": 1, "b": 2}, {"a": 2, "b": 2}, 2))
        self.assertIn("proxy tunnels", l2.membership_problem(ok, {"a": 2, "b": 1}, 2))  # a missing tunnel no longer passes
        self.assertIsNotNone(l2.membership_problem({}, {}, 2))

    def test_scenarios_that_need_a_sibling_refuse_a_single_proxy_pool(self):
        l2.set_pool_path("l2")
        with mock.patch.object(l2, "wait_fleet", lambda *a, **k: None), mock.patch.object(l2, "pool_pods", lambda c: ["only-0"]):
            with self.assertRaises(l2.L2Error) as e:
                l2.scenario_proxy_leaves_roster(mock.Mock(pool="pool-dyn"))
            self.assertIn("sibling", str(e.exception))

    def test_never_unroutable_is_read_from_relay_member_samples(self):
        samples = [(0.0, {"a": 2}), (1.0, {"a": 1}), (2.0, {"a": -1}), (2.3, {"a": 2})]
        self.assertEqual(l2.unroutable_windows(samples, 0.0, 3.0), [(2.0, 2.0, 1.3)])
        self.assertEqual(l2.unroutable_windows(samples[:2], 0.0, 3.0), [])


if __name__ == "__main__":
    unittest.main()
