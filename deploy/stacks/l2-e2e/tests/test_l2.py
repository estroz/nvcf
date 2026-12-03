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

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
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


# ---- Python mirror of l2/auth's registry schema (crates/stargate/src/auth/issuer_registry.rs,
# docs/pool-authentication.md). Every struct there is deny_unknown_fields. -------------------
ROOT = {"version", "clusters"}
CLUSTER = {"cluster_id", "region", "scopes", "issuer", "jwks", "audiences",
           "max_token_lifetime_secs", "namespaces", "ingress_callers"}
JWKS = {"url", "pinned", "ca_cert_path", "refresh_interval_secs", "max_key_age_secs"}
AUD = {"pool", "upstream"}
NAMESPACE = {"name", "models", "routing_keys", "identities"}
IDENTITY = {"service_account", "rights"}
DNS1123 = re.compile(r"^[a-z0-9.\-]+$")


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
            if not keys or not all(k.get("kty") in ("RSA", "EC") for k in keys):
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
            if ns["name"] in names or not DNS1123.match(ns["name"]) or len(ns["name"]) > 63:
                raise ValueError(f"{cid}: bad namespace {ns['name']!r}")
            names.add(ns["name"])
            sas = set()
            for ident in ns.get("identities", []):
                unknown(ident, IDENTITY, "identity")
                sa = ident["service_account"]
                if sa in sas or not DNS1123.match(sa) or not ident["rights"] \
                        or set(ident["rights"]) - {"serve", "publish"}:
                    raise ValueError(f"{cid}/{ns['name']}: bad identity {sa!r}")
                sas.add(sa)


class TopologyTest(unittest.TestCase):
    def test_four_clusters_with_distinct_ports_and_contexts(self):
        self.assertEqual([c.name for c in l2.CLUSTERS], ["l2-a", "l2-b", "pool-dyn", "pool-pylon"])
        self.assertEqual(len({c.api_port for c in l2.CLUSTERS}), 4)
        self.assertEqual(len({c.context for c in l2.CLUSTERS}), 4)
        self.assertEqual(len({c.issuer for c in l2.CLUSTERS}), 4)

    def test_replica_and_backend_counts(self):
        self.assertEqual(l2.BY_NAME["l2-a"].replicas, 2)
        self.assertEqual(l2.BY_NAME["l2-b"].replicas, 1)
        self.assertEqual(l2.TOTAL_BACKENDS, 3)
        self.assertEqual(l2.TOTAL_STARGATE_REPLICAS, 3)

    def test_pool_seeds_cover_both_regions(self):
        self.assertEqual({c.seed_region for c in l2.POOL_CLUSTERS}, {"a", "b"})

    def test_pool_identity_per_auth_mode(self):
        pc = l2.BY_NAME["pool-pylon"]
        self.assertEqual(l2.pool_identity(pc, "legacy"), "pool-pylon")
        self.assertEqual(l2.pool_identity(pc, "projected"), "pool-pylon/l2-e2e/pool-proxy")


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


class StateDirTest(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
