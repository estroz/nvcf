# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline tests for scripts/l2.py: topology constants and parsers.

Run from the repository root:
    python3 -m unittest discover -s deploy/stacks/l2-e2e/tests
"""

import importlib.util
import shutil
import subprocess
import unittest
from pathlib import Path

STACK = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("l2", STACK / "scripts" / "l2.py")
l2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(l2)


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
        seeds = {c.seed_region for c in l2.POOL_CLUSTERS}
        self.assertEqual(seeds, {"a", "b"})


class ParserTest(unittest.TestCase):
    def test_active_servers_regex_accepts_both_prefixes(self):
        body = (
            'stargate_active_inference_servers{model="l2-model",routing_key="l2-e2e"} 3\n'
            'llm_request_router_active_inference_servers{model="other",routing_key=""} 1\n'
        )
        found = l2.ACTIVE_RE.findall(body)
        self.assertEqual([v for _, v in found], ["3", "1"])


@unittest.skipUnless(shutil.which("helm"), "helm not installed")
class PoolChartTest(unittest.TestCase):
    def render(self, count):
        return subprocess.run(
            ["helm", "template", "t", str(STACK / "charts/l2-pool"), "--set", "clusterId=pool-x",
             "--set", "modelName=m", "--set", "workerToken=t", "--set", f"backendCount={count}",
             "--set", "images.mockDynamo=a", "--set", "images.pylon=b",
             "--set", "stargate.seedAddress=http://192.0.2.1:50071"],
            capture_output=True, text=True, check=True).stdout

    def test_backends_share_cluster_id_and_have_distinct_server_ids(self):
        out = self.render(2)
        self.assertEqual(out.count("--cluster-id=pool-x"), 2)
        self.assertIn("--inference-server-id=pool-x-0", out)
        self.assertIn("--inference-server-id=pool-x-1", out)
        self.assertNotIn("pool-x-2", out)


if __name__ == "__main__":
    unittest.main()
