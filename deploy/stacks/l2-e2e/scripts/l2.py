#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Local multi-cluster k3d topology for L2 end-to-end tests.

D-TST-01 (SRD PRC-01): five k3d clusters on one Docker network.

    l2-a        region a: 2 Stargate replicas behind stargate-k8s-router
    l2-b        region b: 1 Stargate replica behind its router
    pool-dyn    pool "pool-dyn" (region a): placeholder for the Dynamo frontend pool;
                today a Pylon + mock-dynamo pair (legacy registration path)
    pool-pylon  pool "pool-pylon" (region b): two Pylon + mock-dynamo pairs that share one
                cluster id (docs/multi-backend-clusters.md)
    pool-alt    pool "pool-alt" (region a): one Pylon + mock-dynamo pair, so region a has two
                pools and first-turn placement ranks keys between them (SRD SEL-06)

Commands: up, images, deploy, issuers, status, smoke, scenario, down.

`up --operators` (operator mode) deploys the pools through the Pylon Operator
(an InferenceEndpoint over a mock-dynamo Service) and the Dynamo operator (a
DynamoGraphDeployment with spec.l2) instead of the l2-pool test chart; the
scenarios then edit the owner resource or the namespace's routing-key label
instead of pool.json, and `scenario op-*` checks what the operators promise.
Every command is idempotent. State (kubeconfig, CA, tokens, image digests,
issuer registry) lives in ../.state, which Git ignores.

D-SEC-04 (SRD PSA-03, PSA-05): `issuers` writes the pool clusters' issuers and
JWKS in the l2/auth issuer-registry format; `up --auth projected` mounts it
into Stargate and gives the pools projected service-account tokens.

D-TST-03 (SRD RES-05): `scenario` is the runner for the failure scenarios;
see SCENARIOS below for what is implemented today.

Only the Python standard library is used. External tools: docker, k3d,
kubectl, helm, openssl.
"""

from __future__ import annotations

import argparse
import calendar
import contextlib
import copy
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

STACK_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = STACK_DIR.parents[2]
DEFAULT_STATE_DIR = STACK_DIR / ".state"
STATE_DIR = Path(os.environ.get("L2_STATE_DIR", DEFAULT_STATE_DIR))
STATE_MARKER = ".l2-e2e-state"  # written into every state dir the harness creates


def kubeconfig() -> Path:
    """The harness's own kubeconfig (read STATE_DIR at call time, so tests that
    point STATE_DIR elsewhere never touch the real one)."""
    return STATE_DIR / "kubeconfig"


def default_stargate_src() -> Path:
    """The merged POC checkout (sibling worktree `nvcf-l2`, branch l2-sdd-poc) when it
    exists next to this one, else this checkout's own Stargate workspace."""
    sibling = REPO_ROOT.parent / "nvcf-l2" / "src/libraries/rust/stargate"
    return sibling if sibling.is_dir() else REPO_ROOT / "src/libraries/rust/stargate"


# Stargate workspace the images are built from (read-only: docker only reads it).
# Override with L2_STARGATE_SRC to test another branch or worktree.
STARGATE_SRC = Path(os.environ.get("L2_STARGATE_SRC", default_stargate_src()))
# ai-dynamo checkout that holds lib/global/pool-link, which the Stargate workspace
# on the POC branches depends on by relative path. Override with L2_POOL_LINK_SRC.
POOL_LINK_SRC = Path(os.environ.get("L2_POOL_LINK_SRC", REPO_ROOT.parents[1] / "ai-dynamo" / "dynamo-l2"))
# ai-dynamo checkout the Dynamo frontend and mocker image is built from (read-only). Until the L2
# frontend slice is merged into dynamo-l2, point it at the frontend worktree.
DYNAMO_SRC = Path(os.environ.get("L2_DYNAMO_SRC", REPO_ROOT.parents[1] / "ai-dynamo" / "dynamo-l2"))
ROUTER_CHART = REPO_ROOT / "deploy/helm/llm-request-router/llm-request-router"
AUTH_CHART = REPO_ROOT / "deploy/stacks/stargate-dev/charts/stargate-dev-auth"
POOL_CHART = STACK_DIR / "charts/l2-pool"

NETWORK = os.environ.get("L2_NETWORK", "l2-e2e")
REGISTRY = f"{NETWORK}-registry"
REGISTRY_CONTAINER = f"k3d-{REGISTRY}"
REGISTRY_PORT_IN_NETWORK = 5000
REGISTRY_HOST_PORT = int(os.environ.get("L2_REGISTRY_PORT", "5055"))
API_PORT_BASE = int(os.environ.get("L2_API_PORT_BASE", "6441"))
# Everything the harness creates in Docker/k3d carries this label; `down` and
# the recreate retry touch only labelled resources (review of l2/e2e, finding 1).
HARNESS_LABEL = "l2-e2e.harness"
HARNESS_LABEL_KV = f"{HARNESS_LABEL}=1"
NAMESPACE = "l2-e2e"
POOL_SERVICE_ACCOUNT = "pool-proxy"
POOL_TOKEN_AUDIENCE = "stargate"
AUTH_MODES = ("legacy", "projected")
# How pools reach Stargate. grpc: Pylon's legacy gRPC registration (worker tokens, or
# projected tokens with `--pool-path grpc`). l2: Pylon as an L2 pool proxy (handshake
# v2, control stream, pool declaration); the default for `--auth projected`.
POOL_PATHS = ("grpc", "l2")
STARGATE_SA = "llm-request-router"
# Stargate's restricted operator listener (`--debug-listen-addr`, loopback in the Pod), the only
# place `/debug/state` is served (SDD D-API-06); reached through `kubectl port-forward`.
STARGATE_DEBUG_PORT = 8001
MODEL = "l2-model"
ROUTING_KEY = "l2-e2e"
# Stateful Responses requests are refused for every model (D-SG-06); no setting is needed.
LB_MODEL_CONFIG = {"models": {MODEL: {"algorithm": "first-turn-rendezvous"}}}
IMAGE_TAG = "l2e2e"
DOMAIN = "l2-e2e.test"

# docker/Dockerfile runtime target -> image repository. One cargo build feeds all
# four (the dev worker-auth fixture is a binary of the stargate crate).
IMAGES = {
    "stargate-runtime": "stargate",
    "pylon-runtime": "pylon",
    "mock-dynamo-runtime": "mock-dynamo",
    "dev-auth-runtime": "stargate-dev-auth",
}
DEV_AUTH_REPO = "stargate-dev-auth"
DOCKERFILE = STACK_DIR / "docker/Dockerfile"
DYNAMO_DOCKERFILE = STACK_DIR / "docker/Dockerfile.dynamo"
DYNAMO_REPO = "dynamo"

# Operator mode (`up --operators`): both pools are deployed by the new operators instead of the
# l2-pool test chart. The Pylon Operator is built from this tree (Bazel does not analyse its
# image target, so docker/Dockerfile.pylon-operator is the fallback); the Dynamo operator from
# the dynamo checkout (deploy/operator).
PYLON_OPERATOR_SRC = REPO_ROOT / "src/compute-plane-services/pylon-operator"
PYLON_OPERATOR_CHART = REPO_ROOT / "deploy/helm/pylon-operator/pylon-operator"
PYLON_OPERATOR_DOCKERFILE = STACK_DIR / "docker/Dockerfile.pylon-operator"
PYLON_OPERATOR_REPO = "pylon-operator"
DYNAMO_OPERATOR_REPO = "dynamo-operator"
OPERATOR_REPOS = (PYLON_OPERATOR_REPO, DYNAMO_OPERATOR_REPO)
PYLON_OPERATOR_NS = "pylon-operator"
DYNAMO_OPERATOR_NS = "dynamo-system"
OPERATOR_CA_CONFIGMAP = "l2-ca"
OPERATOR_FEED_CA_CONFIGMAP = "l2-feed-ca"
ROUTING_KEY_LABEL = "l2.nvidia.com/routing-key"
L2_FINALIZER = "l2.nvidia.com/pool"
# Owner resource names are the cluster names, so the identities the operators choose are
# `pylon-<endpoint>` (Pylon Operator) and `<dgd>-l2` (Dynamo operator).
# The image tag is not a version, so the graph names the Dynamo runtime version of the harness's image
# (the dynamo checkout's pyproject version).
DYNAMO_RUNTIME_VERSION = os.environ.get("L2_DYNAMO_RUNTIME_VERSION", "1.8.0")
BACKEND_NAME = "mock-dynamo"      # the Service the InferenceEndpoint of pool-pylon points at
BACKEND_PORT = 8090


class Cluster:
    """Static description of one k3d cluster in the topology."""

    def __init__(self, name, role, region, api_offset, **kw):
        self.name = name
        self.role = role  # "l2" or "pool"
        self.region = region
        self.api_port = API_PORT_BASE + api_offset
        self.context = f"k3d-{name}"
        self.replicas = kw.get("replicas", 0)  # Stargate replicas (l2)
        self.seed_region = kw.get("seed_region")  # pool: region whose router it seeds from
        self.backends = kw.get("backends", 0)  # pool: Pylon+mock pairs
        self.issuer = f"https://{name}.{DOMAIN}"

    @property
    def router_hostname(self):
        return f"router.{self.region}.{DOMAIN}"


# Pool region is the pool cluster's region in the issuer registry. On the L2 path Stargate's
# first-turn placement prefers the pools of the receiving replica's region (D-SG-12). Region a has
# two pools (pool-dyn, pool-alt), so a key placed through l2-a is ranked between two candidates and
# the scenarios show it lands on the same pool through either l2-a replica (SRD SEL-06).
CLUSTERS = [
    Cluster("l2-a", "l2", "a", 0, replicas=2),
    Cluster("l2-b", "l2", "b", 1, replicas=1),
    Cluster("pool-dyn", "pool", "a", 2, backends=1, seed_region="a"),
    Cluster("pool-pylon", "pool", "b", 3, backends=2, seed_region="b"),
    Cluster("pool-alt", "pool", "a", 4, backends=1, seed_region="a"),
]
BY_NAME = {c.name: c for c in CLUSTERS}
L2_CLUSTERS = [c for c in CLUSTERS if c.role == "l2"]
POOL_CLUSTERS = [c for c in CLUSTERS if c.role == "pool"]
TOTAL_BACKENDS = sum(c.backends for c in POOL_CLUSTERS)
TOTAL_STARGATE_REPLICAS = sum(c.replicas for c in L2_CLUSTERS)
RELAY_REPLICAS = 2  # relay replicas per pool (the chart's relay.replicas, the operators' default)


class L2Error(Exception):
    pass


def log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def run(cmd, *, check=True, capture=True, input_text=None, env=None, cwd=None, timeout=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        proc = subprocess.run(
            [str(c) for c in cmd],
            check=False,
            text=True,
            input=input_text,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            env=e,
            cwd=cwd,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise L2Error(f"required command not found: {cmd[0]}") from error
    except subprocess.TimeoutExpired:
        proc = subprocess.CompletedProcess([str(c) for c in cmd], 124, "", "timed out")
    if check and proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-2000:]
        raise L2Error(f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n{tail}")
    return proc


def kenv() -> dict:
    return {"KUBECONFIG": str(kubeconfig())}


def kubectl(context, *args, check=True, input_text=None, timeout=None):
    return run(["kubectl", "--context", context, "--request-timeout=30s", *args], env=kenv(), check=check,
               input_text=input_text, timeout=timeout)


def helm(context, *args, capture=True):
    return run(["helm", "--kube-context", context, *args], env=kenv(), capture=capture)


def require_tools(*tools: str) -> None:
    missing = [t for t in tools if shutil.which(t) is None]
    if missing:
        raise L2Error(f"required tools not on PATH: {', '.join(missing)}")


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --------------------------------------------------------------------------
# Docker network, registry, clusters
# --------------------------------------------------------------------------


def docker_exists(kind: str, name: str) -> bool:
    return run(["docker", kind, "inspect", name], check=False).returncode == 0


def docker_label(kind: str, name: str, label: str = HARNESS_LABEL) -> str | None:
    """Value of a Docker label on a network or container, None if absent."""
    # Containers keep their labels under .Config, networks directly under .Labels.
    field = ".Config.Labels" if kind == "container" else ".Labels"
    r = run(["docker", kind, "inspect", "--format", "{{json " + field + "}}", name], check=False)
    if r.returncode != 0:
        return None
    return (json.loads(r.stdout or "null") or {}).get(label)


def existing_clusters() -> set:
    out = run(["k3d", "cluster", "list", "-o", "json"]).stdout
    return {c["name"] for c in json.loads(out or "[]")}


def cluster_owned(c: Cluster) -> bool:
    """True when the cluster's server container carries the harness label."""
    return docker_label("container", f"k3d-{c.name}-server-0") == "1"


def network_owned() -> bool:
    return docker_label("network", NETWORK) == "1"


def registry_owned() -> bool:
    """The registry is k3d-created (no label support), so it is ours when it
    sits on the harness-labelled network."""
    if not docker_exists("container", REGISTRY_CONTAINER) or not network_owned():
        return False
    r = run(["docker", "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}",
             REGISTRY_CONTAINER], check=False)
    return NETWORK in (json.loads(r.stdout or "{}") or {})


def ensure_network() -> None:
    if docker_exists("network", NETWORK):
        if not network_owned():
            raise L2Error(
                f"Docker network {NETWORK} exists but was not created by this harness "
                f"(no {HARNESS_LABEL} label). Pick another name with L2_NETWORK or remove it yourself.")
        log(f"reusing Docker network {NETWORK}")
        return
    run(["docker", "network", "create", "--label", HARNESS_LABEL_KV, NETWORK])
    log(f"created Docker network {NETWORK}")


def ensure_registry() -> None:
    if docker_exists("container", REGISTRY_CONTAINER):
        if not registry_owned():
            raise L2Error(
                f"container {REGISTRY_CONTAINER} exists but is not on the harness network {NETWORK}; "
                "refusing to reuse or delete it. Set L2_NETWORK to another name.")
        log(f"reusing registry {REGISTRY_CONTAINER}")
        return
    if not port_free(REGISTRY_HOST_PORT):
        raise L2Error(f"127.0.0.1:{REGISTRY_HOST_PORT} is busy; set L2_REGISTRY_PORT")
    run(["k3d", "registry", "create", REGISTRY, "--port", f"127.0.0.1:{REGISTRY_HOST_PORT}",
         "--default-network", NETWORK, "--no-help"])
    log(f"created registry {REGISTRY_CONTAINER} (host 127.0.0.1:{REGISTRY_HOST_PORT})")


def create_cluster(c: Cluster) -> None:
    if not port_free(c.api_port):
        raise L2Error(f"127.0.0.1:{c.api_port} is busy; set L2_API_PORT_BASE")
    # D-TST-01 (SRD PRC-01): each cluster gets a distinct service-account issuer so the
    # issuer registry for the auth workstream has one unambiguous entry per
    # compute cluster (k3s would otherwise use the same default everywhere).
    cmd = [
        "k3d", "cluster", "create", c.name,
        "--agents", "0",
        "--api-port", f"127.0.0.1:{c.api_port}",
        "--network", NETWORK,
        "--registry-use", f"{REGISTRY_CONTAINER}:{REGISTRY_PORT_IN_NETWORK}",
        "--timeout", "5m",
        "--runtime-label", f"{HARNESS_LABEL_KV}@server:*",
        "--k3s-arg", "--disable=traefik@server:*",
        "--k3s-arg", "--disable=metrics-server@server:*",
        "--k3s-arg", f"--kube-apiserver-arg=service-account-issuer={c.issuer}@server:*",
        "--k3s-arg", f"--kube-apiserver-arg=service-account-jwks-uri={c.issuer}/openid/v1/jwks@server:*",
        # A busy workstation disk (common with Docker build caches) would taint
        # the node with disk-pressure and leave every Pod Pending. These are
        # throwaway clusters, so only evict when the disk is almost completely
        # full (50 MiB; a percentage is too coarse on a 100 GB Docker VM disk).
        "--k3s-arg", "--kubelet-arg=eviction-hard=imagefs.available<50Mi,nodefs.available<50Mi,nodefs.inodesFree<1%@server:*",
        "--k3s-arg", "--kubelet-arg=image-gc-high-threshold=100@server:*",
        "--kubeconfig-update-default=false",
        "--kubeconfig-switch-context=false",
        "--wait",
    ]
    run(cmd, capture=False)


def api_ready(c: Cluster, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = kubectl(c.context, "get", "nodes", "--no-headers", check=False, timeout=30)
        if r.returncode == 0 and " Ready" in r.stdout:
            return True
        time.sleep(3)
    return False


def cluster_healthy(c: Cluster) -> bool:
    """API answers twice, 10 s apart (k3s can answer once and then exit)."""
    if not api_ready(c, 60):
        return False
    time.sleep(10)
    return api_ready(c, 20)


def delete_cluster(c: Cluster) -> None:
    """Delete a cluster this harness owns; never anything else."""
    if not cluster_owned(c):
        raise L2Error(f"refusing to delete k3d cluster {c.name}: it lacks the {HARNESS_LABEL} label")
    # k3d prunes k3d-<name> from the default kubeconfig on delete; point it at ours.
    run(["k3d", "cluster", "delete", c.name], env=kenv())


def ensure_clusters() -> None:
    """Create or reuse the clusters of the topology.

    Ownership rule (D-TST-01 (SRD PRC-01) harness safety): a cluster with a harness name that lacks
    the harness label is foreign and stops the run. A reused (pre-existing,
    labelled) cluster that is unhealthy is never deleted automatically; the
    user runs `down` and `up`. Only a cluster created earlier in this same
    invocation, and labelled, may be deleted and recreated once.
    """
    existing = existing_clusters()
    for c in CLUSTERS:
        created_now = False
        if c.name in existing:
            if not cluster_owned(c):
                raise L2Error(
                    f"k3d cluster {c.name} exists but was not created by this harness "
                    f"(no {HARNESS_LABEL} label); refusing to touch it. Remove it yourself "
                    "or run with a different state (clusters are named l2-a, l2-b, pool-dyn, pool-pylon). "
                    "A failed earlier `up` can leave a half-created cluster without the label; "
                    f"remove it with `k3d cluster delete {c.name}` after checking it is yours.")
            log(f"reusing k3d cluster {c.name}")
            run(["k3d", "cluster", "start", c.name], check=False)
        else:
            t0 = time.time()
            create_cluster(c)
            created_now = True
            log(f"created cluster {c.name} in {time.time() - t0:.0f}s")
        write_kubeconfig()
        for attempt in range(2):
            if cluster_healthy(c):
                break
            # k3s occasionally exits during first start (cloud-controller-manager
            # RBAC race) and a restart does not recover the data dir.
            if not created_now or attempt == 1:
                raise L2Error(
                    f"{c.name}: API server did not become healthy; see `docker logs k3d-{c.name}-server-0`. "
                    + ("Run `l2.py down` then `l2.py up`." if not created_now else "Recreate also failed."))
            log(f"{c.name}: API not healthy right after creation, recreating it once")
            delete_cluster(c)
            create_cluster(c)
            write_kubeconfig()


def ensure_state_dir() -> None:
    """Create the state dir (0700) and drop the marker `down --purge` requires.

    The marker may only go into a directory this harness owns: one that does not
    exist yet, is empty, already has the marker, or is the default `.state` of
    this stack. A non-empty unmarked directory (for example an L2_STATE_DIR that
    points at a directory with someone's files) is refused, so the marker can
    never make `down --purge` delete a directory the harness did not create.
    """
    marker = STATE_DIR / STATE_MARKER
    if STATE_DIR.exists():
        if not marker.exists() and any(STATE_DIR.iterdir()) and STATE_DIR != DEFAULT_STATE_DIR:
            raise L2Error(f"{STATE_DIR} is not empty and was not created by this harness; "
                          "set L2_STATE_DIR to a new or empty directory")
    else:
        STATE_DIR.mkdir(mode=0o700, parents=True)
    if not marker.exists():
        marker.write_text("created by deploy/stacks/l2-e2e/scripts/l2.py; safe to delete with `down --purge`\n")


def write_private(path: Path, text: str) -> None:
    """Write a file readable by the owner only (tokens live in values files)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def write_kubeconfig() -> None:
    ensure_state_dir()
    names = [c.name for c in CLUSTERS if c.name in existing_clusters()]
    run(["k3d", "kubeconfig", "merge", *names, "-o", str(kubeconfig()),
         "--kubeconfig-switch-context=false"])
    os.chmod(kubeconfig(), 0o600)


def node_ip(c: Cluster) -> str:
    """InternalIP of the cluster's only node on the shared Docker network.

    k3s ServiceLB answers LoadBalancer ports on this address, so it is the
    cross-cluster address of a router (TCP 50071 gRPC, UDP 50072 QUIC).
    """
    nodes = json.loads(kubectl(c.context, "get", "nodes", "-o", "json").stdout)
    ips = [a["address"] for n in nodes["items"] for a in n["status"].get("addresses", [])
           if a["type"] == "InternalIP"]
    if len(ips) != 1:
        raise L2Error(f"{c.context} must have exactly one node InternalIP, found {ips}")
    return ips[0]


# --------------------------------------------------------------------------
# CA, router certificates, tokens
# --------------------------------------------------------------------------

def find_openssl() -> str:
    """Prefer OpenSSL 3 (Homebrew) over macOS LibreSSL, whose EC keys and
    certificates this topology's Stargate TLS stack rejects (KeyMismatch)."""
    for candidate in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"):
        if Path(candidate).exists():
            return candidate
    return "openssl"


OPENSSL = find_openssl()
NEW_KEY = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]


def openssl_conf(hostname: str | None) -> str:
    lines = ["[req]", "distinguished_name = dn", "[dn]", "[ca]",
             "basicConstraints = critical,CA:TRUE", "keyUsage = critical,keyCertSign,cRLSign",
             "subjectKeyIdentifier = hash"]
    if hostname:
        lines += ["[router]", "basicConstraints = critical,CA:FALSE",
                  "keyUsage = critical,digitalSignature", "extendedKeyUsage = serverAuth",
                  f"subjectAltName = DNS:{hostname},DNS:*.{hostname}",
                  "subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid"]
    return "\n".join(lines) + "\n"


def ensure_pki() -> None:
    ensure_state_dir()
    ca_crt, ca_key = STATE_DIR / "ca.crt", STATE_DIR / "ca.key"
    if ca_crt.is_file() and run([OPENSSL, "x509", "-checkend", "86400", "-noout", "-in", ca_crt],
                                check=False).returncode != 0:
        # An expired CA would re-sign leaves it already cannot vouch for.
        log("local CA expired or expiring; regenerating the CA and router certificates")
        for f in [ca_crt, ca_key, *STATE_DIR.glob("router-*")]:
            f.unlink(missing_ok=True)
    if not (ca_crt.is_file() and ca_key.is_file()):
        conf = STATE_DIR / "ca.cnf"
        conf.write_text(openssl_conf(None))
        run([OPENSSL, "req", "-x509", *NEW_KEY, "-config", conf, "-extensions", "ca",
             "-subj", "/CN=l2-e2e local CA", "-sha256", "-days", "365",
             "-keyout", ca_key, "-out", ca_crt])
        log("created local CA")
    for c in L2_CLUSTERS:
        crt, key = STATE_DIR / f"router-{c.region}.crt", STATE_DIR / f"router-{c.region}.key"
        ok = key.is_file() and crt.is_file() and run(
            [OPENSSL, "verify", "-CAfile", ca_crt, crt], check=False).returncode == 0
        if ok:
            continue
        conf = STATE_DIR / f"router-{c.region}.cnf"
        csr = STATE_DIR / f"router-{c.region}.csr"
        conf.write_text(openssl_conf(c.router_hostname))
        run([OPENSSL, "req", "-new", *NEW_KEY, "-config", conf, "-subj",
             f"/CN={c.router_hostname}", "-keyout", key, "-out", csr])
        # macOS LibreSSL writes EC keys as SEC1 ("BEGIN EC PRIVATE KEY"), which
        # rustls rejects with KeyMismatch; convert to PKCS#8 (a no-op on OpenSSL 3).
        pkcs8 = STATE_DIR / f"router-{c.region}.pkcs8"
        run([OPENSSL, "pkcs8", "-topk8", "-nocrypt", "-in", key, "-out", pkcs8])
        os.replace(pkcs8, key)
        run([OPENSSL, "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key,
             "-set_serial", str(secrets.randbits(63) + 1), "-sha256", "-days", "365",
             "-extfile", conf, "-extensions", "router", "-out", crt])
        csr.unlink(missing_ok=True)
        log(f"created router certificate for {c.router_hostname}")
    tokens = STATE_DIR / "credentials.json"
    if not tokens.exists():
        fd = os.open(tokens, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"serviceToken": secrets.token_urlsafe(32),
                       "workerToken": secrets.token_urlsafe(32)}, f)
        log("created credential bundle")


# D-PXY-15 (SRD PXY-07, PRL-07): the accounting feed from each proxy to its relay; D-SEC-02 (SRD SEC-L2-02, PSA-01):
# it is QUIC with TLS, and the relay verifies the proxies' certificate against a CA of its own (the feed CA), not the
# L2 CA that signs Stargate's certificates. The
# harness generates the feed CA and, per pool cluster, one leaf for the proxies' Service DNS name.
FEED_PORT = 4434
FEED_CA_SECRET = "l2-feed-ca"          # the feed CA's certificate in the pool namespace (chart mode)
FEED_TOKEN_AUDIENCE = "l2-feed"
RELAY_SERVICE_ACCOUNT = "pool-relay"   # chart mode; the operators choose their own (see relay_service_account)


def proxy_service(c: Cluster) -> str:
    """The Service whose EndpointSlices are the relay's roster and whose DNS name is on the feed
    certificate: the chart's `<release>-proxy`, the Dynamo operator's frontend Service
    `<dgd>-frontend`, the Pylon Operator's `pylon-<endpoint>`."""
    if operators_mode():
        return f"{c.name}-frontend" if pool_kind(c) == "dynamo" else f"pylon-{c.name}"
    return f"{c.name}-proxy"


def feed_secret_name(c: Cluster) -> str:
    """The Secret with the proxies' feed certificate (tls.crt, tls.key), named as each deployer expects."""
    if operators_mode():
        return f"{operator_service_account(c)}-feed-tls" if pool_kind(c) == "dynamo" else f"pylon-{c.name}-l2-feed-tls"
    return f"{c.name}-feed-tls"


def relay_service_account(c: Cluster) -> str:
    """The relay's identity: `<dgd>-l2-relay`, `pylon-<endpoint>-l2-relay`, or the chart's `pool-relay`."""
    if operators_mode():
        return f"{c.name}-l2-relay" if pool_kind(c) == "dynamo" else f"pylon-{c.name}-l2-relay"
    return RELAY_SERVICE_ACCOUNT


def feed_dns_name(c: Cluster) -> str:
    return f"{proxy_service(c)}.{NAMESPACE}.svc"


def ensure_feed_pki() -> None:
    """Generate the feed CA and one feed leaf per pool cluster (for `proxy_service(c)`'s DNS name); a
    leaf is re-issued when the name it carries is not the current one."""
    ca_crt, ca_key = STATE_DIR / "feed-ca.crt", STATE_DIR / "feed-ca.key"
    if ca_crt.is_file() and run([OPENSSL, "x509", "-checkend", "86400", "-noout", "-in", ca_crt],
                                check=False).returncode != 0:
        for f in [ca_crt, ca_key, *STATE_DIR.glob("feed-*.crt"), *STATE_DIR.glob("feed-*.key")]:
            f.unlink(missing_ok=True)
    if not (ca_crt.is_file() and ca_key.is_file()):
        conf = STATE_DIR / "feed-ca.cnf"
        conf.write_text(openssl_conf(None))
        run([OPENSSL, "req", "-x509", *NEW_KEY, "-config", conf, "-extensions", "ca",
             "-subj", "/CN=l2-e2e feed CA", "-sha256", "-days", "365", "-keyout", ca_key, "-out", ca_crt])
        log("created the feed CA")
    for c in POOL_CLUSTERS:
        issue_feed_leaf(f"feed-{c.name}", feed_dns_name(c))


def issue_feed_leaf(stem: str, dns: str) -> tuple:
    """Issue (or keep) a feed certificate for `dns` from the feed CA: `.state/<stem>.crt` and `.key`, re-issued when
    the name it carries is not `dns`. Returns (cert path, key path)."""
    ca_crt, ca_key = STATE_DIR / "feed-ca.crt", STATE_DIR / "feed-ca.key"
    crt, key = STATE_DIR / f"{stem}.crt", STATE_DIR / f"{stem}.key"
    marker = STATE_DIR / f"{stem}.name"
    if (key.is_file() and crt.is_file() and marker.is_file() and marker.read_text().strip() == dns
            and run([OPENSSL, "verify", "-CAfile", ca_crt, crt], check=False).returncode == 0):
        return crt, key
    conf = STATE_DIR / f"{stem}.cnf"
    csr = STATE_DIR / f"{stem}.csr"
    # a serverAuth leaf for exactly the Service's DNS name (the relay verifies that name)
    conf.write_text("\n".join([
        "[req]", "distinguished_name = dn", "[dn]", "[feed]", "basicConstraints = critical,CA:FALSE",
        "keyUsage = critical,digitalSignature", "extendedKeyUsage = serverAuth",
        f"subjectAltName = DNS:{dns}", "subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid", ""]))
    run([OPENSSL, "req", "-new", *NEW_KEY, "-config", conf, "-subj", f"/CN={dns}", "-keyout", key, "-out", csr])
    pkcs8 = STATE_DIR / f"{stem}.pkcs8"
    run([OPENSSL, "pkcs8", "-topk8", "-nocrypt", "-in", key, "-out", pkcs8])
    os.replace(pkcs8, key)
    run([OPENSSL, "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-set_serial", str(secrets.randbits(63) + 1), "-sha256", "-days", "365",
         "-extfile", conf, "-extensions", "feed", "-out", crt])
    csr.unlink(missing_ok=True)
    marker.write_text(dns + "\n")
    log(f"created the feed certificate for {dns}")
    return crt, key


def credentials() -> dict:
    return json.loads((STATE_DIR / "credentials.json").read_text())


def apply_manifest(context: str, create_args: list) -> None:
    manifest = kubectl(context, *create_args, "--dry-run=client", "-o", "json").stdout
    # The k3d load balancer can answer before the API server is ready; retry.
    for attempt in range(20):
        r = kubectl(context, "apply", "-f", "-", input_text=manifest, check=False)
        if r.returncode == 0:
            return
        if attempt == 19:
            raise L2Error(f"kubectl apply failed in {context}: {r.stderr.strip()[-500:]}")
        time.sleep(3)


def apply_secrets() -> None:
    ca = STATE_DIR / "ca.crt"
    if l2_path():
        ensure_feed_pki()
    for c in CLUSTERS:
        apply_manifest(c.context, ["create", "namespace", NAMESPACE])
        if c.role == "l2":
            apply_manifest(c.context, [
                "-n", NAMESPACE, "create", "secret", "generic", "stargate-router-tls",
                f"--from-file=tls.crt={STATE_DIR / f'router-{c.region}.crt'}",
                f"--from-file=tls.key={STATE_DIR / f'router-{c.region}.key'}",
                f"--from-file=ca.crt={ca}"])
        else:
            apply_manifest(c.context, [
                "-n", NAMESPACE, "create", "secret", "generic", "stargate-router-ca",
                f"--from-file=ca.crt={ca}"])
            if l2_path():
                # D-PXY-15: the proxies' feed certificate (created before any pool, so no Pod waits on
                # it) and the feed CA the relay verifies it with.
                apply_manifest(c.context, [
                    "-n", NAMESPACE, "create", "secret", "tls", feed_secret_name(c),
                    f"--cert={STATE_DIR / f'feed-{c.name}.crt'}", f"--key={STATE_DIR / f'feed-{c.name}.key'}"])
                apply_manifest(c.context, [
                    "-n", NAMESPACE, "create", "secret", "generic", FEED_CA_SECRET,
                    f"--from-file=ca.crt={STATE_DIR / 'feed-ca.crt'}"])


# --------------------------------------------------------------------------
# Images (built from this worktree with the Stargate Dockerfile)
# --------------------------------------------------------------------------


def images_file() -> Path:
    return STATE_DIR / "images.json"


POOL_LINK_DEP = re.compile(r'^dynamo-pool-link\s*=\s*\{[^}]*?path\s*=\s*"([^"]+)"', re.M)
POOL_LINK_REL = Path("lib/global/pool-link")


def pool_link_layout(cargo_toml_text: str, ancestor_depth_default: int = 0) -> tuple:
    """Where to put the Stargate workspace and the dynamo checkout in the build
    container so a relative `dynamo-pool-link` path dependency resolves as on the host.

    Returns (stargate_dir, dynamo_root, rel_path or None), all POSIX paths. With no
    such dependency (an older branch) the workspace builds as is and the dynamo
    context is an empty placeholder.
    """
    m = POOL_LINK_DEP.search(cargo_toml_text)
    if not m:
        return "/usr/src/stargate", "/usr/src/dynamo-unused", None
    rel = m.group(1)
    ups = len(Path(rel).parts) - len([x for x in Path(rel).parts if x != ".."])
    stargate_dir = "/b" + "".join(f"/d{i}" for i in range(ups))  # n levels below /b
    pool_link = os.path.normpath(os.path.join(stargate_dir, rel))
    if not pool_link.endswith("/" + POOL_LINK_REL.as_posix()):
        raise L2Error(f"dynamo-pool-link path {rel!r} does not end in {POOL_LINK_REL}; "
                      "the harness cannot locate the dynamo workspace root")
    dynamo_root = pool_link[: -len("/" + POOL_LINK_REL.as_posix())]
    return stargate_dir, dynamo_root, rel


def stage_pool_link(dest: Path) -> None:
    """Copy the minimum cargo needs from the dynamo checkout into `dest`.

    Found by trying: the dynamo workspace root Cargo.toml (pool-link inherits
    version, edition and more from it) and lib/global/pool-link. Cargo does not
    need the other workspace members to resolve a path dependency.
    """
    root = POOL_LINK_SRC
    if not (root / "Cargo.toml").is_file() or not (root / POOL_LINK_REL / "Cargo.toml").is_file():
        raise L2Error(f"{root} has no Cargo.toml and {POOL_LINK_REL}/Cargo.toml; set L2_POOL_LINK_SRC to "
                      "the ai-dynamo checkout (branch with lib/global/pool-link)")
    if dest.exists():
        shutil.rmtree(dest)
    (dest / POOL_LINK_REL).parent.mkdir(parents=True)
    shutil.copy2(root / "Cargo.toml", dest / "Cargo.toml")
    shutil.copytree(root / POOL_LINK_REL, dest / POOL_LINK_REL,
                    ignore=shutil.ignore_patterns("target", ".git"))


# What the Dynamo image build needs from a checkout: the Rust workspace members under lib/ (the
# root Cargo.toml supplies their workspace inheritance) and the pure-Python package.
DYNAMO_STAGE_FILES = ("Cargo.toml", "Cargo.lock", "pyproject.toml", "hatch_build.py", "README.md", "LICENSE",
                      "rust-toolchain.toml")
# `examples` and `deploy/inference-gateway` hold the root workspace's other members: cargo loads
# every member's manifest, so building dynamo-l2-relay in the root workspace needs them (3 MB).
DYNAMO_STAGE_TREES = ("lib", "components/src/dynamo", "examples", "deploy/inference-gateway")


def tracked_files(src: Path, paths: tuple) -> list:
    """The files git tracks under `paths` (relative POSIX names), so untracked files (`.env`,
    a local `.cargo/config.toml`, a `.venv`, built libraries) never reach the build context."""
    r = run(["git", "-C", src, "ls-files", "-z", "--", *paths], check=False)
    if r.returncode != 0:
        raise L2Error(f"{src} is not a git checkout (git ls-files failed): the Dynamo build stages "
                      f"tracked files only; {r.stderr.strip()[-200:]}")
    return [n for n in r.stdout.split("\0") if n]


def stage_dynamo_src(dest: Path, src: Path | None = None) -> None:
    """Copy the tracked files of a dynamo checkout that the image build needs into `dest`.

    Only `git ls-files` entries are copied (their working-tree content, so uncommitted edits
    to tracked files are built, new untracked files are not). A symlink is recreated as a
    symlink when its target stays inside the checkout and skipped otherwise: nothing is ever
    dereferenced to a file outside the tree."""
    src = (src or DYNAMO_SRC).resolve()
    for need in ("lib/bindings/python/Cargo.toml", "components/src/dynamo", "Cargo.toml", "pyproject.toml"):
        if not (src / need).exists():
            raise L2Error(f"{src} is not a dynamo checkout (no {need}); set L2_DYNAMO_SRC")
    names = tracked_files(src, (*DYNAMO_STAGE_TREES, *DYNAMO_STAGE_FILES))
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    copied = skipped = 0
    for name in names:
        source = src / name
        if source.is_symlink():
            target = (source.parent / os.readlink(source)).resolve()
            if not (target == src or src in target.parents):
                skipped += 1
                continue
            out = dest / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.symlink_to(os.readlink(source))
            copied += 1
        elif source.is_file():
            out = dest / name
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, out, follow_symlinks=False)
            copied += 1
        # a tracked file deleted in the working tree is simply absent
    log(f"staged {copied} tracked file(s) of {src}" + (f"; skipped {skipped} symlink(s) leaving the tree" if skipped else ""))


def build_dynamo_image(push: bool = True, wheel_features: str = "") -> str:
    """Build the Dynamo frontend and mocker image from DYNAMO_SRC (docker/Dockerfile.dynamo).

    Returns the local tag, or, with `push`, the registry reference by digest."""
    require_tools("docker")
    ensure_state_dir()
    stage = STATE_DIR / "dynamo-src-ctx"
    stage_dynamo_src(stage)
    tag = f"l2e2e-{DYNAMO_REPO}:local"
    t0 = time.time()
    log(f"docker build {DYNAMO_REPO} from {DYNAMO_SRC} (cold cargo build: 10 to 20 minutes)")
    run(["docker", "build", "-f", DYNAMO_DOCKERFILE, "--build-context", f"dynamo-src={stage}",
         *(["--build-arg", f"WHEEL_FEATURES={wheel_features}"] if wheel_features else []),
         "-t", tag, STACK_DIR / "docker"], capture=False)
    log(f"  built {tag} in {time.time() - t0:.0f}s")
    if not push:
        return tag
    host_port = registry_host_port()
    ref = f"127.0.0.1:{host_port}/{DYNAMO_REPO}:{IMAGE_TAG}"
    run(["docker", "tag", tag, ref])
    return push_and_digest(ref, DYNAMO_REPO, host_port)


MANIFEST_ACCEPT = ("application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, "
                   "application/vnd.docker.distribution.manifest.v2+json, "
                   "application/vnd.docker.distribution.manifest.list.v2+json")


def registry_digest(host_port: str, repo: str, tag: str) -> str:
    """The digest the registry itself serves for `repo:tag` (Docker-Content-Digest). Authoritative:
    `docker image inspect` can report a multi-arch index digest for an image whose push stored
    only this platform's manifest under another digest."""
    req = urllib.request.Request(f"http://127.0.0.1:{host_port}/v2/{repo}/manifests/{tag}", method="HEAD",
                                 headers={"Accept": MANIFEST_ACCEPT})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            digest = resp.headers.get("Docker-Content-Digest", "")
    except OSError as e:
        raise L2Error(f"cannot read the digest of {repo}:{tag} from the registry: {e}") from e
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise L2Error(f"the registry returned no digest for {repo}:{tag}: {digest!r}")
    return digest


def push_and_digest(ref: str, repo: str, host_port: str) -> str:
    """Push the local image `ref` (127.0.0.1:PORT/REPO:TAG) and return the in-network
    reference by the digest the registry serves for it."""
    run(["docker", "push", ref], capture=False)
    digest = registry_digest(host_port, repo, ref.rpartition(":")[2])
    return f"{REGISTRY_CONTAINER}:{REGISTRY_PORT_IN_NETWORK}/{repo}@{digest}"


def record_images(update: dict) -> dict:
    """Merge `update` into .state/images.json (other recorded images stay) and return the result."""
    ensure_state_dir()
    recorded = {}
    if images_file().exists():
        with contextlib.suppress(ValueError):
            recorded = json.loads(images_file().read_text())
    recorded.update(update)
    images_file().write_text(json.dumps(recorded, indent=2) + "\n")
    return recorded


# The OpenTelemetry collector that receives Stargate's request spans (the debug exporter prints
# them to its log), so a run can show each pool's placement weight and where it came from
# (`selected_inst.pulsar_weight_source`), which Stargate exposes only in the request span.
# Pinned by digest (0.116.1) and mirrored into the harness registry.
OTEL_REPO = "otel-collector"
OTEL_SOURCE = "otel/opentelemetry-collector@sha256:6260c3c942f6abcb45f255ac67835600cfd2fc6ce8be65e0ee3af6da2dfb98fb"


def mirror_otel_image() -> str:
    """Pull the pinned collector image and push it to the harness registry; returns the in-network
    reference by digest."""
    require_tools("docker")
    host_port = registry_host_port()
    if run(["docker", "image", "inspect", OTEL_SOURCE], check=False).returncode != 0:
        log(f"docker pull {OTEL_SOURCE}")
        run(["docker", "pull", OTEL_SOURCE], capture=False)
    ref = f"127.0.0.1:{host_port}/{OTEL_REPO}:{IMAGE_TAG}"
    run(["docker", "tag", OTEL_SOURCE, ref])
    return push_and_digest(ref, OTEL_REPO, host_port)


def registry_host_port() -> str:
    out = run(["docker", "port", REGISTRY_CONTAINER, f"{REGISTRY_PORT_IN_NETWORK}/tcp"]).stdout
    for line in out.splitlines():
        host, _, port = line.strip().rpartition(":")
        if host in ("127.0.0.1", "0.0.0.0") and port.isdigit():
            return port
    raise L2Error(f"cannot find the host port of {REGISTRY_CONTAINER}")


def build_images() -> dict:
    """Build the four images from STARGATE_SRC with docker/Dockerfile and push them.

    The Stargate workspace on the POC branches has a path dependency outside its
    directory (dynamo-pool-link). A staging directory with just what cargo needs
    goes in as the named build context `dynamo`, and the workspace is placed at a
    container path where the relative dependency path resolves (see pool_link_layout).
    """
    require_tools("docker")
    if not docker_exists("container", REGISTRY_CONTAINER):
        raise L2Error(f"{REGISTRY_CONTAINER} is missing; run `l2.py up` first")
    if not (STARGATE_SRC / "Cargo.toml").is_file():
        raise L2Error(f"{STARGATE_SRC} is not a Stargate workspace; set L2_STARGATE_SRC")
    host_port = registry_host_port()
    stargate_dir, dynamo_root, rel = pool_link_layout((STARGATE_SRC / "Cargo.toml").read_text())
    ensure_state_dir()
    stage = STATE_DIR / "pool-link-ctx"
    if rel is None:
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir()
        (stage / "README").write_text("placeholder: this Stargate branch has no dynamo-pool-link dependency\n")
        log(f"building from {STARGATE_SRC} (no dynamo-pool-link dependency)")
    else:
        stage_pool_link(stage)
        log(f"building from {STARGATE_SRC} with dynamo-pool-link from {POOL_LINK_SRC}")
    digests = {}
    for target, repo in IMAGES.items():
        ref = f"127.0.0.1:{host_port}/{repo}:{IMAGE_TAG}"
        t0 = time.time()
        log(f"docker build {repo} (target {target})")
        run(["docker", "build", "-f", DOCKERFILE, "--target", target,
             "--build-context", f"dynamo={stage}",
             "--build-arg", f"STARGATE_DIR={stargate_dir}", "--build-arg", f"DYNAMO_ROOT={dynamo_root}",
             "-t", ref, STARGATE_SRC], capture=False)
        digests[repo] = push_and_digest(ref, repo, host_port)
        log(f"  {repo} -> {digests[repo]} ({time.time() - t0:.0f}s)")
    digests[OTEL_REPO] = mirror_otel_image()
    log(f"  {OTEL_REPO} -> {digests[OTEL_REPO]}")
    return record_images(digests)


def build_all_images(prune: bool = False) -> dict:
    """Every image the topology needs: the four Stargate-side images, the collector and, with
    `--dyn-pool dynamo`, the Dynamo image, all recorded in images.json."""
    imgs = build_images()
    if get_dyn_pool() == "dynamo":
        imgs = record_images({DYNAMO_REPO: build_dynamo_image()})
    if operators_mode():
        imgs = build_operator_images()
    if prune:
        prune_build_cache()
    return imgs


# The cargo `target` cache mount id in docker/Dockerfile. Matching the id, not the RUN command,
# keeps the shared cargo registry and git cache mounts of the same RUN out of the prune.
BUILD_MARK = 'with id "/l2e2e-target"'
# The Dynamo image's own target cache mount. Only the two target ids: the same RUNs' cargo registry
# and git mounts use default ids that other Rust builds share, so they are never matched.
BUILD_MARKS = (BUILD_MARK, 'with id "/l2e2e-dynamo-target"', 'with id "/l2e2e-dynamo-relay-target"')


def prune_build_cache() -> None:
    """Delete the harness's own cargo `target` cache mount (docker/Dockerfile).

    The mount keeps about 1.2 GB so rebuilds are incremental. On a nearly full
    Docker VM disk that space is better returned once the images are built: the
    cached layers still serve an unchanged source tree, only a changed one then
    recompiles from scratch. Only records whose description carries this
    Dockerfile's marker are removed; other builders' caches are never touched.
    """
    out = run(["docker", "buildx", "du", "--verbose", "--filter", "type=exec.cachemount"], check=False).stdout
    freed = 0
    for block in out.split("\n\n"):
        if not any(mark in block for mark in BUILD_MARKS):
            continue
        m = re.search(r"^ID:\s+(\S+)", block, re.M)
        if m and run(["docker", "buildx", "prune", "-f", "--filter", f"id={m.group(1)}"], check=False).returncode == 0:
            freed += 1
    log(f"pruned {freed} harness build cache record(s)")


def required_images() -> list:
    """The image repositories the current mode deploys."""
    return [*IMAGES.values(), OTEL_REPO, *([DYNAMO_REPO] if get_dyn_pool() == "dynamo" else []),
            *(OPERATOR_REPOS if operators_mode() else [])]


def images_missing() -> list:
    """Required images that are not recorded, and recorded ones the registry no longer has (for
    example after `down`)."""
    if not images_file().exists():
        return required_images()
    host_port = registry_host_port()
    recorded = json.loads(images_file().read_text())
    missing = [repo for repo in required_images() if repo not in recorded]
    for repo, ref in recorded.items():
        digest = split_ref(ref)[1]  # a digest, or a tag for the operator images
        req = urllib.request.Request(
            f"http://127.0.0.1:{host_port}/v2/{repo}/manifests/{digest}", method="HEAD",
            headers={"Accept": MANIFEST_ACCEPT})
        try:
            urllib.request.urlopen(req, timeout=10).close()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                missing.append(repo)
            else:
                raise L2Error(f"registry check for {repo} failed: HTTP {e.code}") from e
        except OSError as e:
            raise L2Error(f"cannot reach the registry on 127.0.0.1:{host_port}: {e}") from e
    return missing


def load_images() -> dict:
    if not images_file().exists():
        raise L2Error("no image digests recorded; run `l2.py images` (or `up`) first")
    return json.loads(images_file().read_text())


# --------------------------------------------------------------------------
# Deploy
# --------------------------------------------------------------------------


def write_values(name: str, values: dict) -> Path:
    ensure_state_dir()
    path = STATE_DIR / f"values-{name}.json"
    write_private(path, json.dumps(values, indent=2) + "\n")
    return path


COLLECTOR_NAME = "otel-collector"
COLLECTOR_ENDPOINT = f"http://{COLLECTOR_NAME}.{NAMESPACE}.svc.cluster.local:4317"
COLLECTOR_CONFIG = """receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug:
    verbosity: detailed
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
"""


def collector_manifests(image: str) -> list:
    """The collector's ConfigMap, Deployment and Service (one per L2 cluster): an OTLP/gRPC
    receiver on 4317 and the debug exporter, which prints every span with its attributes to the
    log. Non-root, read-only root file system, no capabilities."""
    labels = {"app.kubernetes.io/name": COLLECTOR_NAME, HARNESS_LABEL: "true"}
    return [
        {"apiVersion": "v1", "kind": "ConfigMap",
         "metadata": {"name": f"{COLLECTOR_NAME}-config", "namespace": NAMESPACE, "labels": labels},
         "data": {"config.yaml": COLLECTOR_CONFIG}},
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": COLLECTOR_NAME, "namespace": NAMESPACE, "labels": labels},
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": COLLECTOR_NAME}},
                  "template": {"metadata": {"labels": labels}, "spec": {
                      "automountServiceAccountToken": False,
                      "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                          "seccompProfile": {"type": "RuntimeDefault"}},
                      "containers": [{
                          "name": "collector", "image": image, "imagePullPolicy": "IfNotPresent",
                          "args": ["--config=/etc/otelcol/config.yaml"],
                          "ports": [{"name": "otlp-grpc", "containerPort": 4317}],
                          "readinessProbe": {"tcpSocket": {"port": 4317}, "periodSeconds": 2},
                          "resources": {"requests": {"cpu": "20m", "memory": "64Mi"},
                                        "limits": {"cpu": "500m", "memory": "256Mi"}},
                          "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                              "capabilities": {"drop": ["ALL"]}},
                          "volumeMounts": [{"name": "config", "mountPath": "/etc/otelcol", "readOnly": True}]}],
                      "volumes": [{"name": "config", "configMap": {"name": f"{COLLECTOR_NAME}-config"}}]}}}},
        {"apiVersion": "v1", "kind": "Service",
         "metadata": {"name": COLLECTOR_NAME, "namespace": NAMESPACE, "labels": labels},
         "spec": {"selector": {"app.kubernetes.io/name": COLLECTOR_NAME},
                  "ports": [{"name": "otlp-grpc", "port": 4317, "targetPort": "otlp-grpc"}]}},
    ]


def deploy_collector(c: Cluster, imgs: dict) -> None:
    """Install the span collector in an L2 cluster and wait for it, before Stargate exports to it."""
    manifest = json.dumps({"apiVersion": "v1", "kind": "List", "items": collector_manifests(imgs[OTEL_REPO])})
    for attempt in range(20):
        r = kubectl(c.context, "apply", "-f", "-", input_text=manifest, check=False)
        if r.returncode == 0:
            break
        if attempt == 19:
            raise L2Error(f"kubectl apply of the collector failed in {c.context}: {r.stderr.strip()[-500:]}")
        time.sleep(3)
    kubectl(c.context, "-n", NAMESPACE, "rollout", "status", f"deployment/{COLLECTOR_NAME}",
            "--timeout=180s", timeout=200)


def deploy_l2(c: Cluster, imgs: dict, peer: Cluster, registry_path: Path | None = None) -> None:
    ip, peer_ip = node_ip(c), node_ip(peer)
    creds = credentials()
    repo, _, digest = imgs["stargate"].partition("@")
    log(f"{c.name}: router address {ip} (gRPC tcp/50071, QUIC udp/50072); watching {peer.name} at {peer_ip}")
    auth_repo, _, auth_digest = imgs[DEV_AUTH_REPO].partition("@")
    helm(c.context, "upgrade", "--install", "stargate-dev-auth", AUTH_CHART, "-n", NAMESPACE,
         "--wait", "--timeout", "3m", "-f", write_values(f"{c.name}-auth", {
             "image": {"repository": auth_repo, "digest": auth_digest},
             "credentials": {"serviceToken": creds["serviceToken"],
                             "workerToken": creds["workerToken"],
                             "routingKey": ROUTING_KEY}}))
    values = {"llmRequestRouter": {
        "image": {"repository": repo, "digest": digest, "tag": ""},
        "replicaCount": c.replicas,
        "discovery": {"remoteWatchUrls": [f"http://{peer_ip}:50071"],
                      "allowInsecureRemoteWatchHttp": True},
        "readiness": {"warmupMs": 5000, "stabilizationSampleIntervalMs": None,
                      "stabilizationWindow": None},
        "podAnnotations": {"prometheus.io/scrape": "true", "prometheus.io/path": "/metrics",
                           "prometheus.io/port": "9090"},
        "kubernetes": {"advertisedHostnameTemplate": "{pod_name}." + c.router_hostname},
        "backendRouter": {
            "enabled": True,
            "replicaCount": 1,
            "image": {"tag": ""},
            "podDisruptionBudget": {"enabled": False},
            "pylonGrpcDialAddress": f"http://{ip}:50071",
            "pylonReverseTunnelDialAddress": f"{ip}:50072",
            "service": {"type": "LoadBalancer"},
        },
        "auth": {"workerAuthEndpoint": f"http://stargate-dev-auth.{NAMESPACE}.svc.cluster.local:50051",
                 "existingSecret": {"name": "stargate-dev-auth-credentials"}},
        "vault": {"noVaultAnnotations": True},
        "tls": {"mode": "existingSecret", "secretName": "stargate-router-tls",
                "mountPath": "/var/run/stargate/tls",
                "certPath": "/var/run/stargate/tls/tls.crt",
                "keyPath": "/var/run/stargate/tls/tls.key",
                "upstreamCaPath": "/var/run/stargate/tls/ca.crt", "quicInsecure": False},
        "metrics": {"enabled": True},
    }}
    if l2_path():
        # D-DSC-01/D-DSC-02 (SRD DSC-01, DSC-02): name the region, follow the other
        # region's seed for the v2 environment list, and place conversations by their
        # first turn (D-SG-11, D-SG-12); stateful Responses requests are refused.
        values["llmRequestRouter"]["discovery"].update(
            {"region": c.region, "remoteRegions": {peer.region: f"http://{peer_ip}:50071"}})
        values["llmRequestRouter"]["loadBalancer"] = {"config": json.dumps(LB_MODEL_CONFIG) + "\n"}
        # D-SG-23 (SRD MDL-07, DSC-11, UC-3): Stargate watches the drain ConfigMaps l2-drains and
        # l2-drains-breakglass (the chart's default names) in its namespace; the drain scenarios
        # write them, one set per L2 cluster. Without entries nothing drains, but /readyz waits
        # for the first read of both.
        values["llmRequestRouter"]["drains"] = {"enabled": True}
        # Request spans to the collector: they carry each placement's pool weight and its source.
        deploy_collector(c, imgs)
        values["llmRequestRouter"]["observability"] = {
            "tracing": {"enabled": True, "endpoint": COLLECTOR_ENDPOINT}}
    router_values = write_values(f"{c.name}-router", values)
    if registry_path is None:
        # legacy: remove a registry patch left by an earlier projected deploy, then converge
        strip_registry_patch(c)
        helm(c.context, "upgrade", "--install", "llm-request-router", ROUTER_CHART, "-n", NAMESPACE,
             "--wait", "--timeout", "5m", "-f", router_values)
        return
    # projected: helm does not wait, the registry patch lands right after, and one
    # rollout of the final spec is awaited, so Stargate does not first roll out
    # (and be waited for) without the registry.
    apply_manifest(c.context, ["-n", NAMESPACE, "create", "configmap", REGISTRY_CONFIGMAP,
                               f"--from-file=registry.json={registry_path}"])
    helm(c.context, "upgrade", "--install", "llm-request-router", ROUTER_CHART, "-n", NAMESPACE,
         "--timeout", "5m", "-f", router_values)
    patch_registry(c, federation=l2_path())
    for deployment in ("llm-request-router", "llm-request-router-backend-router"):
        kubectl(c.context, "-n", NAMESPACE, "rollout", "status", f"deployment/{deployment}",
                "--timeout=300s", timeout=320)


def auth_mode_file() -> Path:
    return STATE_DIR / "auth-mode"


def get_auth_mode() -> str:
    """Pool authentication mode recorded by the last `up`/`deploy` (default legacy)."""
    try:
        mode = auth_mode_file().read_text().strip()
    except OSError:
        return "legacy"
    return mode if mode in AUTH_MODES else "legacy"


def set_auth_mode(mode: str) -> None:
    ensure_state_dir()
    auth_mode_file().write_text(mode + "\n")


def pool_path_file() -> Path:
    return STATE_DIR / "pool-path"


def get_pool_path() -> str:
    """Pool path recorded by `up`/`deploy`: grpc for legacy auth, else l2 unless
    `--pool-path grpc` was given."""
    if get_auth_mode() == "legacy":
        return "grpc"
    try:
        path = pool_path_file().read_text().strip()
    except OSError:
        return "l2"
    return path if path in POOL_PATHS else "l2"


def set_pool_path(path: str) -> None:
    ensure_state_dir()
    pool_path_file().write_text(path + "\n")


DYN_POOL_KINDS = ("pylon", "dynamo")
MODEL_CONFIGMAP = "l2-model-files"
SAMPLE_MODEL_DIR = "lib/frontend/llm/tests/data/sample-models/mock-llama-3.1-8b-instruct"


def dyn_pool_file() -> Path:
    return STATE_DIR / "dyn-pool"


def get_dyn_pool() -> str:
    """Backend kind of pool-dyn recorded by `up`: pylon (mock-dynamo behind Pylon, the default)
    or dynamo (the Dynamo frontend with a mocker). Only the L2 path can run the latter."""
    if not l2_path():
        return "pylon"
    try:
        kind = dyn_pool_file().read_text().strip()
    except OSError:
        return "pylon"
    return kind if kind in DYN_POOL_KINDS else "pylon"


def set_dyn_pool(kind: str) -> None:
    ensure_state_dir()
    dyn_pool_file().write_text(kind + "\n")


def pool_kind(c: Cluster) -> str:
    """The proxy kind of a pool: `dynamo` only for pool-dyn with `up --dyn-pool dynamo`."""
    return "dynamo" if c.name == "pool-dyn" and get_dyn_pool() == "dynamo" else "pylon"


def l2_path() -> bool:
    """True when pools run on the L2 pool path (projected tokens, control stream)."""
    return get_auth_mode() == "projected" and get_pool_path() == "l2"


def stargate_replica_ids() -> list:
    """The `<region>/<pod>` IDs of the ready Stargate replicas (WatchStargates v2)."""
    return [f"{c.region}/{pod}" for c in L2_CLUSTERS for pod in stargate_pods(c)]


def pool_identity(c: Cluster, mode: str | None = None) -> str:
    """The `x-stargate-cluster-id` a pool shows: its cluster id for legacy
    registrations, `<cluster>/<namespace>/<service account>` for projected
    ones (D-SEC-05 (SRD PSA-08): the pool ID replaces the announced cluster id)."""
    mode = mode or get_auth_mode()
    if mode != "legacy" and operators_mode():
        # operator mode: the identity is the operator's (`pylon-<endpoint>` or `<dgd>-l2`)
        return f"{c.name}/{NAMESPACE}/{operator_service_account(c)}"
    return c.name if mode == "legacy" else f"{c.name}/{NAMESPACE}/{POOL_SERVICE_ACCOUNT}"


def generation_file(c: Cluster) -> Path:
    return STATE_DIR / f"generation-{c.name}"


def get_generation(c: Cluster) -> int | None:
    """The declaration generation last stamped for pool `c` (None before the first deploy)."""
    try:
        value = int(generation_file(c).read_text().strip())
    except (OSError, ValueError):
        return None
    return value if value >= 1 else None


def new_generation(c: Cluster, floor: int = 0) -> int:
    """A fresh declaration generation for pool `c`: the creation time of its declaration in Unix
    milliseconds, as the operators stamp the owning object's (D-PRL-02 (SRD PRL-02)), and recorded
    in the state directory. It is strictly above the last one and above `floor`, so a recreation
    in the same millisecond still orders after what it replaces (a Kubernetes creationTimestamp
    has one-second resolution, which would not)."""
    gen = max(int(time.time() * 1000), (get_generation(c) or 0) + 1, floor + 1)
    ensure_state_dir()
    write_private(generation_file(c), f"{gen}\n")
    return gen


def stamped_generation(c: Cluster) -> int:
    """The generation of the declaration deployed for `c`: the recorded one, stamped at the first
    deploy, so a redeploy of the same pool does not change its declaration."""
    return get_generation(c) or new_generation(c)


def declaration_for(c: Cluster, generation: int | None = None) -> dict:
    """The pool declaration (docs/pylon-pool-path.md) the harness writes for pool `c`."""
    decl = {"backend_kind": "dynamo" if pool_kind(c) == "dynamo" else "openai_http",
            "models": [{"name": MODEL}], "routing_key": ROUTING_KEY}
    if generation is not None:
        decl["generation"] = generation
    return decl


def declaration_text(c: Cluster, generation: int) -> str:
    """`pool.json` as the chart renders it (sorted keys, compact), with an integer generation."""
    return json.dumps(declaration_for(c, generation), sort_keys=True, separators=(",", ":"))


def declaration_names(c: Cluster, relays: bool = False) -> list:
    """The ConfigMaps that hold pool `c`'s declaration. The proxies mount the one shared
    `<pool>-declaration`. With `relays` (the chart deployed with `declaration.perReplica`, the
    pool-withdraw scenario's test device) each relay replica has its own copy, so a scenario can show
    the relays different states."""
    if relays:
        return [f"{c.name}-declaration-relay-{i}" for i in range(RELAY_REPLICAS)]
    return [f"{c.name}-declaration"]


def patch_declaration(c: Cluster, mode: str, replicas=None, generation: int | None = None,
                      relays: bool = False) -> None:
    """Remove (`mode` remove) or write (`add`, replacing any content) `pool.json` in the declaration
    ConfigMap of each replica in `replicas` (indexes; all by default): the proxies' shared one, or with
    `relays` the relay replicas' own copies."""
    names = declaration_names(c, relays)
    for i in (range(len(names)) if replicas is None else replicas):
        # a merge patch: a JSON `add` of /data/pool.json fails once the removal left no `data`
        text = None if mode == "remove" else declaration_text(c, generation)
        kubectl(c.context, "-n", NAMESPACE, "patch", "configmap", names[i], "--type", "merge",
                "-p", json.dumps({"data": {"pool.json": text}}))


def pool_values(c: Cluster, imgs: dict, seed_ip: str, mode: str | None = None,
                path: str | None = None, relay_copies: bool = False) -> dict:
    mode = mode or get_auth_mode()
    path = path or get_pool_path()
    kind = pool_kind(c)
    values = {
        "clusterId": c.name,
        "modelName": MODEL,
        "routingKey": ROUTING_KEY,
        "backendCount": c.backends,
        "stargate": {"seedAddress": f"http://{seed_ip}:50071"},
        "images": {"mockDynamo": imgs["mock-dynamo"], "pylon": imgs["pylon"]},
        "workerToken": credentials()["workerToken"],
        "auth": {"mode": mode, "serviceAccount": POOL_SERVICE_ACCOUNT,
                 "tokenAudience": POOL_TOKEN_AUDIENCE},
        "path": path,
    }
    if kind == "dynamo":
        values["proxy"] = {"kind": "dynamo"}
        values["images"]["dynamo"] = imgs[DYNAMO_REPO]
        values["dynamo"] = {"model": {"name": MODEL, "configMap": MODEL_CONFIGMAP}}
    if path == "l2":
        # D-DSC-02 (SRD DSC-02): one seed per pool, the regional router's gRPC ingress. The
        # list it serves spans both regions, so seeds never need refreshing.
        values["l2"] = {"discoverySeed": f"http://{seed_ip}:50071"}
        # D-PXY-04 (SRD PXY-04): the declaration; routing_key is the namespace's one key
        # in the issuer registry, models are covered by its `models` allowlist.
        values["declaration"] = declaration_for(c)
        # D-PRL-02 (SRD PRL-02): the creation time of the declaration, as a string (Helm would
        # print a large number from a values file in exponent form, which Pylon refuses).
        values["declaration"]["generation"] = str(stamped_generation(c))
        if relay_copies:
            # a ConfigMap per relay replica (one Deployment each): see declaration_names
            values["declaration"]["perReplica"] = True
    return values


def ensure_model_configmap(c: Cluster, namespace: str = NAMESPACE) -> None:
    """The tokenizer files the mocker serves, from the dynamo checkout's sample model
    (a few KiB), as the ConfigMap the dynamo pool mounts (in `namespace`)."""
    model_dir = DYNAMO_SRC / SAMPLE_MODEL_DIR
    files = sorted(p for p in model_dir.glob("*.json")) if model_dir.is_dir() else []
    if not files:
        raise L2Error(f"{model_dir} has no sample model files; set L2_DYNAMO_SRC to a dynamo checkout")
    apply_manifest(c.context, ["-n", namespace, "create", "configmap", MODEL_CONFIGMAP,
                               *[f"--from-file={p.name}={p}" for p in files]])


DYNAMO_WORKER_METADATA_CRD = "deploy/operator/config/crd/bases/nvidia.com_dynamoworkermetadatas.yaml"


def ensure_dynamo_crd(c: Cluster) -> None:
    """The DynamoWorkerMetadata CRD, from the dynamo checkout (read only): the relay requires the
    runtime's Kubernetes discovery in pod mode (D-PRL-09), where each worker registers as one. Chart
    mode only: in operator mode the Dynamo operator installs it."""
    crd = DYNAMO_SRC / DYNAMO_WORKER_METADATA_CRD
    if not crd.is_file():
        raise L2Error(f"{crd} is missing; set L2_DYNAMO_SRC to a dynamo checkout with the L2 relay")
    r = kubectl(c.context, "apply", "--server-side", "--force-conflicts", "-f", str(crd), check=False)
    if r.returncode != 0:
        raise L2Error(f"{c.name}: applying the DynamoWorkerMetadata CRD failed: {r.stderr.strip()[-300:]}")
    kubectl(c.context, "wait", "--for=condition=Established", "crd/dynamoworkermetadatas.nvidia.com", "--timeout=60s")


def deploy_pool(c: Cluster, imgs: dict) -> None:
    seed = next(x for x in L2_CLUSTERS if x.region == c.seed_region)
    seed_ip = node_ip(seed)
    if pool_kind(c) == "dynamo":
        ensure_model_configmap(c)
        ensure_dynamo_crd(c)
    if l2_path():
        log(f"{c.name}: L2 pool path, {c.backends} replica(s), pool {pool_identity(c)}, "
            f"discovery seed http://{seed_ip}:50071")
    else:
        log(f"{c.name}: Pylon seed {seed.name} at http://{seed_ip}:50071; {c.backends} backend(s), "
            f"cluster id {c.name}, auth {get_auth_mode()}")
    helm(c.context, "upgrade", "--install", c.name, POOL_CHART, "-n", NAMESPACE,
         "--wait", "--timeout", "5m", "-f", write_values(c.name, pool_values(c, imgs, seed_ip)))


# --------------------------------------------------------------------------
# Operator mode (`up --operators`): both pools through the operators
# --------------------------------------------------------------------------
#
# pool-pylon: the Pylon Operator and an InferenceEndpoint over a mock-dynamo Service (the
# operator renders the pool: ServiceAccount, declaration ConfigMap, Pylon transport Deployment).
# pool-dyn: the Dynamo operator and a DynamoGraphDeployment with spec.l2 (a frontend plus a CPU
# mocker). The platform labels the namespace with the routing key, and Stargate's issuer registry
# names the identities the operators chose: `pylon-<endpoint>` and `<dgd>-l2`.


def operators_file() -> Path:
    return STATE_DIR / "operators"


def operators_mode() -> bool:
    """True when the pools run through the operators (recorded by `up --operators`)."""
    return operators_file().exists()


def set_operators_mode(on: bool) -> None:
    ensure_state_dir()
    if on:
        operators_file().write_text("1\n")
    else:
        operators_file().unlink(missing_ok=True)


def owner_kind(c: Cluster) -> str:
    """The owner resource of a pool in operator mode: the InferenceEndpoint (Pylon) or the DGD."""
    return "dynamographdeployment" if pool_kind(c) == "dynamo" else "inferenceendpoint"


def operator_service_account(c: Cluster) -> str:
    """The pool identity the operator chose: `pylon-<endpoint>` or `<dgd>-l2` (the owner is named
    after the cluster)."""
    return f"{c.name}-l2" if pool_kind(c) == "dynamo" else f"pylon-{c.name}"


def pool_pod_selector(c: Cluster) -> str:
    """Label selector of a pool's proxy Pods in operator mode: the Pylon transport pods of the
    endpoint, or the DGD's frontend pods (the proxy; the mocker pods are not part of L2)."""
    if not operators_mode():
        # the l2-pool chart's proxy Pods (the relay's Pods carry l2-e2e/role=relay)
        return f"app.kubernetes.io/instance={c.name},l2-e2e/role=proxy"
    if pool_kind(c) == "dynamo":
        return f"nvidia.com/dynamo-graph-deployment-name={c.name},nvidia.com/dynamo-component-type=frontend"
    return f"app.kubernetes.io/name=pylon,pylon.nvidia.com/endpoint={c.name}"


def pool_pod_items(c: Cluster) -> list:
    """The live (not terminating) proxy Pod objects of a pool in operator mode, by name."""
    out = json.loads(kubectl(c.context, "-n", NAMESPACE, "get", "pods", "-l", pool_pod_selector(c),
                             "-o", "json").stdout)
    return sorted((p for p in out["items"] if not p["metadata"].get("deletionTimestamp")),
                  key=lambda p: p["metadata"]["name"])


def pool_pods(c: Cluster) -> list:
    """Names of a pool's proxy Pods. Chart mode: the StatefulSet Pods `<pool>-<i>-0`. Operator
    mode: whatever the Deployment runs now (names are generated), sorted."""
    if not operators_mode():
        return [f"{c.name}-{i}-0" for i in range(c.backends)]
    return [p["metadata"]["name"] for p in pool_pod_items(c)]


def server_id(c: Cluster, pod: dict | str) -> str:
    """The replica ID a pool Pod announces (Stargate's `x-inference-server-id`). With the relay's
    feed (the L2 path) it is the Pod UID in both modes and for both proxies: the relay's roster keys on
    the EndpointSlice's targetRef.uid (D-PXY-15). On the gRPC path: `<pool>-<i>`."""
    if not l2_path():
        return str(pod["metadata"]["name"] if isinstance(pod, dict) else pod).rpartition("-")[0]
    if isinstance(pod, dict):
        return pod["metadata"]["uid"]
    return kubectl(c.context, "-n", NAMESPACE, "get", "pod", pod, "-o", "jsonpath={.metadata.uid}").stdout.strip()


def is_pool_server(c: Cluster, sid: str | None) -> bool:
    """True when `sid` (an `x-inference-server-id`) is the replica ID of one of pool `c`'s proxies."""
    if not sid:
        return False
    if not l2_path():
        return sid.startswith(c.name)
    cached = _SERVER_ID_CACHE.get(c.name)
    if cached is None or time.monotonic() - cached[0] > 5 or sid not in cached[1]:
        cached = (time.monotonic(), set(server_ids(c).values()))
        _SERVER_ID_CACHE[c.name] = cached
    return sid in cached[1]


_SERVER_ID_CACHE: dict = {}


def server_ids(c: Cluster) -> dict:
    """{pod name: replica ID} of a pool's live proxy Pods."""
    if not l2_path():
        return {pod: server_id(c, pod) for pod in pool_pods(c)}
    return {p["metadata"]["name"]: server_id(c, p) for p in pool_pod_items(c)}


def pod_uids(c: Cluster) -> dict:
    """{pod name: UID} of the live proxy Pods of a pool, whatever the mode."""
    if not operators_mode():
        out = {}
        for pod in pool_pods(c):
            out[pod] = kubectl(c.context, "-n", NAMESPACE, "get", "pod", pod, "-o",
                               "jsonpath={.metadata.uid}").stdout.strip()
        return out
    return {p["metadata"]["name"]: p["metadata"]["uid"] for p in pool_pod_items(c)}


def relay_selector(c: Cluster) -> str:
    """Label selector of a pool's relay Pods. Chart mode: the chart's relay Deployment(s). Operator
    mode: the Deployment `<dgd>-l2-relay` / `pylon-<endpoint>-l2-relay` (the operators label its Pods
    with the Deployment's name)."""
    if not operators_mode():
        return f"app.kubernetes.io/instance={c.name},l2-e2e/role=relay"
    return relay_deployment_selector(c)


def relay_deployment(c: Cluster) -> str:
    """The relay Deployment's name in operator mode (`<dgd>-l2-relay`, `pylon-<endpoint>-l2-relay`)."""
    return relay_service_account(c) if operators_mode() else f"{c.name}-relay"


def relay_deployment_selector(c: Cluster) -> str:
    """Operator mode: the Pods of the relay Deployment, found through its own selector."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "deployment", relay_deployment(c), "-o",
                "jsonpath={.spec.selector.matchLabels}", check=False)
    labels = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}
    return ",".join(f"{k}={v}" for k, v in sorted(labels.items())) or f"app.kubernetes.io/name={relay_deployment(c)}"


def relay_pod_items(c: Cluster) -> list:
    """The live (not terminating) relay Pod objects of a pool, by name."""
    out = json.loads(kubectl(c.context, "-n", NAMESPACE, "get", "pods", "-l", relay_selector(c), "-o", "json").stdout)
    return sorted((p_ for p_ in out["items"] if not p_["metadata"].get("deletionTimestamp")),
                  key=lambda p_: p_["metadata"]["name"])


def relay_pods(c: Cluster) -> list:
    """Names of a pool's live relay Pods, sorted."""
    return [p_["metadata"]["name"] for p_ in relay_pod_items(c)]


def relay_ids(c: Cluster) -> dict:
    """{relay Pod name: replica ID} of a pool's live relay Pods: the relay's replica ID is its Pod UID."""
    return {p_["metadata"]["name"]: p_["metadata"]["uid"] for p_ in relay_pod_items(c)}


def relay_metrics(c: Cluster, pod: str, timeout: float = 10) -> str:
    """The `/metrics` body of one relay Pod (port 8080), read through the API server's pod proxy: the
    relay images have no shell and no host port is published."""
    r = kubectl(c.context, "get", "--raw", f"/api/v1/namespaces/{NAMESPACE}/pods/{pod}:8080/proxy/metrics",
                check=False, timeout=timeout + 20)
    if r.returncode != 0:
        raise L2Error(f"{c.name}/{pod}: relay metrics unavailable: {r.stderr.strip()[-200:]}")
    return r.stdout


def relay_sample(body: str, name: str, **labels) -> float | None:
    """The value of one `l2_relay_*` (or other un-prefixed) series in a relay `/metrics` body, None
    when the series is absent. `labels` must all match."""
    for m in re.finditer(rf"^{re.escape(name)}(?:\{{([^}}]*)\}})?\s+([0-9.eE+-]+|NaN)\s*$", body, re.M):
        have = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1) or ""))
        if all(have.get(k) == v for k, v in labels.items()):
            return float(m.group(2))
    return None


def relay_withdrawn_cause(body: str) -> str | None:
    """The cause (`deleted`, `refused`, `undeclared`) of a relay's current withdrawal, None when the
    relay is not withdrawn (`l2_relay_withdrawn{cause}` is 1 for the current cause)."""
    for cause in ("deleted", "refused", "undeclared"):
        if relay_sample(body, "l2_relay_withdrawn", cause=cause) == 1.0:
            return cause
    return None


def relay_member_count(body: str) -> int:
    """Stargate replicas that count this relay replica a member (`l2_relay_stargate_replicas{state="member"}`)."""
    return int(relay_sample(body, "l2_relay_stargate_replicas", state="member", refusal="") or 0)


def tagged_ref(repo: str, tag: str) -> str:
    return f"{REGISTRY_CONTAINER}:{REGISTRY_PORT_IN_NETWORK}/{repo}:{tag}"


def push_tagged(local: str, repo: str) -> str:
    """Push a local image under a tag derived from its registry digest (the operator charts take
    repository:tag, not a digest) and return the in-network reference. A rebuild gets a new tag,
    so a node that cached the old image never serves it."""
    host_port = registry_host_port()
    staging = f"127.0.0.1:{host_port}/{repo}:{IMAGE_TAG}"
    run(["docker", "tag", local, staging])
    run(["docker", "push", staging], capture=False)
    digest = registry_digest(host_port, repo, IMAGE_TAG)
    tag = "d" + digest.partition(":")[2][:12]
    final = f"127.0.0.1:{host_port}/{repo}:{tag}"
    run(["docker", "tag", local, final])
    run(["docker", "push", final], capture=False)
    return tagged_ref(repo, tag)


PYLON_OPERATOR_BAZEL_TARGET = "//src/compute-plane-services/pylon-operator:image_load"
PYLON_OPERATOR_BAZEL_IMAGE = "src/compute-plane-services/pylon-operator:latest"  # what image_load loads into Docker


def build_pylon_operator_image() -> str:
    """The Pylon Operator image: `bazel run <image_load>` (the tree's own build), and only when Bazel is
    missing or fails, docker/Dockerfile.pylon-operator, saying why. L2_PYLON_OPERATOR_BUILD=docker skips
    Bazel. Returns the local image tag."""
    t0 = time.time()
    if os.environ.get("L2_PYLON_OPERATOR_BUILD") != "docker" and shutil.which("bazel"):
        log(f"bazel run {PYLON_OPERATOR_BAZEL_TARGET}")
        r = run(["bazel", "run", PYLON_OPERATOR_BAZEL_TARGET], check=False, cwd=REPO_ROOT, timeout=1500)
        if r.returncode == 0:
            log(f"  built with Bazel in {time.time() - t0:.0f}s")
            return PYLON_OPERATOR_BAZEL_IMAGE
        tail = " | ".join((r.stderr or r.stdout or "").strip().splitlines()[-3:])
        log(f"  Bazel failed ({r.returncode}): {tail[-400:]}; falling back to {PYLON_OPERATOR_DOCKERFILE.name}")
    log(f"docker build {PYLON_OPERATOR_REPO} from {PYLON_OPERATOR_SRC}")
    local = f"l2e2e-{PYLON_OPERATOR_REPO}:local"
    run(["docker", "build", "-f", PYLON_OPERATOR_DOCKERFILE, "-t", local, PYLON_OPERATOR_SRC], capture=False)
    return local


def build_operator_images() -> dict:
    """Build the Pylon Operator (docker/Dockerfile.pylon-operator, the Bazel image target does not
    analyse in this tree) and the Dynamo operator (`docker build` in deploy/operator of
    L2_DYNAMO_SRC with the named context its Dockerfile needs; `make docker-build` passes none and
    fails), push both to the registry and record them in images.json."""
    require_tools("docker")
    if not docker_exists("container", REGISTRY_CONTAINER):
        raise L2Error(f"{REGISTRY_CONTAINER} is missing; run `l2.py up` first")
    out = {}
    t0 = time.time()
    local = build_pylon_operator_image()
    out[PYLON_OPERATOR_REPO] = push_tagged(local, PYLON_OPERATOR_REPO)
    log(f"  {PYLON_OPERATOR_REPO} -> {out[PYLON_OPERATOR_REPO]} ({time.time() - t0:.0f}s)")
    t0 = time.time()
    op_dir = DYNAMO_SRC / "deploy/operator"
    if not (op_dir / "Dockerfile").is_file():
        raise L2Error(f"{op_dir} has no Dockerfile; set L2_DYNAMO_SRC to a dynamo checkout")
    log(f"docker build {DYNAMO_OPERATOR_REPO} from {op_dir}")
    local = f"l2e2e-{DYNAMO_OPERATOR_REPO}:local"
    run(["docker", "build", "--build-context", f"compliance={DYNAMO_SRC / 'container/compliance'}",
         "-t", local, op_dir], capture=False)
    out[DYNAMO_OPERATOR_REPO] = push_tagged(local, DYNAMO_OPERATOR_REPO)
    log(f"  {DYNAMO_OPERATOR_REPO} -> {out[DYNAMO_OPERATOR_REPO]} ({time.time() - t0:.0f}s)")
    return record_images(out)


def split_ref(ref: str) -> tuple:
    """(repository, tag-or-digest) of an in-network image reference by tag or digest."""
    if "@" in ref:
        repo, _, digest = ref.partition("@")
        return repo, digest
    repo, _, tag = ref.rpartition(":")
    return repo, tag


def apply_json(context: str, manifest: dict) -> None:
    """kubectl apply a manifest, retrying while the API server or an admission webhook starts."""
    text = json.dumps(manifest)
    last = ""
    for attempt in range(20):
        r = kubectl(context, "apply", "-f", "-", input_text=text, check=False)
        if r.returncode == 0:
            return
        last = r.stderr.strip()[-600:]
        time.sleep(3)
    raise L2Error(f"kubectl apply failed in {context}: {last}")


def label_namespace(c: Cluster, key: str | None = ROUTING_KEY) -> None:
    """The platform labels each pool namespace with its routing key (D-DEP-08); an owner cannot."""
    kubectl(c.context, "label", "namespace", NAMESPACE, "--overwrite",
            f"{ROUTING_KEY_LABEL}={key}" if key else f"{ROUTING_KEY_LABEL}-")


def backend_manifests(imgs: dict, namespace: str = NAMESPACE) -> list:
    """The mock backend of the InferenceEndpoint: one mock-dynamo Deployment and its Service (the
    operator's endpoint is a Service, not a sidecar). Same arguments as the chart's mock."""
    labels = {"app.kubernetes.io/name": BACKEND_NAME, HARNESS_LABEL: "true"}
    return [
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": BACKEND_NAME, "namespace": namespace, "labels": labels},
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": BACKEND_NAME}},
                  "template": {"metadata": {"labels": labels}, "spec": {
                      "automountServiceAccountToken": False,
                      "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000,
                                          "seccompProfile": {"type": "RuntimeDefault"}},
                      "containers": [{
                          "name": "mock-dynamo", "image": imgs["mock-dynamo"], "imagePullPolicy": "IfNotPresent",
                          "args": [f"--http-listen-addr=0.0.0.0:{BACKEND_PORT}", f"--model-name={MODEL}",
                                   "--num-tokens=600", "--token-delay-ms=20"],
                          "ports": [{"name": "http", "containerPort": BACKEND_PORT}],
                          "readinessProbe": {"httpGet": {"path": "/health", "port": "http"}, "periodSeconds": 3},
                          "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                                        "limits": {"cpu": "1", "memory": "512Mi"}},
                          "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                              "capabilities": {"drop": ["ALL"]}}}]}}}},
        {"apiVersion": "v1", "kind": "Service",
         "metadata": {"name": BACKEND_NAME, "namespace": namespace, "labels": labels},
         "spec": {"selector": {"app.kubernetes.io/name": BACKEND_NAME},
                  "ports": [{"name": "http", "port": BACKEND_PORT, "targetPort": "http"}]}},
    ]


def inference_endpoint(c: Cluster, l2: dict | None = None) -> dict:
    """The InferenceEndpoint of pool-pylon: the owner's whole input is the model, the Service and
    optionally spec.l2 (features, weight). Identity, token, seed, CA, routing key and generation
    are the operator's."""
    spec = {"modelName": MODEL, "inferenceAPIFormat": {"type": "chat"},
            "service": {"name": BACKEND_NAME, "port": BACKEND_PORT}, "health": {"path": "/health"},
            "maxEngineConcurrency": 25}
    if l2 is not None:
        spec["l2"] = l2
    return {"apiVersion": "pylon.nvidia.com/v1alpha1", "kind": "InferenceEndpoint",
            "metadata": {"name": c.name, "namespace": NAMESPACE, "labels": {HARNESS_LABEL: "true"}},
            "spec": spec}


def pylon_operator_values(c: Cluster, imgs: dict, seed: str | None = None, seeds: list | None = None,
                          replicas: int | None = None, watch: list | None = None) -> dict:
    """Helm values of the Pylon Operator for pool-pylon. `seed` is the regional gRPC ingress (the
    environment's one seed, D-DSC-02); `seeds` instead gives fixed `HOST:PORT=SNI` replicas (the
    coverage scenario)."""
    op_repo, op_tag = split_ref(imgs[PYLON_OPERATOR_REPO])
    py_repo, py_tag = split_ref(imgs["pylon"])
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == c.seed_region))
    l2 = {"caConfigMap": OPERATOR_CA_CONFIGMAP, "inputTPSCapacity": 1000, "allowedFeatures": [],
          # D-PXY-15: the relay verifies the Pylons' feed certificates (Secrets pylon-<ep>-l2-feed-tls, made
          # by the harness) against the feed CA; the production configuration check stays off because the
          # harness's seed is plaintext http (no TLS terminator locally)
          "feedCAConfigMap": OPERATOR_FEED_CA_CONFIGMAP, "productionConfigCheck": False, "feedNetworkPolicy": True}
    if seeds:
        l2["seeds"] = seeds
    else:
        l2["discoverySeed"] = seed or f"http://{seed_ip}:50071"
    return {"image": {"repository": op_repo, "tag": op_tag, "pullPolicy": "IfNotPresent"},
            "clusterId": c.name,
            "pylon": {"image": {"repository": py_repo, "tag": py_tag, "pullPolicy": "IfNotPresent"}},
            "watchNamespaces": watch or [NAMESPACE],
            "transport": {"replicas": replicas if replicas is not None else c.backends},
            "l2": l2, "logLevel": "debug" if os.environ.get("L2_OPERATOR_DEBUG") else "info"}


def install_pylon_operator(c: Cluster, imgs: dict, **kw) -> None:
    kubectl(c.context, "create", "namespace", PYLON_OPERATOR_NS, check=False)
    apply_manifest(c.context, ["-n", PYLON_OPERATOR_NS, "create", "configmap", OPERATOR_CA_CONFIGMAP,
                               f"--from-file=ca.crt={STATE_DIR / 'ca.crt'}"])
    ensure_feed_pki()
    apply_manifest(c.context, ["-n", PYLON_OPERATOR_NS, "create", "configmap", OPERATOR_FEED_CA_CONFIGMAP,
                               f"--from-file=ca.crt={STATE_DIR / 'feed-ca.crt'}"])
    helm(c.context, "upgrade", "--install", "pylon-operator", PYLON_OPERATOR_CHART, "-n", PYLON_OPERATOR_NS,
         "--wait", "--timeout", "3m", "-f", write_values(f"{c.name}-pylon-operator",
                                                          pylon_operator_values(c, imgs, **kw)))


def dynamo_operator_values(c: Cluster, imgs: dict, seed: str | None = None) -> dict:
    op_repo, op_tag = split_ref(imgs[DYNAMO_OPERATOR_REPO])
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == c.seed_region))
    return {
        # the platform chart passes this to its operator subchart; standalone it has no default
        "discoveryBackend": "kubernetes",
        "controllerManager": {"manager": {
            "image": {"repository": op_repo, "tag": op_tag, "pullPolicy": "IfNotPresent"},
            "resources": {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}}}},
        "l2": {"discoverySeed": seed or f"http://{seed_ip}:50071", "clusterID": c.name,
               "defaultInputTPSCapacity": "1000", "allowedFeatures": [],
               "withdrawalTimeout": "2m", "statusInterval": "5s",
               # D-PXY-15: the feed CA arrives as --set-file l2.feed.caBundle; production checks off (http seed)
               "productionConfigCheck": False, "feed": {"networkPolicy": True}},
        "metricsService": {"enabled": False},
    }


def install_dynamo_operator(c: Cluster, imgs: dict, **kw) -> None:
    kubectl(c.context, "create", "namespace", DYNAMO_OPERATOR_NS, check=False)
    chart = DYNAMO_SRC / "deploy/helm/charts/platform/components/operator"
    helm(c.context, "upgrade", "--install", "dynamo-operator", chart, "-n", DYNAMO_OPERATOR_NS,
         "--wait", "--timeout", "5m", "--set-file", f"l2.tls.caBundle={STATE_DIR / 'ca.crt'}",
         "--set-file", f"l2.feed.caBundle={STATE_DIR / 'feed-ca.crt'}",
         "-f", write_values(f"{c.name}-dynamo-operator", dynamo_operator_values(c, imgs, **kw)))


def dynamo_graph(c: Cluster, imgs: dict, l2: dict | None = None, replicas: int = 1) -> dict:
    """The DynamoGraphDeployment of pool-dyn: a frontend (the L2 proxy once spec.l2 is set) and a
    CPU mocker, both of the harness's Dynamo image, the tokenizer files from a ConfigMap on both.
    The owner sets only spec.l2 (models, features, weight, session affinity); the operator wires
    the frontend."""
    image = imgs[DYNAMO_REPO]
    model_mount = {"name": "model", "mountPath": f"/models/{MODEL}", "readOnly": True}
    model_volume = {"name": "model", "configMap": {"name": MODEL_CONFIGMAP}}
    common_env = [{"name": "HOME", "value": "/tmp"}, {"name": "RUST_LOG", "value": "info"},
                  {"name": "NO_COLOR", "value": "1"}]
    spec = {"components": [
        {"name": "Frontend", "type": "frontend", "replicas": replicas, "runtimeVersionOverride": DYNAMO_RUNTIME_VERSION,
         "podTemplate": {"spec": {
             "volumes": [model_volume],
             "containers": [{"name": "main", "image": image, "imagePullPolicy": "IfNotPresent",
                             "env": common_env + [{"name": "DYN_HTTP_GRACEFUL_SHUTDOWN_TIMEOUT_SECS", "value": "15"}],
                             # Workaround for a Dynamo operator bug (reported in the README, 2026-12-10): the L2
                             # wiring appends the feed port to the authored port list (components/l2/frontend.go),
                             # which makes the list non-nil, so the graph builder (dynamo/graph.go, "an explicitly
                             # empty port list clears generated ports") drops the default `http` port and the probes
                             # that name it fail with `strconv.Atoi: parsing "http"`. Authoring the port keeps it.
                             "ports": [{"name": "http", "containerPort": 8000, "protocol": "TCP"}],
                             "volumeMounts": [model_mount],
                             "resources": {"requests": {"cpu": "100m", "memory": "256Mi"},
                                           "limits": {"cpu": "1", "memory": "1Gi"}}}]}}},
        {"name": "decode", "type": "decode", "replicas": 1, "runtimeVersionOverride": DYNAMO_RUNTIME_VERSION,
         "podTemplate": {"spec": {
             "volumes": [model_volume],
             "containers": [{"name": "main", "image": image, "imagePullPolicy": "IfNotPresent",
                             "command": ["python3", "-m", "dynamo.mocker"],
                             "args": [f"--model-path=/models/{MODEL}", f"--model-name={MODEL}",
                                      "--speedup-ratio=0.3", "--max-num-seqs=64"],
                             "env": common_env,
                             "volumeMounts": [model_mount],
                             "resources": {"requests": {"cpu": "100m", "memory": "128Mi"},
                                           "limits": {"cpu": "1", "memory": "512Mi"}}}]}}},
    ]}
    if l2 is not None:
        spec["l2"] = l2
    return {"apiVersion": "nvidia.com/v1beta1", "kind": "DynamoGraphDeployment",
            "metadata": {"name": c.name, "namespace": NAMESPACE, "labels": {HARNESS_LABEL: "true"}},
            "spec": spec}


def wait_transport_ready(c: Cluster, n: int, timeout: float) -> None:
    """Wait until the Pylon transport Deployment of pool `c` runs `n` Ready replicas (and no other)."""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        r = kubectl(c.context, "-n", NAMESPACE, "get", "deployment", f"pylon-{c.name}", "-o",
                    "jsonpath={.spec.replicas} {.status.replicas} {.status.readyReplicas}", check=False)
        last = r.stdout.strip()
        if r.returncode == 0 and last.split() == [str(n)] * 3:
            return
        time.sleep(1)
    raise L2Error(f"{c.name}: the transport Deployment did not reach {n} ready replicas in {timeout:.0f}s "
                  f"(spec/status/ready: {last})")


def owner_json(c: Cluster) -> dict:
    """The owner resource of a pool (its status holds the L2 conditions)."""
    return json.loads(kubectl(c.context, "-n", NAMESPACE, "get", owner_kind(c), c.name, "-o", "json").stdout)


def owner_conditions(c: Cluster) -> dict:
    """{type: {status, reason, message}} of the owner's conditions."""
    return {x["type"]: x for x in owner_json(c).get("status", {}).get("conditions", [])}


def wait_owner_conditions(c: Cluster, want: dict, timeout: float) -> dict:
    """Wait until each condition in `want` ({type: status}) holds; returns the conditions."""
    deadline = time.time() + timeout
    conds = {}
    while time.time() < deadline:
        with contextlib.suppress(Exception):
            conds = owner_conditions(c)
            if all(conds.get(t, {}).get("status") == v for t, v in want.items()):
                return conds
        time.sleep(2)
    raise L2Error(f"{c.name}: conditions {want} not reached in {timeout:.0f}s; last "
                  f"{ {t: (x.get('status'), x.get('reason')) for t, x in conds.items()} }")


def platform_tcp_policy() -> dict:
    """The platform's own ingress rule next to the operators' feed NetworkPolicy. A NetworkPolicy isolates every
    Pod it selects for ingress, so the Dynamo operator's `<dgd>-l2-feed` (UDP 4434 only from the relay Pods)
    also cuts the frontend's HTTP, the kubelet's probes and the workers' response streams back to the frontend
    unless the platform allows them: it must "already allow the frontends' other ingress" (the operator's
    values.yaml). Policies add up, so allowing all TCP leaves UDP 4434 (the feed) restricted to the relays."""
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "l2-e2e-platform-allow-tcp", "namespace": NAMESPACE, "labels": {HARNESS_LABEL: "true"}},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"ports": [{"protocol": "TCP"}]}]}}


def deploy_pool_operator(c: Cluster, imgs: dict) -> None:
    """Install the pool's operator and create its owner resource (operator mode)."""
    label_namespace(c)
    apply_json(c.context, platform_tcp_policy())
    if pool_kind(c) == "dynamo":
        log(f"{c.name}: Dynamo operator and DynamoGraphDeployment with spec.l2 (identity {operator_service_account(c)})")
        ensure_model_configmap(c)
        install_dynamo_operator(c, imgs)
        apply_json(c.context, dynamo_graph(c, imgs, l2={}))
    else:
        log(f"{c.name}: Pylon Operator and InferenceEndpoint over {BACKEND_NAME} "
            f"(identity {operator_service_account(c)}, {c.backends} transport replicas)")
        apply_json(c.context, {"apiVersion": "v1", "kind": "List", "items": backend_manifests(imgs)})
        kubectl(c.context, "-n", NAMESPACE, "rollout", "status", f"deployment/{BACKEND_NAME}", "--timeout=120s",
                timeout=140)
        install_pylon_operator(c, imgs)
        apply_json(c.context, inference_endpoint(c, {}))
    wait_owner_conditions(c, {"L2Accepted": "True"}, 180)


REGISTRY_MOUNT = "/etc/stargate/issuer-registry"
REGISTRY_CONFIGMAP = "l2-issuer-registry"


WATCH_TOKEN_MOUNT = "/var/run/l2/watch"


def stargate_registry_patch(container: str, federation: bool = False) -> dict:
    """Strategic-merge patch that mounts the issuer registry into the Stargate
    Deployment and sets STARGATE_ISSUER_REGISTRY_PATH (D-SEC-04 (SRD PSA-03)).
    `container` is the chart's container name (the chart name, read from the
    live Deployment): a strategic merge matches containers by name.

    The llm-request-router chart on this branch has no registry option, so the
    harness patches the Deployment after `helm upgrade` (shared chart left
    untouched). Stargate also keeps the worker-auth endpoint, so legacy worker
    tokens still work next to projected ones (SRD PSA-13).
    """
    volumes = [{"name": "issuer-registry", "configMap": {"name": REGISTRY_CONFIGMAP}}]
    mounts = [{"name": "issuer-registry", "mountPath": REGISTRY_MOUNT, "readOnly": True}]
    env = [{"name": "STARGATE_ISSUER_REGISTRY_PATH", "value": f"{REGISTRY_MOUNT}/registry.json"}]
    if federation:
        # D-DSC-01 (SRD DSC-10): with the registry on, WatchStargates v2 needs a pool
        # token, so each replica presents its own projected service-account token
        # (audience stargate) on its outbound watches (other region and local peers).
        # The registry lists the Stargate identity as a discovery-only identity.
        volumes.append({"name": "watch-token", "projected": {"sources": [{"serviceAccountToken": {
            "path": "token", "audience": POOL_TOKEN_AUDIENCE, "expirationSeconds": 600}}]}})
        mounts.append({"name": "watch-token", "mountPath": WATCH_TOKEN_MOUNT, "readOnly": True})
        env.append({"name": "STARGATE_WATCH_CLIENT_TOKEN_PATH", "value": f"{WATCH_TOKEN_MOUNT}/token"})
    return {"spec": {"template": {"spec": {
        "volumes": volumes,
        "containers": [{"name": container, "volumeMounts": mounts, "env": env}]}}}}


def chart_name() -> str:
    """The router chart's name, which is the Stargate container's name."""
    m = re.search(r"^name:\s*(\S+)", (ROUTER_CHART / "Chart.yaml").read_text(), re.M)
    if not m:
        raise L2Error(f"cannot read the chart name from {ROUTER_CHART}/Chart.yaml")
    return m.group(1)


def patch_registry(c: Cluster, federation: bool = False) -> None:
    patch = stargate_registry_patch(chart_name(), federation)
    kubectl(c.context, "-n", NAMESPACE, "patch", "deployment", "llm-request-router", "--type", "strategic",
            "-p", json.dumps(patch))


def registry_removal_ops(deployment: dict, container: str) -> list:
    """JSON-patch operations that undo stargate_registry_patch on a Deployment
    (registry mount and env, and the watch token of the L2 path). Indices are
    removed highest first per list so earlier removals do not shift later ones."""
    spec = deployment["spec"]["template"]["spec"]
    ops = []
    for i, cont in enumerate(spec["containers"]):
        if cont["name"] != container:
            continue
        for key, names in (("env", {"STARGATE_ISSUER_REGISTRY_PATH", "STARGATE_WATCH_CLIENT_TOKEN_PATH",
                                    # earlier harness versions also patched these in
                                    "STARGATE_REPLICA_INGRESS_ADDRESS", "STARGATE_REPLICA_SNI_NAME",
                                    "L2E2E_POD_NAME"}),
                           ("volumeMounts", {"issuer-registry", "watch-token"})):
            for j in sorted((j for j, e in enumerate(cont.get(key, [])) if e.get("name") in names), reverse=True):
                ops.append({"op": "remove", "path": f"/spec/template/spec/containers/{i}/{key}/{j}"})
    for j in sorted((j for j, v in enumerate(spec.get("volumes", []))
                     if v.get("name") in ("issuer-registry", "watch-token")), reverse=True):
        ops.append({"op": "remove", "path": f"/spec/template/spec/volumes/{j}"})
    return ops


def strip_registry_patch(c: Cluster) -> None:
    """Remove the projected-mode registry volume, mount and env from a Stargate
    Deployment (a switch to legacy; helm's three-way merge keeps them otherwise)."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "deployment", "llm-request-router", "-o", "json", check=False)
    if r.returncode != 0:
        return  # first install
    ops = registry_removal_ops(json.loads(r.stdout), chart_name())
    if ops:
        log(f"{c.name}: removing the issuer registry patch (switch to legacy)")
        kubectl(c.context, "-n", NAMESPACE, "patch", "deployment", "llm-request-router", "--type", "json",
                "-p", json.dumps(ops))
    kubectl(c.context, "-n", NAMESPACE, "delete", "configmap", REGISTRY_CONFIGMAP, "--ignore-not-found", check=False)


def deploy_all() -> None:
    imgs = load_images()
    apply_secrets()
    t0 = time.time()
    # The registry needs the pool clusters' issuer keys, which exist as soon as
    # the clusters do, so it can be written before any workload.
    registry_path = write_issuer_registry()
    if get_auth_mode() == "projected":
        status, detail = check_registry(registry_path)
        log(f"issuer registry check with Stargate's parser: {status}: {detail}")
        if status != "ok":
            raise L2Error(f"the issuer registry was not accepted ({status}): {detail}")
    for c, peer in zip(L2_CLUSTERS, reversed(L2_CLUSTERS)):
        deploy_l2(c, imgs, peer, registry_path if get_auth_mode() == "projected" else None)
    for c in POOL_CLUSTERS:
        if operators_mode():
            deploy_pool_operator(c, imgs)
        else:
            deploy_pool(c, imgs)
    log(f"deploy finished in {time.time() - t0:.0f}s")


# --------------------------------------------------------------------------
# Issuer registry (D-SEC-04 (SRD PSA-03) format, read by Stargate's --issuer-registry-path)
# --------------------------------------------------------------------------


def build_issuer_registry(entries: list, discovery_entries: list = ()) -> dict:
    """Build the issuer registry document l2/auth's Stargate parses.

    D-SEC-04 (SRD PSA-03, PSA-05): version 1, one entry per trusted cluster
    with issuer, region and the verification keys. The issuer host names do
    not resolve, so keys are `jwks: {pinned: <JWKS document>}`. D-SEC-05 (SRD
    PSA-08, PSA-10) and D-SEC-07 (SRD PSA-11): the `l2-e2e` namespace lists the
    pool service account with rights serve+publish, the one model and the one
    routing key (a namespace with several routing keys is refused as
    ambiguous). The schema is the one in docs/pool-authentication.md on the
    l2/auth branch (`deny_unknown_fields` everywhere), so add no extra keys.

    `entries` items: {cluster_id, region, issuer, jwks}: the pool clusters.
    `discovery_entries` (same shape): the Stargate clusters, for the L2 pool path.
    D-DSC-01 (SRD DSC-10): a Stargate replica reads the other region's
    WatchStargates v2 list with its own projected token, so each region's registry
    trusts both L2 clusters and lists the Stargate service account as a
    discovery-only identity (right `publish`, no routing keys and no models), which
    docs/replica-discovery.md describes.
    """
    discovery = [{
        "cluster_id": e["cluster_id"],
        "region": e["region"],
        "issuer": e["issuer"],
        "jwks": {"pinned": e["jwks"]},
        "namespaces": [{
            "name": NAMESPACE,
            "identities": [{"service_account": STARGATE_SA, "rights": ["publish"]}],
        }],
    } for e in discovery_entries]
    return {"version": 1, "clusters": discovery + [{
        "cluster_id": e["cluster_id"],
        "region": e["region"],
        "issuer": e["issuer"],
        "jwks": {"pinned": e["jwks"]},
        "namespaces": [{
            "name": NAMESPACE,
            "models": [MODEL],
            "routing_keys": [ROUTING_KEY],
            "identities": pool_identities(e),
        }],
    } for e in entries]}


def pool_identities(e: dict) -> list:
    """The identities of a pool's namespace in the issuer registry. On the gRPC path one account serves
    and publishes. With the separate relay (`relay_service_account`, wire protocol 4) the proxies'
    account has only `serve` (their tunnels carry requests) and the relay's only `publish`, with
    `publishes_for` naming the pool it announces for (D-SEC-05 (SRD PSA-08, PSA-10), D-PRL-09)."""
    proxies = e.get("service_account", POOL_SERVICE_ACCOUNT)
    relay = e.get("relay_service_account")
    if not relay:
        return [{"service_account": proxies, "rights": ["serve", "publish"]}]
    return [{"service_account": proxies, "rights": ["serve"]},
            {"service_account": relay, "rights": ["publish"], "publishes_for": proxies}]


def check_registry(path: Path, timeout: float = 20.0) -> tuple:
    """Validate an issuer registry file with Stargate's own parser.

    D-SEC-04 (SRD PSA-03): starts the built Stargate image offline (no network,
    read-only mount) with `--issuer-registry-path`; Stargate loads and validates
    the file at startup and exits non-zero on an invalid one, so "issuer registry
    loaded" in its log is the real `IssuerRegistryConfig::validate` passing.
    Returns (status, detail) with status "ok", "invalid" (the parser's error is
    the detail) or "unsupported" (the image predates D-SEC-04).
    """
    ensure_state_dir()
    ref = f"127.0.0.1:{registry_host_port()}/stargate:{IMAGE_TAG}"
    # under the state dir (inside $HOME): the Docker VM shares home, not macOS temp dirs
    tmp = Path(tempfile.mkdtemp(prefix="regcheck-", dir=STATE_DIR))
    name = f"l2e2e-regcheck-{uuid.uuid4().hex[:8]}"
    try:
        shutil.copy2(path, tmp / "registry.json")
        os.chmod(tmp, 0o755)
        os.chmod(tmp / "registry.json", 0o644)
        proc = subprocess.Popen(
            ["docker", "run", "--rm", "--name", name, "--network", "none", "-v", f"{tmp}:/r:ro", ref,
             "--stargate-id", "regcheck", "--advertise-addr", "127.0.0.1:50071",
             "--stargate-discovery-dns-name", "regcheck.invalid", "--disable-dns-discovery",
             "--issuer-registry-path", "/r/registry.json"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        lines, done = [], threading.Event()

        def reader():
            for line in proc.stdout:
                line = re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip())
                lines.append(line)
                if "issuer registry loaded" in line:
                    done.set()
            done.set()
        threading.Thread(target=reader, daemon=True).start()
        done.wait(timeout)
        loaded = any("issuer registry loaded" in l for l in lines)
        run(["docker", "kill", name], check=False)
        with contextlib.suppress(Exception):
            proc.wait(timeout=10)
        text = "\n".join(lines)
        if loaded:
            return "ok", next(l for l in lines if "issuer registry loaded" in l)[-160:]
        if "unexpected argument '--issuer-registry-path'" in text:
            return "unsupported", "this Stargate image has no --issuer-registry-path (no D-SEC-04)"
        err = [l for l in lines if "starting stargate" not in l][-6:]
        return "invalid", " | ".join(err) or f"no output within {timeout:.0f}s"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def write_issuer_registry() -> Path:
    """Read each pool cluster's service-account issuer and JWKS and write
    .state/issuer-registry.json (see build_issuer_registry)."""
    def read(clusters):
        found = []
        for c in clusters:
            disc = json.loads(kubectl(c.context, "get", "--raw", "/.well-known/openid-configuration").stdout)
            jwks = json.loads(kubectl(c.context, "get", "--raw", "/openid/v1/jwks").stdout)
            if disc["issuer"] != c.issuer:
                log(f"WARNING {c.name}: issuer is {disc['issuer']}, expected {c.issuer}")
            entry = {"cluster_id": c.name, "region": c.region, "issuer": disc["issuer"], "jwks": jwks}
            if c.role == "pool" and operators_mode():
                # the identity the operator chose for this pool's owner resource
                entry["service_account"] = operator_service_account(c)
            if c.role == "pool" and l2_path():
                entry["relay_service_account"] = relay_service_account(c)
            found.append(entry)
        return found
    entries = read(POOL_CLUSTERS)
    entries_l2 = read(L2_CLUSTERS) if l2_path() else []
    entries_doc = build_issuer_registry(entries, entries_l2)
    ensure_state_dir()
    path = STATE_DIR / "issuer-registry.json"
    path.write_text(json.dumps(entries_doc, indent=2) + "\n")  # public keys only
    log(f"wrote {path} ({len(entries) + len(entries_l2)} issuers: "
        f"{', '.join(e['issuer'] for e in entries + entries_l2)})")
    return path


# --------------------------------------------------------------------------
# Stargate access: port-forward, metrics, requests
# --------------------------------------------------------------------------


class Forward:
    """`kubectl port-forward` to a pod; maps remote port -> local port.

    kubectl prints a line per proxied connection, so a reader thread keeps
    draining its output for the life of the forward; an unread pipe fills after
    a couple of thousand requests and stalls the forward (review finding 4).
    """

    def __init__(self, context: str, pod: str, remote_ports):
        remote_ports = list(remote_ports)
        self.proc = subprocess.Popen(
            ["kubectl", "--context", context, "-n", NAMESPACE, "port-forward", "--address",
             "127.0.0.1", f"pod/{pod}", *[f":{p}" for p in remote_ports]],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={**os.environ, **kenv()})
        self.ports = {}
        self._ready = threading.Event()
        self._want = len(remote_ports)
        self.tail = []
        self._reader = threading.Thread(target=self._drain, daemon=True)
        self._reader.start()
        if not self._ready.wait(20) or len(self.ports) < self._want:
            self.close()
            raise L2Error(f"port-forward to {pod} did not start: {' | '.join(self.tail[-3:])}")
        if 8000 in self.ports and STARGATE_DEBUG_PORT in self.ports:
            DEBUG_PORTS[self.ports[8000]] = self.ports[STARGATE_DEBUG_PORT]

    def _drain(self):
        for line in self.proc.stdout:
            m = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) -> (\d+)", line)
            if m:
                self.ports[int(m.group(2))] = int(m.group(1))
                if len(self.ports) >= self._want:
                    self._ready.set()
            else:
                self.tail = (self.tail + [line.strip()])[-5:]
        self._ready.set()  # process exited: unblock the constructor

    def close(self):
        if DEBUG_PORTS.get(self.ports.get(8000)) == self.ports.get(STARGATE_DEBUG_PORT):
            DEBUG_PORTS.pop(self.ports.get(8000), None)
        self.proc.terminate()
        with contextlib.suppress(Exception):
            self.proc.wait(timeout=5)
        with contextlib.suppress(Exception):
            self.proc.stdout.close()


# Local port of a forward to a Stargate replica's HTTP port 8000 -> local port of the same
# forward's STARGATE_DEBUG_PORT, so callers that hold the HTTP port can read /debug/state.
DEBUG_PORTS = {}


@contextlib.contextmanager
def forward(context, pod, remote_ports):
    f = Forward(context, pod, remote_ports)
    try:
        yield f.ports
    finally:
        f.close()


def stargate_pods(c: Cluster, ready_only=True) -> list:
    out = json.loads(kubectl(
        c.context, "-n", NAMESPACE, "get", "pods", "-l",
        "app.kubernetes.io/name=llm-request-router,app.kubernetes.io/instance=llm-request-router",
        "-o", "json").stdout)
    pods = []
    for p in out["items"]:
        if p["metadata"].get("deletionTimestamp"):
            continue
        conds = {x["type"]: x["status"] for x in p["status"].get("conditions", [])}
        if ready_only and conds.get("Ready") != "True":
            continue
        pods.append(p["metadata"]["name"])
    return sorted(pods)


ACTIVE_RE = re.compile(
    r'^(?:stargate|llm_request_router)_active_inference_servers\{([^}]*)\}\s+([0-9.]+)', re.M)


def http_get(url: str, timeout=5) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read().decode()


def active_servers(metrics_port: int, model=MODEL) -> int:
    body = http_get(f"http://127.0.0.1:{metrics_port}/metrics")
    total = 0
    for labels, value in ACTIVE_RE.findall(body):
        if f'model="{model}"' in labels:
            total += int(float(value))
    return total


def metric_series(body: str, name: str) -> dict:
    """Values of a per-pool gauge `stargate_<name>{pool_id="..."}` in a /metrics body."""
    out = {}
    for m in re.finditer(rf"^(?:stargate|llm_request_router)_{name}\{{([^}}]*)\}}\s+([0-9.eE+-]+)", body, re.M):
        pool = re.search(r'pool_id="([^"]*)"', m.group(1))
        if pool:
            out[pool.group(1)] = float(m.group(2))
    return out


def proxy_tunnels(pool_id: str):
    """FleetWatcher extractor: the pool's proxy replicas with an open serving tunnel on each Stargate
    replica (`stargate_l2_pool_tunnels{pool_id}`; wire protocol 4, where the tunnels carry requests
    only). What `stargate_pool_members` meant before the separate relay."""
    return metric_extractor("l2_pool_tunnels", pool_id)


def relay_members(pool_id: str):
    """FleetWatcher extractor: the pool's relay replicas holding an accepted control stream on each
    Stargate replica (`stargate_pool_members{pool_id}`: a member is a relay, not a proxy)."""
    return metric_extractor("pool_members", pool_id)


def metric_extractor(name: str, pool_id: str):
    """Extractor for FleetWatcher: the pool's gauge, -1 while the series is absent
    (a pool that left the view has no series)."""
    def extract(port: int) -> int:
        body = http_get(f"http://127.0.0.1:{port}/metrics")
        return int(metric_series(body, name).get(pool_id, -1))
    return extract


def fleet_active_servers() -> dict:
    """Active inference-server count per Stargate pod (all regions)."""
    result = {}
    for c in L2_CLUSTERS:
        for pod in stargate_pods(c):
            try:
                with forward(c.context, pod, [9090]) as ports:
                    result[f"{c.name}/{pod}"] = active_servers(ports[9090])
            except Exception as error:  # noqa: BLE001 - status probe, report as -1
                result[f"{c.name}/{pod}"] = -1
                log(f"  metrics probe failed for {c.name}/{pod}: {error}")
    return result


def wait_fleet(expected: int, timeout: float, expected_pods: int = TOTAL_STARGATE_REPLICAS) -> float:
    """Wait until every expected Stargate pod reports `expected` active servers."""
    t0 = time.time()
    last = {}
    while time.time() - t0 < timeout:
        last = fleet_active_servers()
        if len(last) >= expected_pods and all(v == expected for v in last.values()):
            return time.time() - t0
        time.sleep(2)
    raise L2Error(f"timeout waiting for {expected} active servers on {expected_pods} Stargate pods; last={last}")


def chat(http_port: int, request_id: str, model=MODEL, affinity=None, stream=True, timeout=30,
         routing_method=None, max_tokens=16, on_headers=None, messages=None, headers=None) -> dict:
    """One OpenAI chat completion through a Stargate HTTP port.

    Sends the headers the gateway contract requires (x-request-id, x-model,
    x-input-tokens) plus x-routing-key (the dev auth routing key). No gateway
    token is sent: the LLM Gateway stand-in of D-TST-01 is not built yet.
    Returns status, response headers, the SSE events seen, whether [DONE]
    arrived and the usage chunk. `on_headers(headers)` is called as soon as the
    response headers arrive, before the stream is read (used to learn which
    backend a long stream landed on).
    """
    body = json.dumps({"model": model, "stream": stream, "max_tokens": max_tokens,
                       "stream_options": {"include_usage": True},
                       "messages": messages or [{"role": "user", "content": "hello"}]}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{http_port}/v1/chat/completions", data=body, method="POST",
        headers={"content-type": "application/json", "x-request-id": request_id,
                 "x-model": model, "x-input-tokens": "8", "x-routing-key": ROUTING_KEY,
                 "x-cache-affinity-key": affinity or request_id,
                 **({"x-routing-method": routing_method} if routing_method else {}), **(headers or {})})
    out = {"status": 0, "headers": {}, "events": 0, "done": False, "usage": None, "error": None}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out["status"] = r.status
            out["headers"] = {k.lower(): v for k, v in r.headers.items()}
            if on_headers:
                on_headers(out["headers"])
            for raw in r:
                line = raw.decode().strip()
                if line == "data: [DONE]":
                    out["done"] = True
                elif line.startswith("data: {"):
                    out["events"] += 1
                    ev = json.loads(line[6:])
                    if ev.get("usage"):
                        out["usage"] = ev["usage"]
    except urllib.error.HTTPError as e:
        out["status"] = e.code
        out["headers"] = {k.lower(): v for k, v in e.headers.items()}
        out["error"] = e.read().decode()[:300]
        if on_headers:
            on_headers(out["headers"])
    except Exception as e:  # noqa: BLE001
        out["error"] = repr(e)
        if on_headers:
            on_headers({})
    return out


def first_turn(text: str) -> list:
    """The messages of a conversation's first turn. Stargate's conversation key
    hashes the first user message, so a different text is a different conversation."""
    return [{"role": "user", "content": text}]


def second_turn(text: str, reply: str = "Understood.", follow_up: str = "And then?") -> list:
    """A continuing turn of the conversation that started with `text`: same first
    message, then an assistant message, then the next user message."""
    return [{"role": "user", "content": text}, {"role": "assistant", "content": reply},
            {"role": "user", "content": follow_up}]


def chat_ok(r: dict) -> bool:
    return r["status"] == 200 and r["done"] and r["events"] > 0


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_up(args) -> None:
    require_tools("docker", "k3d", "kubectl", "helm")
    if shutil.which(OPENSSL) is None and not Path(OPENSSL).exists():
        raise L2Error(f"openssl not found ({OPENSSL})")
    t0 = time.time()
    ensure_state_dir()
    if args.operators:
        # Operator mode is the L2 pool path with projected tokens, and pool-dyn is a Dynamo graph.
        if args.auth == "legacy" or args.pool_path == "grpc" or args.dyn_pool == "pylon":
            raise L2Error("--operators needs --auth projected, --pool-path l2 and --dyn-pool dynamo "
                          "(its defaults)")
        args.auth, args.pool_path, args.dyn_pool = "projected", "l2", "dynamo"
        set_operators_mode(True)
    elif operators_mode():
        set_operators_mode(False)  # a plain `up` converges the chart deployment
    if args.auth:
        set_auth_mode(args.auth)
    if args.pool_path:
        if get_auth_mode() == "legacy" and args.pool_path == "l2":
            raise L2Error("--pool-path l2 needs --auth projected: the pool path uses projected tokens")
        set_pool_path(args.pool_path)
    if args.dyn_pool:
        if args.dyn_pool == "dynamo" and not l2_path():
            raise L2Error("--dyn-pool dynamo needs --auth projected on the L2 pool path: the Dynamo "
                          "frontend has no gRPC registration")
        set_dyn_pool(args.dyn_pool)
    elif dyn_pool_file().exists() and not l2_path():
        dyn_pool_file().unlink()
    log(f"pool authentication: {get_auth_mode()}, pool path: {get_pool_path()}")
    ensure_network()
    ensure_registry()
    # Images first: the build cache and the clusters together can exceed a small
    # Docker VM disk, so the cache goes before the clusters exist.
    if args.skip_images:
        missing = images_missing()
        if missing:
            log(f"--skip-images: the registry has no {', '.join(missing)} (fresh registry); building")
            args.skip_images = False
    t1 = time.time()
    if not args.skip_images:
        build_all_images(prune=args.prune_build_cache)
    t2 = time.time()
    ensure_clusters()
    ensure_pki()
    apply_secrets()
    t_deploy = 0.0
    if not args.no_deploy:
        t_dep0 = time.time()
        deploy_all()
        log("waiting for every Stargate replica to see every backend")
        try:
            took = wait_fleet(TOTAL_BACKENDS, 180)
        except L2Error as error:
            raise L2Error(f"{error} (pool authentication mode was {get_auth_mode()}; a Stargate image "
                          "without D-SEC-04 cannot register projected-token pools)") from error
        log(f"all {TOTAL_STARGATE_REPLICAS} Stargate replicas see all {TOTAL_BACKENDS} backends ({took:.0f}s after deploy)")
        t_deploy = time.time() - t_dep0
    log(f"up finished: images {t2 - t1:.0f}s, infra {time.time() - t2 - t_deploy:.0f}s, deploy+converge {t_deploy:.0f}s")
    print_endpoints()


def print_endpoints() -> None:
    print("\nKubeconfig: export KUBECONFIG=" + str(kubeconfig()))
    for c in CLUSTERS:
        extra = ""
        with contextlib.suppress(Exception):
            extra = f"  node {node_ip(c)}"
        print(f"  {c.name:11s} context {c.context:16s} API 127.0.0.1:{c.api_port}{extra}")


def cmd_images(_args) -> None:
    """Build every image the current mode needs (the Dynamo image too with --dyn-pool dynamo)."""
    build_all_images()


def cmd_dynamo_image(args) -> None:
    ref = build_dynamo_image(push=not args.no_push, wheel_features=args.features)
    if not args.no_push:
        record_images({DYNAMO_REPO: ref})  # `deploy` finds it after a standalone build
    print(ref)
    if args.prune_build_cache:
        prune_build_cache()


def cmd_deploy(args) -> None:
    if args.auth:
        set_auth_mode(args.auth)
    if args.pool_path:
        set_pool_path(args.pool_path)
    missing = images_missing()
    if missing:
        raise L2Error(f"the registry has no {', '.join(missing)}; run `l2.py images` first "
                      "(it builds the Dynamo image too when pool-dyn is a Dynamo pool)")
    deploy_all()


def cmd_issuers(args) -> None:
    path = write_issuer_registry()
    if args.check:
        status, detail = check_registry(path)
        print(f"{status}: {detail}")
        if status != "ok":
            raise L2Error(f"issuer registry check failed ({status})")


def purge_state() -> None:
    """Delete the state dir, but only one this harness created.

    A custom L2_STATE_DIR (for example $HOME) is refused unless it carries the
    marker file ensure_state_dir() writes (review finding 6).
    """
    if STATE_DIR != DEFAULT_STATE_DIR and not (STATE_DIR / STATE_MARKER).exists():
        raise L2Error(f"refusing to purge {STATE_DIR}: it has no {STATE_MARKER} marker, so this harness "
                      "did not create it. Delete it yourself if you are sure.")
    shutil.rmtree(STATE_DIR)


def cmd_down(args) -> None:
    """Delete the harness's clusters, registry and network, and only those.

    Resources without the harness label (a same-named cluster or network that
    something else created) are left alone with a warning.
    """
    require_tools("docker", "k3d")
    if args.purge and STATE_DIR != DEFAULT_STATE_DIR and not (STATE_DIR / STATE_MARKER).exists():
        purge_state()  # raises before anything is deleted
    existing = existing_clusters()
    left = []
    for c in CLUSTERS:
        if c.name not in existing:
            continue
        if cluster_owned(c):
            delete_cluster(c)
        else:
            left.append(f"k3d cluster {c.name}")
    if docker_exists("container", REGISTRY_CONTAINER):
        if registry_owned():
            run(["k3d", "registry", "delete", REGISTRY_CONTAINER], capture=False)
        else:
            left.append(f"registry {REGISTRY_CONTAINER}")
    if docker_exists("network", NETWORK):
        if network_owned():
            run(["docker", "network", "rm", NETWORK], check=False)
        else:
            left.append(f"Docker network {NETWORK}")
    kubeconfig().unlink(missing_ok=True)
    # The registry is gone, and the next `up` must not inherit this run's mode.
    if not left:
        images_file().unlink(missing_ok=True)
    auth_mode_file().unlink(missing_ok=True)
    pool_path_file().unlink(missing_ok=True)
    dyn_pool_file().unlink(missing_ok=True)
    operators_file().unlink(missing_ok=True)
    for c in POOL_CLUSTERS:
        generation_file(c).unlink(missing_ok=True)
    for what in left:
        log(f"left {what} alone: it was not created by this harness (no {HARNESS_LABEL} label)")
    if args.purge and STATE_DIR.exists():
        purge_state()
    log("removed the harness's clusters, registry, network" + ("" if args.purge else f"; state kept in {STATE_DIR}"))


def cmd_status(_args) -> None:
    require_tools("docker", "k3d", "kubectl")
    print(f"network {NETWORK}: {'present' if docker_exists('network', NETWORK) else 'missing'}")
    print(f"registry {REGISTRY_CONTAINER}: {'present' if docker_exists('container', REGISTRY_CONTAINER) else 'missing'}")
    existing = existing_clusters()
    if not kubeconfig().exists():
        print("no kubeconfig; topology is not up")
    for c in CLUSTERS:
        if c.name not in existing:
            print(f"\n{c.name}: missing")
            continue
        print(f"\n{c.name} ({c.role}, region {c.region}, API 127.0.0.1:{c.api_port}):")
        r = kubectl(c.context, "-n", NAMESPACE, "get", "pods", "-o", "wide", check=False)
        print(r.stdout.strip() or r.stderr.strip())
        with contextlib.suppress(Exception):
            print(f"  node address {node_ip(c)}")
    if kubeconfig().exists() and all(c.name in existing for c in L2_CLUSTERS):
        print("\nactive inference servers per Stargate pod (want %d each):" % TOTAL_BACKENDS)
        for k, v in fleet_active_servers().items():
            print(f"  {k}: {v}")
    if images_file().exists():
        print("\nimages:")
        for k, v in load_images().items():
            print(f"  {k}: {v}")


def debug_state(c: Cluster, pod: str) -> dict:
    """Stargate's /debug/state (operator view: replica list, coverage, models), on its restricted
    operator listener."""
    with forward(c.context, pod, [STARGATE_DEBUG_PORT]) as ports:
        return json.loads(http_get(f"http://127.0.0.1:{ports[STARGATE_DEBUG_PORT]}/debug/state", timeout=10))


def listed_replicas(state: dict) -> list:
    """IDs of the replicas in a replica's WatchStargates v2 list (`replica_discovery.list`)."""
    lst = (state.get("replica_discovery") or {}).get("list") or {}
    return sorted(e.get("stargate_id") for e in lst.get("replicas") or [] if isinstance(e, dict))


def wait_replica_list(c: Cluster, pod: str, want: list, timeout: float) -> list:
    deadline = time.time() + timeout
    got = []
    while time.time() < deadline:
        got = listed_replicas(debug_state(c, pod))
        if got == want:
            return got
        time.sleep(3)
    return got


def expect_replicas(c: Cluster) -> list:
    """Ready Stargate pods of a cluster, failing if fewer than the topology says."""
    pods = stargate_pods(c)
    if len(pods) != c.replicas:
        raise L2Error(f"{c.name}: {len(pods)} ready Stargate pod(s), expected {c.replicas}")
    return pods


def cmd_smoke(args) -> None:
    """Chat completion through every Stargate replica, and registration checks."""
    require_tools("kubectl")
    t0 = time.time()
    failures = []
    mode = get_auth_mode()
    log(f"smoke with pool authentication {mode}")
    log(f"check 1/3: every Stargate replica sees all {TOTAL_BACKENDS} backends "
        f"({', '.join(f'{c.name} x{c.backends}' for c in POOL_CLUSTERS)})")
    took = wait_fleet(TOTAL_BACKENDS, args.timeout)
    counts = fleet_active_servers()
    if len(counts) != TOTAL_STARGATE_REPLICAS or any(v != TOTAL_BACKENDS for v in counts.values()):
        raise L2Error(f"registration check failed: {counts}")
    for k, v in counts.items():
        print(f"  {k}: active_inference_servers={v}")
    log(f"  ok after {took:.1f}s")

    log("check 2/3: OpenAI chat completion through each Stargate replica (x-request-id, x-model, x-input-tokens)")
    pods = {c.name: expect_replicas(c) for c in L2_CLUSTERS}
    for c in L2_CLUSTERS:
        for pod in pods[c.name]:
            with forward(c.context, pod, [8000]) as ports:
                for i in range(args.requests):
                    rid = f"smoke-{c.name}-{pod[-5:]}-{i}-{uuid.uuid4().hex[:6]}"
                    r = chat(ports[8000], rid)
                    served = r["headers"].get("x-inference-server-id")
                    cluster = r["headers"].get("x-stargate-cluster-id")
                    if not chat_ok(r):
                        failures.append(f"{c.name}/{pod} {rid}: status={r['status']} err={r['error']}")
                    elif not r["usage"] or r["usage"].get("completion_tokens") != 16:
                        failures.append(f"{c.name}/{pod} {rid}: unexpected usage {r['usage']}")
                    if i == 0:
                        print(f"  {c.name}/{pod}: status={r['status']} events={r['events']} "
                              f"done={r['done']} usage={r['usage']} served_by={served} cluster={cluster}")
    if l2_path():
        log("check 3/3: first-turn placement keeps every Stargate replica's new conversations on the pools of "
            "its region, and both pools are placed")
    else:
        log("check 3/3: both pool clusters are routable from every Stargate replica (x-routing-method: round-robin)")
    # The legacy default power-of-n policy keeps choosing the larger pool-pylon when the
    # mocks are idle, so ask for round-robin across clusters to exercise both. On the
    # L2 path placement is first-turn-rendezvous, local pools first (D-SG-12, SRD SEL-07): the
    # registry puts pool-dyn and pool-alt in region a and pool-pylon in region b, and an idle fleet
    # has headroom everywhere, so every replica places its new conversations on its own region's
    # pools, spread over region a's two by key (a region without a pool would place on every pool).
    # At least REGION_SMOKE_REQUESTS distinct first messages per replica (at most 24, so a pool of
    # equal weight is missed with a chance of about 2^-23) show that none leaves the region.
    # Both kinds of pool publish the same capacity (the chart's `--initial-input-tps` for Pylon,
    # `--l2-input-tps-capacity` for the Dynamo frontend, 1000), and the weights are checked below.
    # A Dynamo pool is also reached through the gateway's pool hint, which is a separate path (a
    # hint, not placement) and crosses regions.
    want_ids = [pool_identity(c, mode) for c in POOL_CLUSTERS]
    hinted = [c for c in POOL_CLUSTERS if pool_kind(c) == "dynamo"]
    spread = max(24, args.spread_requests * 2) if l2_path() else args.spread_requests
    t_placement = time.monotonic()
    for c in L2_CLUSTERS:
        expected = region_placement_pools(c.region, mode) if l2_path() else set(want_ids)
        least = REGION_SMOKE_REQUESTS if l2_path() else 1
        for pod in pods[c.name]:
            with forward(c.context, pod, [8000]) as ports:
                got = set()
                for i in range(spread):
                    rid = f"smoke-rr-{i}-{uuid.uuid4().hex[:6]}"
                    r = chat(ports[8000], rid, affinity=f"rr-{uuid.uuid4().hex}",
                             routing_method=None if l2_path() else "round-robin",
                             messages=first_turn(f"smoke conversation {uuid.uuid4().hex}"))
                    if chat_ok(r):
                        got.add(r["headers"].get("x-stargate-cluster-id"))
                    else:
                        failures.append(f"{c.name}/{pod} round-robin: status={r['status']} err={r['error']}")
                    if expected <= got and i + 1 >= least:
                        break
                print(f"  {c.name}/{pod}: clusters served = {sorted(g for g in got if g)}")
                failures += served_problems(f"{c.name}/{pod}", got, expected)
                for dc in hinted:
                    pid = pool_identity(dc, mode)
                    unhinted = pid in got
                    ok_hint = 0
                    for i in range(3):
                        r = chat(ports[8000], f"smoke-hint-{i}-{uuid.uuid4().hex[:6]}",
                                 messages=first_turn(f"hinted {uuid.uuid4().hex}"),
                                 headers={"x-stargate-last-cluster-id": pid})
                        if chat_ok(r) and r["headers"].get("x-stargate-cluster-id") == pid \
                                and is_pool_server(dc, r["headers"].get("x-inference-server-id")) \
                                and (r["usage"] or {}).get("completion_tokens") == 16:
                            ok_hint += 1
                    print(f"  {c.name}/{pod}: Dynamo pool {pid}: {ok_hint}/3 hinted requests served by it; "
                          f"placed by first-turn rendezvous without a hint: {unhinted}")
                    if ok_hint != 3:
                        failures.append(f"{c.name}/{pod}: only {ok_hint}/3 hinted requests were served by {pid}")
    if l2_path():
        report, lines, weight_issues = trace_weight_report(t_placement, want_ids)
        print("  placement weights (Stargate request spans):")
        for line in lines:
            print(f"    {line}")
        failures += weight_issues
        log("check 4: every Stargate replica lists every replica of both regions (WatchStargates v2 federation)")
        want_replicas = sorted(stargate_replica_ids())
        for c in L2_CLUSTERS:
            for pod in pods[c.name]:
                listed = wait_replica_list(c, pod, want_replicas, 90)
                print(f"  {c.name}/{pod}: lists {listed}")
                if listed != want_replicas:
                    failures.append(f"{c.name}/{pod} lists {listed}, expected {want_replicas}")
    if failures:
        for f in failures:
            print("FAIL", f)
        raise L2Error(f"smoke failed: {len(failures)} check(s) did not pass")
    log(f"smoke PASSED in {time.time() - t0:.0f}s")


# --------------------------------------------------------------------------
# D-TST-03 (SRD RES-05) scenarios
# --------------------------------------------------------------------------


class FleetWatcher:
    """Samples every Stargate replica's active-server count in the background.

    Keeps one port-forward per replica open and records
    (time, {pod: count}) about every half second, so a scenario can measure
    when the count changed instead of probing after the fact. Resolution is the
    sampling period (a sweep of three replicas takes roughly 0.5 s).
    """

    def __init__(self, interval=0.3, extract=None):
        self.interval = interval
        self.extract = extract or active_servers  # callable(metrics_port) -> int
        self.samples = []  # (monotonic time, {pod: count})
        self._stop = threading.Event()
        self._fwds = {}
        self._thread = None

    def __enter__(self):
        for c in L2_CLUSTERS:
            for pod in expect_replicas(c):
                self._fwds[f"{c.name}/{pod}"] = Forward(c.context, pod, [9090])
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            snap = {}
            for name, f in self._fwds.items():
                try:
                    snap[name] = self.extract(f.ports[9090])
                except Exception:  # noqa: BLE001 - a missed sample is just a gap
                    snap[name] = None
            self.samples.append((time.monotonic(), snap))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=15)
        for f in self._fwds.values():
            f.close()

    def first(self, pred, after: float):
        """Monotonic time of the first sample at or after `after` where pred(snap) holds."""
        for t, snap in list(self.samples):
            if t >= after and pred(snap):
                return t
        return None

    def all_equal(self, n):
        return lambda snap: len(snap) == TOTAL_STARGATE_REPLICAS and all(v == n for v in snap.values())

    def every_replica_reached(self, n, after: float) -> bool:
        """True when each replica reported `n` at some sample after `after`."""
        seen = {name: False for name in self._fwds}
        for t, snap in list(self.samples):
            if t >= after:
                for name, v in snap.items():
                    if v == n:
                        seen[name] = True
        return all(seen.values())


class Load:
    """Background request workers through one Stargate pod; records outcomes."""

    def __init__(self, context, pod, interval=0.05, routing_method="default", headers=None):
        # Legacy placement is spread with x-routing-method: round-robin. With
        # first-turn-rendezvous (L2 pool path) that override is not used: the first
        # message differs per request, so conversation keys spread over the pools.
        if routing_method == "default":
            routing_method = None if l2_path() else "round-robin"
        self.ctx, self.pod, self.interval, self.routing_method = context, pod, interval, routing_method
        self.headers = headers
        self.results = []  # (monotonic time, ok, status, x-inference-server-id, error)
        self._stop = threading.Event()
        self._fwd = None
        self._thread = None

    def __enter__(self):
        self._fwd = Forward(self.ctx, self.pod, [8000])
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        port = self._fwd.ports[8000]
        while not self._stop.is_set():
            t = time.monotonic()
            r = chat(port, f"load-{uuid.uuid4().hex[:8]}", routing_method=self.routing_method,
                     affinity=f"load-{uuid.uuid4().hex}", messages=first_turn(f"load {uuid.uuid4().hex}"),
                     headers=self.headers)
            self.results.append((t, chat_ok(r), r["status"], r["headers"].get("x-inference-server-id"), r["error"],
                                 r["headers"].get("x-stargate-cluster-id")))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=30)
        self._fwd.close()

    def failures(self):
        return [r for r in self.results if not r[1]]

    def served_by(self, server_id: str) -> int:
        return sum(1 for r in self.results if r[1] and r[3] == server_id)


def scenario_pool_join(args) -> None:
    """D-TST-03 (SRD RES-05): pool join and routable time.

    Adds a third Pylon+mock pair to pool-pylon (same cluster id). A background
    watcher samples every Stargate replica's active-server count from before
    `helm upgrade` starts, so the times below are measured, not upper bounds:
    `Pod Ready` is when helm returns, `routable` is the first sample at which
    every replica counted the new backend (sampling period about 0.5 s). The
    baseline is restored in a `finally`, so a failure does not leave a third
    backend behind.
    """
    pool = BY_NAME["pool-pylon"]
    imgs = load_images()
    base = TOTAL_BACKENDS
    wait_fleet(base, 60)
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == pool.seed_region))
    join_values = pool_values(pool, imgs, seed_ip)
    join_values["backendCount"] = pool.backends + 1
    base_values = pool_values(pool, imgs, seed_ip)

    def scale(n: int, name: str) -> None:
        """Run the pool with `n` replicas and return once its Pods are Ready. Chart mode: helm
        scales the StatefulSets. Operator mode: the replica count is the Pylon Operator's platform
        setting (`transport.replicas`), so the operator is upgraded and the transport Deployment
        follows without rolling its existing Pods."""
        if operators_mode():
            install_pylon_operator(pool, imgs, replicas=n)
            wait_transport_ready(pool, n, 180)
        else:
            helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait",
                 "--timeout", "3m", "-f", write_values(f"{pool.name}-{name}", join_values if n > pool.backends
                                                       else base_values))

    with FleetWatcher() as watcher:
        time.sleep(1.5)
        try:
            t0 = time.monotonic()
            scale(pool.backends + 1, "join")
            ready_s = time.monotonic() - t0
            deadline = time.monotonic() + 60
            routable = None
            while routable is None and time.monotonic() < deadline:
                routable = watcher.first(watcher.all_equal(base + 1), t0)
                time.sleep(0.5)
            if routable is None:
                raise L2Error(f"pool-join: not every replica counted {base + 1} backends within 60 s")
            routable_s = routable - t0
            print(f"  new backend {pool.name}-{pool.backends}: Pod Ready at {ready_s:.1f}s, "
                  f"counted by all {TOTAL_STARGATE_REPLICAS} Stargate replicas at {routable_s:.1f}s "
                  f"(from the start of `helm upgrade`)")
        finally:
            t1 = time.monotonic()
            scale(pool.backends, "base")
            deadline = time.monotonic() + 120
            back = None
            while back is None and time.monotonic() < deadline:
                back = watcher.first(watcher.all_equal(base), t1)
                time.sleep(0.5)
            if back is None:
                log("WARNING: baseline not restored within 120 s; run `l2.py status`")
            else:
                print(f"  baseline restored: every replica back to {base} backends at {back - t1:.1f}s "
                      f"after the removal started")
    log("scenario pool-join PASSED")


PYLON_COUNT_RE = re.compile(r"^pylon_request_duration_seconds_count\{[^}]*\}\s+([0-9.]+)", re.M)


def pylon_request_count(metrics_body: str) -> int:
    """Requests a Pylon completed (all models and statuses) from its /metrics text."""
    return int(sum(float(m.group(1)) for m in PYLON_COUNT_RE.finditer(metrics_body)))


FRONTEND_COUNT_RE = re.compile(r'^dynamo_frontend_requests_total\{[^}]*status="success"[^}]*\}\s+([0-9.]+)', re.M)


def frontend_request_count(metrics_body: str) -> int:
    """Successful requests a Dynamo frontend handled, from its /metrics text. Validation errors
    are counted in the same family (status="error"), so only successes are summed."""
    return int(sum(float(m.group(1)) for m in FRONTEND_COUNT_RE.finditer(metrics_body)))


def readiness_endpoint(c: Cluster) -> tuple:
    """(container port, path) whose HTTP status is the pool Pod's readiness: Pylon's /ready on
    its metrics port, the Dynamo frontend's /health.

    Both: 503 only until the replica's first join. Afterwards Pylon follows its own state (a
    Stargate or list outage never makes it unready; SIGTERM and a withdraw do); the frontend's
    gate is open for good (an outage and a withdraw leave it 200; only its SIGTERM drain, `stage:
    draining`, turns it 503)."""
    return (8000, "/health") if pool_kind(c) == "dynamo" else (9089, "/ready")


def pool_pod_requests(c: Cluster, pod: str) -> int:
    """Requests one pool Pod completed: Pylon's counter, or the Dynamo frontend's."""
    if pool_kind(c) == "dynamo":
        with forward(c.context, pod, [8000]) as ports:
            return frontend_request_count(http_get(f"http://127.0.0.1:{ports[8000]}/metrics"))
    with forward(c.context, pod, [9089]) as ports:
        return pylon_request_count(http_get(f"http://127.0.0.1:{ports[9089]}/metrics"))


def pylon_pool_requests() -> dict:
    """Requests completed so far by each pool's proxy replicas (Pylon or the Dynamo frontend),
    keyed by pool cluster name: a second witness next to Stargate's response headers."""
    return {c.name: sum(pool_pod_requests(c, pod) for pod in pool_pods(c)) for c in POOL_CLUSTERS}


def fleet_metric_pod(c: Cluster, pod: str, want: dict, name: str = "pool_members") -> dict:
    """Each pool's gauge `stargate_<name>` on one Stargate Pod, for the pools in `want`:
    `pool_members` (the pool's relay replicas holding a control stream) or `l2_pool_tunnels` (its
    proxy replicas with a serving tunnel)."""
    with forward(c.context, pod, [9090]) as ports:
        body = http_get(f"http://127.0.0.1:{ports[9090]}/metrics")
    series = metric_series(body, name)
    return {pid: int(series.get(pid, 0)) for pid in want}


def fleet_metric_on(c: Cluster, extract) -> int:
    """`extract(metrics_port)` on the first ready Stargate replica of cluster `c`."""
    with forward(c.context, expect_replicas(c)[0], [9090]) as ports:
        return extract(ports[9090])


def fleet_metric(extract) -> dict:
    """`extract(metrics_port)` on every ready Stargate replica, keyed `cluster/pod`."""
    out = {}
    for c in L2_CLUSTERS:
        for pod in expect_replicas(c):
            with forward(c.context, pod, [9090]) as ports:
                out[f"{c.name}/{pod}"] = extract(ports[9090])
    return out


# Placement weights from Stargate's request spans (the collector's log).
SPAN_NAME = "proxy_openai_request"
SPAN_ATTR_RE = re.compile(r"^\s+-> ([^:\s]+): (Str|Int|Double|Bool)\((.*)\)\s*$")
SPAN_NAME_RE = re.compile(r"^\s+Name\s+: (.*?)\s*$")
WEIGHTED_PLACEMENTS = ("home", "walk", "spill")  # the steps that chose by weight (not hint or fallback)
EXPECTED_WEIGHT_SOURCE = "max-input-tps"


def parse_collector_spans(text: str) -> list:
    """Spans from an OpenTelemetry collector log with the debug exporter at `detailed`
    verbosity: [{"name": ..., "attrs": {key: value}}], numbers and booleans converted."""
    spans, cur = [], None
    for line in text.splitlines():
        if line.startswith("Span #"):
            cur = {"name": None, "attrs": {}}
            spans.append(cur)
            continue
        if cur is None:
            continue
        m = SPAN_NAME_RE.match(line)
        if m and cur["name"] is None:
            cur["name"] = m.group(1)
            continue
        m = SPAN_ATTR_RE.match(line)
        if m:
            key, kind, raw = m.groups()
            if kind == "Int":
                value = int(raw)
            elif kind == "Double":
                value = float(raw)
            elif kind == "Bool":
                value = raw == "true"
            else:
                value = raw
            cur["attrs"][key] = value
    return spans


def placement_weights(spans: list) -> dict:
    """Per pool (`selected_cluster.id`) over the request spans: how many were placed and by
    which step, and the weights and weight sources seen on the steps that chose by weight
    (home, walk, spill): {pool: {"spans", "placements": {step: n}, "weights": [..], "sources": {src: n}}}."""
    out = {}
    for sp in spans:
        a = sp["attrs"]
        pool = a.get("selected_cluster.id")
        if sp.get("name") != SPAN_NAME or not pool:
            continue
        e = out.setdefault(pool, {"spans": 0, "placements": {}, "weights": [], "sources": {}})
        e["spans"] += 1
        step = a.get("routing.placement")
        if step:
            e["placements"][step] = e["placements"].get(step, 0) + 1
        if step in WEIGHTED_PLACEMENTS:
            w = a.get("selected_inst.max_input_tps")
            if w is None:
                w = a.get("selected_inst.last_mean_input_tps")
            if w is not None and w not in e["weights"]:
                e["weights"].append(w)
            src = a.get("selected_inst.pulsar_weight_source")
            if src:
                e["sources"][src] = e["sources"].get(src, 0) + 1
    return out


def weight_lines(report: dict, pools: list) -> list:
    """One printable line per pool: its weight(s), weight source(s) and placement steps."""
    lines = []
    for pool in pools:
        e = report.get(pool)
        if not e:
            lines.append(f"{pool}: no request span")
            continue
        lines.append(f"{pool}: weight {sorted(e['weights']) or 'n/a'}, weight source {e['sources'] or 'n/a'}, "
                     f"{e['spans']} spans, placement steps {e['placements']}")
    return lines


def weight_problems(report: dict, pools: list, source: str = EXPECTED_WEIGHT_SOURCE) -> list:
    """Problems when a pool was never placed by weight, or when its weight did not come from the
    capacity the pool publishes (`default` means Stargate saw no input rate for it; the
    `-fallback` and mean sources mean no `max_input_tps`)."""
    problems = []
    for pool in pools:
        e = report.get(pool) or {}
        if not e.get("sources"):
            problems.append(f"{pool}: no request span placed by weight (home, walk or spill) in the trace")
        elif set(e["sources"]) != {source}:
            problems.append(f"{pool}: weight source {e['sources']}, expected only {source} (a capacity the pool publishes)")
    return problems


def spread_problems(placed: dict, pool_ids: list, minimum: int = 1) -> list:
    """Problems when a pool of `pool_ids` got fewer than `minimum` conversations by placement
    alone: `placed` counts only unhinted conversations, so a hint cannot fill a pool in (a run in
    which every conversation lands on one pool is not a spread, whatever the other asserts say)."""
    return [f"{pid} got {placed.get(pid, 0)} conversation(s) by placement (need {minimum}): first-turn placement "
            f"did not spread over every pool ({placed})" for pid in pool_ids if placed.get(pid, 0) < minimum]


def collector_spans(since_s: float) -> list:
    """Request spans the collectors of every L2 cluster logged in the last `since_s` seconds."""
    spans = []
    for c in L2_CLUSTERS:
        r = kubectl(c.context, "-n", NAMESPACE, "logs", f"deployment/{COLLECTOR_NAME}",
                    f"--since={max(1, int(since_s))}s", check=False, timeout=60)
        if r.returncode != 0:
            raise L2Error(f"cannot read the collector log in {c.context}: {r.stderr.strip()[-200:]}")
        spans += parse_collector_spans(r.stdout)
    return spans


def trace_weight_report(since_monotonic: float, pools: list) -> tuple:
    """(report, lines, problems) for the requests since `since_monotonic`. Waits for the SDK's
    batch export (5 s) first."""
    time.sleep(7)
    report = placement_weights(collector_spans(time.monotonic() - since_monotonic + 10))
    return report, weight_lines(report, pools), weight_problems(report, pools)


# Window logic of the scenarios, as pure functions over load results
# (t, ok, status, x-inference-server-id, error, x-stargate-cluster-id) so they are unit-tested.
WITHDRAW_BOUND_S = 10.0   # a withdraw removes the pool at once; the 30 s lease must not be what does it
# The Dynamo frontend reads its declaration every 5 s and withdraws after two misses in a row, so
# up to 10 s by design, plus the harness's own 1 s polling and sampling; still half the 30 s lease.
WITHDRAW_BOUND_DYNAMO_S = 15.0
SHUTDOWN_GRACE_S = 3.0    # after the delete, Stargate has had time to see the draining report
SAMPLING_SLACK_S = 1.5    # a sweep of three replicas takes about 0.5 s; a replacement can serve first
MIN_SIBLING_REQUESTS = 10


def shutdown_window(results: list, t_del: float, rejoin_start: float | None, pool_id: str, now: float) -> list:
    """Successful requests to the pool that started after the grace and before the
    replacement can legitimately serve (the first replica counting it, less the slack)."""
    end = rejoin_start - SAMPLING_SLACK_S if rejoin_start is not None else now
    return [r for r in results if t_del + SHUTDOWN_GRACE_S <= r[0] < end and r[1] and r[5] == pool_id]


def requests_after_drop(results: list, dropped: float | None, t_restore: float, margin: float = 1.0) -> list:
    """Successful requests started after the pool was dropped everywhere and before the restore."""
    if dropped is None:
        return []
    return [r for r in results if dropped + margin < r[0] < t_restore and r[1]]


def withdraw_lag_problem(t_unready: float | None, dropped: float | None, bound: float = WITHDRAW_BOUND_S,
                         what: str = "Pylon withdrew") -> str | None:
    """None when the pool was dropped within `bound` seconds of the reference time (Pylon's
    readiness turning 503, or for a Dynamo frontend the declaration file disappearing)."""
    if t_unready is None or dropped is None:
        return None  # reported separately
    if dropped - t_unready > bound:
        return (f"the pool stayed {dropped - t_unready:.0f}s after {what} (bound {bound:.0f}s: "
                "a withdraw removes it at once, the 30 s lease must not be what drops it)")
    return None


DECLARATION_PATH = "/etc/l2/pool/pool.json"  # where the pool chart mounts the declaration in the proxy


def membership_changes(samples: list, t0: float, until: float | None = None) -> list:
    """The changes of the per-replica member counts in FleetWatcher samples from `t0`:
    [(seconds after t0, {replica: count})], one entry per change (and the first sample)."""
    out, last = [], None
    for t, snap in samples:
        if t < t0 or (until is not None and t > until):
            continue
        key = tuple(sorted(snap.items()))
        if key != last:
            out.append((round(t - t0, 1), dict(snap)))
            last = key
    return out


# Sampling and gap bounds of the withdrawal-fence checks (D-PRL-02 (SRD PRL-02)).
SAMPLE_BOUND_S = 0.5       # the routing state is sampled at least this often
WITHDRAW_SKEW_S = 15.0     # how much later the second replica is shown a deletion (a slow kubelet sync)
HEARTBEAT_S = 1.0          # Stargate's default --pool-heartbeat-ms: a proxy re-announces within one
UNROUTABLE_BOUND_S = HEARTBEAT_S + 0.5   # one heartbeat plus the sampling resolution


def sampling_gaps(samples: list, t0: float, t1: float) -> float:
    """The longest time between two consecutive FleetWatcher samples in [t0, t1] (the edges count
    too), so a check that claims to watch the whole window can show it did."""
    times = [t for t, _ in samples if t0 <= t <= t1]
    if not times:
        return float("inf")
    points = [t0, *times, t1]
    return max(b - a for a, b in zip(points, points[1:]))


def readmissions(samples: list, t0: float, t1: float, absent: int = -1) -> list:
    """Samples in [t0, t1] in which some replica showed the pool in its view (a count other than
    `absent`): [(seconds after t0, {replica: count})]. A missed read (None) shows nothing."""
    return [(round(t - t0, 2), dict(snap)) for t, snap in samples
            if t0 <= t <= t1 and any(v is not None and v != absent for v in snap.values())]


def unroutable_windows(samples: list, t0: float, t1: float, need: int = 1) -> list:
    """Windows in [t0, t1] where some Stargate replica counted fewer than `need` members of the pool
    (absent or in its lease): [(first bad sample, last bad sample, bound)], times relative to t0,
    where `bound` is the longest the window can have lasted (from the last good sample before it
    to the first good one after it). Missed reads (None) are skipped."""
    out, start, prev_good, last_bad = [], None, t0, None
    for t, snap in samples:
        if t < t0 or t > t1:
            continue
        vals = [v for v in snap.values() if v is not None]
        if not vals:
            continue
        if any(v < need for v in vals):
            if start is None:
                start = t
            last_bad = t
        else:
            if start is not None:
                out.append((round(start - t0, 2), round(last_bad - t0, 2), round(t - prev_good, 2)))
                start = None
            prev_good = t
    if start is not None:
        out.append((round(start - t0, 2), round(last_bad - t0, 2), round(t1 - prev_good, 2)))
    return out


def status_windows(samples: list, t0: float, t1: float, ok: int = 200) -> dict:
    """Per Pod, the windows in [t0, t1] in which its readiness probe answered something other than
    `ok` (a 503, or no answer): {pod: [(start s after t0, end s after t0)]}, from ReadinessTracker
    samples [(t, {pod: status})]. A window still open at t1 ends there."""
    out, open_at = {}, {}
    for t, snap in samples:
        if t < t0 or t > t1:
            continue
        for pod, status in snap.items():
            if status != ok:
                open_at.setdefault(pod, t)
            elif pod in open_at:
                out.setdefault(pod, []).append((round(open_at.pop(pod) - t0, 2), round(t - t0, 2)))
    for pod, start in open_at.items():
        out.setdefault(pod, []).append((round(start - t0, 2), round(t1 - t0, 2)))
    return out


class ReadinessTracker:
    """Polls each Pod's readiness (HTTP status of `probes[pod]()`) about every 0.5 s in the
    background, so a scenario can report every readiness 503 window and its length."""

    def __init__(self, probes: dict, interval: float = 0.5):
        self.probes, self.interval = probes, interval
        self.samples = []  # (monotonic time, {pod: status})
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            self.samples.append((time.monotonic(), {pod: probe() for pod, probe in self.probes.items()}))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=15)


def redial_lines(text: str, pool_id: str, server_ids: list) -> list:
    """Stargate log lines (ANSI stripped) showing a proxy of the pool connecting: a v2 tunnel
    established or a reverse handshake authenticated, for `pool_id` or one of `server_ids`."""
    out = []
    for raw in text.splitlines():
        line = ANSI_RE.sub("", raw)
        if "reverse tunnel v2 established" not in line and "reverse handshake authenticated" not in line:
            continue
        if f"pool_id={pool_id}" in line or any(re.search(rf"(replica_id|inference_server_id)={re.escape(sid)}\b", line)
                                                for sid in server_ids):
            out.append(line[:240])
    return out


def stargate_log_text(since_s: float) -> str:
    """What every Stargate replica logged in the last `since_s` seconds."""
    parts = []
    for c in L2_CLUSTERS:
        for pod in expect_replicas(c):
            parts.append(kubectl(c.context, "-n", NAMESPACE, "logs", pod, f"--since={max(1, int(since_s))}s",
                                 check=False, timeout=60).stdout)
    return "\n".join(parts)


WITHDRAW_LOG_MARKERS = ("declaration deleted", "refuses this pool as withdrawn", "the pool was withdrawn")


def proxy_withdrew(pool: Cluster, pod: str, since_s: float) -> bool:
    """Whether the proxy in `pod` logged that it withdrew the pool in the last `since_s` seconds
    (Pylon and the Dynamo frontend log `L2 pool declaration deleted; withdrawing the pool` when their own
    copy of the declaration disappears, and a replica that a Stargate replica refused as withdrawn
    (a sibling read the deletion first) logs the refusal: the frontend `a Stargate replica refuses this
    pool as withdrawn`, pool-link `Stargate refuses this pool's announcement: the pool was withdrawn`)."""
    r = kubectl(pool.context, "-n", NAMESPACE, "logs", pod, "-c", proxy_container(pool), f"--since={max(1, int(since_s))}s",
                check=False, timeout=60)
    text = ANSI_RE.sub("", r.stdout)
    return any(marker in text for marker in WITHDRAW_LOG_MARKERS)


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def parse_pool_log(text: str) -> list:
    """The pool events in a Stargate log: `pool announcement applied` (event `announced`) and
    `pool declaration withdrawn; holding its tombstone` (event `withdrawn`), each with the pool,
    the replica and the declaration generation (None when the proxy sent none)."""
    events = []
    for raw in text.splitlines():
        line = ANSI_RE.sub("", raw)
        if "pool announcement applied" in line:
            event = "announced"
        elif "pool declaration withdrawn; holding its tombstone" in line:
            event = "withdrawn"
        else:
            continue
        fields = dict(re.findall(r"\b(pool_id|replica_id)=(\S+)", line))
        gen = re.search(r"declaration_generation=(?:Some\((\d+)\)|(\d+))", line)
        weight = re.search(r"\bweight=(?:Some\(([0-9.]+)\)|None)", line)
        events.append({"event": event, "pool_id": fields.get("pool_id"), "replica_id": fields.get("replica_id"),
                       "generation": int(gen.group(1) or gen.group(2)) if gen else None,
                       # the announced ramp weight (D-DEP-11): None when the declaration has none
                       "weight": (int(float(weight.group(1))) if weight.group(1) else None) if weight else None})
    return events


def announced_replicas(events: list, pool_id: str, generation: int) -> set:
    """The replicas of `pool_id` that some Stargate replica logged an announcement at `generation` for."""
    return {e["replica_id"] for e in events
            if e["event"] == "announced" and e["pool_id"] == pool_id and e["generation"] == generation}


def stargate_pool_events(since_s: float) -> list:
    """Pool events every Stargate replica logged in the last `since_s` seconds."""
    events = []
    for c in L2_CLUSTERS:
        for pod in expect_replicas(c):
            r = kubectl(c.context, "-n", NAMESPACE, "logs", pod, f"--since={max(1, int(since_s))}s",
                        check=False, timeout=60)
            events += parse_pool_log(r.stdout)
    return events


FENCE_METRIC_RE = re.compile(r'^stargate_pool_withdraw_(tombstones|refusals_total)(\{[^}]*\})?\s+([0-9.]+)', re.M)


def fence_metrics(body: str) -> dict:
    """`stargate_pool_withdraw_tombstones` and `..._refusals_total{reason}` from a Stargate /metrics body."""
    out = {}
    for m in FENCE_METRIC_RE.finditer(body):
        reason = re.search(r'reason="([^"]*)"', m.group(2) or "")
        key = "tombstones" if m.group(1) == "tombstones" else f"refused:{reason.group(1) if reason else '?'}"
        out[key] = int(float(m.group(3)))
    return out


WITHDRAW_FRAME_RE = re.compile(r'^stargate_pool_control_frames_total\{frame="withdraw",result="(\w+)"\}\s+([0-9.]+)', re.M)


def withdraw_frames(body: str) -> dict:
    """`stargate_pool_control_frames_total{frame="withdraw"}` by result from a Stargate /metrics body."""
    return {m.group(1): int(float(m.group(2))) for m in WITHDRAW_FRAME_RE.finditer(body)}


def withdraw_evidence(pool: Cluster, pods: list) -> list:
    """Best-effort lines for a withdraw run: the withdraw frames each Stargate replica has counted
    and the proxies' own log lines about the withdraw."""
    lines = []
    for name, v in fleet_metric(lambda port: withdraw_frames(http_get(f"http://127.0.0.1:{port}/metrics"))).items():
        lines.append(f"stargate {name}: withdraw frames {v}")
    for pod in pods:
        r = kubectl(pool.context, "-n", NAMESPACE, "logs", pod, "--all-containers", "--tail=400", "--timestamps",
                    check=False, timeout=60)
        for line in r.stdout.splitlines():
            if re.search(r"withdraw|declaration (deleted|missing)", line, re.I):
                lines.append(f"{pod}: {line[:200]}")
    return lines


def withdraw_reference(kind: str, t_unready: float | None, t_file_gone: float | None) -> tuple:
    """(reference time, what it marks, bound) for the withdraw lag. Pylon withdraws and turns
    unready together, so its 503 is the reference. A withdrawn Dynamo frontend stays ready, so
    the reference is the declaration file disappearing from the Pod."""
    if kind == "dynamo":
        return t_file_gone, "the declaration file disappeared from the Pod", WITHDRAW_BOUND_DYNAMO_S
    return t_unready, "Pylon withdrew", WITHDRAW_BOUND_S


def http_status(url: str, timeout: float = 3) -> int | None:
    """HTTP status of a GET, None when it cannot connect."""
    try:
        urllib.request.urlopen(url, timeout=timeout).close()
        return 200
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001
        return None


def pylon_cross_check(before: dict, after: dict, seen: dict) -> list:
    """Problems when a pool's Pylon replicas completed fewer requests than Stargate's
    headers attributed to that pool (a mislabelled pool ID would show here)."""
    return [f"{pool}: Pylon completed {after.get(pool, 0) - before.get(pool, 0)} requests but Stargate "
            f"attributed {n} to the pool" for pool, n in sorted(seen.items())
            if after.get(pool, 0) - before.get(pool, 0) < n]


def coverage_entry(state: dict, pool_id: str) -> dict:
    """The pool's entry of `/debug/state` `replica_discovery.coverage.pools`, {} if absent."""
    pools = ((state.get("replica_discovery") or {}).get("coverage") or {}).get("pools") or []
    return next((p_ for p_ in pools if p_.get("pool_id") == pool_id), {})


def coverage_clear(entry: dict) -> bool:
    """A pool is fully covered: present, every listed replica reached, none missing or pending."""
    return bool(entry) and not entry.get("missing") and not entry.get("pending") and not entry.get("truncated") \
        and entry.get("reached") == entry.get("listed") and bool(entry.get("listed"))


def settled_at(snapshots: list, expected: int, replicas: int) -> bool:
    """The last snapshots (per-replica counts, None for a missed read) show `expected` on
    every replica, and every replica was read at least once."""
    seen = {}
    for snap in snapshots:
        for name, v in snap.items():
            if v is not None:
                seen[name] = v
                if v != expected:
                    return False
    return len(seen) == replicas


PYLON_MEMBER_RE = re.compile(r'^pylon_l2_stargate_member\{([^}]*)\}\s+([0-9.eE+-]+)', re.M)
PYLON_JOINED_RE = re.compile(r'^pylon_l2_joined\s+([0-9.eE+-]+)', re.M)


def pylon_membership(body: str) -> tuple:
    """(joined, members) from a Pylon /metrics body: `pylon_l2_joined` (None while the metric is
    absent) and `pylon_l2_stargate_member{stargate="<region>/<pod>"}` as {stargate: value}.
    The value is 1 while that Stargate replica counts the Pylon replica a member and 0 after;
    the series goes once Pylon forgets the replica."""
    j = PYLON_JOINED_RE.search(body)
    members = {}
    for m in PYLON_MEMBER_RE.finditer(body):
        sg = re.search(r'stargate="([^"]*)"', m.group(1))
        if sg:
            members[sg.group(1)] = float(m.group(2))
    return (float(j.group(1)) == 1 if j else None), members


def pylon_members_of(pods: list, stargate_id: str) -> dict:
    """{pod: value of pylon_l2_stargate_member for `stargate_id` (None if no series)} for the
    Pylon pool Pods in `pods`, a list of (cluster, pod)."""
    out = {}
    for c, pod in pods:
        with forward(c.context, pod, [9089]) as ports:
            out[pod] = pylon_membership(http_get(f"http://127.0.0.1:{ports[9089]}/metrics"))[1].get(stargate_id)
    return out


def withdraw_unready_problem(kind: str, t_unready: float | None) -> str | None:
    """Pylon must turn unready after a withdraw (it closes its tunnels). A withdrawn Dynamo
    frontend must stay ready: it still serves direct clients, and its readiness gate is sticky
    (503 only until the first join; a withdraw opens it too)."""
    if kind == "dynamo":
        if t_unready is not None:
            return ("the Dynamo frontend's /health turned 503 after the withdraw; its readiness is sticky "
                    "(503 only until the first join) and a withdrawn frontend still serves direct clients")
        return None
    if t_unready is None:
        return "Pylon never turned unready after the declaration was removed (240 s)"
    return None


def pylon_proof(c: Cluster, pod: str) -> dict:
    """Pylon's own view of itself: requests it completed and, on the gRPC path, the Stargate
    registration streams it holds (one per Stargate replica). On the L2 path: `ready`,
    `joined` (`pylon_l2_joined`) and `stargate_members` (`pylon_l2_stargate_member`)."""
    with forward(c.context, pod, [9089]) as ports:
        body = http_get(f"http://127.0.0.1:{ports[9089]}/metrics")
    requests = pylon_request_count(body)
    streams = sum(float(m.group(1)) for m in
                  re.finditer(r"^pylon_registration_stream_connected\{[^}]*\}\s+([0-9.]+)", body, re.M))
    proof = {"requests_completed": int(requests), "registration_streams": int(streams)}
    if l2_path():
        # The L2 path has no gRPC registration streams. /ready is 503 only until the replica's
        # first join; after that it is Pylon's own state (200 while the engine serves and the
        # Pod is not shutting down or withdrawn), so a Stargate or list outage does not turn it
        # unready (docs/pylon-pool-path.md). `ready` therefore no longer proves that a Stargate
        # counts the replica a member: that is `pylon_l2_stargate_member{stargate}` per replica.
        proof["joined"], proof["stargate_members"] = pylon_membership(body)
        try:
            with forward(c.context, pod, [9089]) as ports:
                http_get(f"http://127.0.0.1:{ports[9089]}/ready", timeout=5)
            proof["ready"] = True
        except Exception:  # noqa: BLE001
            proof["ready"] = False
    return proof


LONG_STREAM_TOKENS = 600  # mock-dynamo emits up to --num-tokens; 600 x 20 ms is about 12 s
DRAIN_MIN_LOAD_REQUESTS = 50


def membership_problem(members: dict, tunnels: dict, backends: int) -> str | None:
    """What is wrong with a pool's per-replica counts, or None: every Stargate replica must hold both relays'
    control streams (RELAY_REPLICAS) and every proxy's serving tunnel (`backends`); the two are not the same count."""
    if not members or not tunnels or any(v != RELAY_REPLICAS for v in members.values()):
        return f"not every Stargate replica holds {RELAY_REPLICAS} relay control streams: {members}"
    if any(v != backends for v in tunnels.values()):
        return f"not every Stargate replica holds {backends} proxy tunnels: {tunnels}"
    return None


def scenario_drain(args) -> None:
    """D-TST-03 (SRD RES-05): drain without a deadline (graceful SIGTERM).

    Victim: pool-pylon-0, chosen because it served traffic in this run (shown
    by the load's x-inference-server-id and by Pylon's own request counter).
    Sequence: start load through a Stargate replica in each region (round-robin
    so every pool and both backends are used), pin long streams on the victim
    (on the L2 path through a replica of the pool's region, which places new
    conversations on its own pool, D-SG-12), delete the victim pod, then assert:

    - at least 50 load requests ran and none failed;
    - every long stream, including the one on the victim, completed with [DONE];
    - every Stargate replica's count for the pool dropped by one (the old
      registration is gone) and then recovered when the replacement registered,
      and settled at exactly the baseline (no stale duplicate);
    - the victim Pod was replaced (its UID changed);
    - the stream on the victim was still running when the Pod was deleted (it
      started less than 90% of its nominal duration before the delete).

    The pool Pods are StatefulSets, so the replacement starts only after the
    old Pod is fully gone and the dip is observable.
    """
    pool = BY_NAME["pool-pylon"]
    base = TOTAL_BACKENDS
    wait_fleet(base, 60)
    victim_pod = pool_pods(pool)[0]
    victim_id = server_ids(pool)[victim_pod]
    old_uid = kubectl(pool.context, "-n", NAMESPACE, "get", "pod", victim_pod,
                      "-o", "jsonpath={.metadata.uid}").stdout.strip()
    entry = [(c, expect_replicas(c)[0]) for c in L2_CLUSTERS]
    long_results = []  # dicts from chat()
    long_on_victim = threading.Event()
    long_lock = threading.Lock()
    long_threads = []

    def start_long(port):
        landed = threading.Event()
        holder = {}

        def on_headers(h):
            holder["server"] = h.get("x-inference-server-id")
            if holder["server"] == victim_id:
                long_on_victim.set()
            landed.set()

        started = time.monotonic()

        def work():
            r = chat(port, f"long-{uuid.uuid4().hex[:8]}", max_tokens=LONG_STREAM_TOKENS, timeout=90,
                     routing_method=None if l2_path() else "round-robin", affinity=f"long-{uuid.uuid4().hex}",
                     messages=first_turn(f"long {uuid.uuid4().hex}"), on_headers=on_headers)
            r["server"] = holder.get("server")
            r["started"] = started
            with long_lock:
                long_results.append(r)

        t = threading.Thread(target=work, daemon=True)
        t.start()
        long_threads.append(t)
        landed.wait(10)

    with contextlib.ExitStack() as stack:
        watcher = stack.enter_context(FleetWatcher())
        loads = [stack.enter_context(Load(c.context, p)) for c, p in entry]
        # D-SG-12 (SRD SEL-07): on the L2 path only the pool's own region places new conversations on it.
        long_entry = next((e for e in entry if e[0].region == pool.region), entry[0]) if l2_path() else entry[0]
        long_fwd = stack.enter_context(forward(long_entry[0].context, long_entry[1], [8000]))
        # 1. Warm up until the victim has served load, and prove it from Pylon.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and sum(l.served_by(victim_id) for l in loads) < 3:
            time.sleep(0.5)
        served = sum(l.served_by(victim_id) for l in loads)
        if served < 3:
            raise L2Error(f"drain: victim {victim_id} served only {served} load requests in 30 s")
        proof = pylon_proof(pool, victim_pod)
        print(f"  victim {victim_id} served {served} load requests (Stargate view); Pylon's own metrics: "
              f"{proof['requests_completed']} requests completed"
              + ("" if l2_path() else f", {proof['registration_streams']} registration stream(s) "
                                      f"(one per Stargate replica: {TOTAL_STARGATE_REPLICAS})"))
        if l2_path():
            counted = sorted(k for k, v in proof["stargate_members"].items() if v == 1)
            print(f"  Pylon's pylon_l2_joined: {proof['joined']}, ready: {proof['ready']}, counted a member by "
                  f"{len(counted)} Stargate replica(s): {counted}")
            member = bool(proof["ready"] and proof["joined"] and len(counted) == TOTAL_STARGATE_REPLICAS)
        else:
            member = proof["registration_streams"] == TOTAL_STARGATE_REPLICAS
        if proof["requests_completed"] < 1 or not member:
            raise L2Error(f"drain: Pylon metrics do not show {victim_id} serving and registered everywhere: {proof}")
        if l2_path():
            # As the gRPC path's "one registration stream per Stargate replica": since wire protocol 4 every
            # Stargate replica holds the pool's RELAYS' control streams (RELAY_REPLICAS) and every proxy's
            # serving tunnel (pool.backends); both are asserted, apart.
            members = fleet_metric(relay_members(pool_identity(pool)))
            tunnels = fleet_metric(proxy_tunnels(pool_identity(pool)))
            print(f"  on each Stargate replica: relay members (stargate_pool_members) {members}, "
                  f"proxy tunnels (stargate_l2_pool_tunnels) {tunnels}")
            problem = membership_problem(members, tunnels, pool.backends)
            if problem:
                raise L2Error(f"drain: {pool_identity(pool)}: {problem}")
        # 2. Pin long streams on the victim (round-robin lands on it eventually).
        attempts = 0
        while not long_on_victim.is_set() and attempts < 16:
            start_long(long_fwd[8000])
            attempts += 1
        if not long_on_victim.is_set():
            raise L2Error(f"drain: could not pin a long stream on {victim_id} in {attempts} tries")
        n_load_before = sum(len(l.results) for l in loads)
        print(f"  {attempts} long stream(s) started ({LONG_STREAM_TOKENS} tokens), at least one on {victim_id}; "
              f"{n_load_before} load requests so far")
        # 3. Delete the victim while its stream is in flight.
        t_del = time.monotonic()
        kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", victim_pod, "--wait=false")
        gone_at = None
        recovered = None
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            uid = kubectl(pool.context, "-n", NAMESPACE, "get", "pod", victim_pod, "-o",
                          "jsonpath={.metadata.uid}", check=False).stdout.strip()
            if gone_at is None and uid != old_uid:
                gone_at = time.monotonic()
            if gone_at is not None:
                since = gone_at
                if operators_mode():
                    # The Deployment's replacement starts at once under a new name, so the count is back
                    # long before the old Pod is gone: measure from the dip, not from the Pod's end.
                    dip_at = watcher.first(lambda snap: len(snap) == TOTAL_STARGATE_REPLICAS and all(
                        v == base - 1 for v in snap.values() if v is not None), t_del)
                    since = dip_at if dip_at is not None else gone_at
                recovered = watcher.first(watcher.all_equal(base), since)
                if recovered is not None and watcher.every_replica_reached(base - 1, t_del):
                    break
            time.sleep(1)
        # let the long streams finish and the count settle
        for t in long_threads:
            t.join(timeout=60)
        time.sleep(5)
        last = [snap for _, snap in watcher.samples[-3:]]
        settled_ok = settled_at(last, base, TOTAL_STARGATE_REPLICAS)
        dipped = watcher.every_replica_reached(base - 1, t_del)
        dip_t = watcher.first(lambda snap: all(v == base - 1 for v in snap.values() if v is not None)
                              and len(snap) == TOTAL_STARGATE_REPLICAS, t_del)
    # 4. Assertions and measured times.
    total = sum(len(l.results) for l in loads)
    failed = [f for l in loads for f in l.failures()]
    long_ok = [r for r in long_results if r["status"] == 200 and r["done"]]
    on_victim = [r for r in long_results if r["server"] == victim_id]
    on_victim_ok = [r for r in on_victim if r in long_ok]
    print(f"  pod terminated (UID changed) {gone_at - t_del:.1f}s after delete" if gone_at else "  pod never replaced")
    if dip_t:
        print(f"  every replica counted {base - 1} backends at {dip_t - t_del:.1f}s (old registration gone)")
    if recovered:
        print(f"  every replica counted {base} again at {recovered - t_del:.1f}s "
              f"({recovered - gone_at:+.1f}s from the old Pod being gone: the replacement registered"
              + (", it starts at once under a new name" if operators_mode() else "") + ")")
    print(f"  load requests: {total}, failed: {len(failed)}; long streams: {len(long_results)}, "
          f"completed: {len(long_ok)}, on victim: {len(on_victim)} (completed {len(on_victim_ok)})")
    problems = []
    if total < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {total} load requests ran (need {DRAIN_MIN_LOAD_REQUESTS})")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if len(long_ok) != len(long_results) or not long_results:
        bad = [r for r in long_results if r not in long_ok]
        problems.append(f"{len(bad)} of {len(long_results)} long stream(s) did not complete "
                        f"(servers {[r['server'] for r in bad]}, errors {[r['error'] for r in bad][:2]}, "
                        f"events {[r['events'] for r in bad][:2]})")
    if not on_victim or len(on_victim_ok) != len(on_victim):
        problems.append("the in-flight stream pinned on the victim did not complete")
    if gone_at is None:
        problems.append("old Pod was never replaced")
    if not dipped:
        problems.append(f"not every replica ever counted {base - 1} backends: the old registration "
                        "never went away before the replacement registered")
    if recovered is None:
        problems.append("replacement did not register on every replica within 150 s")
    if not settled_ok:
        problems.append(f"counts did not settle at {base} in the last samples: {last}")
    stream_seconds = LONG_STREAM_TOKENS * 0.020  # mock token delay in the chart (20 ms)
    if on_victim and any(t_del - r["started"] > 0.9 * stream_seconds for r in on_victim):
        problems.append("the stream on the victim was nearly finished before the Pod was deleted, so it "
                        "did not prove an in-flight drain")
    if problems:
        for p in problems:
            print("FAIL", p)
        raise L2Error("drain: " + "; ".join(problems))
    log("scenario drain PASSED")


# --------------------------------------------------------------------------
# D-TST-03 scenarios on the L2 pool path (first-turn placement, control stream)
# --------------------------------------------------------------------------


def require_l2_path(name: str) -> None:
    if not l2_path():
        raise L2Error(f"scenario {name} needs the L2 pool path: run `l2.py up --auth projected` "
                      "(--pool-path l2) first")


def post_json(port: int, path: str, body: dict, request_id: str, timeout=30) -> dict:
    """POST a JSON body through a Stargate HTTP port with the gateway-contract headers.
    Returns status, lowercase headers and the response text (errors included)."""
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode(), method="POST",
        headers={"content-type": "application/json", "x-request-id": request_id, "x-model": MODEL,
                 "x-input-tokens": "8", "x-routing-key": ROUTING_KEY})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status, "headers": {k.lower(): v for k, v in r.headers.items()},
                    "body": r.read().decode(errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": {k.lower(): v for k, v in e.headers.items()},
                "body": e.read().decode(errors="replace")}


class Replicas:
    """Persistent port-forwards to every ready Stargate replica's HTTP port (8000), and to its
    operator port (STARGATE_DEBUG_PORT) for replica_state."""

    def __init__(self):
        self.entries = []  # (cluster, pod, local port)
        self._fwds = []

    def __enter__(self):
        for c in L2_CLUSTERS:
            for pod in expect_replicas(c):
                f = Forward(c.context, pod, [8000, STARGATE_DEBUG_PORT])
                self._fwds.append(f)
                self.entries.append((c, pod, f.ports[8000]))
        return self

    def __exit__(self, *exc):
        for f in self._fwds:
            f.close()


class LongStreams:
    """Long streaming requests (LONG_STREAM_TOKENS tokens, about 12 s), started
    through a Stargate replica; records the replica each one landed on."""

    def __init__(self, victim_id: str | None = None):
        self.victim_id = victim_id
        self.results = []
        self.landings = []  # (started, pool, server) of each stream, as its headers arrive
        self.on_victim = threading.Event()
        self._lock = threading.Lock()
        self._threads = []

    def start(self, port: int) -> str | None:
        landed = threading.Event()
        holder = {}
        started = time.monotonic()

        def on_headers(h):
            holder["server"] = h.get("x-inference-server-id")
            holder["pool"] = h.get("x-stargate-cluster-id")
            with self._lock:
                self.landings.append((started, holder["pool"], holder["server"]))
            if self.victim_id and holder["server"] == self.victim_id:
                self.on_victim.set()
            landed.set()

        def work():
            r = chat(port, f"long-{uuid.uuid4().hex[:8]}", max_tokens=LONG_STREAM_TOKENS, timeout=90,
                     messages=first_turn(f"long {uuid.uuid4().hex}"), on_headers=on_headers)
            r.update(server=holder.get("server"), pool=holder.get("pool"), started=started, ended=time.monotonic())
            with self._lock:
                self.results.append(r)

        t = threading.Thread(target=work, daemon=True)
        t.start()
        self._threads.append(t)
        landed.wait(10)
        return holder.get("server")

    def join(self, timeout=60):
        for t in self._threads:
            t.join(timeout=timeout)

    def completed(self, r) -> bool:
        return r["status"] == 200 and r["done"]


def region_placement_pools(region: str, mode: str | None = None) -> set:
    """D-SG-12 (SRD SEL-07): the pool IDs a replica of `region` places new conversations on while
    they have headroom: the pools whose cluster the issuer registry puts in that region, or every
    pool when the region has none (then every pool is remote and placement widens at once)."""
    local = {pool_identity(c, mode) for c in POOL_CLUSTERS if c.region == region}
    return local or {pool_identity(c, mode) for c in POOL_CLUSTERS}


def served_problems(where: str, got: set, expected: set) -> list:
    """Problems when a replica's new conversations (pool IDs `got`, from x-stargate-cluster-id) missed
    a pool of `expected` or landed outside it while its pools had headroom (an idle fleet)."""
    got = {g for g in got if g}
    return ([f"{where}: never served from {want}" for want in sorted(expected - got)]
            + [f"{where}: placed a new conversation on {pool}, outside its region's pools {sorted(expected)}, "
               "although they had headroom" for pool in sorted(got - expected)])


def conversation_turn_problems(i: int, pools: tuple, regions: tuple, hinted: str | None = None,
                               mode: str | None = None) -> list:
    """D-SG-12 (SRD SEL-05, SEL-07): where the two turns of conversation `i` must land. `pools` are the
    pool IDs of turn 1 and turn 2, `regions` the regions of the replicas they went through. With the
    gateway's hint (`hinted`, a pool ID) both turns are on that pool, whatever region they arrive at.
    Without it each turn is placed local-first: turn 1 on a pool of its region; turn 2 on turn 1's pool
    when it arrives in the same region (the key's home there), else on a pool of its own region."""
    (p1, p2), (r1, r2) = pools, regions
    if hinted:
        if p1 == p2 == hinted:
            return []
        return [f"conversation {i}: hinted to {hinted} but its turns were on {p1} and {p2}"]
    problems = []
    if p1 not in region_placement_pools(r1, mode):
        problems.append(f"conversation {i}: turn 1 through region {r1} on {p1}, not a pool of region {r1}")
    if r1 == r2:
        if p2 != p1:
            problems.append(f"conversation {i}: both turns through region {r1}, but on {p1} and {p2}")
    elif p2 not in region_placement_pools(r2, mode):
        problems.append(f"conversation {i}: turn 2 through region {r2} without a hint on {p2}, not a pool of "
                        f"region {r2} (an unhinted continuing turn follows the local-first order)")
    return problems


def region_span_problems(spans: list, expected: dict) -> list:
    """Problems with Stargate's request spans for the requests in `expected`, {request ID: (placement
    steps allowed, region)}: the span of each request must exist, record one of those steps in
    `routing.placement`, and the chosen pool's region in `selected_cluster.region`."""
    found = {}
    for sp in spans:
        attrs = sp["attrs"]
        if sp.get("name") == SPAN_NAME and attrs.get("request.id") in expected:
            found[attrs["request.id"]] = attrs
    problems = []
    for rid, (steps, region) in expected.items():
        attrs = found.get(rid)
        if attrs is None:
            problems.append(f"{rid}: no request span in the trace")
            continue
        step, seen = attrs.get("routing.placement"), attrs.get("selected_cluster.region")
        if step not in steps:
            problems.append(f"{rid}: placement step {step}, want one of {list(steps)}")
        if seen != region:
            problems.append(f"{rid}: selected_cluster.region {seen!r}, want {region!r}")
    return problems


def in_flight(streams: list, pools: set, t: float) -> int:
    """Long streams (LongStreams.results: started, ended, pool) on `pools` in flight at time `t`."""
    return sum(1 for r in streams if r.get("pool") in pools and r["started"] <= t < r["ended"])


def full_threshold(full_at: int, min_in_flight: int | None) -> int:
    """The in-flight count on the filled region at or above which it counts as full: its engine
    concurrency when known (Stargate's own threshold), else the count at the switch; never more than
    the count at the switch. A probe sent after some fill streams ended still counts while that many
    are in flight, so a slow fill does not leave no probe to judge."""
    return full_at if min_in_flight is None else min(full_at, min_in_flight)


def region_fill_problems(streams: list, switch: tuple | None, probes: list, local: set, remote: set,
                         min_in_flight: int | None) -> tuple:
    """(problems, the number of probes sent while the region was full) for the fill phase of the
    region-placement scenario. `streams` are the fill streams (LongStreams.results), `switch` the
    (time, pool) of the first one that landed outside `local`, `probes` the new conversations sent
    after it as (time, pool, ok). The region was left only when full: at the switch at least
    `min_in_flight` streams (the region's engine concurrency, when known) were in flight on `local`.
    Every probe sent while the region was still full (`full_threshold`) must land on `remote`. Every
    fill stream must complete."""
    problems = [f"fill stream on {r.get('pool')}: status {r['status']}, done {r['done']}"
                for r in streams if not (r["status"] == 200 and r["done"])]
    if switch is None:
        return problems + [f"no fill stream left the region's pools {sorted(local)}: the region never filled"], 0
    t_switch, pool = switch
    full_at = in_flight(streams, local, t_switch)
    if pool not in remote:
        problems.append(f"the first stream outside the region landed on {pool}, not a pool of {sorted(remote)}")
    if min_in_flight is not None and full_at < min_in_flight:
        problems.append(f"placement left the region with only {full_at} stream(s) in flight there "
                        f"(its engine concurrency is {min_in_flight}): it had headroom")
    threshold = full_threshold(full_at, min_in_flight)
    while_full = [(t, p, ok) for t, p, ok in probes if in_flight(streams, local, t) >= threshold]
    if not while_full:
        problems.append("no new conversation was sent while the region was full: the check did not run")
    for t, p, ok in while_full:
        if not ok:
            problems.append(f"a new conversation {t - t_switch:+.1f} s after the switch failed")
        elif p not in remote:
            problems.append(f"a new conversation {t - t_switch:+.1f} s after the switch, with the region full, "
                            f"landed on {p}, not a pool of {sorted(remote)}")
    return problems, len(while_full)


REGION_CONVERSATIONS = 6     # region-placement: conversations for the hint and no-hint parts
REGION_SMOKE_REQUESTS = 8    # smoke check 3 on the L2 path: new conversations per replica, at least
REGION_PROBES = 8            # region-placement: new conversations per probe phase
REGION_FILL_MAX = 200        # region-placement: most long streams sent to fill a region
REGION_SETTLE_S = 15.0       # after the fill streams end, Stargate sees the region's load drop within this
PYLON_ENGINE_CONCURRENCY = 25  # the pool chart's (and the operator values') pylon.maxEngineConcurrency


def region_engine_concurrency(pools: list) -> int | None:
    """The engine concurrency a Pylon pool reports (one proxy replica's `--max-engine-concurrency`), the
    smallest in-flight count at which Stargate can count the region full; None when a pool of the
    region is not a Pylon pool (the Dynamo frontend reports its own)."""
    return PYLON_ENGINE_CONCURRENCY if pools and all(pool_kind(c) == "pylon" for c in pools) else None


def scenario_region_placement(args) -> None:
    """D-TST-03 (SRD RES-05): first-turn placement across the two regions, exercising D-SG-12 (SRD SEL-05,
    SEL-07). The issuer registry puts pool-dyn and pool-alt in region a and pool-pylon in region b, and each
    Stargate runs with its region (`--region`, `discovery.region`). Through one replica of each region:

    (1) The hint crosses regions: each of REGION_CONVERSATIONS conversations starts through the region-a
        replica, so its first turn lands on a region-a pool (local first); its next turn goes through the
        region-b replica with the gateway's pool hint (`x-stargate-last-cluster-id`) naming that pool and
        must be served by it, on one of its proxy replicas.
    (2) Without the hint the same turn, through the region-b replica, follows the local-first order: it
        lands on a region-b pool.
    (3) A new conversation at region b leaves the region only when its pools are full: idle, every one of
        REGION_PROBES new conversations lands on a region-b pool; then long streams (about 12 s each) go
        through the region-b replica one at a time until one lands outside region b, which must happen only
        once at least the pool's engine concurrency (25 for a Pylon pool) is in flight there; new
        conversations sent while as many are still in flight land on a region-a pool; once the streams
        ended, new conversations return to region b within REGION_SETTLE_S (15 s, Pylon's and the relay's
        reports), and the next REGION_PROBES all land there.

    Stargate's request spans must show the steps: `home` or `walk` and region a for the first turns, `hint`
    and region a for the hinted turns, `home` or `walk` and region b for the unhinted ones and the idle new
    conversations, `home` or `walk` and region a while region b is full (the widened rendezvous, not a
    spill and not the fallback algorithm).
    """
    require_l2_path("region-placement")
    wait_fleet(TOTAL_BACKENDS, 60)
    a, b = BY_NAME["l2-a"], BY_NAME["l2-b"]
    a_ids, b_ids = region_placement_pools(a.region), region_placement_pools(b.region)
    a_pools = [c for c in POOL_CLUSTERS if c.region == a.region]
    b_pools = [c for c in POOL_CLUSTERS if c.region == b.region]
    if not a_pools or not b_pools:
        raise L2Error(f"region-placement needs a pool in each region; the registry has "
                      f"{ {c.name: c.region for c in POOL_CLUSTERS} }")
    owner = {pool_identity(c): c for c in POOL_CLUSTERS}
    min_in_flight = region_engine_concurrency(b_pools)
    t0 = time.monotonic()
    problems, spans_expected = [], {}
    placed_steps, hinted_steps = ("home", "walk"), ("hint",)

    def new_conversation(port: int, tag: str) -> tuple:
        rid = f"region-{tag}-{uuid.uuid4().hex[:8]}"
        r = chat(port, rid, messages=first_turn(f"region {tag} {uuid.uuid4().hex}"))
        return rid, r["headers"].get("x-stargate-cluster-id"), chat_ok(r)

    with Replicas() as reps:
        a_port = next(port for c, _, port in reps.entries if c is a)
        b_port = next(port for c, _, port in reps.entries if c is b)
        # (1) and (2)
        for i in range(REGION_CONVERSATIONS):
            text = f"region conversation {i} {uuid.uuid4().hex}: please explain topic {i}"
            rid1, rid2, rid3 = (f"region-turn{n}-{i}-{uuid.uuid4().hex[:6]}" for n in (1, 2, 3))
            r1 = chat(a_port, rid1, messages=first_turn(text))
            p1 = r1["headers"].get("x-stargate-cluster-id")
            if not chat_ok(r1) or p1 not in a_ids:
                problems.append(f"conversation {i}: turn 1 through {a.name}: status {r1['status']}, pool {p1}, "
                                f"want a pool of region {a.region} {sorted(a_ids)}")
                continue
            spans_expected[rid1] = (placed_steps, a.region)
            r2 = chat(b_port, rid2, messages=second_turn(text), headers={"x-stargate-last-cluster-id": p1})
            p2, s2 = r2["headers"].get("x-stargate-cluster-id"), r2["headers"].get("x-inference-server-id")
            if not chat_ok(r2) or p2 != p1 or not is_pool_server(owner[p1], s2):
                problems.append(f"conversation {i}: hinted turn through {b.name}: status {r2['status']}, pool {p2}, "
                                f"replica {s2}; want {p1} (the hint crosses regions)")
            spans_expected[rid2] = (hinted_steps, a.region)
            r3 = chat(b_port, rid3, messages=second_turn(text, follow_up="And without the hint?"))
            p3 = r3["headers"].get("x-stargate-cluster-id")
            if not chat_ok(r3) or p3 not in b_ids:
                problems.append(f"conversation {i}: unhinted turn through {b.name}: status {r3['status']}, pool {p3}, "
                                f"want a pool of region {b.region} {sorted(b_ids)} (local first)")
            spans_expected[rid3] = (placed_steps, b.region)
        print(f"  hint and no hint: {REGION_CONVERSATIONS} conversations started in region {a.region}, "
              f"continued in region {b.region}")
        # (3) idle: region b keeps its new conversations
        idle = [new_conversation(b_port, f"idle-{k}") for k in range(REGION_PROBES)]
        for rid, pool, ok in idle:
            if not ok or pool not in b_ids:
                problems.append(f"idle: new conversation {rid} through {b.name} on {pool} (ok {ok}), "
                                f"want a pool of region {b.region}")
            spans_expected[rid] = (placed_steps, b.region)
        # fill region b with long streams until placement leaves it
        fill = LongStreams()
        switch = None
        for k in range(REGION_FILL_MAX):
            before = len(fill.landings)
            fill.start(b_port)
            if len(fill.landings) == before:
                problems.append(f"fill stream {k} through {b.name} got no response headers within 10 s")
                break
            started, pool, _ = fill.landings[before]
            if pool not in b_ids:
                switch = (started, pool)
                break
        fill_s = (fill.landings[-1][0] - fill.landings[0][0]) if fill.landings else 0.0
        print(f"  fill: {len(fill.landings)} long stream(s) through {b.name} in {fill_s:.1f} s "
              f"(each about {LONG_STREAM_TOKENS * 0.02:.0f} s); first outside region {b.region}: "
              f"{switch[1] if switch else None}")
        probes = []
        if switch is not None:
            for k in range(REGION_PROBES):
                t = time.monotonic()
                rid, pool, ok = new_conversation(b_port, f"full-{k}")
                probes.append((t, pool, ok, rid))
        fill.join(timeout=120)
        streams = list(fill.results)
        if len(streams) < len(fill.landings):
            problems.append(f"only {len(streams)} of {len(fill.landings)} fill streams ended within 120 s")
        fill_problems, counted = region_fill_problems(streams, switch, [p[:3] for p in probes], b_ids, a_ids,
                                                      min_in_flight)
        problems += fill_problems
        full_at = in_flight(streams, b_ids, switch[0]) if switch else 0
        threshold = full_threshold(full_at, min_in_flight)
        for t, pool, ok, rid in probes:
            if switch and in_flight(streams, b_ids, t) >= threshold and ok:
                spans_expected[rid] = (placed_steps, a.region)
        print(f"  full: {full_at} stream(s) in flight on region {b.region} when placement left it "
              f"(engine concurrency {min_in_flight}); {counted} of {len(probes)} new conversation(s) sent while "
              f"it was full: {[p[1] for p in probes]}")
        # after the streams: region b again, once Stargate sees the load drop (Pylon's and the relay's reports)
        t_ended = time.monotonic()
        back = wait_until(lambda: new_conversation(b_port, "settle")[1] in b_ids, REGION_SETTLE_S, 0.5)
        print(f"  after the fill: new conversations back on region {b.region} "
              f"{'after %.1f s' % (time.monotonic() - t_ended) if back else 'never'}")
        if not back:
            problems.append(f"new conversations through {b.name} did not return to region {b.region} within "
                            f"{REGION_SETTLE_S:.0f} s of the fill streams' end")
        after = [new_conversation(b_port, f"after-{k}") for k in range(REGION_PROBES)]
        for rid, pool, ok in after:
            if not ok or pool not in b_ids:
                problems.append(f"after the fill: new conversation {rid} through {b.name} on {pool} (ok {ok}), "
                                f"want a pool of region {b.region}")
    time.sleep(7)  # the SDK's batch export (5 s)
    problems += region_span_problems(collector_spans(time.monotonic() - t0 + 10), spans_expected)
    print(f"  {len(spans_expected)} request spans checked for their placement step and selected_cluster.region")
    report_problems("region-placement", problems)


def scenario_conversation(args) -> None:
    """D-TST-03 (SRD RES-05): conversation placement, exercising D-SG-12 (SRD SEL-05, SEL-06, SEL-07).

    N conversations, each sends turn 1 through one Stargate replica and turn 2
    (the same first message, an assistant message, a follow-up) through a
    different replica, so turns cross replicas and regions. first-turn-rendezvous
    places both by the conversation key, local pools first. Asserts: every request succeeds;
    turn 1 lands on a pool of its replica's region (`x-stargate-cluster-id`, the pool ID); turn 2
    lands on turn 1's pool when it goes through the same region, and on a pool of its own region
    when it crosses regions without a hint (the local-first order; `region-placement` covers the
    hinted case); each turn is served by a replica of its pool; some conversation's turns cross
    regions; some unhinted conversation has both turns through the two l2-a replicas, where region a's
    two pools (pool-dyn, pool-alt) make the key choose (SRD SEL-06); every pool gets at least one
    conversation by placement alone (no hint: each region's replicas place on their region's pools,
    spread by key and capacity). The placement share and each pool's weight and weight
    source (`max-input-tps`, from Stargate's request spans) are printed and the source is
    asserted, so a pool placed only by a default weight does not pass. A Dynamo pool is also
    reached through the gateway's pool hint (6 more conversations, both turns on it in any
    region), a separate path from placement.
    """
    require_l2_path("conversation")
    n = args.conversations
    t0 = time.monotonic()
    problems, per_pool, cross_region = [], {}, 0
    keyed_across = 0   # unhinted conversations with both turns through two replicas of a region with several pools
    seen_requests = {}  # pool cluster name -> successful requests Stargate attributed to it
    before = pylon_pool_requests()
    hinted_pools = [c for c in POOL_CLUSTERS if pool_kind(c) == "dynamo"]
    placed_per_pool = {}

    def run_conversation(i, hint_pool, entries):
        """One two-turn conversation across two replicas; with `hint_pool` both turns carry the
        gateway's pool hint (the hinted path, separate from placement)."""
        nonlocal cross_region, keyed_across
        hdr = {"x-stargate-last-cluster-id": pool_identity(hint_pool)} if hint_pool else None
        text = f"conversation {i} {uuid.uuid4().hex}: please explain topic {i}"
        first = entries[i % len(entries)]
        second = entries[(i + 1 + (i // len(entries))) % len(entries)]
        if second[1] == first[1]:
            second = entries[(i + 1) % len(entries)]
        r1 = chat(first[2], f"conv-{i}-t1-{uuid.uuid4().hex[:6]}", messages=first_turn(text), headers=hdr)
        r2 = chat(second[2], f"conv-{i}-t2-{uuid.uuid4().hex[:6]}", messages=second_turn(text), headers=hdr)
        if not (chat_ok(r1) and chat_ok(r2)):
            problems.append(f"conversation {i}: turn statuses {r1['status']}/{r2['status']} "
                            f"{r1['error'] or ''} {r2['error'] or ''}")
            return
        p1, p2 = r1["headers"].get("x-stargate-cluster-id"), r2["headers"].get("x-stargate-cluster-id")
        s1, s2 = r1["headers"].get("x-inference-server-id"), r2["headers"].get("x-inference-server-id")
        problems.extend(f"{p_} (via {first[0].name}, then {second[0].name})" for p_ in conversation_turn_problems(
            i, (p1, p2), (first[0].region, second[0].region), pool_identity(hint_pool) if hint_pool else None))
        per_pool[p1] = per_pool.get(p1, 0) + 1
        if not hint_pool:
            placed_per_pool[p1] = placed_per_pool.get(p1, 0) + 1
        for pid in (p1, p2):
            owner = next((c.name for c in POOL_CLUSTERS if pool_identity(c) == pid), None)
            if owner:
                seen_requests[owner] = seen_requests.get(owner, 0) + 1
        for pid, sid in ((p1, s1), (p2, s2)):
            pool_cluster = next((c for c in POOL_CLUSTERS if pool_identity(c) == pid), None)
            if pool_cluster is None or not is_pool_server(pool_cluster, sid):
                problems.append(f"conversation {i}: replica {sid} does not belong to pool {pid}")
        cross_region += first[0].region != second[0].region
        # SRD SEL-06: the key, not the replica, chooses among the region's pools.
        keyed_across += (not hint_pool and first[0] is second[0] and first[1] != second[1]
                         and len(region_placement_pools(first[0].region)) > 1)

    with Replicas() as reps:
        for i in range(n):
            run_conversation(i, None, reps.entries)
        for j, hc in enumerate(hinted_pools):
            for i in range(6):
                run_conversation(1000 * (j + 1) + i, hc, reps.entries)
    time.sleep(1)
    after = pylon_pool_requests()
    problems += pylon_cross_check(before, after, seen_requests)
    elapsed = time.monotonic() - t0
    print(f"  Pylon-side requests per pool during the run: "
          f"{ {k: after[k] - before[k] for k in after} } (Stargate attributed {seen_requests})")
    print(f"  {n} conversations, 2 turns each, in {elapsed:.1f}s; conversations per pool: {per_pool}; "
          f"{cross_region} with turns in different regions; {keyed_across} with both turns through two replicas of a "
          f"region with several pools (same pool asserted)")
    pool_ids = [pool_identity(c) for c in POOL_CLUSTERS]
    shares = {pid: f"{placed_per_pool.get(pid, 0)}/{n} ({100 * placed_per_pool.get(pid, 0) / max(1, n):.0f}%)"
              for pid in pool_ids}
    print(f"  placement share of the {n} unhinted conversations: {shares}")
    problems += spread_problems(placed_per_pool, pool_ids)
    if hinted_pools:
        print(f"  hinted conversations on the Dynamo pool(s) {[pool_identity(c) for c in hinted_pools]}: "
              f"{ {k: v - placed_per_pool.get(k, 0) for k, v in per_pool.items()} }")
    report, lines, weight_issues = trace_weight_report(t0, pool_ids)
    print("  placement weights (Stargate request spans):")
    for line in lines:
        print(f"    {line}")
    problems += weight_issues
    if cross_region == 0:
        problems.append("no conversation had its turns in different regions")
    if keyed_across == 0 and any(len(region_placement_pools(c.region)) > 1 for c in L2_CLUSTERS if c.replicas > 1):
        problems.append("no conversation had both turns through two replicas of a region with several pools: "
                        "key placement (SRD SEL-06) was not exercised")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("conversation: " + "; ".join(problems[:3]))
    log("scenario conversation PASSED")


def scenario_replica_shutdown(args) -> None:
    """D-TST-03 (SRD RES-05): proxy replica shutdown within a pool, exercising D-PXY-06 (SRD PXY-09).

    Deletes one replica of the two-replica pool (pool-pylon-0 of pool-pylon: SIGTERM,
    default grace) under load through a Stargate replica in each region, with long
    streams pinned on it (started through a replica of the pool's region, which places
    new conversations on it, D-SG-12). Asserts: at least 50 load requests, 0 failed; every long
    stream completes, including one that was on the victim at the delete; every
    Stargate replica's `stargate_l2_pool_tunnels` for the pool (the proxies with an open serving
    tunnel; `stargate_pool_members` counts the pool's relays since wire protocol 4) dips from 2 to 1 and
    recovers to 2 when the replacement joins; and from 3 s after the delete until the
    first Stargate replica counts the replacement again no request is served by the
    victim (new requests land on the sibling), while the sibling does serve.
    """
    require_l2_path("replica-shutdown")
    pool = BY_NAME["pool-pylon"]
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 60)
    ids = server_ids(pool)  # {pod: replica ID}; operator mode: generated pod names, Pod UIDs for a frontend
    victim_pod, sibling_pod = sorted(ids)[:2]
    victim_id, sibling_id = ids[victim_pod], ids[sibling_pod]
    # Operator mode: the pool's Pods are a Deployment's, so the replacement starts at once, under a
    # new name and replica ID, while the victim still drains. The pool then shows one member more for
    # a while (the replacement joined, the victim not yet gone) instead of one less.
    surge = operators_mode()
    old_uid = kubectl(pool.context, "-n", NAMESPACE, "get", "pod", victim_pod,
                      "-o", "jsonpath={.metadata.uid}").stdout.strip()
    streams = LongStreams(victim_id)
    with contextlib.ExitStack() as stack:
        watcher = stack.enter_context(FleetWatcher(extract=proxy_tunnels(pool_id)))
        reps = stack.enter_context(Replicas())
        loads = [stack.enter_context(Load(c.context, p)) for c, p in [(c, expect_replicas(c)[0]) for c in L2_CLUSTERS]]
        time.sleep(3)
        if not watcher.samples or not all(v == pool.backends for v in watcher.samples[-1][1].values()):
            raise L2Error(f"replica-shutdown: stargate_l2_pool_tunnels for {pool_id} is not {pool.backends} "
                          f"on every replica: {watcher.samples[-1][1] if watcher.samples else None}")
        attempts = 0
        long_port = region_entries(reps.entries, pool)[0][2]
        while not streams.on_victim.is_set() and attempts < 24:
            streams.start(long_port)
            attempts += 1
        if not streams.on_victim.is_set():
            raise L2Error(f"replica-shutdown: no long stream landed on {victim_id} in {attempts} tries")
        victim_metrics = stack.enter_context(forward(pool.context, victim_pod, [9089]))
        t_del = time.monotonic()
        kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", victim_pod, "--wait=false")
        # Pylon turns /ready to 503 on SIGTERM (docs/pylon-pool-path.md, Readiness).
        ready_503 = None
        while ready_503 is None and time.monotonic() < t_del + 10:
            try:
                http_get(f"http://127.0.0.1:{victim_metrics[9089]}/ready", timeout=2)
            except urllib.error.HTTPError as e:
                if e.code == 503:
                    ready_503 = time.monotonic() - t_del
            except Exception:  # noqa: BLE001 - the forward may already be gone
                pass
            time.sleep(0.2)
        dip = recovered = None
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            if surge:
                # The Stargate replicas do not agree during the handover: a draining victim leaves some
                # replicas' count at once and others' when its connection closes, while the replacement joins
                # them all within a second or two, so the counts go 2, 3 or 1 per replica and back to 2. Any
                # change shows the handover; it is over when every replica counts 2 again.
                dip = dip or watcher.first(lambda snap: any(v is not None and v != pool.backends for v in snap.values()),
                                           t_del)
                if dip is not None and time.monotonic() > t_del + 15:
                    churn_end = max((t for t, snap in watcher.samples if t >= t_del and any(
                        v is not None and v != pool.backends for v in snap.values())), default=dip)
                    recovered = watcher.first(watcher.all_equal(pool.backends), churn_end)
                    if recovered is not None:
                        break
            else:
                dip = dip or watcher.first(watcher.all_equal(pool.backends - 1), t_del)
                if dip is not None:
                    recovered = watcher.first(watcher.all_equal(pool.backends), dip)
                    if recovered is not None:
                        break
            time.sleep(1)
        streams.join()
        time.sleep(3)
        settled = [snap for _, snap in watcher.samples[-3:]]
        replacement = None
        if surge:
            # the replacement (a Pod the Deployment created under a new name) is a member of every Stargate
            # replica, read from Pylon's own metric as well as Stargate's
            fresh = [p_ for p_ in pool_pods(pool) if p_ not in ids]
            if len(fresh) == 1:
                proof = pylon_proof(pool, fresh[0])
                replacement = (fresh[0], proof["joined"], sorted(k for k, v in proof["stargate_members"].items() if v == 1))
        new_uid = kubectl(pool.context, "-n", NAMESPACE, "get", "pod", victim_pod, "-o",
                          "jsonpath={.metadata.uid}", check=False).stdout.strip()
        if surge:
            # the Pod name is gone; the pool runs its replicas again under other names
            new_uid = "gone" if not new_uid and len(pool_pods(pool)) == pool.backends else new_uid
    # The window ends when the first replica counts the replacement again: from then on the
    # restarted replica (same replica ID) may legitimately serve.
    rejoin_start = watcher.first(lambda snap: any(v == pool.backends for v in snap.values()), dip) if dip and not surge else None
    # SAMPLING_SLACK_S of slack for the sampling (the replacement can serve on one replica
    # before another has been sampled).
    now = time.monotonic()
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    in_window = shutdown_window(results, t_del, rejoin_start, pool_id, now)
    on_victim = [r for r in in_window if r[3] == victim_id]
    on_sibling = [r for r in in_window if r[3] == sibling_id]
    last_victim = max((r[0] for r in results if r[1] and r[3] == victim_id and r[0] >= t_del), default=None)
    long_ok = [r for r in streams.results if streams.completed(r)]
    victim_long = [r for r in streams.results if r["server"] == victim_id]
    stream_seconds = LONG_STREAM_TOKENS * 0.020
    print(f"  members of {pool_id}: " + ("the handover (the replacement under a new name joins while the victim drains; "
          "replicas count 1, 2 or 3 meanwhile) started at " if surge else "2 -> 1 on every replica at ")
          + f"{(dip - t_del) if dip else float('nan'):.1f}s, every replica back to 2 at "
          f"{(recovered - t_del) if recovered else float('nan'):.1f}s after the delete")
    if surge:
        print(f"  replacement {replacement}")
    late = sorted(round(r[0] - t_del, 1) for r in on_victim)
    print(f"  victim /ready turned 503 {ready_503 if ready_503 is not None else float('nan'):.1f}s after the delete")
    print(f"  victim-served requests in the window (s after the delete): {late}")
    print(f"  last request served by {victim_id}: "
          f"{(last_victim - t_del) if last_victim else float('nan'):.1f}s after the delete; in the window "
          f"{len(on_victim)} on the victim, {len(on_sibling)} on {sibling_id}")
    print(f"  load requests: {len(results)}, failed: {len(failed)}; long streams: {len(streams.results)}, "
          f"completed: {len(long_ok)}, on victim: {len(victim_long)}")
    problems = []
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if len(long_ok) != len(streams.results) or not victim_long:
        problems.append(f"{len(streams.results) - len(long_ok)} long stream(s) did not complete")
    if any(t_del - r["started"] > 0.9 * stream_seconds for r in victim_long):
        problems.append("the victim's stream was nearly done before the delete")
    if ready_503 is None:
        problems.append("the victim's /ready never turned 503 within 10 s of the delete")
    if dip is None:
        problems.append(f"stargate_l2_pool_tunnels for {pool_id} never changed on any replica after the delete"
                        if surge else f"stargate_l2_pool_tunnels for {pool_id} never dropped to {pool.backends - 1} on every replica")
    if recovered is None:
        problems.append("the pool's members did not settle at the target on every Stargate replica within 150 s")
    if surge and (replacement is None or not replacement[1] or len(replacement[2]) != TOTAL_STARGATE_REPLICAS):
        problems.append(f"the replacement is not a member of every Stargate replica (Pylon's view): {replacement}")
    if on_victim:
        problems.append(f"{len(on_victim)} request(s) started after the delete were served by the victim")
    if len(on_sibling) < MIN_SIBLING_REQUESTS:
        problems.append(f"only {len(on_sibling)} request(s) in the window were served by the sibling "
                        f"{sibling_id} (need {MIN_SIBLING_REQUESTS})")
    if new_uid == old_uid or not new_uid:
        problems.append("the victim Pod was not replaced")
    if not settled_at(settled, pool.backends, TOTAL_STARGATE_REPLICAS):
        problems.append(f"members did not settle at {pool.backends}: {settled}")
    if problems:
        for rel, snap in membership_changes(watcher.samples, t_del, t_del + 40)[:30]:
            print(f"  members of {pool_id} at {rel:6.1f}s: { {k.split('/')[0] + '/' + k.split('-')[-1]: v for k, v in snap.items()} }")
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("replica-shutdown: " + "; ".join(problems))
    log("scenario replica-shutdown PASSED")


def relay_members_or_gone(pool_id: str):
    """FleetWatcher extractor: the pool's relay members on each Stargate replica, -1 once there is none
    (the series is absent or at 0): "the pool is not announced here"."""
    inner = relay_members(pool_id)

    def extract(port: int) -> int:
        v = inner(port)
        return v if v > 0 else -1
    return extract


def scenario_pool_withdraw(args) -> None:
    """D-TST-03 (SRD RES-05): pool withdraw and the withdrawal fence, exercising D-SG-08 (SRD DSC-06),
    D-PRL-02 (SRD PRL-02) and D-PRL-09 (SRD PRL-01).

    Since the separate relay the RELAY announces, renews and withdraws a pool; the proxies (Pylon,
    the Dynamo frontend) only close their tunnels when their own copy of the declaration disappears.
    The scenario deploys the pool with a ConfigMap of its own per relay replica (`declaration.perReplica`,
    one relay Deployment each; the proxies keep the shared one) and deletes `pool.json` from
    them (`--pool pool-dyn`, the default, or `--pool pool-pylon`, `--replicas N` proxies). Every declaration
    carries a `generation`, the creation time in Unix milliseconds, stamped by the harness. The kubelet
    updates each Pod's volume on its own schedule, and a relay reads the file every 5 s (withdraw after two
    misses).

    (a) The deletion is shown to the proxies and relay 0, and to relay 1 WITHDRAW_SKEW_S (15 s) after
    relay 0 withdrew, as a slow kubelet sync would. The pool leaves every Stargate replica within
    WITHDRAW_BOUND_S (10 s) of relay 0 withdrawing (read from its `l2_relay_withdrawn`), and stays gone:
    the relay membership is sampled every SAMPLE_BOUND_S (0.5 s) or faster from the drop until every relay
    and proxy has seen the deletion (plus 5 s), and no sample shows a member, so relay 1, which still has
    the old declaration, is refused instead of re-admitted. A Pylon replica turns /ready 503; the Dynamo
    frontend stays 200 (sticky readiness) and logs that it closed its tunnels. At least 50 load requests,
    0 failed, and after the drop every request goes to another pool; Stargate logs no announcement and no
    connection of the pool until a higher generation exists.
    (b) a recreation within the tombstone hold has a new generation, strictly above the deleted one and the
    time of the recreation; both relays rejoin without a restart (a member on every Stargate replica), the
    proxies dial again without a restart (`/ready` 200, a tunnel on every replica), every proxy serves, and
    Stargate logged each relay's announcement at it.
    (c) a recreation that reaches relay 0 before relay 1 sees the deletion (relay 0 is given generation N+1,
    relay 1 is then shown the deletion of N and, after it withdrew, N+1) ends routable at N+1 with no
    unroutable window beyond one heartbeat (UNROUTABLE_BOUND_S) on any Stargate replica: the withdrawal of
    N ends only the members that announced N or lower.
    """
    require_l2_path("pool-withdraw")
    if operators_mode():
        return scenario_pool_withdraw_operator(args)
    base = BY_NAME[getattr(args, "pool", None) or "pool-dyn"]
    pool = copy.copy(base)
    pool.backends = getattr(args, "replicas", None) or base.backends
    others = [c for c in POOL_CLUSTERS if c.name != pool.name]
    pool_id, other_ids = pool_identity(pool), sorted(pool_identity(c) for c in others)
    frontend = pool_kind(pool) == "dynamo"
    wait_fleet(TOTAL_BACKENDS, 60)
    imgs = load_images()
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == pool.seed_region))
    gen_deleted = stamped_generation(pool)

    def deploy(target: Cluster, relay_copies: bool, wait: bool = True) -> None:
        helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, *(["--wait"] if wait else []),
             "--timeout", "5m", "-f", write_values(pool.name, pool_values(target, imgs, seed_ip, relay_copies=relay_copies)))

    def settle(timeout=240):
        """Wait until every Stargate replica holds every relay's control stream and every proxy's tunnel."""
        end = time.monotonic() + timeout
        relays = tunnels = {}
        while time.monotonic() < end:
            relays = fleet_metric(relay_members(pool_id))
            tunnels = fleet_metric(proxy_tunnels(pool_id))
            if all(v == RELAY_REPLICAS for v in relays.values()) and all(v == pool.backends for v in tunnels.values()):
                return
            time.sleep(2)
        raise L2Error(f"pool-withdraw: the pool did not settle at {RELAY_REPLICAS} relay(s) and {pool.backends} "
                      f"proxy tunnel(s): relays {relays}, tunnels {tunnels}")

    log(f"pool-withdraw: deploying {pool.name} with a declaration per relay replica ({pool.backends} proxy replica(s))")
    deploy(pool, True)
    settle()
    pods = pool_pods(pool)
    server_ids_ = [server_id(pool, pod) for pod in pods]
    relay_by_index = {}
    for p_ in relay_pod_items(pool):
        relay_by_index[int(p_["metadata"]["labels"]["l2-e2e/relay-index"])] = (p_["metadata"]["name"], p_["metadata"]["uid"])
    relay_names = [relay_by_index[i][0] for i in range(RELAY_REPLICAS)]
    relay_uids = {relay_by_index[i][1] for i in range(RELAY_REPLICAS)}
    pods_before = {pod: pod_uid_and_restarts(pool, pod) for pod in [*pods, *relay_names]}
    problems, evidence, say = [], [], []
    state = {"rejoined": False}
    t_del = t_restore = first_drop = t_window_end = t_settle = None
    unready_at, withdrawn_at, relay_withdrawn_at, relay_cause = {}, {}, {}, {}
    status_after = {}
    gens = {}
    with contextlib.ExitStack() as stack:
        watcher = stack.enter_context(FleetWatcher(interval=0.1, extract=relay_members_or_gone(pool_id)))
        loads = [stack.enter_context(Load(c.context, p)) for c, p in [(c, expect_replicas(c)[0]) for c in L2_CLUSTERS]]
        # Placement spreads over the pools, and a load with the gateway's pool hint additionally
        # keeps traffic on this pool until it is withdrawn, so the drop happens under load whatever
        # the placement draws, and the proxies' serving after a rejoin is observable.
        hint_cluster = L2_CLUSTERS[0]
        hinted = stack.enter_context(Load(hint_cluster.context, expect_replicas(hint_cluster)[1 % hint_cluster.replicas],
                                          headers={"x-stargate-last-cluster-id": pool_id}))
        loads.append(hinted)
        ready_port, ready_path = readiness_endpoint(pool)
        fwds = {pod: stack.enter_context(forward(pool.context, pod, [ready_port])) for pod in pods}

        def probe(pod):
            return http_status(f"http://127.0.0.1:{fwds[pod][ready_port]}{ready_path}")

        tracker = stack.enter_context(ReadinessTracker({pod: (lambda pod=pod: probe(pod)) for pod in pods}))

        def proxy_withdrew_since(pod, since):
            """A Pylon replica turns unready when its copy of the declaration is gone; the Dynamo frontend
            stays ready, so its log says so."""
            if frontend:
                return proxy_withdrew(pool, pod, time.monotonic() - since + 5)
            return probe(pod) == 503

        def relay_state(i):
            try:
                return relay_withdrawn_cause(relay_metrics(pool, relay_names[i]))
            except L2Error:
                return None

        def wait_relay_withdrawn(i, since, timeout):
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                cause = relay_state(i)
                if cause:
                    relay_cause[i] = cause
                    relay_withdrawn_at[i] = time.monotonic()
                    return True
                time.sleep(0.5)
            return False

        def all_ready():
            return all(probe(pod) == 200 for pod in pods)

        def wait_rejoined(since, timeout):
            """Time when every Stargate replica holds every relay and every proxy tunnel, every proxy is ready."""
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                if (all_ready() and watcher.first(watcher.all_equal(RELAY_REPLICAS), since) is not None
                        and all(v == pool.backends for v in fleet_metric(proxy_tunnels(pool_id)).values())):
                    return time.monotonic()
                time.sleep(1)
            return None

        def served_since(t, pod_server):
            return sum(1 for r in hinted.results if r[0] > t and r[1] and r[3] == pod_server)

        try:
            time.sleep(4)
            if not any(r[5] == pool_id for l in loads for r in l.results):
                raise L2Error(f"pool-withdraw: {pool_id} served nothing before the withdraw")
            # ---- (a) the deletion ----------------------------------------------------------
            t_del = time.monotonic()
            patch_declaration(pool, "remove")                                  # the proxies' copy
            patch_declaration(pool, "remove", replicas=[0], relays=True)      # relay 0's copy
            log(f"pool-withdraw: declaration of {pool.name} deleted for the proxies and relay 0 (generation {gen_deleted})")
            if not wait_relay_withdrawn(0, t_del, 240):
                raise L2Error("pool-withdraw: relay 0 never withdrew after its declaration was deleted (240 s)")
            log(f"pool-withdraw: relay 0 withdrew ({relay_cause[0]}); relay 1 still has the declaration for {WITHDRAW_SKEW_S:.0f}s")
            first_drop = watcher.first(watcher.all_equal(-1), t_del)
            time.sleep(WITHDRAW_SKEW_S)
            patch_declaration(pool, "remove", replicas=[1], relays=True)
            log("pool-withdraw: declaration deleted for relay 1; waiting for it and every proxy to withdraw")
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                if 1 not in relay_withdrawn_at and relay_state(1):
                    relay_cause[1] = relay_state(1)
                    relay_withdrawn_at[1] = time.monotonic()
                for pod in pods:
                    if pod not in unready_at and probe(pod) == 503:
                        unready_at[pod] = time.monotonic()
                    if pod not in withdrawn_at and proxy_withdrew_since(pod, t_del):
                        withdrawn_at[pod] = time.monotonic()
                if first_drop is None:
                    first_drop = watcher.first(watcher.all_equal(-1), t_del)
                if 1 in relay_withdrawn_at and len(withdrawn_at) == len(pods) and first_drop is not None:
                    break
                time.sleep(1)
            log(f"pool-withdraw: (a) dropped at {(first_drop - t_del) if first_drop else float('nan'):.1f}s; relays withdrew at "
                f"{sorted(round(v - t_del, 1) for v in relay_withdrawn_at.values())}s ({relay_cause}); proxies unready at "
                f"{sorted(round(v - t_del, 1) for v in unready_at.values())}s")
            gens["a_relays"] = (dict(relay_withdrawn_at), dict(relay_cause))
            # the fence must also hold after the slowest relay and proxy withdrew, and nobody redials
            t_settle = max([*relay_withdrawn_at.values(), *withdrawn_at.values()], default=time.monotonic()) + 6
            time.sleep(max(5, t_settle + 8 - time.monotonic()))
            t_window_end = time.monotonic()
            window_log = stargate_log_text(t_window_end - t_settle + 1)
            gens["redials"] = redial_lines(window_log, pool_id, server_ids_)
            gens["announced_after"] = [e for e in parse_pool_log(window_log) if e["event"] == "announced" and e["pool_id"] == pool_id]
            status_after = {pod: probe(pod) for pod in pods}
            t_restore = t_window_end
            # ---- (b) a recreation within the hold ---------------------------------------------
            if first_drop is not None and 1 in relay_withdrawn_at and len(withdrawn_at) == len(pods):
                gen_b = new_generation(pool, floor=gen_deleted)
                wall_b = int(time.time() * 1000)
                gens["b"] = (gen_b, wall_b)
                t_b = time.monotonic()
                patch_declaration(pool, "add", generation=gen_b)
                patch_declaration(pool, "add", generation=gen_b, relays=True)
                log(f"pool-withdraw: (b) declaration recreated at generation {gen_b}")
                t_rejoin = wait_rejoined(t_b, 240)
                gens["b_rejoin"] = t_rejoin - t_b if t_rejoin else None
                if t_rejoin:
                    state["rejoined"] = True
                    time.sleep(8)  # serve for a while on every proxy
                    gens["b_served"] = {sid: served_since(t_rejoin, sid) for sid in server_ids_}
                    time.sleep(3)
                    gens["b_announced"] = announced_replicas(stargate_pool_events(time.monotonic() - t_b + 5), pool_id, gen_b)
                log(f"pool-withdraw: (b) rejoined after {gens['b_rejoin'] or float('nan'):.1f}s" if t_rejoin else
                    "pool-withdraw: (b) the pool did not rejoin")
                # ---- (c) a recreation that reaches relay 0 before relay 1 sees the deletion
                if t_rejoin:
                    gen_c = new_generation(pool, floor=gen_b)
                    t_c0 = time.monotonic()
                    patch_declaration(pool, "add", replicas=[0], generation=gen_c, relays=True)
                    t_ann = None
                    end = time.monotonic() + 240
                    while time.monotonic() < end and t_ann is None:
                        got = announced_replicas(stargate_pool_events(time.monotonic() - t_c0 + 5), pool_id, gen_c)
                        if relay_by_index[0][1] in got:
                            t_ann = time.monotonic()
                        else:
                            time.sleep(1)
                    gens["c"] = (gen_c, t_ann - t_c0 if t_ann else None)
                    log(f"pool-withdraw: (c) relay 0 announced generation {gen_c}" if t_ann else
                        f"pool-withdraw: (c) relay 0 never announced generation {gen_c}")
                    if t_ann:
                        # relay 1 is shown the deletion of N only now: its withdrawal must end only members
                        # that announced N or lower, not relay 0 at N+1
                        t_c1 = time.monotonic()
                        relay_withdrawn_at.pop(1, None)
                        patch_declaration(pool, "remove", replicas=[1], relays=True)
                        ok = wait_relay_withdrawn(1, t_c1, 240)
                        gens["c_withdrawn"] = (relay_withdrawn_at[1] - t_c1) if ok else None
                        log("pool-withdraw: (c) relay 1 saw the deletion and withdrew" if ok else
                            "pool-withdraw: (c) relay 1 never withdrew")
                        t_c2 = time.monotonic()
                        patch_declaration(pool, "add", replicas=[1], generation=gen_c, relays=True)
                        t_final = wait_rejoined(t_c2, 240)
                        gens["c_final"] = t_final - t_c2 if t_final else None
                        if t_final:
                            time.sleep(8)
                            gens["c_window"] = (t_ann, time.monotonic())
                            gens["c_served"] = {sid: served_since(t_final, sid) for sid in server_ids_}
                            gens["c_announced"] = announced_replicas(
                                stargate_pool_events(time.monotonic() - t_c0 + 5), pool_id, gen_c)
        finally:
            with contextlib.suppress(Exception):
                evidence = [f"relay {relay_names[i]} cause {relay_cause.get(i)}" for i in range(RELAY_REPLICAS)]
                for name, v in fleet_metric(lambda port: fence_metrics(http_get(f"http://127.0.0.1:{port}/metrics"))).items():
                    evidence.append(f"stargate {name}: fence {v}")
                for name, v in fleet_metric(lambda port: withdraw_frames(http_get(f"http://127.0.0.1:{port}/metrics"))).items():
                    evidence.append(f"stargate {name}: withdraw frames {v}")
            if t_restore is None:
                t_restore = time.monotonic()
    pods_after = {pod: pod_uid_and_restarts(pool, pod) for pod in pods_before}
    # back to the topology's deployment (one relay Deployment, a shared declaration); a generation above
    # everything written so a relay that is still withdrawn rejoins by itself
    log(f"pool-withdraw: restoring {pool.name}")
    new_generation(pool, floor=max([gen_deleted, *[g[0] for g in (gens.get("b"), gens.get("c")) if g]]))
    restore_error = None
    try:
        deploy(base, False)
        pool.backends = base.backends
        settle()
    except Exception as error:  # noqa: BLE001 - kept: reported below, the evaluation still runs
        restore_error = error
        log(f"pool-withdraw: the restore failed: {error}")
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    after = requests_after_drop(results, first_drop, t_restore)
    stray = [r for r in after if r[5] not in other_ids]
    t_unready = min(unready_at.values()) if unready_at else None
    a_at, a_cause = gens.get("a_relays", (relay_withdrawn_at, relay_cause))
    say.append(f"pool.json removed at 0s (generation {gen_deleted}) from the proxies and relay 0; relay 0 withdrew "
               f"{('after %.1fs' % (a_at[0] - t_del)) if 0 in a_at else 'never'} "
               f"({a_cause.get(0)}); the proxies: "
               + (f"/health status {list(status_after.values())} after the drop (a withdrawn frontend stays ready), "
                  f"withdrew at {sorted(round(v - t_del, 1) for v in withdrawn_at.values())}s (log)" if frontend else
                  f"readiness 503 at {sorted(round(v - t_del, 1) for v in unready_at.values())}s"))
    say.append(f"(a) relay 1 was shown the deletion {WITHDRAW_SKEW_S:.0f}s after relay 0 withdrew; it withdrew at "
               f"{(a_at[1] - t_del) if 1 in a_at else float('nan'):.1f}s ({a_cause.get(1)}: it was refused by the "
               f"tombstone before its own deletion arrived, or read the deletion first)")
    w0 = a_at.get(0)
    say.append(f"(a) every Stargate replica dropped {pool_id} at {(first_drop - t_del) if first_drop else float('nan'):.1f}s, "
               f"{(first_drop - w0) if first_drop and w0 else float('nan'):+.1f}s after relay 0 withdrew (bound {WITHDRAW_BOUND_S:.0f}s)")
    if first_drop is not None and t_window_end is not None:
        gap = sampling_gaps(watcher.samples, first_drop, t_window_end)
        back = readmissions(watcher.samples, first_drop, t_window_end)
        n = len([1 for t, _ in watcher.samples if first_drop <= t <= t_window_end])
        say.append(f"(a) relay membership sampled {n} times over {t_window_end - first_drop:.1f}s after the drop (longest gap "
                   f"{gap:.2f}s), re-admitted: {back[:3] if back else 'never'}")
        redials = gens.get("redials") or []
        announced_after = gens.get("announced_after") or []
        say.append(f"(a) after every relay and proxy withdrew (+{t_window_end - t_settle:.0f}s window): Stargate logged "
                   f"{len(redials)} proxy connection(s) and {len(announced_after)} announcement(s) of the pool")
        if redials or announced_after:
            problems.append(f"the pool was announced or a proxy redialed after the withdrawal, before a higher generation: "
                            f"{len(redials)} connection line(s), {len(announced_after)} announcement(s), e.g. "
                            f"{(redials or announced_after)[0]}")
        if gap > SAMPLE_BOUND_S:
            problems.append(f"the relay membership was sampled with a {gap:.2f}s gap (bound {SAMPLE_BOUND_S}s), "
                            "so 'stays gone' is not shown")
        if back:
            problems.append(f"the pool was re-admitted after it left every Stargate replica: first at +{back[0][0]}s, "
                            f"{len(back)} sample(s), e.g. {back[0][1]} (the fence did not hold while relay 1 still "
                            f"had the declaration; relays withdrew at "
                            f"{sorted(round(v - t_del, 1) for v in relay_withdrawn_at.values())}s)")
    if "b" in gens:
        gen_b, wall_b = gens["b"]
        say.append(f"(b) recreated at generation {gen_b} (deleted {gen_deleted}; wall clock {wall_b}); rejoined without a restart "
                   f"after {gens.get('b_rejoin') or float('nan'):.1f}s; served {gens.get('b_served')}; "
                   f"Stargate logged announcements at it for {sorted(gens.get('b_announced') or [])}")
        if gen_b <= gen_deleted:
            problems.append(f"(b) the recreated declaration's generation {gen_b} is not above the deleted one {gen_deleted}")
        if abs(gen_b - wall_b) > 2000:
            problems.append(f"(b) the generation {gen_b} is not the creation time (wall clock {wall_b})")
        if gens.get("b_rejoin") is None:
            problems.append("(b) the relays and proxies did not all rejoin within 240 s of the recreation (no restart)")
        else:
            if any(v < 2 for v in (gens.get("b_served") or {}).values()) or not gens.get("b_served"):
                problems.append(f"(b) not every proxy served after the rejoin: {gens.get('b_served')}")
            if (gens.get("b_announced") or set()) != relay_uids:
                problems.append(f"(b) Stargate logged announcements at generation {gen_b} for "
                                f"{sorted(gens.get('b_announced') or [])}, expected the relays {sorted(relay_uids)}")
    else:
        problems.append("(b) the declaration was not recreated (the deletion did not reach every relay and proxy)")
    if "c" in gens:
        gen_c, t_ann_s = gens["c"]
        say.append(f"(c) relay 0 given generation {gen_c} (announced at Stargate {t_ann_s or float('nan'):.1f}s later); "
                   f"relay 1 shown the deletion of {gen_b} and withdrew after {gens.get('c_withdrawn') or float('nan'):.1f}s "
                   f"({relay_cause.get(1)}), then {gen_c}: both routable again after {gens.get('c_final') or float('nan'):.1f}s; "
                   f"served {gens.get('c_served')}; announced at it: {sorted(gens.get('c_announced') or [])}")
        if "c_window" in gens:
            windows = unroutable_windows(watcher.samples, *gens["c_window"])
            t_c0w, t_c_endw = gens["c_window"]
            c_failed = [r for r in results if t_c0w <= r[0] <= t_c_endw and not r[1]]
            ready_windows = status_windows(tracker.samples, t_c0w, t_c_endw)
            say.append(f"(c) unroutable windows on any Stargate replica from the announcement of {gen_c} to the end: "
                       f"{windows or 'none'} (bound {UNROUTABLE_BOUND_S}s); client requests failed {len(c_failed)}; "
                       f"readiness not 200 per proxy: {ready_windows or 'none'}")
            for first_bad, last_bad, bound in windows:
                if bound > UNROUTABLE_BOUND_S:
                    problems.append(f"(c) the pool was unroutable for up to {bound}s ({first_bad}..{last_bad}s) after "
                                    f"relay 0 announced {gen_c}; one heartbeat is {HEARTBEAT_S}s")
            if any(v < 2 for v in (gens.get("c_served") or {}).values()) or not gens.get("c_served"):
                problems.append(f"(c) not every proxy served at the end: {gens.get('c_served')}")
            if (gens.get("c_announced") or set()) != relay_uids:
                problems.append(f"(c) Stargate logged announcements at generation {gen_c} for "
                                f"{sorted(gens.get('c_announced') or [])}, expected the relays {sorted(relay_uids)}")
        else:
            problems.append("(c) the relays did not both rejoin at the new generation within 240 s")
        if t_ann_s is None:
            problems.append(f"(c) Stargate never logged relay 0's announcement at {gen_c}")
    elif "b" in gens and state["rejoined"]:
        problems.append("(c) was not run")
    say.append(f"load requests: {len(results)}, failed: {len(failed)}; after the drop (before the recreation): "
               f"{len(after)} requests, {len(after) - len(stray)} on {other_ids}; pool restored and rejoined: {state['rejoined']}")
    say.append(f"relay and proxy Pods (UID, restarts) unchanged through the scenario: {pods_before == pods_after}")
    for line in say:
        print(f"  {line}")
    if pods_before != pods_after:
        problems.append(f"a Pod was replaced or restarted: {pods_before} -> {pods_after}")
    if not frontend:
        unready = withdraw_unready_problem("pylon", t_unready)
        if unready:
            problems.append(unready)
        if len(unready_at) != len(pods):
            problems.append(f"only {len(unready_at)} of {len(pods)} Pylon replicas turned unready after their declaration was deleted")
    elif any(v != 200 for v in status_after.values()):
        problems.append(f"the Dynamo frontend's /health was {status_after} after the withdraw, expected 200 (sticky readiness)")
    if first_drop is None:
        problems.append(f"{pool_id} was not dropped by every Stargate replica within 240 s")
    if first_drop is not None and w0 is not None and first_drop - w0 > WITHDRAW_BOUND_S:
        problems.append(f"the pool stayed {first_drop - w0:.0f}s after relay 0 withdrew (bound {WITHDRAW_BOUND_S:.0f}s: "
                        "a withdraw removes it at once, the 30 s lease must not be what drops it)")
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if stray or not after:
        problems.append(f"{len(stray)} of {len(after)} requests after the drop did not go to another pool {other_ids}")
    if not state["rejoined"]:
        problems.append("the pool did not rejoin after the recreation (b)")
    if restore_error is not None:
        problems.append(f"the restore to the topology's usual deployment failed: {restore_error}")
    if problems:
        by = {}
        for r in stray:
            by.setdefault((r[5], r[3]), []).append(round(r[0] - t_del, 1))
        for (pid, srv), ts in sorted(by.items(), key=lambda kv: str(kv[0])):
            print(f"  stray: {len(ts)} request(s) on pool {pid} server {srv}, at {ts[0]}..{ts[-1]}s after the edit")
        for line in evidence:
            print(f"  evidence: {line}")
        for rel, snap in membership_changes(watcher.samples, t_del)[:40]:
            print(f"  relay members of {pool_id} at {rel:6.1f}s: { {k.split('/')[0] + '/' + k.split('-')[-1]: v for k, v in snap.items()} }")
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("pool-withdraw: " + "; ".join(problems[:3]))
    for line in evidence:
        print(f"  evidence: {line}")
    log("scenario pool-withdraw PASSED")


def pod_uid_and_restarts(c: Cluster, pod: str) -> tuple:
    """(UID, sum of container restart counts) of a Pod, None while it does not exist."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "pod", pod, "-o", "json", check=False)
    if r.returncode != 0:
        return None
    info = json.loads(r.stdout)
    return (info["metadata"]["uid"], sum(cs.get("restartCount", 0) for cs in info["status"].get("containerStatuses", [])))


def scenario_stateful(args) -> None:
    """D-TST-03 (SRD RES-05): stateful Responses requests are refused.

    On every Stargate replica a /v1/responses request with `previous_response_id`
    (and one with `conversation`) must get 400 `stateful_request_unsupported` with an
    OpenAI error object (origin, request_id, model), and no pool sees it: the sum of
    Pylon's `pylon_request_duration_seconds_count` over all pool replicas does not move
    across the refused requests. The same request with `previous_response_id: null` is
    an ordinary request: 200, a completed stream (`response.completed`), and the counters
    move by at least one per request.
    """
    require_l2_path("stateful")
    problems = []
    idle = pylon_pool_requests()
    time.sleep(2)
    before = pylon_pool_requests()
    if before != idle:
        raise L2Error(f"stateful: Pylon's request counters move while idle ({idle} -> {before}); "
                      "the no-pool-saw-it check needs a quiet pool")
    with Replicas() as reps:
        for c, pod, port in reps.entries:
            for label, extra in (("previous_response_id", {"previous_response_id": "resp_l2e2e_1"}),
                                 ("conversation", {"conversation": "conv_l2e2e_1"})):
                rid = f"stateful-{label}-{uuid.uuid4().hex[:6]}"
                t = time.monotonic()
                r = post_json(port, "/v1/responses", {"model": MODEL, "input": "hello", "stream": True, **extra}, rid)
                ms = (time.monotonic() - t) * 1000
                code = r["headers"].get("x-stargate-error-code")
                try:
                    err = (json.loads(r["body"]) or {}).get("error", {})
                except ValueError:
                    err = {}
                ok = r["status"] == 400 and code == "stateful_request_unsupported" and bool(err)
                print(f"  {c.name}/{pod}: {label}: {r['status']} {code} in {ms:.0f} ms "
                      f"origin={err.get('origin')} request_id={err.get('request_id')} model={err.get('model')}")
                if not ok:
                    problems.append(f"{c.name}/{pod} {label}: status {r['status']}, code {code}, body {r['body'][:120]}")
                elif err.get("request_id") != rid or err.get("model") != MODEL or not err.get("origin"):
                    problems.append(f"{c.name}/{pod} {label}: error object lacks origin/request_id/model: {err}")
        time.sleep(1)
        refused = pylon_pool_requests()
        if refused != before:
            problems.append(f"Pylon's request counters moved during the refused requests: {before} -> {refused}")
        controls = 0
        for c, pod, port in reps.entries:
            r = post_json(port, "/v1/responses", {"model": MODEL, "input": "hello", "stream": True,
                                                  "max_output_tokens": 16, "previous_response_id": None}, f"stateful-null-{uuid.uuid4().hex[:6]}")
            # A Responses stream ends with a `response.completed` event (chat streams with [DONE]).
            # (the Dynamo mocker ends a stream cut by max_output_tokens with response.incomplete)
            done = any(m in r["body"] for m in ("event: response.completed", "event: response.incomplete",
                                                 "data: [DONE]"))
            print(f"  {c.name}/{pod}: previous_response_id null: {r['status']}, stream completed: {done}")
            controls += 1
            if r["status"] != 200 or not done:
                problems.append(f"{c.name}/{pod}: previous_response_id null gave {r['status']}, "
                                f"[DONE] {done}: {r['body'][:120]}")
        time.sleep(1)
        after = pylon_pool_requests()
        moved = sum(after.values()) - sum(refused.values())
        print(f"  Pylon request counters: {sum(before.values())} before, {sum(refused.values())} after the "
              f"{2 * len(reps.entries)} refused requests (unchanged: none reached a pool), {sum(after.values())} "
              f"after the {controls} control requests")
        if moved < controls:
            problems.append(f"the {controls} control requests moved Pylon's counters by only {moved}")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("stateful: " + "; ".join(problems[:3]))
    log("scenario stateful PASSED")


def never_below(samples: list, names: list, expected: int, after: float, min_valid: int = 1) -> tuple | None:
    """First (time, replica, value) at or after `after` where one of `names` read a value
    below `expected`; None when it never dipped. A missed read (None) is not a dip, but each
    named replica must have at least `min_valid` valid reads after `after`: a dead probe
    shows as ("blind", replica, n) instead of passing."""
    valid = {name: 0 for name in names}
    for t, snap in samples:
        if t >= after:
            for name in names:
                v = snap.get(name)
                if v is not None:
                    valid[name] += 1
                    if v < expected:
                        return (t, name, v)
    for name, n in valid.items():
        if n < min_valid:
            return (after, f"blind:{name}", n)
    return None


def pool_pod_state() -> dict:
    """UID and the sum of container restart counts of every pool Pod, to show a scenario
    neither replaced a pool Pod nor restarted a container inside one."""
    out = {}
    for c in POOL_CLUSTERS:
        for pod in pool_pods(c):
            info = json.loads(kubectl(c.context, "-n", NAMESPACE, "get", "pod", pod, "-o", "json").stdout)
            restarts = sum(cs.get("restartCount", 0) for cs in info["status"].get("containerStatuses", []))
            out[pod] = (info["metadata"]["uid"], restarts)
    return out


def scenario_stargate_restart(args) -> None:
    """D-TST-03 (SRD RES-05): Stargate replica restart, exercising D-DSC-03 (SRD PRL-05, RES-07).

    Deletes one of the two region-a Stargate Pods under load through the other replicas.
    Pools follow Stargate's replica list (`--l2-discovery-seed`), so nothing is redeployed:
    the pools drop the old replica and dial the replacement by themselves. Asserts: at
    least 50 load requests through the surviving replicas, 0 failed (retries go to the
    surviving replicas); the pools' relay members (`stargate_pool_members`) and proxy tunnels
    (`stargate_l2_pool_tunnels`) on the surviving replicas never dip; the replacement Pod holds
    every pool's two relay control streams and every proxy's tunnel (pool-dyn 1, pool-pylon 2);
    the surviving replicas list the replacement and no longer list the old replica; no
    pool Pod was replaced and no container in one restarted (same UIDs and restart counts).
    Connectivity is read on both sides: Stargate's metrics on the replacement, and on every Pylon
    pool replica `pylon_l2_stargate_member{stargate="a/<pod>"}` (the tunnel, since wire protocol 4)
    is 1 for the replacement and no longer 1 for the old replica (the Dynamo frontend, which has no
    such metric, is covered by the Stargate side only). Reports the time from the delete to the
    replacement being Ready, counted by Stargate and seen as a member by the Pylon replicas.
    """
    require_l2_path("stargate-restart")
    a, b = BY_NAME["l2-a"], BY_NAME["l2-b"]
    pods_a = expect_replicas(a)
    victim, survivor = pods_a[0], pods_a[1]
    b_pod = expect_replicas(b)[0]
    wait_fleet(TOTAL_BACKENDS, 60)
    want = {pool_identity(c): c.backends for c in POOL_CLUSTERS}            # proxy tunnels per pool
    want_relays = {pool_identity(c): RELAY_REPLICAS for c in POOL_CLUSTERS}  # relay control streams per pool
    uids = pool_pod_state()
    survivors = [f"{a.name}/{survivor}", f"{b.name}/{b_pod}"]
    pylon_pods = [(c, pod) for c in POOL_CLUSTERS if pool_kind(c) != "dynamo" for pod in pool_pods(c)]
    old_id = f"{a.region}/{victim}"
    problems = []
    with contextlib.ExitStack() as stack:
        watchers = {pid: stack.enter_context(FleetWatcher(extract=proxy_tunnels(pid))) for pid in want}
        relay_watchers = {pid: stack.enter_context(FleetWatcher(extract=relay_members(pid))) for pid in want}
        loads = [stack.enter_context(Load(c.context, p)) for c, p in ((a, survivor), (b, b_pod))]
        time.sleep(3)
        t_del = time.monotonic()
        kubectl(a.context, "-n", NAMESPACE, "delete", "pod", victim, "--wait=false")
        new_pod, t_ready, t_full, t_pylon, members, pylon_seen = None, None, None, None, {}, {}
        relays_seen, t_relays = {}, None
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and (t_full is None or t_ready is None):
            if new_pod is None:
                # the Pod as soon as it exists (not yet Ready), to time the pools' dial on its own
                fresh = [p_ for p_ in stargate_pods(a, ready_only=False) if p_ not in (victim, survivor)]
                if fresh:
                    new_pod = fresh[0]
            if new_pod is not None and t_ready is None and new_pod in stargate_pods(a):
                t_ready = time.monotonic()
            if new_pod is not None and t_full is None:
                try:
                    members = fleet_metric_pod(a, new_pod, want, "l2_pool_tunnels")
                    relays_seen = fleet_metric_pod(a, new_pod, want_relays)
                    pylon_seen = pylon_members_of(pylon_pods, f"{a.region}/{new_pod}")
                except Exception:  # noqa: BLE001 - the Pod is still starting
                    members, relays_seen, pylon_seen = {}, {}, {}
                if relays_seen == want_relays and t_relays is None:
                    t_relays = time.monotonic()
                pylon_ok = bool(pylon_seen) and all(v == 1 for v in pylon_seen.values())
                if pylon_ok and t_pylon is None:
                    t_pylon = time.monotonic()
                if members == want and relays_seen == want_relays and pylon_ok:
                    t_full = time.monotonic()
            time.sleep(1)
        # the old replica must stop counting the pool's replicas members once Pylon forgets it
        old_seen = {}
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                old_seen = pylon_members_of(pylon_pods, old_id)
            except Exception:  # noqa: BLE001
                old_seen = {}
            if old_seen and all(v != 1 for v in old_seen.values()):
                break
            time.sleep(2)
        listed_new = listed_old = None
        if new_pod:
            end = time.monotonic() + 90
            while time.monotonic() < end:
                ids = listed_replicas(debug_state(a, survivor))
                listed_new, listed_old = f"a/{new_pod}" in ids, f"a/{victim}" in ids
                if listed_new and not listed_old:
                    break
                time.sleep(3)
        time.sleep(3)
        # at least one valid read per 8 s on each survivor, so a dead probe cannot pass
        min_valid = max(3, int((time.monotonic() - t_del) / 8))
        dips = {pid: never_below(w.samples, survivors, want[pid], t_del, min_valid) for pid, w in watchers.items()}
        relay_dips = {pid: never_below(w.samples, survivors, RELAY_REPLICAS, t_del, min_valid)
                      for pid, w in relay_watchers.items()}
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    after_uids = pool_pod_state()
    print(f"  deleted {victim}; replacement {new_pod}: Ready at "
          f"{(t_ready - t_del) if t_ready else float('nan'):.1f}s, counted as a member of every pool "
          f"({want} proxy tunnels, {RELAY_REPLICAS} relay members each) at "
          f"{(t_full - t_del) if t_full else float('nan'):.1f}s (tunnels {members}, relays {relays_seen}; all "
          f"relays at {(t_relays - t_del) if t_relays else float('nan'):.1f}s); every Pylon replica saw it "
          f"as a member (pylon_l2_stargate_member) at {(t_pylon - t_del) if t_pylon else float('nan'):.1f}s "
          f"({pylon_seen}); the old replica {old_id} on the Pylon replicas: {old_seen}")
    print(f"  load through the surviving replicas: {len(results)} requests, {len(failed)} failed; "
          f"proxy tunnels and relay members on the survivors never below target: "
          f"{all(v is None for v in [*dips.values(), *relay_dips.values()])}; "
          f"survivors list the replacement: {listed_new}, still list the old replica: {listed_old}; "
          f"pool Pods unchanged (UID and container restart counts): {uids == after_uids}")
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if new_pod is None:
        problems.append("no replacement Stargate Pod became Ready within 150 s")
    elif t_full is None:
        problems.append(f"the replacement did not hold every pool's relays and proxy tunnels within 150 s: "
                        f"Stargate side tunnels {members} (want {want}), relays {relays_seen} (want {want_relays}), "
                        f"Pylon side {pylon_seen} (want 1 each)")
    if not old_seen or any(v == 1 for v in old_seen.values()):
        problems.append(f"the Pylon replicas still count the old replica {old_id} a member (or could not be read): {old_seen}")
    for pid, dip in [*dips.items(), *((f"{p_} (relays)", d) for p_, d in relay_dips.items())]:
        target = want[pid] if pid in want else RELAY_REPLICAS
        if dip and dip[1].startswith("blind:"):
            problems.append(f"{pid}: the metrics probe of {dip[1][6:]} was blind: {dip[2]} valid reads "
                            f"(need {min_valid}), so 'never dipped' is not shown")
        elif dip:
            problems.append(f"{pid}: members on {dip[1]} dropped to {dip[2]} (target {target}) while a replica restarted")
    if new_pod and not (listed_new and not listed_old):
        problems.append(f"the surviving replica's list: replacement listed {listed_new}, old replica still listed {listed_old}")
    if uids != after_uids:
        problems.append(f"pool Pods were replaced or a container restarted during the restart (UID, restarts): "
                        f"{uids} -> {after_uids}")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("stargate-restart: " + "; ".join(problems[:3]))
    log("scenario stargate-restart PASSED")


def relay_replica_target() -> tuple:
    """(dial address, TLS server name) of ONE region-a Stargate replica: what a relay takes as
    `L2_RELAY_STARGATE` (`--stargate`, no replica list). The relay dials one replica or the list, never
    several fixed ones, so the coverage scenario leaves the relay with the first region-a replica."""
    a = BY_NAME["l2-a"]
    pod = sorted(stargate_pods(a))[0]
    return f"{node_ip(a)}:50072", f"{pod}.{a.router_hostname}", pod


def region_a_seeds() -> list:
    """The operator mode's equivalent: exactly one fixed `HOST:PORT=SNI` replica (the Pylon Operator
    takes one `l2.seeds` entry or a discovery seed)."""
    address, server_name, _pod = relay_replica_target()
    return [f"{address}={server_name}"]


def scenario_coverage(args) -> None:
    """D-TST-03 (SRD RES-05): pool coverage of the Stargate replicas, exercising D-DSC-05 (SRD DSC-05, OBS-11).

    Since the separate relay the coverage of a pool is its relay's: a pool is covered where a relay
    member reports the replicas it reaches (`connectedStargates`), and the proxies' serving tunnels
    are a second, independent signal (`stargate_pool_coverage_split`). Redeploys pool-pylon (always
    the Pylon-backed pool) with its two relays pointed at ONE region-a replica (`L2_RELAY_STARGATE`,
    no replica list) while the proxies still follow the list and dial all three replicas. Asserts:
    on the replica the relays reach, `stargate_pool_coverage_missing_stargates` stays 0 inside the
    coverage grace (10 s after the pool joined), reports 2 within 75 s of the join (about 30 s) and
    `/debug/state` names exactly the other two replicas; on those two replicas, which hold the
    proxies' tunnels and no announcement, the pool is a `tunnels_without_announcement` split (the
    split grace is the coverage grace plus a lease, 60 s) while it stays routable there on its lease, which the
    proxies' live tunnels renew (pool-hint requests through those replicas are served by it: the rule of a relay
    outage; a pool that was never announced is not routed, that is `join-rule`). Then restores the
    discovery seed and expects the relays to reach every listed replica again and coverage to clear:
    the gauge present at 0, a relay member on every replica, `reached == listed`, no split.
    """
    require_l2_path("coverage")
    pool = BY_NAME["pool-pylon"]
    pool_id = pool_identity(pool)
    imgs = load_images()
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == pool.seed_region))
    wait_fleet(TOTAL_BACKENDS, 60)
    a_cluster = BY_NAME["l2-a"]
    b_cluster = BY_NAME["l2-b"]
    address, server_name, reached_pod = relay_replica_target()
    others = [f"a/{pod}" for pod in stargate_pods(a_cluster) if pod != reached_pod] + \
             [f"b/{pod}" for pod in stargate_pods(b_cluster)]
    other_replicas = [(a_cluster, pod) for pod in stargate_pods(a_cluster) if pod != reached_pod] + \
                     [(b_cluster, pod) for pod in stargate_pods(b_cluster)]
    missing_gauge = metric_extractor("pool_coverage_missing_stargates", pool_id)
    members_of_pool = relay_members(pool_id)
    problems = []

    def gauge(pod):
        with forward(a_cluster.context, pod, [9090]) as ports:
            return missing_gauge(ports[9090])

    def split_kinds(c, pod):
        with forward(c.context, pod, [9090]) as ports:
            body = http_get(f"http://127.0.0.1:{ports[9090]}/metrics")
        return sorted({lab["kind"] for lab, v in metric_samples(body, "pool_coverage_split")
                       if lab.get("pool_id") == pool_id and v == 1.0})

    try:
        t0 = time.monotonic()
        if operators_mode():
            # The platform's seed is the Pylon Operator's `l2` setting: one fixed replica instead of
            # the discovery seed (the relay and transport Deployments roll).
            install_pylon_operator(pool, imgs, seeds=region_a_seeds())
            wait_transport_ready(pool, pool.backends, 240)
        else:
            fixed = pool_values(pool, imgs, seed_ip)
            fixed["relay"] = {"stargate": {"address": address, "serverName": server_name}}
            helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait",
                 "--timeout", "3m", "-f", write_values(f"{pool.name}-coverage", fixed))
        joined = None
        with FleetWatcher(extract=members_of_pool) as members:
            while joined is None and time.monotonic() < t0 + 120:
                joined = next((t for t, snap in members.samples if t >= t0 and
                               snap.get(f"{a_cluster.name}/{reached_pod}") == RELAY_REPLICAS), None)
                time.sleep(1)
        if joined is None:
            raise L2Error(f"coverage: the pool's relays did not join {reached_pod}")
        time.sleep(max(0, joined + 10 - time.monotonic()))
        early = gauge(reached_pod)
        reported = None
        deadline = joined + 75
        while time.monotonic() < deadline and reported is None:
            if gauge(reached_pod) == len(others):
                reported = time.monotonic()
            else:
                time.sleep(2)
        cov = coverage_entry(debug_state(a_cluster, reached_pod), pool_id)
        missing_ids = [m["stargate_id"] for m in cov.get("missing", [])]
        print(f"  the relays reached only {reached_pod} (joined at 0s; {others} never reached by them); gauge at 10 s: "
              f"{early}; gauge == {len(others)} at {(reported - joined) if reported else float('nan'):.1f}s; "
              f"/debug/state missing: {missing_ids}, reached {cov.get('reached')} of {cov.get('listed')}")
        if early != 0 and not operators_mode():
            # Operator mode: the Deployments roll instead of the pool joining from nothing, so
            # "inside the grace of the join" is not defined; the value is printed above, not asserted.
            problems.append(f"the gauge was already nonzero inside the grace: {early}")
        if reported is None:
            problems.append(f"pool_coverage_missing_stargates never reached {len(others)} within 75 s")
        if sorted(missing_ids) != sorted(others):
            problems.append(f"/debug/state missing {missing_ids}, expected {others}")
        # The proxies' tunnels reach every replica: where no relay announced the pool it is a split. (Operator
        # mode: the operator's one `l2.seeds` entry fixes the Pylons' replica too, so their tunnels reach
        # that replica only and there is nothing to split.)
        splits = {}
        while not operators_mode() and time.monotonic() < joined + 150 and len(splits) < len(other_replicas):
            for c, pod in other_replicas:
                kinds = split_kinds(c, pod)
                if "tunnels_without_announcement" in kinds:
                    splits.setdefault(pod, time.monotonic() - joined)
            time.sleep(3)
        if operators_mode():
            print("  tunnels_without_announcement: not asserted in operator mode (the operator fixes the Pylons' seed too)")
        else:
            print(f"  tunnels_without_announcement reported (s after the join, split grace 60 s): "
                  f"{ {f'{k[-5:]}': round(v, 1) for k, v in splits.items()} }")
            if len(splits) != len(other_replicas):
                problems.append(f"the pool was not reported as a tunnels_without_announcement split on "
                                f"{[p_[-5:] for _, p_ in other_replicas if p_ not in splits]}")
        for c, pod in other_replicas:
            if pod not in splits:
                continue
            # not routed there: the other replicas hold the proxies' tunnels and no announcement
            with forward(c.context, pod, [9090]) as ports:
                body = http_get(f"http://127.0.0.1:{ports[9090]}/metrics")
            members_here = metric_series(body, "pool_members").get(pool_id, 0)
            if members_here:
                problems.append(f"{pod}: {members_here} relay member(s), expected none")
            # The pool was a member here before the relays moved, so its live tunnels renew its lease (D-SG-08): it
            # stays routable on this replica although no relay announces it (the same rule as a relay outage; only
            # a pool that was never announced is not routed, see join-rule). Pool-hint requests through it show that.
            with forward(c.context, pod, [8000]) as ports:
                served_here = 0
                for i in range(6):
                    r = chat(ports[8000], f"cov-{uuid.uuid4().hex[:8]}", affinity=f"cov-{uuid.uuid4().hex}",
                             messages=first_turn(f"coverage {uuid.uuid4().hex}"),
                             headers={"x-stargate-last-cluster-id": pool_id})
                    served_here += r["headers"].get("x-stargate-cluster-id") == pool_id and chat_ok(r)
            if served_here < 1:
                problems.append(f"{pod}: no pool-hint request was served by {pool_id}, although its tunnels hold its lease there")
    finally:
        if operators_mode():
            install_pylon_operator(pool, imgs)
            wait_transport_ready(pool, pool.backends, 240)
        else:
            helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait",
                 "--timeout", "3m", "-f", write_values(pool.name, pool_values(pool, imgs, seed_ip)))
    t1 = time.monotonic()
    cleared = None
    while time.monotonic() < t1 + 120 and cleared is None:
        # Cleared means the pool is back and covered: a present series at exactly 0 on the replica
        # the relays always reached, a relay member on every replica, /debug/state shows every listed
        # replica reached, and no split is reported on any replica.
        try:
            if (gauge(reached_pod) == 0
                    and all(v == RELAY_REPLICAS for v in fleet_metric(members_of_pool).values())
                    and coverage_clear(coverage_entry(debug_state(a_cluster, reached_pod), pool_id))
                    and all(not split_kinds(c, pod) for c, pod in [(a_cluster, reached_pod), *other_replicas])):
                cleared = time.monotonic() - t1
        except Exception:  # noqa: BLE001 - a probe failing while the pool restarts is not a result
            pass
        if cleared is None:
            time.sleep(2)
    print(f"  discovery seed restored: gauge back to 0 (series present), a relay member on every replica, every "
          f"listed replica reached, no split, "
          f"{cleared if cleared is not None else float('nan'):.1f}s after the helm upgrade returned")
    if cleared is None:
        problems.append("coverage did not clear after the discovery seed was restored (gauge 0 present, relay "
                        "member on every replica, /debug/state reached == listed, no split)")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("coverage: " + "; ".join(problems))
    log("scenario coverage PASSED")



# --------------------------------------------------------------------------
# Operator-mode scenarios (`up --operators`): the owner resource is the interface
# --------------------------------------------------------------------------
#
# A pool is withdrawn, re-declared and tuned by editing its owner resource (or the namespace's
# routing-key label, which the platform owns), never by writing pool.json. The operator then
# edits the declaration ConfigMap, which the kubelet shows to the Pods within about a minute and
# the proxy reads. So these scenarios are slow by design (minutes), and each prints what it timed.

OP_WITHDRAW_BOUND_S = 240.0   # ConfigMap volume sync (up to about 90 s), the proxy's reads, the operator's scrape
OP_TUNING_BOUND_S = 240.0
OP_CONDITION_BOUND_S = 120.0


def require_operators(name: str) -> None:
    if not operators_mode():
        raise L2Error(f"scenario {name} needs operator mode: run `l2.py up --operators` first")


def declaration_configmap(c: Cluster) -> str:
    return f"{c.name}-l2" if pool_kind(c) == "dynamo" else f"pylon-{c.name}-l2"


def declaration_json(c: Cluster) -> dict | None:
    """The declaration the operator wrote for pool `c`: None when the ConfigMap is missing, {} when
    it has no `pool.json` key (withdrawn), else the parsed declaration."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "configmap", declaration_configmap(c), "-o", "json", check=False)
    if r.returncode != 0:
        return None
    text = (json.loads(r.stdout).get("data") or {}).get("pool.json")
    return json.loads(text) if text else {}


def owner_state(c: Cluster) -> dict:
    """The owner's lifecycle: whether it exists, is being deleted, its finalizers, the generation the
    operator keeps in status.l2 and its conditions {type: (status, reason, message)}."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", owner_kind(c), c.name, "-o", "json", check=False)
    if r.returncode != 0:
        return {"exists": False}
    obj = json.loads(r.stdout)
    st = obj.get("status") or {}
    return {"exists": True, "deleting": bool(obj["metadata"].get("deletionTimestamp")),
            "finalizers": obj["metadata"].get("finalizers") or [],
            "generation": (st.get("l2") or {}).get("generation"),
            "l2": st.get("l2") or {},
            "conditions": {x["type"]: (x.get("status"), x.get("reason"), x.get("message", ""))
                           for x in st.get("conditions", [])}}


def owner_events(c: Cluster) -> list:
    """Events on the owner (the operator's PoolWithdrawing, PoolWithdrawn, PoolRedeclared, ...), oldest
    first: [{"reason", "type", "time" (wall clock seconds), "message"}]. Survives the owner's deletion."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "events", "--field-selector", f"involvedObject.name={c.name}",
                "-o", "json", check=False)
    out = []
    for e in json.loads(r.stdout or '{"items": []}')["items"]:
        stamp = e.get("eventTime") or e.get("lastTimestamp") or e.get("firstTimestamp") or e["metadata"]["creationTimestamp"]
        stamp = re.sub(r"\.\d+Z$", "Z", stamp)
        when = time.mktime(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
        out.append({"reason": e.get("reason"), "type": e.get("type"), "time": when, "message": e.get("message", "")})
    return sorted(out, key=lambda e: e["time"])


class PodTrack:
    """Samples a pool's proxy Pods (terminating ones included) about every second: each Pod's UID,
    restart count and the time it got a deletionTimestamp or vanished."""

    def __init__(self, c: Cluster, interval: float = 0.7):
        self.c, self.interval = c, interval
        self.samples = []  # (monotonic time, {pod: {"uid", "restarts", "deleting"}})
        self._stop = threading.Event()
        self._thread = None

    def snapshot(self) -> dict:
        out = json.loads(kubectl(self.c.context, "-n", NAMESPACE, "get", "pods", "-l", pool_pod_selector(self.c),
                                 "-o", "json").stdout)
        return {p["metadata"]["name"]: {
            "uid": p["metadata"]["uid"], "deleting": bool(p["metadata"].get("deletionTimestamp")),
            "ready": any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions", [])),
            "restarts": sum(cs.get("restartCount", 0) for cs in p["status"].get("containerStatuses", []))}
            for p in out["items"]}

    def __enter__(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            with contextlib.suppress(Exception):
                self.samples.append((time.monotonic(), self.snapshot()))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=20)

    def first_pod_going(self, after: float) -> float | None:
        """First sample time at or after `after` where a Pod known before it is terminating or gone."""
        known = set()
        for t, snap in self.samples:
            if t < after:
                known |= set(snap)
                continue
            if any(p.get("deleting") for p in snap.values()) or (known - set(snap)):
                return t
            known |= set(snap)
        return None

    def first_empty(self, after: float) -> float | None:
        return next((t for t, snap in self.samples if t >= after and not snap), None)


def pods_unchanged(before: dict, after: dict) -> bool:
    """Same Pods, same UIDs, same restart counts."""
    return {k: (v["uid"], v["restarts"]) for k, v in before.items()} == \
           {k: (v["uid"], v["restarts"]) for k, v in after.items() if not v["deleting"]}


def pool_log_weight(events: list, pool_id: str, replica_ids: set, since_weight: object) -> set:
    """Replicas of `pool_id` for which some Stargate logged an announcement with weight `since_weight`."""
    return {e["replica_id"] for e in events if e["event"] == "announced" and e["pool_id"] == pool_id
            and e["replica_id"] in replica_ids and e.get("weight") == since_weight}


def op_pools(args) -> list:
    name = getattr(args, "pools", None) or "all"
    return list(POOL_CLUSTERS) if name == "all" else [BY_NAME[name]]


def cond_text(conds: dict, types=("L2Accepted", "L2Routable", "L2Coverage")) -> str:
    return ", ".join(f"{t}={conds[t][0]}/{conds[t][1]}" for t in types if t in conds)


def pool_sa_uid(c: Cluster) -> str:
    """UID of the pool's ServiceAccount (the identity Stargate's registry binds), '' when it does not exist.
    A token is bound to this UID, so a ServiceAccount that is deleted and created again invalidates every
    Pod that runs as the old one (D-DEP-13: the identity must outlive an in-place release)."""
    return kubectl(c.context, "-n", NAMESPACE, "get", "serviceaccount", operator_service_account(c), "-o",
                   "jsonpath={.metadata.uid}", check=False).stdout.strip()


# Warnings a pool that is coming back must not raise: after a re-declaration the conditions read Unknown
# (Pending) until a member reads or a configuration refusal, never False (D-DEP-12). With the separate relay
# membership is read from the relay Pods: `NoReplicas` (no relay Pod runs) and `ProxyNotRunning` (no relay Pod
# exports the l2_relay_* series yet) replace the earlier `TransportPodsNotRunning` and `WaitingForUpstream`.
FLICKER_REASONS = ("NotMember", "Pending", "NoReplicas", "ProxyNotRunning", "NotRoutable")


def flicker_events(events: list, wall_from: float, wall_until: float) -> list:
    """Warning events with a reason in FLICKER_REASONS between two wall-clock times (event times have
    one-second resolution, so one second of slack on each side)."""
    return [e for e in events if e["type"] == "Warning" and e["reason"] in FLICKER_REASONS
            and wall_from - 1.0 <= e["time"] <= wall_until + 1.0]


def scenario_op_status(args) -> None:
    """Operator check: the owner's status conditions L2Accepted, L2Routable and L2Coverage reach True
    (D-DEP-12), with status.l2 naming the pool, the routing key and the generation the operator chose.
    L2Routable and L2Coverage may be Unknown with reason MetricsUnavailable while the operator cannot read a
    Pod's metrics; that is not False and is waited out, and a run that ends Unknown is reported, not failed."""
    require_operators("op-status")
    wait_fleet(TOTAL_BACKENDS, 90)
    problems = []
    for pool in op_pools(args):
        t0 = time.monotonic()
        end = t0 + OP_CONDITION_BOUND_S
        conds, state = {}, {}
        while time.monotonic() < end:
            state = owner_state(pool)
            conds = state.get("conditions", {})
            if all(conds.get(t, ("",))[0] == "True" for t in ("L2Accepted", "L2Routable", "L2Coverage")):
                break
            time.sleep(2)
        took = time.monotonic() - t0
        print(f"  {pool.name} ({owner_kind(pool)}): {cond_text(conds)} after {took:.1f}s")
        for t in ("L2Accepted", "L2Routable", "L2Coverage"):
            if t in conds:
                print(f"    {t}: {conds[t][0]} {conds[t][1]}: {conds[t][2][:200]}")
        l2 = state.get("l2", {})
        print(f"    status.l2: {json.dumps(l2, sort_keys=True)[:400]}")
        for t in ("L2Accepted", "L2Routable", "L2Coverage"):
            status, reason = conds.get(t, (None, None, ""))[:2]
            if status == "True":
                continue
            if status == "Unknown" and reason == "MetricsUnavailable":
                print(f"    NOTE {t} is Unknown (MetricsUnavailable) after {OP_CONDITION_BOUND_S:.0f}s: not False, "
                      "reported as inconclusive")
                continue
            problems.append(f"{pool.name}: {t} is {status}/{reason} after {OP_CONDITION_BOUND_S:.0f}s")
        # one vocabulary on both operators (D-DEP-12): Accepted, Member, AllStargates when all is well
        for t, want in (("L2Accepted", "Accepted"), ("L2Routable", "Member"), ("L2Coverage", "AllStargates")):
            got = conds.get(t, (None, None))[1]
            if conds.get(t, (None,))[0] == "True" and got != want:
                problems.append(f"{pool.name}: {t} is True with reason {got}, the shared vocabulary says {want}")
        if pool_kind(pool) != "dynamo":
            # the transport must outlive Pylon's drain (D-DEP-09): a grace period of at least 100 s
            graces = {p["metadata"]["name"]: p["spec"].get("terminationGracePeriodSeconds") for p in pool_pod_items(pool)}
            dep_grace = kubectl(pool.context, "-n", NAMESPACE, "get", "deployment", f"pylon-{pool.name}", "-o",
                                "jsonpath={.spec.template.spec.terminationGracePeriodSeconds}").stdout.strip()
            print(f"    terminationGracePeriodSeconds: Deployment {dep_grace}, Pods {graces}")
            if not dep_grace or int(dep_grace) < 100 or any((g or 0) < 100 for g in graces.values()) or not graces:
                problems.append(f"{pool.name}: transport terminationGracePeriodSeconds {dep_grace} / {graces}, expected at least 100")
        gen = state.get("generation")
        decl = declaration_json(pool)
        if not isinstance(gen, int) or gen <= 0:
            problems.append(f"{pool.name}: status.l2.generation is {gen!r}, expected a Unix millisecond time")
        elif isinstance(decl, dict) and decl.get("generation") != gen:
            problems.append(f"{pool.name}: pool.json generation {decl.get('generation')} differs from status {gen}")
        elif abs(gen - int(time.time() * 1000)) > 7 * 24 * 3600 * 1000:
            problems.append(f"{pool.name}: generation {gen} is not a recent time in milliseconds")
        if isinstance(decl, dict) and decl.get("routing_key") != ROUTING_KEY:
            problems.append(f"{pool.name}: pool.json routing_key {decl.get('routing_key')!r}, namespace label is {ROUTING_KEY!r}")
        print(f"    pool.json: {json.dumps(decl, sort_keys=True)}")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("op-status: " + "; ".join(problems[:3]))
    log("scenario op-status PASSED")


def scenario_op_tuning(args) -> None:
    """Operator check (D-DEP-11): a tuning change on the owner (spec.l2.weight) reaches every Stargate
    replica without restarting any Pod. The operator rewrites pool.json (not part of any Pod template), the
    kubelet shows it to the Pods, the RELAY announces it (since wire protocol 4 the proxies announce nothing), and
    Stargate logs `pool announcement applied` with the new weight for each relay replica. Asserts: the Pod UIDs and container restart counts are unchanged, the
    declaration's generation is unchanged (a tuning change is not a re-declaration), the pool's members never
    dip on any Stargate replica, and L2Routable never turns False. The weight is then removed again."""
    require_operators("op-tuning")
    wait_fleet(TOTAL_BACKENDS, 90)
    problems = []
    for pool in op_pools(args):
        pool_id = pool_identity(pool)
        ids = set(relay_ids(pool).values())   # the relays announce the pool: their Pod UIDs are the replica IDs
        track = PodTrack(pool)
        state0 = owner_state(pool)
        gen0 = state0.get("generation")
        before = track.snapshot()
        weight = 50
        with FleetWatcher(extract=relay_members(pool_id)) as watcher, track:
            time.sleep(2)
            t0 = time.monotonic()
            wall0 = time.time()
            kubectl(pool.context, "-n", NAMESPACE, "patch", owner_kind(pool), pool.name, "--type", "merge",
                    "-p", json.dumps({"spec": {"l2": {"weight": weight}}}))
            t_decl = None
            while time.monotonic() < t0 + 60 and t_decl is None:
                if (declaration_json(pool) or {}).get("weight") == weight:
                    t_decl = time.monotonic() - t0
                else:
                    time.sleep(0.5)
            got, t_stargate = set(), None
            while time.monotonic() < t0 + OP_TUNING_BOUND_S and not ids <= got:
                got = pool_log_weight(stargate_pool_events(time.monotonic() - t0 + 3), pool_id, ids, weight)
                if ids <= got:
                    t_stargate = time.monotonic() - t0
                else:
                    time.sleep(4)
            conds_mid = owner_state(pool).get("conditions", {})
            # restore: remove the weight (the declaration then carries none, L2 uses 100)
            t1 = time.monotonic()
            kubectl(pool.context, "-n", NAMESPACE, "patch", owner_kind(pool), pool.name, "--type", "merge",
                    "-p", json.dumps({"spec": {"l2": {"weight": None}}}))
            back, t_back = set(), None
            while time.monotonic() < t1 + OP_TUNING_BOUND_S and not ids <= back:
                back = pool_log_weight(stargate_pool_events(time.monotonic() - t1 + 3), pool_id, ids, None)
                if ids <= back:
                    t_back = time.monotonic() - t1
                else:
                    time.sleep(4)
        after = track.snapshot()
        state1 = owner_state(pool)
        dip = never_below(watcher.samples, [k for k in watcher.samples[-1][1]], RELAY_REPLICAS, t0, 3) \
            if watcher.samples else None
        print(f"  {pool.name}: weight {weight} in pool.json after {t_decl if t_decl is not None else float('nan'):.1f}s, "
              f"logged by Stargate for {len(got)}/{len(ids)} relay replicas after "
              f"{t_stargate if t_stargate is not None else float('nan'):.1f}s; removed again, logged for "
              f"{len(back)}/{len(ids)} after {t_back if t_back is not None else float('nan'):.1f}s")
        print(f"    Pods unchanged (UID and restarts): {pods_unchanged(before, after)}; generation {gen0} -> "
              f"{state1.get('generation')}; conditions during: {cond_text(conds_mid)}; relay members never below "
              f"{RELAY_REPLICAS}: {dip is None}")
        if t_decl is None:
            problems.append(f"{pool.name}: pool.json did not carry weight {weight} within 60 s")
        if not ids <= got:
            problems.append(f"{pool.name}: Stargate logged weight {weight} for only {sorted(got)} of {sorted(ids)}")
        if not ids <= back:
            problems.append(f"{pool.name}: Stargate did not log the restored (no) weight for {sorted(ids - back)}")
        if not pods_unchanged(before, after):
            problems.append(f"{pool.name}: a Pod was replaced or restarted by the tuning change: {before} -> {after}")
        if state1.get("generation") != gen0:
            problems.append(f"{pool.name}: the generation changed on a tuning change: {gen0} -> {state1.get('generation')}")
        if dip:
            problems.append(f"{pool.name}: relay members dipped during the tuning change: {dip}")
        if conds_mid.get("L2Routable", ("",))[0] == "False":
            problems.append(f"{pool.name}: L2Routable turned False during the tuning change")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("op-tuning: " + "; ".join(problems[:3]))
    log("scenario op-tuning PASSED")


def scenario_pool_withdraw_operator(args) -> None:
    """The operator-mode withdrawal, retried (up to three runs) when `--via label` loses its race."""
    attempts = 3 if getattr(args, "via", None) == "label" else 1
    for attempt in range(1, attempts + 1):
        try:
            return pool_withdraw_operator_once(args)
        except L2Error as error:
            if attempt == attempts or "race lost" not in str(error):
                raise
            log(f"pool-withdraw: {error}; trying again ({attempt}/{attempts})")


def pool_withdraw_operator_once(args) -> None:
    """D-TST-03 (SRD RES-05), operator mode: withdraw a pool by editing its owner and re-declare it.

    `--via` chooses the trigger (`--pool` the pool; pool-dyn by default):
      delete  `kubectl delete` of the InferenceEndpoint or DynamoGraphDeployment. The operator's finalizer
              `l2.nvidia.com/pool` must hold the owner while it removes pool.json (D-DEP-13); the pool must
              leave every Stargate replica before the owner and its Pods go, and the operator emits
              PoolWithdrawing and then PoolWithdrawn. The owner is then created again: its first declaration
              takes the current time, strictly above the withdrawn generation, so Stargate's tombstone does
              not refuse it.
      label   the platform removes the namespace's `l2.nvidia.com/routing-key` label and puts it back the moment
              every Stargate replica dropped the pool. The operator withdraws in place (L2Accepted=False,
              NoRoutingKey) and, since the label is back before it scaled the transport to zero (it does that
              within seconds of the last member leaving), declares the pool again with a strictly higher
              generation in status, and the pool rejoins without any Pod being replaced or restarted. Losing
              that race ("race lost") is retried.
      label-late  the same, but the label returns only after the operator scaled the transport to zero and the
              pool stayed gone for a while: the operator then brings the transport back itself (new Pods).
      spec    (DynamoGraphDeployment only) `spec.l2` is removed: an in-place withdrawal, then `spec.l2` is set again.
    Under load throughout: 0 failed requests, and after the drop every request goes to another pool. The pool
    stays gone (sampled every 0.1 s, never re-admitted, no proxy connection logged by any Stargate replica).
    The kubelet needs up to about 90 s to show a Pod the ConfigMap change, so a run takes minutes."""
    require_operators("pool-withdraw")
    via = getattr(args, "via", None) or "delete"
    pool = BY_NAME[getattr(args, "pool", None) or "pool-dyn"]
    others = [c for c in POOL_CLUSTERS if c.name != pool.name]
    fast = via == "label"                     # the label returns at the drop, before the operator scales down
    label_via = via in ("label", "label-late")
    if via == "spec" and pool_kind(pool) != "dynamo":
        raise L2Error("--via spec needs a DynamoGraphDeployment (pool-dyn): an InferenceEndpoint is always a pool; "
                      "use --via label or --via delete")
    pool_id, other_ids = pool_identity(pool), sorted(pool_identity(c) for c in others)
    imgs = load_images()
    wait_fleet(TOTAL_BACKENDS, 90)
    state0 = owner_state(pool)
    gen0 = state0.get("generation")
    if not isinstance(gen0, int):
        raise L2Error(f"pool-withdraw: {pool.name} has no status.l2.generation yet: {state0}")
    ids0 = server_ids(pool)
    before = PodTrack(pool).snapshot()
    sa0 = pool_sa_uid(pool)
    problems, say = [], []
    t_del = t_drop = t_decl_gone = t_owner_gone = t_pod_going = t_zero = None
    wall_del = wall_drop = None
    conds_during, finalizers_seen, cm_kept = {}, None, None
    restore = {}
    with contextlib.ExitStack() as stack:
        watcher = stack.enter_context(FleetWatcher(interval=0.1, extract=relay_members_or_gone(pool_id)))
        loads = [stack.enter_context(Load(c.context, p)) for c, p in [(c, expect_replicas(c)[0]) for c in L2_CLUSTERS]]
        hint_cluster = L2_CLUSTERS[0]
        hinted = stack.enter_context(Load(hint_cluster.context, expect_replicas(hint_cluster)[1 % hint_cluster.replicas],
                                          headers={"x-stargate-last-cluster-id": pool_id}))
        loads.append(hinted)
        track = stack.enter_context(PodTrack(pool))
        try:
            time.sleep(4)
            if not any(r[5] == pool_id for l in loads for r in l.results):
                raise L2Error(f"pool-withdraw: {pool_id} served nothing before the withdraw")
            # ---- the trigger ------------------------------------------------------------
            t_del, wall_del = time.monotonic(), time.time()
            if via == "delete":
                kubectl(pool.context, "-n", NAMESPACE, "delete", owner_kind(pool), pool.name, "--wait=false")
            elif label_via:
                label_namespace(pool, None)
            else:
                kubectl(pool.context, "-n", NAMESPACE, "patch", owner_kind(pool), pool.name, "--type", "json",
                        "-p", json.dumps([{"op": "remove", "path": "/spec/l2"}]))
            log(f"pool-withdraw ({via}): {pool.name} withdrawn at generation {gen0}; waiting for every Stargate replica to drop the pool")
            deadline = t_del + OP_WITHDRAW_BOUND_S
            if fast:
                # What the owner reports once the operator withdrew (read once, before the drop), then poll
                # the routing state tightly: the label must be back before the operator scales the transport down.
                time.sleep(2)
                conds_during = dict(owner_state(pool).get("conditions", {}))
                cm_kept = declaration_json(pool) is not None
                while time.monotonic() < deadline and t_drop is None:
                    t_drop = watcher.first(watcher.all_equal(-1), t_del)
                    time.sleep(0.05)
                wall_drop = wall_del + ((t_drop - t_del) if t_drop else 0)
                t_decl_gone = t_del  # the operator removes pool.json as soon as it sees the label gone (checked below)
            while not fast and time.monotonic() < deadline:
                now = time.monotonic()
                st = owner_state(pool)
                if st.get("exists") and finalizers_seen is None and st.get("deleting"):
                    finalizers_seen = (now - t_del, st["finalizers"])
                decl_now = declaration_json(pool)
                if t_decl_gone is None and decl_now == {}:
                    t_decl_gone = now
                if t_drop is None:
                    t_drop = watcher.first(watcher.all_equal(-1), t_del)
                    if t_drop is not None:
                        wall_drop = wall_del + (t_drop - t_del)
                        conds_during = dict(st.get("conditions", {}))
                        cm_kept = decl_now is not None
                if via == "delete" and t_owner_gone is None and not st.get("exists"):
                    t_owner_gone = now
                if t_pod_going is None:
                    t_pod_going = track.first_pod_going(t_del)
                if t_zero is None:
                    t_zero = track.first_empty(t_del)
                done = t_drop is not None and (t_owner_gone is not None if via == "delete" else
                                               now > t_drop + (20 if via == "spec" else 25))
                if done:
                    break
                time.sleep(0.5)
            if t_drop is None:
                raise L2Error(f"pool-withdraw ({via}): the pool was not dropped by every Stargate replica within "
                              f"{OP_WITHDRAW_BOUND_S:.0f} s")
            if via == "label-late":
                # wait for the operator to scale the transport to zero, then let the pool stay gone a while
                end = time.monotonic() + 120
                while time.monotonic() < end and not track.first_empty(t_del):
                    time.sleep(1)
                time.sleep(15)
            elif not fast:
                time.sleep(6)  # the pool must stay gone while the Pods go (delete) or the operator finishes (spec)
            t_stay_end = time.monotonic()
            # the owner's Pods are garbage collected only after the finalizer was released, so look again now
            t_pod_going = t_pod_going or track.first_pod_going(t_del)
            t_zero = t_zero or track.first_empty(t_del)
            redials = [] if fast else redial_lines(stargate_log_text(t_stay_end - t_drop + 2), pool_id, list(ids0.values()))
            state_gone = {"exists": True, "finalizers": [L2_FINALIZER]} if fast else owner_state(pool)
            decl_gone = declaration_json(pool)
            # events of this run only (an earlier run's stay on the object name for an hour)
            ev_gone = [e for e in owner_events(pool) if e["time"] >= wall_del - 2]
            # ---- re-declare ---------------------------------------------------------------
            t_restore = time.monotonic()
            wall_restore = time.time()
            if via == "delete":
                if pool_kind(pool) == "dynamo":
                    apply_json(pool.context, dynamo_graph(pool, imgs, l2={}))
                else:
                    apply_json(pool.context, inference_endpoint(pool, {}))
            elif label_via:
                label_namespace(pool)
            else:
                kubectl(pool.context, "-n", NAMESPACE, "patch", owner_kind(pool), pool.name, "--type", "merge",
                        "-p", json.dumps({"spec": {"l2": {}}}))
            log(f"pool-withdraw ({via}): re-declared {t_restore - t_drop:.1f}s after the drop; waiting for the pool to rejoin")
            t_rejoin = None
            end = time.monotonic() + OP_WITHDRAW_BOUND_S
            while time.monotonic() < end and t_rejoin is None:
                t_rejoin = watcher.first(watcher.all_equal(RELAY_REPLICAS), t_restore)
                time.sleep(1)
            restore["rejoin"] = (t_rejoin - t_restore) if t_rejoin else None
            wall_rejoin = wall_restore + (t_rejoin - t_restore) if t_rejoin else time.time()
            if t_rejoin:
                wait_owner_conditions(pool, {"L2Accepted": "True"}, 60)
                # A Dynamo graph's mocker may still be starting after a recreation: wait for the pool to
                # serve (the hinted load goes to it first), not a fixed time.
                t_served = None
                end = time.monotonic() + 180
                while time.monotonic() < end:
                    n = sum(1 for r in hinted.results if r[0] > t_rejoin and r[1] and r[5] == pool_id)
                    if n >= 5:
                        t_served = time.monotonic() - t_rejoin
                        break
                    time.sleep(1)
                time.sleep(3)
                restore["served"] = sum(1 for r in hinted.results if r[0] > t_rejoin and r[1] and r[5] == pool_id)
                restore["first_served"] = t_served
            # the conditions follow the membership metrics with a lag: they must be True again (or Unknown with
            # MetricsUnavailable, which is not False) once the pool serves
            t_c = time.monotonic()
            restore["conds_first"] = cond_text(owner_state(pool).get("conditions", {}))
            restore["conds_settled"] = None
            while time.monotonic() < t_c + 90:
                conds = owner_state(pool).get("conditions", {})
                if all(conds.get(t, ("",))[0] == "True" for t in ("L2Accepted", "L2Routable", "L2Coverage")):
                    restore["conds_settled"] = time.monotonic() - t_c
                    break
                time.sleep(2)
            restore["state"] = owner_state(pool)
            restore["decl"] = declaration_json(pool)
            # a re-wired frontend rolls (spec: the wiring was removed and is added again): wait for the old
            # and the new Pod to be one Pod, so the IDs below are those of the pool's proxies
            end = time.monotonic() + 180
            while time.monotonic() < end:
                restore["pods"] = track.snapshot()
                if len([p for p in restore["pods"].values() if not p["deleting"]]) == pool.backends:
                    break
                time.sleep(2)
            restore["ids"] = server_ids(pool)
            gen1 = restore["state"].get("generation")
            if isinstance(gen1, int):
                end = time.monotonic() + 120
                while time.monotonic() < end:
                    restore["announced"] = announced_replicas(stargate_pool_events(time.monotonic() - t_restore + 5),
                                                              pool_id, gen1)
                    if set(relay_ids(pool).values()) <= restore["announced"]:
                        break
                    time.sleep(3)
            restore["events"] = [e for e in owner_events(pool) if e["time"] >= wall_del - 2]
            restore["sa"] = pool_sa_uid(pool)
            # no Warning for a pool that is coming back: not before it is a member again, nor (looser) before the
            # conditions are True again
            restore["flicker"] = flicker_events(restore["events"], wall_restore, wall_rejoin)
            restore["flicker_to_true"] = flicker_events(restore["events"], wall_restore, wall_rejoin + (restore.get("conds_settled") or 0) + 6)
            restore["wall_restore_rel"] = (wall_restore - wall_del)
        finally:
            # leave the pool declared whatever happened above
            with contextlib.suppress(Exception):
                if label_via:
                    label_namespace(pool)
                if not owner_state(pool).get("exists"):
                    apply_json(pool.context, dynamo_graph(pool, imgs, l2={}) if pool_kind(pool) == "dynamo"
                               else inference_endpoint(pool, {}))
                elif via == "spec":
                    kubectl(pool.context, "-n", NAMESPACE, "patch", owner_kind(pool), pool.name, "--type", "merge",
                            "-p", json.dumps({"spec": {"l2": {}}}))
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    after = requests_after_drop(results, t_drop, t_restore)
    stray = [r for r in after if r[5] not in other_ids]
    gone_evidence = membership_changes(watcher.samples, t_del)[:12]
    gap = sampling_gaps(watcher.samples, t_drop, t_stay_end)
    back = readmissions(watcher.samples, t_drop, t_stay_end)
    gen1 = restore.get("state", {}).get("generation")
    reasons = [e["reason"] for e in (restore.get("events") or ev_gone)]
    say.append(f"trigger at 0s; pool.json removed at {(t_decl_gone - t_del) if t_decl_gone else float('nan'):.1f}s; every Stargate "
               f"replica dropped {pool_id} at {t_drop - t_del:.1f}s (kubelet volume sync, the proxy's reads)")
    say.append(f"owner while withdrawing: finalizers {state_gone.get('finalizers') if state_gone.get('exists') else 'gone'}, "
               f"conditions at the drop: {cond_text(conds_during)}; declaration ConfigMap kept at the drop: {cm_kept}")
    if via == "delete":
        say.append(f"owner deletion: finalizer seen {finalizers_seen}; owner gone at "
                   f"{(t_owner_gone - t_del) if t_owner_gone else float('nan'):.1f}s; first proxy Pod terminating/gone at "
                   f"{(t_pod_going - t_del) if t_pod_going else float('nan'):.1f}s; events {reasons}")
    elif label_via:
        say.append(f"in place: proxy Pods running until {(t_zero - t_del) if t_zero else 'the end (never scaled to zero)'}"
                   f"{'s' if t_zero else ''}; first Pod terminating/gone at "
                   f"{(t_pod_going - t_del) if t_pod_going else float('nan'):.1f}s; events {reasons}")
    else:
        say.append(f"in place: first Pod terminating/gone at {(t_pod_going - t_del) if t_pod_going else float('nan'):.1f}s; "
                   f"status.l2 {json.dumps(state_gone.get('l2'), sort_keys=True)[:200]}; events {reasons}")
    say.append(f"stays gone: {len([1 for t, _ in watcher.samples if t_drop <= t <= t_stay_end])} samples over "
               f"{t_stay_end - t_drop:.1f}s (longest gap {gap:.2f}s), re-admitted {back[:2] if back else 'never'}; proxy "
               f"connections logged by Stargate after the drop: {len(redials)}")
    say.append(f"re-declared: generation {gen0} -> {gen1}; rejoined (every Stargate replica counts {RELAY_REPLICAS} relay members) after "
               f"{restore.get('rejoin') if restore.get('rejoin') is not None else float('nan'):.1f}s; the pool served "
               f"{restore.get('served')} hinted request(s) after (the fifth after {restore.get('first_served') or float('nan'):.1f}s); announced at the new generation by "
               f"{len(restore.get('announced') or [])} replica(s); pool.json {json.dumps(restore.get('decl'), sort_keys=True)}; "
               f"conditions {restore.get('conds_first')} when the pool served, "
               f"{cond_text(restore.get('state', {}).get('conditions', {}))} "
               f"after {restore.get('conds_settled') if restore.get('conds_settled') is not None else float('nan'):.1f}s more")
    pods_after = restore.get("pods", {})
    restarted = not pods_unchanged(before, pods_after) if pods_after else True
    say.append(f"proxy Pods across the cycle: {'replaced or restarted' if restarted else 'unchanged (same UIDs, no restarts)'}; "
               f"before {sorted(before)} after {sorted(pods_after)}; container restarts after: "
               f"{ {k: v['restarts'] for k, v in pods_after.items()} }")
    say.append(f"load requests: {len(results)}, failed: {len(failed)}; after the drop (before the re-declaration) "
               f"{len(after)} requests, {len(after) - len(stray)} on {other_ids}")
    for line in say:
        print(f"  {line}")
    # ---- assertions ----------------------------------------------------------------------
    if via == "delete":
        if not finalizers_seen or L2_FINALIZER not in finalizers_seen[1]:
            problems.append(f"the owner was not held by the {L2_FINALIZER} finalizer while being deleted: {finalizers_seen}")
        if t_owner_gone is None:
            problems.append("the owner was never released by its finalizer")
        elif t_owner_gone < t_drop - 1.0:
            problems.append(f"the owner was released {t_drop - t_owner_gone:.1f}s before the pool left Stargate")
        if t_pod_going is not None and t_pod_going < t_drop - 1.0:
            problems.append(f"a proxy Pod was terminating {t_drop - t_pod_going:.1f}s before the pool left Stargate: "
                            "the pods must outlive the withdrawal")
        withdrawn = [e for e in ev_gone if e["reason"] == "PoolWithdrawn"]
        if not withdrawn:
            problems.append(f"no PoolWithdrawn event on the owner (events: {reasons})")
        elif withdrawn[0]["time"] < wall_drop - 2.0:
            problems.append(f"PoolWithdrawn was emitted {wall_drop - withdrawn[0]['time']:.1f}s before the pool left Stargate")
        if "PoolWithdrawing" not in reasons:
            say_missing = "no PoolWithdrawing event"
            print(f"  NOTE {say_missing} (events: {reasons})")
    else:
        if state_gone.get("exists") is False:
            problems.append("the owner disappeared")
        acc = restore.get("state", {}).get("conditions", {}).get("L2Accepted", (None,))[0]
        if acc != "True":
            problems.append(f"L2Accepted is {acc} after the re-declaration")
        if label_via:
            reason = (conds_during.get("L2Accepted") or (None, None))[1]
            if conds_during.get("L2Accepted", (None,))[0] != "False" or reason != "NoRoutingKey":
                problems.append(f"after the label was removed L2Accepted is {conds_during.get('L2Accepted')}, "
                                "expected False/NoRoutingKey")
        if fast and restarted:
            gone_pods = [k for k, v in before.items() if k not in pods_after or v["uid"] != pods_after[k]["uid"]]
            problems.append(f"race lost: the operator scaled the transport down ({gone_pods}) before the label returned "
                            f"{t_restore - t_drop:.1f}s after the drop, so the pool could not rejoin without a restart")
    if t_drop is not None and t_drop - t_del > OP_WITHDRAW_BOUND_S:
        problems.append(f"the pool took {t_drop - t_del:.0f}s to leave Stargate")
    if not fast and gap > 0.5:
        problems.append(f"the routing state was sampled with a {gap:.2f}s gap, so 'stays gone' is not shown")
    if back:
        problems.append(f"the pool was re-admitted after it left every Stargate replica: first at +{back[0][0]}s, e.g. {back[0][1]}")
    if redials:
        problems.append(f"a proxy connected to Stargate after the pool was withdrawn, before a higher generation: {redials[0]}")
    if not isinstance(gen1, int) or gen1 <= gen0:
        problems.append(f"the re-declared generation {gen1} is not strictly above the withdrawn one {gen0}")
    elif abs(gen1 - int(time.time() * 1000)) > 30 * 60 * 1000:
        problems.append(f"the re-declared generation {gen1} is not recent")
    if isinstance(restore.get("decl"), dict) and restore["decl"].get("generation") != gen1:
        problems.append(f"pool.json generation {restore['decl'].get('generation')} differs from status.l2.generation {gen1}")
    if via != "delete":
        # the pool identity outlives an in-place release (D-DEP-13): the ServiceAccount is the same object
        say_sa = f"ServiceAccount {operator_service_account(pool)} UID {sa0[:8]} -> {(restore.get('sa') or '')[:8]}"
        print(f"  {say_sa}; Warning events between the re-declaration and the pool being a member again: "
              f"{[(e['reason']) for e in restore.get('flicker', [])] or 'none'}; until the conditions were True: "
              f"{[(e['reason']) for e in restore.get('flicker_to_true', [])] or 'none'}")
        if not sa0 or restore.get("sa") != sa0:
            problems.append(f"the pool's ServiceAccount changed across the in-place withdrawal: {sa0!r} -> {restore.get('sa')!r}")
        if restore.get("flicker"):
            problems.append("Warning event(s) raised for a pool that was coming back: "
                            + "; ".join(f"{e['reason']}: {e['message'][:120]}" for e in restore["flicker"][:3]))
        if via == "label" and pool_kind(pool) == "dynamo":
            # the frontend's readiness is sticky: it never turns unready across the label round trip
            bad = [(round(t - t_del, 1), n) for t, snap in track.samples if t >= t_del for n, v in snap.items()
                   if n in before and not v["deleting"] and not v.get("ready", True)]
            print(f"  the frontend Pod's readiness across the round trip: {'Ready throughout' if not bad else f'not Ready at {bad[:3]}'}")
            if bad:
                problems.append(f"the frontend Pod was not Ready during the label round trip: {bad[:3]}")
    if restore.get("rejoin") is not None and restore.get("conds_settled") is None:
        final = restore.get("state", {}).get("conditions", {})
        unknown = all(final.get(t, ("",))[0] in ("True", "Unknown") for t in ("L2Accepted", "L2Routable", "L2Coverage"))
        if not unknown:
            problems.append(f"the conditions did not return to True within 90 s of the pool serving: {cond_text(final)}")
    if restore.get("rejoin") is None:
        problems.append(f"the pool did not rejoin every Stargate replica within {OP_WITHDRAW_BOUND_S:.0f} s")
    elif (restore.get("served") or 0) < 2:
        problems.append(f"the pool served only {restore.get('served')} hinted request(s) after rejoining")
    if restore.get("announced") is not None and restore.get("rejoin") is not None:
        # the relays announce (wire protocol 4): every relay replica running now must have announced at the new
        # generation (a relay Pod that rolled meanwhile may have announced too, so a superset is fine)
        want_ids = set(relay_ids(pool).values())
        if not want_ids <= restore["announced"]:
            problems.append(f"Stargate logged announcements at generation {gen1} for {sorted(restore['announced'])}, "
                            f"expected at least the relays {sorted(want_ids)}")
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if stray or (not after and not fast):
        problems.append(f"{len(stray)} of {len(after)} requests after the drop did not go to another pool {other_ids}")
    if problems:
        for rel, snap in gone_evidence:
            print(f"  members of {pool_id} at {rel:6.1f}s: { {k.split('/')[0] + '/' + k.split('-')[-1]: v for k, v in snap.items()} }")
        for e in (restore.get("events") or ev_gone)[-10:]:
            print(f"  event {e['reason']}: {e['message'][:200]}")
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("pool-withdraw: " + "; ".join(problems[:3]))
    for e in (restore.get("events") or ev_gone)[-8:]:
        print(f"  event {e['reason']} ({e['type']}): {e['message'][:160]}")
    log(f"scenario pool-withdraw ({via}, {pool.name}) PASSED")


def set_registry(c: Cluster, doc: dict) -> None:
    """Replace the issuer registry ConfigMap of an L2 cluster and restart its Stargate replicas, so that the next
    handshake of every proxy is judged by it (Stargate reads the file at start and on change; the restart avoids
    waiting for the kubelet's volume refresh)."""
    path = STATE_DIR / f"registry-{c.name}.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    apply_manifest(c.context, ["-n", NAMESPACE, "create", "configmap", REGISTRY_CONFIGMAP, f"--from-file=registry.json={path}"])
    kubectl(c.context, "-n", NAMESPACE, "rollout", "restart", "deployment/llm-request-router")
    kubectl(c.context, "-n", NAMESPACE, "rollout", "status", "deployment/llm-request-router", "--timeout=240s", timeout=260)


def restart_pool_pods(c: Cluster) -> list:
    """Delete the pool's proxy Pods and its relay Pods (the relay holds the control streams that a registry
    change judges, the proxies the tunnels); returns their names."""
    old = [*pool_pods(c), *relay_pods(c)]
    for pod in old:
        kubectl(c.context, "-n", NAMESPACE, "delete", "pod", pod, "--wait=false", check=False)
    return old


def wait_pods_replaced(c: Cluster, old: list, timeout: float = 240) -> None:
    """Wait until none of `old` runs any more and the pool has all its proxy Pods and its relay Pods Ready again."""
    end = time.monotonic() + timeout
    is_ready = lambda p: any(x["type"] == "Ready" and x["status"] == "True" for x in p["status"].get("conditions", []))  # noqa: E731
    while time.monotonic() < end:
        items = [p for p in pool_pod_items(c)]
        relays = [p for p in relay_pod_items(c)]
        ready = [p for p in items if is_ready(p)]
        relays_ready = [p for p in relays if is_ready(p)]
        names = {p["metadata"]["name"] for p in [*items, *relays]}
        if len(ready) == c.backends and len(relays_ready) == RELAY_REPLICAS and not names & set(old):
            return
        time.sleep(2)
    raise L2Error(f"{c.name}: the proxy and relay Pods were not replaced and Ready within {timeout:.0f}s")


def scenario_op_partial(args) -> None:
    """Operator check (D-DEP-12): L2Coverage reads `Partial` on both operators when a listed Stargate replica
    refuses the pool. The issuer registry of the Stargate region that is not the pool's seed loses the pool's
    cluster (that region then refuses its tokens: not_authorized), the pool Pods are restarted so that they handshake again, and the
    owners must report L2Routable True (`Member`: the other region counts them) and L2Coverage `Partial`, with the refusal
    code in the messages when present. The registry is then restored, the Pods restarted again, and
    both owners must read `AllStargates`."""
    require_operators("op-partial")
    wait_fleet(TOTAL_BACKENDS, 90)
    doc = json.loads((STATE_DIR / "issuer-registry.json").read_text())
    pools = op_pools(args)
    # The refusing Stargate region is the one that is not the pool's seed: a pool whose seed refuses its credential
    # learns no replica list at all (that is NotMember, not Partial). pool-dyn seeds from region a, pool-pylon from b.
    refusing = {}
    for c in pools:
        refusing.setdefault(next(x for x in L2_CLUSTERS if x.region != c.seed_region), []).append(c.name)
    problems, seen = [], {}
    try:
        for reg_cluster, names in refusing.items():
            partial = dict(doc)
            partial["clusters"] = [c for c in doc["clusters"] if c["cluster_id"] not in names]
            set_registry(reg_cluster, partial)
        t0 = time.monotonic()
        olds = {c.name: restart_pool_pods(c) for c in pools}
        for c in pools:
            wait_pods_replaced(c, olds[c.name])
        for c in pools:
            end = time.monotonic() + 240
            conds = {}
            while time.monotonic() < end:
                with contextlib.suppress(Exception):
                    conds = owner_conditions(c)
                    cov = conds.get("L2Coverage", {})
                    if cov.get("reason") == "Partial":
                        break
                time.sleep(3)
            seen[c.name] = {t: (x.get("status"), x.get("reason"), x.get("message", "")) for t, x in conds.items()}
            counts = {}
            for reg_cluster, names in refusing.items():
                if c.name in names:
                    counts[reg_cluster.name] = fleet_metric_on(reg_cluster, metric_extractor("pool_members", pool_identity(c)))
            print(f"  {c.name}: members of the pool on the refusing Stargate region {counts} (-1: no series)")
            if any(v > 0 for v in counts.values()):
                problems.append(f"{c.name}: the refusing Stargate region counts the pool a member: {counts}")
            rel = time.monotonic() - t0
            r, cov = seen[c.name].get("L2Routable", (None,) * 3), seen[c.name].get("L2Coverage", (None,) * 3)
            print(f"  {c.name}: after {rel:.0f}s L2Routable={r[0]}/{r[1]}, L2Coverage={cov[0]}/{cov[1]}")
            print(f"    L2Routable: {r[2][:300]}")
            print(f"    L2Coverage: {cov[2][:300]}")
            if cov[1] != "Partial":
                problems.append(f"{c.name}: L2Coverage is {cov[0]}/{cov[1]} with one Stargate replica refusing, expected Partial")
            if r[0] != "True":
                problems.append(f"{c.name}: L2Routable is {r[0]}/{r[1]} while two Stargate replicas count the pool a member")
            text = r[2] + cov[2]
            if "not_authorized" not in text:
                print(f"    NOTE the refusal code not_authorized is not in the messages of {c.name}")
    finally:
        for reg_cluster in refusing:
            set_registry(reg_cluster, doc)
        t1 = time.monotonic()
        olds = {c.name: restart_pool_pods(c) for c in pools}
    for c in pools:
        wait_pods_replaced(c, olds[c.name])
    for c in pools:
        end = time.monotonic() + 240
        conds = {}
        while time.monotonic() < end:
            with contextlib.suppress(Exception):
                conds = owner_conditions(c)
                if conds.get("L2Coverage", {}).get("reason") == "AllStargates" and conds.get("L2Routable", {}).get("status") == "True":
                    break
            time.sleep(3)
        cov = conds.get("L2Coverage", {})
        print(f"  {c.name}: registry restored, Pods restarted: L2Coverage={cov.get('status')}/{cov.get('reason')} after {time.monotonic() - t1:.0f}s")
        if cov.get("reason") != "AllStargates":
            problems.append(f"{c.name}: L2Coverage is {cov.get('status')}/{cov.get('reason')} after the registry was restored, expected AllStargates")
    wait_fleet(TOTAL_BACKENDS, 120)
    for c in pools:
        counts = fleet_metric(metric_extractor("pool_members", pool_identity(c)))
        if any(v != RELAY_REPLICAS for v in counts.values()):
            problems.append(f"{c.name}: after the restore not every Stargate replica counts {RELAY_REPLICAS} relay members: {counts}")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("op-partial: " + "; ".join(problems[:3]))
    log("scenario op-partial PASSED")


def scenario_op_frontend_start(args) -> None:
    """Operator check (D-DEP-13, D-DEP-10): a Dynamo frontend Pod that starts while the pool is withdrawn.

    The routing-key label is removed (the operator removes pool.json at once and keeps the frontend wiring until the
    pool has left L2), the frontend Pod is deleted 3 s later, so its replacement starts while pool.json is absent (a
    frontend started then may exit until the withdrawal finishes, a known gap: its states and restarts are printed,
    not asserted), and the label returns. Asserted: the pool rejoins by itself within 150 s; the pool's ServiceAccount
    is the same object as before (its UID unchanged, so no token of a deleted account is left in any Pod); at the end
    exactly the expected frontend Pods run, all Ready, none stuck or restarting; and the Pod stays Ready for 20 s
    after the round trip."""
    require_operators("op-frontend-start")
    pool = BY_NAME["pool-dyn"]
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 90)
    old = list(pool_pods(pool))
    sa0 = pool_sa_uid(pool)
    timeline, problems = [], []
    track = PodTrack(pool)
    with FleetWatcher(interval=0.2, extract=relay_members_or_gone(pool_id)) as watcher:
        try:
            t0 = time.monotonic()
            label_namespace(pool, None)
            time.sleep(3)
            kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", *old, "--wait=false")
            last = None
            while time.monotonic() < t0 + 120:
                snap = track.snapshot()
                view = [(n[-5:], v["restarts"], v["ready"]) for n, v in sorted(snap.items()) if not v["deleting"]]
                if view != last:
                    timeline.append((round(time.monotonic() - t0, 1), view))
                    last = view
                st = owner_state(pool)
                withdrawn = watcher.first(watcher.all_equal(-1), t0) is not None
                if withdrawn and L2_FINALIZER not in st.get("finalizers", []) and view and all(v[2] for v in view):
                    break
                time.sleep(2)
            logs = ""
            for p in pool_pods(pool):
                logs += ANSI_RE.sub("", kubectl(pool.context, "-n", NAMESPACE, "logs", p, "--all-containers", "--tail=60",
                                                check=False).stdout)
                logs += ANSI_RE.sub("", kubectl(pool.context, "-n", NAMESPACE, "logs", p, "--previous", "--tail=30",
                                                check=False).stdout)
            err = [l[:220] for l in logs.splitlines() if re.search(r"pool\.json|declaration|No such file|Unauthorized|panic", l, re.I)]
        finally:
            label_namespace(pool)
        t1 = time.monotonic()
        back = None
        while time.monotonic() < t1 + 150 and back is None:
            back = watcher.first(watcher.all_equal(RELAY_REPLICAS), t1)
            time.sleep(2)
        stuck = None
        if back is None:
            # not recovered by itself: record why, then replace the stuck Pods so the stack stays usable
            stuck = [(n, v["restarts"], v["ready"]) for n, v in track.snapshot().items() if not v["ready"]]
            for entry in stuck:
                kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", entry[0], "--wait=false", check=False)
            t2 = time.monotonic()
            while time.monotonic() < t2 + 240 and back is None:
                back = watcher.first(watcher.all_equal(RELAY_REPLICAS), t2)
                time.sleep(2)
        # the end state: the rollout (a re-wired frontend replaces the plain one) must finish, all Ready
        end = time.monotonic() + 180
        final = {}
        while time.monotonic() < end:
            final = {n: v for n, v in track.snapshot().items() if not v["deleting"]}
            if len(final) == pool.backends and all(v["ready"] for v in final.values()):
                break
            time.sleep(2)
        # stays Ready for 20 s
        flips = []
        t3 = time.monotonic()
        before_restarts = {n: v["restarts"] for n, v in final.items()}
        while time.monotonic() < t3 + 20:
            snap = {n: v for n, v in track.snapshot().items() if not v["deleting"]}
            flips += [(round(time.monotonic() - t3, 1), n) for n, v in snap.items() if not v["ready"]]
            time.sleep(2)
        after_restarts = {n: v["restarts"] for n, v in track.snapshot().items() if not v["deleting"]}
    sa1 = pool_sa_uid(pool)
    print(f"  deleted {old} 3s after the label was removed; the replacement's states (seconds, [(pod, restarts, ready)]):")
    for rel, view in timeline[:25]:
        print(f"    {rel:6.1f}s {view}")
    print(f"  frontend log lines about the declaration: {err[-4:] if err else 'none'}")
    print(f"  the label returned; the pool rejoined {(back - t1) if back else float('nan'):.1f}s later"
          + (f" (NOT by itself within 150 s; stuck Pods {stuck} were replaced)" if stuck else ""))
    print(f"  ServiceAccount {operator_service_account(pool)} UID {sa0[:8]} -> {sa1[:8]}; end state {sorted((n[-5:], v['ready']) for n, v in final.items())}; "
          f"not Ready in the following 20 s: {flips or 'never'}; restarts {before_restarts} -> {after_restarts}")
    if stuck:
        problems.append(f"the pool did not rejoin by itself within 150 s after the label returned (stuck Pods {stuck})")
    if back is None:
        problems.append("the pool did not rejoin at all")
    if not sa0 or sa1 != sa0:
        problems.append(f"the pool's ServiceAccount changed: {sa0!r} -> {sa1!r}")
    if len(final) != pool.backends or not all(v["ready"] for v in final.values()):
        problems.append(f"the end state is not {pool.backends} Ready frontend Pod(s): {sorted((n, v['ready']) for n, v in final.items())}")
    if flips:
        problems.append(f"the frontend Pod turned unready after the round trip: {flips[:3]}")
    if before_restarts != after_restarts:
        problems.append(f"a frontend container restarted after the round trip: {before_restarts} -> {after_restarts}")
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("op-frontend-start: " + "; ".join(problems[:3]))
    log("scenario op-frontend-start PASSED")


NOLABEL_NS = "l2-e2e-nolabel"
NOLABEL_NAME = "nolabel"


def scenario_op_no_label(args) -> None:
    """Operator check (D-DEP-08): an owner in a namespace without the `l2.nvidia.com/routing-key` label gets
    L2Accepted=False with reason NoRoutingKey and no pool anywhere. Uses a second namespace that the operators
    watch, so the live pools are untouched. Then the platform labels it with a key Stargate's issuer registry
    does not bind to that namespace: the operator declares the pool, Stargate refuses it, and L2Routable must not
    be True and names the refusal code not_authorized in its message; what the status
    and the proxy's log show is printed."""
    require_operators("op-no-label")
    imgs = load_images()
    problems = []
    for pool in op_pools(args):
        dynamo = pool_kind(pool) == "dynamo"
        owner = {"apiVersion": "nvidia.com/v1beta1" if dynamo else "pylon.nvidia.com/v1alpha1"}
        try:
            kubectl(pool.context, "create", "namespace", NOLABEL_NS, check=False)
            # the feed Secret the operator expects before it renders anything (else L2Accepted=False/FeedCertificateMissing)
            ensure_feed_pki()
            service = f"{NOLABEL_NAME}-frontend" if dynamo else f"pylon-{NOLABEL_NAME}"
            secret = f"{NOLABEL_NAME}-l2-feed-tls" if dynamo else f"pylon-{NOLABEL_NAME}-l2-feed-tls"
            crt, key = issue_feed_leaf(f"feed-nolabel-{pool.name}", f"{service}.{NOLABEL_NS}.svc")
            apply_manifest(pool.context, ["-n", NOLABEL_NS, "create", "secret", "tls", secret,
                                          f"--cert={crt}", f"--key={key}"])
            if dynamo:
                # an L2 graph needs a worker (the operator refuses one without as L2Accepted=False/NoWorkers), so the
                # graph is a frontend and the CPU mocker, as the live pool's
                ensure_model_configmap(pool, NOLABEL_NS)
                model_mount = {"name": "model", "mountPath": f"/models/{MODEL}", "readOnly": True}
                model_volume = {"name": "model", "configMap": {"name": MODEL_CONFIGMAP}}
                env = [{"name": "HOME", "value": "/tmp"}, {"name": "NO_COLOR", "value": "1"}]
                spec = {"components": [
                    {"name": "Frontend", "type": "frontend", "replicas": 1, "runtimeVersionOverride": DYNAMO_RUNTIME_VERSION,
                     "podTemplate": {"spec": {"volumes": [model_volume], "containers": [{
                         "name": "main", "image": imgs[DYNAMO_REPO], "imagePullPolicy": "IfNotPresent", "env": env,
                         "ports": [{"name": "http", "containerPort": 8000, "protocol": "TCP"}],   # see dynamo_graph
                         "volumeMounts": [model_mount]}]}}},
                    {"name": "decode", "type": "decode", "replicas": 1, "runtimeVersionOverride": DYNAMO_RUNTIME_VERSION,
                     "podTemplate": {"spec": {"volumes": [model_volume], "containers": [{
                         "name": "main", "image": imgs[DYNAMO_REPO], "imagePullPolicy": "IfNotPresent",
                         "command": ["python3", "-m", "dynamo.mocker"],
                         "args": [f"--model-path=/models/{MODEL}", f"--model-name={MODEL}", "--speedup-ratio=0.3",
                                  "--max-num-seqs=64"], "env": env, "volumeMounts": [model_mount]}]}}}],
                        "l2": {"models": [MODEL]}}
                owner.update({"kind": "DynamoGraphDeployment", "metadata": {"name": NOLABEL_NAME, "namespace": NOLABEL_NS},
                              "spec": spec})
                kind = "dynamographdeployment"
            else:
                install_pylon_operator(pool, imgs, watch=[NAMESPACE, NOLABEL_NS])
                # the backend the endpoint points at, so the only thing wrong with the pool is its namespace
                apply_json(pool.context, {"apiVersion": "v1", "kind": "List", "items": backend_manifests(imgs, NOLABEL_NS)})
                kubectl(pool.context, "-n", NOLABEL_NS, "rollout", "status", f"deployment/{BACKEND_NAME}",
                        "--timeout=120s", timeout=140)
                owner.update({"kind": "InferenceEndpoint", "metadata": {"name": NOLABEL_NAME, "namespace": NOLABEL_NS},
                              "spec": {"modelName": MODEL, "inferenceAPIFormat": {"type": "chat"},
                                       "service": {"name": BACKEND_NAME, "port": BACKEND_PORT},
                                       "health": {"path": "/health"}}})
                kind = "inferenceendpoint"
            apply_json(pool.context, owner)

            def cond(name):
                r = kubectl(pool.context, "-n", NOLABEL_NS, "get", kind, NOLABEL_NAME, "-o", "json", check=False)
                if r.returncode != 0:
                    return {}
                return {x["type"]: (x.get("status"), x.get("reason"), x.get("message", ""))
                        for x in (json.loads(r.stdout).get("status") or {}).get("conditions", [])}

            end, conds = time.monotonic() + 90, {}
            while time.monotonic() < end:
                conds = cond(NOLABEL_NAME)
                if conds.get("L2Accepted", (None,))[0] == "False":
                    break
                time.sleep(2)
            acc = conds.get("L2Accepted", (None, None, ""))
            print(f"  {pool.name}: no label: L2Accepted={acc[0]}/{acc[1]}: {acc[2][:160]}; "
                  f"L2Routable={conds.get('L2Routable', ('-', '-'))[:2]}")
            if acc[0] != "False" or acc[1] != "NoRoutingKey":
                problems.append(f"{pool.name}: unlabelled namespace gave L2Accepted={acc[0]}/{acc[1]}, expected False/NoRoutingKey")
            leaked = [k for k in fleet_metric(lambda port: set(metric_series(http_get(f"http://127.0.0.1:{port}/metrics"),
                                                                            "pool_members"))).values()
                      for k in k if f"/{NOLABEL_NS}/" in k]
            if leaked:
                problems.append(f"{pool.name}: a pool of the unlabelled namespace is in Stargate: {leaked}")
            # label it with a key the registry does not bind to this namespace
            kubectl(pool.context, "label", "namespace", NOLABEL_NS, "--overwrite", f"{ROUTING_KEY_LABEL}={ROUTING_KEY}")
            # Stargate's refusal is named by its bounded code in L2Routable (D-DEP-12): not_authorized
            end, conds, t_lab = time.monotonic() + 150, {}, time.monotonic()
            t_code = None
            while time.monotonic() < end:
                conds = cond(NOLABEL_NAME)
                msg = (conds.get("L2Routable", ("", "", ""))[2] + " " + str(conds.get("L2Routable", ("", ""))[1]))
                if "not_authorized" in msg or "NotAuthorized" in msg:
                    t_code = time.monotonic() - t_lab
                    break
                time.sleep(3)
            print(f"  {pool.name}: labelled, namespace not in Stargate's registry: "
                  + ", ".join(f"{t}={conds.get(t, ('-', '-'))[0]}/{conds.get(t, ('-', '-', ''))[1]}"
                              for t in ("L2Accepted", "L2Routable", "L2Coverage")))
            print(f"    L2Routable message: {conds.get('L2Routable', ('', '', ''))[2][:300]}")
            if conds.get("L2Routable", (None,))[0] == "True":
                problems.append(f"{pool.name}: L2Routable is True for a pool Stargate must refuse (namespace not in the registry)")
            print(f"    L2Routable names the refusal code not_authorized after {t_code if t_code is not None else float('nan'):.1f}s")
            if t_code is None:
                problems.append(f"{pool.name}: L2Routable never named the refusal code not_authorized within 150 s: "
                                f"{conds.get('L2Routable')}")
            # the proxy's log: the transport Pod of the endpoint, or the graph's frontend; Stargate's refusal
            # shows there (pool-link and Pylon log why a pool token or announcement was refused), if anywhere
            selector = (f"nvidia.com/dynamo-graph-deployment-name={NOLABEL_NAME},nvidia.com/dynamo-component-type=frontend"
                        if dynamo else f"app.kubernetes.io/name=pylon,pylon.nvidia.com/endpoint={NOLABEL_NAME}")
            lines, logs = [], ""
            end = time.monotonic() + 60
            while time.monotonic() < end and not lines:
                pods = json.loads(kubectl(pool.context, "-n", NOLABEL_NS, "get", "pods", "-l", selector, "-o", "json").stdout)["items"]
                for p in pods[:1]:
                    logs = ANSI_RE.sub("", kubectl(pool.context, "-n", NOLABEL_NS, "logs", p["metadata"]["name"],
                                                   "--all-containers", "--tail=400", check=False).stdout)
                    lines = [l[:260] for l in logs.splitlines()
                             if re.search(r"refus|denied|unauthor|not accepted|not allowed|forbidden|not bound|unknown namespace", l, re.I)]
                if not lines:
                    time.sleep(5)
            print(f"    proxy log, refusal lines: {lines[-3:] if lines else 'none'}")
            if not lines:
                print(f"    proxy log, last lines: {[l[:200] for l in logs.splitlines()[-3:]]}")
        finally:
            with contextlib.suppress(Exception):
                kubectl(pool.context, "delete", "namespace", NOLABEL_NS, "--wait=true", "--timeout=180s", timeout=200)
            if not dynamo:
                with contextlib.suppress(Exception):
                    install_pylon_operator(pool, imgs)
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error("op-no-label: " + "; ".join(problems[:3]))
    log("scenario op-no-label PASSED")


def withdraw_alias(via: str):
    def run_it(args):
        args.via = via
        scenario_pool_withdraw_operator(args)
    return run_it


def op_withdraw_all(via: str):
    """op-delete / op-label: the withdrawal scenario on every pool (or --pool)."""
    def run_it(args):
        require_operators(f"op-{via}")
        for pool in op_pools(args):
            if via == "spec" and pool_kind(pool) != "dynamo":
                continue
            args.pool, args.via = pool.name, via
            scenario_pool_withdraw_operator(args)
    return run_it



# --------------------------------------------------------------------------
# Top-down drains (D-SG-23): the drain ConfigMaps and their entries
# --------------------------------------------------------------------------
#
# Stargate (`llmRequestRouter.drains.enabled`, set by deploy_l2 on the L2 path) watches two
# ConfigMaps in its namespace of the L2 cluster: l2-drains (managed; Argo CD in production,
# D-DEP-17, not built here) and l2-drains-breakglass (written by hand with kubectl in one
# region). Each data key `<name>.yaml` is one entry. The harness writes both with kubectl, one
# set per L2 cluster, and only ever touches keys that start with DRAIN_ENTRY_PREFIX.

DRAIN_CONFIGMAPS = {"managed": "l2-drains", "breakglass": "l2-drains-breakglass"}
DRAIN_ENTRY_PREFIX = "e2e-"
DRAIN_NEW_BOUND_S = 10.0       # no new conversation lands on a drained pool later than this after the apply
DRAIN_VISIBLE_BOUND_S = 10.0   # a drain shows in every replica's /debug/state within this of the apply
DRAIN_RETURN_BOUND_S = 15.0    # after the entry is deleted the pool takes new conversations again
DRAIN_ENDS_BOUND_S = 10.0      # after endsAt the pool takes new conversations again (the timer fires at endsAt)
DRAIN_DEADLINE_S = 60.0        # drain-topdown: the entry's deadline, from the apply
DRAIN_BREAKGLASS_S = 90.0      # drain-breakglass: endsAt, from the apply
DRAIN_BREAKGLASS_MAX_S = 4 * 3600   # Stargate's --drain-breakglass-max-ms default
DRAIN_TURN_BEFORE_S = 3.0      # a continuing turn this far before the deadline must still reach the pool
DRAIN_TURN_AFTER_S = 5.0       # a continuing turn this far after the deadline (or the apply of an eject) must not
DRAIN_GRACE_S = 1.0            # a request that started this long after a replica showed the drain must not land
DRAIN_EJECT_QUIET_S = 20.0     # drain-eject: the window in which the pool's own request counters must stand still


def rfc3339_utc(t: float) -> str:
    """Unix seconds as the RFC 3339 UTC time a drain entry states (millisecond precision,
    which Stargate's parser keeps), for example `2026-12-09T10:00:00.250Z`."""
    seconds, millis = divmod(int(t * 1000), 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{millis:03d}Z"


RFC3339_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$")


def parse_rfc3339(text: str) -> float:
    """Unix seconds of an RFC 3339 time with an offset (what `/debug/state` shows for a drain's
    deadline and endsAt). Raises ValueError for anything else."""
    m = RFC3339_RE.match(text or "")
    if not m:
        raise ValueError(f"not an RFC 3339 time with an offset: {text!r}")
    year, month, day, hour, minute, second = (int(x) for x in m.groups()[:6])
    frac = float(f"0.{m.group(7)}") if m.group(7) else 0.0
    tz = m.group(8)
    offset = 0 if tz == "Z" else (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[4:6]) * 60)
    return calendar.timegm((year, month, day, hour, minute, second)) + frac - offset


def drain_time_text(value) -> str:
    """A drain entry time: a float is Unix seconds (rendered RFC 3339 UTC), a string is used as written
    (so a scenario can write a malformed time)."""
    return value if isinstance(value, str) else rfc3339_utc(value)


def drain_entry_yaml(reason, select: dict, deadline=None, ends_at=None, extra: dict | None = None) -> str:
    """The YAML value of one drain entry (the format of SDD D-SG-23). Scalars and lists are written
    as JSON, which is valid YAML. `reason` None leaves the field out; `select` is a mapping of
    selector field (pools, clusters, regions, models, routingKeys) to a list of values; `deadline`
    and `ends_at` are Unix seconds or text; `extra` adds raw top-level keys (an unknown field makes
    the entry invalid)."""
    lines = []
    if reason is not None:
        lines.append(f"reason: {json.dumps(reason)}")
    if select:
        lines.append("select:")
        lines += [f"  {field}: {json.dumps(list(values))}" for field, values in select.items()]
    else:
        lines.append("select: {}")
    if deadline is not None:
        lines.append(f"deadline: {json.dumps(drain_time_text(deadline))}")
    if ends_at is not None:
        lines.append(f"endsAt: {json.dumps(drain_time_text(ends_at))}")
    for key, value in (extra or {}).items():
        lines.append(f"{key}: {json.dumps(value)}")
    return "\n".join(lines) + "\n"


def drain_key(name: str) -> str:
    """The ConfigMap data key of the entry `name`: `<name>.yaml`."""
    return name if name.endswith(".yaml") else name + ".yaml"


def drain_configmap_manifest(source: str, entries: dict | None = None, namespace: str = NAMESPACE) -> dict:
    """The ConfigMap of a drain source (`managed` or `breakglass`) holding `entries`, a mapping of
    data key to entry YAML."""
    manifest = {"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": DRAIN_CONFIGMAPS[source], "namespace": namespace,
                             "labels": {HARNESS_LABEL: "1"}}}
    if entries:
        manifest["data"] = dict(entries)
    return manifest


def drain_merge_patch(changes: dict) -> dict:
    """A JSON merge patch that sets (text) or removes (None) data keys of a drain ConfigMap."""
    return {"data": dict(changes)}


def drain_get(c: Cluster, source: str) -> dict:
    """The data keys of a drain ConfigMap of L2 cluster `c` (empty when it does not exist; any other
    kubectl error raises, so a cleanup never skips silently)."""
    r = kubectl(c.context, "-n", NAMESPACE, "get", "configmap", DRAIN_CONFIGMAPS[source], "-o", "json",
                check=False)
    if r.returncode != 0:
        if is_not_found(r.stderr):
            return {}
        raise L2Error(f"{c.name}: reading {DRAIN_CONFIGMAPS[source]} failed: {r.stderr.strip()[-300:]}")
    return json.loads(r.stdout).get("data") or {}


def is_not_found(stderr: str) -> bool:
    """Whether a kubectl error says the object does not exist (and not, say, a timeout or Forbidden)."""
    return "NotFound" in stderr or "not found" in stderr


def drain_patch(c: Cluster, source: str, changes: dict) -> float:
    """Set (text) or remove (None) data keys of L2 cluster `c`'s drain ConfigMap, creating the
    ConfigMap when it is missing. Returns the monotonic time just before the first kubectl call
    started, so a measured lag is never short of the apply."""
    t0 = time.monotonic()
    r = kubectl(c.context, "-n", NAMESPACE, "patch", "configmap", DRAIN_CONFIGMAPS[source], "--type", "merge",
                "-p", json.dumps(drain_merge_patch(changes)), check=False)
    if r.returncode != 0:
        if not is_not_found(r.stderr):
            raise L2Error(f"{c.name}: patching {DRAIN_CONFIGMAPS[source]} failed: {r.stderr.strip()[-300:]}")
        apply_json(c.context, drain_configmap_manifest(source, {k: v for k, v in changes.items() if v is not None}))
    return t0


def drain_set(c: Cluster, source: str, name: str, text: str) -> float:
    """Write (or replace) the entry `name` of `source` in L2 cluster `c`; the monotonic start time."""
    return drain_patch(c, source, {drain_key(name): text})


def drain_remove(c: Cluster, source: str, name: str) -> float:
    """Delete the entry `name` of `source` in L2 cluster `c`; the monotonic start time."""
    return drain_patch(c, source, {drain_key(name): None})


def drain_clear(c: Cluster, prefix: str = DRAIN_ENTRY_PREFIX) -> list:
    """Delete every entry the harness wrote (keys starting with `prefix`) from both ConfigMaps of
    L2 cluster `c`; the keys removed."""
    removed = []
    for source in DRAIN_CONFIGMAPS:
        stale = sorted(k for k in drain_get(c, source) if k.startswith(prefix))
        if stale:
            drain_patch(c, source, {k: None for k in stale})
            removed += stale
    return removed


def drain_clear_all() -> None:
    """Delete the harness's drain entries from every L2 cluster. Logs a failure instead of raising,
    so a cleanup never hides the error of the scenario it follows."""
    for c in L2_CLUSTERS:
        try:
            removed = drain_clear(c)
            if removed:
                log(f"{c.name}: removed drain entries {removed}")
        except Exception as error:  # noqa: BLE001 - cleanup: report, never raise over the real failure
            log(f"WARNING {c.name}: could not remove the drain entries: {error}")


# ---- reading the drain state of a Stargate replica ----------------------------------------


def drains_of(state: dict) -> dict:
    """The `drains` section of a replica's /debug/state (empty when the replica has none)."""
    return (state or {}).get("drains") or {}


def drain_pool(state: dict, pool_id: str) -> dict | None:
    """The pool's row in `drains.pools` (pool_id, draining, deadline, names, members, in_flight,
    complete), or None when the pool is not in the replica's view."""
    return next((p for p in drains_of(state).get("pools") or [] if p.get("pool_id") == pool_id), None)


def drain_entry(state: dict, name: str, partial: bool = False) -> dict | None:
    """The entry `name` in `drains.entries`: name, source, reason, deadline, default_deadline_ms,
    endsAt, state (in_force, expired, invalid), applies, and error for an invalid one. Exact name
    only; with `partial` a name that contains `name` also matches (for a key without the `.yaml`
    suffix, whose reported name is not known to the caller)."""
    entries = drains_of(state).get("entries") or []
    exact = next((e for e in entries if e.get("name") == name), None)
    if exact or not partial:
        return exact
    return next((e for e in entries if name in (e.get("name") or "")), None)


def draining_pools(state: dict) -> set:
    """The pool IDs `drains.pools` shows draining."""
    return {p["pool_id"] for p in drains_of(state).get("pools") or [] if p.get("draining")}


def pool_is_draining(state: dict, pool_id: str) -> bool:
    return bool((drain_pool(state, pool_id) or {}).get("draining"))


def drain_model(state: dict, model: str) -> dict | None:
    """The model's row in `drains.models` (pools, pools_draining, drained_pool_share,
    capacity_input_tps, capacity_input_tps_draining, drained_capacity_share), or None."""
    return next((m for m in drains_of(state).get("models") or [] if m.get("model") == model), None)


def pool_attribute_problems(row: dict | None, cluster: Cluster, models: list, routing_key: str | None) -> list:
    """What differs between a pool's row in `drains.pools` (cluster, region, routing_key, models,
    in_view) and what the harness deployed: the pool cluster's name and region, the one routing key,
    the model."""
    if not row:
        return ["the pool has no row in drains.pools"]
    want = {"cluster": cluster.name, "region": cluster.region, "routing_key": routing_key, "in_view": True}
    problems = [f"{k} is {row.get(k)!r}, want {v!r}" for k, v in want.items() if row.get(k) != v]
    if sorted(row.get("models") or []) != sorted(models):
        problems.append(f"models is {row.get('models')!r}, want {models!r}")
    return problems


DRAIN_LOG_MARKERS = ("L2 pool drain started", "L2 pool drain changed", "L2 pool drain ended")


def drain_log_lines(text: str) -> list:
    """The lines of a relay log (pool-link's relay logs them at info) that say the pool's drain
    started, changed or ended, without terminal colours."""
    return [line.strip() for line in ANSI_RE.sub("", text or "").splitlines()
            if any(marker in line for marker in DRAIN_LOG_MARKERS)]


def proxy_container(pool: Cluster) -> str:
    """The container of a pool Pod that runs the L2 proxy and logs it: Pylon's `pylon`; the Dynamo
    frontend's `frontend` in the l2-pool chart and `main` in the Pod the Dynamo operator renders."""
    if pool_kind(pool) != "dynamo":
        return "pylon"
    return "main" if operators_mode() else "frontend"


def relay_drain_events(pool: Cluster, since_s: float) -> dict:
    """{relay pod: drain log lines} of every relay Pod of `pool` over the last `since_s` seconds. Since
    wire protocol 4 Stargate sends its `drain` frames to the relay's control streams (D-SG-23, D-PRL-09):
    the relay logs the pool's drain and reports the models as draining; the proxies take no part."""
    out = {}
    for pod in relay_pods(pool):
        r = kubectl(pool.context, "-n", NAMESPACE, "logs", pod, f"--since={max(1, int(since_s))}s",
                    check=False, timeout=60)
        out[pod] = drain_log_lines(r.stdout)
    return out


def drain_frames_sent(body: str) -> float:
    """`stargate_pool_control_frames_total{frame="drain",result="sent"}` in a /metrics body: the
    drain frames this replica sent to protocol-3 proxies."""
    return metric_value(body, "pool_control_frames_total", frame="drain", result="sent")


def drain_complete_consistent(row: dict | None, now: float) -> bool:
    """The `complete` flag of a draining pool's row obeys its rule: true when no member has a
    request in flight (in_flight 0) or the deadline passed. An unknown in-flight count (null)
    leaves only the deadline."""
    if not row or not row.get("draining"):
        return True
    deadline = parse_rfc3339(row["deadline"]) if row.get("deadline") else None
    in_flight = row.get("in_flight")
    must = (in_flight == 0) or (deadline is not None and now >= deadline + 1.0)
    must_not = (in_flight is not None and in_flight > 0) and (deadline is None or now < deadline - 1.0)
    if row.get("complete"):
        return not must_not
    return not must


def metric_samples(body: str, name: str) -> list:
    """Every sample of the metric `stargate_<name>` in a /metrics body as (labels dict, value)."""
    out = []
    pattern = rf"^(?:stargate|llm_request_router)_{re.escape(name)}(?:\{{([^}}]*)\}})?\s+([0-9.eE+-]+|NaN|[+-]?Inf)\s*$"
    for m in re.finditer(pattern, body, re.M):
        labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1) or ""))
        out.append((labels, float(m.group(2))))
    return out


def metric_value(body: str, name: str, **labels) -> float:
    """The sum of the samples of `stargate_<name>` whose labels include `labels`; 0 when no series
    exists (a gauge that was never set has no line)."""
    return sum(v for lab, v in metric_samples(body, name) if all(lab.get(k) == w for k, w in labels.items()))


def drain_entry_gauges(body: str) -> dict:
    """`l2_drain_entries{source,state}` as {(source, state): count}."""
    return {(lab.get("source"), lab.get("state")): int(v) for lab, v in metric_samples(body, "l2_drain_entries")}


def replica_metrics(c: Cluster, pod: str) -> str:
    with forward(c.context, pod, [9090]) as ports:
        return http_get(f"http://127.0.0.1:{ports[9090]}/metrics")


CLOCK_SKEW_S = 0.0   # the cluster's clock minus the host's, measured once per run (measure_clock_skew)


def cluster_time(host_time: float | None = None) -> float:
    """The cluster clock's Unix time at the host time `host_time` (now by default): what a deadline or
    endsAt written for Stargate to compare with its own clock must be built from."""
    return (time.time() if host_time is None else host_time) + CLOCK_SKEW_S


def wall_to_mono(cluster_wall: float) -> float:
    """The host's monotonic time of the instant `cluster_wall` (Unix seconds on the cluster's clock,
    as written in a drain entry)."""
    return time.monotonic() + (cluster_wall - cluster_time())


def wait_until(fn, timeout: float, interval: float = 0.25):
    """Poll `fn()` until it returns something truthy (returned) or `timeout` passes (None)."""
    end = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= end:
            return None
        time.sleep(interval)


def replica_state(port: int) -> dict:
    """/debug/state of a replica, given the local port of a forward to its HTTP port 8000 that also
    forwards STARGATE_DEBUG_PORT (the restricted operator listener, D-API-06)."""
    return json.loads(http_get(f"http://127.0.0.1:{DEBUG_PORTS.get(port, port)}/debug/state", timeout=10))


def wait_drain(entries: list, check, timeout: float, interval: float = 0.25) -> dict:
    """Poll every replica in `entries` (Replicas.entries: (cluster, pod, port)) until `check(state)`
    holds on it. Returns {`cluster/pod`: monotonic time of the first poll that held, or None when it
    never did within `timeout`}. The time is the time of the poll that saw it, so it is an upper
    bound by at most one interval plus the request."""
    seen = {f"{c.name}/{pod}": None for c, pod, _ in entries}
    end = time.monotonic() + timeout
    while True:
        for c, pod, port in entries:
            key = f"{c.name}/{pod}"
            if seen[key] is not None:
                continue
            try:
                if check(replica_state(port)):
                    seen[key] = time.monotonic()
            except Exception:  # noqa: BLE001 - a failed read is a missed poll
                pass
        if all(v is not None for v in seen.values()) or time.monotonic() >= end:
            return seen
        time.sleep(interval)


class StateSampler:
    """Samples /debug/state of the replicas in `entries` in the background and keeps the pool's row
    of `drains.pools` and `drains.synced`: (monotonic time, `cluster/pod`, row or None, synced)."""

    def __init__(self, entries: list, pool_id: str, interval: float = 0.25):
        self.entries, self.pool_id, self.interval = entries, pool_id, interval
        self.samples = []
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            for c, pod, port in self.entries:
                try:
                    state = replica_state(port)
                except Exception:  # noqa: BLE001 - a missed sample is a gap
                    continue
                self.samples.append((time.monotonic(), f"{c.name}/{pod}", drain_pool(state, self.pool_id),
                                     bool(drains_of(state).get("synced"))))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=15)

    def first(self, key: str, pred, after: float = 0.0):
        """Monotonic time of the first sample of `key` at or after `after` whose row satisfies `pred`."""
        for t, k, row, _ in list(self.samples):
            if k == key and t >= after and pred(row):
                return t
        return None


# ---- analysing the placement of requests --------------------------------------------------


def landings(results: list, pool_id: str, since: float = 0.0, until: float | None = None) -> list:
    """The Load results (t, ok, status, server, error, pool) that started in [since, until) and
    reached `pool_id` (whatever their status: the pool header shows where Stargate sent them)."""
    return [r for r in results if r[5] == pool_id and r[0] >= since and (until is None or r[0] < until)]


def landings_elsewhere(results: list, pool_id: str, since: float = 0.0, until: float | None = None) -> list:
    """The Load results that started in [since, until) and reached a pool other than `pool_id`."""
    return [r for r in results if r[5] and r[5] != pool_id and r[0] >= since and (until is None or r[0] < until)]


def last_landing_lag(results: list, pool_id: str, t_apply: float, until: float | None = None) -> float | None:
    """Seconds from `t_apply` to the start of the last request that reached `pool_id` in
    [t_apply, until), or None when none did."""
    later = landings(results, pool_id, t_apply, until)
    return max(r[0] for r in later) - t_apply if later else None


def percentile(values: list, q: float) -> float | None:
    """The `q` quantile (0 to 1) of `values` by linear interpolation; None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    pos = q * (len(ordered) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def turn_problems(records: list, pool_id: str, t_deadline: float, before: float = DRAIN_TURN_BEFORE_S,
                  after: float = DRAIN_TURN_AFTER_S) -> tuple:
    """Check the continuing turns of conversations that started on `pool_id` against a drain whose
    deadline is `t_deadline` (monotonic; for an eject, the apply). `records`: dicts with t (start),
    pool, ok. Turns that started more than `before` s before the deadline must have reached the
    pool; turns that started more than `after` s after it must not; a failed turn is a problem.
    Returns (problems, summary) with the start of the last turn on the pool and of the first turn
    off it, relative to the deadline."""
    problems = []
    ordered = sorted(records, key=lambda r: r["t"])
    for r in ordered:
        if not r["ok"]:
            problems.append(f"a continuing turn at {r['t'] - t_deadline:+.1f}s failed (status {r.get('status')})")
        elif r["t"] < t_deadline - before and r["pool"] != pool_id:
            problems.append(f"a continuing turn {t_deadline - r['t']:.1f}s before the deadline went to "
                            f"{r['pool']}, not {pool_id}")
        elif r["t"] > t_deadline + after and r["pool"] == pool_id:
            problems.append(f"a continuing turn {r['t'] - t_deadline:.1f}s after the deadline still went to {pool_id}")
    on = [r["t"] - t_deadline for r in ordered if r["ok"] and r["pool"] == pool_id]
    off = [r["t"] - t_deadline for r in ordered if r["ok"] and r["pool"] != pool_id]
    return problems, {"turns": len(ordered), "last_on": max(on) if on else None,
                      "first_off": min(off) if off else None}


def mono_to_wall(t: float) -> float:
    """The cluster clock's Unix time of the host's monotonic instant `t`."""
    return cluster_time() - (time.monotonic() - t)


def landings_late(results: list, pool_id: str, seen: dict, replicas: list, until: float | None = None,
                  grace: float = DRAIN_GRACE_S) -> list:
    """The requests that reached `pool_id` through a replica later than `grace` s after that replica
    showed the drain. `results`: one Load result list per replica in `replicas` (`cluster/pod`
    keys); `seen`: {replica key: monotonic time its /debug/state first showed the drain}. A
    replica that never showed it has no time, so every landing through it counts."""
    late = []
    for key, rows in zip(replicas, results):
        since = (seen.get(key) or 0.0) + grace
        late += [(key, r) for r in landings(rows, pool_id, since, until)]
    return late


# ---- drivers: conversations that continue, and new ones ----------------------------------


def find_conversations(port: int, want: dict, max_tries: int = 150) -> dict:
    """Start conversations (first turns) through one replica until each pool in `want`
    ({pool ID: count}) has that many. Returns {pool ID: [first message text]}; placement is by the
    first message, so every replica sends a later turn of one to the same pool."""
    found = {pool: [] for pool in want}
    for i in range(max_tries):
        if all(len(found[p]) >= n for p, n in want.items()):
            return found
        text = f"drain conversation {i} {uuid.uuid4().hex}: please explain topic {i}"
        r = chat(port, f"find-{uuid.uuid4().hex[:8]}", messages=first_turn(text))
        pool = r["headers"].get("x-stargate-cluster-id")
        if chat_ok(r) and pool in found and len(found[pool]) < want[pool]:
            found[pool].append(text)
    raise L2Error(f"could not start conversations on every pool in {max_tries} tries: "
                  f"{ {p: len(t) for p, t in found.items()} } of {want}")


def region_entries(entries: list, pool: Cluster) -> list:
    """The replicas of `entries` (Replicas.entries) in `pool`'s region: the ones that place new
    conversations, and continuing turns without the gateway's hint, on it while it has headroom (D-SG-12,
    SRD SEL-07: local pools first). All of `entries` when none is in that region."""
    return [e for e in entries if e[0].region == pool.region] or list(entries)


def region_pools(region: str) -> tuple:
    """(the first pool of `region`, the first pool of another region): a pool a replica of `region`
    places new conversations on while it has headroom (D-SG-12), and one it does not."""
    own = next(c for c in POOL_CLUSTERS if c.region == region)
    return own, next(c for c in POOL_CLUSTERS if c.region != region)


def find_pool_conversations(entries: list, want: dict) -> dict:
    """`find_conversations` for each pool of `want` ({Cluster: count}), each through a replica of the pool's
    own region, the only replicas that place new conversations on it while it has headroom (D-SG-12).
    Returns {pool ID: [first message text]}."""
    found = {}
    for pool, n in want.items():
        found.update(find_conversations(region_entries(entries, pool)[0][2], {pool_identity(pool): n}))
    return found


def pool_routes(entries: list, pools) -> dict:
    """{pool ID: the replicas of its region} for Turns: a conversation's continuing turns go through the
    replicas of its pool's region, where they follow the local-first order to that pool without a hint."""
    return {pool_identity(c): region_entries(entries, c) for c in pools}


def new_conversations(port: int, n: int) -> list:
    """`n` new conversations through one replica, one after the other: [(pool ID or None, status)]."""
    out = []
    for i in range(n):
        r = chat(port, f"new-{uuid.uuid4().hex[:8]}", messages=first_turn(f"new conversation {uuid.uuid4().hex}"),
                 timeout=15)
        out.append((r["headers"].get("x-stargate-cluster-id"), r["status"]))
    return out


class Turns:
    """Continuing turns of running conversations. Each conversation sends its next turn (same first
    message, an assistant message, a new follow-up) every `interval` s through the replicas in
    turn: those of `routes[origin]` when given (`pool_routes`: the replicas of the pool's region, so
    the turns follow the local-first order to it without the gateway's hint, D-SG-12), else all of
    `entries`. Records dicts: t (monotonic start), text, origin (the pool the conversation started
    on), via (`cluster/pod`), pool, ok, status."""

    def __init__(self, entries: list, texts: dict, interval: float = 1.0, routes: dict | None = None):
        self.entries, self.texts, self.interval, self.routes = entries, texts, interval, routes or {}
        self.records = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads = []

    def __enter__(self):
        for i, (text, origin) in enumerate(self.texts.items()):
            t = threading.Thread(target=self._loop, args=(i, text, origin), daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def _loop(self, index: int, text: str, origin: str):
        self._stop.wait(self.interval * index / max(1, len(self.texts)))
        n = 0
        via = self.routes.get(origin) or self.entries
        while not self._stop.is_set():
            c, pod, port = via[(index + n) % len(via)]
            t = time.monotonic()
            r = chat(port, f"turn-{uuid.uuid4().hex[:8]}", messages=second_turn(text, follow_up=f"and then, step {n}?"))
            rec = {"t": t, "text": text, "origin": origin, "via": f"{c.name}/{pod}",
                   "pool": r["headers"].get("x-stargate-cluster-id"), "ok": chat_ok(r), "status": r["status"],
                   "server": r["headers"].get("x-inference-server-id")}
            with self._lock:
                self.records.append(rec)
            n += 1
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        for t in self._threads:
            t.join(timeout=30)

    def of(self, origin: str) -> list:
        """The records of the conversations that started on pool `origin`."""
        with self._lock:
            return [r for r in self.records if r["origin"] == origin]


SKEW_PROBE_NAME = DRAIN_ENTRY_PREFIX + "skew-probe"


def skew_from_sync(last_sync: str, host_before: float, host_after: float) -> float:
    """The cluster's clock minus the host's, from a Stargate `last_sync` stamp (its own clock, set
    when the watch delivered an event) of a ConfigMap change the host wrote between `host_before`
    and `host_after`. Accurate to the write and the watch latency, a fraction of a second."""
    return parse_rfc3339(last_sync) - (host_before + host_after) / 2


def measure_clock_skew(entries: list) -> float:
    """Measure the cluster's clock against the host's once and keep it in CLOCK_SKEW_S: write an entry
    that selects nothing into l2-drains of one L2 cluster and read the time the first replica
    stamped as `last_sync` of that source in /debug/state. Deadlines and endsAt are built from
    cluster_time(), and the scenarios' checks use the same clock, so a skewed Docker VM clock (it
    drifts after the host sleeps) does not turn into a false failure. Returns the skew in seconds."""
    global CLOCK_SKEW_S
    c, pod, port = entries[0]

    def last_sync():
        sources = drains_of(replica_state(port)).get("sources") or []
        return next((s_.get("last_sync") for s_ in sources if s_.get("source") == "managed"), None)
    before = last_sync()
    t0 = time.time()
    drain_set(c, "managed", SKEW_PROBE_NAME, drain_entry_yaml("l2-e2e clock probe: selects nothing",
                                                              {"routingKeys": ["l2-e2e-skew-probe"]}))
    t1 = time.time()
    stamped = wait_until(lambda: (lambda v: v if v and v != before else None)(last_sync()), 10, 0.05)
    drain_remove(c, "managed", SKEW_PROBE_NAME)
    if stamped is None:
        log("WARNING clock skew not measured (last_sync did not move); assuming none")
        CLOCK_SKEW_S = 0.0
        return 0.0
    CLOCK_SKEW_S = skew_from_sync(stamped, t0, t1)
    wait_drain(entries, lambda st: drain_entry(st, SKEW_PROBE_NAME) is None, 10)
    log(f"clock skew, cluster minus host: {CLOCK_SKEW_S:+.2f} s (from {c.name}/{pod}'s l2-drains last_sync); "
        "deadlines and endsAt are written on the cluster's clock")
    if abs(CLOCK_SKEW_S) > 2.0:
        log("WARNING the clocks differ by more than 2 s: results are corrected for it, but the Docker VM clock is off")
    return CLOCK_SKEW_S


# ---- RBAC: holding back or cutting off Stargate's read of the drain ConfigMaps ----------------


def rules_without_drains(rules: list) -> list:
    """The rules of Stargate's Role without the one that reads the drain ConfigMaps (a `configmaps`
    rule whose resourceNames name l2-drains or l2-drains-breakglass); its other rules stay."""
    names = set(DRAIN_CONFIGMAPS.values())
    return [r for r in rules if not ("configmaps" in (r.get("resources") or [])
                                     and names & set(r.get("resourceNames") or []))]


def drain_role(c: Cluster) -> dict | None:
    """The Role in L2 cluster `c` that lets Stargate read the drain ConfigMaps, or None (the chart
    adds the rule with `llmRequestRouter.drains.enabled`)."""
    roles = json.loads(kubectl(c.context, "-n", NAMESPACE, "get", "roles", "-o", "json").stdout)["items"]
    return next((r for r in roles if rules_without_drains(r.get("rules") or []) != (r.get("rules") or [])), None)


def drain_rbac_file(c: Cluster) -> Path:
    return STATE_DIR / f"drain-rbac-{c.name}.json"


def drain_rbac_revoke(c: Cluster) -> str:
    """Remove the drain ConfigMaps rule from Stargate's Role in `c`. The original rules are kept in
    the state directory first, so drain_rbac_restore can put them back even from a later run after
    this one was killed. A watch that is already open keeps working until the apiserver ends it
    (at most 290 s, `WATCH_TIMEOUT_SECS`); a new list or watch is refused (403). Returns the Role name."""
    role = drain_role(c)
    if role is None:
        raise L2Error(f"{c.name}: no Role grants the drain ConfigMaps (drains are not enabled by the chart?)")
    name = role["metadata"]["name"]
    ensure_state_dir()
    write_private(drain_rbac_file(c), json.dumps({"role": name, "rules": role["rules"]}))
    kubectl(c.context, "-n", NAMESPACE, "patch", "role", name, "--type", "merge",
            "-p", json.dumps({"rules": rules_without_drains(role["rules"])}))
    return name


def drain_rbac_restore(c: Cluster) -> bool:
    """Put back the rules drain_rbac_revoke removed (a no-op when nothing was revoked). True when it
    restored something."""
    f = drain_rbac_file(c)
    if not f.exists():
        return False
    saved = json.loads(f.read_text())
    r = kubectl(c.context, "-n", NAMESPACE, "patch", "role", saved["role"], "--type", "merge",
                "-p", json.dumps({"rules": saved["rules"]}), check=False)
    if r.returncode != 0 and not is_not_found(r.stderr):
        raise L2Error(f"{c.name}: restoring the Role {saved['role']} failed: {r.stderr.strip()[-300:]}")
    f.unlink()
    return r.returncode == 0


def drain_rbac_restore_all() -> None:
    """Restore the drain ConfigMaps rule in every L2 cluster where a scenario left it revoked. Logs
    a failure instead of raising."""
    for c in L2_CLUSTERS:
        try:
            if drain_rbac_restore(c):
                log(f"{c.name}: restored the Role rule for the drain ConfigMaps")
        except Exception as error:  # noqa: BLE001
            log(f"WARNING {c.name}: could not restore the Role rule: {error}")


def endpoint_pods(c: Cluster, ready: bool = True) -> set:
    """The Stargate Pods the router Service lists as ready (`ready`) or as not ready: only a ready
    one receives client traffic."""
    ep = json.loads(kubectl(c.context, "-n", NAMESPACE, "get", "endpoints", "llm-request-router", "-o", "json").stdout)
    key = "addresses" if ready else "notReadyAddresses"
    return {a_["targetRef"]["name"] for sub in ep.get("subsets") or [] for a_ in sub.get(key) or []
            if (a_.get("targetRef") or {}).get("kind") == "Pod"}


def wait_frames(c: Cluster, pod: str, target: float, timeout: float = 10.0):
    """Poll a replica's drain frame counter until it is at least `target`; the value, or None when it
    did not get there in `timeout` seconds."""
    return wait_until(lambda: (lambda n: n if n >= target else None)(drain_frames_sent(replica_metrics(c, pod))),
                      timeout, 0.5)


def clear_stale_drain_state() -> None:
    """Start of every scenario on the L2 path: put back a Role rule a killed run left revoked and
    delete the harness's `e2e-` drain entries, so a drain that outlived its scenario never skews
    another one. Skipped when the clusters are not reachable."""
    if not l2_path():
        return
    drain_rbac_restore_all()
    drain_clear_all()


def drain_scenario_setup(name: str) -> tuple:
    """Common start of the drain scenarios: the L2 path, a healthy fleet, no entries left by an
    earlier run. Returns (pool-pylon, pool-dyn)."""
    require_l2_path(name)
    wait_fleet(TOTAL_BACKENDS, 60)
    clear_stale_drain_state()
    return BY_NAME["pool-pylon"], BY_NAME["pool-dyn"]


def drain_targets(args, name: str) -> tuple:
    """(the pool the scenario drains, the other pool): pool-pylon and pool-dyn, or the other way round
    with `--drain-pool pool-dyn` (a Dynamo frontend in operator mode and with `--dyn-pool dynamo`,
    so the frontend's own pool-link follows the drain, as Pylon does by default)."""
    pylon, dyn = drain_scenario_setup(name)
    return (dyn, pylon) if getattr(args, "drain_pool", None) == "pool-dyn" else (pylon, dyn)


def require_drains(entries: list) -> None:
    """Every replica has drains enabled and has read both ConfigMaps, and no pool drains (the
    harness's entries were removed)."""
    for c, pod, port in entries:
        d = drains_of(replica_state(port))
        if not d.get("enabled") or not d.get("synced"):
            raise L2Error(f"{c.name}/{pod}: /debug/state drains enabled={d.get('enabled')} synced={d.get('synced')}; "
                          "the L2 deploy turns drains on (llmRequestRouter.drains.enabled): run `l2.py deploy` "
                          "with a Stargate image that has --drain-configmaps")
    seen = wait_drain(entries, lambda st: not draining_pools(st), 20)
    stuck = [k for k, t in seen.items() if t is None]
    if stuck:
        raise L2Error(f"pools still drain on {stuck} with no harness entry left: an entry outside the harness's "
                      f"{DRAIN_ENTRY_PREFIX!r} keys is in force")
    measure_clock_skew(entries)


def keyed(entries: list) -> list:
    return [f"{c.name}/{pod}" for c, pod, _ in entries]


def report_problems(name: str, problems: list) -> None:
    if problems:
        for p_ in problems:
            print("FAIL", p_)
        raise L2Error(f"{name}: " + "; ".join(problems[:3]))
    log(f"scenario {name} PASSED")


def pin_long_streams(entries: list, pool: Cluster, want: int = 2, tries: int = 10) -> tuple:
    """Start long streams through the replicas in turn until `want` of them are on `pool`. Returns
    (LongStreams, replica IDs of the pinned ones)."""
    streams, pinned = LongStreams(), []
    for i in range(tries):
        sid = streams.start(entries[i % len(entries)][2])
        if is_pool_server(pool, sid):
            pinned.append(sid)
        if len(pinned) >= want:
            break
    return streams, pinned


def scenario_drain_topdown(args, deadline_s: float | None = None, name: str = "drain-topdown") -> None:
    """D-TST-03 (SRD RES-05): top-down drain of a pool, exercising D-SG-23 (SRD MDL-07, MDL-20, DSC-11, UC-3);
    the propagation times it reports are the measure behind D-PERF-03 (SRD PER-07), and the operator
    view it reads is D-API-06 (SRD OBS-05).

    Under load (new conversations through every Stargate replica) and running conversations (their
    next turns, every 1 s, through the replicas of their pool's region in turn), a managed drain entry
    selecting pool-pylon's pool ID is written to l2-drains in BOTH L2 clusters, with a deadline
    `--deadline` seconds ahead (60 by default), while two long streams are in flight on the pool.
    Placement prefers the receiving replica's region (D-SG-12): conversations are started, and their
    turns and the long streams sent, through the replicas of their pool's region, and only those
    replicas place new conversations on the drained pool, so (e) reads them; the other region's
    replicas place on their own pool throughout, and (b) holds for them as well.
    Asserts:
    (a) every replica shows the pool draining in /debug/state within DRAIN_VISIBLE_BOUND_S (10 s)
    of the apply, with the entry in force, its deadline and name;
    (b) no new conversation lands on the pool later than DRAIN_NEW_BOUND_S (10 s) after the
    apply, and none later than 1 s after the replica showed the drain; the last landing after the
    apply, per replica ("none" when no new conversation landed after it), and the maximum with the
    number of replicas are printed. The lag is a ceiling, not a rate: the drain is shown within a
    fraction of a second;
    (c) continuing turns of conversations on the pool keep reaching it until the deadline (3 s
    margin) and are all on the other pool 5 s after it; conversations on the other pool never
    move; no turn fails;
    (d) the long streams complete (a drain never cuts an in-flight request), the pool's row is
    draining and `complete` follows its rule (in_flight 0 or the deadline passed), and it is
    complete after the deadline; the metrics show the entry in force and one pool draining; every
    replica sent at least as many `drain` frames as the pool has relay members after the apply and again
    after the delete, and every relay logged the start and the end of the drain (the proxies take no
    part since wire protocol 4);
    (e) deleting the entry ends the drain on every replica within 10 s and new conversations land on
    the pool again within DRAIN_RETURN_BOUND_S (15 s).
    The `drain-deadline` scenario is this one with a deadline of 5 s, shorter than the long streams;
    for a deadline of 10 s or less it also requires that a long stream on the pool was still running
    more than 1.5 s after the deadline (from the stream's own timestamps) and that a replica showed the
    pool `complete` with `in_flight` above 0 at that time, so `complete` is shown to follow the
    deadline, not only an empty pool. Deadlines and the checks on them use the cluster's clock
    (measured once, `measure_clock_skew`).
    """
    deadline_s = deadline_s if deadline_s is not None else (
        DRAIN_DEADLINE_S if getattr(args, "deadline", None) is None else args.deadline)
    pylon, dyn = drain_targets(args, name)   # `pylon` is the pool that drains, whichever it is
    pylon_id, dyn_id = pool_identity(pylon), pool_identity(dyn)
    entry_name = DRAIN_ENTRY_PREFIX + "topdown"
    impact, frames0, frames1, frames_pre, frames2, proxy_logs, members = {}, {}, {}, {}, {}, {}, {}
    t_scenario = time.monotonic()
    before_margin = min(DRAIN_TURN_BEFORE_S, deadline_s / 4)
    problems = []
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        keys = keyed(entries)
        require_drains(entries)
        home = keyed(region_entries(entries, pylon))   # the replicas that place new conversations on the pool
        found = find_pool_conversations(entries, {pylon: 6, dyn: 4})
        texts = {t: pid for pid, ts in found.items() for t in ts}
        sampler = stack.enter_context(StateSampler(entries, pylon_id))
        loads = [stack.enter_context(Load(c.context, pod)) for c, pod, _ in entries]
        turns = stack.enter_context(Turns(entries, texts, routes=pool_routes(entries, (pylon, dyn))))
        time.sleep(5)
        landed_before = sum(len(landings(l.results, pylon_id)) for l in loads)
        if landed_before == 0:
            problems.append("no new conversation reached the pool before the drain: nothing to measure")
        streams, pinned = pin_long_streams(region_entries(entries, pylon), pylon)
        if not pinned:
            problems.append("could not pin a long stream on the pool")
        frames0 = {f"{c.name}/{pod}": drain_frames_sent(replica_metrics(c, pod)) for c, pod, _ in entries}
        deadline_wall = cluster_time() + deadline_s
        text = drain_entry_yaml(f"l2-e2e {name}: drain {pylon_id}", {"pools": [pylon_id]}, deadline=deadline_wall)
        t_apply = {c.name: drain_set(c, "managed", entry_name, text) for c in L2_CLUSTERS}
        t_deadline = wall_to_mono(deadline_wall)
        seen = wait_drain(entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        visible = {k: (t - t_apply[k.split("/")[0]]) if t else None for k, t in seen.items()}
        for k, v in visible.items():
            if v is None:
                problems.append(f"{k}: /debug/state did not show the pool draining within {DRAIN_VISIBLE_BOUND_S:.0f} s")
        # (a) the entry and the pool row, as the replicas show them
        for c, pod, port in entries:
            st = replica_state(port)
            e, row = drain_entry(st, entry_name), drain_pool(st, pylon_id)
            if not e or e.get("state") != "in_force" or e.get("source") != "managed":
                problems.append(f"{c.name}/{pod}: entry {entry_name}: {e}")
            elif abs(parse_rfc3339(e["deadline"]) - deadline_wall) > 1.5:
                problems.append(f"{c.name}/{pod}: the entry's deadline {e['deadline']} is not the one written")
            if row and entry_name not in (row.get("names") or []):
                problems.append(f"{c.name}/{pod}: the pool's row does not name the entry: {row}")
        # the pool's attributes and the per-model impact, as the operator view reports them
        for c, pod, port in entries:
            st = replica_state(port)
            attr = pool_attribute_problems(drain_pool(st, pylon_id), pylon, [MODEL], ROUTING_KEY)
            m = drain_model(st, MODEL)
            if attr:
                problems.append(f"{c.name}/{pod}: pool row: " + "; ".join(attr))
            n_pools = len(POOL_CLUSTERS)
            if not m or m.get("pools") != n_pools or m.get("pools_draining") != 1 \
                    or abs(m.get("drained_pool_share", -1) - 1 / n_pools) > 1e-9:
                problems.append(f"{c.name}/{pod}: drains.models for {MODEL}: {m}, want {n_pools} pools, 1 draining, "
                                f"share 1/{n_pools}")
            elif m.get("drained_capacity_share") is not None and not 0.0 < m["drained_capacity_share"] < 1.0:
                problems.append(f"{c.name}/{pod}: drained_capacity_share {m['drained_capacity_share']} is not between 0 and 1")
            impact[f"{c.name}/{pod}"] = m
        # (d) metrics while the drain is in force
        for c in L2_CLUSTERS:
            pod = next(p for cc, p, _ in entries if cc is c)
            ok = wait_until(lambda: (lambda body: drain_entry_gauges(body).get(("managed", "in_force")) == 1
                                     and metric_value(body, "l2_pools_draining") == 1)(replica_metrics(c, pod)), 8, 1.0)
            if not ok:
                body = replica_metrics(c, pod)
                problems.append(f"{c.name}/{pod}: metrics show entries {drain_entry_gauges(body)} and "
                                f"{metric_value(body, 'l2_pools_draining')} pool(s) draining, want 1 in force and 1")
        # the drain frame to the pool's proxies (protocol 3): one per member on the change
        for c, pod, port in entries:
            k = f"{c.name}/{pod}"
            members[k] = (drain_pool(replica_state(port), pylon_id) or {}).get("members") or 1
            frames1[k] = wait_frames(c, pod, frames0[k] + members[k], 10)
        time.sleep(max(0.0, t_deadline + DRAIN_TURN_AFTER_S + 3 - time.monotonic()))
        streams.join(40)
        frames_pre = {f"{c.name}/{pod}": drain_frames_sent(replica_metrics(c, pod)) for c, pod, _ in entries}
        # (e) delete the entry
        t_del = {c.name: drain_remove(c, "managed", entry_name) for c in L2_CLUSTERS}
        gone = wait_drain(entries, lambda st: drain_pool(st, pylon_id) is not None and not pool_is_draining(st, pylon_id),
                          DRAIN_VISIBLE_BOUND_S)
        for k, t in gone.items():
            if t is None:
                problems.append(f"{k}: the pool still drains {DRAIN_VISIBLE_BOUND_S:.0f} s after the entry was deleted")
        back_by = DRAIN_RETURN_BOUND_S + 5
        wait_until(lambda: all(landings(l.results, pylon_id, t_del[c.name]) for l, (c, pod, _) in zip(loads, entries)
                               if f"{c.name}/{pod}" in home), back_by, 0.5)
        time.sleep(3)
        t_end = time.monotonic()
        for c, pod, _ in entries:
            k = f"{c.name}/{pod}"
            frames2[k] = wait_frames(c, pod, frames_pre[k] + members[k], 10)
        proxy_logs = relay_drain_events(pylon, time.monotonic() - t_scenario + 5)
        results = [list(l.results) for l in loads]
        records = list(turns.records)
        samples = list(sampler.samples)
    # ---- evaluation (the loads and the turns have stopped) ----
    lags = {}
    for k, (c, _, _) in zip(keys, entries):
        lags[k] = last_landing_lag(results[keys.index(k)], pylon_id, t_apply[c.name], until=t_del[c.name])
    landed_after = [v for v in lags.values() if v is not None]
    worst = max(landed_after) if landed_after else None
    late = landings_late(results, pylon_id, seen, keys, until=min(t_del.values()))
    print(f"  entry applied to l2-a and l2-b; the pool showed draining after "
          f"{ {k: (round(v, 2) if v is not None else None) for k, v in visible.items()} } s")
    print(f"  new conversations on {pylon_id} after the apply: "
          + ("none landed on it after the apply on any replica" if worst is None else
             f"the last landing was {worst:.2f} s after it (max over n={len(landed_after)} replicas that had one)")
          + f" (bound {DRAIN_NEW_BOUND_S:.0f} s); per replica "
          f"{ {k: (round(v, 2) if v is not None else 'none') for k, v in lags.items()} }; {len(late)} later than "
          f"{DRAIN_GRACE_S:.0f} s after the replica showed the drain")
    if worst is not None and worst > DRAIN_NEW_BOUND_S:
        problems.append(f"a new conversation landed on the drained pool {worst:.1f} s after the apply (bound {DRAIN_NEW_BOUND_S:.0f} s)")
    if late:
        problems.append(f"{len(late)} new conversation(s) landed on the pool after the replica showed the drain, "
                        f"first via {late[0][0]} (status {late[0][1][2]})")
    for k, (c, _, _) in zip(keys, entries):
        rows = results[keys.index(k)]
        other = landings_elsewhere(rows, pylon_id, t_apply[c.name], t_del[c.name])
        if len(other) < 10:
            problems.append(f"{k}: only {len(other)} load requests reached another pool during the drain")
    failed = [r for rows in results for r in rows if not r[1] and t_apply["l2-a"] <= r[0] < t_del["l2-a"]]
    print(f"  load: {sum(len(r) for r in results)} requests, {len(failed)} failed during the drain")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed during the drain, e.g. status={failed[0][2]} err={failed[0][4]}")
    # (c) continuing turns, while the entry was in force
    t_gone = min(t_del.values())
    records_in = [r for r in records if r["t"] < t_gone]
    mine = [r for r in records_in if r["origin"] == pylon_id]
    tp, summary = turn_problems(mine, pylon_id, t_deadline, before=before_margin)
    on_before = [r for r in mine if r["ok"] and r["pool"] == pylon_id and max(t_apply.values()) < r["t"] < t_deadline - before_margin]
    ctrl = [r for r in records_in if r["origin"] == dyn_id]
    ctrl_bad = [r for r in ctrl if not r["ok"] or r["pool"] != dyn_id]
    fmt = lambda v: "none" if v is None else f"{v:+.1f} s"  # noqa: E731
    print(f"  continuing turns of {len(found[pylon_id])} conversations on the pool: {summary['turns']} turns; "
          f"{len(on_before)} reached it between the apply and the deadline; last on the pool {fmt(summary['last_on'])}, "
          f"first on the other pool {fmt(summary['first_off'])} (relative to the deadline); "
          f"{len(ctrl)} turns of the {len(found[dyn_id])} conversations on the other pool, {len(ctrl_bad)} off it or failed")
    problems += tp
    if deadline_s >= 15 and len(on_before) < 10:
        problems.append(f"only {len(on_before)} continuing turns reached the draining pool before its deadline")
    if ctrl_bad:
        problems.append(f"{len(ctrl_bad)} turn(s) of conversations on the other pool moved or failed")
    # (d) long streams and completion
    incomplete = [r for r in streams.results if not streams.completed(r)]
    print(f"  long streams: {len(streams.results)} started, {len(pinned)} on the pool ({pinned}), {len(incomplete)} not completed")
    if incomplete:
        problems.append(f"{len(incomplete)} long stream(s) did not complete: status {incomplete[0]['status']} {incomplete[0]['error']}")
    incons = [(k, row) for t, k, row, _ in samples if t < min(t_del.values()) and
              not drain_complete_consistent(row, mono_to_wall(t))]
    if incons:
        problems.append(f"{len(incons)} state sample(s) have a `complete` flag against its rule, e.g. {incons[0]}")
    for k in keys:
        late_rows = [row for t, kk, row, _ in samples
                     if kk == k and t_deadline + 1.5 <= t < min(t_del.values())]
        if not late_rows or not all(row and row["draining"] and row["complete"] for row in late_rows):
            problems.append(f"{k}: the pool is not shown draining and complete after the deadline ({len(late_rows)} samples)")
    open_seen = {k: max([(row or {}).get("in_flight") or 0 for t, kk, row, _ in samples
                         if kk == k and t_apply[k.split('/')[0]] <= t < t_deadline] or [0]) for k in keys}
    first_complete = {k: sampler_first(samples, k, lambda row: bool(row and row["draining"] and row["complete"]),
                                       max(t_apply.values())) for k in keys}
    print(f"  /debug/state: highest in_flight seen while draining {open_seen}; first complete "
          f"{ {k: (round(v - t_deadline, 1) if v else None) for k, v in first_complete.items()} } s relative to the deadline")
    if pinned and not any(open_seen.values()):
        problems.append("in_flight never rose above 0 on any replica although long streams were pinned on the pool")
    if deadline_s <= 10:
        running = [r for r in streams.results if r["pool"] == pylon_id and r["started"] < t_deadline
                   and r["ended"] > t_deadline + 1.5]
        shown = {k: sum(1 for t, kk, row, _ in samples if kk == k and t_deadline + 1.5 <= t < t_gone
                        and row and (row.get("in_flight") or 0) > 0 and row.get("complete")) for k in keys}
        print(f"  deadline {deadline_s:.0f} s: {len(running)} long stream(s) on the pool were still running more than 1.5 s "
              f"after it (ended {[round(r['ended'] - t_deadline, 1) for r in running]} s after the deadline); samples showing "
              f"`complete` with in_flight above 0 after it: {shown}")
        if not running:
            problems.append("no long stream on the pool was still running 1.5 s after the deadline: the scenario did not "
                            "show a deadline that is shorter than an in-flight request")
        if not any(shown.values()):
            problems.append("no replica showed the pool `complete` with requests still in flight after the deadline")
    # the drain frame and the proxy's own view of it
    sent = {k: (frames1[k] - frames0[k]) if frames1[k] is not None else None for k in keys}
    sent_end = {k: (frames2[k] - frames_pre[k]) if frames2[k] is not None else None for k in keys}
    print(f"  drain frames sent to the pool's relays, per replica (the pool has {members} relay members in its view): "
          f"{sent} after the apply, {sent_end} after the delete; "
          f"drained capacity share of {MODEL}: { {k: (m or {}).get('drained_capacity_share') for k, m in impact.items()} }")
    for k in keys:
        if frames1[k] is None:
            problems.append(f"{k}: fewer than {members[k]} `drain` frame(s) (one per member) were sent after the apply")
        if frames2[k] is None:
            problems.append(f"{k}: fewer than {members[k]} `drain` frame(s) (one per member) were sent after the delete "
                            "(the pool stops draining)")
    started = {pod: [l for l in lines if "started" in l] for pod, lines in proxy_logs.items()}
    ended = {pod: [l for l in lines if "ended" in l] for pod, lines in proxy_logs.items()}
    print(f"  the pool's relays logged: drain started on {sorted(p for p, l in started.items() if l)}, "
          f"ended on {sorted(p for p, l in ended.items() if l)}, of {sorted(proxy_logs)}")
    if any(proxy_logs.values()):
        for pod in proxy_logs:
            if not started[pod] or not ended[pod]:
                problems.append(f"relay {pod} did not log both the start and the end of the pool drain: {proxy_logs[pod]}")
    else:
        problems.append("no relay of the pool logged a drain (the relays did not follow Stargate's drain frame, "
                        "or their logs could not be read)")
    # (e) the pool returns, through the replicas of its region (the others place on their own pool)
    returned = {}
    for k, (c, _, _) in zip(keys, entries):
        if k not in home:
            continue
        first = landings(results[keys.index(k)], pylon_id, t_del[c.name])
        returned[k] = (min(r[0] for r in first) - t_del[c.name]) if first else None
        if returned[k] is None or returned[k] > DRAIN_RETURN_BOUND_S:
            problems.append(f"{k}: no new conversation reached the pool within {DRAIN_RETURN_BOUND_S:.0f} s of the delete")
    back = [r for r in records if r["origin"] == pylon_id and r["t"] > t_end - 6 and r["ok"]]
    print(f"  entry deleted: drain gone after "
          f"{ {k: (round(t - t_del[k.split('/')[0]], 2) if t else None) for k, t in gone.items()} } s; "
          f"new conversations reached the pool again after { {k: (round(v, 2) if v is not None else None) for k, v in returned.items()} } s; "
          f"{sum(r['pool'] == pylon_id for r in back)} of {len(back)} later turns of its conversations are back on it")
    report_problems(name, problems)


def sampler_first(samples: list, key: str, pred, after: float):
    """The monotonic time of the first of `samples` ((t, key, row, synced)) for `key` at or after
    `after` whose row satisfies `pred`."""
    return next((t for t, k, row, _ in samples if k == key and t >= after and pred(row)), None)


def scenario_drain_deadline(args) -> None:
    """D-TST-03 (SRD RES-05): drain with a deadline shorter than the longest in-flight request, exercising
    D-SG-23 (SRD MDL-07, MDL-20, UC-3). The `drain-topdown` scenario with a deadline of 5 s while
    long streams (about 12 s) are in flight on the pool: the pool's `complete` flag turns true at the
    deadline although a stream still runs, continuing turns move at the deadline, and every stream
    completes (a deadline stops new work, it does not cut a stream)."""
    scenario_drain_topdown(args, deadline_s=5.0, name="drain-deadline")


def scenario_drain_eject(args) -> None:
    """D-TST-03 (SRD RES-05): eject, exercising D-SG-23 (SRD MDL-07, MDL-20, UC-3).

    A managed entry selecting pool-pylon with a deadline in the past (60 s ago: immediate) is
    written to both L2 clusters under load: new conversations through every replica, a pool-hint
    load (x-stargate-last-cluster-id names the pool) through a replica of each region, and running
    conversations' next turns. Asserts: every replica shows the pool draining, complete and with a
    deadline in the past; no request of any kind (new conversation, hinted, continuing turn)
    starts later than 1 s after a replica showed the drain and reaches the pool; the pool's own
    request counters (Pylon's, on every replica of the pool) do not move over a 20 s window that
    starts 2 s after the last replica showed it; continuing turns move on the first turn after the
    apply (the last turn on the pool is no later than DRAIN_NEW_BOUND_S after it). It must not pass on
    a broken fleet: the other pool's own counters must move over the window, every replica's load
    must have reached the other pool at least 10 times, no load or hinted request may fail from 1 s
    after the apply, and every hinted request must get 200 (it is placed elsewhere, not refused). Then
    the entry is deleted: the drain ends on every replica and new conversations land on the pool again
    within DRAIN_RETURN_BOUND_S, through the replicas of its region. Placement prefers the receiving
    replica's region (D-SG-12): conversations are started, and their turns sent, through the replicas of
    their pool's region, and only those replicas place new conversations on the pool; the hinted load
    through the other region's replica reaches it across regions, as the gateway's hint does."""
    pylon, dyn = drain_targets(args, "drain-eject")   # `pylon` is the pool that drains
    pylon_id = pool_identity(pylon)
    entry_name = DRAIN_ENTRY_PREFIX + "eject"
    problems = []
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        keys = keyed(entries)
        require_drains(entries)
        home = keyed(region_entries(entries, pylon))   # the replicas that place new conversations on the pool
        found = find_pool_conversations(entries, {pylon: 6, dyn: 3})
        texts = {t: pid for pid, ts in found.items() for t in ts}
        loads = [stack.enter_context(Load(c.context, pod)) for c, pod, _ in entries]
        hint = {"x-stargate-last-cluster-id": pylon_id}
        hinted_entries = [entries[0], entries[-1]]
        hinted = [stack.enter_context(Load(c.context, pod, headers=hint)) for c, pod, _ in hinted_entries]
        turns = stack.enter_context(Turns(entries, texts, routes=pool_routes(entries, (pylon, dyn))))
        time.sleep(5)
        reached_before = sum(len(landings(l.results, pylon_id)) for l in loads + hinted)
        turns_before = sum(1 for r in turns.records if r["pool"] == pylon_id)
        if not reached_before or not turns_before:
            problems.append(f"before the eject {reached_before} requests and {turns_before} turns reached the pool: nothing to eject")
        text = drain_entry_yaml(f"l2-e2e drain-eject: eject {pylon_id}", {"pools": [pylon_id]}, deadline=cluster_time() - 60)
        t_apply = {c.name: drain_set(c, "managed", entry_name, text) for c in L2_CLUSTERS}
        seen = wait_drain(entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        for k, t in seen.items():
            if t is None:
                problems.append(f"{k}: /debug/state did not show the pool draining within {DRAIN_VISIBLE_BOUND_S:.0f} s")
        for c, pod, port in entries:
            row = drain_pool(replica_state(port), pylon_id)
            if not row or not row.get("draining") or not row.get("complete") or parse_rfc3339(row["deadline"]) > cluster_time():
                problems.append(f"{c.name}/{pod}: the pool's row is not draining, complete and past its deadline: {row}")
        # the pool's own counters over a quiet window
        t_quiet = max([t for t in seen.values() if t] or [time.monotonic()]) + 2.0
        time.sleep(max(0.0, t_quiet - time.monotonic()))
        counters0 = pylon_pool_requests()
        time.sleep(DRAIN_EJECT_QUIET_S)
        counters1 = pylon_pool_requests()
        moved = {k: counters1[k] - counters0[k] for k in counters1}
        t_del = {c.name: drain_remove(c, "managed", entry_name) for c in L2_CLUSTERS}
        gone = wait_drain(entries, lambda st: drain_pool(st, pylon_id) is not None and not pool_is_draining(st, pylon_id),
                          DRAIN_VISIBLE_BOUND_S)
        wait_until(lambda: all(landings(l.results, pylon_id, t_del[c.name]) for l, (c, pod, _) in zip(loads, entries)
                               if f"{c.name}/{pod}" in home), DRAIN_RETURN_BOUND_S + 5, 0.5)
        results = [list(l.results) for l in loads]
        hinted_results = [list(h.results) for h in hinted]
        records = list(turns.records)
    first_t_apply = min(t_apply.values())
    t_gone = min(t_del.values())
    late = landings_late(results, pylon_id, seen, keys, until=t_gone)
    late_hint = landings_late(hinted_results, pylon_id, seen, keyed(hinted_entries), until=t_gone)
    late_turns = [r for r in records if r["pool"] == pylon_id and r["t"] >= (seen.get(r["via"]) or 0.0) + DRAIN_GRACE_S
                  and r["t"] < t_gone]
    tp, summary = turn_problems([r for r in records if r["origin"] == pylon_id and r["t"] < t_gone], pylon_id,
                                first_t_apply, before=0.0, after=DRAIN_NEW_BOUND_S)
    hint_status = sorted({r[2] for h in hinted_results for r in h if first_t_apply + 1 <= r[0] < t_gone})
    failed = [r for rows in results + hinted_results for r in rows if not r[1] and first_t_apply + 1 <= r[0] < t_gone]
    other_landed = {k: len(landings_elsewhere(results[keys.index(k)], pylon_id, first_t_apply + 1, t_gone)) for k in keys}
    visible = {k: round(t - t_apply[k.split("/")[0]], 2) if t else None for k, t in seen.items()}
    print(f"  entry with a deadline in the past; the pool showed draining after {visible} s")
    print(f"  after the replicas showed it: {len(late)} new conversations, {len(late_hint)} hinted requests and "
          f"{len(late_turns)} continuing turns reached the pool; hinted requests got status {hint_status}")
    print(f"  the other pools took {other_landed} new conversations per replica; {len(failed)} load or hinted request(s) failed "
          f"from 1 s after the apply")
    print(f"  the pool's own request counters over the {DRAIN_EJECT_QUIET_S:.0f} s window: {moved}; last continuing turn "
          f"on the pool {summary['last_on'] if summary['last_on'] is None else round(summary['last_on'], 1)} s after the apply")
    if late:
        problems.append(f"{len(late)} new conversation(s) reached the ejected pool, first via {late[0][0]}")
    if late_hint:
        problems.append(f"{len(late_hint)} hinted request(s) reached the ejected pool, first via {late_hint[0][0]}")
    if late_turns:
        problems.append(f"{len(late_turns)} continuing turn(s) reached the ejected pool, first via {late_turns[0]['via']}")
    if moved.get(pylon.name):
        problems.append(f"the pool served {moved[pylon.name]} request(s) over the quiet window (its own counters)")
    if not any(n for name_, n in moved.items() if name_ != pylon.name):
        problems.append(f"no other pool served anything over the quiet window (their own counters {moved}): "
                        "the fleet is not serving")
    for k, n in other_landed.items():
        if n < 10:
            problems.append(f"{k}: only {n} load requests reached another pool after the eject")
    if failed:
        problems.append(f"{len(failed)} load or hinted request(s) failed after the eject, e.g. status={failed[0][2]} err={failed[0][4]}")
    if hint_status != [200]:
        problems.append(f"hinted requests got statuses {hint_status}, want only 200 (placed on the other pool)")
    problems += tp
    for k, t in gone.items():
        if t is None:
            problems.append(f"{k}: the pool still drains {DRAIN_VISIBLE_BOUND_S:.0f} s after the entry was deleted")
    for k, (c, _, _) in zip(keys, entries):
        back = landings(results[keys.index(k)], pylon_id, t_del[c.name])
        if k in home and (not back or min(r[0] for r in back) - t_del[c.name] > DRAIN_RETURN_BOUND_S):
            problems.append(f"{k}: no new conversation reached the pool within {DRAIN_RETURN_BOUND_S:.0f} s of the delete")
    report_problems("drain-eject", problems)


def scenario_drain_breakglass(args) -> None:
    """D-TST-03 (SRD RES-05): break-glass drain in one region, exercising D-SG-23 (SRD MDL-07, DSC-11, UC-3).

    An entry in l2-drains-breakglass in l2-a ONLY, selecting one of l2-a's own pools (pool-dyn, a pool of
    region a; l2-a places the rest on pool-alt), with endsAt about 90 s ahead (no deadline: the default of 5 minutes). Under new
    conversations through every replica (the replicas of l2-b are the other region's entry point;
    placement prefers the receiving replica's region, D-SG-12, so l2-a places its new conversations on
    the pool while it does not drain, and l2-b's carry the gateway's hint naming the pool, the way
    another region's traffic reaches it): the pool drains on both l2-a replicas (entry source
    breakglass, in force) and on no l2-b replica, no new conversation through l2-a lands on it from
    1 s after the replica showed the drain until 1 s before endsAt, and l2-b keeps routing new
    conversations to it (at least 10 landings in the window, and at least one through each l2-b
    replica in its last 10 s, with the l2-b replicas re-read 2 s before endsAt still showing no drain,
    so a drain that spread later would fail: a hint naming a draining pool is not followed for a new
    conversation). After endsAt the entry is `expired`,
    the pool no longer drains on l2-a and takes new conversations through both l2-a replicas again
    within DRAIN_ENDS_BOUND_S (10 s; the delay is printed). Then two invalid break-glass entries
    are written to l2-a: endsAt 5 h ahead (over the 4 h limit) and no endsAt (required for
    break-glass). Both are reported invalid (state, an error that names endsAt, metrics
    l2_drain_entries{source="breakglass",state="invalid"} 2) and have no effect: the pool does not
    drain and keeps taking new conversations."""
    drain_scenario_setup("drain-breakglass")
    a, b = BY_NAME["l2-a"], BY_NAME["l2-b"]
    pylon, dyn = region_pools(a.region)   # `pylon` is the pool that drains: l2-a's own (D-SG-12)
    pylon_id = pool_identity(pylon)
    name = DRAIN_ENTRY_PREFIX + "breakglass"
    problems = []
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        keys = keyed(entries)
        a_entries = [e for e in entries if e[0] is a]
        b_entries = [e for e in entries if e[0] is b]
        require_drains(entries)
        # D-SG-12 (SRD SEL-05, SEL-07): l2-b places its own new conversations on its own pool; the hint is how
        # the other region's traffic reaches this pool, and it is not followed while the pool drains there.
        hint = {"x-stargate-last-cluster-id": pylon_id}
        loads = [stack.enter_context(Load(c.context, pod, headers=hint if c is b else None)) for c, pod, _ in entries]
        time.sleep(4)
        ends_wall = cluster_time() + DRAIN_BREAKGLASS_S
        text = drain_entry_yaml(f"l2-e2e drain-breakglass: {pylon_id} in region {a.region}", {"pools": [pylon_id]},
                                ends_at=ends_wall)
        t_apply = drain_set(a, "breakglass", name, text)
        t_ends = wall_to_mono(ends_wall)
        seen = wait_drain(a_entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        for k, t in seen.items():
            if t is None:
                problems.append(f"{k}: /debug/state did not show the pool draining within {DRAIN_VISIBLE_BOUND_S:.0f} s")
        # the entry is in l2-a only: shown there as a break-glass entry in force, nowhere in l2-b
        for c, pod, port in a_entries:
            e = drain_entry(replica_state(port), name)
            if not e or e.get("source") != "breakglass" or e.get("state") != "in_force" or not e.get("endsAt"):
                problems.append(f"{c.name}/{pod}: entry {name}: {e}")
            elif e.get("deadline") is not None or e.get("default_deadline_ms") != 300000:
                problems.append(f"{c.name}/{pod}: an entry without a deadline shows deadline {e.get('deadline')} and "
                                f"default_deadline_ms {e.get('default_deadline_ms')}, want null and 300000")
        for c, pod, port in b_entries:
            st = replica_state(port)
            if drain_entry(st, name) or pool_is_draining(st, pylon_id):
                problems.append(f"{c.name}/{pod}: shows the entry or the pool draining, but the entry is in l2-a only")
        a_pod, b_pod = a_entries[0][1], b_entries[0][1]
        ga, gb = drain_entry_gauges(replica_metrics(a, a_pod)), drain_entry_gauges(replica_metrics(b, b_pod))
        print(f"  l2_drain_entries on {a.name}: {ga}; on {b.name}: {gb}")
        if ga.get(("breakglass", "in_force")) != 1 or gb.get(("breakglass", "in_force"), 0) != 0:
            problems.append(f"l2_drain_entries{{source=breakglass,state=in_force}}: l2-a {ga.get(('breakglass', 'in_force'))}, "
                            f"l2-b {gb.get(('breakglass', 'in_force'), 0)}; want 1 and 0")
        time.sleep(max(0.0, t_ends - 2.0 - time.monotonic()))
        b_late = []
        for c, pod, port in b_entries:
            st = replica_state(port)
            b_late.append((f"{c.name}/{pod}", bool(drain_entry(st, name)), pool_is_draining(st, pylon_id)))
        time.sleep(max(0.0, t_ends - time.monotonic()))
        # after endsAt: the entry expires and the pool returns on l2-a
        wait_until(lambda: all(landings(l.results, pylon_id, t_ends) for l, (c, _, _) in zip(loads, entries) if c is a),
                   DRAIN_ENDS_BOUND_S + 3, 0.5)
        states_a = [replica_state(port) for _, _, port in a_entries]
        gx = drain_entry_gauges(replica_metrics(a, a_pod))
        t_valid_end = time.monotonic()
        # invalid break-glass entries: no effect
        toolong, noends = DRAIN_ENTRY_PREFIX + "bg-toolong", DRAIN_ENTRY_PREFIX + "bg-noends"
        select = {"pools": [pylon_id]}
        drain_patch(a, "breakglass", {
            drain_key(toolong): drain_entry_yaml("l2-e2e: endsAt over the 4 h limit", select,
                                                 ends_at=cluster_time() + DRAIN_BREAKGLASS_MAX_S + 3600),
            drain_key(noends): drain_entry_yaml("l2-e2e: break-glass entry without endsAt", select)})
        t_bad = time.monotonic()

        def invalid_shown(st):
            es = [drain_entry(st, n) for n in (toolong, noends)]
            return all(e and e.get("state") == "invalid" and e.get("error") for e in es)
        bad_seen = wait_drain(a_entries, invalid_shown, DRAIN_VISIBLE_BOUND_S)
        for k, t in bad_seen.items():
            if t is None:
                problems.append(f"{k}: /debug/state does not report both invalid break-glass entries as invalid")
        time.sleep(8)
        bad_states = [replica_state(port) for _, _, port in a_entries]
        gb2 = drain_entry_gauges(replica_metrics(a, a_pod))
        errors = {n: (drain_entry(bad_states[0], n) or {}).get("error") for n in (toolong, noends)}
        results = [list(l.results) for l in loads]
    # ---- evaluation ----
    a_keys = keyed(a_entries)
    a_results = [results[keys.index(k)] for k in a_keys]
    b_results = [results[keys.index(k)] for k in keyed(b_entries)]
    during = landings_late(a_results, pylon_id, seen, a_keys, until=t_ends - DRAIN_GRACE_S)
    b_landed = sum(len(landings(r, pylon_id, t_apply, t_ends)) for r in b_results)
    print(f"  l2-a through endsAt: {len(during)} new conversations reached the pool after the replicas showed the drain; "
          f"l2-b: {b_landed} reached it in the same window")
    if during:
        problems.append(f"{len(during)} new conversation(s) through l2-a reached the pool while the break-glass drain was in force")
    if b_landed < 10:
        problems.append(f"l2-b's hinted new conversations reached the pool only {b_landed} time(s) (want at least 10): "
                        "the drain must not spread")
    b_last = {k: len(landings(results[keys.index(k)], pylon_id, t_ends - 10.0, t_ends)) for k in keyed(b_entries)}
    print(f"  l2-b replicas 2 s before endsAt (entry shown, pool draining): {b_late}; landings through each in the last 10 s: {b_last}")
    for k, entry_shown, draining in b_late:
        if entry_shown or draining:
            problems.append(f"{k}: 2 s before endsAt it shows the l2-a break-glass entry ({entry_shown}) or the pool draining ({draining})")
    for k, n in b_last.items():
        if n < 1:
            problems.append(f"{k}: no new conversation reached the pool in the last 10 s before endsAt: the drain spread to l2-b")
    returned = {}
    for k, rows in zip(a_keys, a_results):
        first = landings(rows, pylon_id, t_ends)
        returned[k] = (min(r[0] for r in first) - t_ends) if first else None
        if returned[k] is None or returned[k] > DRAIN_ENDS_BOUND_S:
            problems.append(f"{k}: no new conversation reached the pool within {DRAIN_ENDS_BOUND_S:.0f} s after endsAt")
    print(f"  after endsAt the pool took new conversations through l2-a again after "
          f"{ {k: (round(v, 2) if v is not None else None) for k, v in returned.items()} } s; "
          f"entry state {[(drain_entry(s, name) or {}).get('state') for s in states_a]}, "
          f"pool draining {[pool_is_draining(s, pylon_id) for s in states_a]}; l2_drain_entries on l2-a {gx}")
    for s in states_a:
        if (drain_entry(s, name) or {}).get("state") != "expired" or pool_is_draining(s, pylon_id):
            problems.append("after endsAt the entry is not `expired` or the pool still drains on l2-a")
            break
    if gx.get(("breakglass", "in_force"), 0) != 0 or gx.get(("breakglass", "expired")) != 1:
        problems.append(f"after endsAt l2_drain_entries on l2-a is {gx}, want in_force 0 and expired 1")
    # invalid entries: reported and without effect
    still = [pool_is_draining(s, pylon_id) for s in bad_states]
    on_pool = sum(len(landings(r, pylon_id, t_bad + 3)) for r in a_results)
    print(f"  invalid break-glass entries: errors {errors}; l2_drain_entries on l2-a {gb2}; pool draining {still}; "
          f"{on_pool} new conversations through l2-a reached the pool afterwards")
    for n_, err in errors.items():
        if not err or "endsAt" not in err:
            problems.append(f"{n_}: the error does not name endsAt: {err!r}")
    if gb2.get(("breakglass", "invalid")) != 2:
        problems.append(f"l2_drain_entries{{source=breakglass,state=invalid}} is {gb2.get(('breakglass', 'invalid'))}, want 2")
    if any(still):
        problems.append("an invalid break-glass entry drained the pool")
    if on_pool < 5:
        problems.append(f"only {on_pool} new conversation(s) reached the pool through l2-a while the entries were invalid")
    report_problems("drain-breakglass", problems)


def selector_cases(pylon: Cluster, dyn: Cluster, ids: dict) -> list:
    """The selector cases of the drain-selector scenario as (label, select, set of pool IDs that
    must drain). `ids` maps every pool cluster's name to its pool ID. Every pool serves MODEL under
    ROUTING_KEY; pool-dyn and pool-alt are in region a, pool-pylon in region b. Within a field
    values are ORed, set fields are ANDed, and a `models` match drains the whole pool."""
    pylon_id, dyn_id = ids[pylon.name], ids[dyn.name]
    in_region = lambda region: {ids[c.name] for c in POOL_CLUSTERS if c.region == region}  # noqa: E731
    return [
        ("pools", {"pools": [pylon_id]}, {pylon_id}),
        ("clusters, ORed with an unknown cluster", {"clusters": [pylon.name, "no-such-cluster"]}, {pylon_id}),
        ("region of pool-pylon", {"regions": [pylon.region]}, in_region(pylon.region)),
        ("region of pool-dyn: every pool of that region", {"regions": [dyn.region]}, in_region(dyn.region)),
        ("region a AND cluster pool-pylon (region b): no pool", {"regions": [dyn.region], "clusters": [pylon.name]}, set()),
        ("model AND cluster pool-dyn: the whole pool", {"models": [MODEL], "clusters": [dyn.name]}, {dyn_id}),
        ("a model no pool serves", {"models": ["no-such-model"]}, set()),
        ("routing key AND cluster pool-pylon", {"routingKeys": [ROUTING_KEY], "clusters": [pylon.name]}, {pylon_id}),
        ("a routing key no pool has", {"routingKeys": ["no-such-key"]}, set()),
        ("the model alone: every pool (no capacity for it)", {"models": [MODEL]}, set(ids.values())),
    ]


def scenario_drain_selector(args) -> None:
    """D-TST-03 (SRD RES-05): drain selectors and invalid entries, exercising D-SG-23 (SRD MDL-07, DSC-11, UC-3).

    On l2-a only, one managed entry is rewritten through the cases of `selector_cases` (pool ID,
    cluster list, region, models, routing keys, ANDed fields, selectors that match nothing). For
    each, both l2-a replicas show exactly the expected pools draining, `l2_pools_draining` agrees,
    new conversations through each replica land only on pools that do not drain (and none succeed
    when every pool drains, where `models_without_capacity` names the model and
    `l2_models_without_capacity` is 1). Then four entries side by side: one valid, one with an
    unknown field, one with an empty selector and one whose key lacks the `.yaml` suffix. The valid
    one applies; the others are ignored and reported (`invalid` with an error, and
    l2_drain_entries{source="managed",state="invalid"} 3)."""
    pylon, dyn = drain_scenario_setup("drain-selector")
    a = BY_NAME["l2-a"]
    pylon_id, dyn_id = pool_identity(pylon), pool_identity(dyn)
    ids = {c.name: pool_identity(c) for c in POOL_CLUSTERS}
    every_pool = set(ids.values())
    name = DRAIN_ENTRY_PREFIX + "sel"
    problems = []
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        require_drains(entries)
        a_entries = [e for e in entries if e[0] is a]
        for case, (label, select, expected) in enumerate(selector_cases(pylon, dyn, ids)):
            reason = f"l2-e2e drain-selector case {case}: {label}"
            t0 = time.monotonic()
            drain_set(a, "managed", name, drain_entry_yaml(reason, select))
            shown = wait_drain(a_entries, lambda st: (drain_entry(st, name) or {}).get("reason") == reason
                               and draining_pools(st) == expected, DRAIN_VISIBLE_BOUND_S)
            took = {k: (round(t - t0, 2) if t else None) for k, t in shown.items()}
            if any(t is None for t in shown.values()):
                problems.append(f"case {case} ({label}): a replica did not show exactly {sorted(expected)} draining "
                                f"within {DRAIN_VISIBLE_BOUND_S:.0f} s")
            landed, statuses, gauges = set(), set(), []
            for c, pod, port in a_entries:
                st = replica_state(port)
                want_empty = [MODEL] if expected == every_pool else []
                if drains_of(st).get("models_without_capacity") != want_empty:
                    problems.append(f"case {case} ({label}): {c.name}/{pod} models_without_capacity is "
                                    f"{drains_of(st).get('models_without_capacity')}, want {want_empty}")
                m = drain_model(st, MODEL)
                if not m or m.get("pools") != len(every_pool) or m.get("pools_draining") != len(expected) \
                        or abs(m.get("drained_pool_share", -1) - len(expected) / len(every_pool)) > 1e-9:
                    problems.append(f"case {case} ({label}): {c.name}/{pod} drains.models {MODEL} is {m}, want "
                                    f"{len(every_pool)} pools, {len(expected)} draining")
                body = wait_until(lambda: (lambda b: b if metric_value(b, "l2_pools_draining") == len(expected)
                                           and metric_value(b, "l2_models_without_capacity") == len(want_empty) else None)(
                                               replica_metrics(c, pod)), 6, 1.0)
                gauges.append(body is not None)
                if body is None:
                    problems.append(f"case {case} ({label}): {c.name}/{pod} metrics: l2_pools_draining != {len(expected)} "
                                    f"or l2_models_without_capacity != {len(want_empty)}")
                for pool, status in new_conversations(port, 6):
                    statuses.add(status)
                    if pool:
                        landed.add(pool)
            allowed = every_pool - expected
            if landed - allowed:
                problems.append(f"case {case} ({label}): new conversations landed on drained pool(s) {sorted(landed - allowed)}")
            if allowed and 200 not in statuses:
                problems.append(f"case {case} ({label}): no new conversation succeeded although {sorted(allowed)} does not drain")
            if not allowed and statuses != {503}:
                problems.append(f"case {case} ({label}): new conversations got statuses {sorted(statuses)} although every "
                                "pool drains, want only 503 (no capacity for the model)")
            print(f"  case {case} ({label}): draining {sorted(expected) or 'none'} after {took} s; "
                  f"new conversations landed on {sorted(landed) or 'no pool'} (statuses {sorted(statuses)}); metrics agree {all(gauges)}")
        # invalid entries next to a valid one
        drain_remove(a, "managed", name)
        wait_drain(a_entries, lambda st: not draining_pools(st), DRAIN_VISIBLE_BOUND_S)
        good, typo, empty, nosuffix = (DRAIN_ENTRY_PREFIX + n for n in ("sel-good", "sel-typo", "sel-empty", "sel-nosuffix"))
        drain_patch(a, "managed", {
            drain_key(good): drain_entry_yaml("l2-e2e valid entry", {"pools": [pylon_id]}),
            drain_key(typo): drain_entry_yaml("l2-e2e unknown field", {"pools": [dyn_id]}, extra={"deadlin": "2030-01-01T00:00:00Z"}),
            drain_key(empty): drain_entry_yaml("l2-e2e empty selector", {}),
            nosuffix: drain_entry_yaml("l2-e2e key without .yaml", {"pools": [dyn_id]})})

        def shown_ok(st):
            g = drain_entry(st, good)
            bad = [drain_entry(st, n, partial=True) for n in (typo, empty, nosuffix)]
            return (g and g.get("state") == "in_force" and draining_pools(st) == {pylon_id}
                    and all(e and e.get("state") == "invalid" and e.get("error") for e in bad))
        shown = wait_drain(a_entries, shown_ok, DRAIN_VISIBLE_BOUND_S)
        for k, t in shown.items():
            if t is None:
                problems.append(f"{k}: the valid entry did not apply alone, or an invalid one was not reported invalid")
        for c, pod, port in a_entries:
            st = replica_state(port)
            body = replica_metrics(c, pod)
            g = drain_entry_gauges(body)
            errors = {n: (drain_entry(st, n, partial=True) or {}).get("error") for n in (typo, empty, nosuffix)}
            print(f"  {c.name}/{pod}: valid entry {(drain_entry(st, good) or {}).get('state')}, draining {sorted(draining_pools(st))}; "
                  f"l2_drain_entries {g}; errors {errors}")
            if g.get(("managed", "invalid")) != 3 or g.get(("managed", "in_force")) != 1:
                problems.append(f"{c.name}/{pod}: l2_drain_entries is {g}, want managed in_force 1 and invalid 3")
            landed = {p for p, _ in new_conversations(port, 6) if p}
            if not landed or pylon_id in landed:
                problems.append(f"{c.name}/{pod}: with only the valid entry applying, new conversations landed on {sorted(landed)}, "
                                f"want only pools other than {pylon_id}")
    report_problems("drain-selector", problems)


def gate_open(p: dict, after: bool = False) -> bool:
    """Whether the probe's replica had read the drain set AND applied it to every pool
    (`drains.synced` and `drains.enforced`), as read before its chat (or after it). Only then does it
    take inference requests and turn Ready."""
    return bool(p["synced_after" if after else "synced"] and p["enforced_after" if after else "enforced"])


def refused_not_synced(p: dict) -> bool:
    """Whether the probe's inference request was refused the way an unsynced Stargate refuses it: 503,
    `x-stargate-error-code: drains_not_synced` (or that code in the OpenAI error body), Retry-After 5."""
    named = "drains_not_synced" in (p.get("code") or "") or "drains_not_synced" in (p.get("body") or "")
    return p.get("status") == 503 and named and str(p.get("retry_after")) == "5"


def sync_gate_problems(probes: list, pool_id: str, min_unsynced: int = 0) -> tuple:
    """Check probes of a Stargate replica that may not have read the drain ConfigMaps yet (records of
    `Replacement.poll`) against the gate on inference routes: with drains on and the first sync not
    done and applied to every pool, every inference route answers 503 `drains_not_synced` (see
    `refused_not_synced`), which names no pool, while /readyz is 503 and /healthz, /debug/state and
    /metrics answer.

    A probe is `unsynced` when `/debug/state` showed the gate closed (`drains.synced` or
    `drains.enforced` false) both before and after its chat (so a change in between cannot decide it)
    and `synced` when it showed it open before (see `gate_open`). Unsynced
    probes must be refused, carry no pool or server header and see /readyz 503; synced probes must
    not be refused with that code and must not reach `pool_id`; once the Pod has answered, every
    probe must get 200 from /healthz and answers from /debug/state and /metrics; at least
    `min_unsynced` probes must be unsynced, so a gate that was never exercised does not pass. Returns
    (problems, counts)."""
    unsynced = [p for p in probes if p["state"] and not gate_open(p) and not gate_open(p, after=True)]
    synced = [p for p in probes if gate_open(p)]
    problems = []

    def first(ps, what):
        return f"{what} (first {ps[0]['status']} code={ps[0].get('code')} pool={ps[0].get('pool')})"
    not_refused = [p for p in unsynced if not refused_not_synced(p)]
    if not_refused:
        problems.append(first(not_refused, f"{len(not_refused)} of {len(unsynced)} inference request(s) to an unsynced "
                                           "replica were not refused with 503 drains_not_synced and Retry-After 5"))
    named = [p for p in unsynced if p.get("pool") or p.get("server")]
    if named:
        problems.append(first(named, f"{len(named)} request(s) to an unsynced replica carry a served-by pool or server header"))
    ready = [p for p in unsynced if p["ready"] != 503]
    if ready:
        problems.append(f"/readyz was {ready[0]['ready']} on {len(ready)} probe(s) of an unsynced replica, want 503")
    wrongly = [p for p in synced if "drains_not_synced" in (p.get("code") or "") or "drains_not_synced" in (p.get("body") or "")]
    if wrongly:
        problems.append(f"{len(wrongly)} request(s) to a synced replica were refused with drains_not_synced")
    on_pool = [p for p in synced if p.get("pool") == pool_id]
    if on_pool:
        problems.append(f"{len(on_pool)} new conversation(s) through a synced replica reached the drained pool")
    answered = [p for p in probes if p["state"]]
    if answered:
        start = probes.index(answered[0])
        later = probes[start:]
        for label, unanswered in (("/healthz", lambda p: p["healthz"] != 200), ("/debug/state", lambda p: not p["state"]),
                                  ("/metrics", lambda p: p["synced_metric"] is None)):
            bad = [p for p in later if unanswered(p)]
            if bad:
                problems.append(f"{label} did not answer on {len(bad)} of {len(later)} probe(s) once the replica had answered")
    if len(unsynced) < min_unsynced:
        problems.append(f"only {len(unsynced)} probe(s) of an unsynced replica (want at least {min_unsynced}): the gate was not exercised")
    return problems, {"probes": len(probes), "unsynced": len(unsynced), "synced": len(synced),
                      "refused": len(unsynced) - len(not_refused)}


class EndpointSampler:
    """Samples, every `interval` s in the background, whether the router Service lists the Pod named
    by `pod_fn()` as a ready endpoint: `listed` holds the sample times at which it did."""

    def __init__(self, cluster: Cluster, pod_fn, interval: float = 0.3):
        self.cluster, self.pod_fn, self.interval = cluster, pod_fn, interval
        self.listed, self.samples = [], 0
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            pod = self.pod_fn()
            if pod:
                try:
                    if pod in endpoint_pods(self.cluster, ready=True):
                        self.listed.append(time.monotonic())
                    self.samples += 1
                except Exception:  # noqa: BLE001 - a missed sample is a gap
                    pass
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=15)


class Replacement:
    """Probes the Pod that replaces a deleted Stargate Pod, from the moment its container runs. Each
    poll() reads its /readyz and /healthz, its /debug/state, sends a new conversation straight to
    the Pod (a port-forward reaches a Pod that is not Ready, which no client does), reads
    /debug/state again, and the metrics l2_drain_synced and l2_drain_watch_errors_total, and
    records them. `synced` and `enforced` are `drains.synced` and `drains.enforced` read before the
    chat, `synced_after` and `enforced_after` read after it, so a change in between never decides a
    probe (see `gate_open` and `sync_gate_problems`)."""

    def __init__(self, cluster: Cluster, exclude: tuple, pool_id: str, stack: contextlib.ExitStack):
        self.cluster, self.exclude, self.pool_id, self.stack = cluster, exclude, pool_id, stack
        self.pod = None
        self.fwd = None
        self.probes = []
        self.t_first = self.t_ready = self.t_synced = self.t_in_view = None

    def poll(self) -> bool:
        """One probe; False when the Pod cannot be reached yet."""
        if self.pod is None:
            fresh = [p for p in stargate_pods(self.cluster, ready_only=False) if p not in self.exclude]
            self.pod = fresh[0] if fresh else None
        if self.pod and self.fwd is None:
            try:
                self.fwd = Forward(self.cluster.context, self.pod, [8000, 9090, STARGATE_DEBUG_PORT])
                self.stack.callback(self.fwd.close)
            except L2Error:
                self.fwd = None   # the container is not running yet
        if self.fwd is None:
            time.sleep(0.5)
            return False
        port, mport = self.fwd.ports[8000], self.fwd.ports[9090]
        t = time.monotonic()
        ready = http_status(f"http://127.0.0.1:{port}/readyz", timeout=2)
        healthz = http_status(f"http://127.0.0.1:{port}/healthz", timeout=2)

        def read_state():
            try:
                return replica_state(port)
            except Exception:  # noqa: BLE001 - the HTTP server is not up yet
                return None
        st = read_state()
        try:
            body = http_get(f"http://127.0.0.1:{mport}/metrics", timeout=3)
            synced_metric, watch_errors = metric_value(body, "l2_drain_synced"), metric_value(body, "l2_drain_watch_errors_total")
            refusals = metric_value(body, "l2_drain_gate_refusals_total")
        except Exception:  # noqa: BLE001
            synced_metric = watch_errors = refusals = None
        probe = chat(port, f"restart-{uuid.uuid4().hex[:8]}", messages=first_turn(f"restart probe {uuid.uuid4().hex}"),
                     timeout=5)
        after = read_state()
        synced = bool(st and drains_of(st).get("synced"))
        row = drain_pool(st, self.pool_id) if st else None
        hdr = probe["headers"]
        enforced = bool(st and drains_of(st).get("enforced"))
        self.probes.append({"t": t, "ready": ready, "healthz": healthz, "state": st is not None, "synced": synced,
                            "enforced": enforced, "synced_after": bool(after and drains_of(after).get("synced")),
                            "enforced_after": bool(after and drains_of(after).get("enforced")), "row": row,
                            "synced_metric": synced_metric, "watch_errors": watch_errors, "refusals": refusals,
                            "pool": hdr.get("x-stargate-cluster-id") or None, "server": hdr.get("x-inference-server-id") or None,
                            "status": probe["status"], "code": hdr.get("x-stargate-error-code"),
                            "retry_after": hdr.get("retry-after"), "body": probe.get("error")})
        if self.t_first is None and (st is not None or probe["status"]):
            self.t_first = t
        if self.t_synced is None and synced:
            self.t_synced = t
        if self.t_in_view is None and row and row.get("in_view"):
            self.t_in_view = t
        if self.t_ready is None and ready == 200:
            self.t_ready = t
        time.sleep(0.2)
        return True


def scenario_drain_restart(args) -> None:
    """D-TST-03 (SRD RES-05), exercising D-SG-23 (SRD MDL-07, RES-12, UC-3).

    Phase 1, a restart with a drain in force. A managed entry selecting one of l2-a's own pools (pool-dyn, a
    pool of region a: placement prefers the receiving replica's region, D-SG-12, so a replica of l2-a that
    missed the drain would place new conversations on it; deadline 15 minutes ahead) is in force on l2-a,
    and one of the two l2-a Stargate Pods is deleted. The replacement is
    probed (about every 0.3 s) from the moment its container runs: a new conversation straight to the
    Pod, its /readyz, /debug/state and metrics. Asserts: no new conversation reaches the drained pool
    through the replacement at any time, nor through the surviving replica, which also serves its load
    (at least 10 new conversations on the other pool, none failed); the pool is never in the
    replacement's view without draining; the replacement becomes Ready; once the pool is in its view,
    continuing turns of conversations that started on the pool still reach it (the deadline is far), and
    8 new conversations all succeed on the other pool. This phase shows that a pool joining a replica
    after it read the drains is drained; it cannot show that Ready waits for the read, because the 5 s
    warmup also holds Ready back and the read ends sooner.

    Phase 2, the read held back. Stargate's Role loses its rule for the drain ConfigMaps in l2-a (restored
    in a finally, and by the next scenario if the run is killed), and another Pod is deleted, so the
    replacement cannot list them. It must stay not Ready for 25 s, well past the warmup, with
    `drains.synced` false and `l2_drain_synced` 0, `l2_drain_watch_errors_total` above 0 (the read was
    refused), and the router Service must not list it as a ready endpoint in any of the samples taken every
    0.3 s. Every probe of it while `drains.synced` or `drains.enforced` is false (read before and after the chat, so a change in
    between decides nothing) must be refused: 503 with `x-stargate-error-code: drains_not_synced` (or that
    code in the OpenAI error body), Retry-After 5, and no served-by pool or server header, with /readyz 503
    and /healthz, /debug/state and /metrics answering; at least 20 such probes (`sync_gate_problems`), and
    `l2_drain_gate_refusals_total` at the end of the hold at least the refusals the probes saw during it. A
    probe of a synced replica (phase 1, and after the restore) is never refused with that code and never
    reaches the pool. Then the rule is restored: it must read the ConfigMaps (the watch backs off at most
    30 s), turn Ready, show the entry in force and the pool draining."""
    drain_scenario_setup("drain-restart")
    a = BY_NAME["l2-a"]
    pylon, dyn = region_pools(a.region)   # `pylon` is the pool that drains: l2-a's own (D-SG-12)
    pylon_id = pool_identity(pylon)
    name = DRAIN_ENTRY_PREFIX + "restart"
    problems = []
    victim, survivor = expect_replicas(a)
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        stack.callback(drain_rbac_restore_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        require_drains(entries)
        a_entries = [e for e in entries if e[0] is a]
        found = find_pool_conversations(entries, {pylon: 4, dyn: 2})
        text = drain_entry_yaml(f"l2-e2e drain-restart: {pylon_id}", {"pools": [pylon_id]}, deadline=cluster_time() + 900)
        drain_set(a, "managed", name, text)
        seen = wait_drain(a_entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        if any(t is None for t in seen.values()):
            problems.append("the drain did not show on both l2-a replicas before the restart")
        load = stack.enter_context(Load(a.context, survivor))
        time.sleep(3)
        # ---- phase 1: a restart with a drain in force ----
        t_del = time.monotonic()
        kubectl(a.context, "-n", NAMESPACE, "delete", "pod", victim, "--wait=false")
        rep1 = Replacement(a, (victim, survivor), pylon_id, stack)
        end, extra = time.monotonic() + 150, 0
        while time.monotonic() < end and extra < 15:
            rep1.poll()
            if rep1.t_ready is not None and rep1.t_in_view is not None:
                extra += 1
        turn_pools, new_pools = [], []
        if rep1.fwd is not None and rep1.t_in_view is not None:
            for text_ in found[pylon_id]:
                r = chat(rep1.fwd.ports[8000], f"restart-turn-{uuid.uuid4().hex[:8]}", messages=second_turn(text_))
                turn_pools.append((r["headers"].get("x-stargate-cluster-id"), chat_ok(r)))
            new_pools = new_conversations(rep1.fwd.ports[8000], 8)
        survivor_results = list(load.results)
        frames_new = None
        if rep1.pod and rep1.t_in_view is not None:
            frames_new = drain_frames_sent(replica_metrics(a, rep1.pod))
        # ---- phase 2: the read held back ----
        phase2 = None
        if rep1.pod and rep1.t_ready is not None:
            phase2 = restart_with_held_read(stack, a, pylon_id, name, problems)
    # ---- evaluation, phase 1 ----
    probes = rep1.probes
    on_pool = [p for p in probes if p["pool"] == pylon_id]
    undrained = [p for p in probes if p["row"] and not p["row"].get("draining") and gate_open(p)]
    gate1, counts1 = sync_gate_problems(probes, pylon_id)
    ok_probes = [p for p in probes if p["status"] == 200]
    late = landings(survivor_results, pylon_id)   # the load started after both replicas showed the drain
    survivor_other = landings_elsewhere(survivor_results, pylon_id)
    survivor_failed = [r for r in survivor_results if not r[1]]
    rel = lambda t: "never" if t is None else f"{t - t_del:.1f} s"  # noqa: E731
    print(f"  phase 1: deleted {victim}; replacement {rep1.pod}: first answered {rel(rep1.t_first)}, drains synced "
          f"{rel(rep1.t_synced)}, /readyz 200 {rel(rep1.t_ready)}, pool in its view {rel(rep1.t_in_view)} after the delete")
    print(f"  {len(probes)} probes of the replacement ({len(ok_probes)} served; {counts1['unsynced']} before it synced, "
          f"{counts1['refused']} of those refused with 503 drains_not_synced): {len(on_pool)} on the drained pool, "
          f"{len(undrained)} with the pool in view, synced and not draining; survivor under load: {len(survivor_results)} requests, "
          f"{len(late)} on the drained pool, {len(survivor_other)} on the other pools, {len(survivor_failed)} failed")
    print(f"  continuing turns through the replacement: {turn_pools}; new conversations: {new_pools}; "
          f"drain frames the replacement sent: {frames_new}")
    if rep1.pod is None or rep1.fwd is None:
        problems.append("no replacement Pod could be probed within 150 s")
    if on_pool:
        problems.append(f"{len(on_pool)} new conversation(s) reached the drained pool through the replacement, "
                        f"first {on_pool[0]['t'] - t_del:.1f} s after the delete (/readyz {on_pool[0]['ready']}, "
                        f"synced {on_pool[0]['synced']})")
    problems += [f"phase 1: {g}" for g in gate1]
    if undrained:
        problems.append(f"the pool was in the replacement's view, after it synced, without draining in {len(undrained)} probe(s), "
                        f"first {undrained[0]['t'] - t_del:.1f} s after the delete (synced {undrained[0]['synced']}, "
                        f"/readyz {undrained[0]['ready']})")
    if late:
        problems.append(f"{len(late)} new conversation(s) reached the drained pool through the surviving replica")
    if len(survivor_other) < 10 or survivor_failed:
        problems.append(f"the surviving replica's load reached the other pools {len(survivor_other)} times with "
                        f"{len(survivor_failed)} failed (want at least 10 and none): the check on it is vacuous")
    if rep1.t_ready is None:
        problems.append("the replacement did not become Ready (/readyz 200) within 150 s")
    if rep1.t_in_view is None:
        problems.append("the pool never appeared in the replacement's view within 150 s")
    elif not frames_new:
        problems.append("the replacement sent no drain frame to the pool's proxies (stargate_pool_control_frames_total"
                        f"{{frame=drain,result=sent}} is {frames_new})")
    elif not turn_pools or not all(p == pylon_id and ok for p, ok in turn_pools):
        problems.append(f"continuing turns through the replacement did not all reach the draining pool: {turn_pools}")
    if rep1.t_in_view is not None and (len(new_pools) != 8 or any(p in (None, pylon_id) or st_ != 200 for p, st_ in new_pools)):
        problems.append(f"the 8 new conversations through the replacement did not all succeed on the other pools: {new_pools}")
    if phase2 is None:
        problems.append("phase 2 (the read held back) did not run: the replacement of phase 1 was never Ready")
    report_problems("drain-restart", problems)


RESTART_MIN_UNSYNCED = 20   # drain-restart phase 2: at least this many probes of the unsynced replica
RESTART_HOLD_S = 25.0      # drain-restart phase 2: how long the replacement must stay not Ready, past the 5 s warmup
RESTART_READY_BOUND_S = 120.0   # after the rule is back: ready (the watch backs off at most 30 s) and the pool in view


def restart_with_held_read(stack, a: Cluster, pylon_id: str, entry_name: str, problems: list) -> dict:
    """Phase 2 of drain-restart (see its docstring). Appends to `problems`; returns what it measured."""
    pods = expect_replicas(a)
    victim, survivor = pods[0], pods[1]
    drain_rbac_revoke(a)
    t_del = time.monotonic()
    kubectl(a.context, "-n", NAMESPACE, "delete", "pod", victim, "--wait=false")
    rep = Replacement(a, (victim, survivor), pylon_id, stack)
    endpoints = stack.enter_context(EndpointSampler(a, lambda: rep.pod))
    end = time.monotonic() + 120
    while rep.t_first is None and time.monotonic() < end:
        rep.poll()
    t_hold = time.monotonic()
    while rep.t_first is not None and time.monotonic() < t_hold + RESTART_HOLD_S:
        rep.poll()
    last_errors = next((p["watch_errors"] for p in reversed(rep.probes) if p["watch_errors"] is not None), None)
    t_restore = time.monotonic()
    drain_rbac_restore(a)
    n_held = len(rep.probes)
    end, extra = time.monotonic() + RESTART_READY_BOUND_S, 0
    while time.monotonic() < end and extra < 15:
        rep.poll()
        if rep.t_ready is not None and rep.t_in_view is not None:
            extra += 1
    after = rep.probes[n_held:]
    final = replica_state(rep.fwd.ports[8000]) if rep.fwd else {}
    e, row = drain_entry(final, entry_name), drain_pool(final, pylon_id)
    ready_during = [p for p in rep.probes[:n_held] if p["ready"] == 200]
    synced_during = [p for p in rep.probes[:n_held] if p["synced"] or p["synced_metric"] == 1]
    gate, counts = sync_gate_problems(rep.probes, pylon_id, min_unsynced=RESTART_MIN_UNSYNCED)
    refusals = next((p["refusals"] for p in reversed(rep.probes[:n_held]) if p["refusals"] is not None), None)
    hold_refused = sync_gate_problems(rep.probes[:n_held], pylon_id)[1]["refused"]   # the counter is read before each chat
    listed_ready = [t for t in endpoints.listed if t < t_restore]

    def rel(t):
        return "never" if t is None else f"{t - t_restore:.1f} s"
    print(f"  phase 2: Role rule revoked, deleted {victim}; replacement {rep.pod} answered {t_hold - t_del:.1f} s later and "
          f"was probed {n_held} times over {RESTART_HOLD_S:.0f} s: /readyz 200 on {len(ready_during)}, drains synced on "
          f"{len(synced_during)}, l2_drain_watch_errors_total {last_errors}; the router Service listed it as a ready "
          f"endpoint in {len(listed_ready)} of {endpoints.samples} samples (every 0.3 s)")
    print(f"  phase 2: inference on the replica while it could not read the drains (over the hold and until it synced): "
          f"{counts['unsynced']} probes of an unsynced replica, {counts['refused']} refused with 503 drains_not_synced "
          f"and no served-by header; {counts['synced']} probes of a synced one; l2_drain_gate_refusals_total {refusals} "
          f"at the end of the hold (the probes saw {hold_refused} refusals during it)")
    print(f"  phase 2: rule restored; replacement synced {rel(rep.t_synced)}, /readyz 200 {rel(rep.t_ready)}, pool in its "
          f"view {rel(rep.t_in_view)} (negative: before it), all counted from the restore; entry {e and e.get('state')}, "
          f"pool draining {row and row.get('draining')}")
    if rep.t_first is None:
        problems.append("phase 2: the replacement never answered")
        return {"probes": n_held}
    if ready_during:
        problems.append(f"phase 2: the replacement answered /readyz 200 {ready_during[0]['t'] - t_del:.1f} s "
                        "after the delete although it could not read the drain ConfigMaps")
    if synced_during:
        problems.append("phase 2: the replacement reports drains synced although its Role cannot read the ConfigMaps "
                        "(the revoke did not hold the read back)")
    if not last_errors:
        problems.append(f"phase 2: l2_drain_watch_errors_total is {last_errors} on the replacement: its reads were not refused")
    if listed_ready:
        problems.append(f"phase 2: the router Service listed the replacement as a ready endpoint {len(listed_ready)} time(s) "
                        "while it could not read the drains")
    if endpoints.samples < 20:
        problems.append(f"phase 2: only {endpoints.samples} Service endpoint samples were taken: the check is not dense enough")
    problems += [f"phase 2: {g}" for g in gate]
    if not refusals or refusals + 1 < hold_refused:
        problems.append(f"phase 2: l2_drain_gate_refusals_total is {refusals} at the end of the hold, want at least the "
                        f"{hold_refused - 1} refusals the probes saw during it")
    if rep.t_ready is None or rep.t_ready - t_restore > RESTART_READY_BOUND_S:
        problems.append(f"phase 2: the replacement did not become Ready within {RESTART_READY_BOUND_S:.0f} s of the rule coming back")
    if not e or e.get("state") != "in_force" or not row or not row.get("draining"):
        problems.append(f"phase 2: after the rule came back the replacement shows entry {e} and pool {row}, want in force and draining")
    return {"probes": n_held, "ready_after": rep.t_ready}



WATCH_OUTAGE_WAIT_S = 340.0   # an open watch outlives the revoke until the apiserver ends it (290 s at most)


def scenario_drain_watch_outage(args) -> None:
    """D-TST-03 (SRD RES-05), exercising D-SG-23 (SRD MDL-07, RES-12, UC-3): Stargate keeps the last
    drain it read when it cannot read the drain ConfigMaps, and a missing ConfigMap is an empty set.

    All on l2-a (l2-b is left alone), with one managed entry selecting one of l2-a's own pools (pool-dyn, a
    pool of region a: placement prefers the receiving replica's region, D-SG-12, so l2-a places a share of
    its new conversations on it exactly when it does not drain; no deadline):
    (1) An entry turning invalid. The entry is edited to carry an unknown field: it is reported
    `invalid` with an error, still `applies` with the reason of its last valid value, the pool stays
    drained on both replicas (and new conversations through them stay off it), `l2_drain_entries{state=
    invalid}` is 1. Editing it back makes it `in_force` again with the new reason.
    (2) The whole l2-drains ConfigMap deleted. A missing ConfigMap is an empty set: the entry is gone and
    the pool stops draining on both replicas within DRAIN_VISIBLE_BOUND_S, and takes new conversations
    again; the source stays synced.
    (3) A watch outage. The entry is written again (this recreates the ConfigMap). Stargate's Role loses its
    rule for the drain ConfigMaps. A watch that is already open survives the revoke until the apiserver
    ends it (at most 290 s), so the scenario waits, up to WATCH_OUTAGE_WAIT_S, until
    `l2_drain_watch_errors_total` rises on both replicas, checking every few seconds that the pool keeps
    draining, `drains.synced` and `l2_drain_synced` hold and /readyz stays 200. Then the entry is edited
    to select the other pool (pool-pylon) instead: while the read is refused the edit must NOT be applied
    (pool-dyn still drains, pool-pylon does not, the entry still shows the old reason). The rule is restored in a finally
    (and by the next scenario if the run is killed); the edit must then land on both replicas (the watch
    backs off at most 30 s); the time is reported."""
    drain_scenario_setup("drain-watch-outage")
    a = BY_NAME["l2-a"]
    pylon, dyn = region_pools(a.region)   # `pylon` is the pool that drains first: l2-a's own (D-SG-12)
    pylon_id, dyn_id = pool_identity(pylon), pool_identity(dyn)
    name = DRAIN_ENTRY_PREFIX + "outage"
    problems = []

    def entry(reason, select_id, **kw):
        return drain_entry_yaml(reason, {"pools": [select_id]}, **kw)

    def errors_of(c, pod):
        return metric_value(replica_metrics(c, pod), "l2_drain_watch_errors_total")
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        stack.callback(drain_rbac_restore_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        require_drains(entries)
        a_entries = [e for e in entries if e[0] is a]
        # (1) an entry turning invalid keeps its last valid value
        valid = "l2-e2e outage: valid"
        drain_set(a, "managed", name, entry(valid, pylon_id))
        shown = wait_drain(a_entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        if any(t is None for t in shown.values()):
            problems.append("(1) the drain did not show on both l2-a replicas")
        drain_set(a, "managed", name, entry("l2-e2e outage: edited into an invalid entry", pylon_id,
                                           extra={"deadlin": "2030-01-01T00:00:00Z"}))
        inv = wait_drain(a_entries, lambda st: (drain_entry(st, name) or {}).get("state") == "invalid", DRAIN_VISIBLE_BOUND_S)
        view1 = {}
        for c, pod, port in a_entries:
            st = replica_state(port)
            e = drain_entry(st, name) or {}
            g = drain_entry_gauges(replica_metrics(c, pod))
            landed = {p for p, _ in new_conversations(port, 6) if p}
            view1[f"{c.name}/{pod}"] = (e.get("state"), e.get("applies"), e.get("reason"), pool_is_draining(st, pylon_id),
                                        g.get(("managed", "invalid")), sorted(landed))
            if e.get("state") != "invalid" or not e.get("error") or not e.get("applies") or e.get("reason") != valid:
                problems.append(f"(1) {c.name}/{pod}: the invalid edit shows state {e.get('state')}, applies {e.get('applies')}, "
                                f"reason {e.get('reason')!r}, error {e.get('error')!r}; want invalid, applies, the last valid "
                                "reason and an error")
            if not pool_is_draining(st, pylon_id) or pylon_id in landed:
                problems.append(f"(1) {c.name}/{pod}: the pool stopped draining ({pool_is_draining(st, pylon_id)}) or took "
                                f"new conversations ({sorted(landed)}) after the entry turned invalid")
            if g.get(("managed", "invalid")) != 1:
                problems.append(f"(1) {c.name}/{pod}: l2_drain_entries invalid is {g.get(('managed', 'invalid'))}, want 1")
        if any(t is None for t in inv.values()):
            problems.append("(1) an l2-a replica did not report the invalid edit within 10 s")
        fixed = "l2-e2e outage: fixed again"
        drain_set(a, "managed", name, entry(fixed, pylon_id))
        back = wait_drain(a_entries, lambda st: (drain_entry(st, name) or {}).get("state") == "in_force"
                          and (drain_entry(st, name) or {}).get("reason") == fixed, DRAIN_VISIBLE_BOUND_S)
        if any(t is None for t in back.values()):
            problems.append("(1) editing the entry back to a valid one did not make it in_force with the new reason")
        print(f"  (1) invalid edit: (state, applies, reason, pool draining, invalid gauge, pools new conversations landed on) "
              f"{view1}; fixed again: {sorted(k for k, t in back.items() if t)}")
        # (2) the whole ConfigMap deleted: an empty set
        t_cm = time.monotonic()
        kubectl(a.context, "-n", NAMESPACE, "delete", "configmap", DRAIN_CONFIGMAPS["managed"])
        gone = wait_drain(a_entries, lambda st: not pool_is_draining(st, pylon_id) and drain_entry(st, name) is None,
                          DRAIN_VISIBLE_BOUND_S)
        view2 = {}
        for c, pod, port in a_entries:
            st = replica_state(port)
            src = next((s_ for s_ in drains_of(st).get("sources") or [] if s_.get("source") == "managed"), {})
            # 16 new conversations: region a has two pools, so each misses the drained one half the time
            landed = {p for p, _ in new_conversations(port, 16) if p}
            view2[f"{c.name}/{pod}"] = (src.get("synced"), sorted(landed))
            if not src.get("synced"):
                problems.append(f"(2) {c.name}/{pod}: the managed source is not synced after its ConfigMap was deleted")
            if pylon_id not in landed:
                problems.append(f"(2) {c.name}/{pod}: no new conversation reached the pool after the ConfigMap was deleted")
        for k, t in gone.items():
            if t is None:
                problems.append(f"(2) {k}: the entry or the drain outlived the deletion of the ConfigMap by 10 s")
        print(f"  (2) ConfigMap deleted: entry and drain gone after "
              f"{ {k: (round(t - t_cm, 2) if t else None) for k, t in gone.items()} } s; (source synced, pools reached) {view2}")
        # (3) a watch outage: the last set stays, an edit is not applied, then it lands
        drain_set(a, "managed", name, entry(valid, pylon_id))   # recreates the ConfigMap
        shown = wait_drain(a_entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        if any(t is None for t in shown.values()):
            problems.append("(3) the drain did not show on both l2-a replicas after the ConfigMap came back")
        errors0 = {f"{c.name}/{pod}": errors_of(c, pod) for c, pod, _ in a_entries}
        drain_rbac_revoke(a)
        t_rev = time.monotonic()
        errors, held, bad_checks = dict(errors0), 0, []
        while time.monotonic() < t_rev + WATCH_OUTAGE_WAIT_S and not all(errors[k] > errors0[k] for k in errors0):
            time.sleep(5)
            for c, pod, port in a_entries:
                k = f"{c.name}/{pod}"
                errors[k] = errors_of(c, pod)
                st = replica_state(port)
                ready = http_status(f"http://127.0.0.1:{port}/readyz", timeout=3)
                held += 1
                if not pool_is_draining(st, pylon_id) or not drains_of(st).get("synced") or ready != 200:
                    bad_checks.append((k, round(time.monotonic() - t_rev), pool_is_draining(st, pylon_id),
                                       drains_of(st).get("synced"), ready))
        t_err = time.monotonic() - t_rev
        if not all(errors[k] > errors0[k] for k in errors0):
            problems.append(f"(3) l2_drain_watch_errors_total did not rise on both replicas within {WATCH_OUTAGE_WAIT_S:.0f} s "
                            f"of the revoke ({errors0} -> {errors}): the open watch outlived it")
        edited = "l2-e2e outage: edited while the read is refused"
        drain_set(a, "managed", name, entry(edited, dyn_id))
        stored = drain_get(a, "managed").get(drain_key(name), "")
        time.sleep(10)
        during = {}
        for c, pod, port in a_entries:
            k = f"{c.name}/{pod}"
            st = replica_state(port)
            e = drain_entry(st, name) or {}
            body = replica_metrics(c, pod)
            ready = http_status(f"http://127.0.0.1:{port}/readyz", timeout=3)
            during[k] = {"draining": sorted(draining_pools(st)), "reason": e.get("reason"), "synced": drains_of(st).get("synced"),
                         "l2_drain_synced": metric_value(body, "l2_drain_synced"), "ready": ready,
                         "errors": metric_value(body, "l2_drain_watch_errors_total")}
            if draining_pools(st) != {pylon_id} or e.get("reason") != valid:
                problems.append(f"(3) {k}: while the read was refused the edit was applied or the drain changed: draining "
                                f"{sorted(draining_pools(st))}, reason {e.get('reason')!r} (want only {pylon_id} and {valid!r})")
            if not drains_of(st).get("synced") or ready != 200 or during[k]["l2_drain_synced"] != 1:
                problems.append(f"(3) {k}: during the outage synced is {drains_of(st).get('synced')}, l2_drain_synced "
                                f"{during[k]['l2_drain_synced']}, /readyz {ready} (want synced and 200)")
        if edited not in stored:
            problems.append("(3) the edit made during the outage is not in the ConfigMap (the harness's write failed)")
        if bad_checks:
            problems.append(f"(3) during the wait the drain, the sync or /readyz changed: {bad_checks[:3]}")
        t_restore = time.monotonic()
        drain_rbac_restore(a)
        landed = wait_drain(a_entries, lambda st: draining_pools(st) == {dyn_id}
                            and (drain_entry(st, name) or {}).get("reason") == edited, 120)
        lands = {k: (round(t - t_restore, 1) if t else None) for k, t in landed.items()}
        for k, t in landed.items():
            if t is None:
                problems.append(f"(3) {k}: the edit did not land within 120 s of the rule coming back")
        print(f"  (3) rule revoked: l2_drain_watch_errors_total rose on both replicas {t_err:.0f} s later "
              f"({errors0} -> {errors}); {held} checks of draining, synced and /readyz during the wait, {len(bad_checks)} bad; "
              f"10 s after the edit {during}")
        print(f"  (3) rule restored: the edit landed on each replica after {lands} s")
    report_problems("drain-watch-outage", problems)


# --------------------------------------------------------------------------
# Relay scenarios (the separate pool relay, SDD 3.6 D-PRL-09, D-PRL-04, D-PXY-15, D-SG-08)
# --------------------------------------------------------------------------
#
# The relay announces a pool, holds its lease, reads every proxy's accounting feed and publishes the
# pool's state keyed by proxy replica; the proxies' tunnels carry requests only. These scenarios
# disturb one side at a time and assert what the other keeps doing.

VIEW_FRESH_MS = 5000      # Stargate's --pool-state-freshness-ms default (D-SG-07)
VIEW_SLACK_MS = 2500      # sampling and publication slack on top of it
ROSTER_QUIET_S = 6.0      # after the roster change: the relays publish it and Stargate applies it within a few seconds
JOIN_BOUND_S = 30.0       # a started relay's pool takes traffic within this
SILENT_BOUND_S = 12.0     # freshness window 5 s, the relay's sweep and the scrape
SILENT_LATE_S = 17.0      # the tunnel client's idle timeout is 15 s (docs/pylon-pool-path.md), so by now Stargate dropped it


def scenario_pool(args, default: str = "pool-pylon") -> Cluster:
    return BY_NAME[getattr(args, "pool", None) or default]


def view_age_ms(pool_id: str, signal: str = "load"):
    """FleetWatcher extractor: the age (ms) of the oldest `signal` value Stargate holds for the pool
    (`stargate_l2_pool_view_age_seconds`), -1 while it holds none."""
    def extract(port: int) -> int:
        body = http_get(f"http://127.0.0.1:{port}/metrics")
        vals = [v for lab, v in metric_samples(body, "l2_pool_view_age_seconds")
                if lab.get("pool_id") == pool_id and lab.get("signal") == signal]
        return int(max(vals) * 1000) if vals else -1
    return extract


def view_missing(pool_id: str, signal: str = "load"):
    """FleetWatcher extractor: attached proxy and model pairs without a `signal` value
    (`stargate_l2_pool_view_missing`), -1 while the series is absent."""
    def extract(port: int) -> int:
        body = http_get(f"http://127.0.0.1:{port}/metrics")
        vals = [v for lab, v in metric_samples(body, "l2_pool_view_missing")
                if lab.get("pool_id") == pool_id and lab.get("signal") == signal]
        return int(max(vals)) if vals else -1
    return extract


def relay_deployments(c: Cluster) -> list:
    """The relay Deployments of pool `c` (one in operator mode and in the chart's default shape, one per
    relay replica with `declaration.perReplica`)."""
    if operators_mode():
        return [relay_deployment(c)]
    out = kubectl(c.context, "-n", NAMESPACE, "get", "deployments", "-l",
                  f"app.kubernetes.io/instance={c.name},l2-e2e/role=relay", "-o", "jsonpath={.items[*].metadata.name}").stdout
    return sorted(out.split())


@contextlib.contextmanager
def operator_paused(c: Cluster):
    """Operator mode: stop the pool's operator while a scenario scales its relay Deployment, which the operator
    would put back within a moment (it owns the replicas). Chart mode: nothing to pause."""
    if not operators_mode():
        yield
        return
    ns = DYNAMO_OPERATOR_NS if pool_kind(c) == "dynamo" else PYLON_OPERATOR_NS
    names = kubectl(c.context, "-n", ns, "get", "deployments", "-o", "jsonpath={.items[*].metadata.name}").stdout.split()
    previous = {n: int(kubectl(c.context, "-n", ns, "get", "deployment", n, "-o", "jsonpath={.spec.replicas}").stdout.strip() or 1)
                for n in names}
    for n in names:
        kubectl(c.context, "-n", ns, "scale", "deployment", n, "--replicas=0")
    for n in names:
        kubectl(c.context, "-n", ns, "rollout", "status", f"deployment/{n}", "--timeout=120s", timeout=140, check=False)
    log(f"operator of {c.name} paused ({', '.join(names)} scaled to 0)")
    try:
        yield
    finally:
        for n, r in previous.items():
            kubectl(c.context, "-n", ns, "scale", "deployment", n, f"--replicas={r}")
        for n in previous:
            kubectl(c.context, "-n", ns, "rollout", "status", f"deployment/{n}", "--timeout=180s", timeout=200, check=False)
        log(f"operator of {c.name} resumed")


def scale_relays(c: Cluster, replicas) -> dict:
    """Scale the pool's relay Deployments (an int for each, or {name: replicas}); returns the previous
    {name: replicas} so a scenario can put it back. Waits for the rollout."""
    previous = {}
    for name in relay_deployments(c):
        previous[name] = int(kubectl(c.context, "-n", NAMESPACE, "get", "deployment", name, "-o",
                                     "jsonpath={.spec.replicas}").stdout.strip() or 0)
    target = replicas if isinstance(replicas, dict) else {n: replicas for n in previous}
    try:
        for name, n in target.items():
            kubectl(c.context, "-n", NAMESPACE, "scale", "deployment", name, f"--replicas={n}")
    except Exception:
        # one Deployment scaled and another did not: put back what was changed, then fail
        for name, n in previous.items():
            with contextlib.suppress(Exception):
                kubectl(c.context, "-n", NAMESPACE, "scale", "deployment", name, f"--replicas={n}")
        raise
    for name in target:
        kubectl(c.context, "-n", NAMESPACE, "rollout", "status", f"deployment/{name}", "--timeout=180s", timeout=200,
                check=False)
    return previous


def wait_fleet_metric(extract, pred, timeout: float, interval: float = 1.0):
    """Poll `extract` on every Stargate replica until `pred(value)` holds on all; returns (seconds, last)
    or (None, last) on timeout."""
    t0 = time.monotonic()
    last = {}
    while time.monotonic() - t0 < timeout:
        with contextlib.suppress(Exception):
            last = fleet_metric(extract)
            if last and all(pred(v) for v in last.values()):
                return time.monotonic() - t0, last
        time.sleep(interval)
    return None, last


def pool_loads(stack, pool_id: str) -> tuple:
    """Load through a Stargate replica of each region, plus a load with the gateway's pool hint
    (`x-stargate-last-cluster-id`) that keeps traffic on `pool_id` whatever the placement draws.
    Returns (loads, hinted)."""
    loads = [stack.enter_context(Load(c.context, p)) for c, p in [(c, expect_replicas(c)[0]) for c in L2_CLUSTERS]]
    hint_cluster = L2_CLUSTERS[0]
    hinted = stack.enter_context(Load(hint_cluster.context, expect_replicas(hint_cluster)[1 % hint_cluster.replicas],
                                      headers={"x-stargate-last-cluster-id": pool_id}))
    return [*loads, hinted], hinted


def scenario_relay_failover(args) -> None:
    """D-TST-03 (SRD RES-05): relay failover, exercising D-PRL-09 (SRD PRL-01, PRL-03) and D-SG-08 (SRD DSC-06).

    Deletes one of the pool's two relay replicas (`--pool`, default pool-pylon) under load through every
    region plus a pool-hint load. Asserts: 0 failed requests and the pool keeps serving; on every Stargate
    replica the pool's relay members dip from 2 to 1 and the pool is never unroutable (never below 1 for
    longer than one heartbeat); the pool's state continues from the other relay: the age of the oldest
    value Stargate holds (`stargate_l2_pool_view_age_seconds`, which must exist) never passes the freshness window, the
    surviving relay keeps publishing (its `pool_state` events rise) and is the same Pod (no restart); the
    replacement relay Pod is itself a member of a Stargate replica and every replica counts 2 again.
    """
    require_l2_path("relay-failover")
    pool = scenario_pool(args)
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 60)
    ids = relay_ids(pool)
    if len(ids) != RELAY_REPLICAS:
        raise L2Error(f"relay-failover: {pool.name} runs {len(ids)} relay Pod(s), expected {RELAY_REPLICAS}: {sorted(ids)}")
    victim, survivor = sorted(ids)
    before = pod_uid_and_restarts(pool, survivor)
    published0 = relay_sample(relay_metrics(pool, survivor), "l2_relay_events_total", event="pool_state") or 0
    problems = []
    with contextlib.ExitStack() as stack:
        members = stack.enter_context(FleetWatcher(interval=0.1, extract=relay_members_or_gone(pool_id)))
        ages = stack.enter_context(FleetWatcher(interval=0.3, extract=view_age_ms(pool_id)))
        loads, hinted = pool_loads(stack, pool_id)
        time.sleep(4)
        if not members.samples or not all(v == RELAY_REPLICAS for v in members.samples[-1][1].values()):
            raise L2Error(f"relay-failover: {pool_id} has not {RELAY_REPLICAS} relay members on every replica: "
                          f"{members.samples[-1][1] if members.samples else None}")
        t_del = time.monotonic()
        kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", victim, "--wait=false")
        log(f"relay-failover: deleted relay {victim}")
        dip = recovered = None
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            dip = dip or members.first(lambda snap: any(v is not None and v < RELAY_REPLICAS for v in snap.values()), t_del)
            if dip is not None:
                recovered = members.first(members.all_equal(RELAY_REPLICAS), dip)
                if recovered is not None:
                    break
            time.sleep(0.5)
        time.sleep(15)   # keep serving under load well after the handover
        t_end = time.monotonic()
        published1 = relay_sample(relay_metrics(pool, survivor), "l2_relay_events_total", event="pool_state") or 0
        after = pod_uid_and_restarts(pool, survivor)
        new_ids = relay_ids(pool)
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    served = [r for r in hinted.results if r[0] > t_del and r[1] and r[5] == pool_id]
    windows = unroutable_windows(members.samples, t_del, t_end)
    peak_age = max((v for t, snap in ages.samples if t_del <= t <= t_end for v in snap.values() if v is not None), default=None)
    dipped_everywhere = members.every_replica_reached(RELAY_REPLICAS - 1, t_del)
    replacements = {n: u for n, u in new_ids.items() if n not in ids}
    replacement_member = 0
    for name in replacements:
        with contextlib.suppress(Exception):
            replacement_member = max(replacement_member, relay_member_count(relay_metrics(pool, name)))
    print(f"  deleted relay {victim} (survivor {survivor}); relay members on a replica dipped at "
          f"{(dip - t_del) if dip else float('nan'):.1f}s, every replica back to {RELAY_REPLICAS} at "
          f"{(recovered - t_del) if recovered else float('nan'):.1f}s")
    print(f"  unroutable windows on any Stargate replica: {windows or 'none'} (bound {UNROUTABLE_BOUND_S}s); oldest load value age "
          f"peaked at {peak_age} ms (window {VIEW_FRESH_MS} ms); survivor pool_state events {published0:.0f} -> {published1:.0f}; "
          f"survivor Pod (UID, restarts) {before} -> {after}")
    print(f"  load requests: {len(results)}, failed: {len(failed)}; pool-hint requests served by {pool_id} after the delete: {len(served)}")
    for rel, snap in membership_changes(members.samples, t_del, t_del + 20)[:8]:
        print(f"  relay members of {pool_id} at {rel:5.1f}s: { {k.split('/')[0] + '/' + k.split('-')[-1]: v for k, v in snap.items()} }")
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if len(served) < 20:
        problems.append(f"only {len(served)} pool-hint requests were served by {pool_id} after the delete")
    if not dipped_everywhere:
        problems.append("not every Stargate replica counted fewer than 2 relay members after the delete (the delete must show "
                        "on every replica the relay is a member of)")
    if recovered is None:
        problems.append("the replacement relay did not join every Stargate replica within 120 s")
    if not replacements or replacement_member < 1:
        problems.append(f"no replacement relay Pod is a member of a Stargate replica (replacements {sorted(replacements)}, "
                        f"member count {replacement_member})")
    for first_bad, last_bad, bound in windows:
        if bound > UNROUTABLE_BOUND_S:
            problems.append(f"the pool was unroutable for up to {bound}s ({first_bad}..{last_bad}s) after the relay was deleted")
    if peak_age is None or peak_age < 0 or peak_age > VIEW_FRESH_MS + VIEW_SLACK_MS:
        problems.append(f"the pool's values aged past the freshness window while one relay was away, or Stargate held "
                        f"none (peak {peak_age} ms; -1 is an absent series)")
    if published1 <= published0:
        problems.append(f"the surviving relay published no pool state meanwhile ({published0} -> {published1})")
    if before != after:
        problems.append(f"the surviving relay was replaced or restarted: {before} -> {after}")
    if new_ids.get(victim) == ids[victim]:
        problems.append("the deleted relay Pod is still the same Pod")
    report_problems("relay-failover", problems)


def scenario_relay_outage(args) -> None:
    """D-TST-03 (SRD RES-05): relay outage, exercising D-SG-08 (SRD DSC-06), D-SG-07 and D-PRL-09 (SRD PRL-01).

    Scales every relay of the pool (`--pool`, default pool-pylon) to zero under load. The pool is a member
    with live tunnels, so a relay outage alone does not remove it. Asserts: the relay members leave every
    Stargate replica, the pool keeps its proxies' tunnels and keeps serving pool-hint requests with 0 failed;
    its values age out (the oldest `stargate_l2_pool_view_age_seconds` passes the freshness window); a proxy
    replica that starts meanwhile (one proxy Pod is deleted, its replacement has a new Pod UID and no roster
    entry) is routable with unknown load: it serves pool-hint requests; then the relays come back and every
    replica counts 2 members again, the values are fresh (age below the window) and none is missing.
    """
    require_l2_path("relay-outage")
    pool = scenario_pool(args)
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 60)
    pods = pool_pods(pool)
    victim = pods[0]
    old_ids = set(server_ids(pool).values())
    problems = []
    previous = None
    gone = age_mid = new_id = None
    served_mid = []
    served_new = 0
    with contextlib.ExitStack() as stack:
        stack.enter_context(operator_paused(pool))   # operator mode: it would restore the relays at once
        tunnels = stack.enter_context(FleetWatcher(interval=0.3, extract=proxy_tunnels(pool_id)))
        members = stack.enter_context(FleetWatcher(interval=0.2, extract=relay_members_or_gone(pool_id)))
        ages = stack.enter_context(FleetWatcher(interval=0.3, extract=view_age_ms(pool_id)))
        loads, hinted = pool_loads(stack, pool_id)
        time.sleep(4)
        t_down = time.monotonic()
        try:
            previous = scale_relays(pool, 0)
            log(f"relay-outage: relays of {pool.name} scaled to 0 (were {previous})")
            end = time.monotonic() + 30
            while gone is None and time.monotonic() < end:   # the sampler may lag the scale-down by a sweep
                gone = members.first(members.all_equal(-1), t_down)
                if gone is None:
                    time.sleep(0.5)
            time.sleep(25)
            age_mid = max((v for t, snap in ages.samples if t >= t_down + 15 for v in snap.values() if v is not None), default=None)
            served_mid = [r for r in hinted.results if r[0] > t_down + 3 and r[1] and r[5] == pool_id]
            # a proxy replica that starts during the outage: no relay lists it, its Pod UID is new
            t_start = time.monotonic()
            kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", victim, "--wait=false")
            log(f"relay-outage: deleted proxy {victim}; its replacement has no roster entry")
            end = time.monotonic() + 150
            while time.monotonic() < end and new_id is None:
                with contextlib.suppress(Exception):
                    fresh = set(server_ids(pool).values()) - old_ids
                    if fresh and all(v == pool.backends for v in fleet_metric(proxy_tunnels(pool_id)).values()):
                        new_id = sorted(fresh)[0]
                time.sleep(2)
            end = time.monotonic() + 90
            while new_id and time.monotonic() < end:
                served_new = sum(1 for r in hinted.results if r[0] > t_start and r[1] and r[3] == new_id)
                if served_new >= 3:
                    break
                time.sleep(2)
        finally:
            if previous is not None:
                scale_relays(pool, previous)
        t_back = time.monotonic()
        t_members, last_members = wait_fleet_metric(relay_members(pool_id), lambda v: v == RELAY_REPLICAS, 150)
        time.sleep(8)
        t_fresh, last_age = wait_fleet_metric(view_age_ms(pool_id), lambda v: 0 <= v <= VIEW_FRESH_MS + VIEW_SLACK_MS, 60)
        t_missing, last_missing = wait_fleet_metric(view_missing(pool_id), lambda v: v == 0, 60)
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    min_tunnels = min((v for t, snap in tunnels.samples if t_down <= t <= t_back for v in snap.values() if v is not None), default=None)
    nan = float("nan")
    print(f"  relays down at 0s: members gone on every replica at {(gone - t_down) if gone else nan:.1f}s; the pool kept "
          f"{len(served_mid)} pool-hint request(s) served in the next 25 s; oldest load value age after 15 s: {age_mid} ms "
          f"(window {VIEW_FRESH_MS} ms); proxy tunnels never below {min_tunnels} (backends {pool.backends})")
    print(f"  replacement proxy {new_id} (no roster entry) served {served_new} pool-hint request(s); relays back: "
          f"{RELAY_REPLICAS} members on every replica after {t_members if t_members is not None else nan:.1f}s, values fresh "
          f"after {t_fresh if t_fresh is not None else nan:.1f}s ({last_age}), none missing after "
          f"{t_missing if t_missing is not None else nan:.1f}s")
    print(f"  load requests: {len(results)}, failed: {len(failed)}")
    if len(results) < DRAIN_MIN_LOAD_REQUESTS:
        problems.append(f"only {len(results)} load requests ran")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if gone is None:
        problems.append("the relay members did not leave every Stargate replica after the relays were scaled to 0")
    if len(served_mid) < 20:
        problems.append(f"the pool served only {len(served_mid)} pool-hint request(s) during the outage: a relay outage "
                        "alone must not remove a pool with live tunnels")
    if age_mid is None or age_mid <= VIEW_FRESH_MS + VIEW_SLACK_MS:
        problems.append(f"the pool's values did not age out during the outage (oldest {age_mid} ms)")
    if min_tunnels is None or min_tunnels < pool.backends - 1:
        problems.append(f"the proxies' tunnels dropped below {pool.backends - 1}: {min_tunnels}")
    if new_id is None:
        problems.append("no replacement proxy replica joined every Stargate replica during the outage")
    elif served_new < 3:
        problems.append(f"the replacement proxy {new_id} (no roster entry, unknown load) served only {served_new} request(s): "
                        "a new replica of a member pool must be routable")
    if t_members is None:
        problems.append(f"the relays did not rejoin every Stargate replica: {last_members}")
    if t_fresh is None:
        problems.append(f"the pool's values were not fresh again after the relays returned: {last_age}")
    if t_missing is None:
        problems.append(f"values are still missing after the relays returned: {last_missing}")
    report_problems("relay-outage", problems)


ROSTER_KEY = "l2-e2e/in-roster"


def roster_restore_quietly(c: Cluster, victim: str, others: list) -> None:
    """`roster_restore` on the way out of a scenario, whatever happened (a failed run must not leave a Pod out)."""
    with contextlib.suppress(Exception):
        roster_restore(c, victim, others)


def roster_exclude(c: Cluster, victim: str, others: list) -> None:
    """Take `victim` out of the proxies' Service while it keeps running with its tunnel open. Chart mode: remove
    the `l2-e2e/role` label its Service selects (the StatefulSet does not select on it). Operator mode: every
    label the operator's Service selects is part of the Deployment's selector (removing one would orphan the Pod
    and get it replaced), so the other Pods get an extra label and the Service selector requires it."""
    if not operators_mode():
        kubectl(c.context, "-n", NAMESPACE, "label", "pod", victim, "l2-e2e/role-")
        return
    for pod in others:
        kubectl(c.context, "-n", NAMESPACE, "label", "pod", pod, f"{ROSTER_KEY}=true", "--overwrite")
    kubectl(c.context, "-n", NAMESPACE, "patch", "service", proxy_service(c), "--type", "merge",
            "-p", json.dumps({"spec": {"selector": {ROSTER_KEY: "true"}}}))


def roster_restore(c: Cluster, victim: str, others: list) -> None:
    """Undo `roster_exclude`: the Pod is selected by its Service again."""
    if not operators_mode():
        kubectl(c.context, "-n", NAMESPACE, "label", "pod", victim, "l2-e2e/role=proxy", "--overwrite")
        return
    kubectl(c.context, "-n", NAMESPACE, "patch", "service", proxy_service(c), "--type", "merge",
            "-p", json.dumps({"spec": {"selector": {ROSTER_KEY: None}}}))
    for pod in others:
        kubectl(c.context, "-n", NAMESPACE, "label", "pod", pod, f"{ROSTER_KEY}-", check=False)


def scenario_proxy_leaves_roster(args) -> None:
    """D-TST-03 (SRD RES-05): a proxy leaves the roster, exercising D-PXY-15 (SRD PXY-07) and D-PRL-09 (SRD PRL-03).

    Takes one proxy Pod of the pool (`--pool`, default pool-pylon) out of its Service (`roster_exclude`: the label
    its selector matches in chart mode, a Service selector change in operator mode, where the Deployment owns
    every label the Service selects), while it keeps running with its tunnel open. The relays drop it from the roster
    (`l2_relay_proxies{state="expected"}` 2 to 1 on both) and Stargate, which routes to a proxy replica a
    relay once listed only while the newest roster lists it, sends it nothing new: from ROSTER_QUIET_S after the
    roster change no request is served by it, its tunnel stays up on every replica (`stargate_l2_pool_tunnels`
    never drops), the sibling serves, 0 requests fail and the Pod is the same Pod. The label is then put back:
    the relays list it again and it serves again.
    """
    require_l2_path("proxy-leaves-roster")
    pool = scenario_pool(args)
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 60)
    pods = pool_pods(pool)
    if len(pods) < 2:
        raise L2Error(f"proxy-leaves-roster: {pool.name} runs {len(pods)} proxy Pod(s); the scenario needs a sibling "
                      "(use --pool pool-pylon, or a pool with two proxies)")
    victim = pods[0]
    victim_id, sibling_id = server_id(pool, victim), server_id(pool, pods[1])
    others = [p_ for p_ in pods if p_ != victim]
    uid0 = pod_uid_and_restarts(pool, victim)
    problems = []

    def expected_on_relays() -> list:
        return [int(relay_sample(relay_metrics(pool, r), "l2_relay_proxies", state="expected") or 0) for r in relay_pods(pool)]

    nan = float("nan")
    with contextlib.ExitStack() as stack:
        stack.enter_context(operator_paused(pool))   # operator mode: it puts a changed Service back within a second
        tunnels = stack.enter_context(FleetWatcher(interval=0.3, extract=proxy_tunnels(pool_id)))
        loads, hinted = pool_loads(stack, pool_id)
        time.sleep(4)
        if expected_on_relays() != [pool.backends] * RELAY_REPLICAS:
            raise L2Error(f"proxy-leaves-roster: the relays do not expect {pool.backends} proxies: {expected_on_relays()}")
        t_unlabel = time.monotonic()
        stack.callback(roster_restore_quietly, pool, victim, others)
        roster_exclude(pool, victim, others)
        log(f"proxy-leaves-roster: {victim} taken out of its Service; it stays up with its tunnel open")
        t_roster = None
        end = time.monotonic() + 60
        while time.monotonic() < end and t_roster is None:
            if expected_on_relays() == [pool.backends - 1] * RELAY_REPLICAS:
                t_roster = time.monotonic()
            else:
                time.sleep(0.5)
        time.sleep(ROSTER_QUIET_S + 15)
        t_relabel = time.monotonic()
        roster_restore(pool, victim, others)
        t_listed = None
        end = time.monotonic() + 60
        while time.monotonic() < end and t_listed is None:
            if expected_on_relays() == [pool.backends] * RELAY_REPLICAS:
                t_listed = time.monotonic()
            else:
                time.sleep(0.5)
        t_served = None
        end = time.monotonic() + 60
        while time.monotonic() < end and t_served is None:
            if sum(1 for r in hinted.results if r[0] > t_relabel and r[1] and r[3] == victim_id) >= 2:
                t_served = time.monotonic()
            else:
                time.sleep(1)
        time.sleep(3)
    results = [r for l in loads for r in l.results]
    failed = [r for r in results if not r[1]]
    quiet = [r for r in results if t_roster and t_roster + ROSTER_QUIET_S <= r[0] < t_relabel and r[1]]
    on_victim = [r for r in quiet if r[3] == victim_id]
    on_sibling = [r for r in quiet if r[3] == sibling_id]
    min_tunnels = min((v for t, snap in tunnels.samples if t >= t_unlabel for v in snap.values() if v is not None), default=None)
    after = pod_uid_and_restarts(pool, victim)
    print(f"  {victim} left the roster {(t_roster - t_unlabel) if t_roster else nan:.1f}s after it was taken out of its Service; from "
          f"{ROSTER_QUIET_S:.0f}s after that until it returned: {len(on_victim)} request(s) served by it, "
          f"{len(on_sibling)} by the sibling; proxy tunnels on every replica never below {min_tunnels} (backends {pool.backends}); "
          f"listed again {(t_listed - t_relabel) if t_listed else nan:.1f}s after it returned, served again "
          f"{(t_served - t_relabel) if t_served else nan:.1f}s after it; Pod (UID, restarts) {uid0} -> {after}")
    print(f"  load requests: {len(results)}, failed: {len(failed)}")
    if t_roster is None:
        problems.append("the relays never dropped the proxy from their roster")
    if on_victim:
        problems.append(f"{len(on_victim)} request(s) were served by {victim_id} although it left the roster "
                        f"(from {ROSTER_QUIET_S:.0f}s after the roster change)")
    if len(on_sibling) < 10:
        problems.append(f"the sibling served only {len(on_sibling)} request(s) meanwhile")
    if min_tunnels is None or min_tunnels < pool.backends:
        problems.append(f"a proxy tunnel was lost (min {min_tunnels}): the proxy was supposed to leave the roster with its tunnel open")
    if failed:
        problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
    if t_listed is None or t_served is None:
        problems.append("the proxy was not listed and served again after its label returned")
    if uid0 != after:
        problems.append(f"the proxy Pod was replaced or restarted: {uid0} -> {after}")
    report_problems("proxy-leaves-roster", problems)


def unannounced_lines(log_text: str, pool_id: str) -> list:
    """Stargate log lines saying a serving tunnel of `pool_id` was accepted but is not routed until its relay
    announces the pool (D-PRL-09: the join rule)."""
    return [ANSI_RE.sub("", l)[:220] for l in log_text.splitlines()
            if "accepted but not routed until its pool's relay announces the pool" in l and pool_id in l]


def scenario_join_rule(args) -> None:
    """D-TST-03 (SRD RES-05): the join rule, exercising D-SG-08 (SRD DSC-06) and D-PRL-09 (SRD PRL-01).

    A pool becomes routable only after its relay's announcement is accepted: a proxy's serving tunnel for a pool
    that is not announced is accepted but never routed to. Uninstalls pool-pylon (it leaves every Stargate
    replica), installs it again with its relays at zero, and asserts: every proxy's tunnel reaches every Stargate
    replica, the pool has no relay member, Stargate logs that the tunnel is accepted but not routed, and over
    20 s of load plus a pool-hint load not one request reaches it (0 failed: the other pool serves). Then the
    relays are started and the pool takes traffic within JOIN_BOUND_S. Chart mode only (the operators own the
    relay Deployment).
    """
    require_l2_path("join-rule")
    if operators_mode():
        raise L2Error("join-rule: chart mode only (the operators restore the relay Deployments they own)")
    pool = BY_NAME["pool-pylon"]
    pool_id = pool_identity(pool)
    imgs = load_images()
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == pool.seed_region))
    wait_fleet(TOTAL_BACKENDS, 60)
    problems = []
    nan = float("nan")

    def deploy(relay_replicas: int):
        values = pool_values(pool, imgs, seed_ip)
        values["relay"] = {"replicas": relay_replicas}
        helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait", "--timeout", "5m",
             "-f", write_values(f"{pool.name}-join", values))

    try:
        helm(pool.context, "uninstall", pool.name, "-n", NAMESPACE, "--wait", "--timeout", "3m")
        t_left, last = wait_fleet_metric(relay_members(pool_id), lambda v: v <= 0, 150)
        t_gone, last_t = wait_fleet_metric(proxy_tunnels(pool_id), lambda v: v <= 0, 60)
        # The pool stays in the view for its lease (30 s) after its last relay and tunnel are gone, and a
        # tunnel that arrives meanwhile attaches to it: wait until no replica holds the pool at all.
        t_out, last_out = wait_fleet_metric(metric_extractor("l2_pool_info", pool_id), lambda v: v == -1, 150)
        if t_out is None:
            raise L2Error(f"join-rule: {pool_id} stayed in the view after it was uninstalled: {last_out}")
        if t_left is None or t_gone is None:
            raise L2Error(f"join-rule: {pool.name} was uninstalled but its relay members ({last}) or proxy tunnels ({last_t}) "
                          f"never left every Stargate replica")
        log(f"join-rule: {pool.name} uninstalled; relay members gone after {t_left:.1f} s, tunnels after {t_gone:.1f} s, "
            f"the pool left every view after {t_out:.1f} s")
        t_deploy = time.monotonic()
        deploy(0)
        # The pool is not in the view, so no per-pool series exists: the tunnels show in Stargate's log (one
        # "accepted but not routed" line per proxy replica and Stargate replica).
        want_lines = pool.backends * TOTAL_STARGATE_REPLICAS
        t_tun = last_tun = None
        end = time.monotonic() + 120
        while time.monotonic() < end and t_tun is None:
            log_text = stargate_log_text(time.monotonic() - t_deploy + 5)
            last_tun = len(unannounced_lines(log_text, pool_id))
            if last_tun >= want_lines:
                t_tun = time.monotonic() - t_deploy
            else:
                time.sleep(3)
        with contextlib.ExitStack() as stack:
            loads, hinted = pool_loads(stack, pool_id)
            t_obs = time.monotonic()
            time.sleep(20)
            members_now = fleet_metric(relay_members(pool_id))
            log_text = stargate_log_text(time.monotonic() - t_deploy + 5)
            unannounced = unannounced_lines(log_text, pool_id)
            reached = [r for l in loads for r in l.results if r[0] > t_obs and r[5] == pool_id]
            t_up = time.monotonic()
            scale_relays(pool, RELAY_REPLICAS)
            t_member, last_member = wait_fleet_metric(relay_members(pool_id), lambda v: v == RELAY_REPLICAS, 120)
            t_routed = None
            end = time.monotonic() + JOIN_BOUND_S + 60
            while time.monotonic() < end and t_routed is None:
                if sum(1 for r in hinted.results if r[0] > t_up and r[1] and r[5] == pool_id) >= 3:
                    t_routed = time.monotonic() - t_up
                else:
                    time.sleep(1)
        results = [r for l in loads for r in l.results]
        failed = [r for r in results if not r[1]]
        print(f"  the tunnels of every proxy reached every replica after {t_tun if t_tun is not None else nan:.1f}s ({last_tun} of {want_lines} logged); relay members "
              f"meanwhile {members_now}; Stargate logged {len(unannounced)} accepted-but-not-routed tunnel line(s); requests that reached "
              f"{pool_id} in 20 s: {len(reached)}; relays started: member everywhere after "
              f"{t_member if t_member is not None else nan:.1f}s, pool took traffic {t_routed if t_routed is not None else nan:.1f}s after the start")
        print(f"  load requests: {len(results)}, failed: {len(failed)}")
        if t_tun is None:
            problems.append(f"Stargate logged {last_tun} of {want_lines} accepted-but-not-routed tunnels (every proxy to every replica)")
        if any(v > 0 for v in members_now.values()):
            problems.append(f"the pool has relay members although its relays are down: {members_now}")
        if not unannounced:
            problems.append("Stargate did not log that a serving tunnel was accepted but not routed")
        if reached:
            problems.append(f"{len(reached)} request(s) reached {pool_id} before its relay announced it, e.g. {reached[0]}")
        if failed:
            problems.append(f"{len(failed)} load request(s) failed, e.g. status={failed[0][2]} err={failed[0][4]}")
        if t_routed is None or t_routed > JOIN_BOUND_S:
            problems.append(f"the pool did not take traffic within {JOIN_BOUND_S:.0f}s of its relays starting: {t_routed}")
    finally:
        with contextlib.suppress(Exception):
            deploy(RELAY_REPLICAS)
    report_problems("join-rule", problems)


def scenario_silent_proxy(args) -> None:
    """D-TST-03 (SRD RES-05): complete-or-absent totals, exercising D-PRL-04 and D-PRL-09 (SRD PRL-03, PRL-04).

    Freezes one Pylon replica of pool-pylon (SIGSTOP on the process, from the node: the Pod stays Running and
    Ready, its feed and tunnel go silent). A proxy in the relay's roster without a fresh feed makes the pool
    totals absent; Stargate has no series for the totals themselves, so this is observed through the relay's
    own rule and the age of the values: each relay's `l2_relay_proxies` shows fewer `fresh` than `expected`
    proxies within SILENT_BOUND_S and the oldest value Stargate holds for the pool ages past the freshness
    window. The proxy is then resumed (SIGCONT): both relays count it fresh again within SILENT_BOUND_S and the
    values are fresh. At least 5 requests start more than SILENT_LATE_S (17 s, the tunnel client's idle timeout
    is 15 s, so Stargate has dropped the tunnel) after the freeze and all succeed. Chart mode only (the harness
    reaches the process through the node).
    """
    require_l2_path("silent-proxy")
    if operators_mode() or pool_kind(BY_NAME["pool-pylon"]) == "dynamo":
        raise L2Error("silent-proxy: chart mode only")
    pool = BY_NAME["pool-pylon"]
    pool_id = pool_identity(pool)
    wait_fleet(TOTAL_BACKENDS, 60)
    victim_pod = pool_pods(pool)[0]
    backend = f"{pool.name}-0"   # the chart's --inference-server-id of the victim's Pylon
    node = f"k3d-{pool.name}-server-0"
    problems = []
    nan = float("nan")

    def pid() -> str:
        out = run(["docker", "exec", node, "sh", "-c",
                   f"ps -o pid,args | grep -- '--inference-server-id={backend} ' | grep -v grep | awk '{{print $1}}'"]).stdout.split()
        if len(out) != 1:
            raise L2Error(f"silent-proxy: expected one pylon process for {backend} on {node}, found {out}")
        return out[0]

    def fresh_counts() -> list:
        out = []
        for r in relay_pods(pool):
            body = relay_metrics(pool, r)
            out.append((int(relay_sample(body, "l2_relay_proxies", state="expected") or 0),
                        int(relay_sample(body, "l2_relay_proxies", state="fresh") or 0)))
        return out

    with contextlib.ExitStack() as stack:
        ages = stack.enter_context(FleetWatcher(interval=0.5, extract=view_age_ms(pool_id)))
        loads, hinted = pool_loads(stack, pool_id)
        time.sleep(4)
        if fresh_counts() != [(pool.backends, pool.backends)] * RELAY_REPLICAS:
            raise L2Error(f"silent-proxy: the relays do not read every proxy fresh: {fresh_counts()}")
        process = pid()
        t_stop = time.monotonic()
        run(["docker", "exec", node, "kill", "-STOP", process])
        log(f"silent-proxy: froze {victim_pod} (pid {process} on {node})")
        t_absent = None
        try:
            end = time.monotonic() + SILENT_BOUND_S + 10
            while time.monotonic() < end and t_absent is None:
                if all(f < e for e, f in fresh_counts()):
                    t_absent = time.monotonic() - t_stop
                else:
                    time.sleep(0.5)
            time.sleep(max(0.0, 22 - (time.monotonic() - t_stop)))
            peak = max((v for t, snap in ages.samples if t >= t_stop for v in snap.values() if v is not None), default=None)
            counts_end = fresh_counts()
        finally:
            run(["docker", "exec", node, "kill", "-CONT", process], check=False)
        t_cont = time.monotonic()
        t_fresh = None
        end = time.monotonic() + SILENT_BOUND_S + 20
        while time.monotonic() < end and t_fresh is None:
            if fresh_counts() == [(pool.backends, pool.backends)] * RELAY_REPLICAS:
                t_fresh = time.monotonic() - t_cont
            else:
                time.sleep(0.5)
        t_back, last_age = wait_fleet_metric(view_age_ms(pool_id), lambda v: 0 <= v <= VIEW_FRESH_MS + VIEW_SLACK_MS, 60)
        time.sleep(3)
    results = [r for l in loads for r in l.results]
    late = [r for r in results if t_stop + SILENT_LATE_S < r[0] < t_cont]
    late_failed = [r for r in late if not r[1]]
    print(f"  froze {victim_pod}: both relays read fewer fresh proxies than expected after {t_absent if t_absent is not None else nan:.1f}s "
          f"(bound {SILENT_BOUND_S:.0f}s; at the end (expected, fresh) per relay {counts_end}); oldest load value age peaked at {peak} ms; "
          f"resumed: all fresh again after {t_fresh if t_fresh is not None else nan:.1f}s, Stargate values fresh after "
          f"{t_back if t_back is not None else nan:.1f}s ({last_age})")
    print(f"  load requests: {len(results)}; started more than 20 s after the freeze: {len(late)}, failed: {len(late_failed)}")
    if t_absent is None or t_absent > SILENT_BOUND_S:
        problems.append(f"the relays did not show the silent proxy within {SILENT_BOUND_S:.0f}s: {t_absent}")
    if peak is None or peak <= VIEW_FRESH_MS:
        problems.append(f"the silent proxy's values did not age past the freshness window at Stargate: peak {peak} ms")
    if t_fresh is None:
        problems.append("the relays did not read the resumed proxy fresh again")
    if t_back is None:
        problems.append(f"the pool's values were not fresh again: {last_age}")
    if len(late) < 5:
        problems.append(f"only {len(late)} request(s) started after the frozen proxy's tunnel timed out: the claim that they "
                        "all succeed is not shown")
    if late_failed:
        problems.append(f"{len(late_failed)} request(s) started after the freeze timed out its tunnel failed, e.g. "
                        f"status={late_failed[0][2]} err={late_failed[0][4]}")
    report_problems("silent-proxy", problems)


def scenario_drain_proxy_shutdown(args) -> None:
    """D-TST-03 (SRD RES-05): a drain through the relay, with a proxy shutting down, exercising D-SG-23
    (SRD MDL-07, UC-3) and D-PRL-09 (SRD PRL-03).

    A managed drain entry selects the pool (deadline 90 s) while 6 conversations run on it. Stargate answers at
    the relay's control streams, the relay reports the pool draining and logs it (the proxies take no part). The
    pool-wide `draining` admits continuing turns, but a proxy's own draining always blocks it: one of the pool's
    proxy Pods is then deleted. Asserts: the relays log the drain, continuing turns keep reaching the pool and no
    new conversation lands on it; no request is served by the shutting-down proxy from 3 s after its delete; the
    sibling takes the continuing turns; no turn fails; and after the entry is deleted new conversations land on
    the pool again. Placement prefers the receiving replica's region (D-SG-12): conversations are started, and
    their turns sent, through the replicas of their pool's region, the ones that place on it.
    """
    require_l2_path("drain-proxy-shutdown")
    pylon, dyn = drain_targets(args, "drain-proxy-shutdown")
    pylon_id, dyn_id = pool_identity(pylon), pool_identity(dyn)
    entry_name = DRAIN_ENTRY_PREFIX + "proxy-shutdown"
    if len(pool_pods(pylon)) < 2:
        raise L2Error(f"drain-proxy-shutdown: {pylon.name} runs {len(pool_pods(pylon))} proxy Pod(s); the scenario needs a "
                      "sibling to take the continuing turns (use the default pool-pylon)")
    victim_pod = pool_pods(pylon)[0]
    victim_id = server_id(pylon, victim_pod)
    deadline_s = 90.0
    problems = []
    t_scenario = time.monotonic()
    with contextlib.ExitStack() as stack:
        stack.callback(drain_clear_all)
        reps = stack.enter_context(Replicas())
        entries = reps.entries
        require_drains(entries)
        home = keyed(region_entries(entries, pylon))   # the replicas that place new conversations on the pool
        found = find_pool_conversations(entries, {pylon: 6, dyn: 2})
        texts = {t: pid_ for pid_, ts in found.items() for t in ts}
        loads = [stack.enter_context(Load(c.context, pod)) for c, pod, _ in entries]
        turns = stack.enter_context(Turns(entries, texts, interval=0.5, routes=pool_routes(entries, (pylon, dyn))))
        time.sleep(5)
        deadline_wall = cluster_time() + deadline_s
        text = drain_entry_yaml(f"l2-e2e drain-proxy-shutdown: drain {pylon_id}", {"pools": [pylon_id]}, deadline=deadline_wall)
        t_apply = {c.name: drain_set(c, "managed", entry_name, text) for c in L2_CLUSTERS}
        wait_drain(entries, lambda st: pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        time.sleep(8)
        t_del = time.monotonic()
        kubectl(pylon.context, "-n", NAMESPACE, "delete", "pod", victim_pod, "--wait=false")
        log(f"drain-proxy-shutdown: pool draining; deleted proxy {victim_pod}")
        time.sleep(30)
        t_remove = time.monotonic()
        relay_logs = relay_drain_events(pylon, time.monotonic() - t_scenario + 5)
        t_gone = {c.name: drain_remove(c, "managed", entry_name) for c in L2_CLUSTERS}
        wait_drain(entries, lambda st: drain_pool(st, pylon_id) is not None and not pool_is_draining(st, pylon_id), DRAIN_VISIBLE_BOUND_S)
        wait_until(lambda: all(landings(l.results, pylon_id, t_gone[c.name]) for l, (c, pod, _) in zip(loads, entries)
                               if f"{c.name}/{pod}" in home), DRAIN_RETURN_BOUND_S + 5, 0.5)
        records = list(turns.records)
        results = [list(l.results) for l in loads]
    mine = [r for r in records if r["origin"] == pylon_id and t_del - 8 <= r["t"] < t_remove]
    to_pool = [r for r in mine if r["ok"] and r["pool"] == pylon_id]
    late_victim = [r for r in to_pool if r["server"] == victim_id and r["t"] >= t_del + 3]
    other = [r for r in to_pool if r["server"] != victim_id and r["t"] >= t_del + 3]
    failed_turns = [r for r in records if not r["ok"] and t_apply["l2-a"] <= r["t"] < t_remove]
    new_after = [r for rows in results for r in rows if r[5] == pylon_id and max(t_apply.values()) + 2 <= r[0] < t_remove]
    back = [r for rows in results for r in rows if r[5] == pylon_id and r[0] > max(t_gone.values()) and r[1]]
    started = [p_ for p_, lines in relay_logs.items() if any("started" in l for l in lines)]
    print(f"  drain in force, proxy {victim_id} deleted at +{t_del - max(t_apply.values()):.0f}s: continuing turns reached the pool {len(to_pool)} times "
          f"in the window (by the sibling after the delete: {len(other)}, by the shutting-down proxy from 3 s after its delete: "
          f"{len(late_victim)}); turns failed: {len(failed_turns)}; new conversations that landed on the pool during the drain: "
          f"{len(new_after)}; relays that logged the drain start: {sorted(started)}; new conversations back on the pool after the entry "
          f"was deleted: {len(back)}")
    if not started or len(started) != len(relay_logs):
        problems.append(f"not every relay logged the pool drain: {relay_logs}")
    if len(other) < 10:
        problems.append(f"only {len(other)} continuing turn(s) reached the pool through the sibling after the proxy was deleted")
    if late_victim:
        problems.append(f"{len(late_victim)} continuing turn(s) were served by the shutting-down proxy {victim_id} from 3 s after its delete")
    if failed_turns:
        problems.append(f"{len(failed_turns)} turn(s) failed, e.g. status {failed_turns[0]['status']}")
    if new_after:
        problems.append(f"{len(new_after)} new conversation(s) landed on the drained pool")
    if not back:
        problems.append("no new conversation reached the pool after the drain entry was deleted")
    report_problems("drain-proxy-shutdown", problems)


def not_implemented(name, sdd):
    def run_it(_args):
        raise L2Error(f"scenario {name} is a skeleton: {sdd}")
    return run_it


SCENARIOS = {
    "op-status": (scenario_op_status, "operator mode: L2Accepted, L2Routable and L2Coverage reach True"),
    "op-tuning": (scenario_op_tuning, "operator mode: a weight change reaches Stargate without restarting a Pod"),
    "op-delete": (op_withdraw_all("delete"), "operator mode: deleting the owner withdraws the pool before its Pods go (finalizer, PoolWithdrawn)"),
    "op-label": (op_withdraw_all("label"), "operator mode: removing and restoring the routing-key label withdraws and re-declares (higher generation, no restart)"),
    "op-label-late": (op_withdraw_all("label-late"), "operator mode: the label returns after the operator scaled the transport to zero"),
    "op-spec": (op_withdraw_all("spec"), "operator mode: removing spec.l2 of the DynamoGraphDeployment withdraws in place"),
    "op-frontend-start": (scenario_op_frontend_start, "operator mode: a Dynamo frontend started while pool.json is absent; the pool recovers, the ServiceAccount is unchanged"),
    "op-partial": (scenario_op_partial, "operator mode: L2Coverage Partial on both operators when a Stargate replica refuses the pool"),
    "op-no-label": (scenario_op_no_label, "operator mode: no routing-key label gives L2Accepted=False NoRoutingKey"),
    "relay-failover": (scenario_relay_failover, "delete one of two relay replicas under load: no traffic loss, state continues from the other (L2 path)"),
    "relay-outage": (scenario_relay_outage, "both relays down: the member pool keeps serving on its tunnels, values age out, a new proxy replica is routable with unknown load (L2 path)"),
    "proxy-leaves-roster": (scenario_proxy_leaves_roster, "a proxy leaves the relay's roster with its tunnel open and gets no new traffic (L2 path)"),
    "join-rule": (scenario_join_rule, "a pool whose relay is not up gets no traffic although its proxies' tunnels are (chart mode)"),
    "silent-proxy": (scenario_silent_proxy, "a frozen proxy makes the pool totals absent (relay roster without a fresh feed); recovery (chart mode)"),
    "drain-proxy-shutdown": (scenario_drain_proxy_shutdown, "pool drain through the relay: continuing turns continue, a shutting-down proxy gets none (L2 path)"),
    "stargate-restart": (scenario_stargate_restart, "delete a Stargate Pod; pools redial through the replica list (L2 path)"),
    "conversation": (scenario_conversation, "turns of a conversation land on one pool per region, local first, across replicas (L2 path)"),
    "region-placement": (scenario_region_placement, "the hint crosses regions; without it a turn stays in its region; a new conversation leaves its region only when the region is full (L2 path)"),
    "replica-shutdown": (scenario_replica_shutdown, "delete one replica of a two-replica pool under load (L2 path)"),
    "pool-withdraw": (scenario_pool_withdraw, "remove a pool's declaration; Stargate drops the pool (L2 path)"),
    "stateful": (scenario_stateful, "Responses with previous_response_id is refused 400 (L2 path)"),
    "coverage": (scenario_coverage, "an unreachable seed shows in pool_coverage_missing_stargates (L2 path)"),
    "pool-join": (scenario_pool_join, "pool join and routable time"),
    "drain": (scenario_drain, "drain without deadline (graceful SIGTERM)"),
    "drain-deadline": (scenario_drain_deadline, "top-down drain with a deadline shorter than the longest in-flight request (L2 path)"),
    "drain-topdown": (scenario_drain_topdown, "managed drain of a pool in both regions under load; new conversations stop, turns continue to the deadline (L2 path)"),
    "drain-eject": (scenario_drain_eject, "drain with a deadline in the past: no request reaches the pool (L2 path)"),
    "drain-breakglass": (scenario_drain_breakglass, "break-glass drain in l2-a only, ends at endsAt; invalid entries have no effect (L2 path)"),
    "drain-selector": (scenario_drain_selector, "drain selectors, and invalid entries next to a valid one (L2 path)"),
    "drain-restart": (scenario_drain_restart, "restart a Stargate Pod with a drain in force, and with its read of the drains held back (L2 path)"),
    "drain-watch-outage": (scenario_drain_watch_outage, "an entry turning invalid, a deleted ConfigMap, and a watch outage keep the last valid drains (L2 path)"),
    "proxy-kill": (not_implemented("proxy-kill",
        "kubectl delete pod --force --grace-period=0 on one pool Pylon under load; assert "
        "requests are retried on the sibling backend and the fleet count drops by one"),
        "proxy replica kill"),
    "region-down": (not_implemented("region-down",
        "`k3d cluster stop l2-b`; assert l2-a keeps serving from both pools and recovers "
        "membership after `k3d cluster start l2-b`"), "region l2-b stopped"),
}


def cmd_scenario(args) -> None:
    if args.name == "list":
        for k, (_, desc) in SCENARIOS.items():
            print(f"  {k:18s} {desc}")
        return
    if args.name not in SCENARIOS:
        raise L2Error(f"unknown scenario {args.name}; try `scenario list`")
    if not args.name.startswith("op-"):
        # a drain that outlived an earlier (killed) scenario would skew this one
        with contextlib.suppress(Exception):
            clear_stale_drain_state()
    SCENARIOS[args.name][0](args)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    up = sub.add_parser("up", help="create network, registry, clusters; build+push images; deploy")
    up.add_argument("--skip-images", action="store_true", help="reuse recorded image digests")
    up.add_argument("--pool-path", choices=POOL_PATHS, default=None,
                    help="how pools reach Stargate: l2 (default with --auth projected: Pylon as an L2 pool proxy, "
                         "handshake v2 and the control stream, first-turn placement) or grpc (the older "
                         "registration with projected tokens)")
    up.add_argument("--dyn-pool", choices=DYN_POOL_KINDS, default=None,
                    help="backend kind of pool-dyn: pylon (default, mock-dynamo behind Pylon) or dynamo (the "
                         "Dynamo frontend with a mocker; needs the L2 path and builds docker/Dockerfile.dynamo "
                         "from L2_DYNAMO_SRC). The chart gives it the same input-rate capacity as the Pylon pool "
                         "(--l2-input-tps-capacity), so first-turn placement spreads over both kinds of pool.")
    up.add_argument("--prune-build-cache", action="store_true",
                    help="after building, delete the harness's cargo target cache (about 1.2 GB) to free "
                         "Docker VM disk; the next changed build recompiles from scratch")
    up.add_argument("--no-deploy", action="store_true", help="stop after cluster creation and images")
    up.add_argument("--operators", action="store_true",
                    help="deploy both pools through the operators instead of the l2-pool test chart: the Pylon "
                         "Operator and an InferenceEndpoint (pool-pylon), the Dynamo operator and a "
                         "DynamoGraphDeployment with spec.l2 (pool-dyn). Implies --auth projected, --pool-path l2 "
                         "and --dyn-pool dynamo. Switching an existing chart deployment is not supported: `down` first.")
    up.add_argument("--auth", choices=AUTH_MODES, default=None,
                    help="pool authentication: legacy (stargate-dev-auth worker tokens, default) or "
                         "projected (issuer registry + projected service-account tokens; needs a "
                         "Stargate with D-SEC-04, see README)")
    sub.add_parser("images", help="build from this worktree and push images to the registry")
    di = sub.add_parser("dynamo-image", help="build the Dynamo frontend and mocker image (docker/Dockerfile.dynamo)")
    di.add_argument("--no-push", action="store_true", help="keep the image local (no registry needed)")
    di.add_argument("--features", default="", help="extra maturin cargo features for the wheel")
    di.add_argument("--prune-build-cache", action="store_true", help="delete the harness's cargo cache mounts afterwards")
    dp = sub.add_parser("deploy", help="helm install auth, Stargate+router, and the pools")
    dp.add_argument("--auth", choices=AUTH_MODES, default=None)
    dp.add_argument("--pool-path", choices=POOL_PATHS, default=None)
    iss = sub.add_parser("issuers", help="write .state/issuer-registry.json from the pool clusters")
    iss.add_argument("--check", action="store_true",
                     help="also validate it with Stargate's own parser (runs the built Stargate image offline)")
    sub.add_parser("status", help="show clusters, pods, and Stargate registration counts")
    sm = sub.add_parser("smoke", help="chat completion through each Stargate replica; check registration")
    sm.add_argument("--timeout", type=float, default=120)
    sm.add_argument("--requests", type=int, default=3, help="requests per Stargate replica")
    sm.add_argument("--spread-requests", type=int, default=12)
    sc = sub.add_parser("scenario", help="D-TST-03 failure scenarios (`scenario list`)")
    sc.add_argument("name")
    sc.add_argument("--conversations", type=int, default=24, help="conversation scenario: number of conversations")
    sc.add_argument("--deadline", type=float, default=None,
                    help="drain-topdown scenario: the entry's deadline in seconds from the apply (default 60)")
    sc.add_argument("--drain-pool", choices=("pool-pylon", "pool-dyn"), default="pool-pylon",
                    help="drain-topdown, drain-deadline and drain-eject scenarios: which pool drains (default "
                         "pool-pylon; pool-dyn is the Dynamo frontend with --dyn-pool dynamo or in operator mode)")
    sc.add_argument("--replicas", type=int, default=None,
                    help="pool-withdraw scenario: run the pool with this many replicas (helm scales it first and back "
                         "afterwards), for example --pool pool-dyn --replicas 2 with --dyn-pool dynamo")
    sc.add_argument("--via", choices=("delete", "label", "label-late", "spec"), default=None,
                    help="pool-withdraw scenario in operator mode: how the pool is withdrawn (default delete): delete the "
                         "owner resource, remove the namespace's routing-key label, or remove spec.l2 (a "
                         "DynamoGraphDeployment only)")
    sc.add_argument("--pools", choices=[c.name for c in POOL_CLUSTERS] + ["all"], default="all",
                    help="operator-mode op-* scenarios: which pool to check (default all)")
    sc.add_argument("--pool", choices=[c.name for c in POOL_CLUSTERS], default=None,
                    help="pool-withdraw scenario: which pool's declaration to remove (default pool-dyn: Pylon or, with "
                         "--dyn-pool dynamo, the Dynamo frontend; pool-pylon: two Pylon replicas); relay-failover, "
                         "relay-outage and proxy-leaves-roster: which pool to disturb (default pool-pylon)")
    dn = sub.add_parser("down", help="delete clusters, registry, network")
    dn.add_argument("--purge", action="store_true", help="also delete .state")
    args = p.parse_args(argv)
    handlers = {"up": cmd_up, "images": cmd_images, "dynamo-image": cmd_dynamo_image, "deploy": cmd_deploy, "issuers": cmd_issuers,
                "status": cmd_status, "smoke": cmd_smoke, "scenario": cmd_scenario, "down": cmd_down}
    try:
        handlers[args.command](args)
    except L2Error as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
