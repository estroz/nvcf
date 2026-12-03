#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Local multi-cluster k3d topology for L2 end-to-end tests.

D-TST-01 (SRD PRC-01): four k3d clusters on one Docker network.

    l2-a        region a: 2 Stargate replicas behind stargate-k8s-router
    l2-b        region b: 1 Stargate replica behind its router
    pool-dyn    pool "pool-dyn": placeholder for the Dynamo frontend pool;
                today a Pylon + mock-dynamo pair (legacy registration path)
    pool-pylon  pool "pool-pylon": two Pylon + mock-dynamo pairs that share one
                cluster id (docs/multi-backend-clusters.md)

Commands: up, images, deploy, issuers, status, smoke, scenario, down.
Every command is idempotent. State (kubeconfig, CA, tokens, image digests,
issuer registry) lives in ../.state, which Git ignores.

D-TST-03 (SRD RES-05): `scenario` is the runner for the failure scenarios;
see SCENARIOS below for what is implemented today.

Only the Python standard library is used. External tools: docker, k3d,
kubectl, helm, openssl.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

STACK_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = STACK_DIR.parents[2]
STATE_DIR = Path(os.environ.get("L2_STATE_DIR", STACK_DIR / ".state"))
KUBECONFIG = STATE_DIR / "kubeconfig"
STARGATE_SRC = REPO_ROOT / "src/libraries/rust/stargate"
ROUTER_CHART = REPO_ROOT / "deploy/helm/llm-request-router/llm-request-router"
AUTH_CHART = REPO_ROOT / "deploy/stacks/stargate-dev/charts/stargate-dev-auth"
POOL_CHART = STACK_DIR / "charts/l2-pool"

NETWORK = os.environ.get("L2_NETWORK", "l2-e2e")
REGISTRY = f"{NETWORK}-registry"
REGISTRY_CONTAINER = f"k3d-{REGISTRY}"
REGISTRY_PORT_IN_NETWORK = 5000
REGISTRY_HOST_PORT = int(os.environ.get("L2_REGISTRY_PORT", "5055"))
API_PORT_BASE = int(os.environ.get("L2_API_PORT_BASE", "6441"))
NAMESPACE = "l2-e2e"
MODEL = "l2-model"
ROUTING_KEY = "l2-e2e"
IMAGE_TAG = "l2e2e"
DOMAIN = "l2-e2e.test"

# Stargate Dockerfile runtime target -> image repository. The dev auth fixture
# is not packaged by that Dockerfile, so it has its own (docker/Dockerfile.dev-auth).
IMAGES = {
    "stargate": "stargate",
    "pylon": "pylon",
    "mock-dynamo": "mock-dynamo",
}
DEV_AUTH_REPO = "stargate-dev-auth"
DEV_AUTH_DOCKERFILE = STACK_DIR / "docker/Dockerfile.dev-auth"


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


# Pool region is the nominal placement label for the issuer registry; pools
# have no region of their own in the current code.
CLUSTERS = [
    Cluster("l2-a", "l2", "a", 0, replicas=2),
    Cluster("l2-b", "l2", "b", 1, replicas=1),
    Cluster("pool-dyn", "pool", "a", 2, backends=1, seed_region="a"),
    Cluster("pool-pylon", "pool", "b", 3, backends=2, seed_region="b"),
]
BY_NAME = {c.name: c for c in CLUSTERS}
L2_CLUSTERS = [c for c in CLUSTERS if c.role == "l2"]
POOL_CLUSTERS = [c for c in CLUSTERS if c.role == "pool"]
TOTAL_BACKENDS = sum(c.backends for c in POOL_CLUSTERS)
TOTAL_STARGATE_REPLICAS = sum(c.replicas for c in L2_CLUSTERS)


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
    return {"KUBECONFIG": str(KUBECONFIG)}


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


def existing_clusters() -> set:
    out = run(["k3d", "cluster", "list", "-o", "json"]).stdout
    return {c["name"] for c in json.loads(out or "[]")}


def ensure_network() -> None:
    if docker_exists("network", NETWORK):
        log(f"reusing Docker network {NETWORK}")
        return
    run(["docker", "network", "create", NETWORK])
    log(f"created Docker network {NETWORK}")


def ensure_registry() -> None:
    if docker_exists("container", REGISTRY_CONTAINER):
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
    # D-TST-01: each cluster gets a distinct service-account issuer so the
    # issuer registry for the auth workstream has one unambiguous entry per
    # compute cluster (k3s would otherwise use the same default everywhere).
    cmd = [
        "k3d", "cluster", "create", c.name,
        "--agents", "0",
        "--api-port", f"127.0.0.1:{c.api_port}",
        "--network", NETWORK,
        "--registry-use", f"{REGISTRY_CONTAINER}:{REGISTRY_PORT_IN_NETWORK}",
        "--k3s-arg", "--disable=traefik@server:*",
        "--k3s-arg", "--disable=metrics-server@server:*",
        "--k3s-arg", f"--kube-apiserver-arg=service-account-issuer={c.issuer}@server:*",
        "--k3s-arg", f"--kube-apiserver-arg=service-account-jwks-uri={c.issuer}/openid/v1/jwks@server:*",
        # A busy workstation disk (common with Docker build caches) would taint
        # the node with disk-pressure and leave every Pod Pending. These are
        # throwaway clusters, so do not evict on disk usage.
        "--k3s-arg", "--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%,nodefs.inodesFree<1%@server:*",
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


def ensure_clusters() -> None:
    existing = existing_clusters()
    for c in CLUSTERS:
        if c.name in existing:
            log(f"reusing k3d cluster {c.name}")
            run(["k3d", "cluster", "start", c.name], check=False)
        else:
            t0 = time.time()
            create_cluster(c)
            log(f"created cluster {c.name} in {time.time() - t0:.0f}s")
        write_kubeconfig()
        # k3s occasionally exits during first start (cloud-controller-manager
        # RBAC race) and a restart does not recover the data dir. Recreate up
        # to twice; the cluster holds nothing yet at this point.
        for attempt in range(3):
            if cluster_healthy(c):
                break
            if attempt == 2:
                raise L2Error(f"{c.name}: API server did not become ready; see `docker logs k3d-{c.name}-server-0`")
            log(f"{c.name}: API not healthy, recreating the cluster (attempt {attempt + 1})")
            run(["k3d", "cluster", "delete", c.name])
            create_cluster(c)
            write_kubeconfig()


def write_kubeconfig() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    names = [c.name for c in CLUSTERS if c.name in existing_clusters()]
    run(["k3d", "kubeconfig", "merge", *names, "-o", str(KUBECONFIG),
         "--kubeconfig-switch-context=false"])
    os.chmod(KUBECONFIG, 0o600)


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
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    ca_crt, ca_key = STATE_DIR / "ca.crt", STATE_DIR / "ca.key"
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


# --------------------------------------------------------------------------
# Images (built from this worktree with the Stargate Dockerfile)
# --------------------------------------------------------------------------


def images_file() -> Path:
    return STATE_DIR / "images.json"


def build_images() -> dict:
    require_tools("docker")
    if not docker_exists("container", REGISTRY_CONTAINER):
        raise L2Error(f"{REGISTRY_CONTAINER} is missing; run `l2.py up` first")
    out = run(["docker", "port", REGISTRY_CONTAINER, f"{REGISTRY_PORT_IN_NETWORK}/tcp"]).stdout
    host_port = None
    for line in out.splitlines():
        host, _, port = line.strip().rpartition(":")
        if host in ("127.0.0.1", "0.0.0.0") and port.isdigit():
            host_port = port
            break
    if not host_port:
        raise L2Error(f"cannot find the host port of {REGISTRY_CONTAINER}")
    digests = {}
    builds = [(repo, ["--target", f"{target}-runtime"]) for target, repo in IMAGES.items()]
    builds.append((DEV_AUTH_REPO, ["-f", str(DEV_AUTH_DOCKERFILE)]))
    for repo, build_args in builds:
        ref = f"127.0.0.1:{host_port}/{repo}:{IMAGE_TAG}"
        t0 = time.time()
        log(f"docker build {repo} ({' '.join(build_args)})")
        run(["docker", "build", *build_args, "-t", ref, STARGATE_SRC], capture=False)
        run(["docker", "push", ref], capture=False)
        info = run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref]).stdout
        prefix = f"127.0.0.1:{host_port}/{repo}@"
        found = {d.removeprefix(prefix) for d in json.loads(info or "null") or []
                 if d.startswith(prefix)}
        if len(found) != 1:
            raise L2Error(f"cannot read one registry digest for {ref}: {info}")
        digests[repo] = f"{REGISTRY_CONTAINER}:{REGISTRY_PORT_IN_NETWORK}/{repo}@{found.pop()}"
        log(f"  {repo} -> {digests[repo]} ({time.time() - t0:.0f}s)")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    images_file().write_text(json.dumps(digests, indent=2) + "\n")
    return digests


def load_images() -> dict:
    if not images_file().exists():
        raise L2Error("no image digests recorded; run `l2.py images` (or `up`) first")
    return json.loads(images_file().read_text())


# --------------------------------------------------------------------------
# Deploy
# --------------------------------------------------------------------------


def write_values(name: str, values: dict) -> Path:
    path = STATE_DIR / f"values-{name}.json"
    path.write_text(json.dumps(values, indent=2) + "\n")
    return path


def deploy_l2(c: Cluster, imgs: dict, peer: Cluster) -> None:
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
    helm(c.context, "upgrade", "--install", "llm-request-router", ROUTER_CHART, "-n", NAMESPACE,
         "--wait", "--timeout", "5m", "-f", write_values(f"{c.name}-router", values))


def pool_values(c: Cluster, imgs: dict, seed_ip: str) -> dict:
    return {
        "clusterId": c.name,
        "modelName": MODEL,
        "routingKey": ROUTING_KEY,
        "backendCount": c.backends,
        "stargate": {"seedAddress": f"http://{seed_ip}:50071"},
        "images": {"mockDynamo": imgs["mock-dynamo"], "pylon": imgs["pylon"]},
        "workerToken": credentials()["workerToken"],
    }


def deploy_pool(c: Cluster, imgs: dict) -> None:
    seed = next(x for x in L2_CLUSTERS if x.region == c.seed_region)
    seed_ip = node_ip(seed)
    log(f"{c.name}: Pylon seed {seed.name} at http://{seed_ip}:50071; {c.backends} backend(s), cluster id {c.name}")
    helm(c.context, "upgrade", "--install", c.name, POOL_CHART, "-n", NAMESPACE,
         "--wait", "--timeout", "5m", "-f", write_values(c.name, pool_values(c, imgs, seed_ip)))


def deploy_all() -> None:
    imgs = load_images()
    apply_secrets()
    t0 = time.time()
    for c, peer in zip(L2_CLUSTERS, reversed(L2_CLUSTERS)):
        deploy_l2(c, imgs, peer)
    for c in POOL_CLUSTERS:
        deploy_pool(c, imgs)
    log(f"deploy finished in {time.time() - t0:.0f}s")


# --------------------------------------------------------------------------
# Issuer registry (input for the auth workstream)
# --------------------------------------------------------------------------


def write_issuer_registry() -> Path:
    """Write each pool cluster's service-account issuer and JWKS.

    TODO(auth workstream): align this format with the L2 issuer registry
    (D-AUTH items). Today it is a plain JSON list with the fields the brief
    names: cluster_id, region, issuer, jwks (inline JWKS document).
    """
    entries = []
    for c in POOL_CLUSTERS:
        disc = json.loads(kubectl(c.context, "get", "--raw", "/.well-known/openid-configuration").stdout)
        jwks = json.loads(kubectl(c.context, "get", "--raw", "/openid/v1/jwks").stdout)
        entries.append({"cluster_id": c.name, "region": c.region,
                        "issuer": disc["issuer"], "jwks_uri": disc.get("jwks_uri"), "jwks": jwks})
        if disc["issuer"] != c.issuer:
            log(f"WARNING {c.name}: issuer is {disc['issuer']}, expected {c.issuer}")
    path = STATE_DIR / "issuer-registry.json"
    path.write_text(json.dumps({"version": 0, "clusters": entries}, indent=2) + "\n")
    log(f"wrote {path} ({len(entries)} issuers: {', '.join(e['issuer'] for e in entries)})")
    return path


# --------------------------------------------------------------------------
# Stargate access: port-forward, metrics, requests
# --------------------------------------------------------------------------


class Forward:
    """`kubectl port-forward` to a pod; maps remote port -> local port."""

    def __init__(self, context: str, pod: str, remote_ports):
        self.proc = subprocess.Popen(
            ["kubectl", "--context", context, "-n", NAMESPACE, "port-forward", "--address",
             "127.0.0.1", f"pod/{pod}", *[f":{p}" for p in remote_ports]],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={**os.environ, **kenv()})
        self.ports = {}
        deadline = time.time() + 20
        while len(self.ports) < len(remote_ports):
            if time.time() > deadline:
                self.close()
                raise L2Error(f"port-forward to {pod} did not start")
            line = self.proc.stdout.readline()
            if not line:
                raise L2Error(f"port-forward to {pod} exited")
            m = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) -> (\d+)", line)
            if m:
                self.ports[int(m.group(2))] = int(m.group(1))

    def close(self):
        self.proc.terminate()
        with contextlib.suppress(Exception):
            self.proc.wait(timeout=5)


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
         routing_method=None) -> dict:
    """One OpenAI chat completion through a Stargate HTTP port.

    Sends the headers the gateway contract requires (x-request-id, x-model,
    x-input-tokens) plus x-routing-key (the dev auth routing key). Returns
    status, response headers, the SSE events seen and whether [DONE] arrived.
    """
    body = json.dumps({"model": model, "stream": stream, "max_tokens": 16,
                       "stream_options": {"include_usage": True},
                       "messages": [{"role": "user", "content": "hello"}]}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{http_port}/v1/chat/completions", data=body, method="POST",
        headers={"content-type": "application/json", "x-request-id": request_id,
                 "x-model": model, "x-input-tokens": "8", "x-routing-key": ROUTING_KEY,
                 "x-cache-affinity-key": affinity or request_id,
                 **({"x-routing-method": routing_method} if routing_method else {})})
    out = {"status": 0, "headers": {}, "events": 0, "done": False, "usage": None, "error": None}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out["status"] = r.status
            out["headers"] = {k.lower(): v for k, v in r.headers.items()}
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
    except Exception as e:  # noqa: BLE001
        out["error"] = repr(e)
    return out


def chat_ok(r: dict) -> bool:
    return r["status"] == 200 and r["done"] and r["events"] > 0


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_up(args) -> None:
    require_tools("docker", "k3d", "kubectl", "helm", "openssl")
    t0 = time.time()
    ensure_network()
    ensure_registry()
    ensure_clusters()
    ensure_pki()
    apply_secrets()
    t1 = time.time()
    if not args.skip_images:
        build_images()
    t2 = time.time()
    if not args.no_deploy:
        deploy_all()
        write_issuer_registry()
        log("waiting for every Stargate replica to see every backend")
        took = wait_fleet(TOTAL_BACKENDS, 180)
        log(f"all {TOTAL_STARGATE_REPLICAS} Stargate replicas see all {TOTAL_BACKENDS} backends ({took:.0f}s after deploy)")
    log(f"up finished: infra {t1 - t0:.0f}s, images {t2 - t1:.0f}s, deploy+converge {time.time() - t2:.0f}s")
    print_endpoints()


def print_endpoints() -> None:
    print("\nKubeconfig: export KUBECONFIG=" + str(KUBECONFIG))
    for c in CLUSTERS:
        extra = ""
        with contextlib.suppress(Exception):
            extra = f"  node {node_ip(c)}"
        print(f"  {c.name:11s} context {c.context:16s} API 127.0.0.1:{c.api_port}{extra}")


def cmd_images(_args) -> None:
    build_images()


def cmd_deploy(_args) -> None:
    deploy_all()
    write_issuer_registry()


def cmd_issuers(_args) -> None:
    write_issuer_registry()


def cmd_down(args) -> None:
    require_tools("docker", "k3d")
    existing = existing_clusters()
    for c in CLUSTERS:
        if c.name in existing:
            run(["k3d", "cluster", "delete", c.name], capture=False)
    if docker_exists("container", REGISTRY_CONTAINER):
        run(["k3d", "registry", "delete", REGISTRY_CONTAINER], capture=False)
    if docker_exists("network", NETWORK):
        run(["docker", "network", "rm", NETWORK], check=False)
    KUBECONFIG.unlink(missing_ok=True)
    if args.purge:
        shutil.rmtree(STATE_DIR, ignore_errors=True)
    log("removed clusters, registry, network" + ("" if args.purge else f"; state kept in {STATE_DIR}"))


def cmd_status(_args) -> None:
    require_tools("docker", "k3d", "kubectl")
    print(f"network {NETWORK}: {'present' if docker_exists('network', NETWORK) else 'missing'}")
    print(f"registry {REGISTRY_CONTAINER}: {'present' if docker_exists('container', REGISTRY_CONTAINER) else 'missing'}")
    existing = existing_clusters()
    if not KUBECONFIG.exists():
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
    if KUBECONFIG.exists() and all(c.name in existing for c in L2_CLUSTERS):
        print("\nactive inference servers per Stargate pod (want %d each):" % TOTAL_BACKENDS)
        for k, v in fleet_active_servers().items():
            print(f"  {k}: {v}")
    if images_file().exists():
        print("\nimages:")
        for k, v in load_images().items():
            print(f"  {k}: {v}")


def cmd_smoke(args) -> None:
    """Chat completion through every Stargate replica, and registration checks."""
    require_tools("kubectl")
    t0 = time.time()
    failures = []
    log(f"check 1/3: every Stargate replica sees all {TOTAL_BACKENDS} backends "
        f"(pool-dyn x{BY_NAME['pool-dyn'].backends}, pool-pylon x{BY_NAME['pool-pylon'].backends})")
    took = wait_fleet(TOTAL_BACKENDS, args.timeout)
    counts = fleet_active_servers()
    for k, v in counts.items():
        print(f"  {k}: active_inference_servers={v}")
    log(f"  ok after {took:.1f}s")

    log("check 2/3: OpenAI chat completion through each Stargate replica (x-request-id, x-model, x-input-tokens)")
    seen_clusters = {}
    for c in L2_CLUSTERS:
        for pod in stargate_pods(c):
            with forward(c.context, pod, [8000]) as ports:
                for i in range(args.requests):
                    rid = f"smoke-{c.name}-{pod[-5:]}-{i}-{uuid.uuid4().hex[:6]}"
                    r = chat(ports[8000], rid)
                    served = r["headers"].get("x-inference-server-id")
                    cluster = r["headers"].get("x-stargate-cluster-id")
                    if chat_ok(r):
                        seen_clusters.setdefault(f"{c.name}/{pod}", set()).add(cluster)
                    else:
                        failures.append(f"{c.name}/{pod} {rid}: status={r['status']} err={r['error']}")
                    if i == 0:
                        print(f"  {c.name}/{pod}: status={r['status']} events={r['events']} "
                              f"done={r['done']} served_by={served} cluster={cluster}")
    log("check 3/3: both pool clusters are routable from every Stargate replica (x-routing-method: round-robin)")
    # The default power-of-n policy keeps choosing the larger pool-pylon when the
    # mocks are idle, so ask for round-robin across clusters to exercise both.
    for c in L2_CLUSTERS:
        for pod in stargate_pods(c):
            with forward(c.context, pod, [8000]) as ports:
                got = set()
                for i in range(args.spread_requests):
                    r = chat(ports[8000], f"smoke-rr-{i}-{uuid.uuid4().hex[:6]}",
                             affinity=f"rr-{uuid.uuid4().hex}", routing_method="round-robin")
                    if chat_ok(r):
                        got.add(r["headers"].get("x-stargate-cluster-id"))
                    else:
                        failures.append(f"{c.name}/{pod} round-robin: status={r['status']} err={r['error']}")
                    if {"pool-dyn", "pool-pylon"} <= got:
                        break
                print(f"  {c.name}/{pod}: clusters served = {sorted(g for g in got if g)}")
                for want in ("pool-dyn", "pool-pylon"):
                    if want not in got:
                        failures.append(f"{c.name}/{pod}: never served from {want} in {args.spread_requests} round-robin requests")
    if failures:
        for f in failures:
            print("FAIL", f)
        raise L2Error(f"smoke failed: {len(failures)} request(s) did not succeed")
    log(f"smoke PASSED in {time.time() - t0:.0f}s")


# --------------------------------------------------------------------------
# D-TST-03 scenarios
# --------------------------------------------------------------------------


class Load:
    """Background request loop through one Stargate pod; records outcomes."""

    def __init__(self, context, pod, interval=0.15):
        self.ctx, self.pod, self.interval = context, pod, interval
        self.results = []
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
            t = time.time()
            r = chat(port, f"load-{uuid.uuid4().hex[:8]}")
            self.results.append((t, chat_ok(r), r["status"], r["headers"].get("x-inference-server-id"), r["error"]))
            self._stop.wait(self.interval)

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=10)
        self._fwd.close()

    def failures(self):
        return [r for r in self.results if not r[1]]


def scenario_pool_join(args) -> None:
    """D-TST-03 "pool join and routable time" (SRD RES-05).

    Adds a third Pylon+mock pair to pool-pylon (same cluster id) and measures,
    from the moment `helm upgrade` starts: when the Pod is Ready, and when
    every Stargate replica reports the new backend as an active server. Then
    removes it again and waits for the fleet to return to the baseline.
    """
    pool = BY_NAME["pool-pylon"]
    imgs = load_images()
    base = TOTAL_BACKENDS
    wait_fleet(base, 60)
    seed_ip = node_ip(next(x for x in L2_CLUSTERS if x.region == pool.seed_region))
    new_values = pool_values(pool, imgs, seed_ip)
    new_values["backendCount"] = pool.backends + 1
    t0 = time.time()
    helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait",
         "--timeout", "3m", "-f", write_values(f"{pool.name}-join", new_values))
    ready_s = time.time() - t0
    routable_s = ready_s + wait_fleet(base + 1, 60)
    print(f"  new backend {pool.name}-{pool.backends}: Pod Ready after {ready_s:.1f}s, "
          f"routable on all {TOTAL_STARGATE_REPLICAS} Stargate replicas after {routable_s:.1f}s")
    # Restore the baseline.
    base_values = pool_values(pool, imgs, seed_ip)
    helm(pool.context, "upgrade", "--install", pool.name, POOL_CHART, "-n", NAMESPACE, "--wait",
         "--timeout", "3m", "-f", write_values(pool.name, base_values))
    back = wait_fleet(base, 120)
    print(f"  baseline restored (backend removed from every Stargate) {back:.1f}s after the upgrade returned")
    log("scenario pool-join PASSED")


def scenario_drain(args) -> None:
    """D-TST-03 "drain with and without deadline", graceful variant (SRD RES-05).

    Deletes one pool-pylon Pod (SIGTERM, default grace period) while a request
    loop runs through a Stargate replica in each region. Expect: no failed
    request during the drain, the backend leaves every Stargate, and its
    replacement registers again. The with-deadline variant (short grace
    period) is `drain-deadline`, not implemented yet.
    """
    pool = BY_NAME["pool-pylon"]
    wait_fleet(TOTAL_BACKENDS, 60)
    pod = kubectl(pool.context, "-n", NAMESPACE, "get", "pods", "-l", "l2-e2e/backend-index=0",
                  "-o", "jsonpath={.items[0].metadata.name}").stdout.strip()
    targets = [(c, stargate_pods(c)[0]) for c in L2_CLUSTERS]
    with contextlib.ExitStack() as stack:
        loads = [stack.enter_context(Load(c.context, p)) for c, p in targets]
        time.sleep(2)
        t0 = time.time()
        log(f"deleting {pool.name}/{pod} (graceful)")
        kubectl(pool.context, "-n", NAMESPACE, "delete", "pod", pod, "--wait=true", timeout=120)
        gone_s = time.time() - t0
        recovered_s = gone_s + wait_fleet(TOTAL_BACKENDS, 120)
        time.sleep(2)
    total = sum(len(l.results) for l in loads)
    failed = [f for l in loads for f in l.failures()]
    print(f"  pod gone after {gone_s:.1f}s; replacement registered everywhere after {recovered_s:.1f}s")
    print(f"  requests during drain: {total}, failed: {len(failed)}")
    for f in failed[:5]:
        print(f"    failed: status={f[2]} err={f[4]}")
    if failed:
        raise L2Error(f"drain: {len(failed)} of {total} requests failed during a graceful drain")
    log("scenario drain PASSED")


def not_implemented(name, sdd):
    def run_it(_args):
        raise L2Error(f"scenario {name} is a skeleton: {sdd}")
    return run_it


SCENARIOS = {
    "pool-join": (scenario_pool_join, "pool join and routable time"),
    "drain": (scenario_drain, "drain without deadline (graceful SIGTERM)"),
    "drain-deadline": (not_implemented("drain-deadline",
        "drain with a deadline shorter than the longest in-flight request; needs a long-stream "
        "mock setting and the pool proxy drain deadline flag"), "drain with deadline"),
    "proxy-kill": (not_implemented("proxy-kill",
        "kubectl delete pod --force --grace-period=0 on one pool Pylon under load; assert "
        "requests are retried on the sibling backend and the fleet count drops by one"),
        "proxy replica kill"),
    "stargate-restart": (not_implemented("stargate-restart",
        "kubectl rollout restart the l2-a Stargate Deployment under load; assert pools "
        "re-register with the restarted replicas within the heartbeat window"),
        "Stargate replica restart"),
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
    SCENARIOS[args.name][0](args)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    up = sub.add_parser("up", help="create network, registry, clusters; build+push images; deploy")
    up.add_argument("--skip-images", action="store_true", help="reuse recorded image digests")
    up.add_argument("--no-deploy", action="store_true", help="stop after cluster creation and images")
    sub.add_parser("images", help="build from this worktree and push images to the registry")
    sub.add_parser("deploy", help="helm install auth, Stargate+router, and the pools")
    sub.add_parser("issuers", help="write .state/issuer-registry.json from the pool clusters")
    sub.add_parser("status", help="show clusters, pods, and Stargate registration counts")
    sm = sub.add_parser("smoke", help="chat completion through each Stargate replica; check registration")
    sm.add_argument("--timeout", type=float, default=120)
    sm.add_argument("--requests", type=int, default=3, help="requests per Stargate replica")
    sm.add_argument("--spread-requests", type=int, default=12)
    sc = sub.add_parser("scenario", help="D-TST-03 failure scenarios (`scenario list`)")
    sc.add_argument("name")
    dn = sub.add_parser("down", help="delete clusters, registry, network")
    dn.add_argument("--purge", action="store_true", help="also delete .state")
    args = p.parse_args(argv)
    handlers = {"up": cmd_up, "images": cmd_images, "deploy": cmd_deploy, "issuers": cmd_issuers,
                "status": cmd_status, "smoke": cmd_smoke, "scenario": cmd_scenario, "down": cmd_down}
    try:
        handlers[args.command](args)
    except L2Error as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
