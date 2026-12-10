/*
SPDX-FileCopyrightText: Copyright (c) NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package config holds the operator's command-line configuration and turns it
// into controller-runtime manager options.
//
// The --l2-* flags are the platform settings of every L2 pool the operator
// renders (SDD 5, D-DEP-09; SRD MDL-13, DSC-02): the discovery seed, the L2
// CA, the feed CA that the pool relay verifies the Pylons' feed certificates
// with (D-PXY-15), the TLS server name and insecure flags for local clusters,
// the default input-TPS capacity, the feature allow-list (D-DEP-16) and the
// removal bound (D-DEP-13). Owners never set them; they are per environment.
package config

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const (
	// LeaderElectionID names the leader election lease.
	LeaderElectionID = "pylon-operator.pylon.nvidia.com"

	// DefaultProbeInterval is the health probe period.
	DefaultProbeInterval = 10 * time.Second
	// DefaultScrapeInterval is the relay metrics scrape period.
	DefaultScrapeInterval = 5 * time.Second
	// DefaultHealthProbeBindAddress serves /healthz and /readyz.
	DefaultHealthProbeBindAddress = ":8081"
	// DefaultMaxConcurrentReconciles is how many InferenceEndpoints are
	// reconciled at once. A reconcile probes the backend over HTTP, so one
	// unreachable backend must not hold every worker.
	DefaultMaxConcurrentReconciles = 8
	// DefaultTransportTerminationGracePeriodSeconds is the transport pods'
	// terminationGracePeriodSeconds. It must exceed Pylon's shutdown, about
	// 100 s at worst with Pylon's defaults: the request drain (pylon-lib
	// DEFAULT_SHUTDOWN_DRAIN_TIMEOUT, 90 s, which includes the 2 s draining
	// report; in-flight requests end by then), up to 5 s to stop the pool
	// link's tasks, then up to 5 s to stop its other tasks in parallel (each
	// stargate-runtime TASK_SHUTDOWN_TIMEOUT). 110 s leaves a margin. With
	// the Kubernetes default of 30 s, requests longer than 30 s were cut off
	// on every rollout and scale-down.
	DefaultTransportTerminationGracePeriodSeconds = 110
	// DefaultInputTPSCapacity is the default --l2-input-tps-capacity: the
	// input tokens per second Pylon assumes for a model until it has measured
	// the backend, passed as --initial-input-tps. 100 is the value NVCF
	// passes to every Pylon.
	DefaultInputTPSCapacity = 100.0
	// DefaultRemovalTimeout bounds how long a deleted endpoint waits for its
	// pool to leave L2 before the finalizer is released (D-DEP-13, Proposed
	// 2 min).
	DefaultRemovalTimeout = 2 * time.Minute

	// ManagedByLabel and ManagedBy mark every object the operator creates:
	// transport and relay Deployments, their ServiceAccounts, the relay's
	// Role and RoleBinding, the Pylon Service, the feed NetworkPolicy and
	// ClusterRoleBinding, the declaration ConfigMaps and the replicated CA
	// ConfigMaps. The caches of those kinds are restricted to them.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	// ManagedBy is the ManagedByLabel value.
	ManagedBy = "pylon-operator"

	// PodNamespaceEnv is the environment variable, set from the downward
	// API, that defaults --operator-namespace.
	PodNamespaceEnv = "POD_NAMESPACE"
)

// serviceAccountNamespaceFile is the fallback for --operator-namespace when
// POD_NAMESPACE is unset. A variable so tests can point it elsewhere.
var serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// featureName is the shape of a pool-link feature name.
var featureName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// Config is the parsed command line.
type Config struct {
	// ClusterID is the installation's cluster name, a DNS label: the first
	// segment of every pool ID, as Stargate's issuer registry names this
	// cluster.
	ClusterID string
	// PylonImage is the image of the transport pods.
	PylonImage string
	// PylonImagePullPolicy is the transport container's imagePullPolicy.
	// Empty leaves the Kubernetes default, which is Always for a :latest or
	// untagged image and IfNotPresent otherwise.
	PylonImagePullPolicy string
	// WatchNamespaces restricts the namespaced caches. Empty means all.
	WatchNamespaces []string
	// TransportReplicas is the replica count of each transport Deployment.
	TransportReplicas int32
	// TransportTerminationGracePeriodSeconds is the transport pods'
	// terminationGracePeriodSeconds, at least 1; above Pylon's shutdown
	// (about 100 s at worst).
	TransportTerminationGracePeriodSeconds int64
	// ProbeInterval is the period of the backend health probe.
	ProbeInterval time.Duration
	// ScrapeInterval is the period of the relay metrics scrape, which
	// refreshes L2Routable and L2Coverage.
	ScrapeInterval time.Duration
	// MaxConcurrentReconciles is how many InferenceEndpoints are reconciled
	// at once.
	MaxConcurrentReconciles int
	// MetricsBindAddress is where the manager serves metrics; "0" disables.
	MetricsBindAddress string
	// HealthProbeBindAddress is where the manager serves health probes.
	HealthProbeBindAddress string
	// LeaderElect enables leader election.
	LeaderElect bool
	// OperatorNamespace is the namespace the operator runs in, where the L2
	// CA ConfigMap lives.
	OperatorNamespace string
	// L2 holds the platform settings of the L2 pools.
	L2 L2Config
}

// L2Config is the platform's L2 configuration, the same for every pool the
// operator renders. Owners set none of it (SRD MDL-13).
type L2Config struct {
	// DiscoverySeed is the environment's seed, http(s)://HOST[:PORT] of the
	// regional Stargate gRPC ingress, passed as --l2-discovery-seed. Pylon
	// follows the Stargate replica list from it.
	DiscoverySeed string
	// Seeds are fixed Stargate replicas, HOST:PORT or HOST:PORT=SERVER_NAME,
	// passed as --l2-seed, for local clusters and tests. Exclusive with
	// DiscoverySeed.
	Seeds []string
	// TLSServerName is the TLS server name for every Seeds entry that names
	// none. The replica list carries each replica's own name, so it does not
	// apply to DiscoverySeed.
	TLSServerName string
	// TLSInsecure skips Stargate certificate verification (Pylon's
	// --quic-insecure, the relay's L2_RELAY_STARGATE_INSECURE). Local
	// clusters only; exclusive with CAConfigMap.
	TLSInsecure bool
	// CAConfigMap is the ConfigMap in OperatorNamespace whose ca.crt key is
	// the L2 CA bundle that signs Stargate's certificates. The operator
	// replicates it into each endpoint namespace and Pylon trusts it
	// (--tls-cert-path).
	CAConfigMap string
	// FeedCAConfigMap is the ConfigMap in OperatorNamespace whose ca.crt key
	// is the CA bundle that signs the Pylons' feed certificates (the Secrets
	// pylon-<name>-l2-feed-tls, D-PXY-15). The operator replicates it into
	// each endpoint namespace and the pool relay trusts it (--feed-ca). It
	// may be the same ConfigMap as CAConfigMap.
	FeedCAConfigMap string
	// FeedTLSInsecure makes the relay skip verification of the Pylons' feed
	// certificates (L2_RELAY_FEED_INSECURE). Local clusters only; exclusive
	// with FeedCAConfigMap.
	FeedTLSInsecure bool
	// FeedListen is the Pylons' feed bind (PYLON_L2_FEED_LISTEN): a port, or a
	// socket address such as [::]:4434 on an IPv6-only cluster, whose port is
	// 4434. Empty binds 4434 on 0.0.0.0 (Pylon's default host).
	FeedListen string
	// FeedNetworkPolicy renders the NetworkPolicy that admits UDP 4434 to the
	// Pylons only from the relay pods (defence in depth, D-PXY-15). Off by
	// default: a policy that selects the Pylons isolates all their ingress, so
	// the platform must already allow their other ingress.
	FeedNetworkPolicy bool
	// ProductionConfigCheck sets PYLON_PRODUCTION_CONFIG_CHECK and
	// L2_RELAY_PRODUCTION_CONFIG_CHECK on the pool's pods (D-SEC-02): they
	// refuse insecure settings at startup. On by default; off is for k3d.
	ProductionConfigCheck bool
	// InputTPSCapacity is the default input-TPS capacity of a pool replica,
	// passed to Pylon as --initial-input-tps.
	InputTPSCapacity float64
	// AllowedFeatures is the platform's feature allow-list (D-DEP-16).
	AllowedFeatures []string
	// RemovalTimeout bounds the wait for a deleted endpoint's pool to leave
	// L2 before the finalizer is released (D-DEP-13).
	RemovalTimeout time.Duration
}

// BindFlags registers every flag on fs with its default.
func (c *Config) BindFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.ClusterID, "cluster-id", "", "Name of this installation's cluster, a DNS label: the cluster ID Stargate's issuer registry gives this cluster. Required.")
	fs.StringVar(&c.PylonImage, "pylon-image", "", "Container image of the Pylon transport pods. Required.")
	fs.StringVar(&c.PylonImagePullPolicy, "pylon-image-pull-policy", "", "imagePullPolicy of the Pylon transport container: Always, IfNotPresent or Never. Empty uses the Kubernetes default.")
	fs.Var((*stringList)(&c.WatchNamespaces), "watch-namespaces", "Comma-separated namespaces to watch. Empty watches all namespaces.")
	c.TransportReplicas = 1
	fs.Var((*int32Value)(&c.TransportReplicas), "transport-replicas", "Replicas of each transport Deployment.")
	fs.DurationVar(&c.ProbeInterval, "probe-interval", DefaultProbeInterval, "Period of the backend health probe.")
	fs.DurationVar(&c.ScrapeInterval, "scrape-interval", DefaultScrapeInterval, "Period of the transport pod metrics scrape, which refreshes L2Routable and L2Coverage.")
	fs.IntVar(&c.MaxConcurrentReconciles, "max-concurrent-reconciles", DefaultMaxConcurrentReconciles, "InferenceEndpoints reconciled at once.")
	fs.Int64Var(&c.TransportTerminationGracePeriodSeconds, "transport-termination-grace-period-seconds", DefaultTransportTerminationGracePeriodSeconds,
		"terminationGracePeriodSeconds of the transport pods, at least 1; keep it above Pylon's shutdown (about 100 s at worst: a 90 s request drain, then up to 10 s of teardown), so in-flight requests finish on a rollout or scale-down.")
	fs.StringVar(&c.MetricsBindAddress, "metrics-bind-address", metricsserver.DefaultBindAddress, "Address the metrics endpoint binds to. Use 0 to disable it.")
	fs.StringVar(&c.HealthProbeBindAddress, "health-probe-bind-address", DefaultHealthProbeBindAddress, "Address the health probe endpoint binds to.")
	fs.BoolVar(&c.LeaderElect, "leader-elect", false, "Enable leader election so only one replica reconciles.")
	fs.StringVar(&c.OperatorNamespace, "operator-namespace", defaultOperatorNamespace(), "Namespace the operator runs in, where the L2 CA ConfigMap lives. Defaults to $POD_NAMESPACE, then to the service account namespace. Required.")
	fs.StringVar(&c.L2.DiscoverySeed, "l2-discovery-seed", "", "The environment's L2 seed, http(s)://HOST[:PORT] of the regional Stargate gRPC ingress. Pylon follows the Stargate replica list from it. Set it or --l2-seeds.")
	fs.Var((*stringList)(&c.L2.Seeds), "l2-seeds", "Comma-separated fixed Stargate replicas, HOST:PORT or HOST:PORT=SERVER_NAME, instead of --l2-discovery-seed. For local clusters and tests. At most one: the pool relay dials one fixed replica (L2_RELAY_STARGATE) or follows the discovery seed's list.")
	fs.StringVar(&c.L2.TLSServerName, "l2-tls-server-name", "", "TLS server name of every --l2-seeds entry that names none.")
	fs.BoolVar(&c.L2.TLSInsecure, "l2-tls-insecure", false, "Run transport pods with --quic-insecure, which skips Stargate certificate verification. For local k3d clusters only; set it or --l2-ca-configmap.")
	fs.StringVar(&c.L2.CAConfigMap, "l2-ca-configmap", "", "ConfigMap in the operator namespace whose ca.crt key is the L2 CA bundle that signs Stargate's certificates. Set it or --l2-tls-insecure.")
	fs.StringVar(&c.L2.FeedCAConfigMap, "l2-feed-ca-configmap", "", "ConfigMap in the operator namespace whose ca.crt key is the CA bundle that signs the Pylons' accounting-feed certificates (the Secrets pylon-<name>-l2-feed-tls). The pool relay verifies the feed with it. Set it or --l2-feed-tls-insecure.")
	fs.BoolVar(&c.L2.FeedTLSInsecure, "l2-feed-tls-insecure", false, "Run pool relays with L2_RELAY_FEED_INSECURE, which skips verification of the Pylons' feed certificates. For local k3d clusters only; set it or --l2-feed-ca-configmap.")
	fs.StringVar(&c.L2.FeedListen, "l2-feed-listen", "", "The Pylons' accounting-feed bind (PYLON_L2_FEED_LISTEN): 4434, or a socket address whose port is 4434, such as [::]:4434 on an IPv6-only cluster. Empty binds 4434 on 0.0.0.0.")
	fs.BoolVar(&c.L2.FeedNetworkPolicy, "l2-feed-network-policy", false, "Render, for every pool, a NetworkPolicy that admits UDP 4434 to the Pylons only from the relay pods. A policy that selects the Pylons isolates all their ingress, so enable it only where the platform already allows their other ingress (the metrics scraper, anything else that reaches them); the operator renders no catch-all rule. Defence in depth: the feed is protected by TLS and a TokenReview check.")
	fs.BoolVar(&c.L2.ProductionConfigCheck, "l2-production-config-check", true, "Set PYLON_PRODUCTION_CONFIG_CHECK and L2_RELAY_PRODUCTION_CONFIG_CHECK on the pool's pods, so they refuse insecure settings at startup. Turn it off for local k3d clusters that use --l2-tls-insecure, --l2-feed-tls-insecure or a plaintext seed.")
	fs.Float64Var(&c.L2.InputTPSCapacity, "l2-input-tps-capacity", DefaultInputTPSCapacity, "Default input tokens per second of a pool replica, passed to Pylon as --initial-input-tps.")
	fs.Var((*stringList)(&c.L2.AllowedFeatures), "l2-allowed-features", "Comma-separated L2 features the platform allows owners to turn on, for example kv_aware_selection. Empty allows none.")
	fs.DurationVar(&c.L2.RemovalTimeout, "l2-removal-timeout", DefaultRemovalTimeout, "Longest wait for a deleted InferenceEndpoint's pool to leave L2 before its finalizer is released.")
}

// defaultOperatorNamespace returns $POD_NAMESPACE, or the namespace of the
// mounted service account token, or "".
func defaultOperatorNamespace() string {
	if ns := strings.TrimSpace(os.Getenv(PodNamespaceEnv)); ns != "" {
		return ns
	}
	data, err := os.ReadFile(serviceAccountNamespaceFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// Validate reports every invalid field at once.
func (c *Config) Validate() error {
	var errs []error
	if c.ClusterID == "" {
		errs = append(errs, errors.New("--cluster-id is required"))
	} else if msgs := validation.IsDNS1123Label(c.ClusterID); len(msgs) > 0 {
		errs = append(errs, fmt.Errorf("--cluster-id %q is not a DNS label: %s", c.ClusterID, strings.Join(msgs, "; ")))
	}
	if c.PylonImage == "" {
		errs = append(errs, errors.New("--pylon-image is required"))
	}
	switch corev1.PullPolicy(c.PylonImagePullPolicy) {
	case "", corev1.PullAlways, corev1.PullIfNotPresent, corev1.PullNever:
	default:
		errs = append(errs, fmt.Errorf("--pylon-image-pull-policy must be Always, IfNotPresent or Never, got %q", c.PylonImagePullPolicy))
	}
	if c.OperatorNamespace == "" {
		errs = append(errs, fmt.Errorf("--operator-namespace is required; set it or %s", PodNamespaceEnv))
	} else if msgs := validation.IsDNS1123Label(c.OperatorNamespace); len(msgs) > 0 {
		errs = append(errs, fmt.Errorf("--operator-namespace %q is not a namespace name: %s", c.OperatorNamespace, strings.Join(msgs, "; ")))
	}
	for _, ns := range c.WatchNamespaces {
		if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("--watch-namespaces entry %q is not a namespace name: %s", ns, strings.Join(msgs, "; ")))
		}
	}
	if c.TransportReplicas < 1 {
		errs = append(errs, fmt.Errorf("--transport-replicas must be at least 1, got %d", c.TransportReplicas))
	}
	if c.ProbeInterval <= 0 {
		errs = append(errs, fmt.Errorf("--probe-interval must be positive, got %s", c.ProbeInterval))
	}
	if c.ScrapeInterval <= 0 {
		errs = append(errs, fmt.Errorf("--scrape-interval must be positive, got %s", c.ScrapeInterval))
	}
	if c.MaxConcurrentReconciles < 1 {
		errs = append(errs, fmt.Errorf("--max-concurrent-reconciles must be at least 1, got %d", c.MaxConcurrentReconciles))
	}
	if c.TransportTerminationGracePeriodSeconds < 1 {
		errs = append(errs, fmt.Errorf("--transport-termination-grace-period-seconds must be at least 1, got %d", c.TransportTerminationGracePeriodSeconds))
	}
	errs = append(errs, c.L2.validate()...)
	return errors.Join(errs...)
}

// validate checks the platform settings against Pylon's own startup rules,
// so a bad value fails the operator rather than every transport pod.
func (l *L2Config) validate() []error {
	var errs []error
	switch {
	case l.DiscoverySeed == "" && len(l.Seeds) == 0:
		errs = append(errs, errors.New("set --l2-discovery-seed (the environment's seed) or --l2-seeds"))
	case l.DiscoverySeed != "" && len(l.Seeds) > 0:
		errs = append(errs, errors.New("--l2-discovery-seed and --l2-seeds are exclusive: set one"))
	}
	if l.DiscoverySeed != "" {
		if err := validateSeedURL(l.DiscoverySeed); err != nil {
			errs = append(errs, fmt.Errorf("--l2-discovery-seed %q: %w", l.DiscoverySeed, err))
		}
		if l.TLSServerName != "" {
			errs = append(errs, errors.New("--l2-tls-server-name applies to --l2-seeds only; the replica list names each replica's server"))
		}
	}
	for _, seed := range l.Seeds {
		if err := validateSeed(seed); err != nil {
			errs = append(errs, fmt.Errorf("--l2-seeds entry %q: %w", seed, err))
		}
	}
	// D-PRL-09 (SRD PRL-01): the relay announces the pool, so it dials
	// Stargate: the environment's list, or one fixed replica.
	if len(l.Seeds) > 1 {
		errs = append(errs, fmt.Errorf("--l2-seeds names %d replicas, but the pool relay dials one fixed replica or follows --l2-discovery-seed's list: name one", len(l.Seeds)))
	}
	if l.TLSServerName != "" {
		if msgs := validation.IsDNS1123Subdomain(l.TLSServerName); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("--l2-tls-server-name %q is not a DNS name: %s", l.TLSServerName, strings.Join(msgs, "; ")))
		}
	}
	switch {
	case l.CAConfigMap == "" && !l.TLSInsecure:
		errs = append(errs, errors.New("set --l2-ca-configmap (the L2 CA bundle), or --l2-tls-insecure for a local cluster"))
	case l.CAConfigMap != "" && l.TLSInsecure:
		errs = append(errs, errors.New("--l2-ca-configmap and --l2-tls-insecure are exclusive: set one"))
	}
	if l.CAConfigMap != "" {
		if msgs := validation.IsDNS1123Subdomain(l.CAConfigMap); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("--l2-ca-configmap %q is not a ConfigMap name: %s", l.CAConfigMap, strings.Join(msgs, "; ")))
		}
	}
	if listen := l.FeedListen; listen != "" && listen != "4434" && !strings.HasSuffix(listen, ":4434") {
		errs = append(errs, fmt.Errorf("--l2-feed-listen %q must be 4434 or a socket address whose port is 4434, such as [::]:4434", listen))
	}
	// D-PXY-15 (SRD PXY-07): the relay's trust in the feed is explicit too.
	switch {
	case l.FeedCAConfigMap == "" && !l.FeedTLSInsecure:
		errs = append(errs, errors.New("set --l2-feed-ca-configmap (the CA of the Pylons' feed certificates), or --l2-feed-tls-insecure for a local cluster"))
	case l.FeedCAConfigMap != "" && l.FeedTLSInsecure:
		errs = append(errs, errors.New("--l2-feed-ca-configmap and --l2-feed-tls-insecure are exclusive: set one"))
	}
	if l.FeedCAConfigMap != "" {
		if msgs := validation.IsDNS1123Subdomain(l.FeedCAConfigMap); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("--l2-feed-ca-configmap %q is not a ConfigMap name: %s", l.FeedCAConfigMap, strings.Join(msgs, "; ")))
		}
	}
	if !(l.InputTPSCapacity > 0) || math.IsInf(l.InputTPSCapacity, 0) {
		errs = append(errs, fmt.Errorf("--l2-input-tps-capacity must be a positive number, got %v", l.InputTPSCapacity))
	}
	for _, f := range l.AllowedFeatures {
		if !featureName.MatchString(f) {
			errs = append(errs, fmt.Errorf("--l2-allowed-features entry %q is not a feature name", f))
		}
	}
	// D-SEC-02 (SRD SEC-L2-02): the pods' production check would refuse these
	// at startup, so the operator refuses them first.
	if l.ProductionConfigCheck {
		for _, insecure := range []struct {
			set  bool
			what string
		}{
			{l.TLSInsecure, "--l2-tls-insecure"},
			{l.FeedTLSInsecure, "--l2-feed-tls-insecure"},
			{strings.HasPrefix(strings.ToLower(l.DiscoverySeed), "http://"), "a plaintext http:// --l2-discovery-seed"},
		} {
			if insecure.set {
				errs = append(errs, fmt.Errorf("%s fails the pods' production configuration check; set --l2-production-config-check=false for a local cluster", insecure.what))
			}
		}
	}
	if l.RemovalTimeout <= 0 {
		errs = append(errs, fmt.Errorf("--l2-removal-timeout must be positive, got %s", l.RemovalTimeout))
	}
	return errs
}

// validateSeedURL accepts http(s)://HOST[:PORT] with nothing after the
// authority, as Pylon's --l2-discovery-seed does.
func validateSeedURL(seed string) error {
	u, err := url.Parse(seed)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("must be http(s)://HOST[:PORT]")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("has no host")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be http(s)://HOST[:PORT] with no user, path, query or fragment")
	}
	return nil
}

// validateSeed accepts HOST:PORT or HOST:PORT=SERVER_NAME, Pylon's --l2-seed.
func validateSeed(seed string) error {
	addr, name, named := strings.Cut(seed, "=")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be HOST:PORT or HOST:PORT=SERVER_NAME: %w", err)
	}
	if host == "" {
		return errors.New("has no host")
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return fmt.Errorf("port %q is not 1 to 65535", port)
	}
	if named {
		if msgs := validation.IsDNS1123Subdomain(name); len(msgs) > 0 {
			return fmt.Errorf("server name %q is not a DNS name: %s", name, strings.Join(msgs, "; "))
		}
	}
	return nil
}

// FeedListenAddress is the value of PYLON_L2_FEED_LISTEN: FeedListen, or the
// port 4434 when it is unset.
func (l *L2Config) FeedListenAddress() string {
	if l.FeedListen == "" {
		return "4434"
	}
	return l.FeedListen
}

// PylonSeeds are the --l2-seed values of every transport pod: Seeds, with
// TLSServerName appended to each entry that names no server.
func (l *L2Config) PylonSeeds() []string {
	out := make([]string, 0, len(l.Seeds))
	for _, seed := range l.Seeds {
		if l.TLSServerName != "" && !strings.Contains(seed, "=") {
			seed += "=" + l.TLSServerName
		}
		out = append(out, seed)
	}
	return out
}

// ManagerOptions builds the controller-runtime manager options. When
// WatchNamespaces is set, caches of namespaced objects are restricted to those
// namespaces; cluster-scoped objects such as Nodes and Namespaces are
// unaffected.
//
// The caches of the objects the transport step and the membership observer
// read are narrowed further: Deployments, ReplicaSets, Pods, ServiceAccounts,
// Roles, RoleBindings, ClusterRoleBindings and NetworkPolicies to those
// labelled ManagedByLabel=ManagedBy, which are the transport and relay
// Deployments, their ReplicaSets and pods (the Deployment copies its template
// labels to both), their ServiceAccounts and the feed's RBAC and
// NetworkPolicy, and ConfigMaps to the labelled ones (declarations and CA
// copies) plus every ConfigMap of OperatorNamespace, where the CA sources
// live. A Secret is read only as metadata, to see that the feed certificate
// exists (D-PXY-15): never its content.
func (c *Config) ManagerOptions(scheme *runtime.Scheme) ctrl.Options {
	opts := ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: c.MetricsBindAddress},
		HealthProbeBindAddress:        c.HealthProbeBindAddress,
		LeaderElection:                c.LeaderElect,
		LeaderElectionID:              LeaderElectionID,
		LeaderElectionReleaseOnCancel: true,
	}
	if len(c.WatchNamespaces) > 0 {
		namespaces := make(map[string]cache.Config, len(c.WatchNamespaces))
		for _, ns := range c.WatchNamespaces {
			namespaces[ns] = cache.Config{}
		}
		opts.Cache = cache.Options{DefaultNamespaces: namespaces}
	}
	managed := labels.SelectorFromSet(labels.Set{ManagedByLabel: ManagedBy})
	opts.Cache.ByObject = map[client.Object]cache.ByObject{
		&appsv1.Deployment{}:     {Label: managed},
		&appsv1.ReplicaSet{}:     {Label: managed},
		&corev1.Pod{}:            {Label: managed},
		&corev1.ServiceAccount{}: {Label: managed},
		&corev1.ConfigMap{}:      {Namespaces: c.configMapNamespaces(managed)},
		// D-PXY-15 (SRD PXY-07): the feed's objects. The ClusterRoleBinding is
		// cluster-scoped, so it is cached whatever --watch-namespaces says.
		&rbacv1.Role{}:                {Label: managed},
		&rbacv1.RoleBinding{}:         {Label: managed},
		&rbacv1.ClusterRoleBinding{}:  {Label: managed},
		&networkingv1.NetworkPolicy{}: {Label: managed},
	}
	return opts
}

// configMapNamespaces caches the labelled ConfigMaps of every watched
// namespace, or of every namespace, and all ConfigMaps of OperatorNamespace.
func (c *Config) configMapNamespaces(managed labels.Selector) map[string]cache.Config {
	out := map[string]cache.Config{}
	if len(c.WatchNamespaces) == 0 {
		out[cache.AllNamespaces] = cache.Config{LabelSelector: managed}
	}
	for _, ns := range c.WatchNamespaces {
		out[ns] = cache.Config{LabelSelector: managed}
	}
	if c.OperatorNamespace != "" {
		out[c.OperatorNamespace] = cache.Config{}
	}
	return out
}

// stringList is a flag.Value for a comma-separated, de-duplicated and sorted
// list.
type stringList []string

func (l *stringList) String() string {
	if l == nil {
		return ""
	}
	return strings.Join(*l, ",")
}

func (l *stringList) Set(value string) error {
	seen := map[string]struct{}{}
	out := []string{}
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	*l = out
	return nil
}

// int32Value is a flag.Value for an int32.
type int32Value int32

func (v *int32Value) String() string {
	if v == nil {
		return "0"
	}
	return strconv.FormatInt(int64(*v), 10)
}

func (v *int32Value) Set(value string) error {
	n, err := strconv.ParseInt(value, 10, 32)
	if err != nil {
		return err
	}
	*v = int32Value(n)
	return nil
}
