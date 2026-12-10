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

package config

import (
	"flag"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// noNamespaceSource clears both defaults of --operator-namespace.
func noNamespaceSource(t *testing.T) {
	t.Helper()
	t.Setenv(PodNamespaceEnv, "")
	setNamespaceFile(t, filepath.Join(t.TempDir(), "missing"))
}

func setNamespaceFile(t *testing.T, path string) {
	t.Helper()
	old := serviceAccountNamespaceFile
	serviceAccountNamespaceFile = path
	t.Cleanup(func() { serviceAccountNamespaceFile = old })
}

func parse(t *testing.T, args ...string) (Config, error) {
	t.Helper()
	var c Config
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.BindFlags(fs)
	err := fs.Parse(args)
	return c, err
}

func valid(t *testing.T, extra ...string) Config {
	t.Helper()
	c, err := parse(t, append([]string{
		"--cluster-id=spark-berlin",
		"--pylon-image=nvcr.io/example/pylon:1.0",
		"--operator-namespace=pylon-operator",
		"--l2-discovery-seed=https://stargate.l2.example:443",
		"--l2-ca-configmap=l2-ca",
		"--l2-feed-ca-configmap=l2-feed-ca",
	}, extra...)...)
	require.NoError(t, err)
	return c
}

func TestDefaults(t *testing.T) {
	noNamespaceSource(t)
	c, err := parse(t)
	require.NoError(t, err)
	assert.Equal(t, Config{
		TransportReplicas:                      1,
		ProbeInterval:                          10 * time.Second,
		ScrapeInterval:                         5 * time.Second,
		MaxConcurrentReconciles:                8,
		TransportTerminationGracePeriodSeconds: 110,
		MetricsBindAddress:                     metricsserver.DefaultBindAddress,
		HealthProbeBindAddress:                 ":8081",
		L2: L2Config{
			InputTPSCapacity:      100,
			RemovalTimeout:        2 * time.Minute,
			ProductionConfigCheck: true,
		},
	}, c)
}

func TestOperatorNamespaceDefault(t *testing.T) {
	file := filepath.Join(t.TempDir(), "namespace")
	require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))
	setNamespaceFile(t, file)

	t.Setenv(PodNamespaceEnv, " from-env ")
	c, err := parse(t)
	require.NoError(t, err)
	assert.Equal(t, "from-env", c.OperatorNamespace, "POD_NAMESPACE wins")

	t.Setenv(PodNamespaceEnv, "")
	c, err = parse(t)
	require.NoError(t, err)
	assert.Equal(t, "from-file", c.OperatorNamespace, "then the service account namespace")

	c, err = parse(t, "--operator-namespace=explicit")
	require.NoError(t, err)
	assert.Equal(t, "explicit", c.OperatorNamespace, "the flag overrides both")
}

// D-DEP-09 (SRD MDL-14), D-DEP-08 (SRD MDL-13): every platform setting is a flag.
func TestParseAllFlags(t *testing.T) {
	c, err := parse(t,
		"--cluster-id=spark-berlin",
		"--pylon-image=nvcr.io/example/pylon:1.0",
		"--pylon-image-pull-policy=IfNotPresent",
		"--watch-namespaces= models, team-b,,models ",
		"--transport-replicas=2",
		"--probe-interval=30s",
		"--scrape-interval=2s",
		"--max-concurrent-reconciles=3",
		"--transport-termination-grace-period-seconds=120",
		"--metrics-bind-address=:8443",
		"--health-probe-bind-address=:9440",
		"--leader-elect",
		"--operator-namespace=ops",
		"--l2-seeds=stargate-0.l2.svc:50072",
		"--l2-tls-server-name=stargate.l2.test",
		"--l2-tls-insecure",
		"--l2-feed-tls-insecure",
		"--l2-feed-network-policy",
		"--l2-feed-listen=[::]:4434",
		"--l2-production-config-check=false",
		"--l2-input-tps-capacity=2200.5",
		"--l2-allowed-features=stateful_responses,kv_aware_selection",
		"--l2-removal-timeout=30s",
	)
	require.NoError(t, err)
	require.NoError(t, c.Validate())
	assert.Equal(t, Config{
		ClusterID:                              "spark-berlin",
		PylonImage:                             "nvcr.io/example/pylon:1.0",
		PylonImagePullPolicy:                   "IfNotPresent",
		WatchNamespaces:                        []string{"models", "team-b"},
		TransportReplicas:                      2,
		ProbeInterval:                          30 * time.Second,
		ScrapeInterval:                         2 * time.Second,
		MaxConcurrentReconciles:                3,
		TransportTerminationGracePeriodSeconds: 120,
		MetricsBindAddress:                     ":8443",
		HealthProbeBindAddress:                 ":9440",
		LeaderElect:                            true,
		OperatorNamespace:                      "ops",
		L2: L2Config{
			Seeds:             []string{"stargate-0.l2.svc:50072"},
			TLSServerName:     "stargate.l2.test",
			TLSInsecure:       true,
			FeedTLSInsecure:   true,
			FeedNetworkPolicy: true,
			FeedListen:        "[::]:4434",
			InputTPSCapacity:  2200.5,
			AllowedFeatures:   []string{"kv_aware_selection", "stateful_responses"},
			RemovalTimeout:    30 * time.Second,
		},
	}, c)
	assert.Equal(t, []string{"stargate-0.l2.svc:50072=stargate.l2.test"}, c.L2.PylonSeeds(),
		"the server name applies to seeds that name none")
	c.L2.TLSServerName = ""
	assert.Equal(t, c.L2.Seeds, c.L2.PylonSeeds())
}

func TestParseRejectsBadReplicas(t *testing.T) {
	_, err := parse(t, "--transport-replicas=many")
	assert.Error(t, err)
	_, err = parse(t, "--transport-replicas=4294967296")
	assert.Error(t, err)
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		mutate  func(*Config)
		wantErr []string
	}{
		{name: "valid"},
		{
			name: "missing required flags",
			mutate: func(c *Config) {
				c.ClusterID, c.PylonImage, c.OperatorNamespace = "", "", ""
				c.L2.DiscoverySeed, c.L2.CAConfigMap, c.L2.FeedCAConfigMap = "", "", ""
			},
			wantErr: []string{
				"--cluster-id is required",
				"--pylon-image is required",
				"--operator-namespace is required; set it or POD_NAMESPACE",
				"set --l2-discovery-seed (the environment's seed) or --l2-seeds",
				"set --l2-ca-configmap (the L2 CA bundle), or --l2-tls-insecure for a local cluster",
				"set --l2-feed-ca-configmap (the CA of the Pylons' feed certificates), or --l2-feed-tls-insecure for a local cluster",
			},
		},
		{
			name:    "operator namespace is not a namespace name",
			args:    []string{"--operator-namespace=Ops_NS"},
			wantErr: []string{`--operator-namespace "Ops_NS" is not a namespace name`},
		},
		{
			name:    "seed and seeds",
			args:    []string{"--l2-seeds=stargate:50072"},
			wantErr: []string{"--l2-discovery-seed and --l2-seeds are exclusive"},
		},
		{
			name:    "seed with a path",
			args:    []string{"--l2-discovery-seed=https://stargate.l2.example/v2"},
			wantErr: []string{`--l2-discovery-seed "https://stargate.l2.example/v2": must be http(s)://HOST[:PORT] with no user, path, query or fragment`},
		},
		{
			name:    "seed without a scheme",
			args:    []string{"--l2-discovery-seed=stargate.l2.example:443"},
			wantErr: []string{`--l2-discovery-seed "stargate.l2.example:443": must be http(s)://HOST[:PORT]`},
		},
		{
			name:    "seed without a host",
			args:    []string{"--l2-discovery-seed=http://:443"},
			wantErr: []string{"has no host"},
		},
		{
			name:    "unparseable seed",
			args:    []string{"--l2-discovery-seed=http://[::1"},
			wantErr: []string{`--l2-discovery-seed "http://[::1"`},
		},
		{
			name: "plaintext seed for development",
			args: []string{"--l2-discovery-seed=http://stargate.l2.svc:50071", "--l2-production-config-check=false"},
		},
		{
			name:    "server name with the discovery seed",
			args:    []string{"--l2-tls-server-name=stargate"},
			wantErr: []string{"--l2-tls-server-name applies to --l2-seeds only"},
		},
		{
			name: "bad fixed seeds",
			mutate: func(c *Config) {
				c.L2.DiscoverySeed = ""
				c.L2.Seeds = []string{"stargate", "stargate:0", ":50072", "stargate:50072=Bad Name", "stargate:http"}
				c.L2.TLSServerName = "Not A Name"
			},
			wantErr: []string{
				`--l2-seeds entry "stargate": must be HOST:PORT or HOST:PORT=SERVER_NAME`,
				`--l2-seeds entry "stargate:0": port "0" is not 1 to 65535`,
				`--l2-seeds entry ":50072": has no host`,
				`--l2-seeds entry "stargate:50072=Bad Name": server name "Bad Name" is not a DNS name`,
				`--l2-seeds entry "stargate:http": port "http" is not 1 to 65535`,
				`--l2-tls-server-name "Not A Name" is not a DNS name`,
			},
		},
		{
			name:    "CA and insecure",
			args:    []string{"--l2-tls-insecure"},
			wantErr: []string{"--l2-ca-configmap and --l2-tls-insecure are exclusive"},
		},
		{
			// D-PXY-15 (SRD PXY-07): the relay's trust in the feed is explicit.
			name:    "feed CA and feed insecure",
			args:    []string{"--l2-feed-tls-insecure"},
			wantErr: []string{"--l2-feed-ca-configmap and --l2-feed-tls-insecure are exclusive"},
		},
		{
			name:    "bad feed CA ConfigMap name",
			args:    []string{"--l2-feed-ca-configmap=Not A Name"},
			wantErr: []string{`--l2-feed-ca-configmap "Not A Name" is not a ConfigMap name`},
		},
		{
			name: "the feed CA may be the L2 CA",
			args: []string{"--l2-feed-ca-configmap=l2-ca"},
		},
		{
			name:    "feed listen on another port",
			args:    []string{"--l2-feed-listen=[::]:9000"},
			wantErr: []string{`--l2-feed-listen "[::]:9000" must be 4434 or a socket address whose port is 4434`},
		},
		{name: "feed listen on the default port", args: []string{"--l2-feed-listen=4434"}},
		{name: "feed listen IPv6", args: []string{"--l2-feed-listen=[::]:4434"}},
		{
			// D-PRL-09 (SRD PRL-01): the relay dials one fixed replica or follows the list.
			name: "more than one fixed seed",
			mutate: func(c *Config) {
				c.L2.DiscoverySeed = ""
				c.L2.Seeds = []string{"stargate-0:50072", "stargate-1:50072"}
			},
			wantErr: []string{"--l2-seeds names 2 replicas, but the pool relay dials one fixed replica"},
		},
		{
			// D-SEC-02 (SRD SEC-L2-02): the pods' production check would refuse these.
			name: "production check with insecure settings",
			mutate: func(c *Config) {
				c.L2.CAConfigMap, c.L2.TLSInsecure = "", true
				c.L2.FeedCAConfigMap, c.L2.FeedTLSInsecure = "", true
				c.L2.DiscoverySeed = "http://stargate.l2.example:80"
			},
			wantErr: []string{
				"--l2-tls-insecure fails the pods' production configuration check",
				"--l2-feed-tls-insecure fails the pods' production configuration check",
				"a plaintext http:// --l2-discovery-seed fails the pods' production configuration check",
			},
		},
		{
			name: "insecure settings are allowed with the production check off",
			args: []string{"--l2-production-config-check=false"},
			mutate: func(c *Config) {
				c.L2.CAConfigMap, c.L2.TLSInsecure = "", true
				c.L2.FeedCAConfigMap, c.L2.FeedTLSInsecure = "", true
				c.L2.DiscoverySeed = "http://stargate.l2.example:80"
			},
		},
		{
			name:    "bad CA ConfigMap name",
			args:    []string{"--l2-ca-configmap=Not A Name"},
			wantErr: []string{`--l2-ca-configmap "Not A Name" is not a ConfigMap name`},
		},
		{
			name:    "zero capacity",
			args:    []string{"--l2-input-tps-capacity=0"},
			wantErr: []string{"--l2-input-tps-capacity must be a positive number, got 0"},
		},
		{
			name:    "NaN capacity",
			mutate:  func(c *Config) { c.L2.InputTPSCapacity = math.NaN() },
			wantErr: []string{"--l2-input-tps-capacity must be a positive number, got NaN"},
		},
		{
			name:    "infinite capacity",
			mutate:  func(c *Config) { c.L2.InputTPSCapacity = math.Inf(1) },
			wantErr: []string{"--l2-input-tps-capacity must be a positive number, got +Inf"},
		},
		{
			name:    "bad feature name",
			args:    []string{"--l2-allowed-features=kv_aware_selection,KV-Aware"},
			wantErr: []string{`--l2-allowed-features entry "KV-Aware" is not a feature name`},
		},
		{
			name: "a feature this operator does not know is allowed",
			args: []string{"--l2-allowed-features=from_the_future"},
		},
		{
			name:    "non-positive removal timeout",
			args:    []string{"--l2-removal-timeout=0s"},
			wantErr: []string{"--l2-removal-timeout must be positive, got 0s"},
		},
		{
			name:    "cluster id is not a DNS label",
			args:    []string{"--cluster-id=Spark/Berlin"},
			wantErr: []string{`--cluster-id "Spark/Berlin" is not a DNS label`},
		},
		{
			name:    "bad namespace",
			args:    []string{"--watch-namespaces=models,Bad_NS"},
			wantErr: []string{`--watch-namespaces entry "Bad_NS"`},
		},
		{
			name:    "zero replicas",
			args:    []string{"--transport-replicas=0"},
			wantErr: []string{"--transport-replicas must be at least 1, got 0"},
		},
		{
			name:    "no grace period",
			args:    []string{"--transport-termination-grace-period-seconds=0"},
			wantErr: []string{"--transport-termination-grace-period-seconds must be at least 1, got 0"},
		},
		{
			name:    "no reconcile workers",
			args:    []string{"--max-concurrent-reconciles=0"},
			wantErr: []string{"--max-concurrent-reconciles must be at least 1, got 0"},
		},
		{
			name:    "non-positive intervals",
			args:    []string{"--probe-interval=0s", "--scrape-interval=-1s"},
			wantErr: []string{"--probe-interval must be positive", "--scrape-interval must be positive"},
		},
		{
			name: "every pull policy",
			args: []string{"--pylon-image-pull-policy=Never"},
		},
		{
			name:    "unknown pull policy",
			args:    []string{"--pylon-image-pull-policy=ifnotpresent"},
			wantErr: []string{`--pylon-image-pull-policy must be Always, IfNotPresent or Never, got "ifnotpresent"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid(t, tt.args...)
			if tt.mutate != nil {
				tt.mutate(&c)
			}
			err := c.Validate()
			if len(tt.wantErr) == 0 {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, want := range tt.wantErr {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// D-DEP-14 (SRD MDL-18): the operator caches only the objects it renders and
// the L2 CA source, and no Secret.
func TestManagerOptions(t *testing.T) {
	scheme := runtime.NewScheme()

	c := valid(t, "--leader-elect", "--metrics-bind-address=0")
	opts := c.ManagerOptions(scheme)
	assert.Same(t, scheme, opts.Scheme)
	assert.Equal(t, "0", opts.Metrics.BindAddress)
	assert.Equal(t, ":8081", opts.HealthProbeBindAddress)
	assert.True(t, opts.LeaderElection)
	assert.Equal(t, "pylon-operator.pylon.nvidia.com", opts.LeaderElectionID)
	assert.True(t, opts.LeaderElectionReleaseOnCancel)
	assert.Nil(t, opts.Cache.DefaultNamespaces, "all namespaces by default")

	require.Len(t, opts.Cache.ByObject, 9)
	managed := labels.SelectorFromSet(labels.Set{"app.kubernetes.io/managed-by": "pylon-operator"})
	for _, by := range []cache.ByObject{
		byObject[*appsv1.Deployment](t, opts.Cache.ByObject),
		byObject[*appsv1.ReplicaSet](t, opts.Cache.ByObject),
		byObject[*corev1.Pod](t, opts.Cache.ByObject),
		byObject[*corev1.ServiceAccount](t, opts.Cache.ByObject),
		// D-PXY-15: the feed's and the relay's access control.
		byObject[*rbacv1.Role](t, opts.Cache.ByObject),
		byObject[*rbacv1.RoleBinding](t, opts.Cache.ByObject),
		byObject[*rbacv1.ClusterRoleBinding](t, opts.Cache.ByObject),
		byObject[*networkingv1.NetworkPolicy](t, opts.Cache.ByObject),
	} {
		assert.Equal(t, managed.String(), by.Label.String())
		assert.Nil(t, by.Namespaces)
	}
	for obj := range opts.Cache.ByObject {
		_, isSecret := obj.(*corev1.Secret)
		assert.False(t, isSecret, "no Secret is cached in full: the feed certificate is read as metadata")
	}
	configMaps := byObject[*corev1.ConfigMap](t, opts.Cache.ByObject)
	assert.Equal(t, map[string]cache.Config{
		cache.AllNamespaces: {LabelSelector: managed},
		"pylon-operator":    {},
	}, configMaps.Namespaces, "labelled ConfigMaps everywhere, every ConfigMap of the operator namespace")

	c = valid(t, "--watch-namespaces=models,team-b")
	opts = c.ManagerOptions(scheme)
	assert.False(t, opts.LeaderElection)
	require.Len(t, opts.Cache.DefaultNamespaces, 2)
	assert.Contains(t, opts.Cache.DefaultNamespaces, "models")
	assert.Contains(t, opts.Cache.DefaultNamespaces, "team-b")
	configMaps = byObject[*corev1.ConfigMap](t, opts.Cache.ByObject)
	assert.Equal(t, map[string]cache.Config{
		"models":         {LabelSelector: managed},
		"team-b":         {LabelSelector: managed},
		"pylon-operator": {},
	}, configMaps.Namespaces, "the watched namespaces and the operator namespace")
}

func byObject[T client.Object](t *testing.T, m map[client.Object]cache.ByObject) cache.ByObject {
	t.Helper()
	for obj, by := range m {
		if _, ok := obj.(T); ok {
			return by
		}
	}
	var zero T
	t.Fatalf("no cache.ByObject for %T", zero)
	return cache.ByObject{}
}

func TestFlagValueStrings(t *testing.T) {
	var nilList *stringList
	assert.Equal(t, "", nilList.String())
	list := stringList{"a", "b"}
	assert.Equal(t, "a,b", list.String())

	var nilInt *int32Value
	assert.Equal(t, "0", nilInt.String())
	v := int32Value(3)
	assert.Equal(t, "3", v.String())
}

func TestFeedListenAddress(t *testing.T) {
	l := L2Config{}
	assert.Equal(t, "4434", l.FeedListenAddress(), "Pylon binds 0.0.0.0 by default")
	l.FeedListen = "[::]:4434"
	assert.Equal(t, "[::]:4434", l.FeedListenAddress())
}
