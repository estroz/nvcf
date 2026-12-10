// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::net::SocketAddr;
use std::time::Duration;

use stargate::runtime::{
    BoundStargateListeners, StargateRuntime, StargateRuntimeConfig, WarmupConfig,
};

use crate::common::{SelfDiscovery, base_config, init_crypto, make_stargate_runtime};

fn make_stargate_runtime_with_warmup(
    id: &str,
    warmup: WarmupConfig,
) -> (SocketAddr, SocketAddr, StargateRuntime) {
    let ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config: StargateRuntimeConfig = base_config(id, ephemeral, ephemeral);
    config.warmup = warmup;
    let listeners = BoundStargateListeners::bind(&mut config).expect("test listeners should bind");
    let grpc_addr = config.grpc_listen_addr;
    let http_addr = config.http_listen_addr;
    let discovery = Box::new(SelfDiscovery::new(id, grpc_addr, http_addr));
    (
        grpc_addr,
        http_addr,
        StargateRuntime::new(config, discovery, listeners, None),
    )
}

#[tokio::test]
async fn healthz_returns_200() {
    init_crypto();

    let (_grpc_addr, http_addr, runtime) = make_stargate_runtime("test-sg-healthz");
    let handle = runtime.start().await.expect("stargate failed to start");

    let http_client = reqwest::Client::new();
    let resp = http_client
        .get(format!("http://{http_addr}/healthz"))
        .send()
        .await
        .expect("healthz request failed");
    assert_eq!(resp.status(), 200);

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn readyz_returns_200_when_warmup_is_disabled() {
    init_crypto();

    let warmup = WarmupConfig {
        warmup_duration: Duration::ZERO,
        sample_interval: Duration::from_millis(50),
        stabilization_window: 5,
    };
    let (_grpc_addr, http_addr, runtime) =
        make_stargate_runtime_with_warmup("test-sg-readyz-no-warmup", warmup);
    let handle = runtime.start().await.expect("stargate failed to start");

    let response = reqwest::Client::new()
        .get(format!("http://{http_addr}/readyz"))
        .send()
        .await
        .expect("readyz request failed");
    assert_eq!(response.status(), 200);

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn readyz_returns_503_during_warmup() {
    init_crypto();

    let (_grpc_addr, http_addr, runtime) = make_stargate_runtime("test-sg-readyz");
    let handle = runtime.start().await.expect("stargate failed to start");

    let http_client = reqwest::Client::new();
    let resp = http_client
        .get(format!("http://{http_addr}/readyz"))
        .send()
        .await
        .expect("readyz request failed");
    assert_eq!(resp.status(), 503);

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}

/// Readiness warmup keeps `/readyz` unavailable until the fixed window elapses.
#[tokio::test]
async fn readyz_returns_503_during_warmup_window() {
    init_crypto();

    let warmup = WarmupConfig {
        warmup_duration: Duration::from_millis(300),
        sample_interval: Duration::from_millis(50),
        stabilization_window: 100, // very high: stabilization cannot fire, only timeout
    };
    let (_grpc_addr, http_addr, runtime) =
        make_stargate_runtime_with_warmup("test-sg-readyz-warmup-503", warmup);
    let handle = runtime.start().await.expect("stargate failed to start");

    let http_client = reqwest::Client::new();

    // During the warmup window the replica should be not-ready.
    let resp = http_client
        .get(format!("http://{http_addr}/readyz"))
        .send()
        .await
        .expect("readyz request during warmup failed");
    assert_eq!(
        resp.status(),
        503,
        "readyz should return 503 during warmup window"
    );

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}

/// Readiness warmup fixed window promotes the replica to ready once it elapses,
/// even when no backends register during that window.
#[tokio::test]
async fn readyz_promotes_to_ready_after_warmup_window_elapses() {
    init_crypto();

    let warmup = WarmupConfig {
        warmup_duration: Duration::from_millis(200),
        sample_interval: Duration::from_millis(50),
        stabilization_window: 100, // very high: stabilization cannot fire, only timeout
    };
    let (_grpc_addr, http_addr, runtime) =
        make_stargate_runtime_with_warmup("test-sg-readyz-warmup-promote", warmup);
    let handle = runtime.start().await.expect("stargate failed to start");

    let http_client = reqwest::Client::new();

    // Wait for the warmup window to elapse with margin.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let resp = http_client
        .get(format!("http://{http_addr}/readyz"))
        .send()
        .await
        .expect("readyz request after warmup failed");
    assert_eq!(
        resp.status(),
        200,
        "readyz should return 200 after warmup window elapses"
    );

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}

// D-SG-23 (SRD RES-12): with drains on, the runtime's `/readyz` stays 503 until both drain
// ConfigMaps were read once, whatever the warmup, and inference requests sent to it directly get
// 503 `drains_not_synced`; `/debug/state` shows the drain set.
#[tokio::test]
async fn readyz_waits_for_both_drain_configmaps() {
    use stargate::drains::{DrainConfig, DrainFeed, DrainSourceConfig, DrainSourceKind};

    init_crypto();
    let warmup = WarmupConfig {
        warmup_duration: Duration::ZERO,
        sample_interval: Duration::from_millis(50),
        stabilization_window: 5,
    };
    let feed = DrainFeed::new();
    let ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config: StargateRuntimeConfig =
        base_config("test-sg-readyz-drains", ephemeral, ephemeral);
    config.warmup = warmup;
    config.drains = DrainConfig {
        source: Some(DrainSourceConfig::Feed(feed.clone())),
        ..DrainConfig::default()
    };
    let listeners = BoundStargateListeners::bind(&mut config).expect("test listeners should bind");
    let http_addr = config.http_listen_addr;
    let discovery = Box::new(SelfDiscovery::new(
        "test-sg-readyz-drains",
        config.grpc_listen_addr,
        http_addr,
    ));
    let handle = StargateRuntime::new(config, discovery, listeners, None)
        .start()
        .await
        .expect("stargate failed to start");
    let client = reqwest::Client::new();
    let readyz = || async {
        client
            .get(format!("http://{http_addr}/readyz"))
            .send()
            .await
            .expect("readyz request failed")
            .status()
    };

    let chat = || async {
        let response = client
            .post(format!("http://{http_addr}/v1/chat/completions"))
            .header("x-model", "m")
            .header("x-request-id", "drain-sync")
            .header("x-input-tokens", "1")
            .body(r#"{"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("chat request failed");
        let code = response
            .headers()
            .get("x-stargate-error-code")
            .map(|code| code.to_str().unwrap().to_owned());
        (response.status(), code)
    };

    assert_eq!(readyz().await, 503, "no drain ConfigMap read yet");
    // D-SG-23 (SRD RES-12): probed directly, past the Service, it still places nothing.
    assert_eq!(
        chat().await,
        (
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            Some("drains_not_synced".to_owned())
        )
    );
    feed.publish(DrainSourceKind::Managed, Some(Default::default()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(readyz().await, 503, "only the managed set read");
    feed.publish(DrainSourceKind::BreakGlass, None);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while readyz().await != 200 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "ready once both were read"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (_, code) = chat().await;
    assert_ne!(
        code.as_deref(),
        Some("drains_not_synced"),
        "synced: the request is routed (no pool serves the model here)"
    );
    let debug_addr = handle.debug_addr().expect("operator listener");
    let state: serde_json::Value = client
        .get(format!("http://{debug_addr}/debug/state"))
        .send()
        .await
        .expect("debug state request failed")
        .json()
        .await
        .expect("debug state is JSON");
    assert_eq!(state["drains"]["enabled"], true);
    assert_eq!(state["drains"]["synced"], true);

    handle.begin_shutdown();
    handle.wait_for_shutdown(Duration::from_secs(5)).await;
}
