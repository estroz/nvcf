# LLM Request Router Metrics

The LLM Request Router serves Prometheus metrics from
`llm-request-router:9090/metrics` when
`llmRequestRouter.metrics.enabled` is `true`. The standalone request-router
chart defaults this value to `false`.

The self-managed stack maps
`addons.llm.requestRouter.metrics.enabled` to this chart value. It defaults to
`true` when the LLM add-on is enabled. The request-router chart passes
`--metrics-port` and uses Stargate's default `stargate_` metric prefix and
`stargate` trace service name.

## Label Boundaries

Use bounded labels only. Keep `routing_key`, `model`, `inference_server_id`,
`algorithm`, `selection`, `session_state`, `status`, `result`, `reason`,
`frame`, `pool_id`, `cache`, `source`, `turn`, `member`, and `action` to bounded
service dimensions. Pool IDs are bounded by the issuer registry. Routing
expression content never becomes a label value. Do not add request IDs, session
IDs, conversation keys, caller accounts, function IDs, organization IDs, project
IDs, raw URLs, raw prompts, authorization values, or other unbounded request
fields as metric labels.

## Metrics

| Metric name | Type | Source endpoint | Labels | Notes |
| --- | --- | --- | --- | --- |
| `stargate_requests_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `inference_server_id`, `status` | Total proxied requests by selected backend and status. |
| `stargate_proxy_attempts_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `inference_server_id`, `result` | Upstream proxy attempts by selected backend and result. |
| `stargate_proxy_retries_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `reason` | Total proxy retries by retry reason. |
| `stargate_routing_selections_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `algorithm`, `selection` | Primary and ranked fallback cluster choices used for upstream attempts. `selection` is `primary` or `fallback`; for `first-turn-rendezvous` it is the placement step: `hint`, `home`, `walk`, `spill`, or `fallback`. |
| `stargate_routing_kv_free_token_fallback_selections_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `algorithm` | Routes selected after a higher-ranked candidate failed the KV free-token check. |
| `stargate_routing_session_selections_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `algorithm`, `session_state`, `selection` | Cluster choices for requests classified by `last_cluster_affinity`. `session_state` is `new`, `returning`, or `stale`. For `returning`, `primary` means the request went to its last cluster; for `new` and `stale`, it means the cluster came from the affinity group. Every state and selection pair starts at zero once a routing key, model, and algorithm records its first classified request. |
| `stargate_routing_expressions_total` | Counter | `llm-request-router:9090/metrics` | `algorithm`, `cache` | Accepted `x-routing-method` values with parameters. `cache` is `hit`, `build`, or `rebuild`. Values without parameters and rejected values are not counted. Rejected `x-routing-method` values write the warn log `invalid routing algorithm header` with their `rejection_reason`. |
| `stargate_conversation_keys_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `source`, `result`, `turn` | Placement keys decided before placement for `first-turn-rendezvous` requests; other algorithms record nothing. `source` is `ck2` (the conversation key), `sk1` (no `ck2`; the session placement key of the caller's session key), or `none`; before the ck2 release the first two were `ck1` and `session`. `result` is `keyed`, a no-key reason of the `ck2` spec (`not_an_object`, `invalid_json`, `window_exceeded`, `no_user_message`, `empty_text`, `tool_call_before_user`, `too_many_entries`, `unsupported_content`), `unsupported_endpoint` (a route without `ck2`: anything but chat completions, Responses, completions and Messages), `body_unavailable` (the body did not cover the first 256 KiB within the prefetch deadline, so it was placed without inspection), or `invalid_caller_account` (`x-caller-account` is not UTF-8). `turn` is `first`, `continuing`, or `unknown`; it is `unknown` without a `ck2` key. |
| `stargate_stateful_requests_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `member`, `action` | Requests that need stored state, for every model. `member` is `previous_response_id` or `conversation` (a top-level member of a `/v1/responses` body, wherever it appears in the body), `stored_response` (`GET`, `DELETE` or `POST /v1/responses/{id}`; labelled with an empty `routing_key` and `model`), or `undetermined` when the body scan could not decide (the body is not a JSON object or is invalid JSON, refused with `400 invalid_request`, or did not arrive within the prefetch deadline, refused with `408 request_body_timeout`). `action` is always `refused`; the label stays for compatibility. |
| `stargate_prefetch_budget_refusals_total` | Counter | `llm-request-router:9090/metrics` | none | Requests answered `503 stargate_overloaded` (with `Retry-After`) because the process-wide budget for `/v1/responses` bodies read whole before placement (`--proxy-prefetch-body-budget-bytes`, default 1 GiB) was exhausted. |
| `stargate_routing_expression_cache_entries` | Gauge | `llm-request-router:9090/metrics` | none | Approximate number of routing targets that hold a routing expression configuration, with a capacity of 16384 per process. The router runs cache maintenance once a minute to remove entries idle for 15 minutes. Scrapes read the count without maintenance, so it can lag behind pending insertions or removals until the next maintenance run. |
| `stargate_proxy_retry_exhausted_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `reason` | Total requests that exhausted retry options. |
| `stargate_admission_rejections_total` | Counter | `llm-request-router:9090/metrics` | `routing_key`, `model`, `reason` | Requests rejected before an upstream attempt: `input_work_limit_exceeded` and `input_work_capacity_unavailable` from input-work admission, `routing_capacity_unavailable` when every eligible backend lacks capacity. These return `503` with `overloaded_error`. |
| `stargate_quic_connection_evictions_total` | Counter | `llm-request-router:9090/metrics` | `inference_server_id`, `reason` | Total QUIC pool evictions by backend and reason. |
| `stargate_quic_hot_path_reconnect_total` | Counter | `llm-request-router:9090/metrics` | `inference_server_id`, `result` | Direct QUIC reconnect attempts from the proxy hot path. |
| `stargate_tls_reloads_total` | Counter | `llm-request-router:9090/metrics` | `material_type`, `result` | Mounted TLS server identity reload attempts by result. |
| `stargate_tls_certificate_expiry_seconds` | Gauge | `llm-request-router:9090/metrics` | `material_type` | Unix timestamp when the active server identity expires. |
| `stargate_proxy_replay_buffer_bytes` | Histogram | `llm-request-router:9090/metrics` | `model` | Proxied request replay buffer size in bytes. |
| `stargate_proxy_duration_seconds` | Histogram | `llm-request-router:9090/metrics` | `routing_key`, `model`, `inference_server_id` | Time to first byte from upstream in seconds. |
| `stargate_routing_duration_seconds` | Histogram | `llm-request-router:9090/metrics` | `routing_key`, `model` | Load-balancer decision time in seconds. |
| `stargate_request_body_scan_seconds` | Histogram | `llm-request-router:9090/metrics` | `model` | Time spent scanning one request body before placement (stateful detection over the whole body for every `/v1/responses` request, the conversation key for `first-turn-rendezvous`), in seconds, without the wait for the body bytes. Requests that need no scan record nothing. The budget is 0.1 ms at p99; a Responses body costs about 0.7 ms per MiB for a realistic history and up to about 2.3 ms per MiB in the worst case; bodies over 256 KiB are scanned on the blocking pool. |
| `stargate_active_inference_servers` | Gauge | `llm-request-router:9090/metrics` | `routing_key`, `model` | Currently routable inference servers for a routing target. |
| `stargate_routing_reservations_active` | Gauge | `llm-request-router:9090/metrics` | `routing_key`, `model` | Local routing reservations not yet released or pruned. A reservation counts until its backend sends a registration update received at or after the soft TTL; time alone never ends it. Release after a queue estimate mismatch and removing or deregistering the backend also end it, so a backend that stops reporting keeps this gauge raised until it reports or deregisters. |
| `stargate_routing_reservation_ttl_seconds` | Histogram | `llm-request-router:9090/metrics` | `routing_key`, `model` | RTT-based soft reservation TTL in seconds after applying the configured bounds. After it, the next registration update from the backend ends the reservation. |
| `stargate_pool_control_frames_total` | Counter | `llm-request-router:9090/metrics` | `frame`, `result` | Pool control-stream frames. `frame` is `pool_hello`, `state_update`, `withdraw`, `token_refresh`, `unexpected`, `undecodable`, or `go_away` (sent by the router on graceful shutdown). `result` is `applied`, `stale` (revision not newer, acked without being applied), `rejected`, `error`, or `sent`. |
| `stargate_pool_control_ignored_models_total` | Counter | `llm-request-router:9090/metrics` | `pool_id`, `reason` | Model entries ignored on pool control streams. `undeclared`: announced models the issuer registry does not declare for the pool's namespace. `unannounced`: state entries for models the replica did not announce. |
| `stargate_pool_members` | Gauge | `llm-request-router:9090/metrics` | `pool_id` | Pool proxy replicas holding an accepted control stream to this router replica. `0` while the pool's membership lease runs; the series is removed when the pool leaves the pool view. |
| `stargate_pool_lease_expiries_total` | Counter | `llm-request-router:9090/metrics` | `pool_id` | Pools removed from the pool view because their membership lease expired after their last control stream closed. Withdrawals are not counted. |
| `stargate_pool_withdraw_tombstones` | Gauge | `llm-request-router:9090/metrics` | none | Withdrawal tombstones held by this router replica: one per pool withdrawn within `--pool-withdraw-tombstone-ms`. While a pool's tombstone is held, announcements of the withdrawn declaration are refused. |
| `stargate_pool_withdraw_refusals_total` | Counter | `llm-request-router:9090/metrics` | `reason` | Pool announcements and registrations a withdrawal tombstone refused. `reason` is `generation` (at or below the withdrawn declaration generation), `incarnation` (no generation, from a process started before the withdrawal) or `registration_stream` (a gRPC registration of a withdrawn pool). |
| `stargate_pool_coverage_stargates` | Gauge | `llm-request-router:9090/metrics` | `pool_id` | Distinct router replicas the pool's members report being connected to. |
