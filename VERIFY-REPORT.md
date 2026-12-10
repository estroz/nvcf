# VERIFY-REPORT: step 2, request contract

Branch `l2/verify-request` (based on `l2-sdd-poc` c3ea83e3b). Items: D-SG-01, D-SG-02, D-SG-03, D-SG-05, D-API-02.
Paths are relative to `src/libraries/rust/stargate/crates/` unless noted. Production behaviour is unchanged;
only comments (tags), tests, and one test-only visibility change (`http_proxy::test_support` is `pub(crate)`) were added.

Test names: `RC` = `stargate/tests/suite/request_contract.rs` (new), `BIT` =
`stargate/src/http_proxy/body_inspection_tests.rs`.

## D-SG-01 Streaming pass-through and truncation as an error event

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-02 | MET | `stargate/src/http_proxy/upstream.rs:proxy_via_quic_streaming` (stream yields each tunnel chunk as it arrives); Pylon relay `pylon-lib/src/quic_http_tunnel/core.rs:relay_upstream_response` | `RC:streamed_chunks_reach_the_caller_before_the_engine_finishes` | The engine is held until the caller has read chunk 1, so a buffering hop fails the test. The final usage chunk and `[DONE]` pass. Tested on raw QUIC (default tunnel protocol) only. |
| ING-03 | PARTIAL | same stream: a tunnel error after the head is yielded as an `io::Error`, so the caller's body aborts | `RC:a_stream_that_breaks_after_acceptance_is_not_a_clean_end` | Done: never a clean end (the caller's read fails, no `[DONE]`). Missing: the SSE `event: error` carrying an OpenAI or Anthropic error object. Tested only for an engine that cuts the connection mid-body; a lost tunnel connection or Pylon crash is not tested. |

## D-SG-02 Request ID and W3C trace context end to end

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-04 | PARTIAL | `stargate/src/http_proxy/request.rs:parse_proxy_request_inputs` (reads `x-request-id`); `upstream.rs:prepare_forwarded_headers` (passes it on); Pylon passes it to the engine | `RC:the_engine_gets_request_id_trace_and_session_key_and_no_control_headers`; `stargate/tests/suite/proxy_contract.rs:embeddings_proxy_forwards_opaque_body`; `request.rs:proxy_request_inputs_reject_missing_required_headers` | Accepted and passed to pool proxy and engine: MET. DIFFERENT from the SDD: a request without `x-request-id` is refused with 400; Stargate does not create a UUIDv7. MISSING: only the stateful-request refusal (`stateful.rs`, D-API-03 error path) carries `x-request-id`; no other Stargate-generated response does, and a passed-through response has it only if the engine echoes it. The end-to-end tests use `/v1/chat/completions` only, not `/v1/messages` (where the header passes through the pool-link allowlist). |
| ING-05 | PARTIAL | `stargate/src/http_proxy/trace.rs:proxy_openai_request_span` (parent from `traceparent`); `upstream.rs:headers_for_upstream_attempt` (injects the attempt span's context); Pylon `core.rs:send_upstream_request` (`inject_trace_context`) | `stargate/src/http_proxy/upstream.rs:attempt_headers_continue_the_callers_trace_or_start_one` (with an OTel layer: same trace ID, new span ID; new valid trace when none arrives); `RC:the_engine_gets_request_id_trace_and_session_key_and_no_control_headers` (engine sees the caller's trace ID); `trace.rs:traceparent_header_extracts_remote_parent_context` | Continue: MET. Start a trace when none arrives: only when OTLP export is configured (`stargate-telemetry` `init_telemetry` installs the OTel layer only with `--otel-endpoint`, and only for spans under the root span). Without it nothing is generated, so the engine sees no `traceparent` if the caller sent none. The Dynamo frontend's behaviour is not checked here. |

## D-SG-03 Deadline and wait budget

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-09 | PARTIAL | `stargate/src/http_proxy/routing.rs:routing_retry_deadline`, `routing_wait_deadline`, `ROUTING_RETRY_MAX_WAIT_MS`; `upstream.rs:proxy_via_quic_streaming` (504 on `ResponseHeaderTimeout`) | `routing.rs:routing_wait_deadline_is_bounded_without_max_wait_header`, `routing_wait_stops_at_default_deadline_without_max_wait_header`, `routing_retry_deadline_caps_max_wait_header`; `stargate/tests/suite/load_balancing.rs:wait_and_widen_cache_affinity_prefers_stable_subset_then_falls_back` (10 ms budget gives 503; 500 ms budget waits and is served). `wait_and_widen_waits_for_later_bucket_when_fastest_is_full` and `wait_and_widen_widens_to_slower_bucket_without_max_wait_header` show only that a full first bucket is waited out and the later bucket serves; they do not check the budget. Evidence for the bound itself is the three `routing.rs` unit tests and the 10 ms case; `proxy_contract.rs:submitted_post_is_not_replayed_after_header_timeout` (504) | MET: `x-max-wait-ms` is the wait budget, capped at 60 s, and the request is answered when it ends. DIFFERENT: without the header, timed load-balancer waits (wait-and-widen family) run up to 60 s, not 0 s; generic capacity retry needs the header (otherwise refused at once). MISSING: per-model default for the wait budget; `x-request-timeout-ms`; `x-stargate-deadline-ms` to the pool proxy (the constant exists in pool-link, nothing sends it); per-model first-byte default. Today the first-byte deadline is one global flag, `--quic-request-timeout-ms` (default 300 s), answered 504 `upstream_timeout`. Second wait budget, not in the SDD: the caller-readable `x-stargate-max-wait-ms` (`retry.rs:retry_budget_deadline`, name set by `--request-retry-budget-header`) bounds upstream retries, is NOT capped at 60 s, and an unparsable value is a 400. It is read, then dropped from the forwarded set. |
| OVL-04 | PARTIAL | wait bound: `routing.rs:ROUTING_RETRY_MAX_WAIT_MS` (60 s); length bound: replay buffer `retry.rs:DEFAULT_MAX_REPLAY_BODY_BYTES` (64 MiB per request), prefetch `body_inspection.rs:PREFETCH_BYTES` and timeout | the three routing unit tests above | Every wait has a time bound. There is no bound on how many requests wait at once (no concurrency or queue limit, no `stargate_overloaded` refusal): MISSING. Byte bounds are per request, not aggregate. |

Register code ref check (`ROUTING_RETRY_MAX_WAIT_MS`): accurate. Path and symbol exist
(`http_proxy/routing.rs`, line 49, `const ROUTING_RETRY_MAX_WAIT_MS: u64 = 60_000`), and it is an upper bound as the SDD
says. It is private; it caps both `x-max-wait-ms` (generic retry) and the default timed wait. Also list
`routing_retry_deadline` and `routing_wait_deadline`.

## D-SG-05 Cancellation propagation to pool and engine

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-10 | PARTIAL | Stargate: dropping the response body drops the tunnel streams (`upstream.rs:proxy_via_quic_streaming`); Pylon: `pylon-lib/src/quic_http_tunnel/core.rs:forward_tunnel_request` (`response_stopped` select, `lifecycle.cancel()`) | `RC:caller_disconnect_cancels_the_engine_request` (engine request dropped within 1 s of the caller disconnecting); `pylon-lib/src/quic_http_tunnel/tests.rs:tunnel_drops_engine_request_when_router_abandons_stream` (4 engine states, raw QUIC and WebTransport, 3 s); `core.rs:downstream_finish_failure_overrides_forwarded_success_terminal_once` (accounting ends once as Cancelled); `proxy_contract.rs:submitted_post_is_not_replayed_after_header_timeout` (abandoned attempt) | Cancellation works. Differences from the SDD: Stargate never sends `StreamStopCode::Cancelled`; it relies on the stream drop (quinn stops the receive side with code 0 and finishes the send side), and Pylon treats any stop or reset as a cancel. HTTP/3 tunnels cancel only on a failed write (existing test comment). The 1 s bound is measured at the engine request, not at Pylon's accounting (`num_running_queries`); the Pylon accounting test has no time bound. The Dynamo frontend pool proxy is not verified here. |

## D-API-02 Trusted header contract and stripping of L2-internal headers

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-11 | PARTIAL | inputs: `request.rs:parse_proxy_request_inputs`; trust: `stargate/src/auth/upstream.rs:with_upstream_auth` (wraps the proxy router in `runtime.rs`); strip: `upstream.rs:prepare_forwarded_headers`, `copy_forwardable_headers`, `should_forward_header` (`is_internal_control_header`) | `stargate/src/auth/projected_tests.rs:routing_inputs_are_read_only_from_an_authenticated_upstream` (new, real router); `upstream.rs:prepare_forwarded_headers_strips_internal_proxy_headers`, `control_namespace_is_filtered_in_both_directions`; `BIT:caller_control_headers_never_reach_a_pool_and_session_keys_do` (new, what the pool receives); `BIT:caller_conversation_key_is_stripped_and_replaced`; `RC:the_engine_gets_...` (what the engine receives) | MET: model, routing key, priority, wait budget are read from headers; all caller `x-stargate-*` are removed on entry and exit (`x-stargate-max-wait-ms` and `x-stargate-last-cluster-id` are read first, then dropped); without a valid token nothing is routed when upstream auth is on. PARTIAL because the auth is opt-in (`--require-upstream-auth`; the production check requires it, see below) and routing scope (`x-routing-scope`), `x-request-timeout-ms`, `x-caller-account` from the authenticated identity are not read as the SDD lists. Exit side: Stargate itself adds `x-stargate-cluster-id` and `x-stargate-error-code` (kept for existing callers); the SDD says all `x-stargate-` are removed on exit. |
| ING-17 | MET | session headers are not filtered, so they pass unchanged (`prepare_forwarded_headers`); k1 as `x-stargate-conversation-key` set in `body_inspection.rs` | `BIT:caller_control_headers_never_reach_a_pool_and_session_keys_do` (`x-dynamo-session-id`, `x-session-id`, `x-claude-code-session-id`, `thread-id`); `BIT:ck1_places_the_pool_when_the_caller_also_sends_a_session_key`, `session_key_places_requests_without_ck1`; `RC:the_engine_gets_...` (`x-dynamo-session-id` reaches the engine) | |
| SEC-L2-07 | PARTIAL | `auth/upstream.rs:require_upstream_auth` removes the verified `Authorization` header; pool-link `headers.rs:engine_request_headers` strips credentials on `/v1/decisions` and `/v1/systemone` only | `projected_tests.rs:upstream_auth_guards_inference_routes` (handler sees no `Authorization`); token not logged: `projected_tests.rs` refusal-log test (D-SEC-01) | Only the gateway's token is removed. `Authorization`, `x-api-key`, `Cookie`, `Proxy-Authorization` of a caller are forwarded to pools and engines on the OpenAI routes (pool-link keeps Pylon's rule; the SDD relies on the gateway stripping them). With upstream auth off, the gateway's own `Authorization` is forwarded too. Stargate logs no request headers. |

### Client-input behaviour table (SDD D-API-02, Q-06)

Statuses are per row of the SDD table. Tags exist only where the row falls under ING-11, ING-17 or SEC-L2-07.

| Input | Status | Code | Test | Notes |
|---|---|---|---|---|
| Credential absent | MET | `main/startup.rs:production_config_violations` requires `--require-upstream-auth`; `with_upstream_auth` answers 401 `unauthenticated` | `main.rs:production_config_check_rejects_insecure_settings`; `routing_inputs_are_read_only_from_an_authenticated_upstream` | The SDD says the production check is "not yet verified": it is built and tested. Development without the flag accepts. |
| Credential wrong | MET | `upstream.rs` (401, 403 `forbidden`, 503 `auth_keys_unavailable`; counted `surface="upstream"`) | `projected_tests.rs:upstream_auth_guards_inference_routes` | Not re-verified beyond the D-SEC-01 tests. |
| `x-request-id` absent | DIFFERENT | `request.rs` returns 400 | `request.rs:proxy_request_inputs_reject_missing_required_headers` | SDD: create a UUIDv7. Code is the gap. |
| `x-model` absent / not routable | PARTIAL | 400 with `x-stargate-error-code: invalid_request`, empty body; unknown model 404 `no_eligible_candidates` | `proxy_contract.rs:missing_model_header_returns_400`, `unknown_model_returns_404_no_eligible_candidates` | Statuses match. Codes: SDD says `model_not_routable` (alias window). Body is not an OpenAI error object (D-API-03). |
| `x-input-tokens` absent | DIFFERENT | `request.rs` returns 400 | `proxy_contract.rs:embeddings_missing_input_tokens_returns_400_without_upstream` | Body-length estimate and `input_tokens_estimated` counter are not built (known). A given value is used for load accounting only: MET. |
| `x-routing-key` | MET | `RoutingTargetKey(None, model)` for absent; a key must match a keyed pool | `stargate/tests/suite/routing_key.rs:omitted_routing_key_does_not_match_keyed_backend`, `wrong_routing_key_returns_404_no_eligible_candidates` | |
| `x-routing-scope` | MISSING | not read anywhere | | Absent must mean most restrictive scope (SEL-02). |
| `x-caller-account` | PARTIAL | `body_inspection.rs:placement_key` salts k1 and session keys with it | D-SG-31 vectors in `BIT` | Absent header gives an unsalted key (also the SDD's development case). Upstream identity as the salt is not built (known). |
| `x-priority` | PARTIAL | `request.rs` parses a `u32`, absent is 0 | `request.rs:optional_u32_proxy_headers_reject_invalid_values` | Invalid value: 400. No per-model default, no bound to a configured range. |
| `x-max-wait-ms` | PARTIAL | see D-SG-03 | see D-SG-03 | Capped: MET. Absent: not the SDD's per-model 0 s (timed waits 60 s). |
| `x-request-timeout-ms` | MISSING | | | Global `--quic-request-timeout-ms` only. |
| Session key | MET | forwarded unchanged | see ING-17 | |
| `x-stargate-last-pool-id` | PARTIAL | only the legacy `x-stargate-last-cluster-id` is read (`request.rs`, `LastClusterHint`) | `request.rs:last_cluster_header_is_trimmed_and_unusable_values_read_as_absent` | The new name is not read; it is stripped as unknown. |
| Other `x-stargate-*` | MET | see ING-11 | see ING-11 | `x-stargate-max-wait-ms` is an accepted input of today's contract (retry budget, uncapped); the SDD table does not list it. |
| 529 and 503 handling | n/a | outside this item (OVL-02, OVL-06) | | |

## Register updates (proposed)

| Item | Status | `code` refs (repo nvcf, path under `src/libraries/rust/stargate/crates/`) |
|---|---|---|
| D-SG-01 | implemented | `stargate/src/http_proxy/upstream.rs:proxy_via_quic_streaming` |
| D-SG-02 | implemented | `stargate/src/http_proxy/request.rs:parse_proxy_request_inputs`; `stargate/src/http_proxy/upstream.rs:prepare_forwarded_headers`, `headers_for_upstream_attempt`; `stargate/src/http_proxy/trace.rs:proxy_openai_request_span`; `pylon-lib/src/quic_http_tunnel/core.rs:send_upstream_request` |
| D-SG-03 | implemented | `stargate/src/http_proxy/routing.rs:ROUTING_RETRY_MAX_WAIT_MS`, `routing_retry_deadline`, `routing_wait_deadline` (keep the existing ref and add the two functions) |
| D-SG-05 | implemented | `stargate/src/http_proxy/upstream.rs:proxy_via_quic_streaming`; `pylon-lib/src/quic_http_tunnel/core.rs:forward_tunnel_request` |
| D-API-02 | implemented | keep the dynamo ref `lib/global/pool-link/src/wire/tunnel_contract.rs:is_internal_control_header`; add nvcf `stargate/src/http_proxy/upstream.rs:prepare_forwarded_headers`, `stargate/src/http_proxy/request.rs:parse_proxy_request_inputs`, `stargate/src/auth/upstream.rs:with_upstream_auth` |

No item reaches `tested`: each has a PARTIAL row. D-API-02 has one MET row (ING-17), the rest PARTIAL.

## Gaps, smallest first

1. SDD note says `--require-upstream-auth` in the production check is unverified: it is built and tested. Doc fix only.
2. Request ID on every response (ING-04): in `proxy_openai_request`, add the request ID (given or created) to the response headers of both Stargate-generated and passed-through responses.
3. Create a UUIDv7 when `x-request-id` is absent (ING-04): in `parse_proxy_request_inputs`, generate and use it for logs and the forwarded header; count it.
4. Read `x-stargate-last-pool-id` next to the legacy name (D-API-02): one more header in `LastClusterHint::new` input.
5. Bound `x-priority` to a configured range, with a per-model default (D-API-02, OVL-05).
6. Send `x-stargate-deadline-ms` (absolute Unix ms) in `headers_for_upstream_attempt` and have Pylon cancel at it (ING-09); the constant exists in pool-link.
7. `x-request-timeout-ms` and per-model defaults for wait budget and first-byte deadline (ING-09): add both to the model's load-balancer config, resolve in `prepare_proxy_request`, cap by the global limits, and pass the first-byte value to `QuicHttpProxy` per request.
8. Missing `x-input-tokens`: estimate from body length (needs the prefetch of D-PERF-01), count `input_tokens_estimated`.
9. Strip or refuse caller credentials other than the gateway token on the OpenAI routes (SEC-L2-07): apply pool-link `CALLER_CREDENTIAL_HEADERS` in `prepare_forwarded_headers` once the gateway contract is agreed; today this would break callers that pass an engine key.
10. SSE `event: error` on a broken stream (ING-03): in the body stream of `proxy_via_quic_streaming`, on a chunk error emit an error event in the format picked from the request path, then end the body cleanly after it.
11. Explicit `StreamStopCode::Cancelled` on abandon (ING-10), plus HTTP/3 cancel on stop: reset the send half and stop the receive half with the code before dropping in `StreamingBody`.
12a. Fold the uncapped `x-stargate-max-wait-ms` retry budget into the capped wait budget (or cap it at the same limit) when the per-model default lands (ING-09, OVL-04).
12. Bound the number of waiting requests (OVL-04) with a semaphore on the routing wait and a `stargate_overloaded` refusal.
13. `x-routing-scope` and its restrictive default (SEL-02); `x-caller-account` fallback to the authenticated upstream identity (needs the caller identity from `require_upstream_auth` passed as a request extension).

## SDD text to fix

- D-API-02, sentence "Not yet verified in the POC: the body-length estimate for a missing `x-input-tokens`, the upstream identity as the k1 salt, and the `--require-upstream-auth` requirement in the production check."
  Replace with: "Not built: the body-length estimate for a missing `x-input-tokens`, and the upstream identity as the k1 salt. The `--require-upstream-auth` requirement is part of `--production-config-check` (verified)."
- D-API-02, "Every header starting `x-stargate-` is removed on entry unless listed here, and on exit". Stargate adds `x-stargate-cluster-id` and `x-stargate-error-code` on exit. Replace "and on exit" with "and on exit, except the headers Stargate sets itself (`x-stargate-error-code`, and `x-stargate-cluster-id` until `x-l2-pool` replaces it)".
- D-API-02, "Caller credentials are never forwarded to pools or logged (SEC-L2-07); the gateway already strips them." Replace with: "Stargate removes the gateway's own token. Other caller credentials are not stripped by Stargate or by the pool proxy on the OpenAI routes: the gateway must strip them (SEC-L2-07 depends on this)."
- D-SG-03, "the wait budget is `x-max-wait-ms`, else the model's configured default (Proposed 0 s, OQ-7)". Today the default for timed waits is the 60 s cap and for generic retry is 0 s. Add: "Today without the header, wait-and-widen waits run up to the 60 s cap."
- D-SG-03, "The 60 s cap in `ROUTING_RETRY_MAX_WAIT_MS` stays as an upper bound." Accurate; add that the first-byte deadline today is the global `--quic-request-timeout-ms`, not per request.
- D-API-02, header table and entry-stripping sentence list only `x-stargate-last-pool-id`. Add `x-stargate-max-wait-ms` (retry budget) and the legacy `x-stargate-last-cluster-id` as accepted on entry, as pool-link `accept_on_entry` already does.
- D-SG-03 should say there are two caller wait budgets today: `x-max-wait-ms` (placement waits, capped at 60 s) and `x-stargate-max-wait-ms` (upstream retry budget, uncapped).
- D-SG-05, "resets the QUIC stream with `StreamStopCode::Cancelled`": today the stream is dropped (code 0 stop, clean finish) and the pool proxy treats any stop as a cancel. Either build the explicit code or say "stops the stream".
- D-SG-02, "creates a UUIDv7": not built; and ING-05 "starts a trace when none arrives" holds only with `--otel-endpoint` set.

## Commands run and results

Environment: `CARGO_TARGET_DIR=$HOME/.cache/l2-target/wt-l2-verify-request`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, from `src/libraries/rust/stargate`.

- `cargo fmt --all`: clean.
- `cargo clippy -p stargate -p pylon-lib --all-targets -- -D warnings`: no warnings.
- `cargo test -p stargate -p pylon-lib`: pylon-lib 659 passed; stargate lib 779 passed, 2 ignored (pre-existing).
- `cargo test --no-fail-fast -p stargate --test stargate_integration --test compatibility --test cli`: 219 + 4 + 4 passed (includes the 4 new `request_contract` tests).
- `cargo test -p stargate --bin stargate`: 62 passed, 1 failed: `tests::occupied_metrics_port_fails_before_runtime_construction` ("runtime construction should fail"). No file this branch touches is involved (`main.rs` unchanged from `l2-sdd-poc`); it looks environment dependent (a port-binding check on this macOS host), not confirmed on the base commit.
- Mutation check: removing `!is_internal_control_header(name)` from `should_forward_header` makes `caller_control_headers_never_reach_a_pool_and_session_keys_do` fail (reverted).
- Run the new tests: `cargo test -p stargate --test stargate_integration request_contract`; `cargo test -p stargate --lib -- caller_control_headers routing_inputs_are_read attempt_headers_continue`.
