# VERIFY-REPORT: step 2, request contract

Branch `l2/verify-request` (based on `l2-sdd-poc` c3ea83e3b). Items: D-SG-01, D-SG-02, D-SG-03, D-SG-05, D-API-02.
Paths are relative to `src/libraries/rust/stargate/crates/` unless noted. Production behaviour is unchanged;
only comments (tags), tests, and one test-only visibility change (`http_proxy::test_support` is `pub(crate)`) were added.

Test names: `RC` = `stargate/tests/suite/request_contract.rs` (new), `BIT` =
`stargate/src/http_proxy/body_inspection_tests.rs`, `RCT` =
`stargate/src/http_proxy/body_inspection_tests/request_contract_tests.rs`, `PPP` =
`stargate/tests/suite/pylon_pool_path.rs`.

Update (W8, branch `l2/stargate-ck2-rotation`): the SSE error event of a broken stream (ING-03)
was built; rows marked "(W8)" changed.

Update (B2b, branch `l2/request-gaps`): the request-contract gaps of this pass were built and the
rows below changed accordingly: caller credential stripping (SEC-L2-07), UUIDv7 request ID and
echo (ING-04), deadlines and one wait budget (ING-09), the input-token estimate and the
upstream-identity salt, and `x-routing-scope` (D-SG-10, see `selection-overload.md`). Rows marked
"(B2b)" changed; the others are as verified in step 2.

## D-SG-01 Streaming pass-through and truncation as an error event

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-02 | MET | `stargate/src/http_proxy/upstream.rs:proxy_via_quic_streaming` (stream yields each tunnel chunk as it arrives); Pylon relay `pylon-lib/src/quic_http_tunnel/core.rs:relay_upstream_response` | `RC:streamed_chunks_reach_the_caller_before_the_engine_finishes` | The engine is held until the caller has read chunk 1, so a buffering hop fails the test. The final usage chunk and `[DONE]` pass. Tested on raw QUIC (default tunnel protocol) only. |
| ING-03 | MET (W8) | same stream: a tunnel error after the head of a successful SSE response ends the body with `event: error` carrying the L2 error object in the caller's format (`upstream.rs:broken_stream_error_event`, Anthropic on `/v1/messages`, OpenAI otherwise; code `upstream_unreachable`, origin `l2`); any other response's body aborts with an `io::Error` | `RC:a_stream_that_breaks_after_acceptance_is_not_a_clean_end`; `PPP:a_revoked_pylon_tunnel_closes_and_its_stream_ends_with_an_error_event` (a tunnel Stargate closes); `upstream.rs:broken_stream_error_event_takes_the_callers_format` | Never a clean end: no `[DONE]`, the error event ends the stream. SSE responses are forwarded complete lines at a time (`http_proxy/sse_framer.rs:SseFramer`, linear work, keep-alive comments and CR-only streams not delayed): a stream that broke mid-line drops the incomplete line, and an open event is ended by an empty line before the error, so the caller never sees a truncated `data:` line (`sse_framer.rs` tests); a line over 1 MiB is forwarded unheld and then ended before the error. A Pylon crash is not tested separately (the same path as a lost tunnel). |

## D-SG-02 Request ID and W3C trace context end to end

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-04 | MET (B2b) | `stargate/src/http_proxy/inputs.rs:ensure_request_id` (accepts a usable caller value, else creates a UUIDv7, forwards it, counts `stargate_request_ids_created_total`), `echo_request_id`, `request_id_for_refusal`; `http_proxy.rs:proxy_openai_request` (ensure before anything logs or forwards, echo on every response it returns); `stargate/src/auth/upstream.rs:require_upstream_auth` (echo on 401/403/503); `upstream.rs:prepare_forwarded_headers` (passes it on); Pylon passes it to the engine | `inputs.rs:a_caller_request_id_is_kept_as_sent`, `a_missing_or_unusable_request_id_gets_a_uuid_v7`, `created_request_ids_sort_by_time`, `the_echo_replaces_an_engine_request_id`, `a_refusal_echoes_a_usable_id_or_creates_one`; `RCT:a_request_without_an_id_gets_a_uuid_v7_end_to_end`, `stargate_generated_responses_carry_the_request_id` (400, 404, 503, stateful 400), `the_drain_gate_refusal_carries_the_request_id`; `RC:request_ids_are_created_when_absent_and_echoed_on_every_response` (through Pylon, engine's own ID replaced); `projected_tests.rs:routing_inputs_are_read_only_from_an_authenticated_upstream`, `upstream_auth_guards_inference_routes`; `request.rs:a_missing_request_id_is_not_refused` | Every inference response carries `x-request-id`: passed-through (the engine's own value is replaced), Stargate's own errors and refusals, the drain gate and the upstream auth refusals. The request span records `request.id`. Not covered: `/v1/models`, `/debug/state` and the probes (not inference requests); the end-to-end tests use `/v1/chat/completions` (the proxy-level tests run the same handler for every route). |
| ING-05 | PARTIAL | `stargate/src/http_proxy/trace.rs:proxy_openai_request_span` (parent from `traceparent`); `upstream.rs:headers_for_upstream_attempt` (injects the attempt span's context); Pylon `core.rs:send_upstream_request` (`inject_trace_context`) | `stargate/src/http_proxy/upstream.rs:attempt_headers_continue_the_callers_trace_or_start_one` (with an OTel layer: same trace ID, new span ID; new valid trace when none arrives); `RC:the_engine_gets_request_id_trace_and_session_key_and_no_control_headers` (engine sees the caller's trace ID); `trace.rs:traceparent_header_extracts_remote_parent_context` | Continue: MET. Start a trace when none arrives: only when OTLP export is configured (`stargate-telemetry` `init_telemetry` installs the OTel layer only with `--otel-endpoint`, and only for spans under the root span). Without it nothing is generated, so the engine sees no `traceparent` if the caller sent none. The Dynamo frontend's behaviour is not checked here. |

## D-SG-03 Deadline and wait budget

| SRD | Status | Code | Test | Notes |
|---|---|---|---|---|
| ING-09 | MET (B2b) | `stargate/src/http_proxy/deadline.rs:FirstByteDeadline::resolve` (`x-request-timeout-ms`, else the model's `default_request_timeout_ms`, else `--quic-request-timeout-ms`, capped by it), `wait_budget_ms` (one budget: `x-max-wait-ms`, the legacy `x-stargate-max-wait-ms` folded in, else `default_max_wait_ms`), `insert_deadline_header`; `load_balancer/config.rs:RequestTimeDefaults`, `router.rs:LoadBalancerRouter::request_time_defaults`; `http_proxy.rs:prepare_proxy_request`; `run.rs:ProxyRequestRun::new` (placement waits stop at the deadline); `upstream.rs:proxy_via_quic_streaming`, `headers_for_upstream_attempt` (`x-stargate-deadline-ms`); `tunnel/direct.rs:QuicHttpProxy::open_streaming_request_until`; `retry.rs:retry_budget_deadline` (capped at 60 s); Pylon `pylon-lib/src/quic_http_tunnel/core.rs:EngineDeadline`, `forward_tunnel_request`, `send_deadline_response`; `routing.rs:routing_retry_deadline`, `routing_wait_deadline`, `ROUTING_RETRY_MAX_WAIT_MS` | `deadline.rs:the_first_byte_deadline_is_the_header_else_the_model_default_capped_by_the_limit`, `the_wall_clock_deadline_matches_the_monotonic_one`, `the_wait_budget_folds_the_legacy_header_and_falls_back_to_the_model`; `retry.rs:retry_budget_header_is_capped_at_the_wait_cap`; `load_balancer/tests.rs:request_time_defaults_are_model_settings`; `RCT:each_attempt_carries_the_first_byte_deadline`, `the_first_byte_deadline_is_enforced_per_request` (504 at 300 ms with a 5 s proxy limit; no attempt past the deadline; 400 on a bad value), `one_wait_budget_with_a_model_default_and_the_legacy_header_folded_in` (model default 0 s refuses at once); Pylon `tests.rs:the_engine_request_is_cancelled_at_stargates_deadline`, `deadlines_that_passed_or_are_malformed_never_reach_the_engine`, `engine_deadlines_parse_against_the_wall_clock`; `RC:the_request_deadline_ends_the_engine_request_through_the_pool_proxy` (504 at about 500 ms, engine request dropped within 1 s); and the step 2 tests below | `routing.rs:routing_wait_deadline_is_bounded_without_max_wait_header`, `routing_wait_stops_at_default_deadline_without_max_wait_header`, `routing_retry_deadline_caps_max_wait_header`; `stargate/tests/suite/load_balancing.rs:wait_and_widen_cache_affinity_prefers_stable_subset_then_falls_back` (10 ms budget gives 503; 500 ms budget waits and is served). `wait_and_widen_waits_for_later_bucket_when_fastest_is_full` and `wait_and_widen_widens_to_slower_bucket_without_max_wait_header` show only that a full first bucket is waited out and the later bucket serves; they do not check the budget. Evidence for the bound itself is the three `routing.rs` unit tests and the 10 ms case; `proxy_contract.rs:submitted_post_is_not_replayed_after_header_timeout` (504) | The wait budget is `x-max-wait-ms`, else the model's `default_max_wait_ms` (Proposed 0 s is a configuration value; unset keeps today's behaviour, timed waits up to the 60 s cap), capped at 60 s. The first-byte deadline is `x-request-timeout-ms`, else the model's `default_request_timeout_ms` (Proposed 300 s), else `--quic-request-timeout-ms`, never past the latter; every wait, retry and attempt ends by it (504 `upstream_timeout`), and each attempt sends it as `x-stargate-deadline-ms`; Pylon answers 504 at once past it and cancels the engine request at it. `x-stargate-max-wait-ms` is folded into the wait budget (alone it is the budget; with `x-max-wait-ms` the smaller wins) and keeps its retry bound, now capped at 60 s. Design note: the wait budget does not bound retries after a refusal (D-SG-16 refuses when every eligible pool refused; D-SG-14 retries within the deadline), only the legacy header does, for compatibility. Review r1: a deadline that expires while the stream is being opened is a 504 like a late head (`tunnel/direct.rs:open_streaming_request_until`, `tunnel/tests.rs:a_deadline_that_ends_during_stream_open_is_a_header_timeout`), and Pylon's deadline answers are a retryable 504 refusal (`queue_deadline`, counted per Pylon), so a Pylon clock ahead of Stargate's by more than a request's timeout makes Stargate fail over within its own deadline instead of ending the request (Pylon `tests.rs:the_engine_request_is_cancelled_at_stargates_deadline`, `deadlines_that_passed_or_are_malformed_never_reach_the_engine`; `retry.rs:a_pool_deadline_refusal_fails_over_within_stargates_deadline`). Not built: the Dynamo frontend pool proxy does not read `x-stargate-deadline-ms` (pool-link/dynamo change). |
| OVL-04 | PARTIAL | wait bound: `routing.rs:ROUTING_RETRY_MAX_WAIT_MS` (60 s); length bound: replay buffer `retry.rs:DEFAULT_MAX_REPLAY_BODY_BYTES` (64 MiB per request), prefetch `body_inspection.rs:PREFETCH_BYTES` and timeout | the three routing unit tests above; B2b: `retry.rs:retry_budget_header_is_capped_at_the_wait_cap`, `RCT:one_wait_budget_with_a_model_default_and_the_legacy_header_folded_in` | Every wait has a time bound; since B2b the legacy retry budget is capped at 60 s too, and every wait also ends at the first-byte deadline. There is no bound on how many requests wait at once (no concurrency or queue limit, no `stargate_overloaded` refusal): MISSING. Byte bounds are per request, not aggregate. |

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
| ING-11 | PARTIAL (B2b: narrowed) | inputs: `request.rs:parse_proxy_request_inputs`; trust: `stargate/src/auth/upstream.rs:with_upstream_auth` (wraps the proxy router in `runtime.rs`); strip: `upstream.rs:prepare_forwarded_headers`, `copy_forwardable_headers`, `should_forward_header` (`is_internal_control_header`) | `stargate/src/auth/projected_tests.rs:routing_inputs_are_read_only_from_an_authenticated_upstream` (new, real router); `upstream.rs:prepare_forwarded_headers_strips_internal_proxy_headers`, `control_namespace_is_filtered_in_both_directions`; `BIT:caller_control_headers_never_reach_a_pool_and_session_keys_do` (new, what the pool receives); `BIT:caller_conversation_key_is_stripped_and_replaced`; `RC:the_engine_gets_...` (what the engine receives) | MET: model, routing key, priority, wait budget are read from headers; all caller `x-stargate-*` are removed on entry and exit (`x-stargate-max-wait-ms` and `x-stargate-last-cluster-id` are read first, then dropped); without a valid token nothing is routed when upstream auth is on. B2b: `x-routing-scope` (from an authenticated upstream only), `x-request-timeout-ms` and the upstream identity as the k1 salt are read as the SDD lists. Still PARTIAL: `x-stargate-last-pool-id` is not read (only the legacy name), and the auth is opt-in (`--require-upstream-auth`; the production check requires it, see below). Exit side: Stargate itself adds `x-stargate-cluster-id` and `x-stargate-error-code` (kept for existing callers); the SDD says all `x-stargate-` are removed on exit. |
| ING-17 | MET | session headers are not filtered, so they pass unchanged (`prepare_forwarded_headers`); k1 as `x-stargate-conversation-key` set in `body_inspection.rs` | `BIT:caller_control_headers_never_reach_a_pool_and_session_keys_do` (`x-dynamo-session-id`, `x-session-id`, `x-claude-code-session-id`, `thread-id`); `BIT:ck2_places_the_pool_when_the_caller_also_sends_a_session_key`, `session_key_places_requests_without_ck2`, `messages_turns_are_placed_by_ck2`; `RC:the_engine_gets_...` (`x-dynamo-session-id` reaches the engine) | |
| SEC-L2-07 | MET (B2b) | `stargate/src/http_proxy/upstream.rs:prepare_forwarded_headers` removes pool-link `CALLER_CREDENTIAL_HEADERS` (`authorization`, `x-api-key`, `proxy-authorization`, `cookie`) on every route; `auth/upstream.rs:require_upstream_auth` removes the verified gateway token first | `upstream.rs:caller_credentials_never_reach_a_pool`; `RC:caller_credentials_never_reach_the_engine` (chat completions, Responses, embeddings through Pylon, upstream auth off); `projected_tests.rs:upstream_auth_guards_inference_routes`; token not logged: `projected_tests.rs` refusal-log test (D-SEC-01) | Stargate itself strips them, so it no longer depends on the gateway. Compatibility: a caller that passed an engine API key through Stargate no longer reaches the engine with it. Stargate logs no request headers. pool-link's `headers.rs` design note (Pylon keeps credentials on the OpenAI routes) is unchanged: Stargate strips them before the pool. |

### Client-input behaviour table (SDD D-API-02, Q-06)

Statuses are per row of the SDD table. Tags exist only where the row falls under ING-11, ING-17 or SEC-L2-07.

| Input | Status | Code | Test | Notes |
|---|---|---|---|---|
| Credential absent | MET | `main/startup.rs:production_config_violations` requires `--require-upstream-auth`; `with_upstream_auth` answers 401 `unauthenticated` | `main.rs:production_config_check_rejects_insecure_settings`; `routing_inputs_are_read_only_from_an_authenticated_upstream` | The SDD says the production check is "not yet verified": it is built and tested. Development without the flag accepts. |
| Credential wrong | MET | `upstream.rs` (401, 403 `forbidden`, 503 `auth_keys_unavailable`; counted `surface="upstream"`) | `projected_tests.rs:upstream_auth_guards_inference_routes` | Not re-verified beyond the D-SEC-01 tests. |
| `x-request-id` absent | MET (B2b) | `inputs.rs:ensure_request_id` | see ING-04 | A UUIDv7, forwarded, echoed and counted (`stargate_request_ids_created_total`). |
| `x-model` absent / not routable | PARTIAL | 400 with `x-stargate-error-code: invalid_request`, empty body; unknown model 404 `no_eligible_candidates` | `proxy_contract.rs:missing_model_header_returns_400`, `unknown_model_returns_404_no_eligible_candidates` | Statuses match. Codes: SDD says `model_not_routable` (alias window). Body is not an OpenAI error object (D-API-03). |
| `x-input-tokens` absent | MET (B2b) | `request.rs:parse_proxy_request_inputs` (estimate from `content-length`), `body_inspection.rs:estimate_input_tokens_from_body` (else from the bytes read before placement), `inputs.rs:estimate_input_tokens` (`ceil(bytes / 4)`), `forward_estimated_input_tokens` | `request.rs:missing_input_tokens_are_estimated_from_the_body_length`, `a_model_that_requires_input_tokens_refuses_an_estimate`; `RCT:missing_input_tokens_are_estimated_from_the_body_length` (reservation equals the estimate; content length, whole body, body prefix), `a_malformed_input_tokens_value_is_refused_before_routing`; `proxy_contract.rs:embeddings_without_input_tokens_are_served_with_an_estimate`; `RC:a_request_without_input_tokens_is_served_with_an_estimate` | Counted as `stargate_input_tokens_estimated_total{source}` (`content_length`, `body`, `body_prefix`). The estimate is forwarded as `x-input-tokens` because the tunnel contract requires it. A model that sets `require_input_tokens` still answers 400; a malformed value is 400. A given value is used for load accounting only. |
| `x-routing-key` | MET | `RoutingTargetKey(None, model)` for absent; a key must match a keyed pool | `stargate/tests/suite/routing_key.rs:omitted_routing_key_does_not_match_keyed_backend`, `wrong_routing_key_returns_404_no_eligible_candidates` | |
| `x-routing-scope` | MET (B2b) | `http_proxy/scope.rs:RequestScope::from_request` (only from an authenticated upstream; absent means `ec`), `RoutingScopes::pool_in_scope` | see `selection-overload.md`, D-SG-10 | Enforced with `--enforce-routing-scope` (needs `--require-upstream-auth`, required by the production check). |
| `x-caller-account` | MET (B2b) | `body_inspection.rs:caller_account_salt`, `placement_key`; `auth/upstream.rs:UpstreamCaller::identity` (attached as a request extension by `require_upstream_auth`) | D-SG-31 vectors in `BIT`; `body_inspection.rs:the_salt_is_the_caller_account_else_the_upstream_identity`; `RCT:the_conversation_key_salt_defaults_to_the_upstream_identity` | Absent: k1 (and the session placement key) is salted with `<cluster>/<namespace>/<service account>` of the authenticated gateway, counted as `stargate_caller_account_defaulted_total{salt="upstream_identity"}`; without upstream authentication unsalted, counted as `salt="none"`. The identity is never forwarded. |
| `x-priority` | PARTIAL | `request.rs` parses a `u32`, absent is 0 | `request.rs:optional_u32_proxy_headers_reject_invalid_values` | Invalid value: 400. No per-model default, no bound to a configured range. |
| `x-max-wait-ms` | MET (B2b) | see D-SG-03 | see D-SG-03 | Capped at 60 s. Absent: the model's `default_max_wait_ms` (0 s when configured as proposed); unset, today's timed waits up to 60 s. |
| `x-request-timeout-ms` | MET (B2b) | see D-SG-03 | see D-SG-03 | Absent: the model's `default_request_timeout_ms`, else `--quic-request-timeout-ms`; capped by the latter. |
| Session key | MET | forwarded unchanged | see ING-17 | |
| `x-stargate-last-pool-id` | PARTIAL | only the legacy `x-stargate-last-cluster-id` is read (`request.rs`, `LastClusterHint`) | `request.rs:last_cluster_header_is_trimmed_and_unusable_values_read_as_absent` | The new name is not read; it is stripped as unknown. |
| Other `x-stargate-*` | MET | see ING-11 | see ING-11 | `x-stargate-max-wait-ms` is an accepted input of today's contract; since B2b it is folded into the wait budget and capped at 60 s. A caller's `x-stargate-deadline-ms` is replaced by Stargate's (`BIT:caller_control_headers_never_reach_a_pool_and_session_keys_do`). |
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

B2b additions to the `code` refs (same root):

| Item | Status after B2b | Add |
|---|---|---|
| D-SG-02 | implemented (ING-04 MET; ING-05 PARTIAL: no trace without `--otel-endpoint`) | `stargate/src/http_proxy/inputs.rs:ensure_request_id`, `echo_request_id`; `stargate/src/http_proxy.rs:proxy_openai_request` |
| D-SG-03 | implemented (ING-09 MET; OVL-04 PARTIAL: no bound on waiting requests) | `stargate/src/http_proxy/deadline.rs:FirstByteDeadline`, `wait_budget_ms`; `stargate/src/load_balancer/config.rs:RequestTimeDefaults`; `stargate/src/tunnel/direct.rs:QuicHttpProxy::open_streaming_request_until`; `pylon-lib/src/quic_http_tunnel/core.rs:EngineDeadline` |
| D-API-02 | implemented (ING-17, SEC-L2-07 MET; ING-11 PARTIAL: `x-stargate-last-pool-id`) | `stargate/src/http_proxy/upstream.rs:prepare_forwarded_headers` (credentials); `stargate/src/http_proxy/inputs.rs:estimate_input_tokens`, `RequestInputMetrics`; `stargate/src/http_proxy/body_inspection.rs:caller_account_salt` |

## Gaps, smallest first

B2b built gaps 2, 3, 6, 7, 8, 9, 12a and 13 (the scope half is D-SG-10); gap 9 strips the
credentials unconditionally, as SDD 0.67 decided. Open: 1 (doc), 4, 5, 10, 11, 12.

1. SDD note says `--require-upstream-auth` in the production check is unverified: it is built and tested. Doc fix only.
2. Request ID on every response (ING-04): in `proxy_openai_request`, add the request ID (given or created) to the response headers of both Stargate-generated and passed-through responses.
3. Create a UUIDv7 when `x-request-id` is absent (ING-04): in `parse_proxy_request_inputs`, generate and use it for logs and the forwarded header; count it.
4. Read `x-stargate-last-pool-id` next to the legacy name (D-API-02): one more header in `LastClusterHint::new` input.
5. Bound `x-priority` to a configured range, with a per-model default (D-API-02, OVL-05).
6. Send `x-stargate-deadline-ms` (absolute Unix ms) in `headers_for_upstream_attempt` and have Pylon cancel at it (ING-09); the constant exists in pool-link.
7. `x-request-timeout-ms` and per-model defaults for wait budget and first-byte deadline (ING-09): add both to the model's load-balancer config, resolve in `prepare_proxy_request`, cap by the global limits, and pass the first-byte value to `QuicHttpProxy` per request.
8. Missing `x-input-tokens`: estimate from body length (needs the prefetch of D-PERF-01), count `input_tokens_estimated`.
9. Strip or refuse caller credentials other than the gateway token on the OpenAI routes (SEC-L2-07): apply pool-link `CALLER_CREDENTIAL_HEADERS` in `prepare_forwarded_headers` once the gateway contract is agreed; today this would break callers that pass an engine key.
10. Done (W8): SSE `event: error` on a broken stream (ING-03).
11. Explicit `StreamStopCode::Cancelled` on abandon (ING-10), plus HTTP/3 cancel on stop: reset the send half and stop the receive half with the code before dropping in `StreamingBody`.
12a. Fold the uncapped `x-stargate-max-wait-ms` retry budget into the capped wait budget (or cap it at the same limit) when the per-model default lands (ING-09, OVL-04).
12. Bound the number of waiting requests (OVL-04) with a semaphore on the routing wait and a `stargate_overloaded` refusal.
13. `x-routing-scope` and its restrictive default (SEL-02); `x-caller-account` fallback to the authenticated upstream identity (needs the caller identity from `require_upstream_auth` passed as a request extension).

## SDD text to fix

B2b makes these "POC state" sentences outdated: D-API-02 "Not built in the POC: the body-length
estimate ..., the upstream identity as the k1 salt, a UUIDv7 for a missing `x-request-id` ...,
reading `x-routing-scope` and `x-request-timeout-ms`" (now built; still not built: bounding
`x-priority` and reading `x-stargate-last-pool-id`); D-API-02 "POC state: only the gateway's own
token is removed" (now every caller credential is removed by Stargate); D-SG-02 "a missing
`x-request-id` gets 400 ..., only the stateful refusal echoes the ID" (now a UUIDv7 and every
response echoes); D-SG-03 POC state (now: per-request and per-model first-byte deadline sent as
`x-stargate-deadline-ms` and enforced by Pylon, per-model wait default, `x-stargate-max-wait-ms`
folded into the wait budget and capped at 60 s; still: nothing bounds how many requests wait).
The step 2 list below is kept as written.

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

## B2b commands run and results

Environment: `CARGO_TARGET_DIR=$HOME/.cache/l2-target/wt-l2-request-gaps`, `CARGO_PROFILE_DEV_DEBUG=0`,
`CARGO_INCREMENTAL=0`, from `src/libraries/rust/stargate`, macOS.

- `cargo fmt --all -- --check`: clean.
- `cargo clippy -p stargate -p pylon-lib --all-targets -- -D warnings`: no warnings.
- `cargo test --no-fail-fast -p stargate -p pylon-lib`: pylon-lib 663 passed; stargate lib 822 passed,
  2 ignored (pre-existing); `stargate_integration` 223, `compatibility` 4, `cli` 4 passed; the `stargate`
  binary 63 passed, 1 failed: `tests::occupied_metrics_port_fails_before_runtime_construction`, the known
  macOS port-binding failure, unrelated to this branch. Lib and integration suites repeated three and two
  times: no flake.
- Mutation checks (reverted): reading the pool response head or the Pylon v1 request head with
  `recv_header()` fails `oversize_response_head_from_a_pool_is_refused` and
  `oversize_request_heads_are_refused_before_decoding`; dropping the scope exclusion in
  `refresh_routing_exclusions` fails the four routing scope tests in `selection_tests`.
- Run the new tests: `cargo test -p stargate --lib -- request_contract_tests selection_tests inputs::
  deadline:: scope:: caller_credentials oversize_response_head request_time_defaults`;
  `cargo test -p stargate --test stargate_integration -- request_contract`;
  `cargo test -p pylon-lib --lib -- deadline oversize_request_heads`.
