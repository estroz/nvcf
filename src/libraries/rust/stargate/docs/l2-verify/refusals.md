# L2 POC verification: proxies refuse what they cannot serve, and Stargate retries elsewhere

Branches `l2/refusals` and, for the gaps this report found, `l2/refusal-gaps` in nvcf (this
tree: Stargate, Pylon, the pylon-relay) and in dynamo (the Dynamo frontend `l2` feature), both
based on `l2-sdd-poc` with all merged L2 work. Rows and gaps marked "(fixed in l2/refusal-gaps)"
changed in the second round; the tables show the state after it. Items:
D-PXY-03, D-API-03, D-API-10, D-SG-14, D-SG-04, D-PXY-14, D-PRL-09 (roster removal and
never-listed replicas), D-PXY-06, D-SG-03.

## The rule being verified

User decision 2026-12-10: a proxy replica no relay roster has listed stays routable with unknown
load, with no time limit, on the condition that every proxy refuses a request it cannot serve
appropriately (SDD D-PXY-03, D-API-03, D-SG-14, PXY-16, ING-08). Appropriately means:

1. the refusal is sent before any response byte reaches Stargate's caller, as a pool-link refusal
   (`x-stargate-retryable: true` and a retry reason) that Stargate retries on another proxy
   replica or pool;
2. Stargate retries within its attempt bound and its deadline, never on a proxy it already tried
   for that request, and the caller gets a served response, or a capacity refusal (529 or 503,
   D-API-03) when no other pool can take it, never a broken stream or the proxy's raw error;
3. nothing is retried after the first response byte.

Classifications: CORRECT, WRONG REFUSAL (a refusal with the wrong status, reason or retry flag,
or none where one is due), NOT RETRYABLE, BYTES BEFORE REFUSAL, NOT TESTED. "(fixed)" marks what
this branch changed. "GAP" marks a deviation that was not fixed (list at the end).

Paths and abbreviations. `SG` = `src/libraries/rust/stargate`. Test names are Rust test paths
or `file:test`.

- `PL:` = `SG/crates/pylon-lib/src/quic_http_tunnel/core.rs` (unit tests, `core::tests::`).
- `PP:` = `SG/crates/stargate/tests/suite/pylon_pool_path.rs` (real Stargate, real Pylons, the
  real pylon-relay; a Pylon whose tunnel is attached while the relay's roster does not list it).
- `PR:` = `SG/crates/stargate/tests/suite/pool_relay.rs` (real Stargate, pool-link relay, stub
  proxies that send pool-link refusals).
- `RT:` = `SG/crates/stargate/src/http_proxy/retry.rs` (unit tests, `retry::tests::`).
- `DT:` = dynamo `lib/frontend/llm/tests/l2_tunnel.rs` (the frontend over a real QUIC tunnel
  against an in-process fake Stargate).
- `RC:` = `SG/crates/stargate/tests/suite/request_contract.rs`.

## What Stargate does with a refusal

Code: `http_proxy/retry.rs` (`decide_upstream_response_retry`, `retries_same_pool_first`),
`http_proxy/run.rs` (`select_unfailed_backend`, `failed_backend_ids`, `failed_cluster_ids`),
`http_proxy/attempt.rs`.

- A response is a refusal when `x-stargate-retryable` is exactly one value `true` and the status
  is not 2xx. The status does not matter (529, 429, 504, 404 retry), and a response without the
  header is final. `x-stargate-refusal-scope` (`evict`) is not read (the `x-stargate-*` headers
  are stripped before the caller): open gap 3. `x-stargate-retry-after-ms` is read only for the
  replica penalty below.
- The decision is on the response head, so a refusal is always before any byte of the answer.
  After the head, Stargate streams the body; a failure then ends the response as it is and is
  never retried. A transport failure before the head after the body was sent is not retried
  (`AmbiguousDelivery`).
- Attempts: at most 3 refusal attempts (`--proxy-max-request-retries`, default 2 retries), plus a
  separate transport-retry budget (D-SG-14 POC state). No retry once the request's first-byte
  deadline passed (`retry_budget_exhausted`).
- Where: a replica-level reason retries on one sibling replica of the same pool; when that
  sibling refuses too, or none is left, the pool is excluded for this request and it retries on
  another pool (one sibling hop per pool: `ProxyRequestRun::sibling_hops`, `run.rs`). Every other
  reason excludes the whole pool at once and retries on another pool. A replica or pool is never tried twice for one request
  (`failed_backend_ids`, `failed_cluster_ids`).

| Reason | Level in Stargate | Notes |
|---|---|---|
| `draining` | replica (one sibling hop) | pool-link `draining_refusal` (503) |
| `queue_estimate_mismatch` | replica (one sibling hop), never penalised | counted as a capacity rejection; a load signal |
| `local_connect_failure` | replica (one sibling hop, fixed) | was pool-level |
| `model_generation_unavailable` | replica (one sibling hop, fixed) | was pool-level |
| `upstream_unavailable` | replica (one sibling hop, fixed in l2/refusal-gaps) | Pylon's own engine 503, the Dynamo frontend's 503 (no worker) and 504 (worker timeout); was pool-level. With no sibling and no other pool the model server's own answer still reaches the caller |
| `upstream_overloaded` | pool | every attempt overloaded: caller gets 503 `overloaded_error` |
| `upstream_admission_rejected` | pool | |
| `chat_usage_rewrite_saturated` | pool | counted as a capacity rejection |
| `queue_deadline` | pool | only while Stargate's own deadline has time left |
| `upstream_model_unregistered` | pool | scope `evict` is not read |

The replica penalty (D-SG-15, fixed in l2/refusal-gaps, `http_proxy/penalty.rs`): a replica that
refused because it is faulty (the replica-level reasons above except `queue_estimate_mismatch`,
which is a load signal: the relay's next report corrects the estimate and a penalty would herd
traffic onto the sibling) is not offered for new requests for
`--proxy-refusal-penalty-ms` (default 5000, 0 disables), or the refusal's
`x-stargate-retry-after-ms` when larger, at most `--proxy-refusal-penalty-max-ms` (30000).
`draining` and `local_connect_failure` penalise the replica for every model, the other three for
that model. It applies to every replica, including released Pylons on the legacy gRPC path
(`--proxy-refusal-penalty-ms 0` restores the old behaviour). Per Stargate replica, nothing
published. It only ranks: inside a pool the next
replica is one that is not penalised (`select_backend_avoiding`), a pool whose every replica is
penalised is left out while another pool can take the request (`refresh_routing_exclusions`), and
the last replica of the only eligible pool is still used. Metrics
`stargate_proxy_penalised_replicas` (gauge) and `stargate_proxy_replica_penalties_total{model,reason}`;
`/debug/state` `penalised_replicas`. Tests: `PP:a_refusing_replica_is_not_offered_again_within_its_window`,
`PP:a_listed_replica_that_refuses_is_penalised_too`,
`PP:a_pool_whose_replicas_all_refused_is_left_out_while_another_pool_serves`,
`PP:the_last_replica_of_the_only_pool_is_still_used_while_penalised`,
`PP:the_default_penalty_skips_a_replica_after_a_refusal` (Stargate's production defaults),
`PR:a_queue_mismatch_is_not_penalised_but_a_draining_refusal_is`, `main::refusal_penalty_cli_defaults_are_five_and_thirty_seconds`,
`PR:the_penalty_honours_retry_after_up_to_the_cap`, and `http_proxy::penalty::tests`.
The integration suites run with the penalty off by default (`common/mod.rs`), because the
retry tests pick replicas by turns; the tests above set their own window, and
`the_default_penalty_skips_a_replica_after_a_refusal` uses the production default.

## Pylon

Pylon's refusals are built in `core.rs` (`forward_tunnel_request`, `send_refusal`,
`send_deadline_response`, `classify_upstream_response`) with pool-link's `Refusal`; the draining
refusal is pool-link's tunnel client (`client/serve.rs`, `draining_refusal`). On the pool path
every refusal is one complete response (head, then body) sent before any engine output.

| Case | Refusal: status, reason, scope | Retryable | Bytes before | Stargate behaviour | Test | Classification |
|---|---|---|---|---|---|---|
| 1a. Model not served: not in the replica's runtime state, or declared and not admitted yet | 503 `model_generation_unavailable`, transient, no retry-after; the engine is not contacted | yes | no | sibling replica first, then another pool (fixed) | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PL:legacy_path_refusals_are_unchanged_and_the_pool_path_uses_pool_link`, `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it` | CORRECT (Stargate side was NOT RETRYABLE on a sibling, fixed) |
| 1b. Model admitted but the engine does not have it (an engine 404 whose `/v1/models` does not list the model; a 404 for a listed model is the request's own and is relayed; the list is kept for 5 s per engine and the lookup is cut by the request's stop or Stargate's deadline) | 503 `model_generation_unavailable`, transient (fixed in l2/refusal-gaps; was the engine's 404 relayed unmarked) | yes | no | sibling replica first, then another pool | `PL:an_engine_404_for_a_model_it_does_not_list_is_a_refusal`, `PP:an_unlisted_pylon_whose_engine_lacks_the_model_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_whose_engine_lacks_the_model_is_retried_on_another_pool`, `PP:a_request_level_404_on_a_served_model_is_not_a_refusal` | CORRECT (was NOT RETRYABLE) |
| 1c. Model admitted but reported inactive (status inactive, or canary failed and `bringup_ready` false) | 503 `model_generation_unavailable`, transient, before the engine (fixed in l2/refusal-gaps; was forwarded); the legacy path is unchanged | yes | no | sibling replica first, then another pool | `PL:the_pool_path_refuses_a_model_pylon_reports_inactive`, `PP:an_unlisted_pylon_that_reports_the_model_inactive_is_retried_on_its_sibling` | CORRECT (was WRONG REFUSAL, none sent) |
| 2a. Engine down: connection refused, DNS, connect failure | 503 `local_connect_failure`, transient; the engine saw nothing | yes (fixed; was `false` unless a legacy flag was set) | no | sibling replica first, then another pool (fixed) | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PL:legacy_path_refusals_are_unchanged_and_the_pool_path_uses_pool_link`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_another_pool` | CORRECT (was NOT RETRYABLE, fixed) |
| 2b. Engine health failing: it answers 503 (or another listed status) | the engine's status, `upstream_unavailable`, transient, retry-after from the engine's `Retry-After` | yes | no (classified on the head) | sibling replica first (fixed in l2/refusal-gaps), then another pool; the replica is penalised | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_another_pool`, `PP:a_refusing_replica_is_not_offered_again_within_its_window` | CORRECT (the single pool was a gap, fixed) |
| 2c. Engine fails otherwise: 500, or a reset or error before the head | a 500 is relayed unmarked; an error before the head resets the stream | no | no | 500 final; a reset before the head after the body was sent is `AmbiguousDelivery` (502), not retried | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte` (500) | CORRECT by design (the request may have run) |
| 3a. Engine overloaded: 529 | 529 `upstream_overloaded`, transient, engine retry-after | yes | no | another pool; every attempt 529: caller gets 503 `overloaded_error` | `PL:relayed_engine_refusal_signal_by_path`, `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PP:an_unlisted_pylon_with_an_overloaded_engine_is_retried_on_another_pool` | CORRECT |
| 3b. Local queue far behind Stargate's estimate (Pylon's only admission) | 429 `queue_estimate_mismatch`, transient, configured retry-after; the engine is not contacted | yes | no | sibling first, then another pool; reservation released; counted as a capacity rejection | `PL:the_pool_path_refuses_a_local_queue_far_behind_stargates_estimate`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT; Pylon has no hard queue-full limit (open gap 4) |
| 3c. Chat usage rewrite capacity exhausted | 503 `chat_usage_rewrite_saturated`, transient | yes | no | another pool; capacity rejection (503 `overloaded_error` when no pool is left) | `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT |
| 4. Draining (SIGTERM) | 503 `draining`, transient, retry-after 1000 ms, from pool-link's tunnel client before any request work; Pylon serves through the relay publish grace only when a relay is connected, so a replica no relay lists refuses at once | yes | no | sibling replica first, then another pool | `PP:an_unlisted_draining_pylon_is_retried_on_its_sibling`, `PP:an_unlisted_draining_pylon_is_retried_on_another_pool` (real Pylon SIGTERM), `PP:draining_refusal_is_retried_on_a_sibling_then_on_another_pool`, `PP:pylon_shutdown_reports_draining_through_the_relay_and_the_sibling_serves`, pool-link `client/tests.rs` drain tests | CORRECT |
| 5. Format not served (PXY-16) | none: `/v1/messages` is forwarded; an engine without Messages answers its own 404, relayed unmarked. `format_not_served` (D-PXY-14) is not built | no | no | final: the caller gets the engine's 404 | `PL:a_format_the_engine_lacks_is_relayed_not_refused_today` | NOT RETRYABLE, open gap 2 |
| 6. Stargate's deadline passed on arrival or before the head | 504 `queue_deadline`, transient, no retry-after; the engine request is cancelled | yes | no | another pool while Stargate's own deadline has time (clock skew); else Stargate's own 504 `upstream_timeout` at the deadline | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, pylon-lib `quic_http_tunnel/tests.rs:the_engine_request_is_cancelled_at_stargates_deadline` and `:deadlines_that_passed_or_are_malformed_never_reach_the_engine`, `RT:a_pool_deadline_refusal_fails_over_within_stargates_deadline`, `RC:the_request_deadline_ends_the_engine_request_through_the_pool_proxy` | CORRECT |
| 7. Never-listed replica in 1 to 4 | as the rows above, from a real Pylon whose tunnel is attached and that no relay lists (the relay's roster omits it) | yes | no | routed with unknown load; refused; served by the healthy listed sibling (1a to 2b, 4) or by another pool (all) with a complete OpenAI stream; then penalised for a window, so later requests do not try it again; each request refused at most once, never retried on the refusing replica, the healthy engine hit exactly once per request | `PP:an_unlisted_pylon_without_the_model_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_without_the_model_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_an_overloaded_engine_is_retried_on_another_pool`, `PP:an_unlisted_draining_pylon_is_retried_on_its_sibling`, `PP:an_unlisted_draining_pylon_is_retried_on_another_pool` | CORRECT (1a, 1b, 1c, 2a, 2b, 4 in a single pool and across pools; 3a across pools only, it is pool-level) |

## Dynamo frontend (`l2` feature)

The refusals are built at the tunnel boundary in `lib/frontend/llm/src/http/service/l2_tunnel.rs`
(`FrontendTunnelHandler::handle`, `refusal_for`, `StargateDeadline::refusal`) with pool-link's
`refusal_from_dynamo_frontend` and `draining_refusal`. A mapped refusal keeps the frontend's own
status and body and adds the signal headers; the handler answers draining, the declared-model 503,
the deadline refusal and a malformed request itself. The head of a mapped refusal is the first
byte; nothing precedes it. Direct HTTP clients never go through this code (D-PXY-13).

| Case | Refusal: status, reason, scope | Retryable | Bytes before | Stargate behaviour | Test | Classification |
|---|---|---|---|---|---|---|
| 1a. Model left the registry, not declared by the pool (the frontend's 404, the model manager says unregistered) | 404 `upstream_model_unregistered`, scope `evict`, no retry-after | yes | no | another pool (the whole pool is excluded for this request); `evict` is not read: open gap 3 | `DT:unregistered_model_404_is_an_evict_refusal` | CORRECT (eviction itself unbuilt) |
| 1b. Model declared by the pool but not registered on this replica | 503 `model_generation_unavailable`, transient, retry-after 1000 ms (pool-link's complete response; fixed in l2/refusal-gaps, was `upstream_unavailable`) | yes | no | sibling replica first, then another pool | `DT:declared_model_missing_here_is_a_transient_refusal`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` (`model_generation_unavailable` row) | CORRECT (was a sibling-first gap, fixed) |
| 1c. Registered, no worker ready (the frontend's 503) | 503 `upstream_unavailable`, transient, retry-after from `Retry-After` else 1000 ms | yes | no | sibling replica first, then another pool | `DT:overload_deadline_and_unavailable_become_refusals` | CORRECT |
| 1d. Registered model, the request's own 404 (unknown adapter, backend 404) | none, passes through | no | no | final | `DT:registered_model_404_passes_through` | CORRECT by design |
| 2a. Engine unreachable: no worker connection, connection lost, addressed worker not serving the endpoint | 503 `upstream_unavailable`, transient, retry-after 1000 ms | yes | no | sibling replica first (fixed in l2/refusal-gaps), then another pool | `DT:an_unreachable_engine_is_a_transient_refusal`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT (the single pool was a gap, fixed) |
| 2b. Worker timeout: the frontend's 504 (connecting to a worker timed out, no response from it, or a frontend deadline error; the tunnel cannot tell them apart; all before any response byte; a response timeout can leave the first attempt running on its worker: engine work only, bounded by 3 attempts, one sibling hop per pool, Stargate's deadline and the penalty; up to about 3x load when every replica is slow until the fleet retry budget exists) | 504 `upstream_unavailable`, transient, retry-after 1000 ms, the frontend's own body (fixed in l2/refusal-gaps, was relayed unmarked) | yes | no | sibling replica first, then another pool | `DT:a_worker_timeout_is_a_transient_refusal_and_a_500_stays_final` | CORRECT (was NOT RETRYABLE) |
| 2c. Internal failure (the frontend's 500) | none | no | no | final | `DT:a_worker_timeout_is_a_transient_refusal_and_a_500_stays_final` | CORRECT by design |
| 3a. All workers busy: the overload status (529 unless `DYN_HTTP_OVERLOAD_STATUS_CODE`: 429, 503 or 529 are accepted) | the same status, `upstream_overloaded`, transient, retry-after from `Retry-After` else 1000 ms | yes | no | another pool; every attempt overloaded: caller gets 503 `overloaded_error` | `DT:overload_deadline_and_unavailable_become_refusals`, `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool` (529) | CORRECT |
| 3b. The frontend's queue deadline or rate limit (429) | 429 `queue_deadline`, transient, retry-after 1000 ms | yes | no | another pool | `DT:overload_deadline_and_unavailable_become_refusals`, `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool` (429) | CORRECT |
| 4. Draining: the frontend's state is not ready, or the tunnel client is shutting down | 503 `draining`, transient, retry-after 1000 ms, before the router | yes | no | sibling replica first, then another pool | `DT:draining_frontend_refuses_tunnel_requests`, `DT:shutdown_drains_the_tunnel`, `DT:shutdown_reports_draining_on_the_feed_before_the_tunnel_closes`, `PP:draining_refusal_is_retried_on_a_sibling_then_on_another_pool` (the same pool-link refusal through real Stargate) | CORRECT |
| 5. Format not served (PXY-16) | with the Anthropic Messages endpoint on (`DYN_ENABLE_ANTHROPIC_API`, set by the operator on L2 frontends) the request is served, translated; with it off, the frontend's 404 for an unmatched route, not a refusal. No `format_not_served` | no (endpoint off) | no | final | `DT:the_messages_format_is_served_when_enabled_and_a_404_when_not` (new) | CORRECT with the flag, NOT RETRYABLE without it, open gap 2 |
| 6. Stargate's deadline passed on arrival or before the head | 504 `queue_deadline`, transient, no retry-after; the router future is dropped | yes | no | as Pylon's | `DT:stargates_deadline_cancels_the_engine_request`, `DT:a_passed_or_malformed_deadline_never_reaches_the_engine`, `RT:a_pool_deadline_refusal_fails_over_within_stargates_deadline` | CORRECT |
| 7. Never-listed replica in 1 to 4 | the refusals of the rows above | yes | no | Dynamo cannot run inside nvcf's test suite (two repos), so real Stargate is driven with stub proxy replicas that send exactly pool-link's refusal for each reason with the statuses Pylon and the frontend use: every one is retried on another pool and the caller is served; in a single pool see the table above | `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT (1a to 2b, 3, 4, 6 across pools; 1b to 2b, 4 in a single pool); NOT TESTED against a real frontend behind real Stargate, open gap 5 |

## Stargate: bounds, no revisit, no retry after a byte

| Property | Test | Classification |
|---|---|---|
| Every refusal either proxy builds is retried whatever its status, within the retry bound and the deadline; a caller's error (`x-stargate-retryable: false`), a served response and an engine 500 are final | `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it` | CORRECT |
| Never on a replica already tried; one sibling hop per pool: with a pool of three refusing replicas and one healthy sibling, a request whose first pick and its one sibling both refuse ends with 503 `no_ready_backends` (the pool is excluded, no other pool) | `PR:a_pool_gets_one_sibling_hop_and_no_replica_is_revisited` | CORRECT (the healthy sibling can be missed: open gap 3) |
| A pool whose replicas ALL refuse (three unlisted replicas, each of the four replica-level reasons) next to a healthy other pool: every request is served, at most two refusals each | `PP:a_pool_whose_replicas_all_refuse_does_not_starve_a_healthy_pool` | CORRECT (found in review: without the hop bound the attempt bound was spent inside the refusing pool and 5 of 10 requests failed) |
| Each request reaches the healthy engine once; each refusal is retried once | `PP:an_unlisted_replica_refuses_and_the_request_is_served_elsewhere` (the helper of the `an_unlisted_pylon_*` tests; it counts engine hits and retries) | CORRECT |
| Nothing is retried after the first response byte: a `200` head and a chunk, then a failed stream, is delivered as far as it went, and no second attempt or retry is counted | `PR:a_response_that_fails_after_its_first_byte_is_not_retried` | CORRECT |
| A refusal that cannot be retried elsewhere is a complete answer, never a broken stream | `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT; raw refusals open gap 1 |
| The retry deadline stops retries (unit) and the request deadline ends a hung engine request at about the deadline (integration) | `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it`, `RC:the_request_deadline_ends_the_engine_request_through_the_pool_proxy`, `body_inspection_tests/selection_tests.rs:refused_attempts_stop_at_three_and_at_the_deadline` | CORRECT |

What the caller gets in a single pool with one never-listed refusing replica and one healthy
listed replica (`PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly`,
round-robin so both are tried; the healthy replica's requests are always served):

| Refusal from the unlisted replica | Caller of a request that reached it |
|---|---|
| `draining` 503, `local_connect_failure` 503, `model_generation_unavailable` 503, `queue_estimate_mismatch` 429, `upstream_unavailable` 503 | served by the sibling |
| `upstream_admission_rejected` 429, `queue_deadline` 429 or 504 | 503 `no_ready_backends` |
| `chat_usage_rewrite_saturated` 503, `upstream_overloaded` 529 | 503 `overloaded_error` |
| `upstream_model_unregistered` 404 | the pool's refusal itself: its status, `x-stargate-error-code` equal to the reason, body "The pool refused the request" (open gap 1) |

## What this verification changed (first round, l2/refusals)

1. Pylon, pool path (`PL: forward_tunnel_request`): a local engine connection failure is always a
   retryable refusal. It was `x-stargate-retryable: false` unless `--pylon-local-connect-failures-retryable`
   was set (the default is false), so a never-listed Pylon whose engine was down failed the
   caller for every request routed to it. The flag keeps its meaning on the legacy path.
2. Stargate (`http_proxy/retry.rs`, `retries_same_pool_first`; `run.rs`, `sibling_hops`):
   `local_connect_failure` and `model_generation_unavailable` retry on a sibling replica of the
   pool first, like `draining` and `queue_estimate_mismatch`, with at most one sibling hop per
   pool for a request. They concern one replica by construction (its engine socket, its
   model generation). Before, the whole pool was excluded for the request, so a pool with one
   never-listed bad replica and healthy siblings answered 503 for each request that reached the bad one
   (verified: `an_unlisted_pylon_without_the_model_is_retried_on_its_sibling` and
   `an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling` fail without this change,
   and the engine-down tests also fail without change 1). Design call, not a pure bug: the previous unit test asserted the pool-level behaviour
   for `model_generation_unavailable`. The hop bound is what keeps a pool whose replicas all
   lack the model (or all drain) from spending the three-attempt bound inside that pool: after
   one sibling also refused, the pool is excluded and another pool is tried (the first version of
   this change did not bound it; review found 5 of 10 requests failing with 3 refusing replicas
   next to a healthy pool).
3. Tests and docs only otherwise: the tests above (nvcf and dynamo), the harness extensions
   (`ReplicaOptions::models` and `engine`, `EngineKind`, `RefusingHandler`, `Fixture::start_with`
   in `pool_relay.rs`; dynamo `frontend_with_anthropic` and engines for the failure kinds), and a
   doc-only design note in dynamo's tunnel handler.

## Fixed in l2/refusal-gaps

These were gaps 1, 3, 5 and 6 of the first round.

1. `upstream_unavailable` is replica-level in Stargate (one sibling hop per pool, then another
   pool; `retries_same_pool_first`). Before, a never-listed Pylon with a failing engine, or a
   Dynamo frontend missing a declared model or with no worker, failed the requests that reached
   it in a single pool. When no sibling and no other pool is left, the model server's own answer
   still reaches the caller (`attempt.rs`, the exhausted check for `AlternateBackend`).
   The Dynamo frontend's declared-but-missing refusal is `model_generation_unavailable` (was
   `upstream_unavailable`; `TunnelRefusals::seeded`, the l2 metrics docs and the metrics
   catalog updated). Tests: `RT:replica_level_reasons_retry_a_sibling_and_the_rest_leave_the_pool`,
   `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_its_sibling`,
   `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly`,
   `DT:declared_model_missing_here_is_a_transient_refusal`.
2. Pylon, pool path: a model Pylon itself reports inactive (`PylonRuntimeState::model_is_inactive`:
   status inactive, or active with `bringup_ready` false) is refused with a retryable
   `model_generation_unavailable` before the engine; an engine 404 for a model the engine's
   `/v1/models` does not list is the same refusal (`engine_lists_model`, one lookup with a 1 s
   timeout; when the list cannot be read the 404 is relayed as before); a 404 for a listed model
   is the request's own answer and passes through. A Dynamo frontend's empty 404 keeps its
   `upstream_model_unregistered` refusal. The legacy path is unchanged. Tests: rows 1b and 1c.
3. The Dynamo frontend's 504 is a transient `upstream_unavailable` refusal that keeps the 504
   status and the frontend's body; the 500 stays final. The frontend maps a worker connection
   timeout, a worker response timeout and a deadline error to the same 504 with no marker the
   tunnel can read, so all are refused retryably (all end before any response byte). A response
   timeout can leave the first attempt running on its worker: that costs engine work only, no
   byte reached the caller, and the retries are bounded by the attempt bound (3), one sibling hop
   per pool, Stargate's deadline and the penalty; with every replica slow the load can still
   amplify up to about 3x until the fleet retry budget (D-SG-14, SEL-10) exists. Test: row 2b.
4. A per-replica refusal penalty, the first step of outlier ejection (D-SG-15, not for
   `queue_estimate_mismatch`), described above
   under "What Stargate does", honouring `x-stargate-retry-after-ms` up to a cap, never skipping
   the last replica of the only eligible pool, with metrics and `/debug/state`.

## Open gaps

1. Raw pool refusals reach the caller when no other option is left (D-API-03, D-SG-16, the POC
   state): `upstream_model_unregistered` comes out with its own status (404, also for a model a
   sibling serves), `x-stargate-error-code` set to the reason and the pool-link body "The pool
   refused the request"; an `upstream_unavailable` with nothing left to try is the model
   server's own answer. The capacity answers are 503 (`no_ready_backends` or
   `overloaded_error`), never 529 `capacity_exhausted`, and Stargate's `no_ready_backends` and
   `overloaded_error` are the old alias names. Tests pin today's answers.
2. Format not served (PXY-16, D-PXY-14) is not built in either proxy: no `formats` in the
   declaration, no `format_not_served` refusal, no routing by format. Pylon relays the engine's
   404 for a listed model (an engine without Messages answers 404 for `/v1/messages`); the Dynamo
   frontend answers 404 for `/v1/messages` when `DYN_ENABLE_ANTHROPIC_API` is off. The SDD says
   the POC does not build it. A never-listed Pylon or frontend without the format fails the
   caller (404) instead of being retried.
3. Outlier ejection is only its first step. Stargate does not read `x-stargate-refusal-scope`
   (`evict`, the 30 s eviction of D-API-10); the penalty is one refusal, a short window, per
   Stargate replica, with no failure rate, no probes and no cap on the share of capacity
   ejected (D-SG-15), and the fleet retry budget (D-SG-14, SEL-10) is unbuilt, so a pool of
   refusing replicas still multiplies load with retries once their windows end. With three or
   more refusing replicas in a pool a request is refused twice (the one sibling hop) and ends
   without reaching a healthy replica of the same pool
   (`PR:a_pool_gets_one_sibling_hop_and_no_replica_is_revisited`); with another pool it is served.
4. Pylon's own admission is the queue-mismatch check only: a request without Stargate's
   `x-stargate-expected-queue-ms` is admitted, and there is no hard queue-full limit. An
   overloaded never-listed Pylon queues at its engine and refuses only if the engine answers 503
   or 529.
5. No test runs a real Dynamo frontend behind a real Stargate (two repos). Dynamo's refusals are
   tested against a fake Stargate, and Stargate's retry against stub proxies that send those
   refusals. nvcf builds against `ai-dynamo/dynamo-l2`'s pool-link (a path dependency), not the
   dynamo worktree of these branches; no pool-link code changed, and the refusal and
   tunnel-client code is identical in both.
6. The transport-retry budget (2) is separate from the refusal budget (2), so a request can make
   more than three attempts in total (D-SG-14, known POC state).

## Run

```text
# nvcf, from SG
cargo test --locked -p pylon-lib --lib -- core::tests
cargo test --locked -p stargate --lib -- http_proxy::retry
cargo test --locked -p stargate --test stargate_integration -- pylon_pool_path pool_relay request_contract
# dynamo, from the repository root (PATH needs /opt/homebrew/bin)
cargo test --locked -p dynamo-llm --features l2 --test l2_tunnel
```
