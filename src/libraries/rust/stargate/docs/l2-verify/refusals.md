# L2 POC verification: proxies refuse what they cannot serve, and Stargate retries elsewhere

Branches `l2/refusals` in nvcf (this tree: Stargate, Pylon, the pylon-relay) and in dynamo
(the Dynamo frontend `l2` feature), both based on `l2-sdd-poc` with all merged L2 work. Items:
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
  header is final. `x-stargate-refusal-scope` (`evict`) and `x-stargate-retry-after-ms` are
  not read for routing (the `x-stargate-*` headers are stripped before the caller): GAP 6.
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
| `queue_estimate_mismatch` | replica (one sibling hop) | counted as a capacity rejection |
| `local_connect_failure` | replica (one sibling hop, fixed) | was pool-level |
| `model_generation_unavailable` | replica (one sibling hop, fixed) | was pool-level |
| `upstream_unavailable` | pool | GAP 1: Pylon's own engine 503 is one replica's; Dynamo's 503 is the pool's |
| `upstream_overloaded` | pool | every attempt overloaded: caller gets 503 `overloaded_error` |
| `upstream_admission_rejected` | pool | |
| `chat_usage_rewrite_saturated` | pool | counted as a capacity rejection |
| `queue_deadline` | pool | only while Stargate's own deadline has time left |
| `upstream_model_unregistered` | pool | scope `evict` is not read |

## Pylon

Pylon's refusals are built in `core.rs` (`forward_tunnel_request`, `send_refusal`,
`send_deadline_response`, `classify_upstream_response`) with pool-link's `Refusal`; the draining
refusal is pool-link's tunnel client (`client/serve.rs`, `draining_refusal`). On the pool path
every refusal is one complete response (head, then body) sent before any engine output.

| Case | Refusal: status, reason, scope | Retryable | Bytes before | Stargate behaviour | Test | Classification |
|---|---|---|---|---|---|---|
| 1a. Model not served: not in the replica's runtime state, or declared and not admitted yet | 503 `model_generation_unavailable`, transient, no retry-after; the engine is not contacted | yes | no | sibling replica first, then another pool (fixed) | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PL:legacy_path_refusals_are_unchanged_and_the_pool_path_uses_pool_link`, `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it` | CORRECT (Stargate side was NOT RETRYABLE on a sibling, fixed) |
| 1b. Model admitted but the engine does not have it (an engine 404 with a body) | the engine's 404, relayed unmarked | no | no | final: the caller gets the engine's 404 | `PL:a_format_the_engine_lacks_is_relayed_not_refused_today` (same mechanism) | NOT RETRYABLE, GAP 5 |
| 1c. Model admitted but reported inactive (canary failed, `bringup_ready` false) | none: forwarded to the engine | n/a | n/a | the engine's answer decides | `PL:a_model_reported_inactive_is_still_forwarded_to_the_engine_today` | WRONG REFUSAL (none sent), GAP 5 |
| 2a. Engine down: connection refused, DNS, connect failure | 503 `local_connect_failure`, transient; the engine saw nothing | yes (fixed; was `false` unless a legacy flag was set) | no | sibling replica first, then another pool (fixed) | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PL:legacy_path_refusals_are_unchanged_and_the_pool_path_uses_pool_link`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_another_pool` | CORRECT (was NOT RETRYABLE, fixed) |
| 2b. Engine health failing: it answers 503 (or another listed status) | the engine's status, `upstream_unavailable`, transient, retry-after from the engine's `Retry-After` | yes | no (classified on the head) | another pool (pool-level); in a single pool the sibling is not tried and the caller gets the engine's 503 | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_another_pool`, `PP:a_failing_engine_of_an_unlisted_pylon_in_a_single_pool_reaches_the_caller_today` | CORRECT; GAP 1 and 2 in a single pool |
| 2c. Engine fails otherwise: 500, or a reset or error before the head | a 500 is relayed unmarked; an error before the head resets the stream | no | no | 500 final; a reset before the head after the body was sent is `AmbiguousDelivery` (502), not retried | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte` (500) | CORRECT by design (the request may have run) |
| 3a. Engine overloaded: 529 | 529 `upstream_overloaded`, transient, engine retry-after | yes | no | another pool; every attempt 529: caller gets 503 `overloaded_error` | `PL:relayed_engine_refusal_signal_by_path`, `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, `PP:an_unlisted_pylon_with_an_overloaded_engine_is_retried_on_another_pool` | CORRECT |
| 3b. Local queue far behind Stargate's estimate (Pylon's only admission) | 429 `queue_estimate_mismatch`, transient, configured retry-after; the engine is not contacted | yes | no | sibling first, then another pool; reservation released; counted as a capacity rejection | `PL:the_pool_path_refuses_a_local_queue_far_behind_stargates_estimate`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT; Pylon has no hard queue-full limit (GAP 7) |
| 3c. Chat usage rewrite capacity exhausted | 503 `chat_usage_rewrite_saturated`, transient | yes | no | another pool; capacity rejection (503 `overloaded_error` when no pool is left) | `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT |
| 4. Draining (SIGTERM) | 503 `draining`, transient, retry-after 1000 ms, from pool-link's tunnel client before any request work; Pylon serves through the relay publish grace only when a relay is connected, so a replica no relay lists refuses at once | yes | no | sibling replica first, then another pool | `PP:an_unlisted_draining_pylon_is_retried_on_its_sibling`, `PP:an_unlisted_draining_pylon_is_retried_on_another_pool` (real Pylon SIGTERM), `PP:draining_refusal_is_retried_on_a_sibling_then_on_another_pool`, `PP:pylon_shutdown_reports_draining_through_the_relay_and_the_sibling_serves`, pool-link `client/tests.rs` drain tests | CORRECT |
| 5. Format not served (PXY-16) | none: `/v1/messages` is forwarded; an engine without Messages answers its own 404, relayed unmarked. `format_not_served` (D-PXY-14) is not built | no | no | final: the caller gets the engine's 404 | `PL:a_format_the_engine_lacks_is_relayed_not_refused_today` | NOT RETRYABLE, GAP 4 |
| 6. Stargate's deadline passed on arrival or before the head | 504 `queue_deadline`, transient, no retry-after; the engine request is cancelled | yes | no | another pool while Stargate's own deadline has time (clock skew); else Stargate's own 504 `upstream_timeout` at the deadline | `PL:the_pool_path_refuses_what_it_cannot_serve_retryably_before_any_byte`, pylon-lib `quic_http_tunnel/tests.rs:the_engine_request_is_cancelled_at_stargates_deadline` and `:deadlines_that_passed_or_are_malformed_never_reach_the_engine`, `RT:a_pool_deadline_refusal_fails_over_within_stargates_deadline`, `RC:the_request_deadline_ends_the_engine_request_through_the_pool_proxy` | CORRECT |
| 7. Never-listed replica in 1 to 4 | as the rows above, from a real Pylon whose tunnel is attached and that no relay lists (the relay's roster omits it) | yes | no | routed with unknown load; refused; served by the healthy listed sibling (1a, 2a, 4) or by another pool (all four) with a complete OpenAI stream; each request refused at most once, never retried on the refusing replica, the healthy engine hit exactly once per request | `PP:an_unlisted_pylon_without_the_model_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_without_the_model_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_its_sibling`, `PP:an_unlisted_pylon_with_its_engine_down_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_a_failing_engine_is_retried_on_another_pool`, `PP:an_unlisted_pylon_with_an_overloaded_engine_is_retried_on_another_pool`, `PP:an_unlisted_draining_pylon_is_retried_on_its_sibling`, `PP:an_unlisted_draining_pylon_is_retried_on_another_pool` | CORRECT (1a, 2a, 4 in a single pool and across pools; 2b and 3a across pools only: GAP 1) |

## Dynamo frontend (`l2` feature)

The refusals are built at the tunnel boundary in `lib/frontend/llm/src/http/service/l2_tunnel.rs`
(`FrontendTunnelHandler::handle`, `refusal_for`, `StargateDeadline::refusal`) with pool-link's
`refusal_from_dynamo_frontend` and `draining_refusal`. A mapped refusal keeps the frontend's own
status and body and adds the signal headers; the handler answers draining, the declared-model 503,
the deadline refusal and a malformed request itself. The head of a mapped refusal is the first
byte; nothing precedes it. Direct HTTP clients never go through this code (D-PXY-13).

| Case | Refusal: status, reason, scope | Retryable | Bytes before | Stargate behaviour | Test | Classification |
|---|---|---|---|---|---|---|
| 1a. Model left the registry, not declared by the pool (the frontend's 404, the model manager says unregistered) | 404 `upstream_model_unregistered`, scope `evict`, no retry-after | yes | no | another pool (the whole pool is excluded for this request); `evict` is not read: GAP 6 | `DT:unregistered_model_404_is_an_evict_refusal` | CORRECT (eviction itself unbuilt) |
| 1b. Model declared by the pool but not registered on this replica | 503 `upstream_unavailable`, transient, retry-after 1000 ms (pool-link's complete response) | yes | no | another pool only; the pool's other replicas are not tried first: GAP 1 | `DT:declared_model_missing_here_is_a_transient_refusal`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` (503 `upstream_unavailable` row) | CORRECT refusal; scope GAP 1 |
| 1c. Registered, no worker ready (the frontend's 503) | 503 `upstream_unavailable`, transient, retry-after from `Retry-After` else 1000 ms | yes | no | another pool | `DT:overload_deadline_and_unavailable_become_refusals` | CORRECT |
| 1d. Registered model, the request's own 404 (unknown adapter, backend 404) | none, passes through | no | no | final | `DT:registered_model_404_passes_through` | CORRECT by design |
| 2a. Engine unreachable: no worker connection, connection lost, addressed worker not serving the endpoint | 503 `upstream_unavailable`, transient, retry-after 1000 ms | yes | no | another pool; in a single pool the sibling is not tried and the caller gets the pool's raw 503 | `DT:an_unreachable_engine_is_a_transient_refusal` (new), `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT; GAP 1 and 2 in a single pool |
| 2b. Engine connection timed out (504), internal failure (500) | none: the frontend's own 504 or 500 | no | no | final: the caller gets the frontend's answer | `DT:an_engine_that_timed_out_or_failed_is_not_a_refusal_today` (new) | NOT RETRYABLE, GAP 3 |
| 3a. All workers busy: the overload status (529 unless `DYN_HTTP_OVERLOAD_STATUS_CODE`: 429, 503 or 529 are accepted) | the same status, `upstream_overloaded`, transient, retry-after from `Retry-After` else 1000 ms | yes | no | another pool; every attempt overloaded: caller gets 503 `overloaded_error` | `DT:overload_deadline_and_unavailable_become_refusals`, `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool` (529) | CORRECT |
| 3b. The frontend's queue deadline or rate limit (429) | 429 `queue_deadline`, transient, retry-after 1000 ms | yes | no | another pool | `DT:overload_deadline_and_unavailable_become_refusals`, `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool` (429) | CORRECT |
| 4. Draining: the frontend's state is not ready, or the tunnel client is shutting down | 503 `draining`, transient, retry-after 1000 ms, before the router | yes | no | sibling replica first, then another pool | `DT:draining_frontend_refuses_tunnel_requests`, `DT:shutdown_drains_the_tunnel`, `DT:shutdown_reports_draining_on_the_feed_before_the_tunnel_closes`, `PP:draining_refusal_is_retried_on_a_sibling_then_on_another_pool` (the same pool-link refusal through real Stargate) | CORRECT |
| 5. Format not served (PXY-16) | with the Anthropic Messages endpoint on (`DYN_ENABLE_ANTHROPIC_API`, set by the operator on L2 frontends) the request is served, translated; with it off, the frontend's 404 for an unmatched route, not a refusal. No `format_not_served` | no (endpoint off) | no | final | `DT:the_messages_format_is_served_when_enabled_and_a_404_when_not` (new) | CORRECT with the flag, NOT RETRYABLE without it, GAP 4 |
| 6. Stargate's deadline passed on arrival or before the head | 504 `queue_deadline`, transient, no retry-after; the router future is dropped | yes | no | as Pylon's | `DT:stargates_deadline_cancels_the_engine_request`, `DT:a_passed_or_malformed_deadline_never_reaches_the_engine`, `RT:a_pool_deadline_refusal_fails_over_within_stargates_deadline` | CORRECT |
| 7. Never-listed replica in 1 to 4 | the refusals of the rows above | yes | no | Dynamo cannot run inside nvcf's test suite (two repos), so real Stargate is driven with stub proxy replicas that send exactly pool-link's refusal for each reason with the statuses Pylon and the frontend use: every one is retried on another pool and the caller is served; in a single pool see the table above | `PP:every_refusal_of_an_unlisted_replica_is_retried_on_another_pool`, `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT (1a, 1c, 2a, 3, 4, 6 across pools; 4 in a single pool); NOT TESTED against a real frontend behind real Stargate, GAP 8 |

## Stargate: bounds, no revisit, no retry after a byte

| Property | Test | Classification |
|---|---|---|
| Every refusal either proxy builds is retried whatever its status, within the retry bound and the deadline; a caller's error (`x-stargate-retryable: false`), a served response and an engine 500 are final | `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it` | CORRECT |
| Never on a replica already tried; one sibling hop per pool: with a pool of three refusing replicas and one healthy sibling, a request whose first pick and its one sibling both refuse ends with 503 `no_ready_backends` (the pool is excluded, no other pool) | `PR:a_pool_gets_one_sibling_hop_and_no_replica_is_revisited` | CORRECT (the healthy sibling can be missed: GAP 6) |
| A pool whose replicas ALL refuse (three unlisted replicas, each of the four replica-level reasons) next to a healthy other pool: every request is served, at most two refusals each | `PP:a_pool_whose_replicas_all_refuse_does_not_starve_a_healthy_pool` | CORRECT (found in review: without the hop bound the attempt bound was spent inside the refusing pool and 5 of 10 requests failed) |
| Each request reaches the healthy engine once; each refusal is retried once | `PP:an_unlisted_replica_refuses_and_the_request_is_served_elsewhere` (the helper of the `an_unlisted_pylon_*` tests; it counts engine hits and retries) | CORRECT |
| Nothing is retried after the first response byte: a `200` head and a chunk, then a failed stream, is delivered as far as it went, and no second attempt or retry is counted | `PR:a_response_that_fails_after_its_first_byte_is_not_retried` | CORRECT |
| A refusal that cannot be retried elsewhere is a complete answer, never a broken stream | `PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly` | CORRECT; raw refusals GAP 2 |
| The retry deadline stops retries (unit) and the request deadline ends a hung engine request at about the deadline (integration) | `RT:every_pool_proxy_refusal_is_retried_before_the_caller_sees_it`, `RC:the_request_deadline_ends_the_engine_request_through_the_pool_proxy`, `body_inspection_tests/selection_tests.rs:refused_attempts_stop_at_three_and_at_the_deadline` | CORRECT |

What the caller gets in a single pool with one never-listed refusing replica and one healthy
listed replica (`PR:an_unlisted_proxys_refusal_in_a_single_pool_is_retried_on_the_sibling_or_refused_cleanly`,
round-robin so both are tried; the healthy replica's requests are always served):

| Refusal from the unlisted replica | Caller of a request that reached it |
|---|---|
| `draining` 503, `local_connect_failure` 503, `model_generation_unavailable` 503, `queue_estimate_mismatch` 429 | served by the sibling |
| `upstream_admission_rejected` 429, `queue_deadline` 429 or 504 | 503 `no_ready_backends` |
| `chat_usage_rewrite_saturated` 503, `upstream_overloaded` 529 | 503 `overloaded_error` |
| `upstream_unavailable` 503, `upstream_model_unregistered` 404 | the pool's refusal itself: its status, `x-stargate-error-code` equal to the reason, body "The pool refused the request" (GAP 2) |

## What this verification changed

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

## Gaps (not fixed)

1. Replica-level versus pool-level reasons. `upstream_unavailable` is pool-level in Stargate, but
   Pylon sends it for its own engine's 503 (one replica) and the Dynamo frontend sends it for a
   model declared by the pool and missing on this replica only (module doc: "the pool's other
   replicas may serve it"). A never-listed replica of either kind in a single pool fails the
   requests that reach it instead of falling to the sibling. A refusal reason that names the replica
   is needed for the Dynamo case: the existing `model_generation_unavailable` fits ("the model is not
   serving yet"), and Dynamo's declared-missing refusal would use it (frontend `refusal_for`, its
   `TunnelRefusals::seeded` pairs, `l2/metrics.rs` and the metrics catalog name `upstream_unavailable`
   for it today, so it was left). Pylon's engine 503 needs the same, or Stargate must treat 503 from an
   engine behind Pylon as replica-level.
2. Raw pool refusals reach the caller when no other option is left (D-API-03, D-SG-16, the POC
   state): `upstream_unavailable` and `upstream_model_unregistered` come out with their own status
   (503, or 404 for a model that a sibling serves), `x-stargate-error-code` set to the reason and
   the pool-link body "The pool refused the request"; (a request refused twice in a single pool now gets 503 `no_ready_backends`, as the other
   replica-level cases). The capacity answers are 503
   (`no_ready_backends` or `overloaded_error`), never 529 `capacity_exhausted`, and Stargate's
   `no_ready_backends` and `overloaded_error` are the old alias names. Tests pin today's answers.
3. Dynamo frontend: a 504 (engine connection timeout) and a 500 are not refusals. A connect timeout
   happens before any byte reaches the engine and could be retried; the tunnel sees only the status,
   which a response timeout shares, so it needs the error reason or class passed to the tunnel
   boundary.
4. Format not served (PXY-16, D-PXY-14) is not built in either proxy: no `formats` in the
   declaration, no `format_not_served` refusal, no routing by format. Pylon relays the engine's 404;
   the Dynamo frontend answers 404 for `/v1/messages` when `DYN_ENABLE_ANTHROPIC_API` is off.
   The SDD says the POC does not build it. A never-listed Pylon or frontend without the format
   fails the caller (404) instead of being retried.
5. Pylon refuses a model only when its generation is not admitted (1a). A model it reports inactive
   (canary failed) is forwarded to the engine, and an engine 404 for a model the engine lacks is
   relayed non-retryable (1b, 1c). Only a relay's feed sees the inactive state; an unlisted replica's
   never reaches Stargate.
6. Stargate does not read `x-stargate-refusal-scope` (`evict`, the 30 s eviction of D-API-10) or
   `x-stargate-retry-after-ms`: nothing remembers a refusing replica across requests. A never-listed
   bad replica (no time limit, by decision) is chosen again by the policy for every request and
   refuses again, one wasted attempt and round trip each time; with three or more such replicas in
   a pool a request is refused twice (the one sibling hop) and then ends without reaching a
   healthy replica of the same pool, which a third attempt could have reached
   (`PR:a_pool_gets_one_sibling_hop_and_no_replica_is_revisited`); with another pool the request
   is served. Outlier ejection (D-SG-15) and the
   fleet retry budget (D-SG-14, SEL-10) are unbuilt, so a pool of such replicas multiplies load
   with retries.
7. Pylon's own admission is the queue-mismatch check only: a request without Stargate's
   `x-stargate-expected-queue-ms` is admitted, and there is no hard queue-full limit. An overloaded
   never-listed Pylon queues at its engine and refuses only if the engine answers 503 or 529.
8. No test runs a real Dynamo frontend behind a real Stargate (two repos). Dynamo's refusals are
   tested against a fake Stargate, and Stargate's retry against stub proxies that send those
   refusals. nvcf builds against `ai-dynamo/dynamo-l2`'s pool-link (a path dependency, `l2-sdd-poc` at
   8ca2a1e669), not the dynamo worktree of this branch (based on 4516fbf993, one relay-only merge
   older); this branch changed no pool-link code, and the refusal and tunnel-client code is
   identical in both.
9. The transport-retry budget (2) is separate from the refusal budget (2), so a request can make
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
