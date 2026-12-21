# API Gateway Contract

Canonical source for frontend model discovery and HTTP proxy contracts.

The gateway is the public API boundary. Stargate is the local backend router.

## Source Checked

This contract was checked against:

- `crates/stargate/src/http_proxy.rs`
- `crates/stargate/src/http_proxy/diagnostics.rs`
- `crates/stargate/src/control_plane.rs`
- `crates/pylon-lib/src/request_observer.rs`
- `crates/pylon-lib/src/queue_admission.rs`
- `crates/stargate/tests/suite/proxy_contract.rs`
- `crates/stargate/tests/suite/stats_discovery.rs`
- `crates/stargate/tests/suite/routing_key.rs`

## Ownership

Gateway owns:

- public authentication and authorization
- tenant/function/model lookup
- `routing_key` derivation
- public model alias to Stargate `x-model`
- allowed-model checks
- `x-request-id`
- `x-input-tokens`
- optional affinity, priority, SLO, and retry-budget headers

Stargate owns:

- local backend registration state
- `ListModels`
- load balancing for `RoutingTargetKey { routing_key, model_id }`
- QUIC tunnel transport to pylon
- opaque HTTP body forwarding
- internal retry/failover policy

Stargate does not authenticate public callers, parse proxy request bodies, or
replicate routing state between Stargate pods.

When Stargate runs with `--require-upstream-auth`, it authenticates the
gateway itself: every request except the `/healthz` and `/readyz` probes must
carry `Authorization: Bearer <token>`
with a projected service-account token for audience `stargate-ingress` from an
identity listed in the issuer registry. Stargate answers `401`
(`unauthenticated`), `403` (`forbidden`) or, while the issuer's keys are
unavailable, `503` (`auth_keys_unavailable`) otherwise, and removes the header
before forwarding. See [Pool and upstream authentication](pool-authentication.md).

## Kubernetes Services

Use only frontend services:

| Purpose | Service | Port |
| --- | --- | --- |
| Model discovery | `stargate-model-discovery` | `50073` |
| Inference proxy | `stargate-proxy` | `8000` |

Do not target pod IPs or per-pod Stargate addresses for gateway traffic.
`ListModels` and HTTP proxy requests are local to the pod selected by
Kubernetes service balancing.

Pylons use backend-facing `WatchStargates`, registration, and QUIC tunnel
services. Those are not gateway APIs.

## Model Discovery

Call `StargateModelDiscovery/ListModels`, or use the HTTP listing on the
`stargate-proxy` Service (Single Provider Gateway SDD, D-API-07):

```text
GET /v1/models
GET /v1/models/{id}
```

The HTTP listing names the routable models: models with at least one pool
that has a ready backend, is in the caller's routing scope (`x-routing-scope`,
trusted only from the authenticated gateway, when Stargate runs with
`--enforce-routing-scope`), and is not past its drain deadline. The routing
key is the request's `x-routing-key`; without one, models served without a
routing key are listed. IDs are in ascending order.

The default is the OpenAI format. It also carries `model_ids`, the same IDs,
for callers of the earlier HTTP mirror:

```json
{"object":"list","data":[{"id":"model-a","object":"model","created":0,"owned_by":"nvidia"}],"model_ids":["model-a"]}
```

With an `anthropic-version` header the answer is the Anthropic format, paged
with `limit` (1 to 1000, default 20), `after_id` and `before_id` (not both):

```json
{"data":[{"type":"model","id":"model-a","display_name":"model-a","created_at":"1970-01-01T00:00:00Z"}],"has_more":false,"first_id":"model-a","last_id":"model-a"}
```

`GET /v1/models/{id}` returns one model object in the same format, or `404`
with `x-stargate-error-code: model_not_routable` when the model is not
routable in the caller's key and scope. Stargate does not know when a model
was published, so `created` and `created_at` are the Unix epoch.

The HTTP listing also accepts the earlier optional repeatable `model_ids`
filter:

| Query parameter | Meaning |
| --- | --- |
| `model_ids` | Optional repeatable model filter, for example `?model_ids=a&model_ids=b`. |

An empty `model_ids` value returns HTTP `400`.

The gRPC `ListModels` call is unchanged:

Request:

- `routing_key`: optional; omitted or blank means unscoped.
- `model_ids`: optional filters; blank entries are invalid.

Response:

- `model_ids`: model ids with a current routable target generation in the
  selected pod's local state.

`ListModels` is a hint, not a reservation. It lists only models with a
routable backend now. A model whose backends are inactive, or whose last
backend deregistered within `--deregistered-model-grace-ms` (default 900000,
15 minutes), gets proxy `503` with `x-stargate-error-code: no_ready_backends`
and `Retry-After`. This covers backend replacement, where the old backend
leaves before the new one registers. A `404` with
`x-stargate-error-code: no_eligible_candidates` means no backend advertised the
model on this pod within that window. If a recent positive result is followed
by that `404`, the local route changed after discovery returned; the gateway
may retry according to its normal policy.

## Operator Debug State

`GET /debug/state` on the operator listener (`--debug-listen-addr`, default
`127.0.0.1:8001`, loopback inside the Pod; `off` disables it) returns a JSON
snapshot for live diagnosis. It is not on the `stargate-proxy` HTTP listener
(SDD 3.8, D-API-06): read it with `kubectl port-forward pod/<pod> 8001`. It includes safe static configuration (identity,
listener addresses, tunnel selection, and reverse-tunnel enablement) plus the
serving Stargate's current active model IDs, and, when drains are on, the
`drains` section (entries, each pool's drain and completion; see
[L2 top-down drains](l2-drains.md#debugstate)). The state is local and
best-effort: routing can change while the response is being assembled.

This endpoint intentionally exposes only explicit non-secret fields; it does
not serialize credentials, TLS material, backend URLs, or routing topology.
It has no authentication of its own, so keep the listener on loopback (the
production configuration check rejects any other address); it is not a public
gateway API.

## Proxy Endpoints

Supported:

```text
POST /v1/chat/completions
POST /v1/completions
POST /v1/responses
POST /v1/embeddings
POST /v1/decisions
POST /v1/systemone
```

Required header:

| Header | Owner | Meaning |
| --- | --- | --- |
| `x-model` | Gateway | Exact Stargate model id. |

Input-token estimate:

| Header | Owner | Meaning |
| --- | --- | --- |
| `x-input-tokens` | Gateway | Unsigned input-token estimate. Send it. Without it Stargate estimates a quarter of the body length in bytes, rounded up: the `content-length`, else the bytes it reads before placement (up to 256 KiB + 1, a lower bound for longer chunked bodies). The estimate is used for placement and load accounting, forwarded to the pool as `x-input-tokens`, and counted in `stargate_input_tokens_estimated_total{source}` (`content_length`, `body`, `body_prefix`). A value that is present but not an unsigned number is still `400`, and a model whose configuration sets `require_input_tokens` still answers `400` without it. |

Request ID:

| Header | Owner | Meaning |
| --- | --- | --- |
| `x-request-id` | Gateway | Global request id and pylon observation key. Send it. Without a usable value (absent, blank or not visible ASCII), Stargate creates a UUIDv7, forwards it to the pool and engine, and counts it in `stargate_request_ids_created_total`. Every inference response, including Stargate's own errors and refusals and the upstream authentication refusals, carries `x-request-id`: the caller's value or the created one. It replaces any `x-request-id` the engine returned. |

Optional trusted headers:

| Header | Meaning |
| --- | --- |
| `x-routing-key` | Authenticated routing scope. Omit for unscoped. |
| `x-routing-scope` | Routing scope of the caller's account, for example `ec` or `global`. With `--enforce-routing-scope`, Stargate routes every attempt only to pools whose cluster serves that scope (issuer registry `scopes`); absent, or sent more than once, means `ec`. Set it, do not append it. Read only with `--require-upstream-auth`. See [Pool and upstream authentication](pool-authentication.md#routing-scope). |
| `x-routing-method` | Request-scoped load-balancer override, only for methods allowed by Stargate config, optionally with expression parameters. See [routing expressions](load-balancer-configuration.md#routing-expressions). |
| `x-cache-affinity-key` | Opaque cache/prefix identity. Required by some LB configs. |
| `x-priority` | Unsigned priority rank; lower is more urgent. Omit when no priority is resolved. |
| `x-request-slo-ms` | Per-request LB latency hint. |
| `x-max-wait-ms` | Wait budget for temporarily infeasible candidates, capped at 60000; without it the model's `default_max_wait_ms`. For a request whose body Stargate reads before placement (see Body rules), the budget starts once that read ends, so upload time is not charged to it. |
| `x-request-timeout-ms` | Time allowed to the first byte, in milliseconds from arrival; else the model's `default_request_timeout_ms`, else `--quic-request-timeout-ms`, and never more than that. Every wait, retry and attempt ends by it, Stargate answers `504 upstream_timeout` at it, and each attempt sends it to the pool proxy as `x-stargate-deadline-ms` (absolute Unix milliseconds), where Pylon cancels the engine request. An unparsable value is `400`. |
| `x-stargate-max-wait-ms` | Legacy retry budget, folded into the wait budget: without `x-max-wait-ms` it is the wait budget, and with it the smaller of the two wins. It also still stops retries of refused or failed attempts once it has passed, counted from arrival. Capped at 60000 like every wait. Prefer `x-max-wait-ms` and `x-request-timeout-ms`. |
| `x-stargate-last-cluster-id` | The `x-stargate-cluster-id` from the session's last 2xx response. Used only by algorithms with `last_cluster_affinity`. Stargate consumes it and never forwards it to pylon. |
| `x-caller-account` | Opaque caller account. Salt of the conversation key that `first-turn-rendezvous` places by. When absent, the salt is the authenticated gateway identity, `<cluster>/<namespace>/<service account>` (with `--require-upstream-auth`), else empty; both cases are counted in `stargate_caller_account_defaulted_total{salt}`. Must be UTF-8. Forwarded unchanged; the default salt is never forwarded. |
| `x-dynamo-session-id`, `x-claude-code-session-id` (with `x-claude-code-agent-id`), `thread-id`, `x-session-id` | Caller session key, in that order of precedence. `first-turn-rendezvous` places a request by it only when the request has no conversation key. Forwarded unchanged, so the pool keeps the session on one replica. |

The gateway must synthesize or validate these headers. Do not pass public
caller-supplied routing headers through blindly.

Last-cluster rules for the gateway:

- A session is one `x-routing-key`, `x-model`, and `x-cache-affinity-key`
  tuple.
- Always delete an inbound `x-stargate-last-cluster-id` before building the
  Stargate request, including on paths that clone inbound headers.
- Set the header only from the gateway's own store.
- A payload-derived affinity key changes every turn, so do not key the store by
  it. The LLM API gateway keys payload sessions by a prefix chain: it writes
  under a hash of the full conversation and looks up under a hash of the
  conversation before the last run of model output. Append-only clients then
  find the previous turn's cluster. History edited or truncated in the part
  hashed for lookup misses and is sent without the header. A gateway that
  cannot derive such values must skip payload sessions.
- Store the `x-stargate-cluster-id` of a 2xx response when the response
  headers arrive, not at stream end. Do not store on non-2xx responses or
  transport errors.
- Bound the lookup. On a miss, store error, or timeout, send the request
  without the header. Writes must never delay or fail the client response.

Internal headers:

- `x-stargate-expected-queue-ms`: Stargate-to-pylon only. Stargate strips
  caller values; pylon strips it before upstream forwarding.
- `x-stargate-conversation-key`: Stargate-to-pool only. The conversation key,
  `ck2:` and 16 hex digits, sent when the model uses `first-turn-rendezvous`
  and the request has a key. Stargate strips caller values; the pool proxy
  strips it before the engine.
- `x-dynamo-request-priority` and `x-dynamo-request-strict-priority`:
  pylon-to-engine only. Pylon strips inbound values in every backend mode, so
  pylon is the only writer of these two headers. When pylon runs with
  `--pylon-upstream-backend dynamo` (the default), it emits both headers on
  every inference request: the priority is derived from `x-priority` as
  `max(0, ceiling - x)` with a configurable ceiling
  (`--pylon-priority-ceiling`, default 3600), requests without `x-priority`
  carry the lowest value `0`, and the strict tier is always `0`. Always
  emitting means the engine reads priority only from pylon, never from
  client-supplied values. Other engine headers pass through unchanged; the
  strip denylist is scoped to the priority headers.

  An absent `x-priority` and `x-priority: 0` are opposite ends of the range:
  absence maps to the lowest engine priority, while rank `0` maps to the
  highest. The gateway must not synthesize `x-priority: 0` for unconfigured
  requests. Stargate treats an absent header as `0` for its own queue
  accounting only; that default never reaches the engine.

Body rules:

- Stargate never rewrites a body. It reads every `/v1/responses` body whole
  before placement (up to the 64 MiB replay limit), and the first 256 KiB of
  chat completions and completions bodies for models routed by
  `first-turn-rendezvous` (to compute the conversation key). Every other body
  is opaque bytes, streamed as it arrives. Stargate waits at most 10 s from
  the request's arrival for that read. A chat or completions body that has
  not covered the 256 KiB (or ended) by then is placed without inspection and
  streams as it arrives; a `/v1/responses` body that has not ended gets
  `408 request_body_timeout` and is never placed.
- Stargate keeps no conversation state. For every model, a `/v1/responses`
  body with a top-level `previous_response_id` or `conversation` (other than
  `null` or `""`) is refused with `400 stateful_request_unsupported` before
  any pool sees it, wherever the member is in the body. `"store": true` alone
  is not stateful. A `/v1/responses` body over the replay limit
  (`--proxy-max-replay-body-bytes`, default 64 MiB) gets
  `413 request_too_large`. A body that cannot be checked fails closed: it
  gets `400 invalid_request` when it is not exactly one JSON object
  (see the list below), and `408 request_body_timeout` when it is still
  arriving at the 10 s prefetch deadline.
- A `/v1/responses` body is refused with `400 invalid_request` when Stargate's
  strict JSON reader (serde_json) rejects it, even if an engine would accept
  it: not a JSON object (an array, a string, an empty body); a UTF-8 byte
  order mark or a non-UTF-8 body (UTF-16, compressed); invalid JSON or a
  truncated body; anything but whitespace after the top-level object (for
  example a second object); a lone surrogate escape (`"\ud800"`); `NaN`,
  `Infinity` or a number outside the 64-bit float range (`1e400`); nesting
  deeper than 128 levels. Only the part before the first stateful member is
  read, so such a defect after it gets `400 stateful_request_unsupported`.
- `/v1/responses` bodies held before placement share a process-wide budget
  (`--proxy-prefetch-body-budget-bytes`, env
  `STARGATE_PROXY_PREFETCH_BODY_BUDGET_BYTES`, default 1 GiB, at least
  `--proxy-max-replay-body-bytes`). A body is charged from its declared
  `content-length` before it is read (chunked bodies as they arrive) until the
  request is placed or ends. A request whose body does not fit gets
  `503 stargate_overloaded` with `Retry-After: 1`. The budget does not cover
  the replay buffer that keeps a body for retries after the first attempt;
  that is bounded per request by the replay limit. `GET`, `DELETE` and
  `POST /v1/responses/{id}` (and paths below it, such as `/cancel`) are
  refused with `400 stateful_request_unsupported` and never reach a pool. The
  earlier `"stateful_requests"` model setting has no effect; configurations
  that still set it load with a warning.
- Pylon validates tunneled bodies.
- Use `content-type: application/json` for JSON bodies.
- `/v1/chat/completions` and `/v1/responses` must be valid JSON with
  `"stream": true`.
- `/v1/embeddings` must be valid JSON and does not need `stream`.
- `/v1/decisions` and `/v1/systemone` (beta) must be valid JSON and do not
  need `stream`. Responses are not streamed.

## Responses

Stargate forwards upstream status, body, and allowed headers, then adds:

- `x-inference-server-id`
- `x-inference-server-url`
- `x-stargate-cluster-id`

Treat them as internal unless the public API chooses to expose them.

Every error that Stargate or Pylon generates carries
`x-stargate-error-code`. A non-2xx response without it came from the model
server and is relayed unchanged, including after Stargate exhausts its
retries.

On `/v1/messages`, an error Stargate generates (and a pool refusal that
carries the L2 error object) has the Anthropic error body instead of the
OpenAI one, with the same fields inside the error object:

```json
{"type":"error","error":{"type":"overloaded_error","message":"...","code":"overloaded_error","origin":"l2","model":"model-a"},"request_id":"..."}
```

`code` is the `x-stargate-error-code` value, `origin` is `l2` or `engine`,
and `model` is present on capacity refusals. `type` is the Anthropic error
type for the status (`invalid_request_error`, `not_found_error`,
`request_too_large`, `overloaded_error`, `timeout_error`, `api_error`).
Status and headers are unchanged. An engine's own error body is relayed
unchanged. Upstream authentication refusals keep their empty body.

Common errors:

| Status | `x-stargate-error-code` | Meaning | Gateway behavior |
| --- | --- | --- | --- |
| `400` | `invalid_request` | Missing/invalid contract input, a body Pylon rejects, or a `/v1/responses` body that is not a JSON object or is invalid JSON. | Do not retry unchanged. |
| `400` | routing expression class | Invalid `x-routing-method`. | Do not retry unchanged. |
| `400` | `stateful_request_unsupported` | A Responses request that needs stored state (`previous_response_id` or `conversation`), or `GET`, `DELETE` or `POST /v1/responses/{id}` (and paths below it). The body is an OpenAI error object with `origin`, `request_id` and, when known, `model`. | Do not retry unchanged. |
| `404` | `model_not_routable` | `GET /v1/models/{id}` for a model that is not routable in the caller's routing key and scope. | Do not retry unchanged. |
| `404` | `no_eligible_candidates` | Unknown or unregistered local target. | Retry only when a recent discovery response may have raced a local route change. |
| `408` | `request_body_timeout` | A `/v1/responses` body did not arrive whole within 10 s of the request, so it could not be checked for stored state; never placed. | Retry once the upload can complete faster. |
| `413` | `request_too_large` | Replay body too large: a declared length over the replay limit, or a `/v1/responses` body that goes past it. | Do not retry unchanged. |
| `500` | `internal_error` | Stargate could not build the response. | Treat as serving failure. |
| `502` | `upstream_unreachable` | Tunnel or transport failure, or the request body failed to read (for example the client aborted the upload). A body that fails while Stargate reads it before placement is answered without reaching a backend. | Treat as serving failure. |
| `503` | `no_available_backend` | No backend could take the request. | Treat as serving failure. |
| `503` | `no_ready_backends` | Known target with no ready backend: inactive, recently deregistered, or every backend failed this request. Carries `Retry-After`. | Retryable. Relay `Retry-After`. |
| `503` | `drains_not_synced` | Top-down drains are on and this replica has not yet read the drain ConfigMaps and applied them to its pools (it is also not ready), so it places no request. Carries `Retry-After: 5`. | Retryable, on another replica or later. Relay `Retry-After`. |
| `503` | `overloaded_error` | Capacity or admission rejection. | Treat as serving failure. |
| `503` | `stargate_overloaded` | Stargate's own limit: the budget for `/v1/responses` bodies held before placement (`--proxy-prefetch-body-budget-bytes`) is exhausted. Carries `Retry-After`. | Retryable after `Retry-After`, on this or another replica. |
| `503` | `local_connect_failure` | Pylon could not connect to its model server. | Treat as serving failure. |
| `503` | `model_generation_unavailable` | Pylon has not admitted the model generation. | Treat as serving failure. |
| `504` | `upstream_timeout` | The request was sent, but Pylon sent no response headers before `--quic-request-timeout-ms`. A timeout while opening the tunnel stream returns `502`. A body that Stargate reads before placement and that does not arrive within `--quic-request-timeout-ms` of the request gets the same `504` without reaching a backend. | Treat as serving failure. |

Stargate strips pylon retry metadata before returning downstream:
`x-stargate-retryable`, `x-stargate-retry-reason`,
`x-stargate-retry-after-ms`.

## Retry Rules

Stargate may retry when the request body is replayable and retry budget remains.
Pylon may return retryable `429` with
`x-stargate-retry-reason: queue_estimate_mismatch` before upstream execution.
By default it does so only when its local queue estimate exceeds Stargate's by
at least 10 s and at least 4 times (`--pylon-queue-mismatch-min-delta-ms`,
`--pylon-queue-mismatch-tolerance-factor`). Stargate's estimate lags behind
Pylon's under load, so smaller differences are expected. Pylon skips the check
while a model's input rate is still the configured `--initial-input-tps` (also
after a calibration fallback), because that rate is not measured. The first
measured rate ends this window. Pylon counts these admissions as
`unmeasured_rate` in `pylon_queue_admission_decisions_total`.

Pylon marks a model server error retryable from the response head, before any
output reaches Stargate. By default it marks `529` and `503`
(`--pylon-retryable-upstream-status-codes`). In `dynamo` backend mode it also
marks a `404` with `content-length: 0`, which a Dynamo frontend answers after
the model leaves its registry. By default, other model server errors, such as
`429` and `500`, reach the client unchanged.

A pool proxy replica that is shutting down (an L2 pool proxy, see
[Pylon pool path](pylon-pool-path.md#shutdown)) refuses new tunnel streams
with a retryable `503` and `x-stargate-retry-reason: draining`, before any
response byte. Stargate retries it on another backend of the same cluster
(another replica of the same pool) first, which keeps the pool's cache, and
on another cluster only when the cluster has no untried backend left (SDD
D-SG-04). Four more reasons concern one replica and are retried the same way:
`queue_estimate_mismatch`, `local_connect_failure` (the replica cannot reach its own engine),
`model_generation_unavailable` (the replica does not serve the model, or reports it inactive, or
its engine does not list it) and `upstream_unavailable` (its engine or workers are unavailable,
including a Dynamo frontend's `504` worker timeout). There is one sibling hop per pool: when the
sibling refuses too, the pool is excluded and another pool is tried, so a pool whose replicas all
refuse cannot use up the retries. A replica no relay has listed yet is routed with unknown load
and answers with these reasons when it cannot serve ([refusals
verification](l2-verify/refusals.md)). On the L2 pool path a local connect failure is always
retryable; on the legacy path it is retryable only with
`--pylon-local-connect-failures-retryable`. Released Pylons never send `draining`.

A Dynamo frontend's `504` is retried for a connect timeout and for a response timeout (and a
frontend deadline error): the tunnel cannot tell them apart, and none had a byte to send. A
response timeout can leave the first attempt running on its worker, which costs engine work
only; no byte reached the caller. The retries are bounded by the attempt bound (3), one sibling
hop per pool, Stargate's first-byte deadline and the penalty below, and can still amplify load up
to about 3x when every replica is slow, until the fleet retry budget (D-SG-14, SEL-10) exists.

Stargate retries any other marked response on a cluster that this request has not tried, up to
`--proxy-max-request-retries` (default 2). When no untried cluster is left or the retries run
out, the client gets the last model server response. If every answer that the request got was a
`529`, the client gets `503` with `x-stargate-error-code: overloaded_error` instead. The LLM API
gateway returns that response as `529`.

A proxy replica that refused because it is faulty (`draining`, `local_connect_failure`,
`model_generation_unavailable`, `upstream_unavailable`) is penalised (D-SG-15, the first step of
outlier ejection): not offered for new requests for `--proxy-refusal-penalty-ms` (default 5000, 0
disables), or the refusal's `x-stargate-retry-after-ms` when larger, at most
`--proxy-refusal-penalty-max-ms` (default 30000). `draining` and `local_connect_failure`
penalise the replica for every model, the others for that model. `queue_estimate_mismatch` is a
load signal, not a fault, so it is never penalised. The penalty applies to every replica,
including released Pylons that register over the legacy gRPC path. It only ranks: inside a pool
the next replica is one that is not penalised, a pool whose every replica is penalised is left
out while another pool can take the request, and the last replica of the only eligible pool is
still used. The replicas penalised now are in `/debug/state` (`penalised_replicas`), and
`stargate_proxy_penalised_replicas` and `stargate_proxy_replica_penalties_total{model,reason}`
count them.

Queued requests can wait a long time before their first output. Stargate waits
for response headers from Pylon until the request's first-byte deadline: arrival
plus `x-request-timeout-ms`, the model's `default_request_timeout_ms`, or
`--quic-request-timeout-ms` (default 300000), whichever applies, never later
than the last. When that wait ends, Stargate returns `504` and drops the tunnel
stream. Pylon then cancels the engine request, as it does when the caller
disconnects; it also cancels at the deadline Stargate sends in
`x-stargate-deadline-ms` on its own, so the engine request ends even if the
stream stop is lost. Pylon answers that case, and a request whose deadline has
already passed on arrival (its clock may run ahead of Stargate's), with a
retryable `504` refusal (`queue_deadline`), so Stargate can still try another
pool within its own deadline; Pylon counts these in
`pylon_retryable_responses_total{reason="queue_deadline"}`. A stream that
cannot even be opened before the deadline is answered `504` too.
This works over raw QUIC tunnels, direct or through `stargate-k8s-router`, and
over direct WebTransport tunnels. After the engine returns headers, Pylon waits
up to `--pylon-first-output-timeout-ms` (default 300000) for the first streamed
output and `--pylon-output-chunk-timeout-ms` (default 30000) between outputs.
The two waits run one after the other, so a single attempt can wait for their
sum before its first output, and each retry can wait that long again.

When a reverse-tunnel Pylon gets SIGTERM, it closes its registrations, accepts
new tunnel streams for up to 2 s more, waits for in-flight requests, and keeps a raw
QUIC tunnel open up to 1 s after its last request. On the L2 pool path it
instead reports its models `draining` on its accounting feed, waits up to 2 s
for every pool relay connection to take the report and 1 s more for the relays
to publish it to Stargate, serving meanwhile, and then refuses new streams with
`draining` while in-flight requests finish
([Pylon pool path](pylon-pool-path.md#shutdown)).
`--pylon-shutdown-drain-timeout-ms` (default 90000) bounds all of these,
counted from the signal. Pylon then needs up to 5 s more to stop, so set the
timeout at least 5 s below the pod's termination grace period. With the
default, the grace period must be at least 95 s, which is longer than the
Kubernetes default of 30 s. For LLM container functions, NVCA sets the
timeout from its inference stop pause. To check the timeout, read the
`pylon drain finished` line that Pylon logs when the drain ends. An `outcome`
of `timed_out` with `requests_cut_off` above 0 means requests were still
running when the timeout expired, so the timeout is too short.

Gateway rules:

- Set `x-request-timeout-ms` from the remaining request deadline (older
  gateways set `x-stargate-max-wait-ms`, which still bounds retries).
- Size any gateway request deadline for the whole path: the header wait plus the
  first-output wait, for every attempt and retry delay allowed. A shorter
  deadline fails requests that are still queued. The LLM API gateway sets no
  deadline toward Stargate by default.
- Avoid blind external retries after a streaming request may have reached an
  upstream.
- Keep the same `x-request-id` only for convergence retries that did not reach
  an upstream.

## Checklist

1. Use only `stargate-model-discovery` and `stargate-proxy`.
2. Authenticate and authorize the caller.
3. Derive trusted `routing_key`.
4. Resolve and authorize the model, then set `x-model`.
5. Set `x-request-id` and `x-input-tokens` (Stargate creates a UUIDv7 and
   estimates the input tokens when they are missing).
6. Enforce streaming body rules for chat and Responses.
7. Treat `ListModels` as a short-lived hint.
8. Keep backend response headers internal unless intentionally exposed.
9. Strip inbound `x-stargate-last-cluster-id`; set it only from the gateway
   store.
