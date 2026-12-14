# Gateway Rust compatibility work

This is a backend library, not yet a replacement image. The Go entry point,
Dockerfile, web assets and existing database setup remain authoritative. There
is no new endpoint or data conversion step.

## First boundary: existing index to JMAP changes

`mailindex::Index` takes a trusted service-owned root and an **already authorized**
public account ID. It opens the existing `upstreams/<accountId>.sqlite` read-only,
never creates missing databases and never accesses a credential. SQLite may
create transient WAL shared-memory files. A single read transaction covers the
type cursor, trim floor, ordered journal and hidden mailboxes. Requests are
bounded to 5,000 distinct object IDs as in the old service. The returned value is
the method payload only; the caller must still handle session authorization,
method dispatch, parsing and request-level errors.

With the root Go module dependencies, Go 1.26 and the pinned Rust toolchain
available locally, run from this directory:

```sh
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
```

The integration test starts a local Go helper over pipes. It creates a temporary
root itself, runs the original GORM migrations, seeds a dummy sealed value, UID
metadata, a message, membership, mailboxes and a synthetic journal exceeding
one Go SQL batch. It invokes the original JMAP API with an in-memory recorder,
not a listening socket. Rust compares the method response for 180 cases on two
opens, including pagination, signed cursors, stale generations and errors. The
two SQLite database files must remain byte-identical. Go then reopens both,
checks the dummy sealed value and sync point and repeats the API comparison.
The Go helper is test-only and is not linked into the library.

## Cutover requirements (not yet met)

- Preserve the existing main SQLite tables, per-account files, blobs, IDs,
  sequence floors, UTC timestamps, WAL behavior, busy timeout, foreign keys and
  immediate writer transactions. Prove restart and Go rollback after actual
  Rust mutations; test interrupted transactions and fail closed on incompatibility.
- Verify key versions, encrypted values bound to row/column, password hashes,
  sessions, OAuth state, app passwords and key rotation using synthetic fixtures.
  Preserving an opaque row here does not establish Rust crypto compatibility.
- Match admin API, auth/CSRF, health, discovery, JMAP session, dispatch,
  limits, push, blobs and all other mail/submission operations (headers, bodies,
  codes and errors) through mocked adapters, without rewriting the web app.
- Preserve provider behavior, background sync, routing, timeouts and retries.
  Keep the gateway binary path, UID/GID 10001, all startup variables, port
  8080, /data mount, static web directory and health probe compatible.
- Require a local linked server, fresh upgrade/restart/rollback checks, independent
  review and local performance and defensive security verification before release.

## Opt-in protocol fixture (second boundary)

`cargo test --locked --offline --all-features` additionally drives HTTP requests
in memory against the legacy Go handlers and the optional Rust adapter. There
is **no listener**. Only use the disposable test-root paths created by the Go
fixture. It supplies a synthetic authorization decision, not a password; no
request header can enable, change, or supply an identity. The fixed test server
advertises only core and mail, not the additional capabilities of a deployed
gateway. The default library does not compile this fixture adapter.

- Compare the status, response headers, decoded JSON envelope and session state
  for `GET /jmap/session` and `POST /jmap/api`. Include rejection, throttling,
  no upstream, an isolated account, bad requests and mixed method outcomes.
- Use Go's struct ordering, sorted maps, HTML-escaped JSON, NUL separator,
  synthetic empty source state and truncated SHA-256 when comparing the fixture
  session state. Session URL templates are part of the hash.
- Dispatch only `Core/echo`, `Mailbox/changes`, `Thread/changes` and
  `Email/changes`; references to earlier results include RFC 6901 escapes,
  JMAP wildcard flattening and errors. The harness caps reference expansion at
  the request size per invocation; this is not a deployed gateway policy.
- This is not byte parity for all malformed inputs: JSON parser depth, unusual
  numeric values, duplicate or case-variant keys, quoted control characters in
  diagnostics, and ties between multiple invalid references need separate
  review. Body comparisons are structural, not comparisons of JSON whitespace.

### Deployment contract to preserve (not wired)

| Boundary | Existing Go contract |
|---|---|
| CLI | Default serve; `version`, `rotate-key` (old and new key); unknown command exits 2, startup errors exit 1. |
| Docker | `/usr/local/bin/gateway`, UID/GID 10001, UTC, TLS roots, port 8080, `/data`, `/usr/share/czlmail-gateway/web`, `GET /healthz`. |
| Startup | `GATEWAY_MASTER_KEY` (32 bytes, standard padded or URL-safe raw base64); `GATEWAY_BASE_URL` (HTTPS, local HTTP exception, no query/fragment, strip trailing slash); preserve `GATEWAY_LISTEN`, `GATEWAY_DATA_DIR`, `GATEWAY_WEB_DIR`, `GATEWAY_LOG_LEVEL`, `GATEWAY_TRUSTED_PROXIES` and `TZ`. No proxy trust by default. |
| HTTP | 10s read-header timeout, 120s idle timeout, no write timeout for streams, 15s graceful shutdown. |
| Not ported here | Admin pages, API, real authentication and auditing; OAuth callback, discovery, health, uploads/downloads, streams, push and provider operations. Keep the existing router and all web files unchanged until vetted integration. |

## Isolated write handoff (third boundary)

Run `cargo test --locked --offline --test keyword_handoff` with the same local
Go module cache. Only this test compiles `src/mailindex/keyword_tx.rs`; no API
or production writer is enabled. The operation is the existing **local index**
`Store.Write` with a single `Tx.SetKeywords`, not JMAP `Email/set` or an IMAP
operation. Each transaction takes the immediate write lock and atomically
commits membership MODSEQ, canonical keywords, derived flags, the ordered
journal and per-type cursors. When unread/draft counts change, the journal
includes even hidden folders and other folders containing a sibling message;
the existing changes reader applies visibility rules separately.

The fixture clones a closed, freshly seeded Go index. One copy remains the Go
control. Both run the same eight transactions: mark read, repeat, stale update,
MODSEQ only, missing UID, flag with unknown MODSEQ and custom keyword, draft
and answered flags, then clear flags. For each transaction:

- Compare returned changed states. An existing WAL snapshot keeps its prior
  view while a fresh reader checks the committed JMAP changes against Go.
  Close all handles, repeat the comparison and let Go reopen the Rust copy.
- Compare SQLite schema, version counters and every table including rowids,
  with only newly generated clock values normalized. Go independently parses
  the new timestamps and checks their freshness and transaction consistency.
  Check SQLite integrity and foreign keys; the main database bytes stay intact.
- Go checks the states and replays the original JMAP handlers. After the last
  step Go writes again on both copies; Rust reopens and compares both results.

The first transaction also runs with a temporary failure trigger just before
metadata flush, verifying rollback on reopen. This is not power-loss testing,
simultaneous service operation, a multi-operation transaction, hook delivery,
or a complete write-path or rollback qualification.

## Local application boundary: Email/get (fourth checkpoint)

With `offline-protocol`, the fixture dispatcher supports the local, **explicit**
Email/get projection: id, threadId, mailboxIds, keywords, blobId, size,
messageId and hasAttachment. It limits explicit IDs to 500 before resolving
createdIds and removing duplicates. Null/omitted IDs mean the newest 500
non-orphans. Read state, rows and visible mailbox membership within a single
transaction; restore client order and preserve original notFound tokens. Only
the test harness may supply test_A-1. The ordinary library remains read-only.

Run `cargo test --offline --locked --all-features --test keyword_handoff`.
After each stage-three mutation, compare four POST envelopes from the original
Go API, during a pinned WAL snapshot and again after closing and reopening.
Go replays them on the Rust-written file. Exercise limit vs over-limit, 500
distinct IDs, empty and missing IDs, duplicate alias, hidden membership,
orphan, unknown property, account mismatch, negative size and an
Email/changes → Email/get → Core/echo result-reference chain.

### Cutover ownership (target design, not active)

1. The existing Go process owns the deployed root, authentication, listeners,
   admin/API routes, background jobs and writes until the whole replacement is
   qualified. Do not dual-run writers: Go caches metadata and publishes commit
   hooks; SQLite lock compatibility alone is insufficient.
2. The Rust HTTP layer must authenticate, enforce limits and resolve authorized
   accounts before opening storage. Keep the fixture scenario, fixed account,
   synthetic session state and test-only mutation helper out of that binary.
   The dispatcher owns request references, ordered responses and method errors;
   the application projects fields, the index owns SQL and snapshot consistency.
3. Never treat the local keyword writer as Email/set. Nonempty Go Email/set
   requires online upstream behavior, patch validation and provider effects.
   Body/header/default projections also require the message/cache/provider
   layer. This fixture reports unknownMethod outside the supported projection;
   this is not production parity. Malformed argument shapes, arbitrary property
   quoting, invalid stored keyword JSON and full mailbox-volume limits still
   need differential coverage.
4. Before exclusive process handover, check all routes and provider adapters
   against offline doubles; verify configuration, mounts, key handling, jobs,
   startup readiness and rollback on disposable copies. Require the unchanged
   web client to pass, the legacy writer to be stopped and a consistent backup
   before any real upgrade. No schema migration is part of this checkpoint.

## Startup preflight and cutover matrix (fifth checkpoint)

Run `cargo test --offline --locked --all-features --test startup`. The
projection accepts only named public test fields; it never reads a host
environment, opens a path or authorizes a process. Key presence **is not**
key validation. The isolated Go oracle clears its process environment and
uses the same inert all-zero test buffer as Go's config tests, never emitting
that buffer. It calls config.Load, PublicEnv and SecureCookies. Linux
filepath.Join mirrors database and initapp layout; independent static checks
guard selected source, Dockerfile and Compose fragments. No port is bound,
proxy header consumed, database opened, or image built or launched here.

| Boundary | Current evidence | Required before replacing Go |
|---|---|---|
| Startup | 38 public-input cases: defaults/overrides, listen strings, proxy syntax, ordinary origins, joined validation errors, admin redaction and Linux path cleaning. | Validate key formats, retain keyring/rotation and prove decodability with synthetic records. Match Go URL escaping and unusual authorities or explicitly reject unsupported inputs before handover. Never use this fixture to decide proxy trust. |
| Storage reads | Existing GORM schema; read-only changes and explicit Email/get metadata; reopen and WAL visibility. | Prove all schemas, migrations, concurrent read/write consistency, blobs and retention. |
| Storage writes | One test-only SetKeywords per transaction, stale and duplicate handling, induced abort and Go re-write. | Exclusive production writer, batched operations, post-commit hooks, push, trim, crash recovery and old-version rollback after every write family. |
| HTTP | Offline recorder for session, a limited API and mock auth decisions. | Real authorization, cookies, CSRF, trusted client IP, rate limits, admin routes, discovery, full JMAP methods, errors, uploads and streams. |
| Mail | Synthetic metadata and index journal only. | Provider adapters, reconciliation, retries, MIME, OAuth, queue and submission behavior using offline doubles. |
| Deployment | Static image and Compose checks only. | Verify original entrypoint and subcommands, UID/GID and file permissions, mounted backup/restore, timezone, log level, health/readiness, signals, packaged unchanged admin UI and end-to-end upgrade on a disposable copy. |

No row represents permission to run a real cutover. The public Rust
projection handles only ordinary ASCII origins and already escaped paths.
It rejects embedded user info rather than echoing it. Arbitrary malformed
URI, CIDR or control-character diagnostics are not guaranteed identical.

## Integrated inbox refresh (sixth checkpoint)

Mailbox/get runs through the same opt-in POST dispatcher, reference resolver,
account check and read-only Index used by Email/get. The state and visible
folders share one SQLite read transaction. The aggregate SQL comes from
`service/mail/mailbox_get.go`; avoid the count scan when no requested property
needs it. Rights are client-facing metadata, not server authorization.

Run `cargo test --offline --locked --all-features --test keyword_handoff`.
The same synthetic keyword handoff now includes Mailbox/get before and after
restart and a Mailbox/changes → Mailbox/get → Core/echo chain. The Go control
and Rust-written database must both survive Go replay. Include hidden folders,
duplicate IDs and aliases, an orphan, Junk/Trash cross-folder unread threads,
NOSELECT, virtual labels and archived siblings. This exercises a JMAP client
workflow in memory, not clicks in the separate administrative website.

## One server, one cutover

The target is **one** Rust executable at the existing path, **one** owner of
all state and jobs, and the original static admin export. No sidecar, second
database, dual-write window, new environment prefix or client endpoint.

1. **Assemble a single service graph.** Make one application own configuration,
   keyring, main DB, per-account index registry, mail cache, provider ports,
   job lifecycle, clock and router. Inject test doubles at the ports, not
   alternate business handlers. Move auth/session lookup to a real internal
   boundary and remove all fixture identity decisions from the deployed build.
   Wire one router for health, discovery, admin, session, JMAP, uploads,
   downloads and streams. Preserve response and error ordering. Block first
   release on a complete route inventory with no missing handlers.
2. **Qualify that same graph offline.** Replay unchanged web client requests
   and desktop JMAP traffic against synthetic Go and Rust instances, including
   failures. Compare all persistent models, credentials with dummy values,
   blobs, cursor histories, retry schedules, commit hooks and push semantics.
   Prove restart, interrupted work, schema idempotence and Go resumption after
   each Rust mutation family. The current SetKeywords adapter is not
   Email/set; that method must use the same provider and state checks as Go.
3. **Package only after parity.** Link the same graph behind the original
   serve/version/rotate-key commands; preserve container identity, mounts,
   ignored/default env semantics, cookie policy, graceful shutdown, health
   and installed web bytes. Verify with a disposable image and mounted copy,
   not static fragments alone. Require independent API/data review,
   performance and defensive security checks, then local regression before
   any final CI decision.
4. **Rehearse exclusive handover.** Stop writers and jobs, take a consistent
   restorable snapshot of all stores including WAL and blobs, verify key
   availability separately, start the candidate against a copy and check
   readiness plus client-visible state. Stop Rust before old Go resumes.
   Refuse rollout if the previous binary cannot read every committed write,
   cursors diverge, or recovery would discard accepted work. Backup restore
   alone is not rollback proof.

None of these gates authorize a deployment. Current test coverage excludes
actual web/admin interactions, auth, client-IP trust decisions, providers,
queue effects, arbitrary malformed values and production-scale folder sets.

## Read application lifecycle

With `offline-protocol`, `protocol::ReadGateway` owns one read-only main
database handle and the upstream lifecycle registry. The application accepts
verified identity through `Authenticator`; there is no demo account fallback.
Provider tasks use a process-local lease from `admit_runner` to submit
updates, then `finish_runner` after joining. Committed pause or deletion must
call `retire_runner` before any resume; paused rows reject admission. A
replacement cannot begin until the previous runner joins. Delayed callbacks
can affect only their own lease. These hooks are not client routes. Each request
then loads just the authenticated user's current accounts, applies persisted
pause/fallback metadata, and lazily opens only authorized ready indexes. The
registry is recreated on restart; stopped observations are not durable and
there is no schema or write-path change.

The original SQLite driver writes dates with offsets and fractional seconds.
The status projection preserves their precision in UTC RFC3339Nano, so the
Session hash stays stable for equivalent times. Test-only auth decisions and
running observations drive the same in-memory request routes as the read
application; the oracle uses authentic Go-created files rather than a
translated Rust schema. No authenticator implementation or provider worker
is installed here. Concurrent transport, job synchronization, credentials,
full capabilities and the remaining production routes are still cutover gates.

## Existing Go device credential projection

The authenticator port can now borrow an `AppPasswords` verifier from the
same read application that loads Session. It queries the original
`app_passwords` and `users` tables and returns only the verified user's and
device's public IDs. It never verifies the admin password, creates or stores
a password, touches last-use data, or holds a credential cache. Existing
Go-produced Argon2id v19 PHC rows (`m=19456,t=2,p=1`, 16-byte salt, 32-byte
digest) are verified by the pinned RustCrypto verifier. Other profiles
fail closed pending explicit compatibility and cost tests.

The `app_password_auth` test feeds synthetic inputs from unmodified Go
`BasicAuthenticator` into the trusted in-memory Rust auth port, then runs the
same existing Session handler. It does not listen, parse transport Basic
headers, connect to real accounts, or enable any production authenticator.
The shared hash-cost/admission limit, user and IP limiter, credential cache
and invalidation, last-used writes, trusted-proxy handling, and credential
ID propagation into future JMAP methods and EventSource remain cutover gates.

### In-memory Basic wire bridge

A caller can now select `BasicAuthenticator` explicitly with a trusted
`BasicAdmission` adapter. It bounds and decodes the HTTP Authorization value
using the pinned typed header parser and holds the adapter's permit during
the existing main-database read-only verification. No credential is written
to logs or a response. The device public ID and user public ID travel with
each resolved, registered JMAP invocation to the trusted internal method
context port. Missing/failed authentication never reaches that port. The
authenticated request's trusted transport extensions, not any public IP
header selected by this code, are available to the admission adapter.

Go/Rust comparisons use synthetic in-memory HTTP inputs and original Go
handlers for Session and API, including Go's `Call.CredentialID`. The tested
admission adapter is local and test-only. This does not enable a public
listener, a default allow policy, a production rate or client-IP policy,
cache/invalidation, persistence of last-used information, or EventSource.
Noncanonical or non-UTF-8 credential implementations are not asserted to be
byte-compatible with every `net/http` parser corner case.

### Defensive credential admission (offline)

The opt-in `BasicLimiter` models the existing Go per-normalized-user and
per-trusted-client-IP reservations with an injected monotonic clock. The
two buckets reserve together or not at all. Successful verification and
internal store failures return the reservation, while failed credentials
consume it. An absent transport-supplied `TrustedPeer` rejects admission;
the limiter does not read IP headers or create a default policy. A consumed
reservation cannot refill a bucket that has since been swept and replaced.
A fixed in-memory bucket ceiling fails closed without evicting another active
identity; this is deliberately stricter than Go's unbounded bucket map.

A small local Go oracle uses the original `take` and `refund` functions via a
test overlay and fixed inputs, not a network service. Production installation,
trusted-proxy parsing, the combined hash concurrency bound, cache/invalidation
and last-use writes are still required before enabling production login.

### Shared Argon2 workspace and monotonic clock

The read application owns a hash-budget handle. All instances use one
in-process Argon2 workspace gate, including those with an additional smaller
app-specific quota. Both real PHC verification and the unknown-prefix dummy
derivation acquire a slot immediately before deriving and release it on return.
Valid credentials are not rejected due only to a temporarily busy slot. The
previous Go convention used at least two slots and scaled with CPU; the
candidate additionally caps the process at four, bounding simultaneous known
19 MiB Argon2 workspaces to about 76 MiB. A budgeting failure is an internal
error for reservation accounting (refunded), while credentials still receive
the existing generic unauthorized response. A dangling row does not use a
dummy Argon2 slot, following the original Go owner lookup.

`ProcessClock` is available for an explicitly owned admission policy and uses
monotonic elapsed time. It does not install a policy, listener, proxy rules,
runtime queue limit, cache/invalidation or last-use writer. Concurrency tests
use only small mock work and shared gates; credential outcomes still use the
existing synthetic Go/Rust fixture, never a live login.

### Existing mailbox directory query

`Mailbox/query` now runs in the authenticated read application with the
existing authorized index and its mailbox state. It handles visible folders,
relative names, null roles and parents, subscription and tree filters,
sibling ordering, anchor/offset or position paging, and optional totals.
Query result IDs can feed existing `Mailbox/get` in the same request.
`Mailbox/queryChanges` matches the old account authorization followed by
`cannotCalculateChanges`; it does not require an online or ready provider.

The local oracle drives the original Go JMAP router entry point against an
original Go-created main database and mailbox index. Diffs include
response headers, mixed calls, mailbox state, folder hierarchy, missing
anchors and ordinary request errors. A reopened Go fixture must produce the
same responses after Rust reads it. For corrupt cyclic tree data, the new
reader drops unresolved cycles rather than waiting indefinitely. Extremely
large pagination sums are clamped, not machine-integer-wrapped.

### Existing conversation member reads

`Thread/get` is now available in the authenticated JMAP read application.
It uses the existing account index, excludes detached messages, and preserves
the Go order by received date and email ID, the requested thread order,
deduplication, and the 500-ID limit. Thread state and members come from one
SQLite read snapshot. No live provider fetch is needed. If a client asks for
only IDs, the query still checks existence and does not return member lists.
Just like Go, `Thread/get` does not expand creation IDs given in its own IDs
list, but prior JMAP result references can take ordinary Thread IDs or member
IDs between `Thread/changes`, `Thread/get`, and the supported `Email/get`
metadata projection. The original Go index and Session handlers replay this
chain on synthetic fixtures before and after Rust opens the existing data.
This does not implement `Email/query`, full message retrieval or thread writes.

### Local indexed email list

`Email/query` now runs through the existing authenticated application on the
original SQLite email index. Local mailbox conditions (including creation
references), time ranges, sizes, keywords and thread keyword conditions,
attachment flags, addresses and subject filters use bound SQL values.
The query preserves original sorting and tie-breaking, optional totals,
anchor/position paging and thread collapse. A result reference can feed
the supported `Email/get` metadata read in the same request. The existing
`Email/queryChanges` contract checks account ownership and returns
`cannotCalculateChanges`. The default/maximum page is 10,000 IDs as in Go.

Provider-backed `text`, `body`, `bcc` and nonempty `header` filters are
explicitly unsupported in the offline path rather than approximated;
production provider search, full Email/get bodies and sync are not implemented
here, and invalid-argument wording/precedence is not asserted for arbitrary
noncanonical filter shapes. Authenticated Go/Rust HTTP tests use only SQLite
fixtures generated by Go. They do not contact providers or read real mail.

### Admin settings profile and device list

The same read application can explicitly install a separate trusted admin
session port for `GET /api/admin/me` and `GET /api/admin/app-passwords`. It
rechecks the active user in the original main database. The current user's
profile and own devices match the original summaries, device ID ordering,
timestamp precision, empty-list and denial behavior. Password hashes and
full passwords are not selected. JMAP Basic identity cannot grant access.
No admin mutations are mounted. A trusted adapter can supply the optional
CSRF cookie for `/me`; the real cookie/session resolver and issuance, HEAD
transport behavior and all other admin routes are still unported.

The serial read test uses the original Go handlers and in-memory middleware
with a synthetic session resolver. The tested Go GETs receive an existing
dummy CSRF cookie; no production session or CSRF implementation is verified.

### Isolated default-mailbox write handoff

`default_handoff` compares the original Go `Upstreams.SetDefault` against
an unrouted Rust transaction on two disposable Go-migrated stores. It checks
owner/admin scope and the masked not-found result, sibling defaults and
timestamp touch scope, rollback on a fixture-only database interruption,
and idempotent selection. The Rust callback is invoked after commit only;
an independent SQLite connection verifies committed visibility. Original Go
then reopens the Rust-written fixture, compares the stored rows, and continues
writing through its original service. Timestamps are compared as touched vs
untouched, not exact wall-clock bytes.

The fixture's Go upstream manager is constructed without starting runners.
No real notifier or production router is installed. The Rust transaction is
test-scoped and must not be mounted before the original session/CSRF/audit
gates, full authorized upstream response, owned post-commit registry and
stream invalidation, and the end-to-end delivery/restart requirements are met.

### Private synthetic writer ownership

The standalone default-write test reuses a private transaction owner with
no shipping feature or HTTP write entry. The harness exclusively creates a
new temp parent, isolates its Go child's temp location there, then accepts
only that generated fixture child and existing WAL store. The writer holds
the fixture reference and injects its post-commit lifecycle adapter. Its
event means metadata/stream invalidation, not runner retirement.


### Owned offline Inbox application

The offline Application owns a configured legacy read router and the
original SQLite catalogue/index read graph. It exposes the health payload,
CZLMail discovery, JMAP Session redirect, authenticated Session and JMAP
read path in one application instance. The Session gateway capability and
discovery version/admin URL come from the same validated configuration.
This capability is descriptive; submission, push and provider-backed reads
remain unsupported and are not advertised as newly implemented.

The checked-in Go/router fixture exercises discovery, Session, Inbox
lookup and Email/query -> Email/get -> Thread/get -> member metadata in
memory on genuine closed Go-created stores. No listener, provider or
production identity is installed. Full deployed Session capabilities,
uploads, transport limits/middleware, push, MIME and real synchronization
are not covered. The offline router is not ready to replace Go.

### Keyword write boundary (no production route)

The Rust keyword module handles the one-message, keyword-only sequence once
a caller has resolved the account: read the Email state, enforce ifInState,
require online readiness, look up the owned message, apply the sorted delta
through an acknowledged worker, then reread the state. The Windows rehearsal
provider is only a synthetic SQLite transaction; it does not stand in for
a live mail provider. The Email/set rehearsal route is integration-test-only.

For the legacy Go path, JMAP authentication, session account membership and
upstream readiness precede the write. The IMAP worker resolves message IDs to
mailbox UIDs, performs the provider's add/remove operations, captures returned
MODSEQ, and serializes the corresponding index transaction. Existing change
notifications follow the committed state. SQLite changes alone cannot prove a
remote mutation succeeded. Production needs the trusted service ownership
boundary, real acknowledgments/reconciliation, serialized writes and committed
notifications. This slice does not cover moves or Gmail labels, create/destroy,
multi-object batching, alias resolution or partial-provider failures.